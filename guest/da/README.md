# Metis DA guest

One Ziren proof per Metis Batch, independent of how the Batch is split into
range proofs (`docs/zkop/zk-metis-v5.md` §7.1). It proves that the Batch's blobs
decode to exactly the ReplayRecords its Manifest commits to, and which KZG
evaluations bind those blobs to their versioned hashes.

| Part | Where |
| --- | --- |
| Checks and public values | [`crates/metis-da`](../../crates/metis-da/src/lib.rs), on Metis [`metis-da-blob`](https://github.com/metisl2/metis/tree/157a98c4243431f350adee215e8da4361754029c/crates/da-blob) `BatchManifest::bind_replay` |
| Guest entrypoint | [`src/main.rs`](src/main.rs) |
| Execution in the Ziren executor | [`crates/metis-host`](../../crates/metis-host/src/bin/execute-da.rs) `execute-da` |

## What it checks

- The Manifest decodes from its canonical ABI encoding; BatchID is
  `keccak256(abi.encode(keccak256("METIS_BATCH_V1"), manifest))`; the codec is
  the development version 1.
- `ceil(encodedLength / 126976)` blobs, one per listed versioned hash (version
  byte `0x01`).
- Every field element has a zero high byte; only the last blob is partly used,
  and its padding is zero.
- Per blob: `z = HashToField(METIS_KZG_BINDING_V1, network, settlement instance,
  BatchID, index, versioned hash, keccak256(blob))` and `y`, the blob
  polynomial at `z` (barycentric, bit-reversed roots of unity).
- The BatchStream splits into Segments that each decode exactly (NONE or Zstd,
  no dictionary, bounded window), within the 4 MiB Segment and 16 MiB Batch
  limits, with exact record counts and no trailing bytes.
- Each record is canonical SSZ, at heights `startHeight..=endHeight` in order,
  of the Manifest's network and source profile, with one execution profile, the
  child of the previous BlockID starting at `parentBlockId`; the last BlockID is
  `lastBlockId` and the accumulator equals `replayCommitment`.

The guest does not verify KZG commitments: `L1Settlement.acceptRange` runs the
point evaluation precompile on every `(versioned hash, z, y)` and compares their
digest with `SettlementPublicValues.openings`.

## Input and output

Read in this order (`ZKMStdin`):

| # | Call | Value |
| --- | --- | --- |
| 1 | `write(&[u8; 32])` | Settlement instance ID (public) |
| 2 | `write(&[u8; 32])` | BlockID domain of the source profile (public) |
| 3 | `write_vec` | `abi.encode(BatchManifest)` |
| 4 | `write_vec` | All blobs, 131072 bytes each, in Manifest order |

Committed: `abi.encode(DaPublicValues)` — network, settlement instance, settlement
profile, source protocol profile, codec version, BlockID domain, BatchID, start
and end heights, parent and last BlockIDs, replay commitment and openings
digest. The aggregation guest ([`guest/aggregation`](../aggregation/)) checks them
against the range proofs and the adjacent Batches. The BlockID domain needs no
separate check: the Manifest fixes `parentBlockId` and `lastBlockId`, and another
domain derives other BlockIDs, so the chain would not end at `lastBlockId`.

## Build and run

Needs the `zkm` Rust toolchain and clang (for `blst`, a C dependency of
`metis-protocol`):

```sh
guest/build.sh da
cargo run --release -p metis-host --bin execute-da -- \
    guest/da/target/mipsel-zkm-zkvm-elf/release/metis-da-program
```

`execute-da` runs the Metis `spec/testvectors/da/segment` vector (one record, one
Zstd Segment, one blob) and checks the committed bytes against
`metis_da::verify`. Native tests: `cargo test -p metis-da`.

Patches in this workspace (`Cargo.toml`):

- `ethereum_hashing` ([`../patches/ethereum_hashing`](../patches/ethereum_hashing)):
  upstream needs `ring` on every CPU but x86_64, and `ring` does not build for
  the zkVM. The patch has the same API and always uses `sha2`.
- Ziren precompile patches. `sha2` (0.10.9) and `k256` (0.13.4) apply. `bn`
  and `p256` are not in the dependency graph. The `alloy-primitives` 1.4.1
  patch cannot apply: `metis-protocol` needs `alloy-eips` 2, which needs
  `alloy-primitives` 1.6 or later (1.7.3 is locked); keccak goes through the
  `native-keccak` hook instead.

## Cost

Metis `spec/testvectors/da/segment` (one blob, one small record), in the Ziren
executor:

| | Cycles |
| --- | --- |
| Metis `bind_replay` unchanged, software keccak and ark-ff | 130.8M |
| This guest | 5.17M |

Breakdown of the 5.17M: blob binding 3.80M per blob (transcript, challenge,
4096-point barycentric evaluation), roots of unity 0.59M once per Batch,
`keccak256(blob)` 0.11M. Rough projection for a full 132-blob Batch: about 0.5G
cycles for the blobs.

What makes the difference:

- Blob evaluation is reimplemented in [`crates/metis-da`](../../crates/metis-da/src/fr.rs):
  multiplication runs on the `uint256_mulmod` precompile (the BLS12-381 scalar
  field is 255 bits); blob elements, whose high byte is zero, are used without
  reduction; roots of unity are computed once per Batch; zero values (padding)
  are skipped. `tests/equivalence.rs` checks the result equals Metis
  `Position::bind` and `bind_replay` byte for byte.
- `alloy_primitives::keccak256` runs on the keccak sponge precompile
  (`native-keccak` feature, `native_keccak256` in `src/main.rs`).

Not yet accelerated: the record accumulator (Metis `ReplayAccumulator`) hashes
each record with the streaming `Keccak256`, which stays in software. It costs
about 29M cycles per 128 KiB, so for a Batch with megabytes of raw records it
becomes the largest cost.
