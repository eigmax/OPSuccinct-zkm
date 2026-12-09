# Metis DA guest

One Ziren proof per Metis Batch, independent of how the Batch is split into
range proofs. It proves that the Batch's blobs
are the blobs its Manifest's versioned hashes commit to, and that they decode to
exactly the ReplayRecords the Manifest commits to.

| Part | Where |
| --- | --- |
| Checks and public values | [`crates/da`](../../crates/da/src/lib.rs), on Metis [`metis-da-blob`](https://github.com/metisl2/metis/tree/157a98c4243431f350adee215e8da4361754029c/crates/da-blob) `BatchManifest::bind_replay` |
| Guest entrypoint | [`src/main.rs`](src/main.rs) |
| Execution in the Ziren executor | [`host`](../../host/bin/execute_da.rs) `execute-da` |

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
- Per blob: the KZG commitment is the one its versioned hash commits to
  (`0x01 ‖ sha256(commitment)[1..]`; the point must be on the curve and in the
  subgroup), and the KZG proof opens it to `y` at `z`. All openings of the
  Batch are checked with one batched pairing check (`kzg-rs`
  `verify_kzg_proof_batch`, Ethereum trusted setup). Since `z` depends on the
  whole blob, a proof for other data fails.
- The BatchStream splits into Segments that each decode exactly (NONE or Zstd,
  no dictionary, bounded window), within the 4 MiB Segment and 16 MiB Batch
  limits, with exact record counts and no trailing bytes.
- Each record is canonical SSZ, at heights `startHeight..=endHeight` in order,
  of the Manifest's network and source profile, with one execution profile, the
  child of the previous BlockID starting at `parentBlockId`; the last BlockID is
  `lastBlockId` and the accumulator equals `replayCommitment`.

`L1Settlement.acceptRange` does not open blobs. The BatchID commits to every
versioned hash, and the contract checks that those hashes are exactly the blobs
`publishDA` registered (Metis
[`feat/multi-batch-settlement`](https://github.com/felicityin/metis/tree/feat/multi-batch-settlement)).

## Input and output

Read in this order (`ZKMStdin`):

| # | Call | Value |
| --- | --- | --- |
| 1 | `write(&[u8; 32])` | Settlement instance ID (public) |
| 2 | `write(&[u8; 32])` | BlockID domain of the source profile (public) |
| 3 | `write_vec` | `abi.encode(BatchManifest)` |
| 4 | `write_vec` | All blobs, 131072 bytes each, in Manifest order |
| 5 | `write_vec` | Per blob, its 48-byte KZG commitment and the 48-byte proof at its `z` |

Committed: `abi.encode(DaPublicValues)` — network, settlement instance, settlement
profile, source protocol profile, codec version, BlockID domain, BatchID, start
and end heights, parent and last BlockIDs, and replay commitment. The aggregation guest ([`guest/aggregation`](../aggregation/)) checks them
against the range proofs and the adjacent Batches. The BlockID domain needs no
separate check: the Manifest fixes `parentBlockId` and `lastBlockId`, and another
domain derives other BlockIDs, so the chain would not end at `lastBlockId`.

## Build and run

Needs the `zkm` Rust toolchain and clang (for `blst`, a C dependency of
`metis-protocol`):

```sh
guest/build.sh da
cargo run --release -p metis-host --bin execute-da -- \
    guest/da/target/mipsel-zkm-zkvm-elf/release/metis-da-program [archive]
```

`execute-da` checks the committed bytes against `metis_da::verify`. Without an
archive it runs the Metis `spec/testvectors/da/segment` vector (one record, one
Zstd Segment, one blob), with KZG proofs from `c-kzg`. With Metis
`spec/testvectors/settlement-capacity/history.tar.gz` it runs that archive's
Batch (39 heights, 133 blobs, the 16 MiB maximum) with the commitments and
proofs Metis's Go publisher computed. Native tests: `cargo test -p metis-da`;
they also reject a changed commitment or proof, and proofs made for another
settlement instance.

Patches in this workspace (`Cargo.toml`):

- `ethereum_hashing` ([`../patches/ethereum_hashing`](../patches/ethereum_hashing)):
  upstream needs `ring` on every CPU but x86_64, and `ring` does not build for
  the zkVM. The patch has the same API and always uses `sha2`.
- KZG verification uses Ziren's patched `kzg-rs` (0.2.7) and `bls12_381`
  (0.8.0), which run on the BLS12-381 precompiles. They pull `zkm-lib` from
  Ziren's default branch, beside this workspace's pin; it only wraps syscalls.
- Ziren precompile patches. `sha2` (0.10.9) and `k256` (0.13.4) apply. `bn`
  and `p256` are not in the dependency graph. The `alloy-primitives` 1.4.1
  patch cannot apply: `metis-protocol` needs `alloy-eips` 2, which needs
  `alloy-primitives` 1.6 or later (1.7.3 is locked); keccak goes through the
  `native-keccak` hook instead.

## Cost

In the Ziren executor:

| Batch | Blobs | Cycles | Blob checks | KZG batch check | Decode and replay |
| --- | --- | --- | --- | --- | --- |
| Metis `spec/testvectors/da/segment` | 1 | 22.7M | 4.6M | 17.9M | 0.2M |
| Metis `settlement-capacity` | 133 | 1.22B | 468M | 307M | 444M |

Blob checks are the challenge, the 4096-point evaluation, `keccak256(blob)`,
the versioned hash and point decompression, about 3.5M cycles per blob. The KZG
check is about 18M cycles per Batch (two pairings) plus about 2.2M per blob
(the multi-scalar multiplications). Before the KZG check moved into the guest,
the one-blob vector cost 5.17M cycles; unchanged Metis `bind_replay` with
software keccak and ark-ff costs 130.8M on it.

What makes the difference:

- Blob evaluation is reimplemented in [`crates/da`](../../crates/da/src/fr.rs):
  multiplication runs on the `uint256_mulmod` precompile (the BLS12-381 scalar
  field is 255 bits); blob elements, whose high byte is zero, are used without
  reduction; roots of unity are computed once per Batch; zero values (padding)
  are skipped. `tests/equivalence.rs` checks the result equals Metis
  `Position::bind` and `bind_replay` byte for byte.
- `alloy_primitives::keccak256` runs on the keccak sponge precompile
  (`native-keccak` feature, `native_keccak256` in `src/main.rs`).

- The replay commitment is reimplemented in
  [`crates/da`](../../crates/da/src/replay.rs): each record is hashed with one
  `keccak256` call, on the precompile. Metis `ReplayAccumulator` uses the
  streaming `Keccak256`, which stays in software at about 29M cycles per
  128 KiB; with it the maximum Batch cost 4.91B cycles, 4.14B of them for
  decoding and replay. `tests/equivalence.rs` checks the digests equal Metis's.

Of the 444M for decoding and replay of the maximum Batch, 376M is the check
that each record is canonical SSZ (it is encoded again and compared), 32M the
record hashes, 18M SSZ decoding and 17M segment decoding.
