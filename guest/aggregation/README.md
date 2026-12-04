# Metis aggregation guest

One Ziren proof per settlement (`docs/zkop/zk-metis-v5.md` §7.4). It verifies
the DA proofs of m >= 1 contiguous Batches and the range proofs covering them,
checks that they join up, and commits the `SettlementPublicValues` that
[`MetisZkmProofVerifier`](../../contracts/metis-proof-verifier/) and Metis
`L1Settlement.acceptRange` check.

> **Not production-ready.** The History Facts the range proofs consumed are
> checked against their digests and merged, but not yet authenticated under the
> finalized checkpoint: `historyCheckpointID` is taken from the input
> (`authenticate_history` in `crates/metis-aggregation`). Metis has not defined
> the facts' encoding, their digest or the checkpointID derivation (v5 §10
> item 6).

| Part | Where |
| --- | --- |
| Checks, input and public values | [`crates/metis-aggregation`](../../crates/metis-aggregation/src/lib.rs) |
| Guest entrypoint | [`src/main.rs`](src/main.rs) |
| Execution in the Ziren executor | [`crates/metis-host`](../../crates/metis-host/src/bin/execute-aggregation.rs) `execute-aggregation` |

## What it checks

1. **Sub-proofs.** Every DA proof under `da_vkey` and every range proof under
   `range_vkey`, each with the SHA-256 of its exact public values bytes, which
   must be the canonical ABI encoding.
2. **One context.** The same network, settlement instance and settlement
   profile in every DA and range proof; one rollup config hash across the
   range proofs.
3. **Consecutive Batches.** Each Batch starts at the previous end + 1, and its
   `parentBlockId` is the previous `lastBlockId`.
4. **Each Batch fully covered.** Its range proofs carry its BatchID. The
   first starts at `startHeight` with the accumulator A0 =
   `keccak256(keccak256("METIS_REPLAY_INIT_V1") ‖ network ‖ start ‖ end ‖ parentBlockId)`
   and a parent whose BlockID is `parentBlockId`. Each next one starts one
   height and one accumulator value after the previous one. The last one ends
   at `endHeight` with the accumulator equal to `replayCommitment` and a
   post-state whose BlockID is `lastBlockId`. No range proof is left over.

   The DA guest accumulates the records it decoded from the blobs and the
   range guest those it replayed. Both chains start at A0 and end at
   `replayCommitment`, so the records are the same unless keccak256 collides.
5. **Continuous state.** Each range proof's post-state equals the next one's
   parent state in every field, across Batch boundaries too.
6. **L1 history (placeholder).** Each range proof's facts list is strictly
   ascending and matches its `historyFactsDigest`. The lists are merged into one
   sorted set, which is not yet authenticated.

## Output

`abi.encode(SettlementPublicValues)`, as in `SettlementTypes.sol`:

| Field | Value |
| --- | --- |
| `network`, `instance`, `profile` | Shared by all sub-proofs |
| `batch`, `replay` | Fold over the Batches of their BatchIDs and replay commitments: `d_1 = x_1`, `d_j = keccak256(abi.encode(keccak256(tag), d_{j-1}, x_j))`; for one Batch, its own values |
| `historyCheckpointID` | From the input (placeholder) |
| `rollupConfigHash` | Shared by the range proofs |
| `rangeVkeyCommitment`, `daVkeyCommitment` | The two key digests, eight words big-endian |
| `parent`, `post` | First range proof's parent, last one's post-state |

The fold tags are `METIS_BATCHES_V1` and `METIS_REPLAYS_V1`, as in Metis
[`feat/multi-batch-settlement`](https://github.com/felicityin/metis/tree/feat/multi-batch-settlement).
The contract recomputes the same folds from the Manifests.

The range proofs come from the [range guest](../range/), whose public values
are `RangePublicValues`: network, instance, profile, BatchID, rollup config
hash, start and end heights, accumulator before and after, History Facts
digest, parent and post anchors. This is Metis `StateProofOutput`
(`proof.md` §9.1) with the bindings that section requires.

## Input

`write(&AggregationInput)`: both program key digests, the DA public values in
Batch order, the range public values in height order, one facts list per range
proof, and the checkpoint ID. Then one `write_proof` per sub-proof, in the order
the guest verifies them: every DA proof, then every range proof.

## Build and run

```sh
guest/build.sh aggregation
cargo run --release -p metis-host --bin execute-aggregation -- \
    guest/aggregation/target/mipsel-zkm-zkvm-elf/release/metis-aggregation-program 2 4
```

`execute-aggregation <elf> <batches> <ranges per Batch>` builds a consistent
synthetic settlement of 30-height Batches and checks the committed bytes
against `metis_aggregation::aggregate`. Sub-proofs are not verified: deferred
proof verification is off. Native tests: `cargo test -p metis-aggregation`.

## Cost

In the Ziren executor, without recursive verification:

| Batches x range proofs per Batch | Sub-proofs | Cycles |
| --- | --- | --- |
| 1 x 1 | 2 | 0.37M |
| 2 x 4 | 10 | 1.85M |
| 10 x 4 | 50 | 9.25M |
| 16 x 4 | 80 | 14.8M |
| 16 x 11 | 192 | 35.9M |

16 is the most Batches one Metis settlement accepts (`MAX_SETTLEMENT_BATCHES`).

Each sub-proof costs about 0.18M cycles (10 x 4 split):

- 0.16M in `verify_zkm_proof`, which folds the proof into the deferred proofs
  digest with Poseidon2 in software. This is the cost of Ziren recursion
  itself.
- 15k reading it from the bincode input.
- About 12k for the SHA-256 of its public values, decoding and the checks.
