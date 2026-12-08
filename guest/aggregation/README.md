# Metis aggregation guest

One Ziren proof per settlement (`docs/zkop/zk-metis-v5.md` §7.4). It verifies
the DA proofs of m >= 1 contiguous Batches and the range proofs covering them,
checks that they join up and that every Batch is registered and published in
the settlement's storage, and commits the `SettlementProofValues` that Metis
`L1Settlement.acceptRange` verifies.

> **Not production-ready.**
>
> - The History Facts encoding and digest are drafts: Metis defines the
>   checkpoint ID (`HistoryRegistry.sol`) but no canonical facts encoding.
> - From Gloas on, that a source's Beacon block builds on its execution block
>   is checked by the range guest, not here (see [L1 history](#l1-history)).
> - It reads no Beacon state and follows the execution chain instead, so it
>   does not open each fact in the checkpoint's Beacon state. This way the
>   prover never reads Beacon state: the standard Beacon API has no endpoint
>   for a branch into an arbitrary historical state, so opening the facts
>   there would take a node that keeps historical states, downloading whole
>   states from it and building the branches. See
>   [Why the execution chain](../../docs/l1-anchor.md#why-the-execution-chain).

| Part | Where |
| --- | --- |
| Checks, input and public values | [`crates/aggregation`](../../crates/aggregation/src/lib.rs) |
| L1 history authentication | [`crates/aggregation/src/history.rs`](../../crates/aggregation/src/history.rs) |
| Batch registrations and publications | [`crates/aggregation/src/publication.rs`](../../crates/aggregation/src/publication.rs) |
| History witness from node responses | [`crates/aggregation/src/witness.rs`](../../crates/aggregation/src/witness.rs) (feature `witness`) |
| Guest entrypoint | [`src/main.rs`](src/main.rs) |
| Execution in the Ziren executor | [`host`](../../host/bin/execute_aggregation.rs) `execute-aggregation` |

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
6. **L1 history.** Each range proof's facts list is strictly ascending and
   matches its `historyFactsDigest`, and all range proofs commit the same
   `gloasSlot`. The lists are merged into one sorted set, and every fact of it
   is authenticated under one finalized checkpoint (below).

## L1 history

The whole path, from the replay to the contract, is in
[L1 anchor authentication](../../docs/l1-anchor.md).

A fact is `slot ‖ Beacon block root ‖ execution block hash` (72 bytes, the slot
big-endian; the fields of Metis `metis-da range-input` facts). It names an L1
source the replay used: a finalized Beacon block and the execution block Metis
pairs with it. Before Gloas that is the block's own payload. From Gloas
(EIP-7732) on the Beacon block carries a builder's bid, and the source's
execution block is the parent of the bid's block: the last payload executed
before it. The range guest emits one fact per source.

The checkpoint is a finalized Beacon block that `HistoryRegistry` registered
from EIP-4788. The guest authenticates the facts from it along the execution
chain:

1. It recomputes the checkpoint ID,
   `keccak256(abi.encode(keccak256("METIS_HISTORY_CHECKPOINT_V1"), network, instance, epoch, slot, blockRoot, stateRoot, historyProfile))`,
   from the checkpoint block's header and commits it. `L1Settlement` accepts
   only a registered ID, which binds every field of the preimage.
2. An SSZ branch from the header's `body_root` gives the **checkpoint L1 block
   hash**: the hash of the block's own execution payload (generalized index
   812) before Gloas, of the parent of its bid's block (2856) from Gloas on.
   The fork is told by the
   checkpoint's slot against `gloasSlot`, the first Gloas slot the range guest
   derives from the rollup configuration's authority.
3. RLP execution headers hash-link the checkpoint L1 block down to the oldest
   fact's execution block. Every fact's execution hash must be one of them, in slot order, and
   no header may be left below the oldest fact.
4. Before Gloas, a fact's Beacon header must hash to its Beacon root and hold
   its slot, and that block must be the one that carried the execution block:
   - its root is the `parentBeaconBlockRoot` (EIP-4788) of the header above
     the execution block, or the checkpoint's own block root for the
     checkpoint L1 block. At the fork, Gloas blocks whose payloads are not in
     the chain can lie in between; their Beacon headers then link down to it
     by `parent_root`;
   - its `parent_root` is the `parentBeaconBlockRoot` of the execution block
     itself.

5. From Gloas on, a fact's Beacon root and slot must be those of an ancestor
   of the checkpoint block: Beacon headers hash-link the checkpoint block down
   to the oldest such fact by `parent_root`.

Two facts of one slot are rejected. No Beacon state is needed: the witness is
the checkpoint block's header and execution branch, the execution headers, one
Beacon header per fact before Gloas, the Beacon headers of that gap, and the
Beacon headers below the checkpoint down to the oldest fact from Gloas on.

### A fact from Gloas on

A Gloas Beacon block carries a bid, and its source's execution block is the
one the block builds on. No execution header names that Beacon block, so step
4 cannot be done. Step 5 shows that the Beacon block is finalized, and step 3
that the execution block is. That the first builds on the second is checked
by the range guest: a source's Beacon header must prove the execution hash in
its body (Metis `l1::external`).

Cost in the Ziren executor: about 12,000 cycles per execution header of real
size (about 620 bytes), so about 5 million for 400 L1 blocks below the
checkpoint and 90 million for a day of them (7,500). From Gloas on, about
9,600 more per Beacon header, one per slot: 10 million and 163 million.

## Registrations and publications

`L1Settlement.acceptRange` takes no Manifest. That every Batch is registered
and its blobs are covered once by recorded publications is checked here, in
the settlement's storage as of the checkpoint L1 block:

1. The checkpoint's execution header is the first of the history witness,
   authenticated in step 6. Its `stateRoot` is the L1 state root.
2. The settlement's account is proven under that root (`keccak256(address)`),
   which gives its storage root. The address is committed as `settlement`;
   the contract supplies its own.
3. Per Batch, the Manifest must hash to the BatchID of the DA proof, and
   `batchBlobCount[BatchID]` must hold its number of blob hashes:
   slot `keccak256(BatchID ‖ 10)`.
4. The blob hashes are split by the publication lengths, which must be
   nonzero, adjacent and end at the last blob. For each slice,
   `publications[PublicationID]` must be set: slot
   `keccak256(PublicationID ‖ 11)`, with `PublicationID =
   keccak256(abi.encode(keccak256("METIS_PUBLICATION_V1"), instance, BatchID, offset, hashes))`.

`publishDA` never clears either mapping, so what holds in the checkpoint
block's state holds when the proof is submitted. The slots 10 and 11 are
those of `L1Settlement` (`BATCH_BLOB_COUNT_SLOT`, `PUBLICATIONS_SLOT`). If an
upgrade moves the mappings, this program needs the new slots, which changes
its key.

The checkpoint must not be older than the last publication: before Gloas its
block's own state is proven, from Gloas on the state of the block below it.

Cost in the Ziren executor: about 12,000 cycles per trie node, 70,000 to
75,000 for a storage proof of 6 nodes. A Batch of 133 blobs published 6 at a
time adds about 1.8 million cycles, and a settlement of 16 such Batches costs
under 40 million in all. Tested on synthetic tries and on `eth_getProof`
responses of anvil; not on proofs of geth or reth.

## Output

`abi.encode` of Metis `SettlementProofValues` (`SettlementRange.sol`; `SettlementPublicValues` here):

| Field | Value |
| --- | --- |
| `network`, `instance`, `profile` | Shared by all sub-proofs |
| `settlement` | Address whose storage registers and publishes the Batches, after `instance` |
| `batch`, `replay` | Fold over the Batches of their BatchIDs and replay commitments: `d_1 = x_1`, `d_j = keccak256(abi.encode(keccak256(tag), d_{j-1}, x_j))`; for one Batch, its own values |
| `historyCheckpointID` | ID of the checkpoint the facts were authenticated under |
| `rollupConfigHash` | Shared by the range proofs |
| `rangeVkeyCommitment`, `daVkeyCommitment` | The two key digests, eight words big-endian |
| `parent`, `post` | First range proof's parent, last one's post-state |

The fold tags are `METIS_BATCHES_V1` and `METIS_REPLAYS_V1`, as in Metis
[`feat/multi-batch-settlement`](https://github.com/felicityin/metis/tree/feat/multi-batch-settlement).
The contract takes `batch` and `replay` from the prover's claim and builds
the same bytes.

The range proofs come from the [range guest](../range/), whose public values
are `RangePublicValues`: network, instance, profile, BatchID, rollup config
hash, start and end heights, accumulator before and after, History Facts
digest, first Gloas slot, parent and post anchors. This is Metis
`StateProofOutput` with its bindings.

## Input

`write(&AggregationInput)`: both program key digests, the DA public values in
Batch order, the range public values in height order, one facts list per range
proof, the history witness (`HistoryWitness`), the settlement's address and
the publication witness (`PublicationWitness`): the account and its proof,
and per Batch the Manifest and the storage proofs of its blob count and
publications. Then one `write_proof` per sub-proof, in the order
the guest verifies them: every DA proof, then every range proof.

## Build and run

```sh
guest/build.sh aggregation
cargo run --release -p metis-host --bin execute-aggregation -- \
    guest/aggregation/target/mipsel-zkm-zkvm-elf/release/metis-aggregation-program 2 4
```

`execute-aggregation <elf> <batches> <ranges per Batch> [L1 blocks] [first
Gloas slot] [blobs per Batch] [blobs per transaction] [other slots] [other
accounts]` builds a consistent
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

16 is the prover's default for the most Batches per settlement
(`MAX_SETTLEMENT_BATCHES`); the contract sets no cap.

Each sub-proof costs about 0.18M cycles (10 x 4 split):

- 0.16M in `verify_zkm_proof`, which folds the proof into the deferred proofs
  digest with Poseidon2 in software. This is the cost of Ziren recursion
  itself.
- 15k reading it from the bincode input.
- About 12k for the SHA-256 of its public values, decoding and the checks.
