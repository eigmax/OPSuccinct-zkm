# How a settlement proof authenticates L1 anchors

Every Metis block names one finalized Ethereum block as its L1 source, the
**L1 anchor**. The DA price a block charges and the L1 state root that L2
contracts read both come from it. A settlement proof must therefore show that
each anchor it used is real, finalized Ethereum history.

A settlement proof does it in two parts, and runs no light client:

| | Where | What it shows |
| --- | --- | --- |
| Fields | Range guest, inside the Metis replay | The anchor's number, state root, time and fees are those of its execution header, and its finalized Beacon header proves that header's hash |
| Finality | Aggregation guest | The anchor's execution block is an ancestor of the one a registered checkpoint proves, and its Beacon block an ancestor of the checkpoint block |

The trust root is the checkpoint: a finalized Beacon block that
`HistoryRegistry` registered on L1 from EIP-4788. A range proof alone does not
show that its anchors are finalized. It is sound only inside a settlement
proof, where the aggregation guest authenticates every anchor it committed.

The first part is Metis code, run with `Finality::External`
([Without the light client](#without-the-light-client)). The second is this
repository's, and most of this page describes it. Code:
[`crates/aggregation/src/history.rs`](../crates/aggregation/src/history.rs).

The finality part reads no Beacon state. It follows the execution chain
instead. [Why the execution chain](#why-the-execution-chain) gives the
reasons and [Limits](#limits) what it costs.

## Why the execution chain

A checkpoint is a finalized Beacon block. An older anchor can be authenticated
under it in two ways:

| | In the Beacon state | Along the execution chain (this repository) |
| --- | --- | --- |
| How | Open the anchor's block root in the checkpoint state's `block_roots`, or in `historical_summaries` for one older than about 27 hours, then open the execution hash in that block | Open one execution hash in the checkpoint block, then follow `parentHash` down to the anchor |
| Prover needs | Merkle proofs into the Beacon state of the checkpoint, and for an old anchor into the state or blocks of its period | Block headers only |
| Proof work | Two short branches per anchor | One execution header per L1 block down to the oldest anchor, and from Gloas on one Beacon header per slot |

The execution chain was chosen so that the prover never reads Beacon state.

A proof in the Beacon state needs Merkle branches into the state of the
checkpoint, and for an old anchor into the state or blocks of its period.
Ordinary Beacon nodes keep recent states and prune the rest, and the Beacon
API has no standard endpoint for a branch into an arbitrary state. The prover
would need a node that keeps or rebuilds historical states, download whole
states from it and build the branches itself.

Along the execution chain the witness is block headers only: one light-client
header for the checkpoint, execution headers by number, and Beacon headers by
root. A Beacon node is still queried, but for headers, which any node serving
the light-client API has. This also holds however long after its Batches a
settlement is proven, and under whatever checkpoint is registered by then.

The price is the proof work, which grows with the distance from the checkpoint
to the oldest anchor (see [Witness and cost](#witness-and-cost)).

## An anchor

An anchor (`metis_protocol::l1::Anchor`) holds:

| Field | Of |
| --- | --- |
| Beacon block root, slot, fork version | The finalized Beacon block |
| Execution block hash, number, state root, time | The execution block Metis pairs with it |
| Base fee, blob fee | Derived from that execution header |

Before Gloas the execution block is the Beacon block's own payload. From Gloas
(EIP-7732) on a Beacon block carries a builder's bid, and Metis pairs the
Beacon block with the parent of the bid's block: the last payload executed
before it. Several Gloas Beacon blocks can then share one execution block.

Each Metis block either inherits the previous anchor or switches to a later
one. A switch names a candidate with evidence. The candidate becomes the
published anchor when a NORMAL block succeeds.

## From the replay to the contract

```text
range guest        replays heights; checks each new anchor against its execution header
                   -> Facts: one per anchor used, and gloasSlot
aggregation guest  merges the Facts of all range proofs
                   authenticates each under one checkpoint
                   -> historyCheckpointID
L1Settlement       requires HistoryRegistry.registered(historyCheckpointID)
```

### Facts

The range guest emits one **History Fact** per anchor its replay used: the
anchor published at the start of the range, and every candidate a height
supplied evidence for, whether or not it was published later. A range that only
inherits still emits its starting anchor, since it priced DA with it.

A fact is 72 bytes, `slot ‖ Beacon block root ‖ execution block hash`, the
slot big-endian. Sorted facts therefore order by slot. The range proof commits
the digest of its sorted list (`historyFactsDigest`). The aggregation guest
checks each list against its digest, merges the lists and removes duplicates.

The fields are those of Metis `metis-da range-input` facts. The encoding and
the digest are defined by these programs: only the range and aggregation
programs read them, and the digest is not an L1 public value.

The range guest also commits `gloasSlot`, the first Gloas slot of L1: the
authority's `gloasEpoch` times the preset's slots per epoch, or the largest
`uint64` if Gloas is not scheduled. The aggregation guest needs it to tell the
forks apart and requires every range proof to commit the same value.

### Checkpoint

`HistoryRegistry.registerFinalizedCheckpoint` takes a Beacon root from the
EIP-4788 contract and an SSZ branch to the finalized checkpoint in that
block's state, and registers

```text
id = keccak256(abi.encode(keccak256("METIS_HISTORY_CHECKPOINT_V1"),
                          network, instance, epoch, slot, blockRoot, stateRoot, historyProfile))
```

Anyone can register, and a registration is permanent. The guest does not know
which IDs are registered. It recomputes the ID from the witness and commits
it. `L1Settlement.acceptRange` rejects an unregistered ID, so a proof is
accepted only if every field of the preimage is the registered one, including
`blockRoot`, which the guest computes from the Beacon header it used.

## What the aggregation guest checks

The witness (`HistoryWitness`), none of it trusted:

- the registry's network, instance and profile, and the checkpoint's epoch;
- the checkpoint block's Beacon header;
- the checkpoint L1 block hash, with its SSZ branch to the header's
  `body_root`;
- RLP execution headers from the checkpoint L1 block down to the oldest fact's
  execution block;
- the Beacon header of every fact before Gloas;
- at the fork, the Beacon headers of Gloas blocks above the last block before
  Gloas (step 5);
- the Beacon headers from the checkpoint block's parent down to the oldest
  fact from Gloas on (step 6).

The **checkpoint L1 block** is the execution block the checkpoint block
proves: its own payload before Gloas, the parent of its bid's block from Gloas
on.

The checks:

1. **Checkpoint ID.** Hash the Beacon header to `blockRoot` and compute the ID
   above.
2. **Checkpoint L1 block hash.** Its branch must end at `body_root`, at
   generalized index 812 if the checkpoint's slot is before `gloasSlot`, at
   2856 otherwise. The branch must be exactly as deep as the index. Index 812
   is `execution_payload.block_hash`. Index 2856 is the bid's
   `parent_block_hash`.
3. **Execution chain.** The first header must hash to the checkpoint L1 block
   hash, and each next one to the previous one's `parentHash`.
4. **Each fact's execution block.** Its hash must be one of the chain's.
   Facts are matched newest first while walking down the chain, so a later
   slot can never have an earlier execution block. No header may be left below
   the oldest fact.
5. **Each fact's Beacon block, before Gloas.** The fact's Beacon header must
   hash to its Beacon root and hold its slot. Two more checks show that this
   block is the one that carried the execution block:
   - **It is in the checkpoint's history.** Every execution header holds a
     `parentBeaconBlockRoot` (EIP-4788): the root of the Beacon block before
     the one that committed it. For execution block `n`, the header of `n + 1`
     therefore names the Beacon block that carried `n`, and the fact's Beacon
     root must be that root. For the checkpoint L1 block itself, it must be
     the checkpoint's `blockRoot` (Fulu checkpoint) or the checkpoint block's
     `parent_root` (Gloas checkpoint).
   - **It is the block of that payload.** Its `parent_root` must be the
     `parentBeaconBlockRoot` of execution block `n` itself. A chain has one
     Beacon block with a given parent, so this is the block that carried `n`.

   At the fork the first check needs help. If the first Gloas slots have no
   payload in the chain, the header of `n + 1` names a Gloas Beacon block
   above the last block before Gloas. The witness then holds the Beacon
   headers in between, newest first: each must hash to the root named so far
   and gives its `parent_root` as the next, until the fact's Beacon root is
   reached. The second check keeps this from reaching any older block.

6. **Each fact's Beacon block, from Gloas on.** Beacon headers must
   hash-link from the checkpoint block's `parent_root` down to the oldest such
   fact, each a Gloas block. The fact's Beacon root and slot must be those of
   the checkpoint block or of one of these headers, in order. No header may
   be left below the oldest fact.

Two facts of one slot are rejected.

## What this proves

For every anchor, before or after Gloas:

- **Its execution block is finalized.** It is a block of the chain that ends
  at the checkpoint L1 block. That block is in a finalized Beacon block that
  L1 itself vouched for, so every ancestor of it is finalized.
- **Its Beacon block is finalized.** It is the checkpoint block or an ancestor
  of it, with the anchor's slot.
- **The two belong together.** Before Gloas the Beacon block is the one that
  carried the execution block (step 5). From Gloas on it is a block that
  builds on it (see below).

The execution block hash commits to the whole execution header. The replay
checks the anchor's number, state root, time and fees against that header, so
everything an anchor gives the L2 state is authenticated:

- the L1Origin projection written into the execution state holds the
  execution number, time, hash and state root, the L1 Genesis hash and the
  authentication version;
- the DA price comes from the base fee and blob fee.

The slot and Beacon root give the anchor its identity in the CL state
(`Anchor::value_root`) and order successive anchors. With both finalized, a
settled state cannot hold an anchor that a node's light client would reject
as not finalized.

### From Gloas on

A Gloas anchor's execution block is not the payload of its Beacon block but
the one the block builds on, and several Beacon blocks can build on the same
one when payloads are withheld. No execution header names the Beacon block of
a Gloas anchor, so step 5 cannot be done for it.

Step 6 takes its place for finality: the Beacon block is reached from the
checkpoint block along Beacon headers. That costs one Beacon header per slot
down to the oldest Gloas anchor, where a Fulu anchor costs one header in all.

The pairing is not checked by the aggregation guest. The range guest checks
it: the anchor's Beacon header must prove the execution hash in its body, as
the parent of its bid's block. The header that hashes to the authenticated
Beacon root is unique, so the two checks are about the same block.

## Limits

- **The checkpoint must cover the anchors.** Its executed block must be at or
  above every fact's. The prover waits for a later registered checkpoint
  while the newest fact's slot is above the latest one's.
- **Withheld payloads are tested on made-up data only.** The Gloas test
  vector has a payload in every slot. The rule that a payload's
  `parentBeaconBlockRoot` is the parent of the Beacon block that committed it
  holds for all 160 execution headers of that vector, before and after the
  fork, but has not been seen with a withheld payload.
- **The chains grow with the backlog.** The execution headers run from the
  checkpoint down to the oldest anchor of the settlement, and the Beacon
  headers down to the oldest Gloas one.

## Without the light client

A Metis node authenticates an anchor with a light client
(`metis_protocol::l1::authenticate`): sync-committee signatures from a trusted
checkpoint in the authority, a finality branch, and hash paths from the
previous anchor. In the Ziren executor that is about 4.24 billion cycles per
anchor, nearly all of a range proof.

The range guest does not run it. It calls the Metis replay with
`Finality::External`, which keeps two checks of an anchor's evidence:

- the finalized Beacon header's body proves the execution header's hash;
- the anchor's number, state root, time and fees are those of that execution
  header, and its time fits the slot.

The second one matters: nothing else binds the fees and the L1 state root to
the execution block the aggregation guest authenticates.

It drops the signatures, the trusted checkpoint and the hash paths from the
previous anchor. A new anchor must still have a later slot and a higher
execution number than the published one. That every anchor is finalized, and
that they lie on one chain, is what the aggregation guest shows.

The evidence a range needs shrinks with it: the finalized light-client header
and the execution header (`metis_range::bare_evidence`). No bootstrap,
committee update or signature is read.

On Metis `source-history`, in the Ziren executor:

| Range | With the light client | Without |
| --- | --- | --- |
| 1..=5 from Genesis | 13.5B cycles | 0.74B |
| 4..=5 resumed after 3 | 4.41B | 0.17B |

`Finality` is not in Metis yet (see the [range guest](../guest/range/)).

## The checkpoint block's state

The checkpoint's execution header, the first of the chain above, also gives
the L1 state root. The aggregation guest uses it once more: it proves there
that every Batch of the settlement is registered and published in
`L1Settlement`'s storage, so `acceptRange` needs no Manifest. See
[Registrations and publications](../guest/aggregation/README.md#registrations-and-publications).
For this the checkpoint must not be older than the last publication either.

## Witness and cost

The prover service builds the witness
([`prover/src/history.rs`](../prover/src/history.rs)):

| Part | From |
| --- | --- |
| Registry network, instance, profile | `HistoryRegistry` on L1 |
| Checkpoint epoch and slot | The indexed `CheckpointRegistered` event |
| Checkpoint Beacon header, checkpoint L1 block hash and its branch | Beacon API `/eth/v1/beacon/headers/{slot}`, then `/eth/v1/beacon/light_client/bootstrap/{root}` |
| Execution headers | L1 RPC `eth_getBlockByHash`, `eth_getBlockByNumber` |
| Beacon header of a fact before Gloas, of the blocks above it at the fork, and of every block from the checkpoint down to the oldest fact from Gloas on | Beacon API `/eth/v1/beacon/headers/{root}` |

A Fulu light-client header holds the execution payload header and a branch
from the payload to the body. The host extends it with the siblings inside the
payload header. A Gloas one holds the checkpoint L1 block hash and the whole
branch.

No Beacon state and no archive Beacon node are needed. This path has not been
run against a live Beacon node yet.

In the Ziren executor the authentication costs about 12,000 cycles per
execution header of real size (about 620 bytes): about 5 million for 400 L1
blocks below the checkpoint, about 90 million for a day of them (7,500).
From Gloas on a Beacon header per slot adds about 9,600 cycles: about 10
million and 163 million for the same distances.

## Tests

| Test | Data | Shows |
| --- | --- | --- |
| `facts_authenticate_under_a_checkpoint` (`crates/range`) | Metis `source-history`: Fulu anchors at slots 64, 96 and 128, 65 execution headers | The facts of a real replay authenticate; a changed fact, header chain or branch does not |
| `gloas_facts_authenticate` (`crates/range`) | Metis `gloas-history`: Gloas from slot 192, anchors at slots 64, 192 and 224, 160 execution headers | The Gloas checkpoint of slot 224 proves execution block 223, the parent in `bid.json`, and not the bid's block; Gloas facts are bound to their slot and Beacon block along the 32 Beacon headers below it; the last block before Gloas (slot 191) authenticates under the first Gloas checkpoint and under a later one, and the block before it does not pass for it |
| `history_is_authenticated`, `gloas_history` (`crates/aggregation`) | A made-up L1 | Every rejection case, the fork boundary, shared execution blocks, tampered Beacon ancestors |
| `withheld_payloads` (`crates/aggregation`) | A made-up L1 whose Gloas slots withhold payloads | Anchors that share an execution block, checkpoints on withheld slots, and the last block before Gloas when the first Gloas slots withhold: accepted with the Beacon headers in between, rejected without them or for an older block |
| `sources_bound_to_execution_headers` (`crates/range`) | Metis `source-history`, evidence stripped to the two headers | The replay rejects an anchor whose number, state root, time or fees differ from its execution header; another Beacon header over the same body is replayed and committed as another fact, which aggregation rejects |
| `checkpoint_id_vector` (`crates/aggregation`) | A checkpoint a Metis devnet registered | The ID derivation |
