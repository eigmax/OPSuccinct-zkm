# Metis range guest

Ziren proof that replaying the records of consecutive heights of one Batch,
from an accepted state, gives a post-state (`docs/zkop/zk-metis-v5.md` §7.3).
It runs the Metis state transition (`metis-execution-stf` `RangeReplay`): the
consensus transition with its signatures, the EVM execution of NORMAL blocks,
and the L1 source updates. It commits `RangePublicValues` for the
[aggregation guest](../aggregation/).

> **Not production-ready.**
>
> - It needs `RangeReplay::resume`, which Metis does not have yet. It lives
>   on [`felicityin/metis` `feat/range-resume`](https://github.com/felicityin/metis/tree/feat/range-resume).
>   Until that branch is pushed, both `Cargo.toml` files patch the Metis
>   crates to a local `../metis` checkout.
> - The rollup config hash and the History Facts are draft encodings (see
>   below).

| Part | Where |
| --- | --- |
| Input, replay and public values | [`crates/range`](../../crates/range/src/lib.rs) |
| Inputs from a Metis history archive | [`crates/range/src/archive.rs`](../../crates/range/src/archive.rs) (feature `archive`) |
| Guest entrypoint | [`src/main.rs`](src/main.rs) |
| Execution in the Ziren executor | [`host`](../../host/bin/execute_range.rs) `execute-range` |

## Where a range starts

- **Genesis.** `RangeReplay::from_genesis` checks the Genesis head against the
  network identity and authenticates the first L1 source with light-client
  evidence.
- **An accepted parent H > 0.** `RangeReplay::resume` rebuilds the replay
  cursor and authenticates it against the parent:
  - the head, from the parent's SSZ signed header; its BlockID is committed in
    `parent`, which aggregation links to the Batch's `parentBlockId`;
  - the published L1 source, from the `L1_ANCHOR` leaf of the parent CL state
    (an SMT opening against the parent consensus root);
  - whether that source is already projected, from the latest `L1Origin`
    record in the parent execution state (an MPT opening against the parent
    execution root);
  - the Outbox checkpoint, taken as given and committed in `parent`, where
    aggregation checks it against the previous range proof's `post`.

  A pending L1 source (authenticated but not yet published) is not carried
  over. The first height that needs it gets its History again, and the replay
  authenticates it again.

Each record and witness is checked against the signed parent head, and L1
History with light-client evidence under the configured authority. So the
replay trusts only its parent, its rollup configuration and its L1 sources,
and it commits each of them.

## Output

`abi.encode(RangePublicValues)`:

| Field | Value |
| --- | --- |
| `network` | Metis network instance ID of the configuration |
| `instance`, `profile`, `batch` | Settlement instance, settlement profile and BatchID, as given. Aggregation checks them against the Batch's DA proof |
| `rollupConfigHash` | `keccak256(abi.encode(keccak256("OPSUCCINCT_METIS_ROLLUP_CONFIG_DRAFT"), instance, chainId, executionProfile, upgrades[0], upgrades[1], executionGenesis, hasOutbox, outboxInitial, hasSuccessor, successorHeight, successorDomain, keccak256(authority JSON)))` (draft) |
| `startHeight`, `endHeight` | Parent height + 1, last replayed height |
| `accumulatorBefore`, `accumulatorAfter` | The Batch replay accumulator before the first and after the last height, stepped per record as Metis `ReplayAccumulator::push` |
| `historyFactsDigest` | `history_facts_digest` of the L1 sources the replay authenticated with light-client evidence. Each is `slot ‖ Beacon block root ‖ execution block hash`, the slot big-endian (draft), sorted. Aggregation authenticates them again under a checkpoint registered on L1 |
| `gloasSlot` | First Gloas slot of L1 under the authority (`gloasEpoch` times the preset's slots per epoch), `type(uint64).max` if Gloas is not scheduled. Aggregation reads the checkpoint block as a block of its fork, and authenticates only the execution block of a fact at or after it |
| `parent`, `post` | `StateAnchor` of the parent and of the last height: consensus height, BlockID and state root; execution height, block hash and state root; Outbox checkpoint |

## Input

`write(&RangeInput)`: the rollup configuration, the settlement context, the
accumulator before the first height, the start (Genesis head and evidence,
or the resume openings), and per height its record, witness, execution or
candidate header, requests, release code and optional History.

## Build and run

```sh
guest/build.sh range
cargo run --release -p metis-host --bin execute-range -- \
    guest/range/target/mipsel-zkm-zkvm-elf/release/metis-range-program \
    crates/range/tests/data/source-history.tar.gz 0 5
```

`execute-range <elf> <archive> <parent> <last>` replays `parent + 1..=last`
of a Metis history archive and checks the committed bytes against
`metis_range::replay`. From Genesis when `parent` is 0, else resumed after
`parent`; the witness of `parent + 1` must then open the parent's L1 source.

Native tests: `cargo test -p metis-range`. They use Metis
`spec/testvectors/source-history.tar.gz` and `gloas-history.tar.gz`
(metis 2b01375) and check:

- a range over the whole Batch ends at the archive head, and Metis
  `ReplayAccumulator` gives the same replay commitment over the same records;
- a range from Genesis to height 3 plus a range resumed at 3 chain into the
  whole range, and the aggregation accepts them with the Batch's DA values;
- a resume fails without the pending source's History, with a wrong L1
  source or with a wrong parent header;
- heights out of order fail;
- the facts of both replays are authenticated by aggregation along the
  archives' real L1 execution headers: under a Fulu checkpoint, and over an L1
  that activates Gloas under a Gloas checkpoint, which proves the parent of
  its bid's block.

## Cost

In the Ziren executor, on `source-history.tar.gz`:

| Range | Record bytes | Cycles |
| --- | --- | --- |
| 1..=5 from Genesis | 1.99M | 13.5B |
| 4..=5 resumed after 3 | 0.94M | 4.41B |

About 4.24B cycles go to each L1 light-client authentication: the Genesis
evidence and every height with a History, including a History supplied again
after a resume. It verifies BLS12-381 sync committee signatures with `blst`,
which is C code and cannot use Ziren's BLS12-381 precompiles (how the 4.24B
splits inside the authentication has not been measured). Everything else costs 0.04 to
0.27B cycles per height. The most expensive is height 3, whose 1 MB record is
hashed in software (see below).

Ziren's keccak sponge precompile returns wrong digests for inputs of more than
2^18 sponge words (990216 bytes or more). The `native_keccak256` hook of every
guest hashes those inputs in software.
