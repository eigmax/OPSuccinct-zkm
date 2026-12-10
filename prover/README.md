# Metis prover service

Watches Metis `L1Settlement`, proves Batches with the [DA](../guest/da/),
[signature](../guest/signature/), [range](../guest/range/) and
[aggregation](../guest/aggregation/) guests and settles them with
`acceptRange`. A Postgres `requests` table is the state machine, and every
loop iteration derives from L1 what is still missing, so a restart needs no
in-memory state.

> **Not production-ready.**
>
> - It needs Metis's `L1Settlement` with `acceptRange(SettlementClaim, bytes)`
>   and a `ZirenRangeVerifier` as its range verifier, and a Metis node with
>   the replay RPC (`metis_getReplayInput`, `metis_getReplayWitness`,
>   `metis_getReplayParent`, `metis_getReplayConfig`).
> - The service has not been run end to end against this protocol version:
>   no proof of the four guests as they are now has been made, and none has
>   gone through `acceptRange`. What is tested is listed under
>   [Tests](#tests). The guest ELFs must be rebuilt first
>   (`guest/build.sh`), and the range verifier deployed with the values the
>   service logs at startup.
> - `acceptRange` takes a claim: the batch and replay commitments, the
>   history checkpoint and the post anchor. `L1Settlement` adds its network,
>   instance and profile and its current anchor as the parent
>   (`proofPublicValues`) and hands these eight fields to its range verifier
>   (`rangeVerifier()`). The `ZirenRangeVerifier` extends them with the
>   settlement's address and its own immutable rollup config hash and range,
>   DA and signature key commitments to the 13 fields the aggregation guest
>   commits (`proofValues`), and verifies the proof over them under its
>   `aggregationVkey`.
> - The transaction carries no Manifest: the aggregation guest proves that
>   every Batch is published in full, from `publishedBitmap` in the
>   settlement's storage at the checkpoint's L1 block.
> - A range proof that does not start at Genesis resumes from two openings of
>   the parent's state, which it takes from `metis_getReplayParent`.
> - A height whose NORMAL candidate was rejected for its execution hash is
>   replayed with that candidate's header, which the node returns as
>   `candidateHeader` only for heights it installed since it keeps them.
> - The signatures of a Batch are proven from the signed records of the
>   node (`record` of `metis_getReplayInput`). A node that recovered a
>   height from DA has no signed record of it (`record` is null) and cannot
>   serve the signature proof of that height's Batch: the request fails with
>   that reason and, after `MAX_ATTEMPTS` failures, is not asked again. The
>   Batch is not settled without its signature proof. Point `METIS_RPC` at a
>   node that installed the heights with their signatures.
> - The history witness relies on the Beacon node serving
>   `light_client/bootstrap` for the checkpoint's block root.
> - L1 is scanned only up to the `safe` (or `finalized`) block; there is no
>   reorg rollback.

## Loop

Every `LOOP_INTERVAL` seconds:

1. **Index L1** (`src/l1.rs`): `BatchRegistered(batchID, manifest)`,
   `DAPublished(batchID, offset, count)` and `HistoryRegistry`
   `CheckpointRegistered`, up to `L1_BLOCK_TAG`. A publication is the blob
   transaction that emitted `DAPublished`: its blobs are the Batch's at
   positions `offset..offset + count`, and their versioned hashes are read
   from the transaction (`eth_getTransactionByHash`).
2. **Read the Accepted cursor** (`currentAnchor()`) and cancel requests it
   has settled.
3. **Plan the frontier**: registered Batches contiguous from the cursor
   (`startHeight`, `parentBlockId`) whose blob positions are all published,
   that is whose `publishedBitmap` is `(1 << N) - 1` for the
   `N = ceil(encodedLength / 126976)` blobs of the Manifest, fewest blobs
   first, at most `MAX_SETTLEMENT_BATCHES`.
4. **Ask for proofs**: per frontier Batch one DA proof, one signature proof
   and range proofs of at most `STATE_PROOF_HEIGHTS` heights over it.
5. **Ask for an aggregation** once `MIN_SETTLEMENT_BATCHES` leading Batches
   have all their proofs (or the oldest has waited `MAX_SETTLEMENT_DELAY`),
   naming the latest registered checkpoint. It waits while that checkpoint is
   older than the newest L1 source the range proofs used, or than the
   publication that completed the bitmap of one of the Batches: the proof
   reads the bitmaps in the state the checkpoint proves, its own block's
   before Gloas and the block below it from Gloas on. A group ends where the
   source protocol profile changes; the profile of a Batch is the one its DA
   proof commits.
6. **Prove** queued requests while fewer than `MAX_CONCURRENT_PROOFS` run,
   aggregations first. Each input is first checked natively (DA check,
   signature verification, range replay, aggregation), so a bad Batch never
   reaches the prover.
7. **Settle**: for the finished aggregation that starts at the cursor, the
   service reads `proofPublicValues(claim)` from the settlement and, with a
   real backend, `proofValues(settlement, values)` from the range verifier,
   and requires them to be the bytes the proof commits. Then `acceptRange`
   is simulated and sent. In mock mode the pair
   `(values, keccak256(values))` is first pinned on
   `DevelopmentProofFixtures`, which is the settlement's range verifier
   there.

A request whose proof fails `MAX_ATTEMPTS` times is not asked again; an
aggregation is counted under its checkpoint, so a later checkpoint starts
over. A request whose input could not be read from the nodes, for example
L1 state the node has pruned, is asked again without being counted; a
signature request for a height the node has no signed record of is counted.
A restart cancels the requests that were running (not counted as failures).
Every query filters on the four program keys and the rollup configuration
hash, so upgrading a program retires the old rows.

## Proofs of a settlement

| Proof | Per | Input | Commits |
| --- | --- | --- | --- |
| DA | Batch | The settlement instance, the BlockID domain, `abi.encode(Manifest)`, the ordered blob versioned hashes, the blobs, a KZG commitment and proof per blob | The Batch, its heights and BlockIDs, its replay and obligations commitments, its blob count |
| Signature | Batch | The 208-byte journal the Manifest gives, and per height the unsigned record, the keys, signatures and key-reveal sidecars of the node's signed record | The journal |
| Range | at most `STATE_PROOF_HEIGHTS` heights of a Batch | The unsigned records and Witnesses, the start (Genesis, or the parent's headers and openings), and the Batch's replay accumulator and obligations commitment before the range | Both anchors, both commitments before and after, the History Facts digest |
| Aggregation | settlement | The public values of every sub-proof, the History Facts, the history witness and the publication witness. The sub-proofs are written in the order the guest verifies them: every DA proof, every signature proof, every range proof | The 13 settlement fields |

The obligations commitment of a Batch starts at
`auth_init(network, sourceProfile, startHeight, endHeight, parentBlockId)`;
a range that starts inside a Batch takes the commitment after the earlier
heights, folded from their records. The aggregation guest requires the chain
of a Batch's range proofs to end at the Manifest's `authListCommitment`,
which the DA proof and the signature journal also commit.

## Data sources

| Data | From |
| --- | --- |
| Batches, publications and their blob hashes, checkpoints, Accepted cursor, the range verifier and its pinned values | L1 execution RPC (`L1_RPC`) |
| Publication witness | `L1_RPC` `eth_getProof` of the settlement at the checkpoint's execution block: its account and `publishedBitmap[batchID]` of each Batch (mapping at storage slot 10), 100 storage keys per request. That block is finalized and can be older than the state a default node keeps, so `L1_RPC` must be an archive node or keep enough state history. reth answers `eth_getProof` only for the newest block by default (error 4444, `distance to target block exceeds maximum proof window`): start it with `--rpc.eth-proof-window` set to cover the oldest checkpoint a settlement may use. The aggregation check verifies every proof |
| History witness | Checkpoint block: Beacon API `/eth/v1/beacon/headers/{slot}` and `/eth/v1/beacon/light_client/bootstrap/{root}`. Execution headers from the checkpoint's execution block down to the oldest L1 source: `L1_RPC` `eth_getBlockByHash`, `eth_getBlockByNumber`. Beacon header per source before Gloas: `/eth/v1/beacon/headers/{root}`. From Gloas on, the Beacon headers from the checkpoint down to the oldest source, by the same endpoint. The registry's `network`, `instance`, `historyProfile`: `L1_RPC`. The aggregation check verifies every hash |
| Blobs | Beacon API (`L1_BEACON_RPC`) `/eth/v1/beacon/blobs/{root}`; every blob's KZG commitment is recomputed and must hash to the wanted versioned hash |
| Signed and unsigned records, witnesses, execution headers, L1 History, published and pending L1 sources, parent openings, Genesis files | Metis node (`METIS_RPC`): `metis_getReplayInput`, `metis_getReplayWitness`, `metis_getReplayParent`, `metis_getReplayConfig` |

A range proof of heights `s..=e` resumes after `s - 1`: the result header,
the execution header and the two state openings are those of
`metis_getReplayParent(s - 1)`; the Outbox checkpoint there is the anchor on
L1 when `s - 1` is the accepted height, otherwise the post-state of a native
replay from the accepted height. The History of a source pending after
`s - 1` (`pendingHistory`) is supplied again at `s` when the record of `s`
plans the same successor and has no History of its own. Everything taken
from the node is checked by the programs, natively here and again in the
guests.

## Run

```sh
guest/build.sh da && guest/build.sh signature && guest/build.sh range && guest/build.sh aggregation
cp prover/.env.example .env   # fill in
cargo run --release -p metis-prover --bin prover
```

`PROVER_BACKEND` selects where proofs are made:

| Backend | Proofs |
| --- | --- |
| `mock` | None: every guest is only executed, and the proofs are placeholders |
| `cpu`, `cuda` | Ziren SDK, in this process |
| `network` | A Ziren proving network. The service sets the programs up locally for their keys, sends each program with its input, and polls for the proof |
| `spool` | Another process, through a directory: the service writes each request under `SPOOL_DIR` and reads the proof back from there |

DA, signature and range proofs are compressed; the aggregation proof is
`AGGREGATION_PROOF_MODE` (`groth16` or `plonk`). All settings:
`cargo run -p metis-prover --bin prover -- --help`.

The four ELFs are read from `DA_ELF`, `SIGNATURE_ELF`, `RANGE_ELF` and
`AGGREGATION_ELF` (default: where `guest/build.sh` leaves them), in every
mode. The service sets them up for their keys and logs, as `programs set
up`, the range, DA and signature key commitments, the aggregation key and
the rollup config hash. With a real backend it then reads the same five
values and the profile from the settlement's range verifier and stops if
any differs: a proof under other programs would be rejected. Mock mode makes
no proof and skips that check.

The network backend needs:

```sh
PROVER_BACKEND=network
ENDPOINT=https://...             # gRPC endpoint of the proving network
FLEET_TOKEN_FILE=/path/to/token  # user token, sent with every request
NETWORK_PROOF_TIMEOUT_SECS=3600  # optional: give up on one proof, then retry
```

- The network makes compressed and Groth16 proofs, so the service refuses
  to start with `AGGREGATION_PROOF_MODE=plonk`.
- For an `https://` endpoint the SDK also reads `CA_CERT_PATH` (a private CA)
  and `DOMAIN_NAME` (server name, if not the endpoint's host). It reads
  `ZKM_PROOF_POLL_INTERVAL` (milliseconds), `SHARD_SIZE` and `MAX_PROVER_NUM`
  too.
- A network may accept only programs registered with it. The four ELFs must
  be the ones whose keys the range verifier pins: the startup check of the
  keys is the same as for a local backend.
- `MAX_CONCURRENT_PROOFS` bounds the requests in flight. The compressed DA,
  signature and range proofs go to the network inside the aggregation request, as its
  recursion inputs.

The spool backend is for a machine whose GPUs are given only to scheduled
jobs that have no network access. The service runs where it reaches the
nodes and the database; the job proves:

```sh
PROVER_BACKEND=spool
SPOOL_DIR=/shared/spool          # seen by the service and by the job
NETWORK_PROOF_TIMEOUT_SECS=3600  # optional: withdraw an unanswered request
```

```sh
# In the job. Proves every request that is ready; --watch keeps waiting.
spool-prove --backend cuda --watch /shared/spool
```

- A request is a directory holding `program.elf`, `stdin.bin`, `kind`
  (`compressed`, `groth16` or `plonk`) and, written last, `ready`. The
  answer is `proof.bin` or `error.txt`.
- `spool-prove` proves each request in a child process, and answers with
  an error for a child that died, so a crash of the SDK's prover fails the
  request instead of leaving the service waiting.
- `spool-prove` needs what the SDK backend needs: for `cuda` a reachable GPU
  server (`CUDA_RUN_DOCKER=0` and `CUDA_ENDPOINT` when it cannot start the
  container itself), and for Groth16 or PLONK the circuit artifacts of the
  SDK version under `~/.zkm/circuits`, present beforehand when the job
  cannot download them.
- The service still sets the programs up locally, for their keys.

## Changing a program

The settlement names one range verifier (`rangeVerifier()`), and a
`ZirenRangeVerifier` pins the aggregation key, the three child key
commitments and the rollup config hash for good. A rebuilt guest, a new
Ziren version or a changed network configuration (Hub upgrade heights,
Outbox schedule, L1 authority) gives other values, and needs a new verifier:

1. Start the service with the new ELFs in mock mode, or read the log of a
   failed start with a real backend: it logs its five values as `programs
   set up` before it compares them.
2. Deploy a `ZirenRangeVerifier` with those values and upgrade the
   settlement to an implementation that names it (`rangeVerifier` is
   immutable in the implementation).
3. Start the service. Requests are keyed by the program keys and the rollup
   config hash, so work done under the old ones is not reused; unsettled
   Batches are proven again.

## Database

Migrations in `migrations/` run at startup. `02_claim_settlement.sql` adds
the signature program's key to `requests`, replaces the `publications`
table and clears the L1 index, which is then scanned again from
`L1_START_BLOCK`.

## Tests

```sh
cargo test -p metis-prover
# With the database tests, and the L1 index part of the anvil test:
TEST_DATABASE_URL=postgres://... cargo test -p metis-prover
# Publication witness of a deployed L1Settlement, from a live execution node:
METIS_LIVE_L1=http://... METIS_LIVE_SETTLEMENT=0x... \
    cargo test -p metis-prover --lib live_publication_witness -- --ignored --nocapture
```

- `tests/node.rs` serves a Metis history archive through a mock of the
  node's replay RPC and builds range and signature inputs from it: ranges
  split at every height replay natively and chain to the whole Batch, and a
  height without a signed record fails the signature input.
- `tests/l1.rs` deploys Metis's compiled `L1Settlement`, `HistoryRegistry`
  and `ZirenRangeVerifier` on a local `anvil` (it needs `anvil`, `cast` and
  the Metis checkout's `contracts/out` beside this repository, and says so
  when one is missing): the startup check against the verifier's getters,
  the bytes compared before a submission, a two-blob Batch published in two
  blob transactions, the index of it and its bitmap witness.
- `tests/db.rs` runs against Postgres when `TEST_DATABASE_URL` is set.
