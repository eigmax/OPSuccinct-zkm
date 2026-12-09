# Metis prover service

Watches Metis `L1Settlement`, proves Batches with the [DA](../guest/da/),
[range](../guest/range/) and [aggregation](../guest/aggregation/) guests and
settles them with `acceptRange`. A Postgres `requests` table is the state machine, and every
loop iteration derives from L1 what is still missing, so a restart needs no
in-memory state.

> **Not production-ready.**
>
> - It needs Metis contracts from
>   [`felicityin/metis` `feat/multi-batch-settlement`](https://github.com/felicityin/metis/tree/feat/multi-batch-settlement)
>   (`acceptRange` with the claim and the proof only) and a Metis node
>   with the replay-input RPC of `feat/replay-input-rpc`. Neither is in Metis yet.
> - `acceptRange` takes a proof configuration name (`PROOF_CONFIG_NAME`) and
>   a claim: the batch and replay commitments, history checkpoint and post
>   anchor. `L1Settlement` builds the rest of the 12 fields the aggregation
>   guest commits from its own state (`proofPublicValues`): its network,
>   instance, address and profile, its current anchor as the parent, and the
>   named configuration's rollup config hash and range and DA
>   key commitments. It verifies them under the configuration's
>   `aggregationVkey`. Before sending a real proof the service checks that
>   these bytes are the ones the proof commits. With a real
>   backend the service stops at startup if its own keys or rollup config hash
>   differ from the configuration's. Mock mode pins those bytes on Metis's
>   `DevelopmentProofFixtures`; a real proof has not been run through
>   `acceptRange` yet.
> - The transaction carries no Manifest: the aggregation guest proves the
>   registrations and publications of the Batches in the settlement's storage
>   at the checkpoint's L1 block. Run in mock mode against geth v1.17.11 and
>   Prysm (minimal preset, Gloas at slot 128): one Batch from Genesis, then
>   two Batches in one settlement under a checkpoint after Gloas, were
>   indexed, checked and settled; the service waited for that checkpoint
>   while the registered one was older than the publications. `eth_getProof`
>   of reth v2.12.0 was compared on the blocks of that chain before Gloas:
>   byte-identical to geth's, and the witness built from it authenticates.
>   That reth version could not import the blocks after Gloas.
> - A state proof that does not start at Genesis resumes from two openings of
>   the parent's state, which it takes from `metis_getReplayParent`. That
>   method is on `feat/multi-batch-settlement` only.
> - A height whose NORMAL candidate was rejected for its execution hash is
>   replayed with that candidate's header, which the node returns as
>   `candidateHeader` on `feat/multi-batch-settlement` only, and only for
>   heights it installed since.
> - The history witness relies on the Beacon node serving
>   `light_client/bootstrap` for the checkpoint's block root. Fetched from
>   Prysm in the run above; other clients have not been tried.
> - L1 is scanned only up to the `safe` (or `finalized`) block; there is no
>   reorg rollback.

## Loop

Every `LOOP_INTERVAL` seconds:

1. **Index L1** (`src/l1.rs`): `BatchRegistered`, `DAPublished` and
   `HistoryRegistry` `CheckpointRegistered`, up to `L1_BLOCK_TAG`.
2. **Read the Accepted cursor** (`currentAnchor()`) and cancel requests it
   has settled.
3. **Plan the frontier**: registered Batches contiguous from the cursor
   (`startHeight`, `parentBlockId`) whose blobs are exactly covered by
   publications, fewest blobs first, at most `MAX_SETTLEMENT_BATCHES`.
4. **Ask for proofs**: a DA proof per frontier Batch and state proofs of at
   most `STATE_PROOF_HEIGHTS` heights over it.
5. **Ask for an aggregation** once `MIN_SETTLEMENT_BATCHES` leading Batches
   are proven (or the oldest has waited `MAX_SETTLEMENT_DELAY`), naming the
   latest registered checkpoint. It waits while that checkpoint is older than
   the newest L1 source the state proofs used, or than the newest publication
   of the Batches: the proof reads the publications in the state the
   checkpoint proves, its own block's before Gloas and the block below it
   from Gloas on. A group ends where the source protocol profile changes.
6. **Prove** queued requests while fewer than `MAX_CONCURRENT_PROOFS` run,
   aggregations first. Each input is first checked natively (DA check, state
   replay, aggregation), so a bad Batch never reaches the prover.
7. **Settle**: the finished aggregation starting at the cursor is simulated,
   then sent with `acceptRange` under `PROOF_CONFIG_NAME`. In mock mode the
   pair `(values, keccak256(values))`, `values` being `proofPublicValues` of
   the settlement, is first pinned on `DevelopmentProofFixtures`.

A request whose proof fails `MAX_ATTEMPTS` times is not asked again; an
aggregation is counted under its checkpoint, so a later checkpoint starts
over. A request whose input could not be read from the nodes, for example
L1 state the node has pruned, is asked again without being counted. A restart
cancels the requests that were running (not counted as failures). Every
query filters on the program keys and rollup configuration hash, so
upgrading a program retires the old rows.

## Data sources

| Data | From |
| --- | --- |
| Batches, publications, checkpoints, Accepted cursor | L1 execution RPC (`L1_RPC`) |
| Publication witness | `L1_RPC` `eth_getProof` of the settlement at the checkpoint's execution block: its account, `batchBlobCount` of each Batch and `publications` of each chosen publication, 100 storage keys per request. That block is finalized and can be older than the state a default node keeps, so `L1_RPC` must be an archive node or keep enough state history. reth answers `eth_getProof` only for the newest block by default (error 4444, `distance to target block exceeds maximum proof window`): start it with `--rpc.eth-proof-window` set to cover the oldest checkpoint a settlement may use. The aggregation check verifies every proof |
| History witness | Checkpoint block: Beacon API `/eth/v1/beacon/headers/{slot}` and `/eth/v1/beacon/light_client/bootstrap/{root}`. Execution headers from the checkpoint's execution block down to the oldest L1 source: `L1_RPC` `eth_getBlockByHash`, `eth_getBlockByNumber`. Beacon header per source before Gloas: `/eth/v1/beacon/headers/{root}`. From Gloas on, the Beacon headers from the checkpoint down to the oldest source, by the same endpoint. The registry's `network`, `instance`, `historyProfile`: `L1_RPC`. The aggregation check verifies every hash |
| Blobs | Beacon API (`L1_BEACON_RPC`) `/eth/v1/beacon/blobs/{root}`; every blob's KZG commitment is recomputed and must hash to the wanted versioned hash |
| Records, witnesses, L1 History, published and pending L1 sources, Genesis files | Metis node (`METIS_RPC`): `metis_getReplayInput`, `metis_getReplayWitness`, `metis_getReplayParent`, `metis_getReplayConfig` |

A state proof of heights `s..=e` resumes after `s - 1`: the Outbox checkpoint
there is the anchor on L1 when `s - 1` is the accepted height, otherwise the
post-state of a native replay from the accepted height; a pending L1
source's History is supplied again at `s`. Everything taken from the node is
checked by the replay, natively here and again in the guest.

## Run

```sh
guest/build.sh da && guest/build.sh range && guest/build.sh aggregation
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

DA and state proofs are compressed; the aggregation proof is
`AGGREGATION_PROOF_MODE` (`groth16` or `plonk`). All settings:
`cargo run -p metis-prover --bin prover -- --help`.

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
- A network may accept only programs registered with it. The three ELFs must
  be the ones whose keys the proof configuration holds: the startup check of
  the keys is the same as for a local backend.
- `MAX_CONCURRENT_PROOFS` bounds the requests in flight. The compressed DA
  and state proofs go to the network inside the aggregation request, as its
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

## Changing the proof configuration

`L1Settlement` stores proof configurations by name; the service proves and
settles under `PROOF_CONFIG_NAME` (default
`keccak256("metis_genesis_proof_config")`, the one approved at
initialization). A
rebuilt guest, a new Ziren version or a changed network configuration (Hub
upgrade heights, Outbox schedule, L1 authority) gives other keys or another
rollup config hash, and needs a new configuration:

1. Start the service with the new ELFs. It logs its four values as `programs
   set up` and, with a real backend, stops if they differ from the named
   configuration, or if the name is not approved.
2. The settlement's upgrade owner approves them under a new name
   (`approveProofConfig`, through the proxy admin) and gives the old
   configuration a retirement time. The settlement Owner cannot change a
   configuration, and at most two are accepted at a time.
3. Start the service with `PROOF_CONFIG_NAME` set to that name, then stop the
   old one. Requests are keyed by the program keys and rollup config hash, so
   work done under the old ones is not reused; unsettled Batches are proven
   again.
4. From the retirement time on (`proofConfigRetiresAt`), proofs of the old
   guests are rejected. Until then they still settle.

Commands are in Metis `docs/guides/da-settlement.md`, "Rolling Out a Proof
Configuration".

## Tests

```sh
cargo test -p metis-prover                    # unit tests
TEST_DATABASE_URL=postgres://... cargo test -p metis-prover --test db
# Publication witness of a deployed L1Settlement, from a live execution node:
METIS_LIVE_L1=http://... METIS_LIVE_SETTLEMENT=0x... \
    cargo test -p metis-prover --lib live_publication_witness -- --ignored --nocapture
```
