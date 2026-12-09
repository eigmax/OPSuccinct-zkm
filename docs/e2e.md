# End-to-end run with real proofs

A record of settling Metis Batches on a local L1 devnet with real Ziren
proofs, made on a GPU and verified on chain by the Groth16 verifier. Run on
2026-12-09.

## Result

Two settlements on one devnet, both through `L1Settlement.acceptRange`:

| | Settlement A | Settlement B |
| --- | --- | --- |
| Batches | 1 (heights 1..=2) | 3 (heights 3, 4 and 5), one `acceptRange` |
| State proofs start from | Genesis | The accepted height 2 (`metis_getReplayParent`) |
| Checkpoint | Slot 176, after Gloas | Slot 400, after Gloas |
| Transaction status | Success | Success |
| Gas used | 1,288,181 | 1,203,442 |
| Calldata | 804 bytes | 804 bytes |
| Signed transaction (type 2) | 912 bytes | 912 bytes |
| `latestAcceptedHeight` after | 2 | 5 |

The calldata is the same for one Batch and for three: selector 4, proof
configuration name 32, claim 416, offset and length of the proof 64, Groth16
proof 260, padded to 288.

Proving times on one RTX 5090, as measured by the proving process:

| Proof | Kind | Time |
| --- | --- | --- |
| DA, Batch 1..=2 | compressed | 39 s, the first proof after the GPU server started |
| State, 1..=2 | compressed | 9 s |
| Aggregation of 1 Batch | Groth16 | 113 s |
| DA, Batches 3, 4, 5 | compressed | 18 s, 6 s, 18 s |
| State, 3, 4, 5 | compressed | 28 s, 6 s, 13 s |
| Aggregation of 3 Batches | Groth16 | 78 s |

In an earlier aggregation of the same kind, which took 148 s, reading the
11 GB proving key took 44 s and the Groth16 prover itself 28 s.

These Batches are small, one blob each. The run says
nothing about the time or cycles of a full Batch.

## Setup

| Part | What ran |
| --- | --- |
| L1 | geth v1.17.11 and Prysm, two nodes each, minimal preset, 2 s slots, Gloas at slot 128 |
| Metis | Contracts and node of the branch this repository's `[patch]` points to; a standalone node serving the replay-input RPC |
| Prover service | `prover`, release build, `PROVER_BACKEND=spool`, `AGGREGATION_PROOF_MODE=groth16`, `L1_BLOCK_TAG=finalized` |
| Proofs | Ziren SDK v2.1.0, `spool-prove --backend cuda --watch`, in a container of `ghcr.io/projectzkm/ziren-gpu:6e9bdda-6dfbec03` with one RTX 5090 and 10 CPUs |
| Verifier | `ZKMVerifierGroth16` of zkm-contracts v2.1.0, `VERIFIER_HASH` `0x54ee6d74…958f` |
| Database | Postgres 16 |

The machine gives its GPUs only to scheduled jobs whose containers have no
network. The service therefore ran on the host, where it reaches the nodes
and the database, and wrote each proof request to a directory shared with
the job ([Run](../prover/README.md#run), `spool`).

Program keys of this run, as the service logs them at start
(`programs set up`):

| | |
| --- | --- |
| DA | `0x60fdfc4361f151042203ec2708100db1165634c24bc47b694af4c25b5d9392a7` |
| Range | `0x464a03ec21c6de5317b0f0337ca8b9285a0769bd315ee5e1301a390d4d2585c0` |
| Aggregation | `0x00a0f9f83b0afeef489b06e32e3699bda528bfe6455e766423fc7da13d4a5c7a` |

## Steps

1. **Devnet and first Batch.** Start the L1 devnet, deploy the Metis L1
   contracts in the development configuration, produce Metis heights 1..=5
   and publish the Batch of heights 1..=2.
2. **Metis node.** Replay the same history into a standalone node and serve
   `eth,net,web3,metis` over HTTP for the prover (`METIS_RPC`).
3. **Keys.** Start the service once. It sets the three programs up, logs
   their keys and the rollup configuration hash, and stops because the
   settlement has no configuration of that name yet.
4. **Real verifier.** The development deployment verifies with a fixture, and
   `rangeVerifier` is an immutable of the implementation. So, from the
   upgrade owner:
   - deploy `ZKMVerifierGroth16` (solc 0.8.20);
   - deploy a new `L1Settlement` implementation with the constructor
     arguments of the current one and the new verifier;
   - `ProxyAdmin.upgradeAndCall(proxy, implementation,
     approveProofConfig(name, (aggregation key, range key, DA key, rollup
     configuration hash), previousRetiresAt))`.

   After it, `rangeVerifier()` is the new verifier, `currentProofConfig()`
   is `name`, and `settlementInstance()` is unchanged.
5. **Checkpoint.** Register a history checkpoint not older than the Batch's
   publications.
6. **GPU job.** In the job's container, start `zkm-gpu-server`, wait for its
   port, and run `spool-prove --backend cuda --watch <spool>` with
   `CUDA_RUN_DOCKER=0` and `CUDA_ENDPOINT=http://localhost:30000/twirp/`.
   The job mounts the spool directory and `~/.zkm/circuits`.
7. **Settlement A.** Start the service with `PROOF_CONFIG_NAME=name` and
   `MIN_SETTLEMENT_BATCHES=1`. It proves DA and state, aggregates, and sends
   `acceptRange`.
8. **Settlement B.** Publish three more Batches of one height each and
   register a checkpoint after them. The service proves each Batch's DA and
   state, the state proofs resuming from the accepted height, waits for the
   checkpoint, aggregates the three and sends one `acceptRange`.

The service ran with `MIN_SETTLEMENT_BATCHES=1` throughout. It still settled
the three Batches together, because all three were proven before a
checkpoint that covers their publications was registered.

## What the run needed

- **Groth16 artifacts of the SDK version.** The directory
  `~/.zkm/circuits/groth16/v2.1.0` of the machine held artifacts of another
  build. The wrap then fails with `invalid witness size, got 38725, expected
  40338`, and a verifier contract generated from them has another
  `VERIFIER_HASH`. The official archive
  (`v2.1.0-groth16.tar.gz`, 11 GB) fixed it. A job without network cannot
  download it, so it must be there beforehand.
- **Port of the GPU server.** In this image `zkm-gpu-server` listens on
  30000, not on the 3000 the SDK assumes without `CUDA_ENDPOINT`.
- **L1 state at the checkpoint.** The service reads the Batch's publications
  with `eth_getProof` at the checkpoint's execution block. The devnet's geth
  serves state for about the last 128 blocks, here about four minutes. A
  checkpoint older than that makes the aggregation's input unavailable; the
  service keeps asking and goes on when a later checkpoint is registered.
  Production needs an archive node, or `--rpc.eth-proof-window` on reth, or
  checkpoints registered often enough.

## Changes made because of the run

- The `spool` backend and `spool-prove`, to prove inside a job without
  network.
- An aggregation's failures are counted under its checkpoint, and a request
  whose input could not be read is not counted as an attempt. Before, three
  failures on a pruned checkpoint stopped the aggregation for good.
- `spool-prove` proves each request in a child process and answers for a
  child that died. The Groth16 prover aborts the process on the error above,
  which left the service waiting.

## Not covered

- A full Batch, or one with more than one blob.
- A PLONK aggregation proof.
- A multisig or timelock as upgrade owner with the real verifier.
- reth as the L1 execution node.
- The proving network backend.
