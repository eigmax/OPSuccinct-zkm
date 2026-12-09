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

The gas is that of the devnet's fork, which is past Osaka; see
[Gas under Osaka](#gas-under-osaka).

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

## State proofs resumed inside a Batch

A third devnet held one Batch of heights 1..=5. With `STATE_PROOF_HEIGHTS=2`
the service proved its state in three ranges, the second and third resuming
inside the Batch from `metis_getReplayParent`, and aggregated them with the
DA proof:

| Proof | Kind | Time |
| --- | --- | --- |
| DA, heights 1..=5 | compressed | 67 s, the first proof after the GPU server started |
| State, 1..=2 | compressed | 9 s |
| State, 3..=4, resumed after 2 | compressed | 30 s |
| State, 5, resumed after 4 | compressed | 13 s |
| Aggregation of 1 Batch in 3 ranges | Groth16 | 133 s |

`acceptRange` succeeded with 1,288,205 gas and 804 bytes of calldata, and
`latestAcceptedHeight` moved to 5. Height 5 is the one with a rejected
candidate.

## A full Batch

A second devnet held one Batch filled to capacity: heights 1..=39, 133
blobs, published in full. The service split it into one DA proof (17 MB of
input) and four state proofs (heights 1..=10, 11..=20, 21..=30, 31..=39),
the last three resuming inside the Batch. The limit is 16 MiB of encoded
Batch, which is 133 blobs of 126,976 bytes.

No proof of it was made in that run. The GPU server ran out of device memory on the
32 GB card, in the DA proof and in the state proof of heights 1..=10:

```
CUDA Error out of memory
... live_mib=30503; in flight: [core shard 71 (precompile code=BLS12381_FP_ADD events=463392 ...)]
```

Smaller shards did not help. The DA proof failed at the same kind of shard
with about 29 GB live each time:

| `SHARD_SIZE` | `ELEMENT_THRESHOLD` | `SHARD_BATCH_SIZE` | Events in the failing shard |
| --- | --- | --- | --- |
| 2^24 (default) | default | 4 | 463,392 |
| 2^22 | 200,000,000 | 4 | 191,168 |
| 2^21 | 50,000,000 | 1 | 34,080 |

The memory in use does not follow the size of the shard being proven, so
this looks like a limit of the GPU prover on a program with this many
BLS12-381 field operations, not of the settings. Not tried: another version
of the GPU server, a card with more memory, the CPU prover.

The DA program then took 4.91 billion cycles for this Batch. It was reduced
afterwards to 142 million (see [`guest/da`](../guest/da/README.md)), and the
DA proof of a full Batch was made on the same kind of card, with the default
shard settings. It was proven alone, from the Batch of Metis
`spec/testvectors/settlement-capacity/history.tar.gz`, not through the
service on a devnet:

| Batch content | Cycles | Compressed proof |
| --- | --- | --- |
| The archive's, mostly zero bytes | 142,088,588 | 63 s, the first proof after the GPU server started |
| Pseudo-random bytes | 179,360,096 | 39 s |

Both proofs verify under the program's key. The highest memory in use the
GPU server logged was about 16 GB.

The whole run was then repeated on a new devnet with the three programs
rebuilt, and the full Batch was settled:

| Proof | Kind | Time |
| --- | --- | --- |
| DA, heights 1..=39, 133 blobs | compressed | 54 s, the first proof after the GPU server started |
| State, 1..=10 | compressed | 30 s |
| State, 11..=20, resumed after 10 | compressed | 28 s |
| State, 21..=30, resumed after 20 | compressed | 72 s |
| State, 31..=39, resumed after 30 | compressed | 62 s |
| Aggregation of 1 Batch in 4 ranges | Groth16 | 122 s |

`acceptRange` succeeded with 1,288,193 gas and 804 bytes of calldata, and
`latestAcceptedHeight` moved to 39. No proof ran out of device memory; the
highest memory in use the GPU server logged was about 20 GB. The first
attempt of the first run failed at the state proof of heights 1..=10 as
well; which change removed that failure was not looked into.

The first try of this run stopped before any proof: publishing the 133 blobs
timed out after 16 of the 23 publication transactions (`context deadline
exceeded`). A second try on a fresh devnet published them all. The
aggregation then waited for a later checkpoint, because the GPU job had
queued for a card and the first checkpoint's state was pruned by then.

## Gas under Osaka

The devnet's execution chain is past Osaka: its blocks carry a block access
list (`blockAccessListHash`). The gas figures of this record are that fork's
and are not what the same transactions cost under Osaka's schedule.

The full Batch's settlement was sent again on a local Osaka node (Anvil,
with the 16,777,216-gas transaction cap) holding the settlement's state of
the block before it: the same claim and Groth16 proof, with a
`ZKMVerifierGateway` as `rangeVerifier` routing to the same
`ZKMVerifierGroth16`. It used **507,750 gas**, against 1,288,193 on the
devnet. The contract built the same 960 bytes of public values as the proof
commits.

## Settling with the shrink verifier

The same settlement was tried with the native shrink verifier in place of
Groth16, on the local Osaka node of the section above:

- The aggregation's input was proven again as a compressed proof on the GPU,
  shrunk on a CPU (22 minutes) and exported as a packet of 256,030 bytes.
- The native verifier was built for the aggregation program, which it pins,
  and deployed (147,627,146 gas). Called directly, it verifies the packet in
  16,006,765 gas.
- `ZirenShrinkZKMVerifier` was deployed over it with the aggregation key, and
  added to the `ZKMVerifierGateway` as a second route, next to Groth16.
- `acceptRange` was sent with the selector and the packet as the proof.

| Proof passed to `acceptRange` | Calldata | Gas used | Smallest gas limit that succeeds |
| --- | --- | --- | --- |
| Groth16 | 804 B | 507,750 | |
| Shrink, zero-run transport | 222,500 B | 16,654,174 | about 17,383,000 |
| Shrink, raw packet | 256,580 B | 16,984,929 | about 17,699,000 |

**Under the 16,777,216-gas transaction cap both shrink settlements fail**:
the node accepts the transaction and it reverts with about 15.9 million gas
used. Without the cap both succeed and move `latestAcceptedHeight` to 39. The
zero-run one uses less gas than the cap, but needs a limit above it: every
call on the way to the verifier (`L1Settlement`, gateway, adapter, terminal)
keeps a 64th of the gas back, and each copies the packet.

So the shrink verifier fits the cap only when called directly. Behind the
gateway and the adapter, as `L1Settlement` reaches it, it is about 0.6
million gas over.

## Not covered

- Several Batches of several ranges each in one settlement.
- A PLONK aggregation proof.
- A multisig or timelock as upgrade owner with the real verifier.
- reth as the L1 execution node.
- The proving network backend.
