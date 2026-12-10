# End-to-end run with real proofs

A record of settling Metis Batches on a local L1 devnet with real Ziren
proofs, made on a GPU and verified on chain by the Groth16 verifier.

The first part is the run of 2026-12-10: four programs (DA, signature,
range, aggregation), a settlement that takes a claim and the name of a proof
configuration, and Blob coverage checked in the proof. The sections after
[Earlier runs](#earlier-runs) were made on 2026-12-09 with three programs
and have not been repeated.

## Result

Two settlements on one devnet, both through
`L1Settlement.acceptRange(configName, claim, proof)`:

| | Settlement A | Settlement B |
| --- | --- | --- |
| Batches | 1 (heights 1..=2) | 3 (heights 3, 4 and 5), one `acceptRange` |
| Proof configuration | The first one approved | A second one, approved between the two |
| State proofs start from | Genesis | The accepted height 2 (`metis_getReplayParent`) |
| Transaction status | Success | Success |
| Gas used | 1,290,873 | 1,206,134 |
| Calldata | 804 bytes | 804 bytes |
| Signed transaction (type 2) | 912 bytes | 912 bytes |
| `latestAcceptedHeight` after | 2 | 5 |

The calldata is the same for one Batch and for three: selector 4,
configuration name 32, claim 416, offset and length of the proof 64, Groth16
proof 260, padded to 288.

The gas is that of the devnet's fork, which is past Osaka; see
[Gas under Osaka](#gas-under-osaka).

Proving on one RTX 5090. Times are measured by the proving process, cycles
are the GPU server's:

| Proof | Kind | Cycles | Time |
| --- | --- | --- | --- |
| DA, 1..=2 | compressed | 6,422,356 | 26 s, the first proof after the GPU server started |
| Signature, 1..=2 | compressed | 42,422,343 | 8 s |
| State, 1..=2 | compressed | 74,284,360 | 12 s |
| Aggregation of 1 Batch | Groth16 | 2,025,815 | 104 s |
| DA, 3, 4, 5 | compressed | 266,989,366, 6,029,613, 50,381,681 | 18 s, 6 s, 10 s |
| Signature, 3, 4, 5 | compressed | 35,795,705, 17,055,457, 48,725,171 | 6 s each |
| State, 3, 4, 5 | compressed | 522,505,348, 41,231,657, 150,236,056 | 30 s, 8 s, 16 s |
| Aggregation of 3 Batches | Groth16 | 6,473,718 | 132 s |

The GPU server's log does not name the request, so each cycle count was
matched to a proof by the order the service finished them, one at a time.
These Batches are small, one blob each. For a Batch filled to capacity see
[A full Batch](#a-full-batch).

Both settlements succeeded at the first attempt. What the run shows:

- The service against a real Metis node's replay RPC. Every height had its
  signed record.
- The signature program, and the aggregation verifying a DA, a signature and
  a range proof per Batch.
- The service's check of the named configuration at start, and the
  comparison of the proof's public values with the settlement's
  `proofPublicValues` before sending.
- Several Batches folded into one claim, with the state proofs resumed from
  the accepted parent.
- A second proof configuration approved with the implementation unchanged;
  see [Steps](#steps).

## Setup

| Part | What ran |
| --- | --- |
| L1 | geth v1.17.11 and Prysm (`develop-minimal-6272efe`), two nodes each, minimal preset, 2 s slots, Gloas at slot 128 |
| Metis | Contracts and node of the branch this repository's `[patch]` points to; a standalone node serving the replay RPC, with the signed records |
| Prover service | `prover`, release build, `PROVER_BACKEND=spool`, `AGGREGATION_PROOF_MODE=groth16`, `L1_BLOCK_TAG=finalized` |
| Proofs | Ziren SDK v2.1.0, `spool-prove --backend cuda --watch`, in a container of `ghcr.io/projectzkm/ziren-gpu:6e9bdda-6dfbec03` with one RTX 5090 and 10 CPUs |
| Verifier | `ZKMVerifierGroth16` of zkm-contracts v2.1.0, `VERIFIER_HASH` `0x54ee6d74…958f` |
| Database | Postgres 16 |

The machine gives its GPUs only to scheduled jobs whose containers have no
network. The service therefore ran on the host, where it reaches the nodes
and the database, and wrote each proof request to a directory shared with
the job ([Run](../prover/README.md#run), `spool`).

Program values of this run, as the service logs them at start
(`programs set up`). The first four depend only on the guest ELFs:

| | |
| --- | --- |
| DA key commitment | `0x68723a454cff85483ccc58d86514d57a07927c135c832a8f76e59db904fdb5c4` |
| Signature key commitment | `0x167bab8c1066af37100498ef3e32714b0efd58fe6913683a6ee070b356fd5c47` |
| Range key commitment | `0x24b47b4d6f8d15ce7e28c05049903fdb541ee0383330a5892f53fbae4a5a36fe` |
| Aggregation key | `0x003198229095a94d6d534be8763b61c8afa9c19827cd33a5df1c04ba62be320f` |

The fifth, the rollup configuration hash, is the devnet's.

## Steps

1. **Devnet and first Batch.** Start the L1 devnet, deploy the Metis L1
   contracts in the development configuration, produce Metis heights 1..=5
   and publish the Batch of heights 1..=2.
2. **Metis node.** Replay the same history into a standalone node and serve
   `eth,net,web3,metis` over HTTP for the prover (`METIS_RPC`).
3. **Keys.** Start the service once with the name the configuration will
   get. It sets the four programs up, logs the five values, and stops
   because the settlement accepts no configuration of that name yet.
4. **Real verifier and first configuration.** The development deployment
   verifies with a fixture, and `rangeVerifier` is an immutable of the
   implementation. So, from the upgrade owner:
   - deploy `ZKMVerifierGroth16` (solc 0.8.20);
   - deploy a new `L1Settlement` implementation with the constructor
     arguments of the current one and the new verifier;
   - `ProxyAdmin.upgradeAndCall(proxy, implementation,
     approveProofConfig(name1, (aggregation key, range, DA and signature
     key commitments, rollup configuration hash), previousRetiresAt))`.

   After it `rangeVerifier()` is the new verifier, `currentProofConfig()` is
   `name1`, `previousProofConfig()` is the genesis one, and
   `settlementProfile()` and `settlementInstance()` are unchanged.
5. **Checkpoint.** Register a history checkpoint not older than the Batch's
   publications.
6. **GPU job.** In the job's container, start `zkm-gpu-server`, wait for its
   port, and run `spool-prove --backend cuda --watch <spool>` with
   `CUDA_RUN_DOCKER=0` and `CUDA_ENDPOINT=http://localhost:30000/twirp/`.
   The job mounts the spool directory and `~/.zkm/circuits`.
7. **Settlement A.** Start the service with `PROOF_CONFIG_NAME=name1` and
   `MIN_SETTLEMENT_BATCHES=1`. It proves DA, signature and state,
   aggregates, and sends `acceptRange`.
8. **Second configuration.** Stop the service and call
   `ProxyAdmin.upgradeAndCall(proxy, implementation,
   approveProofConfig(name2, the same five values, now + 1 hour))` with the
   **same** implementation address. After it the implementation slot and
   `settlementProfile()` are unchanged, `currentProofConfig()` is `name2`,
   `previousProofConfig()` is `name1` with that retirement time, and
   `latestAcceptedHeight` is still 2.
9. **Settlement B.** Publish three more Batches of one height each and start
   the service with `PROOF_CONFIG_NAME=name2` and
   `MIN_SETTLEMENT_BATCHES=3`. It proves each Batch's DA, signature and
   state, the state proofs resuming from the accepted height, waits for a
   checkpoint not older than the last publication, aggregates the three and
   sends one `acceptRange`.

## A full Batch

An earlier devnet of the same day held one Batch filled to capacity: heights
1..=39, 133 blobs, published in full. The four programs were the same. The
settlement of that devnet took its program values from a separate contract
in front of the verifier and no configuration name, which changes the
`acceptRange` call but no proof. The service split the Batch into one DA
proof, one signature proof and four state proofs, the last three resuming
inside the Batch (`STATE_PROOF_HEIGHTS=10`), and settled it:

| Proof | Kind | Cycles | Time |
| --- | --- | --- | --- |
| DA, heights 1..=39, 133 blobs | compressed | 568,964,207 | 108 s, the first proof after the GPU server started |
| Signature, 1..=39 | compressed | 1,370,926,321 | 70 s |
| State, 1..=10 | compressed | 396,470,171 | 32 s |
| State, 11..=20, resumed after 10 | compressed | 399,195,501 | 32 s |
| State, 21..=30, resumed after 20 | compressed | 1,172,214,893 | 90 s |
| State, 31..=39, resumed after 30 | compressed | 1,020,685,555 | 80 s |
| Aggregation of 1 Batch in 4 ranges | Groth16 | 11,044,318 | 138 s |

`acceptRange` succeeded with 1,284,461 gas and 772 bytes of calldata, without
the configuration name, and `latestAcceptedHeight` moved to 39. The cycle
counts were matched to the proofs as in [Result](#result); the times agree
with that order.

- **The signature proof is the largest.** It is one proof for the Batch and
  cannot be split across cards: the aggregation takes one signature proof per
  Batch.
- **The DA proof costs more than the earlier program's.** That one took 142
  to 179 million cycles for a full Batch
  ([earlier run](#a-full-batch-earlier-programs)). Where the difference comes
  from was not looked into.
- **Device memory.** The highest memory in use the GPU server logged was
  about 24 GB of the card's 32 GB. It logged `CUDA Error out of memory`
  twice, in one second, each followed by a 4608 MiB block served as two of
  2304 MiB; every proof completed.
- **Checkpoints.** The aggregation's input was unavailable three times: the
  devnet's geth no longer served `eth_getProof` at the checkpoint's block.
  A later checkpoint was registered each time, and the fourth was used.

## What the run needed

- **The route file after the verifier upgrade.** Metis's submitter checks the
  settlement's implementation address and code hash against its route file.
  After step 4 the file needs the new implementation, its code hash and the
  new verifier, or no further Batch can be prepared. Step 8 changes none of
  them.
- **A bucket made by hand.** Metis's archive fixture creates the DA archive
  bucket with `curl --aws-sigv4`. curl 7.81 does not send the
  `x-amz-content-sha256` header the archive server requires, so the fixture
  timed out; the bucket was made with the AWS CLI and
  `METIS_DA_ARCHIVE_CONFIG` set.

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

## Not covered

By the run of 2026-12-10:

- A full Batch through `acceptRange` with a configuration name.
- A proof under the previous configuration during its overlap, and after
  its retirement. Metis's contract tests cover both.
- A height whose signed record the node does not have, and a proof the
  verifier rejects.
- `L1AcceptedFinalityVerifier` and the bridges after step 8.

By any run:

- Several Batches of several ranges each in one settlement.
- A PLONK aggregation proof.
- A multisig or timelock as upgrade owner with the real verifier.
- reth as the L1 execution node.
- The proving network backend.

## Earlier runs

The sections below are of 2026-12-09, with three programs (no signature
program) and signed records in the Blobs. Their figures were not measured
again. With those programs the same two settlements, one Batch and then
three, used 1,288,181 and 1,203,442 gas.

### Changes made because of those runs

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

## A full Batch, earlier programs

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
timed out after 16 of the 133 publication transactions (`context deadline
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
