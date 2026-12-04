# OPSuccinct

OPSuccinct contains the proposed Metis validity bridge and the Solidity verifier for
Ziren compact shrink proofs. Ziren supplies the proof system through a pinned
Cargo dependency; OPSuccinct supplies the exporter, on-chain verifier and bridge design.

| Read | Purpose |
| --- | --- |
| [Bridge protocol and costs](docs/bridge.md) | Blob-committed rollup design, deposit and withdrawal trees, proof statement, cost model, optimizations and prototype measurements |
| [Solidity verifier](contracts/ziren-shrink-verifier/) | Shrink proof verification, encoding, deployment and its `IZKMVerifier` adapter |
| [Metis proof verifier](contracts/metis-proof-verifier/) | Range verifier for Metis `L1Settlement`, backed by Ziren |
| [Metis DA guest](guest/da/) | Ziren guest proving a Batch's blobs are the ones its versioned hashes commit to (KZG) and decode to its Manifest's records |
| [Metis range guest](guest/range/) | Ziren guest replaying consecutive heights of one Batch with the Metis STF, from Genesis or an accepted parent |
| [Metis aggregation guest](guest/aggregation/) | Ziren guest joining the DA and range proofs of contiguous Batches into one settlement proof (L1 history not yet authenticated) |
| [Metis prover service](prover/) | Indexes L1Settlement, proves Batches with the three guests and settles them with `acceptRange` (Postgres state machine, after op-succinct's validity proposer) |
| [Reproduction](docs/development.md) | Generate a Ziren proof, export, build and verify on a local EVM |

The Solidity backend verifies `CompactShrink<Keccak256Suite>` proofs.
`MetisZkmProofVerifier` verifies through the `IZKMVerifier` interface of [zkm-contracts](https://github.com/ProjectZKM/zkm-contracts)
(submodule `contracts/lib/zkm-contracts`), normally its `ZKMVerifierGateway`:
Groth16 and PLONK proofs go to the released Ziren v2.1.0 verifiers, shrink proofs
to `ZirenShrinkZKMVerifier`. Clone with `--recurse-submodules`, or run
`git submodule update --init --recursive`.
Settlement itself (DA coverage, history checkpoints, the Accepted
cursor) is Metis `L1Settlement`; OPSuccinct only supplies its proof verifier.
The Metis guests remain proposals. Cargo defines the
Ziren revision; all generated proofs, verifier builds and measurements stay
outside the repository.

Derived code retains [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) licensing.
