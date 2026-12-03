# OPSuccinct

OPSuccinct contains the proposed Metis validity bridge and the Solidity verifier for
Ziren compact shrink proofs. Ziren supplies the proof system through a pinned
Cargo dependency; OPSuccinct supplies the exporter, on-chain verifier and bridge design.

| Read | Purpose |
| --- | --- |
| [Bridge protocol and costs](docs/bridge.md) | Blob-committed rollup design, deposit and withdrawal trees, proof statement, cost model, optimizations and prototype measurements |
| [Solidity verifier](contracts/ziren-shrink-verifier/) | Shrink proof verification, encoding, deployment and its `IZKMVerifier` adapter |
| [Output oracle](contracts/metis-output-oracle/) | Proof-only finality for Metis SCC batches |
| [Reproduction](docs/development.md) | Generate a Ziren proof, export, build and verify on a local EVM |

The Solidity backend verifies `CompactShrink<Keccak256Suite>` proofs. Like OP
Succinct with `sp1-contracts`, the oracle verifies through the `IZKMVerifier`
interface of [zkm-contracts](https://github.com/ProjectZKM/zkm-contracts)
(submodule `contracts/lib/zkm-contracts`), normally its `ZKMVerifierGateway`:
Groth16 and PLONK proofs go to the released Ziren v2.1.0 verifiers, shrink proofs
to `ZirenShrinkZKMVerifier`. Clone with `--recurse-submodules`, or run
`git submodule update --init --recursive`.
The output oracle is built against the current Metis contracts; the Metis guest
and the SCC and messenger upgrades remain proposals. Cargo defines the
Ziren revision; all generated proofs, verifier builds and measurements stay
outside the repository.

Derived code retains [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) licensing.
