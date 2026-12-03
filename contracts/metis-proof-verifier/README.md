# Metis proof verifier

`MetisZkmProofVerifier` is the Ziren-backed `IProofVerifier` for Metis
settlement (DA/ZK specification V2.0.6): it is called by
[`L1Settlement`](https://github.com/metisl2/metis/blob/157a98c4243431f350adee215e8da4361754029c/contracts/contracts/l1/L1Settlement.sol) and [`L1AcceptedFinalityVerifier`](https://github.com/metisl2/metis/blob/157a98c4243431f350adee215e8da4361754029c/contracts/contracts/l1/L1AcceptedFinalityVerifier.sol).

Metis [`L1Settlement.acceptRange`](https://github.com/metisl2/metis/blob/157a98c4243431f350adee215e8da4361754029c/contracts/contracts/l1/L1Settlement.sol#L281) already checks everything about a Batch except
the proof itself, then calls `rangeVerifier.verify(abi.encode(publicValues), proof)`.
The repository ships only a mock verifier. This contract supplies the missing
part and nothing else:

| Check | Where |
| --- | --- |
| Prover permission (`authorizedProvers`) | `L1Settlement` |
| Parent anchor equals the current Accepted state; `startHeight == latestAcceptedHeight + 1` | `L1Settlement` |
| Manifest, BatchID, profiles, heights, execution and Outbox bounds | `L1Settlement` |
| Publication coverage of every blob; KZG openings via `0x0A` | `L1Settlement` |
| History checkpoint registered | `L1Settlement` + `HistoryRegistry` |
| Atomic Accepted record and cursor | `L1Settlement` |
| **Ziren proof of the approved program over the exact public values** | **`MetisZkmProofVerifier`** |

`verify(publicValues, proof)` calls
`IZKMVerifier(verifier).verifyProof(programVKey, publicValues, proof)` and returns
false if it reverts, so the caller reports its own error. `verifier` is normally
the `ZKMVerifierGateway` of
[zkm-contracts](https://github.com/ProjectZKM/zkm-contracts): it routes on the
proof's 4-byte selector to the released Ziren v2.1.0 Groth16/PLONK verifiers or
to [`ZirenShrinkZKMVerifier`](../ziren-shrink-verifier/). Each checks the proof
against `sha256(publicValues)`, so the guest must commit exactly the bytes the
caller passes.

## Callers

Nothing calls `verify` except the two Metis L1 contracts below; provers and
users never call it directly. Links point to metis
[`157a98c`](https://github.com/metisl2/metis/tree/157a98c4243431f350adee215e8da4361754029c/contracts/contracts/l1).

| Caller | Wired in | Call | On `false` |
| --- | --- | --- | --- |
| [`L1Settlement.acceptRange`](https://github.com/metisl2/metis/blob/157a98c4243431f350adee215e8da4361754029c/contracts/contracts/l1/L1Settlement.sol#L281) | Constructor argument `verifier` of the `L1Settlement` implementation, stored as immutable `rangeVerifier` ([`L1Settlement.sol:124-142`](https://github.com/metisl2/metis/blob/157a98c4243431f350adee215e8da4361754029c/contracts/contracts/l1/L1Settlement.sol#L124-L142)) | `rangeVerifier.verify(abi.encode(v), proof)` ([`L1Settlement.sol:321`](https://github.com/metisl2/metis/blob/157a98c4243431f350adee215e8da4361754029c/contracts/contracts/l1/L1Settlement.sol#L321)) | Reverts `InvalidRange()`; no Accepted record |
| [`L1AcceptedFinalityVerifier.authenticateAcceptedFinality`](https://github.com/metisl2/metis/blob/157a98c4243431f350adee215e8da4361754029c/contracts/contracts/l1/L1AcceptedFinalityVerifier.sol#L40) | Constructor argument `verifier_`, stored as immutable `verifier`; must differ from `settlement.rangeVerifier()` ([`L1AcceptedFinalityVerifier.sol:25-28`](https://github.com/metisl2/metis/blob/157a98c4243431f350adee215e8da4361754029c/contracts/contracts/l1/L1AcceptedFinalityVerifier.sol#L25-L28)) | `verifier.verify(values, proof)` with `values = abi.encode(network, settlement, instance, profile, checkpoint, acceptedID)` ([`L1AcceptedFinalityVerifier.sol:43-51`](https://github.com/metisl2/metis/blob/157a98c4243431f350adee215e8da4361754029c/contracts/contracts/l1/L1AcceptedFinalityVerifier.sol#L43-L51)) | Reverts `InvalidEvidence()`; `isAcceptedFinalized` unchanged |

```text
Prover ──acceptRange(manifest, lengths, openings, v, proof)──► L1Settlement (proxy)
           L1Settlement checks permission, anchors, coverage, KZG, checkpoint
           └─► MetisZkmProofVerifier(range).verify(abi.encode(v), proof)
                 └─► ZKMVerifierGateway.verifyProof(aggregationVKey, abi.encode(v), proof)
                       └─► v2.1.0 Groth16/PLONK verifier or ZirenShrinkZKMVerifier

Anyone ──authenticateAcceptedFinality(acceptedID, checkpoint, proof)──► L1AcceptedFinalityVerifier
           └─► MetisZkmProofVerifier(finality).verify(values, proof)
                 └─► ZKMVerifierGateway.verifyProof(finalityVKey, values, proof) ─► …
```

Both callers hold the address as an immutable set at construction, so this
contract must be deployed first and its address passed to the `L1Settlement`
implementation constructor and to `L1AcceptedFinalityVerifier`. Pointing either
at another verifier address needs a new `L1Settlement` implementation behind its
proxy, or a new `L1AcceptedFinalityVerifier`.

## Deployment

Deploy one instance per statement; `L1AcceptedFinalityVerifier` requires a
verifier distinct from the range verifier.

| Instance | `programVKey` | Caller | Public values the guest commits |
| --- | --- | --- | --- |
| Range | Aggregation guest | `L1Settlement.rangeVerifier` (immutable) | `abi.encode(SettlementPublicValues)` (`src/SettlementTypes.sol`) |
| Accepted finality | Accepted Finality guest | `L1AcceptedFinalityVerifier.verifier` (immutable) | `abi.encode(network, settlement, instance, profile, checkpointID, acceptedID)` |

## Trust

`L1Settlement` fixes its verifier address, but the owner here can replace the
program key and the Ziren verifier, and the gateway owner can add routes. Either
can change which proofs settle. Put the owner behind a multisig and a timelock
longer than the withdrawal delay, or call `transferOwnership(address(0))` to
freeze the configuration; a frozen instance is then upgraded only by a new
`L1Settlement` implementation, as the Metis specification intends.

## Tests

```sh
git submodule update --init --recursive
forge test --root contracts/metis-proof-verifier
```

The tests encode a `SettlementPublicValues`, accept a proof of the configured
program through a mock `IZKMVerifierWithHash`, called directly and through a
real `ZKMVerifierGateway` (unknown and frozen routes are refused), and return
false for tampered public values or proof and for another program key.
