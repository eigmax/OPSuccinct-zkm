# Metis proof verifier

`MetisZkmProofVerifier` is the Ziren-backed range verifier for Metis
settlement (DA/ZK specification V2.0.6), used as the range verifier of
[`L1Settlement`](https://github.com/metisl2/metis/blob/157a98c4243431f350adee215e8da4361754029c/contracts/contracts/l1/L1Settlement.sol).

Metis [`L1Settlement.acceptRange`](https://github.com/metisl2/metis/blob/157a98c4243431f350adee215e8da4361754029c/contracts/contracts/l1/L1Settlement.sol#L281) already checks everything about a Batch except
the proof itself, then calls `rangeVerifier.verify(abi.encode(publicValues), proof)`.
The repository ships only a mock verifier. This contract takes the public values
typed instead (see [Interface](#interface)). This contract supplies the missing
part and nothing else:

| Check | Where |
| --- | --- |
| Prover permission (`authorizedProvers`) | `L1Settlement` |
| Parent anchor equals the current Accepted state; the first Batch starts at `latestAcceptedHeight + 1`, each next Batch at the previous end + 1 with matching block IDs | `L1Settlement` |
| Manifests, folded BatchID / replay digests, at most 16 Batches of one source profile, heights, execution and Outbox bounds | `L1Settlement` |
| Publication coverage of every blob's versioned hash | `L1Settlement` |
| Each blob's KZG commitment matches its versioned hash and opens to the blob the guest decoded | DA guest, inside the proof |
| History checkpoint registered | `L1Settlement` + `HistoryRegistry` |
| Atomic Accepted record and cursor | `L1Settlement` |
| **Named configuration exists; its range and DA key commitments and rollup config hash match the public values** | **`MetisZkmProofVerifier`** |
| **Ziren proof of the configuration's aggregation key over the exact public values** | **`MetisZkmProofVerifier`** |

`verify(configName, publicValues, proof)` calls
`IZKMVerifier(verifier).verifyProof(config.aggregationVkey, abi.encode(publicValues), proof)` and returns
false if it reverts, so the caller reports its own error. `verifier` is normally
the `ZKMVerifierGateway` of
[zkm-contracts](https://github.com/ProjectZKM/zkm-contracts): it routes on the
proof's 4-byte selector to the released Ziren v2.1.0 Groth16/PLONK verifiers or
to [`ZirenShrinkZKMVerifier`](../ziren-shrink-verifier/). Each checks the proof
against `sha256` of the committed bytes.

## Interface

`src/IProofVerifier.sol` changes the Metis
`verify(bytes publicValues, bytes proof)` to

```solidity
function verify(bytes32 configName, SettlementPublicValues calldata publicValues, bytes calldata proof)
    external view returns (bool);
```

- `configName` names the configuration the proof was made under, as OP Succinct's
  `proposeL2Output` takes `_configName`.
- `publicValues` is typed: the contract reads its fields by name. The guest still
  commits `abi.encode(publicValues)`, which this contract computes for the Ziren
  verifier. Compared with passing the encoded bytes, a call costs about 800 gas
  more, negligible next to proof verification.

Metis must adopt it: `L1Settlement.acceptRange` takes `configName` from the
prover and calls `rangeVerifier.verify(configName, v, proof)` instead of
`rangeVerifier.verify(abi.encode(v), proof)`. `SettlementPublicValues` gains
`rollupConfigHash`, `rangeVkeyCommitment` and `daVkeyCommitment`
(`src/SettlementTypes.sol`), which the prover fills.

## Configurations

Configurations are managed as `opSuccinctConfigs` in OP Succinct's
`OPSuccinctL2OutputOracle`, under Metis ZKM names:

```solidity
struct MetisZkmConfig {
    bytes32 aggregationVkey;      // Ziren key of the aggregation guest
    bytes32 rangeVkeyCommitment;  // range guest key the aggregation guest verified range proofs against
    bytes32 daVkeyCommitment;     // DA guest key the aggregation guest verified DA proofs against
    bytes32 rollupConfigHash;     // Metis rollup config the guests replayed under
}
mapping(bytes32 => MetisZkmConfig) public metisZkmConfigs;
bytes32 public constant GENESIS_CONFIG_NAME = keccak256("metiszkm_genesis");
```

| | OP Succinct | Here |
| --- | --- | --- |
| Genesis config | Set in `initialize` | Set in the constructor |
| Storage | `opSuccinctConfigs`, genesis name `keccak256("opsuccinct_genesis")` | `metisZkmConfigs`, genesis name `keccak256("metiszkm_genesis")` |
| Add | `addOpSuccinctConfig(name, rollupConfigHash, aggregationVkey, rangeVkeyCommitment)`; name non-zero, not already present, all fields non-zero | `addMetisZkmConfig(name, rollupConfigHash, aggregationVkey, rangeVkeyCommitment, daVkeyCommitment)`, same rules; op-succinct has no DA program |
| Delete | `deleteOpSuccinctConfig(name)` | `deleteMetisZkmConfig(name)` |
| Valid | `isValidOpSuccinctConfig`: all fields non-zero | `isValidMetisZkmConfig`, same rule |
| Events | `OpSuccinctConfigUpdated`, `OpSuccinctConfigDeleted` | `MetisZkmConfigUpdated`, `MetisZkmConfigDeleted` |
| Use | Oracle writes the config's `rangeVkeyCommitment` and `rollupConfigHash` into `AggregationOutputs` and verifies against `aggregationVkey` | `publicValues` must carry the config's `rangeVkeyCommitment`, `daVkeyCommitment` and `rollupConfigHash`; the proof is verified against `aggregationVkey` |
| Rejection | Reverts | Returns false; `L1Settlement` reverts `InvalidRange()` |

A guest upgrade adds a configuration under a new name; provers switch to it,
and the old one is deleted once no proof uses it. Both can be accepted during
the rollout.

## Callers

Only `L1Settlement` calls `verify`; provers and users never call it directly. Links point to metis
[`157a98c`](https://github.com/metisl2/metis/tree/157a98c4243431f350adee215e8da4361754029c/contracts/contracts/l1).

| Caller | Wired in | Call | On `false` |
| --- | --- | --- | --- |
| [`L1Settlement.acceptRange`](https://github.com/metisl2/metis/blob/157a98c4243431f350adee215e8da4361754029c/contracts/contracts/l1/L1Settlement.sol#L281) | Constructor argument `verifier` of the `L1Settlement` implementation, stored as immutable `rangeVerifier` ([`L1Settlement.sol:124-142`](https://github.com/metisl2/metis/blob/157a98c4243431f350adee215e8da4361754029c/contracts/contracts/l1/L1Settlement.sol#L124-L142)) | Today `rangeVerifier.verify(abi.encode(v), proof)`, to become `rangeVerifier.verify(configName, v, proof)` ([`L1Settlement.sol:321`](https://github.com/metisl2/metis/blob/157a98c4243431f350adee215e8da4361754029c/contracts/contracts/l1/L1Settlement.sol#L321)) | Reverts `InvalidRange()`; no Accepted record |

```text
Prover ──acceptRange(manifests[], lengths[][], v, configName, proof)──► L1Settlement (proxy)
           L1Settlement checks permission, anchors, Batch count and profile, coverage, checkpoint
           └─► MetisZkmProofVerifier.verify(configName, v, proof)
                 config = metisZkmConfigs[configName]; checks it is valid and that
                 v.rangeVkeyCommitment, v.daVkeyCommitment, v.rollupConfigHash equal the config's
                 └─► ZKMVerifierGateway.verifyProof(config.aggregationVkey, abi.encode(v), proof)
                       └─► v2.1.0 Groth16/PLONK verifier or ZirenShrinkZKMVerifier
```

`L1Settlement` holds the address as an immutable set at construction, so this
contract must be deployed first and its address passed to the `L1Settlement`
implementation constructor. Pointing it at another verifier address needs a new
`L1Settlement` implementation behind its proxy.

[`L1AcceptedFinalityVerifier`](https://github.com/metisl2/metis/blob/157a98c4243431f350adee215e8da4361754029c/contracts/contracts/l1/L1AcceptedFinalityVerifier.sol) takes the Metis `IProofVerifier`
(`verify(bytes, bytes)`), distinct from the range verifier, and passes
`abi.encode(network, settlement, instance, profile, checkpoint, acceptedID)`.
This contract does not implement that signature; the Accepted Finality guest
needs its own verifier.

## Deployment

| Constructor argument | Value |
| --- | --- |
| `owner_` | Multisig behind a timelock, or zero to freeze (see Trust) |
| `verifier_` | `ZKMVerifierGateway` |
| `genesisConfig` | `MetisZkmConfig` stored under `GENESIS_CONFIG_NAME` |

The aggregation guest commits exactly `abi.encode(SettlementPublicValues)`
(`src/SettlementTypes.sol`); pass the deployed address as the `L1Settlement`
implementation's `verifier`.

## Trust

`L1Settlement` fixes its verifier address, but the owner here can replace the
configurations and the Ziren verifier, and the gateway owner
can add routes. Either can change which proofs settle. Put the owner behind a multisig and a timelock
longer than the withdrawal delay, or call `transferOwnership(address(0))` to
freeze the configuration; a frozen instance is then upgraded only by a new
`L1Settlement` implementation, as the Metis specification intends.

## Tests

```sh
git submodule update --init --recursive
forge test --root contracts/metis-proof-verifier
```

The tests build a `SettlementPublicValues`, check the interface selector and the
genesis configuration, accept a proof through a mock `IZKMVerifierWithHash`,
called directly and through a real `ZKMVerifierGateway` (unknown and frozen
routes are refused), and return false for tampered public values or proof. They
also cover configurations: an unknown name, another range or DA key commitment
or another rollup config hash is refused; an added configuration verifies against
its own aggregation key and stops verifying once deleted; existing, empty or
incomplete configurations cannot be added; only the owner manages them.
