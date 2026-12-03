// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IZKMVerifier} from "@zkm-contracts/IZKMVerifier.sol";
import {IProofVerifier} from "./IProofVerifier.sol";
import {SettlementPublicValues} from "./SettlementTypes.sol";

/// @title MetisZkmProofVerifier
/// @notice Ziren proof verification for Metis `L1Settlement`, as its
///         `IProofVerifier`. Every settlement check (prover permission, parent
///         anchor, height continuity, DA coverage, KZG openings, history
///         checkpoint, Accepted record) stays in `L1Settlement`; this contract
///         adds only what it lacks: verifying the Ziren proof of the
///         aggregation guest under a named configuration.
/// @dev Configurations are managed as in OP Succinct's `OPSuccinctL2OutputOracle`:
///      the owner adds named `MetisZkmConfig`s (aggregation key, range and DA
///      key commitments, rollup config hash), a genesis one is set at
///      construction, and the prover names the configuration its proof was made
///      under. `publicValues.rangeVkeyCommitment`, `publicValues.daVkeyCommitment`
///      and `publicValues.rollupConfigHash` must equal the configuration's, the guest commits exactly
///      `abi.encode(publicValues)`, and the proof must be of
///      `aggregationVkey`. `verifier` is a Ziren `IZKMVerifier`, normally the
///      `ZKMVerifierGateway` of zkm-contracts, which routes on the proof's
///      4-byte selector to the released Groth16/PLONK verifiers or to
///      `ZirenShrinkZKMVerifier`.
contract MetisZkmProofVerifier is IProofVerifier {
    /// @notice Configuration parameters for verification.
    struct MetisZkmConfig {
        /// @notice The Ziren program key of the aggregation guest.
        bytes32 aggregationVkey;
        /// @notice The commitment to the range guest key the aggregation guest
        ///         verified every range proof against.
        bytes32 rangeVkeyCommitment;
        /// @notice The commitment to the DA guest key the aggregation guest
        ///         verified every DA proof against.
        bytes32 daVkeyCommitment;
        /// @notice The hash of the Metis rollup config the guests replayed under.
        bytes32 rollupConfigHash;
    }

    /// @notice The name of the configuration set at construction.
    bytes32 public constant GENESIS_CONFIG_NAME = keccak256("metiszkm_genesis");

    /// @notice Account that may change the configuration; zero freezes it.
    address public owner;
    /// @notice Ziren verifier, normally the `ZKMVerifierGateway`.
    address public verifier;
    /// @notice Mapping of configuration names to MetisZkmConfig structs.
    mapping(bytes32 => MetisZkmConfig) public metisZkmConfigs;

    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event VerifierUpdated(address indexed oldVerifier, address indexed newVerifier);
    event MetisZkmConfigUpdated(
        bytes32 indexed configName,
        bytes32 aggregationVkey,
        bytes32 rangeVkeyCommitment,
        bytes32 daVkeyCommitment,
        bytes32 rollupConfigHash
    );
    event MetisZkmConfigDeleted(bytes32 indexed configName);

    error NotOwner();
    error InvalidVerifier();
    error EmptyConfigName();
    error ConfigAlreadyExists();
    error InvalidMetisZkmConfig();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    /// @param genesisConfig Stored under `GENESIS_CONFIG_NAME`.
    constructor(address owner_, address verifier_, MetisZkmConfig memory genesisConfig) {
        owner = owner_;
        emit OwnershipTransferred(address(0), owner_);
        _setVerifier(verifier_);
        _addMetisZkmConfig(GENESIS_CONFIG_NAME, genesisConfig);
    }

    /// @inheritdoc IProofVerifier
    /// @dev Returns false instead of reverting when the configuration is unknown,
    ///      does not match the public values, or the proof is rejected, so the
    ///      caller reports its own error.
    function verify(bytes32 configName, SettlementPublicValues calldata publicValues, bytes calldata proof)
        external
        view
        returns (bool)
    {
        MetisZkmConfig memory config = metisZkmConfigs[configName];
        if (!isValidMetisZkmConfig(config)) return false;
        if (
            publicValues.rangeVkeyCommitment != config.rangeVkeyCommitment
                || publicValues.daVkeyCommitment != config.daVkeyCommitment
                || publicValues.rollupConfigHash != config.rollupConfigHash
        ) return false;
        try IZKMVerifier(verifier).verifyProof(config.aggregationVkey, abi.encode(publicValues), proof) {
            return true;
        } catch {
            return false;
        }
    }

    /// @notice Validates that an MetisZkmConfig has all non-zero parameters.
    function isValidMetisZkmConfig(MetisZkmConfig memory config) public pure returns (bool) {
        return config.aggregationVkey != bytes32(0) && config.rangeVkeyCommitment != bytes32(0)
            && config.daVkeyCommitment != bytes32(0) && config.rollupConfigHash != bytes32(0);
    }

    /// @notice Creates an OP Succinct configuration; an existing name cannot be overwritten.
    function addMetisZkmConfig(
        bytes32 configName,
        bytes32 rollupConfigHash,
        bytes32 aggregationVkey,
        bytes32 rangeVkeyCommitment,
        bytes32 daVkeyCommitment
    ) external onlyOwner {
        _addMetisZkmConfig(
            configName,
            MetisZkmConfig({
                aggregationVkey: aggregationVkey,
                rangeVkeyCommitment: rangeVkeyCommitment,
                daVkeyCommitment: daVkeyCommitment,
                rollupConfigHash: rollupConfigHash
            })
        );
    }

    /// @notice Deletes an OP Succinct configuration.
    function deleteMetisZkmConfig(bytes32 configName) external onlyOwner {
        delete metisZkmConfigs[configName];
        emit MetisZkmConfigDeleted(configName);
    }

    /// @notice Replaces the Ziren verifier, for example to move to a new gateway.
    function updateVerifier(address verifier_) external onlyOwner {
        _setVerifier(verifier_);
    }

    /// @notice Transfers control; transferring to the zero address freezes the configuration.
    function transferOwnership(address owner_) external onlyOwner {
        emit OwnershipTransferred(owner, owner_);
        owner = owner_;
    }

    function _setVerifier(address verifier_) internal {
        if (verifier_.code.length == 0) revert InvalidVerifier();
        emit VerifierUpdated(verifier, verifier_);
        verifier = verifier_;
    }

    function _addMetisZkmConfig(bytes32 configName, MetisZkmConfig memory config) internal {
        if (configName == bytes32(0)) revert EmptyConfigName();
        if (isValidMetisZkmConfig(metisZkmConfigs[configName])) revert ConfigAlreadyExists();
        if (!isValidMetisZkmConfig(config)) revert InvalidMetisZkmConfig();
        metisZkmConfigs[configName] = config;
        emit MetisZkmConfigUpdated(
            configName,
            config.aggregationVkey,
            config.rangeVkeyCommitment,
            config.daVkeyCommitment,
            config.rollupConfigHash
        );
    }
}
