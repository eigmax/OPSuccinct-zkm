// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IZKMVerifier} from "@zkm-contracts/IZKMVerifier.sol";
import {IProofVerifier} from "./IProofVerifier.sol";

/// @title MetisZkmProofVerifier
/// @notice Ziren proof verification for Metis `L1Settlement`, as its
///         `IProofVerifier`. Every settlement check (prover permission, parent
///         anchor, height continuity, DA coverage, KZG openings, history
///         checkpoint, Accepted record) stays in `L1Settlement`; this contract
///         adds only what it lacks: verifying the Ziren proof of one program.
/// @dev `publicValues` are the exact bytes the caller verifies, such as
///      `abi.encode(SettlementPublicValues)` from `acceptRange`; the guest must
///      commit exactly these bytes, so the digest is `sha256(publicValues)`.
///      `verifier` is a Ziren `IZKMVerifier`, normally the `ZKMVerifierGateway`
///      of zkm-contracts, which routes on the proof's 4-byte selector to the
///      released Groth16/PLONK verifiers or to `ZirenShrinkZKMVerifier`.
///      Deploy one instance per statement: one for `L1Settlement.rangeVerifier`
///      (aggregation guest), a distinct one for `L1AcceptedFinalityVerifier`.
contract MetisZkmProofVerifier is IProofVerifier {
    /// @notice Account that may replace the program key or verifier; zero freezes both.
    address public owner;
    /// @notice Ziren verifier, normally the `ZKMVerifierGateway`.
    address public verifier;
    /// @notice Ziren program key of the guest whose proofs are accepted.
    bytes32 public programVKey;

    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event VerifierUpdated(address indexed oldVerifier, address indexed newVerifier);
    event ProgramVKeyUpdated(bytes32 oldProgramVKey, bytes32 newProgramVKey);

    error NotOwner();
    error InvalidVerifier();
    error InvalidProgramVKey();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor(address owner_, address verifier_, bytes32 programVKey_) {
        owner = owner_;
        emit OwnershipTransferred(address(0), owner_);
        _setVerifier(verifier_);
        _setProgramVKey(programVKey_);
    }

    /// @inheritdoc IProofVerifier
    /// @dev Returns false instead of reverting when the Ziren verifier rejects,
    ///      so the caller reports its own error.
    function verify(bytes calldata publicValues, bytes calldata proof) external view returns (bool) {
        try IZKMVerifier(verifier).verifyProof(programVKey, publicValues, proof) {
            return true;
        } catch {
            return false;
        }
    }

    /// @notice Replaces the Ziren verifier, for example to move to a new gateway.
    function updateVerifier(address verifier_) external onlyOwner {
        _setVerifier(verifier_);
    }

    /// @notice Replaces the accepted program, for example after a guest upgrade.
    function updateProgramVKey(bytes32 programVKey_) external onlyOwner {
        _setProgramVKey(programVKey_);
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

    function _setProgramVKey(bytes32 programVKey_) internal {
        if (programVKey_ == bytes32(0)) revert InvalidProgramVKey();
        emit ProgramVKeyUpdated(programVKey, programVKey_);
        programVKey = programVKey_;
    }
}
