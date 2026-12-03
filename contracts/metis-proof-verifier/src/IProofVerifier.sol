// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @notice Metis `IProofVerifier` (metis `contracts/contracts/l1/IProofVerifier.sol`),
///         with the same signature. `L1Settlement.acceptRange` and
///         `L1AcceptedFinalityVerifier` call it and revert when it returns false.
interface IProofVerifier {
    /// @param publicValues Canonically encoded public inputs for the configured statement.
    /// @param proof Proof bytes in the verifier's format.
    /// @return Whether the verifier accepts the pair.
    function verify(bytes calldata publicValues, bytes calldata proof) external view returns (bool);
}
