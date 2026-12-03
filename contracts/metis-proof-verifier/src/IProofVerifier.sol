// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {SettlementPublicValues} from "./SettlementTypes.sol";

/// @notice Range verifier interface for Metis `L1Settlement`. It replaces the
///         Metis `IProofVerifier.verify(bytes publicValues, bytes proof)`
///         (metis `contracts/contracts/l1/IProofVerifier.sol`): the public values
///         are a typed `SettlementPublicValues`, and the prover names the
///         verifier configuration its proof was made under, as OP Succinct's
///         `proposeL2Output` takes `_configName`. `L1Settlement.acceptRange` must
///         take `configName` from the prover, call
///         `rangeVerifier.verify(configName, v, proof)` instead of
///         `rangeVerifier.verify(abi.encode(v), proof)`, and revert when it returns false.
interface IProofVerifier {
    /// @param configName Name of the verifier configuration the proof was made under.
    /// @param publicValues Public inputs of one complete Batch.
    /// @param proof Proof bytes in the verifier's format.
    /// @return Whether the verifier accepts the proof.
    function verify(bytes32 configName, SettlementPublicValues calldata publicValues, bytes calldata proof)
        external
        view
        returns (bool);
}
