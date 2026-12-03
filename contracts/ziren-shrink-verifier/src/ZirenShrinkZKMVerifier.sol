// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IZKMVerifier, IZKMVerifierWithHash} from "@zkm-contracts/IZKMVerifier.sol";

/// @notice The complete generated shrink entry (`CompiledTerminalVerifier`).
interface IZirenShrinkTerminal {
    function verify(bytes calldata wire, bytes32 outputDigest) external view returns (bool);
}

/// @title ZirenShrinkZKMVerifier
/// @notice Serves an approved `CompactShrink<Keccak256Suite>` terminal behind the
///         `zkm-contracts` `IZKMVerifier` interface, so `ZKMVerifierGateway` can
///         route shrink proofs next to the released Groth16 and Plonk verifiers.
/// @dev `proofBytes` is the 4-byte selector (the first 4 bytes of `VERIFIER_HASH`)
///      followed by the shrink wire packet. The output digest is
///      `sha256(publicValues)` (Ziren `PublicValues::hash`), unmasked, as the
///      terminal expects. The terminal pins the application key and recursion root
///      itself; `programVKey` must equal the key this adapter was approved for, so
///      a caller configured for another program is refused instead of silently
///      checked against the pinned one. The gateway holds one route per selector,
///      so a new shrink profile or application key needs a new selector and adapter.
contract ZirenShrinkZKMVerifier is IZKMVerifierWithHash {
    error WrongVerifierSelector(bytes4 received, bytes4 expected);
    error WrongProgramVKey(bytes32 received, bytes32 expected);
    error InvalidProof();

    IZirenShrinkTerminal public immutable terminal;
    bytes32 public immutable programVKey;

    constructor(IZirenShrinkTerminal terminal_, bytes32 programVKey_) {
        require(address(terminal_).code.length != 0, "terminal");
        require(programVKey_ != bytes32(0), "program key");
        terminal = terminal_;
        programVKey = programVKey_;
    }

    function VERSION() external pure returns (string memory) {
        return "compact-shrink-keccak256-v1";
    }

    /// @inheritdoc IZKMVerifierWithHash
    function VERIFIER_HASH() public pure returns (bytes32) {
        return keccak256("ZIREN_COMPACT_SHRINK_KECCAK256_V1");
    }

    /// @inheritdoc IZKMVerifier
    function verifyProof(bytes32 programVKey_, bytes calldata publicValues, bytes calldata proofBytes)
        external
        view
    {
        if (proofBytes.length < 4) revert InvalidProof();
        bytes4 received = bytes4(proofBytes[:4]);
        bytes4 expected = bytes4(VERIFIER_HASH());
        if (received != expected) revert WrongVerifierSelector(received, expected);
        if (programVKey_ != programVKey) revert WrongProgramVKey(programVKey_, programVKey);
        if (!terminal.verify(proofBytes[4:], sha256(publicValues))) revert InvalidProof();
    }
}
