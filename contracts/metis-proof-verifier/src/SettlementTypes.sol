// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// Copies of the Metis settlement types (metis `contracts/contracts/l1/SettlementRange.sol`).
// `L1Settlement.acceptRange` passes `SettlementPublicValues` to its range
// verifier, and the aggregation guest must commit exactly `abi.encode` of it.
// `SettlementPublicValues` adds `rollupConfigHash` and `rangeVkeyCommitment`,
// which Metis `L1Settlement` does not have yet: it must declare the same struct
// and fill both fields for the encodings to match.

/// @dev Execution Outbox commitment. When absent, the identity, root and count are zero.
struct OutboxCheckpoint {
    bool present;
    bytes32 identity;
    bytes32 root;
    uint64 count;
}

/// @dev Couples a consensus state with its execution state and Outbox checkpoint.
struct StateAnchor {
    uint64 consensusHeight;
    bytes32 consensusBlockID;
    bytes32 consensusStateRoot;
    uint64 executionHeight;
    bytes32 executionBlockHash;
    bytes32 executionStateRoot;
    OutboxCheckpoint outbox;
}

/// @dev Public inputs `L1Settlement.acceptRange` verifies for one complete Batch.
struct SettlementPublicValues {
    bytes32 network;
    bytes32 instance;
    bytes32 profile;
    bytes32 batch;
    bytes32 replay;
    bytes32 openings;
    bytes32 historyCheckpointID;
    /// @dev Hash of the Metis rollup configuration the guests replayed under.
    bytes32 rollupConfigHash;
    /// @dev Range program key commitment the aggregation guest verified every range proof against.
    bytes32 rangeVkeyCommitment;
    StateAnchor parent;
    StateAnchor post;
}
