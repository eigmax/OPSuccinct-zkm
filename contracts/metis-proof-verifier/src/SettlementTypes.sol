// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// Copies of the Metis settlement types (metis `contracts/contracts/l1/SettlementRange.sol`).
// `L1Settlement.acceptRange` passes `SettlementPublicValues` to its range
// verifier, and the aggregation guest must commit exactly `abi.encode` of it.
// `SettlementPublicValues` adds `rollupConfigHash` and `rangeVkeyCommitment`,
// which Metis `L1Settlement` does not have yet: it must declare the same struct
// and fill both fields for the encodings to match.
//
// `L1Settlement` checks every field against its own state before calling the
// verifier; the proof attests what it cannot check: that replaying the Batch
// from `parent` yields `post`.

/// @dev Execution Outbox commitment (L2-to-L1 messages, such as withdrawals).
///      When absent, the identity, root and count are zero.
struct OutboxCheckpoint {
    /// @dev Whether the Outbox is active at this execution height. Once present
    ///      it stays present.
    bool present;
    /// @dev Outbox domain; must equal `L1Settlement.outboxDomainAt(executionHeight)`,
    ///      which can switch to a successor domain at a set execution height.
    bytes32 identity;
    /// @dev Merkle root of the messages; withdrawals are proved against it.
    ///      Unchanged while `count` is unchanged within one domain.
    bytes32 root;
    /// @dev Number of messages; never decreases within one domain.
    uint64 count;
}

/// @dev Couples a consensus state with its execution state and Outbox checkpoint.
struct StateAnchor {
    /// @dev Metis consensus block height.
    uint64 consensusHeight;
    /// @dev Metis consensus block ID; matched against the manifest's
    ///      `parentBlockId` (parent) or `lastBlockId` (post).
    bytes32 consensusBlockID;
    /// @dev Consensus state root.
    bytes32 consensusStateRoot;
    /// @dev Execution (EVM) block height. Never decreases, and grows by at most
    ///      one per consensus block.
    uint64 executionHeight;
    /// @dev Execution block hash; unchanged when the execution height is unchanged.
    bytes32 executionBlockHash;
    /// @dev Execution state root; unchanged when the execution height is unchanged.
    bytes32 executionStateRoot;
    /// @dev Outbox commitment at this execution height.
    OutboxCheckpoint outbox;
}

/// @dev Public inputs `L1Settlement.acceptRange` verifies for one complete Batch.
struct SettlementPublicValues {
    /// @dev Metis network instance ID; must equal `L1Settlement.network`.
    bytes32 network;
    /// @dev Settlement instance ID, separating deployments on one network; must
    ///      equal `L1Settlement.settlementInstance`.
    bytes32 instance;
    /// @dev Settlement profile ID, the rule version settled under; must equal
    ///      `L1Settlement.settlementProfile`.
    bytes32 profile;
    /// @dev BatchID, `keccak256(abi.encode(keccak256("METIS_BATCH_V1"), manifest))`
    ///      of a registered `BatchManifest` (heights, endpoint block IDs, DA codec,
    ///      blob versioned hashes).
    bytes32 batch;
    /// @dev The manifest's `replayCommitment`: a hash chain over the Batch's
    ///      block records, started from (instance, start and end heights, parent
    ///      block ID). The guest replays exactly these records in this order.
    bytes32 replay;
    /// @dev `keccak256(abi.encode(keccak256("METIS_OPENINGS_V1"), positions))` of
    ///      one KZG opening (versioned hash, z, y) per blob, which `L1Settlement`
    ///      verifies through the `0x0A` precompile. The guest evaluates each blob
    ///      at z and checks y, binding the data it read to the published blobs.
    bytes32 openings;
    /// @dev Finalized Beacon checkpoint registered in `HistoryRegistry`; every
    ///      L1 history fact the guest uses is proved against it.
    bytes32 historyCheckpointID;
    /// @dev Hash of the Metis rollup configuration the guests replayed under.
    bytes32 rollupConfigHash;
    /// @dev Range program key commitment the aggregation guest verified every range proof against.
    bytes32 rangeVkeyCommitment;
    /// @dev Starting state; must equal `L1Settlement.currentAnchor()`, the last
    ///      Accepted post-state, so settlement extends the accepted chain only.
    StateAnchor parent;
    /// @dev State after the Batch; its consensus height and block ID are the
    ///      manifest's end. Recorded as Accepted and the next `parent`.
    StateAnchor post;
}
