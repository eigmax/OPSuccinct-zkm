// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// Copies of the Metis settlement types (metis `contracts/contracts/l1/SettlementRange.sol`).
// `L1Settlement.acceptRange` passes `SettlementPublicValues` to its range
// verifier, and the aggregation guest must commit exactly `abi.encode` of it.
// `SettlementPublicValues` adds `rollupConfigHash`, `rangeVkeyCommitment` and
// `daVkeyCommitment`, which Metis `L1Settlement` does not have yet: it must
// declare the same struct and pass them through for the encodings to match.
//
// `L1Settlement` checks every field against its own state before calling the
// verifier; the proof attests what it cannot check: that replaying the Batches
// from `parent` yields `post`.
//
// One settlement covers k >= 1 contiguous Batches (metis branch
// `feat/multi-batch-settlement`). `batch`, `replay` and `openings` are left folds
// over the Batches: d_1 = x_1, d_j = keccak256(abi.encode(keccak256(tag), d_{j-1}, x_j)),
// with tags "METIS_BATCHES_V1", "METIS_REPLAYS_V1" and "METIS_OPENING_SETS_V1"
// (`chainDigest`; Rust `metis_da_blob::settlement::chain_digest`). For one Batch
// they are that Batch's own values.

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

/// @dev Public inputs `L1Settlement.acceptRange` verifies for one or more complete contiguous Batches.
struct SettlementPublicValues {
    /// @dev Metis network instance ID; must equal `L1Settlement.network`.
    bytes32 network;
    /// @dev Settlement instance ID, separating deployments on one network; must
    ///      equal `L1Settlement.settlementInstance`.
    bytes32 instance;
    /// @dev Settlement profile ID, the rule version settled under; must equal
    ///      `L1Settlement.settlementProfile`.
    bytes32 profile;
    /// @dev Fold of the BatchIDs, each `keccak256(abi.encode(keccak256("METIS_BATCH_V1"), manifest))`
    ///      of a registered `BatchManifest` (heights, endpoint block IDs, DA codec,
    ///      blob versioned hashes). Stored as the Accepted record's `batchID`.
    bytes32 batch;
    /// @dev Fold of the manifests' `replayCommitment`s, each a hash chain over a
    ///      Batch's block records, started from (instance, start and end heights,
    ///      parent block ID). The guests replay exactly these records in this order.
    bytes32 replay;
    /// @dev Fold of each Batch's `keccak256(abi.encode(keccak256("METIS_OPENINGS_V1"), positions))`
    ///      over one KZG opening (versioned hash, z, y) per blob, which `L1Settlement`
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
    /// @dev DA program key commitment the aggregation guest verified every DA proof against.
    bytes32 daVkeyCommitment;
    /// @dev Starting state; must equal `L1Settlement.currentAnchor()`, the last
    ///      Accepted post-state, so settlement extends the accepted chain only.
    StateAnchor parent;
    /// @dev State after the last Batch; its consensus height and block ID are the
    ///      last manifest's end. Recorded as Accepted and the next `parent`.
    StateAnchor post;
}
