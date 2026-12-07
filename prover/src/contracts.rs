//! Bindings for the Metis L1 contracts the service reads and calls
//! (Metis `feat/multi-batch-settlement`, `contracts/contracts/l1`).
use alloy::sol;

sol! {
    /// `BatchManifest.sol`.
    #[derive(Debug, PartialEq, Eq)]
    struct BatchManifest {
        bytes32 networkInstanceId;
        bytes32 settlementProfileId;
        bytes32 sourceProtocolProfileId;
        uint32 daCodecVersion;
        uint64 startHeight;
        uint64 endHeight;
        bytes32 parentBlockId;
        bytes32 lastBlockId;
        bytes32 replayCommitment;
        uint64 encodedLength;
        bytes32[] blobVersionedHashes;
    }

    /// `SettlementRange.sol`.
    #[derive(Debug, PartialEq, Eq)]
    struct OutboxCheckpoint {
        bool present;
        bytes32 identity;
        bytes32 root;
        uint64 count;
    }

    /// `SettlementRange.sol`.
    #[derive(Debug, PartialEq, Eq)]
    struct StateAnchor {
        uint64 consensusHeight;
        bytes32 consensusBlockID;
        bytes32 consensusStateRoot;
        uint64 executionHeight;
        bytes32 executionBlockHash;
        bytes32 executionStateRoot;
        OutboxCheckpoint outbox;
    }

    /// `SettlementRange.sol`: what `acceptRange` takes and hands to its
    /// verifier as `abi.encode(v)`.
    #[derive(Debug, PartialEq, Eq)]
    struct SettlementPublicValues {
        bytes32 network;
        bytes32 instance;
        bytes32 profile;
        bytes32 batch;
        bytes32 replay;
        bytes32 historyCheckpointID;
        StateAnchor parent;
        StateAnchor post;
    }

    #[sol(rpc)]
    interface IL1Settlement {
        event BatchRegistered(bytes32 indexed batchID, bytes manifest);
        event DAPublished(bytes32 indexed batchID, bytes32 indexed publicationID, uint32 blobOffset, bytes32[] versionedHashes);

        function latestAcceptedHeight() external view returns (uint64);
        function currentAnchor() external view returns (StateAnchor memory anchor);
        function network() external view returns (bytes32);
        function settlementInstance() external view returns (bytes32);
        function settlementProfile() external view returns (bytes32);
        function historyRegistry() external view returns (address);
        function rangeVerifier() external view returns (address);
        function proofPublicValues(bytes32 configName, SettlementPublicValues calldata v) external view returns (bytes memory);
        function proofConfigs(bytes32 configName) external view returns (
            bytes32 aggregationVkey,
            bytes32 rangeVkeyCommitment,
            bytes32 daVkeyCommitment,
            bytes32 rollupConfigHash
        );
        function outboxDomain() external view returns (bytes32);
        function successorOutboxDomain() external view returns (bytes32);
        function outboxActivationE() external view returns (uint64);
        function acceptRange(
            bytes32 configName,
            BatchManifest[] calldata manifests,
            uint32[][] calldata publicationLengths,
            SettlementPublicValues calldata v,
            bytes calldata proof
        ) external;
    }

    #[sol(rpc)]
    interface IHistoryRegistry {
        event CheckpointRegistered(bytes32 indexed id, uint64 epoch, uint64 slot, bytes32 blockRoot, bytes32 stateRoot);
        function registered(bytes32 id) external view returns (bool);
    }

    /// Metis `contracts/dev/l1/DevelopmentProofFixtures.sol`: accepts exactly
    /// the `(values, proof)` pairs its deployer pinned. Used in mock mode.
    #[sol(rpc)]
    interface IDevelopmentProofFixtures {
        function pin(bytes calldata values, bytes calldata proof) external;
        function verify(bytes calldata values, bytes calldata proof) external view returns (bool);
    }
}

impl From<StateAnchor> for metis_aggregation::StateAnchor {
    fn from(a: StateAnchor) -> Self {
        Self {
            consensusHeight: a.consensusHeight,
            consensusBlockID: a.consensusBlockID,
            consensusStateRoot: a.consensusStateRoot,
            executionHeight: a.executionHeight,
            executionBlockHash: a.executionBlockHash,
            executionStateRoot: a.executionStateRoot,
            outbox: metis_aggregation::OutboxCheckpoint {
                present: a.outbox.present,
                identity: a.outbox.identity,
                root: a.outbox.root,
                count: a.outbox.count,
            },
        }
    }
}

impl From<metis_aggregation::StateAnchor> for StateAnchor {
    fn from(a: metis_aggregation::StateAnchor) -> Self {
        Self {
            consensusHeight: a.consensusHeight,
            consensusBlockID: a.consensusBlockID,
            consensusStateRoot: a.consensusStateRoot,
            executionHeight: a.executionHeight,
            executionBlockHash: a.executionBlockHash,
            executionStateRoot: a.executionStateRoot,
            outbox: OutboxCheckpoint {
                present: a.outbox.present,
                identity: a.outbox.identity,
                root: a.outbox.root,
                count: a.outbox.count,
            },
        }
    }
}

/// The Metis `acceptRange` values for the aggregation guest's output. The
/// guest also commits the rollup configuration hash and both program key
/// commitments, which Metis's `SettlementPublicValues` does not carry.
pub fn settlement_values(
    guest: &metis_aggregation::SettlementPublicValues,
) -> SettlementPublicValues {
    SettlementPublicValues {
        network: guest.network,
        instance: guest.instance,
        profile: guest.profile,
        batch: guest.batch,
        replay: guest.replay,
        historyCheckpointID: guest.historyCheckpointID,
        parent: guest.parent.clone().into(),
        post: guest.post.clone().into(),
    }
}
