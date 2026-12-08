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

    /// `SettlementRange.sol`: what a prover claims in `acceptRange`, the
    /// settlement public values `L1Settlement` cannot derive from its own
    /// state. The contract fills in its network, instance and profile, its
    /// current anchor as the parent and the commitment to the Batches.
    #[derive(Debug, PartialEq, Eq)]
    struct SettlementClaim {
        bytes32 replay;
        bytes32 historyCheckpointID;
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
        function proofPublicValues(bytes32 configName, bytes32 batch, SettlementClaim calldata claim) external view returns (bytes memory);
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
            SettlementClaim calldata claim,
            bytes calldata proof
        ) external;
    }

    #[sol(rpc)]
    interface IHistoryRegistry {
        event CheckpointRegistered(bytes32 indexed id, uint64 epoch, uint64 slot, bytes32 blockRoot, bytes32 stateRoot);
        function registered(bytes32 id) external view returns (bool);
        function network() external view returns (bytes32);
        function instance() external view returns (bytes32);
        function historyProfile() external view returns (bytes32);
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

/// The claim `acceptRange` takes for the aggregation guest's output. The
/// rest of what the guest commits is not submitted: `L1Settlement` builds it
/// from its own state and the named proof configuration.
pub fn settlement_claim(guest: &metis_aggregation::SettlementPublicValues) -> SettlementClaim {
    SettlementClaim {
        replay: guest.replay,
        historyCheckpointID: guest.historyCheckpointID,
        post: guest.post.clone().into(),
    }
}
