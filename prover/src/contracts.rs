//! Bindings for the Metis L1 contracts the service reads and calls
//! (`contracts/contracts/l1`: `L1Settlement`, `SettlementRange`,
//! `ZirenRangeVerifier`, `HistoryRegistry`), and the checks the service makes
//! against them before it proves and before it submits.
use alloy::sol;
use alloy_primitives::B256;
use alloy_sol_types::SolValue;
use anyhow::{Result, ensure};

sol! {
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
    /// state. The contract fills in its network, instance and profile and
    /// its current anchor as the parent.
    #[derive(Debug, PartialEq, Eq)]
    struct SettlementClaim {
        bytes32 batch;
        bytes32 replay;
        bytes32 historyCheckpointID;
        StateAnchor post;
    }

    /// `SettlementRange.sol` `SettlementPublicValues`: the eight fields
    /// `L1Settlement` hands its range verifier (`proofPublicValues`). The
    /// Ziren adapter extends them to the thirteen fields the aggregation
    /// proof commits (`metis_aggregation::SettlementPublicValues`).
    #[derive(Debug, PartialEq, Eq)]
    struct SettlementValues {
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
        event DAPublished(bytes32 indexed batchID, uint32 offset, uint32 count);

        function latestAcceptedHeight() external view returns (uint64);
        function currentAnchor() external view returns (StateAnchor memory anchor);
        function network() external view returns (bytes32);
        function settlementInstance() external view returns (bytes32);
        function settlementProfile() external view returns (bytes32);
        function historyRegistry() external view returns (address);
        function rangeVerifier() external view returns (address);
        function publishedBitmap(bytes32 batchID) external view returns (uint256);
        function PUBLISHED_BITMAP_SLOT() external view returns (uint256);
        function proofPublicValues(SettlementClaim calldata claim) external view returns (bytes memory);
        function outboxDomain() external view returns (bytes32);
        function successorOutboxDomain() external view returns (bytes32);
        function outboxActivationE() external view returns (uint64);
        function acceptRange(SettlementClaim calldata claim, bytes calldata proof) external;
    }

    /// `ZirenRangeVerifier.sol`: the range verifier of a settlement that
    /// takes Ziren proofs. Every value is immutable.
    #[sol(rpc)]
    interface IZirenRangeVerifier {
        function aggregationVkey() external view returns (bytes32);
        function rangeVkeyCommitment() external view returns (bytes32);
        function daVkeyCommitment() external view returns (bytes32);
        function signatureVkeyCommitment() external view returns (bytes32);
        function configHash() external view returns (bytes32);
        function profileID() external view returns (bytes32);
        function proofValues(address settlement, bytes calldata publicValues) external view returns (bytes memory);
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
/// rest of what the guest commits is not submitted: `L1Settlement` and its
/// range verifier build it from their own state.
pub fn settlement_claim(guest: &metis_aggregation::SettlementPublicValues) -> SettlementClaim {
    SettlementClaim {
        batch: guest.batch,
        replay: guest.replay,
        historyCheckpointID: guest.historyCheckpointID,
        post: guest.post.clone().into(),
    }
}

/// The eight fields `L1Settlement.proofPublicValues` returns for a claim, if
/// the settlement is the one the guest's output is about.
pub fn settlement_values(guest: &metis_aggregation::SettlementPublicValues) -> SettlementValues {
    SettlementValues {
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

/// What the service proves under, or what a range verifier pins: the
/// program keys and the rollup configuration hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Programs {
    /// On-chain key of the aggregation program (`aggregationVkey`).
    pub aggregation_vkey: B256,
    pub range_vkey: B256,
    pub da_vkey: B256,
    pub signature_vkey: B256,
    pub rollup_config_hash: B256,
}

/// Startup check: the settlement's Ziren range verifier (`pinned`, read from
/// its getters, and its `profileID`) verifies proofs of exactly the service's
/// programs (`own`) under the service's rollup configuration, for a
/// settlement of `settlement_profile`. A proof made under anything else
/// would be rejected by `acceptRange`, so the service does not start.
pub fn check_adapter(
    own: &Programs,
    pinned: &Programs,
    adapter_profile: B256,
    settlement_profile: B256,
) -> Result<()> {
    ensure!(
        pinned.rollup_config_hash == own.rollup_config_hash,
        "rollup config hash {} differs from the range verifier's {}",
        own.rollup_config_hash,
        pinned.rollup_config_hash
    );
    for (name, own, pinned) in [
        ("aggregation", own.aggregation_vkey, pinned.aggregation_vkey),
        ("range", own.range_vkey, pinned.range_vkey),
        ("DA", own.da_vkey, pinned.da_vkey),
        ("signature", own.signature_vkey, pinned.signature_vkey),
    ] {
        ensure!(
            own == pinned,
            "{name} program key {own} differs from the range verifier's {pinned}: \
             the ELF is not the one the settlement was deployed for"
        );
    }
    ensure!(
        adapter_profile == settlement_profile,
        "the range verifier's profile {adapter_profile} differs from the settlement's {settlement_profile}"
    );
    Ok(())
}

/// Pre-submission check. `guest` are the bytes the aggregation proof commits
/// (`abi.encode` of its thirteen fields), `public_values` what
/// `L1Settlement.proofPublicValues(claim)` returned for the claim built from
/// them, and `proof_values` what the range verifier's
/// `proofValues(settlement, public_values)` returned, when the verifier is
/// the Ziren adapter.
///
/// - The settlement's eight fields must be the guest's: its network,
///   instance and profile, the claim, and its current anchor as the parent.
/// - The adapter must verify the proof over exactly the bytes the proof
///   commits: the same fields with its caller as the settlement address, its
///   rollup config hash and its three program key commitments.
///
/// A real proof that fails either would be rejected on chain. Mock mode has
/// no adapter and pins `public_values`, so only the first applies.
pub fn check_submission(
    guest: &[u8],
    public_values: &[u8],
    proof_values: Option<&[u8]>,
) -> Result<()> {
    let decoded = metis_aggregation::SettlementPublicValues::abi_decode(guest)
        .map_err(|e| anyhow::anyhow!("aggregation public values: {e}"))?;
    ensure!(
        public_values == settlement_values(&decoded).abi_encode().as_slice(),
        "the settlement would verify other public values than the proof is about: \
         another network, instance, profile or parent anchor"
    );
    if let Some(proof_values) = proof_values {
        ensure!(
            proof_values == guest,
            "the range verifier would verify other values than the proof commits: \
             another settlement address, rollup config hash or program key"
        );
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloy_primitives::{Address, keccak256};
    use alloy_sol_types::{SolCall, SolEvent};

    pub(crate) fn anchor(h: u64) -> metis_aggregation::StateAnchor {
        metis_aggregation::StateAnchor {
            consensusHeight: h,
            consensusBlockID: B256::repeat_byte(h as u8),
            consensusStateRoot: B256::repeat_byte(2),
            executionHeight: h,
            executionBlockHash: B256::repeat_byte(3),
            executionStateRoot: B256::repeat_byte(4),
            outbox: metis_aggregation::OutboxCheckpoint {
                present: true,
                identity: B256::repeat_byte(5),
                root: B256::repeat_byte(6),
                count: 7,
            },
        }
    }

    pub(crate) fn guest() -> metis_aggregation::SettlementPublicValues {
        metis_aggregation::SettlementPublicValues {
            network: B256::repeat_byte(0x10),
            instance: B256::repeat_byte(0x11),
            settlement: Address::repeat_byte(0x19),
            profile: B256::repeat_byte(0x12),
            batch: B256::repeat_byte(0x13),
            replay: B256::repeat_byte(0x14),
            historyCheckpointID: B256::repeat_byte(0x15),
            rollupConfigHash: B256::repeat_byte(0x16),
            rangeVkeyCommitment: B256::repeat_byte(0x17),
            daVkeyCommitment: B256::repeat_byte(0x18),
            signatureVkeyCommitment: B256::repeat_byte(0x1a),
            parent: anchor(9),
            post: anchor(20),
        }
    }

    #[test]
    fn claim_is_what_the_settlement_cannot_derive() {
        let guest = guest();
        let claim = settlement_claim(&guest);
        // Same encoding as Metis's `SettlementClaim` built field by field.
        let expected = (
            guest.batch,
            guest.replay,
            guest.historyCheckpointID,
            StateAnchor::from(guest.post.clone()),
        )
            .abi_encode_params();
        assert_eq!(claim.abi_encode(), expected);
        assert_eq!(claim.abi_encode().len(), 13 * 32);
        assert_eq!(metis_aggregation::StateAnchor::from(claim.post), guest.post);
        // The settlement's values: 6 words and two anchors of 10.
        assert_eq!(settlement_values(&guest).abi_encode().len(), 26 * 32);
        // The guest's: 11 words and two anchors.
        assert_eq!(guest.abi_encode().len(), 31 * 32);
    }

    #[test]
    fn submission_needs_the_values_the_proof_commits() {
        type Change = fn(&mut metis_aggregation::SettlementPublicValues);
        let guest = guest();
        let committed = guest.abi_encode();
        let values = settlement_values(&guest).abi_encode();
        check_submission(&committed, &values, None).unwrap();
        check_submission(&committed, &values, Some(&committed)).unwrap();

        // The settlement moved on, or is another one.
        let settlement: [Change; 4] = [
            |v| v.parent.consensusHeight += 1,
            |v| v.network = B256::ZERO,
            |v| v.instance = B256::ZERO,
            |v| v.profile = B256::ZERO,
        ];
        for change in settlement {
            let mut other = guest.clone();
            change(&mut other);
            let error = check_submission(&committed, &settlement_values(&other).abi_encode(), None)
                .unwrap_err()
                .to_string();
            assert!(error.contains("the settlement would verify"), "{error}");
        }

        // The adapter pins another key, configuration or settlement address.
        let adapter: [Change; 5] = [
            |v| v.rollupConfigHash = B256::ZERO,
            |v| v.rangeVkeyCommitment = B256::ZERO,
            |v| v.daVkeyCommitment = B256::ZERO,
            |v| v.signatureVkeyCommitment = B256::ZERO,
            |v| v.settlement = Address::ZERO,
        ];
        for change in adapter {
            let mut other = guest.clone();
            change(&mut other);
            let error = check_submission(&committed, &values, Some(&other.abi_encode()))
                .unwrap_err()
                .to_string();
            assert!(error.contains("the range verifier would verify"), "{error}");
        }
        // Bytes that are not the guest's encoding.
        assert!(check_submission(&committed[1..], &values, None).is_err());
    }

    #[test]
    fn adapter_must_pin_the_service_programs() {
        let own = Programs {
            aggregation_vkey: B256::repeat_byte(1),
            range_vkey: B256::repeat_byte(2),
            da_vkey: B256::repeat_byte(3),
            signature_vkey: B256::repeat_byte(4),
            rollup_config_hash: B256::repeat_byte(5),
        };
        let profile = B256::repeat_byte(6);
        check_adapter(&own, &own, profile, profile).unwrap();
        let other = B256::repeat_byte(9);
        let cases = [
            (
                Programs {
                    aggregation_vkey: other,
                    ..own
                },
                "aggregation program key",
            ),
            (
                Programs {
                    range_vkey: other,
                    ..own
                },
                "range program key",
            ),
            (
                Programs {
                    da_vkey: other,
                    ..own
                },
                "DA program key",
            ),
            (
                Programs {
                    signature_vkey: other,
                    ..own
                },
                "signature program key",
            ),
            (
                Programs {
                    rollup_config_hash: other,
                    ..own
                },
                "rollup config hash",
            ),
        ];
        for (pinned, start) in cases {
            let error = check_adapter(&own, &pinned, profile, profile)
                .unwrap_err()
                .to_string();
            assert!(error.starts_with(start), "{error}");
        }
        assert!(
            check_adapter(&own, &own, other, profile)
                .unwrap_err()
                .to_string()
                .starts_with("the range verifier's profile")
        );
    }

    /// Directory of Metis's compiled contracts (`forge build`), if built.
    pub(crate) fn artifacts() -> Option<std::path::PathBuf> {
        let out =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../metis-v2/contracts/out");
        if out.join("L1Settlement.sol/L1Settlement.json").exists() {
            Some(out)
        } else {
            eprintln!("skipped: {} is not built", out.display());
            None
        }
    }

    /// The bindings name functions and events of Metis's compiled contracts:
    /// every selector and event topic used here is in their ABI. Skipped
    /// when the artifacts are not built.
    #[test]
    fn bindings_match_the_compiled_contracts() {
        let Some(out) = artifacts() else { return };
        fn kind(input: &serde_json::Value) -> String {
            let t = input["type"].as_str().unwrap();
            match t.strip_prefix("tuple") {
                Some(suffix) => {
                    let inner: Vec<String> = input["components"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(kind)
                        .collect();
                    format!("({}){suffix}", inner.join(","))
                }
                None => t.to_owned(),
            }
        }
        let signatures = |artifact: &str| -> Vec<String> {
            let json: serde_json::Value =
                serde_json::from_slice(&std::fs::read(out.join(artifact)).unwrap()).unwrap();
            json["abi"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|item| item["type"] == "function" || item["type"] == "event")
                .map(|item| {
                    let inputs: Vec<String> = item["inputs"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(kind)
                        .collect();
                    format!("{}({})", item["name"].as_str().unwrap(), inputs.join(","))
                })
                .collect()
        };
        // The binding's selector is the hash of its signature, so finding
        // the signature in the ABI is enough.
        macro_rules! has {
            ($abi:expr, $($item:ty),+ $(,)?) => {$(
                assert!(
                    $abi.iter().any(|s| s == <$item>::SIGNATURE),
                    "{} is not in the ABI",
                    <$item>::SIGNATURE
                );
            )+};
        }
        assert_eq!(
            IL1Settlement::acceptRangeCall::SELECTOR,
            keccak256(IL1Settlement::acceptRangeCall::SIGNATURE)[..4]
        );

        let abi = signatures("L1Settlement.sol/L1Settlement.json");
        use IL1Settlement::*;
        has!(
            abi,
            acceptRangeCall,
            proofPublicValuesCall,
            currentAnchorCall,
            publishedBitmapCall,
            PUBLISHED_BITMAP_SLOTCall,
            rangeVerifierCall,
            historyRegistryCall,
            IL1Settlement::networkCall,
            settlementInstanceCall,
            settlementProfileCall,
            outboxDomainCall,
            successorOutboxDomainCall,
            outboxActivationECall,
            latestAcceptedHeightCall,
            BatchRegistered,
            DAPublished,
        );
        let abi = signatures("ZirenRangeVerifier.sol/ZirenRangeVerifier.json");
        use IZirenRangeVerifier::*;
        has!(
            abi,
            proofValuesCall,
            aggregationVkeyCall,
            rangeVkeyCommitmentCall,
            daVkeyCommitmentCall,
            signatureVkeyCommitmentCall,
            configHashCall,
            profileIDCall,
        );
        let abi = signatures("HistoryRegistry.sol/HistoryRegistry.json");
        use IHistoryRegistry::*;
        has!(
            abi,
            registeredCall,
            instanceCall,
            historyProfileCall,
            IHistoryRegistry::networkCall,
            CheckpointRegistered,
        );
        let abi = signatures("DevelopmentProofFixtures.sol/DevelopmentProofFixtures.json");
        has!(
            abi,
            IDevelopmentProofFixtures::pinCall,
            IDevelopmentProofFixtures::verifyCall
        );
    }
}
