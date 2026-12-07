//! The Metis aggregation guest: joins the DA proofs of m >= 1 contiguous
//! Batches and the range proofs covering them into one settlement proof whose
//! public values are `abi.encode(SettlementPublicValues)`, the bytes Metis
//! `L1Settlement.acceptRange` verifies the proof over (`proofPublicValues`)
//! (`docs/zkop/zk-metis-v5.md` §7.4).
//!
//! It checks:
//!
//! - every DA proof under the DA program key and every range proof under the
//!   range program key, and commits both keys;
//! - the same network, settlement instance and profile everywhere, and one
//!   rollup config hash across the range proofs;
//! - consecutive Batches: heights continue and each Batch's parent BlockID is
//!   the previous Batch's last BlockID;
//! - within each Batch, its range proofs start at the Batch's initial replay
//!   accumulator and parent BlockID, chain accumulators without gaps, and end
//!   at the Batch's `replayCommitment` and last BlockID; since both the DA and
//!   the range guests accumulate the records they read from the same A0 to the
//!   same end, they read the same records;
//! - every range proof's post-state equals the next one's parent state, in all
//!   fields, also across Batches;
//! - every range proof's History Facts list matches its digest; the lists are
//!   merged into one sorted set.
//!
//! **Not yet implemented: authenticating the merged History Facts under a
//! finalized Ethereum checkpoint.** Metis has not defined the facts' encoding,
//! their digest, or the checkpointID derivation (v5 §10 item 6). Until it does,
//! `historyCheckpointID` is taken from the input without proof, and the L1
//! facts the range proofs consumed are not authenticated. The guest must not be
//! used in production before [`authenticate_history`] is implemented.
use alloy_primitives::{B256, keccak256};
use alloy_sol_types::{SolValue, sol};
use anyhow::{Result, anyhow, ensure};
use metis_da::DaPublicValues;
use serde::{Deserialize, Serialize};

mod words;
pub use words::{decode_da, decode_range};

sol! {
    /// Same as metis `SettlementRange.sol`.
    #[derive(Debug, PartialEq, Eq)]
    struct OutboxCheckpoint {
        bool present;
        bytes32 identity;
        bytes32 root;
        uint64 count;
    }

    /// Same as metis `SettlementRange.sol`.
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

    /// The aggregation guest's public values, committed as
    /// `abi.encode(SettlementPublicValues)`; field for field metis
    /// `SettlementProofValues` (`SettlementRange.sol`).
    #[derive(Debug, PartialEq, Eq)]
    struct SettlementPublicValues {
        bytes32 network;
        bytes32 instance;
        bytes32 profile;
        bytes32 batch;
        bytes32 replay;
        bytes32 historyCheckpointID;
        bytes32 rollupConfigHash;
        bytes32 rangeVkeyCommitment;
        bytes32 daVkeyCommitment;
        StateAnchor parent;
        StateAnchor post;
    }

    /// Public values of a range proof, committed as `abi.encode(RangePublicValues)`:
    /// replaying the records of heights `startHeight..=endHeight` of one Batch from
    /// `parent` yields `post` (Metis `proof.md` §9.1 `StateProofOutput`).
    #[derive(Debug, PartialEq, Eq)]
    struct RangePublicValues {
        /// Metis network instance ID.
        bytes32 network;
        /// Settlement instance ID.
        bytes32 instance;
        /// Settlement profile ID.
        bytes32 profile;
        /// BatchID of the Batch the records belong to.
        bytes32 batch;
        /// Hash of the Metis rollup configuration the replay ran under.
        bytes32 rollupConfigHash;
        /// First replayed height.
        uint64 startHeight;
        /// Last replayed height.
        uint64 endHeight;
        /// Batch replay accumulator before `startHeight`.
        bytes32 accumulatorBefore;
        /// Batch replay accumulator after `endHeight`.
        bytes32 accumulatorAfter;
        /// [`history_facts_digest`] of the L1 history facts the replay consumed.
        bytes32 historyFactsDigest;
        /// State at `startHeight - 1`.
        StateAnchor parent;
        /// State at `endHeight`.
        StateAnchor post;
    }
}

impl SettlementPublicValues {
    /// The bytes the guest commits.
    pub fn encode(&self) -> Vec<u8> {
        self.abi_encode()
    }
}

impl RangePublicValues {
    pub fn encode(&self) -> Vec<u8> {
        self.abi_encode()
    }

    /// Strict decoding: the bytes must be the canonical encoding.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_range(bytes)
    }
}

/// Input of the aggregation guest. Nothing in it is trusted.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AggregationInput {
    /// Ziren key digest of the DA program; committed as `daVkeyCommitment`.
    pub da_vkey: [u32; 8],
    /// Ziren key digest of the range program; committed as `rangeVkeyCommitment`.
    pub range_vkey: [u32; 8],
    /// Public values of the DA proofs, one per Batch, in height order.
    pub da: Vec<Vec<u8>>,
    /// Public values of the range proofs, in height order. None spans two Batches.
    pub ranges: Vec<Vec<u8>>,
    /// Per range proof, the History Facts it consumed, strictly ascending.
    pub facts: Vec<Vec<Vec<u8>>>,
    /// The finalized checkpoint the facts are to be authenticated under.
    /// Not yet authenticated: see [`authenticate_history`].
    pub history_checkpoint_id: [u8; 32],
}

/// Fold tags of `L1Settlement.acceptRange` (metis `SettlementRange.sol`).
pub const BATCHES_TAG: &[u8] = b"METIS_BATCHES_V1";
pub const REPLAYS_TAG: &[u8] = b"METIS_REPLAYS_V1";

/// Draft domain of [`history_facts_digest`], until Metis defines History Facts.
pub const HISTORY_FACTS_TAG: &[u8] = b"OPSUCCINCT_METIS_HISTORY_FACTS_DRAFT";

/// Commitment to the ordered per-Batch values of one settlement, as
/// `L1Settlement.acceptRange` computes `batch` and `replay`: the
/// first value itself, then `keccak256(abi.encode(keccak256(tag), previous, next))`.
/// Same as metis `chainDigest` and `metis_da_blob::settlement::chain_digest`.
pub fn chain_digest(tag: &[u8], values: &[B256]) -> Option<B256> {
    let (first, rest) = values.split_first()?;
    let tag = keccak256(tag);
    Some(rest.iter().fold(*first, |previous, next| {
        keccak256((tag, previous, *next).abi_encode_params())
    }))
}

/// A0 of a Batch's replay accumulator (metis `ReplayAccumulator::new`):
/// `keccak256(keccak256("METIS_REPLAY_INIT_V1") ‖ network ‖ start ‖ end ‖ parentBlockId)`,
/// heights as 8-byte big-endian.
pub fn replay_init(network: B256, start: u64, end: u64, parent_block_id: B256) -> B256 {
    let mut preimage = Vec::with_capacity(112);
    preimage.extend_from_slice(keccak256(b"METIS_REPLAY_INIT_V1").as_slice());
    preimage.extend_from_slice(network.as_slice());
    preimage.extend_from_slice(&start.to_be_bytes());
    preimage.extend_from_slice(&end.to_be_bytes());
    preimage.extend_from_slice(parent_block_id.as_slice());
    keccak256(preimage)
}

/// Draft digest of a History Facts list: `keccak256(abi.encode(keccak256(tag), facts))`.
pub fn history_facts_digest(facts: &[Vec<u8>]) -> B256 {
    let facts: Vec<alloy_primitives::Bytes> = facts.iter().map(|f| f.clone().into()).collect();
    keccak256((keccak256(HISTORY_FACTS_TAG), facts).abi_encode_params())
}

/// The key commitment the contract configuration holds for a Ziren key digest:
/// its eight words, big-endian.
pub fn vkey_commitment(vkey: &[u32; 8]) -> B256 {
    let mut bytes = [0u8; 32];
    for (chunk, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(vkey) {
        *chunk = word.to_be_bytes();
    }
    B256::from(bytes)
}

/// Authenticate every merged History Fact under the finalized checkpoint and
/// return the checkpoint's ID.
///
/// NOT IMPLEMENTED: returns the claimed ID without checking anything, because
/// Metis has not defined the History Facts encoding or the checkpointID
/// derivation. A proof made with this placeholder does not authenticate the
/// L1 history its range proofs consumed.
pub fn authenticate_history(claimed_checkpoint_id: B256, _merged_facts: &[&[u8]]) -> B256 {
    claimed_checkpoint_id
}

/// The checks `L1Settlement.acceptRange` makes on the anchors of a settlement,
/// apart from those against its own state: from `parent` to `post` the
/// execution height does not go back and advances at most one per consensus
/// height, an unchanged execution height keeps the execution state and Outbox,
/// an absent Outbox is all zero, and a present Outbox stays present and, within
/// one domain, neither loses messages nor changes its root without a new one.
pub fn check_anchors(parent: &StateAnchor, post: &StateAnchor) -> Result<()> {
    ensure!(
        post.consensusHeight > parent.consensusHeight,
        "consensus height does not advance"
    );
    ensure!(
        post.executionHeight >= parent.executionHeight
            && post.executionHeight - parent.executionHeight
                <= post.consensusHeight - parent.consensusHeight,
        "execution height goes back or outruns the consensus height"
    );
    ensure!(
        post.executionHeight != parent.executionHeight
            || (post.executionBlockHash == parent.executionBlockHash
                && post.executionStateRoot == parent.executionStateRoot
                && post.outbox == parent.outbox),
        "execution state changes at an unchanged execution height"
    );
    let (before, after) = (&parent.outbox, &post.outbox);
    ensure!(
        after.present
            || (after.identity == B256::ZERO && after.root == B256::ZERO && after.count == 0),
        "absent Outbox is not zero"
    );
    if before.present {
        ensure!(after.present, "Outbox disappears");
        if after.identity == before.identity {
            ensure!(after.count >= before.count, "Outbox loses messages");
            ensure!(
                after.count != before.count || after.root == before.root,
                "Outbox root changes without a message"
            );
        }
    }
    Ok(())
}

/// Run every aggregation check and return the settlement public values.
/// `verify(vkey, public_values)` must verify one proof of that program with
/// those exact public values, and panic if there is none.
pub fn aggregate(
    input: &AggregationInput,
    mut verify: impl FnMut(&[u32; 8], &[u8]),
) -> Result<SettlementPublicValues> {
    ensure!(!input.da.is_empty(), "no Batch");
    ensure!(!input.ranges.is_empty(), "no range proof");
    ensure!(
        input.facts.len() == input.ranges.len(),
        "one facts list per range proof"
    );

    // 1. Sub-proofs.
    let das = input
        .da
        .iter()
        .map(|bytes| {
            verify(&input.da_vkey, bytes);
            decode_da(bytes)
        })
        .collect::<Result<Vec<_>>>()?;
    let ranges = input
        .ranges
        .iter()
        .map(|bytes| {
            verify(&input.range_vkey, bytes);
            RangePublicValues::decode(bytes)
        })
        .collect::<Result<Vec<_>>>()?;

    // 2. One network, settlement instance, profile and rollup config.
    let first = &das[0];
    let (network, instance, profile) = (first.network, first.instance, first.profile);
    ensure!(
        das.iter()
            .all(|d| (d.network, d.instance, d.profile) == (network, instance, profile))
            && ranges
                .iter()
                .all(|r| (r.network, r.instance, r.profile) == (network, instance, profile)),
        "network, instance or profile differs"
    );
    let rollup_config_hash = ranges[0].rollupConfigHash;
    ensure!(
        ranges
            .iter()
            .all(|r| r.rollupConfigHash == rollup_config_hash),
        "rollup config differs"
    );

    // 3. Consecutive Batches of one source profile.
    for pair in das.windows(2) {
        ensure!(
            pair[0].endHeight.checked_add(1) == Some(pair[1].startHeight)
                && pair[0].lastBlockId == pair[1].parentBlockId,
            "Batches are not consecutive"
        );
        ensure!(
            pair[0].sourceProtocolProfile == pair[1].sourceProtocolProfile,
            "Batches are of different source profiles"
        );
    }

    // 4. Within each Batch, the range proofs cover it and chain its accumulator.
    let mut next = ranges.iter();
    let mut range = next.next();
    for da in &das {
        let start = range.ok_or_else(|| anyhow!("Batch {} has no range proof", da.batch))?;
        ensure!(
            start.batch == da.batch
                && start.startHeight == da.startHeight
                && start.accumulatorBefore
                    == replay_init(da.network, da.startHeight, da.endHeight, da.parentBlockId)
                && start.parent.consensusBlockID == da.parentBlockId,
            "range proofs do not start at Batch {}",
            da.batch
        );
        let mut current = start;
        loop {
            ensure!(
                current.batch == da.batch
                    && current.startHeight <= current.endHeight
                    && current.parent.consensusHeight.checked_add(1) == Some(current.startHeight)
                    && current.post.consensusHeight == current.endHeight,
                "range proof heights are inconsistent"
            );
            range = next.next();
            if current.endHeight == da.endHeight {
                break;
            }
            let following = range
                .filter(|r| r.batch == da.batch)
                .ok_or_else(|| anyhow!("range proofs end inside Batch {}", da.batch))?;
            ensure!(
                current.endHeight.checked_add(1) == Some(following.startHeight)
                    && current.accumulatorAfter == following.accumulatorBefore,
                "range proofs are not consecutive in Batch {}",
                da.batch
            );
            current = following;
        }
        ensure!(
            current.accumulatorAfter == da.replay
                && current.post.consensusBlockID == da.lastBlockId,
            "range proofs do not end at Batch {}",
            da.batch
        );
    }
    ensure!(range.is_none(), "range proofs beyond the last Batch");

    // 5. State continuity across all range proofs, Batch boundaries included.
    for pair in ranges.windows(2) {
        ensure!(
            pair[0].post == pair[1].parent,
            "range proof states do not chain"
        );
    }

    // 6. L1 history.
    for (range, facts) in ranges.iter().zip(&input.facts) {
        ensure!(
            facts.windows(2).all(|pair| pair[0] < pair[1]),
            "facts list is not strictly ascending"
        );
        ensure!(
            history_facts_digest(facts) == range.historyFactsDigest,
            "facts list differs from its range proof"
        );
    }
    let mut merged: Vec<&[u8]> = input.facts.iter().flatten().map(Vec::as_slice).collect();
    merged.sort_unstable();
    merged.dedup();
    let checkpoint = authenticate_history(input.history_checkpoint_id.into(), &merged);

    // 7. The settled transition as a whole.
    let (parent, post) = (&ranges[0].parent, &ranges[ranges.len() - 1].post);
    check_anchors(parent, post)?;

    // 8. Output.
    let fold = |tag, field: fn(&DaPublicValues) -> B256| {
        chain_digest(tag, &das.iter().map(field).collect::<Vec<_>>()).expect("at least one Batch")
    };
    Ok(SettlementPublicValues {
        network,
        instance,
        profile,
        batch: fold(BATCHES_TAG, |d| d.batch),
        replay: fold(REPLAYS_TAG, |d| d.replay),
        historyCheckpointID: checkpoint,
        rollupConfigHash: rollup_config_hash,
        rangeVkeyCommitment: vkey_commitment(&input.range_vkey),
        daVkeyCommitment: vkey_commitment(&input.da_vkey),
        parent: parent.clone(),
        post: post.clone(),
    })
}
