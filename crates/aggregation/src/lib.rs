//! The Metis aggregation guest: joins the DA proofs and signature proofs of
//! m >= 1 contiguous Batches and the range proofs covering them into one
//! settlement proof whose public values are
//! `abi.encode(SettlementPublicValues)`, the bytes the Ziren range verifier
//! adapter of Metis `L1Settlement.acceptRange` verifies the proof over
//! (`SettlementProofValues` of `ZirenRangeVerifier.sol`).
//!
//! It verifies the sub-proofs in this order: every DA proof in Batch order,
//! then every signature proof in Batch order, then every range proof in
//! height order. It checks:
//!
//! - every DA proof under the DA program key, every signature proof under the
//!   signature program key and every range proof under the range program key,
//!   and commits the three keys;
//! - the same network and settlement instance everywhere, and one settlement
//!   profile and one rollup config hash across the range proofs;
//! - consecutive Batches: heights continue and each Batch's parent BlockID is
//!   the previous Batch's last BlockID;
//! - per Batch, the signature journal is about the Batch the DA proof is
//!   about: the same network, source protocol profile, first and last height,
//!   parent and last BlockID and `authListCommitment`;
//! - within each Batch, its range proofs start at the Batch's initial replay
//!   accumulator, initial obligations commitment and parent BlockID, chain
//!   both without gaps, and end at the Batch's `replayCommitment`,
//!   `authListCommitment` and last BlockID. Since the DA and the range guests
//!   accumulate the records they read from the same start to the same end,
//!   they read the same records; and since the range guest folds the
//!   signature obligations its replay derives from the parent state into the
//!   commitment the signature program proved signatures for, every obligation
//!   of the replayed history is signed;
//! - every range proof's post-state equals the next one's parent state, in all
//!   fields, also across Batches;
//! - every range proof's History Facts list matches its digest; the lists are
//!   merged into one sorted set, and every fact of it is authenticated under
//!   a finalized Ethereum checkpoint whose ID is committed as
//!   `historyCheckpointID` (see [`history`]);
//! - every blob position of every Batch is published: `publishedBitmap` of
//!   the settlement holds all `blobCount` bits of the Batch, in the
//!   settlement's storage under the state root of the checkpoint's Ethereum
//!   block (see [`publication`]).
//!
//! What is committed as given: the settlement profile, which the range
//! proofs carry and `L1Settlement` supplies from its own storage, and the
//! settlement address, which the verifier adapter supplies as its caller.
//!
//! The source protocol profile of a Batch is not checked against the
//! settlement's schedule here: the range guest replays every record under the
//! profile its pinned rollup configuration and the protocol's profile
//! definition give for the record's height, and rejects a record that names
//! another. The signature profile of a journal is not compared either: the
//! signature program accepts only the profile it pins, and its key is
//! committed.
//!
//! The History Facts encoding and digest are defined here: only the range and
//! aggregation programs read them.
use alloy_primitives::{Address, B256, keccak256};
use alloy_sol_types::{SolValue, sol};
use anyhow::{Context, Result, anyhow, ensure};
use metis_da::DaPublicValues;
use serde::{Deserialize, Serialize};

pub mod history;
pub mod publication;
#[cfg(feature = "witness")]
pub mod witness;
mod words;
pub use history::{Fact, HistoryWitness, authenticate_history};
pub use publication::{PublicationWitness, authenticate_publications};
pub use words::{decode_da, decode_range, decode_signature};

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
    /// `SettlementProofValues` (`ZirenRangeVerifier.sol`): thirteen fields,
    /// 31 words.
    #[derive(Debug, PartialEq, Eq)]
    struct SettlementPublicValues {
        bytes32 network;
        bytes32 instance;
        /// The `L1Settlement` whose storage publishes the Batches.
        address settlement;
        bytes32 profile;
        bytes32 batch;
        bytes32 replay;
        bytes32 historyCheckpointID;
        bytes32 rollupConfigHash;
        bytes32 rangeVkeyCommitment;
        bytes32 daVkeyCommitment;
        bytes32 signatureVkeyCommitment;
        StateAnchor parent;
        StateAnchor post;
    }

    /// Public values of a range proof, committed as `abi.encode(RangePublicValues)`:
    /// replaying the unsigned records of heights `startHeight..=endHeight` of
    /// one Batch from `parent` yields `post`, provided the signature
    /// obligations folded from `authBefore` to `authAfter` are signed. 33 words.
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
        /// Commitment to the Batch's signature obligations before
        /// `startHeight`, as given.
        bytes32 authBefore;
        /// `authBefore` extended by the obligations of every replayed height
        /// (Metis `append_auth_height`).
        bytes32 authAfter;
        /// [`history_facts_digest`] of the L1 history facts the replay consumed.
        bytes32 historyFactsDigest;
        /// First Gloas slot of L1 under the rollup configuration,
        /// `type(uint64).max` if Gloas is not scheduled.
        uint64 gloasSlot;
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

/// Journal of a signature proof (Metis `SignaturePublicValues`), 208 bytes:
/// the six 32-byte fields and the two heights, 8 bytes big-endian, in this
/// order. The signatures of every obligation folded into
/// `auth_list_commitment` verify under `source_profile`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureJournal {
    pub network: B256,
    pub source_profile: B256,
    /// The signature profile the program pins.
    pub signature_profile: B256,
    pub start_height: u64,
    pub end_height: u64,
    pub parent_block_id: B256,
    pub last_block_id: B256,
    pub auth_list_commitment: B256,
}

/// Bytes of an encoded [`SignatureJournal`].
pub const SIGNATURE_JOURNAL_BYTES: usize = 208;

impl SignatureJournal {
    /// The bytes the signature program commits.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGNATURE_JOURNAL_BYTES);
        out.extend_from_slice(self.network.as_slice());
        out.extend_from_slice(self.source_profile.as_slice());
        out.extend_from_slice(self.signature_profile.as_slice());
        out.extend_from_slice(&self.start_height.to_be_bytes());
        out.extend_from_slice(&self.end_height.to_be_bytes());
        out.extend_from_slice(self.parent_block_id.as_slice());
        out.extend_from_slice(self.last_block_id.as_slice());
        out.extend_from_slice(self.auth_list_commitment.as_slice());
        out
    }

    /// Strict decoding: exactly 208 bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_signature(bytes)
    }
}

/// Input of the aggregation guest. Nothing in it is trusted.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AggregationInput {
    /// Ziren key digest of the DA program; committed as `daVkeyCommitment`.
    pub da_vkey: [u32; 8],
    /// Ziren key digest of the signature program; committed as
    /// `signatureVkeyCommitment`.
    pub signature_vkey: [u32; 8],
    /// Ziren key digest of the range program; committed as `rangeVkeyCommitment`.
    pub range_vkey: [u32; 8],
    /// Public values of the DA proofs, one per Batch, in height order.
    pub da: Vec<Vec<u8>>,
    /// Journals of the signature proofs, one per Batch, in height order.
    pub signatures: Vec<Vec<u8>>,
    /// Public values of the range proofs, in height order. None spans two Batches.
    pub ranges: Vec<Vec<u8>>,
    /// Per range proof, the History Facts it consumed, strictly ascending.
    pub facts: Vec<Vec<Vec<u8>>>,
    /// The finalized checkpoint and what authenticates the merged facts
    /// under it.
    pub history: HistoryWitness,
    /// Address of the `L1Settlement`; committed as `settlement`.
    pub settlement: [u8; 20],
    /// What authenticates the Batches as published in its storage, under the
    /// state root of the checkpoint L1 block.
    pub publications: PublicationWitness,
}

/// Fold tags of a settlement's `batch` and `replay` (metis `SettlementRange.sol`).
pub const BATCHES_TAG: &[u8] = b"METIS_BATCHES_V1";
pub const REPLAYS_TAG: &[u8] = b"METIS_REPLAYS_V1";

/// Domain of [`history_facts_digest`].
pub const HISTORY_FACTS_TAG: &[u8] = b"METIS_HISTORY_FACTS_V1";

/// Commitment to the ordered per-Batch values of one settlement, the
/// `batch` and `replay` of its claim: the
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

/// The commitment a Batch's signature obligations are folded from (metis
/// `initial_auth_list_commitment`):
/// `keccak256(keccak256("METIS_AUTH_LIST") ‖ network ‖ sourceProfile ‖ start ‖ end ‖ parentBlockId)`,
/// heights as 8-byte big-endian.
pub fn auth_init(
    network: B256,
    source_profile: B256,
    start: u64,
    end: u64,
    parent_block_id: B256,
) -> B256 {
    let mut preimage = Vec::with_capacity(144);
    preimage.extend_from_slice(keccak256(b"METIS_AUTH_LIST").as_slice());
    preimage.extend_from_slice(network.as_slice());
    preimage.extend_from_slice(source_profile.as_slice());
    preimage.extend_from_slice(&start.to_be_bytes());
    preimage.extend_from_slice(&end.to_be_bytes());
    preimage.extend_from_slice(parent_block_id.as_slice());
    keccak256(preimage)
}

/// Digest of a list of encoded [`Fact`]s: `keccak256(abi.encode(keccak256(tag), facts))`.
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
    verify: impl FnMut(&[u32; 8], &[u8]),
) -> Result<SettlementPublicValues> {
    run(input, verify, true)
}

/// [`aggregate`] without the publication of the Batches: what the sub-proofs
/// and the history prove on their own. Not a settlement; for tests on an L1
/// whose state is not at hand.
pub fn aggregate_proofs(
    input: &AggregationInput,
    verify: impl FnMut(&[u32; 8], &[u8]),
) -> Result<SettlementPublicValues> {
    run(input, verify, false)
}

fn run(
    input: &AggregationInput,
    mut verify: impl FnMut(&[u32; 8], &[u8]),
    publications: bool,
) -> Result<SettlementPublicValues> {
    ensure!(!input.da.is_empty(), "no Batch");
    ensure!(!input.ranges.is_empty(), "no range proof");
    ensure!(
        input.facts.len() == input.ranges.len(),
        "one facts list per range proof"
    );

    ensure!(
        input.signatures.len() == input.da.len(),
        "one signature proof per Batch"
    );

    // 1. Sub-proofs: every DA proof, then every signature proof, then every
    // range proof.
    let das = input
        .da
        .iter()
        .map(|bytes| {
            verify(&input.da_vkey, bytes);
            decode_da(bytes)
        })
        .collect::<Result<Vec<_>>>()?;
    let signatures = input
        .signatures
        .iter()
        .map(|bytes| {
            verify(&input.signature_vkey, bytes);
            SignatureJournal::decode(bytes)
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

    // 2. One network and settlement instance, and one settlement profile and
    // rollup config across the range proofs. The Manifest does not name the
    // settlement profile, so the DA proofs do not carry it.
    let first = &das[0];
    let (network, instance) = (first.network, first.instance);
    let profile = ranges[0].profile;
    ensure!(
        das.iter()
            .all(|d| (d.network, d.instance) == (network, instance))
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

    // 4. Per Batch, the signature proof is about the DA proof's Batch.
    for (da, signature) in das.iter().zip(&signatures) {
        ensure!(
            signature.network == da.network
                && signature.source_profile == da.sourceProtocolProfile
                && signature.start_height == da.startHeight
                && signature.end_height == da.endHeight
                && signature.parent_block_id == da.parentBlockId
                && signature.last_block_id == da.lastBlockId
                && signature.auth_list_commitment == da.authListCommitment,
            "signature proof is not of Batch {}",
            da.batch
        );
    }

    // 5. Within each Batch, the range proofs cover it and chain its replay
    // accumulator and its obligations commitment.
    let mut next = ranges.iter();
    let mut range = next.next();
    for da in &das {
        let start = range.ok_or_else(|| anyhow!("Batch {} has no range proof", da.batch))?;
        ensure!(
            start.batch == da.batch
                && start.startHeight == da.startHeight
                && start.accumulatorBefore
                    == replay_init(da.network, da.startHeight, da.endHeight, da.parentBlockId)
                && start.authBefore
                    == auth_init(
                        da.network,
                        da.sourceProtocolProfile,
                        da.startHeight,
                        da.endHeight,
                        da.parentBlockId
                    )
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
                    && current.accumulatorAfter == following.accumulatorBefore
                    && current.authAfter == following.authBefore,
                "range proofs are not consecutive in Batch {}",
                da.batch
            );
            current = following;
        }
        ensure!(
            current.accumulatorAfter == da.replay
                && current.authAfter == da.authListCommitment
                && current.post.consensusBlockID == da.lastBlockId,
            "range proofs do not end at Batch {}",
            da.batch
        );
    }
    ensure!(range.is_none(), "range proofs beyond the last Batch");

    // 6. State continuity across all range proofs, Batch boundaries included.
    for pair in ranges.windows(2) {
        ensure!(
            pair[0].post == pair[1].parent,
            "range proof states do not chain"
        );
    }

    // 7. L1 history.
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
    let gloas_slot = ranges[0].gloasSlot;
    ensure!(
        ranges.iter().all(|r| r.gloasSlot == gloas_slot),
        "Gloas slot differs"
    );
    let mut merged: Vec<&[u8]> = input.facts.iter().flatten().map(Vec::as_slice).collect();
    merged.sort_unstable();
    merged.dedup();
    let checkpoint = authenticate_history(&input.history, &merged, gloas_slot)?;

    // 8. Every blob position of every Batch is published in the
    // settlement's storage, as of the checkpoint L1 block, whose header the
    // history authenticated.
    let settlement = Address::from(input.settlement);
    if publications {
        let block = input
            .history
            .headers
            .first()
            .context("no checkpoint L1 block header")?;
        let batches: Vec<(B256, u32)> = das.iter().map(|d| (d.batch, d.blobCount)).collect();
        authenticate_publications(
            &input.publications,
            publication::state_root(block)?,
            settlement,
            &batches,
        )?;
    }

    // 9. The settled transition as a whole.
    let (parent, post) = (&ranges[0].parent, &ranges[ranges.len() - 1].post);
    check_anchors(parent, post)?;

    // 10. Output.
    let fold = |tag, field: fn(&DaPublicValues) -> B256| {
        chain_digest(tag, &das.iter().map(field).collect::<Vec<_>>()).expect("at least one Batch")
    };
    Ok(SettlementPublicValues {
        network,
        instance,
        settlement,
        profile,
        batch: fold(BATCHES_TAG, |d| d.batch),
        replay: fold(REPLAYS_TAG, |d| d.replay),
        historyCheckpointID: checkpoint,
        rollupConfigHash: rollup_config_hash,
        rangeVkeyCommitment: vkey_commitment(&input.range_vkey),
        daVkeyCommitment: vkey_commitment(&input.da_vkey),
        signatureVkeyCommitment: vkey_commitment(&input.signature_vkey),
        parent: parent.clone(),
        post: post.clone(),
    })
}
