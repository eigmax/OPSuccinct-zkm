//! Guest inputs for one settlement frontier.
//!
//! A Batch needs one DA proof, one signature proof and range proofs over its
//! heights; a settlement one aggregation proof over those of its Batches.
//!
//! A range proof of heights `s..=e` replays the unsigned records the Batch's
//! blobs carry (`replay` of `metis_getReplayInput`). It starts from the
//! cursor after `s - 1`:
//! - the head, from the result header and the execution header of `s - 1`
//!   (`metis_getReplayParent`; `RangeReplay::from_parent` checks them);
//! - the published L1 source and a pending one, from the Metis node at `s - 1`;
//! - the Outbox checkpoint: at the accepted height, the anchor on L1;
//!   further on, the post-state of a native replay from the accepted height;
//! - the CL frontier and L1Origin nodes of `s - 1` (`metis_getReplayParent`);
//! - the Batch's replay accumulator and its obligations commitment before
//!   `s`, both folded from the records of the Batch's earlier heights.
//!
//! The signature proof of a Batch takes the signed records (`record` of
//! `metis_getReplayInput`), which only a node that installed the heights
//! with their signatures has.
//!
//! Everything taken from the node is checked by the programs themselves,
//! natively here and again in the guests.
use crate::{
    metis_rpc::{MetisRpc, ReplayConfig},
    proving::Sub,
};
use alloy_primitives::B256;
use anyhow::{Context, Result, ensure};
use metis_aggregation::{
    AggregationInput, OutboxCheckpoint, SignatureJournal, StateAnchor, auth_init, replay_init,
};
use metis_protocol::{
    BlockIDDomain, Hash,
    normal::{Head, ReplayInputs},
    signature_batch::append_auth_height,
};
use metis_range::{
    HeightInput, OutboxState, ParentInput, RangeInput, RollupConfig, Schedule, Start, replay,
    replay_step,
};
use metis_signature::{BLOCK_ID_DOMAIN, SIGNATURE_PROFILE_ID, SignatureInput};
use ssz::{Decode, Encode};
use zkm_sdk::ZKMStdin;

/// Settlement-wide values every guest input carries.
#[derive(Clone, Debug)]
pub struct Settlement {
    pub network: B256,
    pub instance: B256,
    pub profile: B256,
    /// Execution height of Metis Genesis (not on L1; configured).
    pub execution_genesis: u64,
    pub outbox: Option<Schedule>,
}

/// The replay configuration of the network.
pub fn rollup_config(config: &ReplayConfig, settlement: &Settlement) -> Result<RollupConfig> {
    let manifest: serde_json::Value = serde_json::from_str(&config.manifest)?;
    let hash = |key: &str| -> Result<B256> { Ok(serde_json::from_value(manifest[key].clone())?) };
    Ok(RollupConfig {
        instance: hash("Instance")?,
        chain_id: manifest["ChainID"].as_u64().context("ChainID")?,
        execution_profile: hash("ExecutionProfileID")?,
        upgrades: serde_json::from_value(manifest["HubUpgrades"].clone()).unwrap_or_default(),
        execution_genesis: settlement.execution_genesis,
        outbox: settlement.outbox,
        authority: config.authority.clone(),
    })
}

/// The Genesis head, from the network's commitments and the L1 source of its
/// evidence.
pub fn genesis_head(config: &ReplayConfig) -> Result<Head> {
    let c: serde_json::Value = serde_json::from_str(&config.commitments)?;
    let hash =
        |key: &str| -> Result<[u8; 32]> { Ok(serde_json::from_value::<B256>(c[key].clone())?.0) };
    let initial = metis_protocol::l1::external(
        &serde_json::from_str(&config.authority)?,
        &serde_json::from_str(&config.evidence)?,
    )?;
    Ok(Head {
        h: 0,
        e: 0,
        time: initial.time,
        block_id: hash("GenesisBlockID")?,
        consensus_root: hash("ConsensusStateRoot")?,
        execution_hash: hash("ExecutionBlockHash")?,
        execution_root: hash("ExecutionStateRoot")?,
    })
}

/// The unsigned record of height `h`, decoded.
pub fn unsigned_record(h: u64, replay: &[u8]) -> Result<ReplayInputs> {
    let record = ReplayInputs::from_ssz_bytes(replay)
        .map_err(|e| anyhow::anyhow!("height {h}: record SSZ: {e:?}"))?;
    ensure!(
        record.header.height == h,
        "node returned the record of height {} for height {h}",
        record.header.height
    );
    Ok(record)
}

/// The inputs of height `h` from the node, and the L1 source its record plans.
pub async fn height(rpc: &MetisRpc, h: u64) -> Result<(HeightInput, [u8; 32])> {
    let input = rpc.replay_input(h).await?;
    let witness = rpc.replay_witness(h, &input).await?;
    let record = unsigned_record(h, &input.replay)?;
    let header = match (record.header.kind, record.body.predicate) {
        (1, _) => input
            .header
            .context("node did not return the execution header")?,
        // An invalid execution: the replay executes the rejected candidate,
        // whose header a node keeps from the version that serves it on.
        (3, 2) => input
            .candidate_header
            .with_context(|| format!("height {h}: candidate header not available from the node"))?,
        _ => vec![],
    };
    Ok((
        HeightInput {
            record: input.replay,
            witness,
            header,
            requests: vec![],
            release_code: vec![],
            history: input.history,
        },
        record.open.publication_plan,
    ))
}

/// The History of a source that is pending after a height: planned by that
/// height's record and not yet published by a NORMAL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    pub history: String,
    /// `open.publication_plan` of the record that left it pending.
    pub plan: [u8; 32],
}

/// The History to supply at the first height of a replay resumed after a
/// height with `pending`. A resume does not carry a pending source, so the
/// node's rule is: supply its History again at the first height when that
/// height's record plans the same successor (`first_plan`) and carries no
/// History of its own (`own`).
pub fn resumed_history(
    own: Option<String>,
    pending: Option<Pending>,
    first_plan: [u8; 32],
) -> Option<String> {
    match (own, pending) {
        (Some(own), _) => Some(own),
        (None, Some(pending)) if pending.plan == first_plan => Some(pending.history),
        _ => None,
    }
}

/// Where a replay after `parent` starts, given the Outbox checkpoint at
/// `parent`. Also returns the source pending at `parent`, if any (see
/// [`resumed_history`]).
async fn start_after(
    rpc: &MetisRpc,
    config: &ReplayConfig,
    parent: u64,
    outbox: Option<OutboxState>,
) -> Result<(Start, Option<Pending>)> {
    if parent == 0 {
        return Ok((
            Start::Genesis {
                head: genesis_head(config)?.as_ssz_bytes(),
                evidence: config.evidence.clone(),
            },
            None,
        ));
    }
    let at = rpc.replay_input(parent).await?;
    let record = unsigned_record(parent, &at.replay)?;
    // The result header, the execution header it names, and two openings of
    // the parent's state. The witness of the next height holds the openings
    // only when that height touches them, so the node exports them.
    let opened = rpc.replay_parent(parent).await?;
    ensure!(
        opened.header == record.header.as_ssz_bytes(),
        "height {parent}: the node's parent header is not its record's"
    );
    let start = Start::Parent(Box::new(ParentInput {
        header: opened.header,
        execution_header: opened.execution_header,
        outbox,
        published: at.published,
        source_frontier: opened.source_frontier,
        origin_nodes: opened.origin_nodes,
    }));
    let pending = at.pending_history.map(|history| Pending {
        history,
        plan: record.open.publication_plan,
    });
    Ok((start, pending))
}

fn outbox_state(o: &OutboxCheckpoint) -> Option<OutboxState> {
    o.present.then_some(OutboxState {
        identity: o.identity,
        root: o.root,
        count: o.count,
    })
}

/// A Batch as the range inputs need it.
#[derive(Clone, Debug)]
pub struct BatchInfo {
    pub id: B256,
    pub start: u64,
    pub end: u64,
    pub parent_block_id: B256,
}

/// The two commitments a Batch's range proofs chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fold {
    /// The replay accumulator (Metis `ReplayAccumulator`).
    pub accumulator: B256,
    /// The commitment to the signature obligations.
    pub auth: B256,
}

/// The [`Fold`] of `batch` after `records`, the unsigned records of its
/// heights from `batch.start` on (none for the start of the Batch itself).
/// `source_profile` is the source protocol profile of the Batch's records.
///
/// The obligations of a record are the roots Metis `ReplayInputs::auth_roots`
/// derives from it, as the DA program folds them. The range program derives
/// the same roots from the parent roles, and aggregation requires the chain
/// of a Batch to run from its start to the Manifest's commitments.
pub fn fold(
    network: B256,
    source_profile: B256,
    batch: &BatchInfo,
    records: &[Vec<u8>],
) -> Result<Fold> {
    let domain = BlockIDDomain(Hash(BLOCK_ID_DOMAIN));
    let mut accumulator = replay_init(network, batch.start, batch.end, batch.parent_block_id);
    let mut auth = auth_init(
        network,
        source_profile,
        batch.start,
        batch.end,
        batch.parent_block_id,
    );
    for (h, bytes) in (batch.start..).zip(records) {
        let record = unsigned_record(h, bytes)?;
        ensure!(
            B256::from(record.open.protocol_profile) == source_profile,
            "height {h} is of another source protocol profile than its Batch"
        );
        accumulator = replay_step(accumulator, h, bytes)?;
        auth = append_auth_height(auth, h, &record.auth_roots(domain)?)?;
    }
    Ok(Fold { accumulator, auth })
}

/// The heights `from..=to` from the node, with the History of a source
/// `pending` before `from` supplied again where the node's rule says so.
async fn heights(
    rpc: &MetisRpc,
    from: u64,
    to: u64,
    pending: Option<Pending>,
) -> Result<Vec<HeightInput>> {
    let mut out = Vec::new();
    let mut pending = Some(pending);
    for h in from..=to {
        let (mut input, plan) = height(rpc, h).await?;
        if let Some(pending) = pending.take() {
            input.history = resumed_history(input.history.take(), pending, plan);
        }
        out.push(input);
    }
    Ok(out)
}

/// The range guest input for heights `start..=end` of `batch`. `accepted`
/// is the settled anchor on L1; heights between it and `start` are replayed
/// natively to reach the Outbox checkpoint at `start - 1`.
#[allow(clippy::too_many_arguments)]
pub async fn state_input(
    rpc: &MetisRpc,
    config: &ReplayConfig,
    rollup: &RollupConfig,
    settlement: &Settlement,
    accepted: &StateAnchor,
    batch: &BatchInfo,
    start: u64,
    end: u64,
) -> Result<RangeInput> {
    ensure!(
        batch.start <= start && start <= end && end <= batch.end,
        "range outside its Batch"
    );
    let accepted_height = accepted.consensusHeight;
    ensure!(accepted_height < start, "range already settled");
    let parent = start - 1;

    // Outbox checkpoint at `parent`.
    let outbox = if parent == accepted_height {
        outbox_state(&accepted.outbox)
    } else {
        let (from, pending) =
            start_after(rpc, config, accepted_height, outbox_state(&accepted.outbox)).await?;
        let native = replay(&RangeInput {
            config: rollup.clone(),
            settlement_instance: settlement.instance,
            settlement_profile: settlement.profile,
            batch: batch.id,
            accumulator_before: B256::ZERO,
            auth_before: B256::ZERO,
            start: from,
            heights: heights(rpc, accepted_height + 1, parent, pending).await?,
        })
        .context("native replay up to the range")?;
        outbox_state(&native.public_values.post.outbox)
    };

    let (from, pending) = start_after(rpc, config, parent, outbox).await?;
    let heights = heights(rpc, start, end, pending).await?;

    // The Batch's accumulator and obligations commitment before `start`.
    let mut earlier = Vec::new();
    for h in batch.start..start {
        earlier.push(rpc.replay_input(h).await?.replay);
    }
    let first = earlier.first().unwrap_or(&heights[0].record);
    let source_profile = unsigned_record(batch.start, first)?.open.protocol_profile;
    let before = fold(settlement.network, source_profile.into(), batch, &earlier)?;

    Ok(RangeInput {
        config: rollup.clone(),
        settlement_instance: settlement.instance,
        settlement_profile: settlement.profile,
        batch: batch.id,
        accumulator_before: before.accumulator,
        auth_before: before.auth,
        start: from,
        heights,
    })
}

/// The node has no signed record of a height: it recovered the height from
/// DA, which carries no signatures. The signature proof of the Batch cannot
/// be made from this node, and the Batch cannot settle without it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedRecordUnavailable {
    pub height: u64,
}

impl std::fmt::Display for SignedRecordUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the Metis node has no signed record of height {} (it recovered the height without \
             signatures), so the signatures of the Batch cannot be proven from this node",
            self.height
        )
    }
}

impl std::error::Error for SignedRecordUnavailable {}

/// The signature guest input of the Batch of `manifest`: its journal, and
/// per height the witnesses its signed record holds. `records` are, for the
/// heights `startHeight..=endHeight` in order, the signed record and the
/// unsigned one the node serves (`record` and `replay` of
/// `metis_getReplayInput`). A height without a signed record fails with
/// [`SignedRecordUnavailable`].
pub fn signature_input(
    manifest: &metis_da::Manifest,
    records: &[(Option<Vec<u8>>, Vec<u8>)],
) -> Result<SignatureInput> {
    ensure!(
        manifest.startHeight <= manifest.endHeight
            && (manifest.endHeight - manifest.startHeight) as usize + 1 == records.len(),
        "one record per height of the Batch"
    );
    let mut heights = Vec::with_capacity(records.len());
    let mut source_profile = None;
    for (h, (signed, unsigned)) in (manifest.startHeight..).zip(records) {
        let signed = signed
            .as_deref()
            .ok_or(SignedRecordUnavailable { height: h })?;
        let input = metis_signature::HeightInput::from_signed_record(signed)
            .with_context(|| format!("height {h}: signed record"))?;
        // The obligations are those of the record the blobs carry.
        ensure!(
            input.record == *unsigned,
            "height {h}: the node's signed record is not its unsigned record with signatures"
        );
        let record = unsigned_record(h, &input.record)?;
        source_profile.get_or_insert(B256::from(record.open.protocol_profile));
        heights.push(input);
    }
    let journal = SignatureJournal {
        network: manifest.networkInstanceId,
        source_profile: source_profile.context("Batch without heights")?,
        signature_profile: SIGNATURE_PROFILE_ID,
        start_height: manifest.startHeight,
        end_height: manifest.endHeight,
        parent_block_id: manifest.parentBlockId,
        last_block_id: manifest.lastBlockId,
        auth_list_commitment: manifest.authListCommitment,
    }
    .encode();
    Ok(SignatureInput { journal, heights })
}

/// The signed and the unsigned record of every height of the Batch of
/// `manifest`, as the node serves them, for [`signature_input`].
pub async fn batch_records(
    rpc: &MetisRpc,
    manifest: &metis_da::Manifest,
) -> Result<Vec<(Option<Vec<u8>>, Vec<u8>)>> {
    let mut records = Vec::new();
    for h in manifest.startHeight..=manifest.endHeight {
        let at = rpc.replay_input(h).await?;
        records.push((at.record, at.replay));
    }
    Ok(records)
}

/// The DA guest input of a Batch: `manifest` is `abi.encode(Manifest)`,
/// `hashes` the versioned hashes of its blobs as published, in Batch order,
/// and `blobs` those blobs. The KZG commitments and proofs are computed here.
pub fn da_input(
    manifest: Vec<u8>,
    settlement_instance: B256,
    hashes: &[B256],
    blobs: Vec<u8>,
) -> Result<metis_da::DaInput> {
    let kzg = metis_da::kzg_witness(&manifest, settlement_instance.0, &blobs)?;
    let blob_hashes = metis_da::blob_hashes(&kzg);
    ensure!(
        blob_hashes == hashes.concat(),
        "the blobs are not the ones published for the Batch"
    );
    Ok(metis_da::DaInput {
        manifest,
        blob_hashes,
        settlement_instance: settlement_instance.0,
        block_id_domain: BLOCK_ID_DOMAIN,
        blobs,
        kzg,
    })
}

/// The DA guest's stdin, in the order it reads: the settlement instance, the
/// BlockID domain, `abi.encode(Manifest)`, the ordered blob versioned hashes,
/// the blobs, the KZG commitment and proof pairs.
pub fn da_stdin(input: metis_da::DaInput) -> ZKMStdin {
    let mut stdin = ZKMStdin::new();
    stdin.write(&input.settlement_instance);
    stdin.write(&input.block_id_domain);
    stdin.write_vec(input.manifest);
    stdin.write_vec(input.blob_hashes);
    stdin.write_vec(input.blobs);
    stdin.write_vec(input.kzg);
    stdin
}

/// A finished sub-proof of an aggregation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Proven {
    /// What the program committed.
    pub public_values: Vec<u8>,
    /// The stored proof (bincode of the SDK's proof with public values).
    pub proof: Vec<u8>,
    /// A range proof's History Facts.
    pub facts: Vec<Vec<u8>>,
}

/// The sub-proofs of one Batch: its DA proof, its signature proof and its
/// range proofs in height order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BatchProofs {
    pub da: Proven,
    pub signature: Proven,
    pub ranges: Vec<Proven>,
}

/// The program key digests the aggregation guest verifies sub-proofs under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChildKeys {
    pub da: [u32; 8],
    pub signature: [u32; 8],
    pub range: [u32; 8],
}

/// The aggregation input of `batches` (in height order), without its
/// history and publication witnesses, and the sub-proofs in the order the
/// guest verifies them and so in the order they are written to its stdin:
/// every DA proof, then every signature proof, then every range proof.
pub fn aggregation_parts(
    keys: &ChildKeys,
    settlement: alloy_primitives::Address,
    batches: Vec<BatchProofs>,
) -> (AggregationInput, Vec<(Vec<u8>, Sub)>) {
    let mut input = AggregationInput {
        da_vkey: keys.da,
        signature_vkey: keys.signature,
        range_vkey: keys.range,
        settlement: settlement.into(),
        ..Default::default()
    };
    let (mut da, mut signatures, mut ranges) = (Vec::new(), Vec::new(), Vec::new());
    for batch in batches {
        input.da.push(batch.da.public_values);
        da.push((batch.da.proof, Sub::Da));
        input.signatures.push(batch.signature.public_values);
        signatures.push((batch.signature.proof, Sub::Signature));
        for range in batch.ranges {
            input.ranges.push(range.public_values);
            input.facts.push(range.facts);
            ranges.push((range.proof, Sub::Range));
        }
    }
    da.extend(signatures);
    da.extend(ranges);
    (input, da)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_history_is_supplied_again_under_the_node_rule() {
        let pending = Some(Pending {
            history: "pending".into(),
            plan: [7; 32],
        });
        // The first height plans the same successor and has no History.
        assert_eq!(
            resumed_history(None, pending.clone(), [7; 32]),
            Some("pending".into())
        );
        // It carries its own.
        assert_eq!(
            resumed_history(Some("own".into()), pending.clone(), [7; 32]),
            Some("own".into())
        );
        // It plans another source, for example the published one again.
        assert_eq!(resumed_history(None, pending, [8; 32]), None);
        // Nothing was pending.
        assert_eq!(resumed_history(None, None, [7; 32]), None);
        assert_eq!(
            resumed_history(Some("own".into()), None, [7; 32]),
            Some("own".into())
        );
    }

    fn proven(tag: &str) -> Proven {
        Proven {
            public_values: format!("{tag} values").into_bytes(),
            proof: format!("{tag} proof").into_bytes(),
            facts: vec![format!("{tag} fact").into_bytes()],
        }
    }

    /// The sub-proofs are written in the order the aggregation guest
    /// verifies them: every DA proof, every signature proof, every range
    /// proof, each kind in Batch and height order, as the public values are.
    #[test]
    fn subproofs_are_ordered_as_the_guest_verifies_them() {
        let keys = ChildKeys {
            da: [1; 8],
            signature: [2; 8],
            range: [3; 8],
        };
        let batch = |b: u8, ranges: u8| BatchProofs {
            da: proven(&format!("da{b}")),
            signature: proven(&format!("sig{b}")),
            ranges: (0..ranges)
                .map(|r| proven(&format!("range{b}.{r}")))
                .collect(),
        };
        let settlement = alloy_primitives::Address::repeat_byte(0x5e);
        let (input, subproofs) = aggregation_parts(
            &keys,
            settlement,
            vec![batch(0, 2), batch(1, 1), batch(2, 3)],
        );
        assert_eq!(
            (input.da_vkey, input.signature_vkey, input.range_vkey),
            ([1; 8], [2; 8], [3; 8])
        );
        assert_eq!(input.settlement, [0x5e; 20]);
        let text = |bytes: &[Vec<u8>]| -> Vec<String> {
            bytes
                .iter()
                .map(|b| String::from_utf8(b.clone()).unwrap())
                .collect()
        };
        assert_eq!(text(&input.da), ["da0 values", "da1 values", "da2 values"]);
        assert_eq!(
            text(&input.signatures),
            ["sig0 values", "sig1 values", "sig2 values"]
        );
        let ranges = [
            "range0.0", "range0.1", "range1.0", "range2.0", "range2.1", "range2.2",
        ];
        assert_eq!(
            text(&input.ranges),
            ranges.map(|r| format!("{r} values")).to_vec()
        );
        assert_eq!(
            input.facts,
            ranges
                .map(|r| vec![format!("{r} fact").into_bytes()])
                .to_vec()
        );
        let order: Vec<(String, Sub)> = subproofs
            .into_iter()
            .map(|(proof, kind)| (String::from_utf8(proof).unwrap(), kind))
            .collect();
        let mut expected: Vec<(String, Sub)> = Vec::new();
        expected.extend((0..3).map(|b| (format!("da{b} proof"), Sub::Da)));
        expected.extend((0..3).map(|b| (format!("sig{b} proof"), Sub::Signature)));
        expected.extend(ranges.map(|r| (format!("{r} proof"), Sub::Range)));
        assert_eq!(order, expected);
    }

    /// The DA stdin is the six items the guest reads, in its order.
    #[test]
    fn da_stdin_is_in_the_guest_read_order() {
        let input = metis_da::DaInput {
            manifest: vec![1; 320],
            blob_hashes: vec![2; 64],
            settlement_instance: [3; 32],
            block_id_domain: [4; 32],
            blobs: vec![5; 16],
            kzg: vec![6; 192],
        };
        let stdin = da_stdin(input);
        assert_eq!(
            stdin.buffer,
            vec![
                bincode::serialize(&[3u8; 32]).unwrap(),
                bincode::serialize(&[4u8; 32]).unwrap(),
                vec![1; 320],
                vec![2; 64],
                vec![5; 16],
                vec![6; 192],
            ]
        );
    }

    /// On Metis's one-blob Batch: the input built from the registered
    /// Manifest, the published hash and the blob passes the DA program's
    /// check, and blobs other than the published ones are refused.
    #[test]
    fn da_input_of_a_published_batch() {
        use alloy_sol_types::SolValue;
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../crates/da/tests/data/manifest.json")).unwrap();
        let manifest: metis_da::Manifest = serde_json::from_value(v["Manifest"].clone()).unwrap();
        let hashes: Vec<B256> = serde_json::from_value(v["BlobVersionedHashes"].clone()).unwrap();
        let instance: B256 = v["Settlement"].as_str().unwrap().parse().unwrap();
        let blobs = include_bytes!("../../crates/da/tests/data/blob.bin").to_vec();
        let input = da_input(manifest.abi_encode(), instance, &hashes, blobs.clone()).unwrap();
        assert_eq!(input.blob_hashes, hashes.concat());
        // The vector's BlockID domain is the one the programs pin.
        assert_eq!(
            B256::from(input.block_id_domain),
            v["BlockDomain"].as_str().unwrap().parse::<B256>().unwrap()
        );
        let public = metis_da::verify(&input).unwrap();
        assert_eq!(public.batch, manifest.id());
        assert_eq!(public.blobCount, 1);
        assert_eq!(public.authListCommitment, manifest.authListCommitment);

        let other = [B256::repeat_byte(1)];
        assert!(da_input(manifest.abi_encode(), instance, &other, blobs).is_err());
    }
}
