//! Guest inputs for one settlement frontier.
//!
//! A state proof of heights `s..=e` starts from the cursor after `s - 1`:
//! - the head, from the record at `s - 1` (`RangeReplay::resume` checks it);
//! - the published L1 source and a pending one, from the Metis node at `s - 1`;
//! - the Outbox checkpoint: at the accepted height, the anchor on L1;
//!   further on, the post-state of a native replay from the accepted height;
//! - the CL frontier and L1Origin nodes, from the witness of `s`.
//!
//! Everything taken from the node is checked by the replay itself, natively
//! here and again in the guest.
use crate::metis_rpc::{MetisRpc, ReplayConfig};
use alloy_primitives::B256;
use alloy_rlp::Header;
use anyhow::{Context, Result, ensure};
use metis_aggregation::{OutboxCheckpoint, StateAnchor, replay_init};
use metis_protocol::normal::{Head, ReplayRecord, WitnessSections};
use metis_range::{
    HeightInput, OutboxState, RangeInput, ResumeInput, RollupConfig, Schedule, Start, replay,
    replay_step,
};
use ssz::{Decode, Encode};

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

/// The Genesis head, from the network's commitments and the L1 source its
/// evidence authenticates.
pub fn genesis_head(config: &ReplayConfig) -> Result<Head> {
    let c: serde_json::Value = serde_json::from_str(&config.commitments)?;
    let hash =
        |key: &str| -> Result<[u8; 32]> { Ok(serde_json::from_value::<B256>(c[key].clone())?.0) };
    let initial = metis_protocol::l1::authenticate(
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

/// The inputs of height `h` from the node.
pub async fn height(rpc: &MetisRpc, h: u64) -> Result<HeightInput> {
    let input = rpc.replay_input(h).await?;
    let record = ReplayRecord::from_ssz_bytes(&input.record)
        .map_err(|e| anyhow::anyhow!("record SSZ: {e:?}"))?;
    ensure!(
        record.header.height == h,
        "node returned the record of another height"
    );
    let header = match (record.header.kind, record.body.predicate) {
        (1, _) => input
            .header
            .context("node did not return the execution header")?,
        // An invalid execution: the replay needs the rejected candidate header,
        // which the node does not store.
        (3, 2) => anyhow::bail!("height {h}: candidate header not available from the node"),
        _ => vec![],
    };
    Ok(HeightInput {
        record: input.record,
        witness: input.witness,
        header,
        requests: vec![],
        release_code: vec![],
        history: input.history,
    })
}

/// Where a replay after `parent` starts, given the Outbox checkpoint at
/// `parent`. Also returns the History of a source pending at `parent`, which
/// must be supplied again at the first height (a resume does not carry it).
async fn start_after(
    rpc: &MetisRpc,
    config: &ReplayConfig,
    parent: u64,
    outbox: Option<OutboxState>,
) -> Result<(Start, Option<String>)> {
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
    let record = ReplayRecord::from_ssz_bytes(&at.record)
        .map_err(|e| anyhow::anyhow!("record SSZ: {e:?}"))?;
    let next = rpc.replay_input(parent + 1).await?;
    let sections = WitnessSections::decode(&next.witness)?;
    // geth ExtWitness: [headers, codes, nodes, keys].
    let execution = rlp_items(sections.execution)?;
    let nodes = rlp_items(execution.get(2).context("missing witness nodes")?)?
        .into_iter()
        .map(|node| Ok(Header::decode_bytes(&mut &node[..], false)?.to_vec()))
        .collect::<Result<Vec<_>>>()?;
    let start = Start::Resume(Box::new(ResumeInput {
        parent_header: record.header.as_ssz_bytes(),
        outbox,
        published: at
            .published
            .context("node returned no published L1 source")?,
        source_frontier: sections.native_frontier.to_vec(),
        origin_nodes: nodes,
    }));
    Ok((start, at.pending_history))
}

fn outbox_state(o: &OutboxCheckpoint) -> Option<OutboxState> {
    o.present.then_some(OutboxState {
        identity: o.identity,
        root: o.root,
        count: o.count,
    })
}

/// The RLP items of the list `raw`, each with its header.
fn rlp_items(raw: &[u8]) -> Result<Vec<&[u8]>> {
    let mut payload = raw;
    let list = Header::decode(&mut payload)?;
    ensure!(list.list, "not an RLP list");
    let mut payload = &payload[..list.payload_length];
    let mut items = Vec::new();
    while !payload.is_empty() {
        let before = payload;
        let item = Header::decode(&mut payload)?;
        let len = before.len() - payload.len() + item.payload_length;
        items.push(&before[..len]);
        payload = &before[len..];
    }
    Ok(items)
}

/// A Batch as the state inputs need it.
#[derive(Clone, Debug)]
pub struct BatchInfo {
    pub id: B256,
    pub start: u64,
    pub end: u64,
    pub parent_block_id: B256,
}

/// The state guest input for heights `start..=end` of `batch`. `accepted`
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
        let mut heights = Vec::new();
        for h in accepted_height + 1..=parent {
            heights.push(height(rpc, h).await?);
        }
        if pending.is_some() && heights[0].history.is_none() {
            heights[0].history = pending;
        }
        let native = replay(&RangeInput {
            config: rollup.clone(),
            settlement_instance: settlement.instance,
            settlement_profile: settlement.profile,
            batch: batch.id,
            accumulator_before: B256::ZERO,
            start: from,
            heights,
        })
        .context("native replay up to the range")?;
        outbox_state(&native.public_values.post.outbox)
    };

    let (from, pending) = start_after(rpc, config, parent, outbox).await?;
    let mut heights = Vec::new();
    for h in start..=end {
        heights.push(height(rpc, h).await?);
    }
    if pending.is_some() && heights[0].history.is_none() {
        heights[0].history = pending;
    }

    // The Batch accumulator before `start`.
    let mut accumulator = replay_init(
        settlement.network,
        batch.start,
        batch.end,
        batch.parent_block_id,
    );
    for h in batch.start..start {
        let record = rpc.replay_input(h).await?.record;
        accumulator = replay_step(accumulator, h, &record)?;
    }

    Ok(RangeInput {
        config: rollup.clone(),
        settlement_instance: settlement.instance,
        settlement_profile: settlement.profile,
        batch: batch.id,
        accumulator_before: accumulator,
        start: from,
        heights,
    })
}
