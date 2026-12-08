//! The witness the aggregation guest authenticates a settlement's History
//! Facts with (`metis_aggregation::history`): a registered finalized
//! checkpoint, the L1 execution headers from its execution block down to the
//! oldest fact's, the Beacon headers of the facts before Gloas, and the
//! Beacon headers below the checkpoint down to the oldest fact from Gloas on.
//!
//! Nothing fetched here is trusted: the guest checks every hash, and the
//! checkpoint's ID against the registered one. Only finalized L1 blocks are
//! read, by hash or below a block read by hash, so answers do not change.
use crate::{blobs::Beacon, contracts::IHistoryRegistry};
use alloy::providers::{DynProvider, Provider};
use alloy_primitives::{Address, B256, keccak256};
use anyhow::{Context, Result, ensure};
use metis_aggregation::{
    Fact, HistoryWitness,
    history::{BeaconHeader, checkpoint_id, header_links},
    witness,
};
use serde_json::Value;

/// A registered checkpoint, as indexed from `CheckpointRegistered`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registered {
    pub id: B256,
    pub epoch: u64,
    pub slot: u64,
}

/// The slot of the newest of these encoded facts.
pub fn newest_slot<'a>(facts: impl IntoIterator<Item = &'a [u8]>) -> Result<Option<u64>> {
    let mut newest = None;
    for fact in facts {
        newest = newest.max(Some(Fact::decode(fact)?.slot));
    }
    Ok(newest)
}

async fn block(l1: &DynProvider, method: &'static str, id: String) -> Result<Value> {
    let block: Value = l1
        .raw_request(method.into(), (id.clone(), false))
        .await
        .with_context(|| format!("{method} {id}"))?;
    ensure!(!block.is_null(), "L1 block {id} not found");
    Ok(block)
}

/// Number of the L1 block with hash `hash`.
pub async fn block_number(l1: &DynProvider, hash: B256) -> Result<u64> {
    number(&block(l1, "eth_getBlockByHash", hash.to_string()).await?)
}

fn number(block: &Value) -> Result<u64> {
    let digits = block["number"]
        .as_str()
        .and_then(|n| n.strip_prefix("0x"))
        .context("block number")?;
    Ok(u64::from_str_radix(digits, 16)?)
}

/// Build the witness of `facts`, the merged encoded facts of a settlement in
/// ascending order, under `checkpoint`. `gloas_slot` is the first Gloas slot
/// of L1 (`metis_range::gloas_slot`).
pub async fn witness(
    l1: &DynProvider,
    beacon: &Beacon,
    registry: Address,
    checkpoint: Registered,
    facts: &[&[u8]],
    gloas_slot: u64,
) -> Result<HistoryWitness> {
    let registry = IHistoryRegistry::new(registry, l1);
    let (network, instance, profile) = (
        registry.network().call().await?,
        registry.instance().call().await?,
        registry.historyProfile().call().await?,
    );
    // The finalized block of the checkpoint: its light-client header holds
    // the branch from an executed block's hash to the block body.
    let slot = checkpoint.slot;
    let header = beacon
        .get(&format!("/eth/v1/beacon/headers/{slot}"))
        .await?;
    let root = header["data"]["root"].as_str().context("block root")?;
    let bootstrap = beacon
        .get(&format!("/eth/v1/beacon/light_client/bootstrap/{root}"))
        .await?;
    let finalized = witness::checkpoint(
        &bootstrap["data"]["header"],
        network,
        instance,
        profile,
        checkpoint.epoch,
        gloas_slot,
    )
    .context("checkpoint light-client header")?;
    ensure!(
        checkpoint_id(
            network,
            instance,
            checkpoint.epoch,
            finalized.header.slot,
            finalized.header.root(),
            finalized.header.state_root.into(),
            profile,
        ) == checkpoint.id,
        "Beacon block at slot {slot} is not the registered checkpoint {}",
        checkpoint.id
    );

    let decoded = facts
        .iter()
        .map(|f| Fact::decode(f))
        .collect::<Result<Vec<_>>>()?;
    let oldest = decoded.first().context("no history fact")?;
    let top = block(
        l1,
        "eth_getBlockByHash",
        B256::from(finalized.execution).to_string(),
    )
    .await?;
    let bottom = block(l1, "eth_getBlockByHash", oldest.execution.to_string()).await?;
    let (top, bottom) = (number(&top)?, number(&bottom)?);
    ensure!(
        bottom <= top,
        "checkpoint {} is older than the oldest L1 source",
        checkpoint.id
    );
    let mut headers = Vec::with_capacity((top - bottom + 1) as usize);
    for n in (bottom..=top).rev() {
        let block = block(l1, "eth_getBlockByNumber", format!("0x{n:x}")).await?;
        headers.push(witness::execution_header_rlp(&block)?);
    }

    // A fact from Gloas on needs no Beacon header of its own (see below).
    let mut beacons = Vec::new();
    for fact in decoded.iter().filter(|f| f.slot < gloas_slot) {
        beacons.push(header_by_root(beacon, fact.beacon).await?);
    }

    // The newest fact before Gloas can be of the last block before Gloas,
    // with Gloas blocks whose payloads are not in the chain above it. The
    // execution chain then names a later Beacon block: link it down.
    let mut bridge = Vec::new();
    if let Some(fact) = decoded.iter().rfind(|f| f.slot < gloas_slot) {
        let at = headers
            .iter()
            .position(|raw| keccak256(raw) == fact.execution)
            .context("L1 source is not in the checkpoint's execution history")?;
        let mut ancestor = match at.checked_sub(1) {
            Some(above) => header_links(&headers[above])?.1,
            None if finalized.header.slot < gloas_slot => finalized.header.root(),
            None => finalized.header.parent_root.into(),
        };
        while ancestor != fact.beacon {
            let link = header_by_root(beacon, ancestor).await?;
            ensure!(
                link.slot > fact.slot,
                "Beacon block of L1 source at slot {} is not in the checkpoint's history",
                fact.slot
            );
            ancestor = link.parent_root.into();
            bridge.push(link);
        }
    }

    // From Gloas on a fact's Beacon block is authenticated along the Beacon
    // headers below the checkpoint block, down to the oldest such fact.
    let mut ancestors = Vec::new();
    if let Some(oldest) = decoded.iter().find(|f| f.slot >= gloas_slot) {
        let mut root = finalized.header.root();
        let mut parent = B256::from(finalized.header.parent_root);
        while root != oldest.beacon {
            let header = header_by_root(beacon, parent).await?;
            ensure!(
                header.slot >= oldest.slot,
                "Beacon block of L1 source at slot {} is not in the checkpoint's history",
                oldest.slot
            );
            (root, parent) = (parent, header.parent_root.into());
            ancestors.push(header);
        }
    }
    Ok(HistoryWitness {
        checkpoint: finalized,
        headers,
        beacons,
        bridge,
        ancestors,
    })
}

async fn header_by_root(beacon: &Beacon, root: B256) -> Result<BeaconHeader> {
    let header = beacon
        .get(&format!("/eth/v1/beacon/headers/{root}"))
        .await?;
    let header = witness::beacon_header(&header["data"]["header"]["message"])?;
    ensure!(header.root() == root, "Beacon node served another header");
    Ok(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newest_slot_of_facts() {
        let fact = |slot| {
            Fact {
                slot,
                beacon: B256::ZERO,
                execution: B256::ZERO,
            }
            .encode()
        };
        let facts = [fact(7), fact(300), fact(12)];
        assert_eq!(
            newest_slot(facts.iter().map(Vec::as_slice)).unwrap(),
            Some(300)
        );
        assert_eq!(newest_slot([]).unwrap(), None);
        assert!(newest_slot([&[0u8; 3][..]]).is_err());
    }
}
