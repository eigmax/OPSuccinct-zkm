//! Index of the L1 events the service needs (Metis v5 §7.7, without a
//! separate index service): registered Batches, their blob publications and
//! history checkpoints. Only blocks up to the configured tag are scanned, so
//! with `safe` or `finalized` a reorg never removes an indexed event.
use crate::{
    contracts::{IHistoryRegistry, IL1Settlement},
    db::Db,
};
use alloy::{
    eips::BlockNumberOrTag,
    providers::{DynProvider, Provider},
    rpc::types::{Filter, Log},
};
use alloy_primitives::{Address, B256};
use alloy_sol_types::{SolEvent, SolValue};
use anyhow::{Context, Result, ensure};
use std::collections::HashMap;
use tracing::{info, warn};

/// Blocks per `eth_getLogs` call.
const SCAN_CHUNK: u64 = 2_000;

pub struct Indexer {
    pub provider: DynProvider,
    pub settlement: Address,
    pub registry: Address,
    pub start_block: u64,
    pub tag: BlockNumberOrTag,
}

impl Indexer {
    /// Scan from the stored cursor up to the tagged block. Returns that block.
    pub async fn sync(&self, db: &Db) -> Result<u64> {
        let target = self
            .provider
            .get_block_by_number(self.tag)
            .await?
            .context("tagged L1 block not found")?
            .header
            .number;
        let mut from = match db.cursor().await? {
            Some(done) => done + 1,
            None => self.start_block,
        };
        while from <= target {
            let to = (from + SCAN_CHUNK - 1).min(target);
            self.scan(db, from, to).await?;
            db.set_cursor(to).await?;
            from = to + 1;
        }
        Ok(target)
    }

    async fn scan(&self, db: &Db, from: u64, to: u64) -> Result<()> {
        let settlement = Filter::new()
            .address(self.settlement)
            .event_signature(vec![
                IL1Settlement::BatchRegistered::SIGNATURE_HASH,
                IL1Settlement::DAPublished::SIGNATURE_HASH,
            ])
            .from_block(from)
            .to_block(to);
        let registry = Filter::new()
            .address(self.registry)
            .event_signature(IHistoryRegistry::CheckpointRegistered::SIGNATURE_HASH)
            .from_block(from)
            .to_block(to);
        let mut times: HashMap<B256, u64> = HashMap::new();
        for log in self.provider.get_logs(&settlement).await? {
            self.settlement_log(db, &log, &mut times).await?;
        }
        for log in self.provider.get_logs(&registry).await? {
            let number = log.block_number.context("log without block")?;
            let e = IHistoryRegistry::CheckpointRegistered::decode_log(&log.inner)?.data;
            db.insert_checkpoint(self.registry, e.id, e.epoch, e.slot, number)
                .await?;
            info!(checkpoint = %e.id, slot = e.slot, "history checkpoint registered");
        }
        Ok(())
    }

    async fn settlement_log(
        &self,
        db: &Db,
        log: &Log,
        times: &mut HashMap<B256, u64>,
    ) -> Result<()> {
        let number = log.block_number.context("log without block")?;
        let hash = log.block_hash.context("log without block hash")?;
        match log.topic0() {
            Some(&IL1Settlement::BatchRegistered::SIGNATURE_HASH) => {
                let e = IL1Settlement::BatchRegistered::decode_log(&log.inner)?.data;
                let Ok(manifest) = metis_da::Manifest::abi_decode(&e.manifest) else {
                    warn!(batch = %e.batchID, "undecodable manifest; skipped");
                    return Ok(());
                };
                ensure!(
                    manifest.id() == e.batchID,
                    "BatchRegistered {} with another manifest",
                    e.batchID
                );
                db.insert_batch(
                    e.batchID,
                    &e.manifest,
                    manifest.startHeight,
                    manifest.endHeight,
                    manifest.parentBlockId,
                    manifest.lastBlockId,
                    manifest.blobVersionedHashes.len() as u32,
                    number,
                )
                .await?;
                info!(batch = %e.batchID, start = manifest.startHeight, end = manifest.endHeight,
                    blobs = manifest.blobVersionedHashes.len(), "Batch registered");
            }
            Some(&IL1Settlement::DAPublished::SIGNATURE_HASH) => {
                let e = IL1Settlement::DAPublished::decode_log(&log.inner)?.data;
                let time = match times.get(&hash) {
                    Some(t) => *t,
                    None => {
                        let t = self
                            .provider
                            .get_block_by_hash(hash)
                            .await?
                            .context("publication block not found")?
                            .header
                            .timestamp;
                        times.insert(hash, t);
                        t
                    }
                };
                db.insert_publication(
                    e.publicationID,
                    e.batchID,
                    e.blobOffset,
                    &e.versionedHashes,
                    number,
                    hash,
                    time,
                )
                .await?;
            }
            _ => {}
        }
        Ok(())
    }
}

/// Pick publications that cover the Batch's blobs exactly once, in order:
/// `publicationLengths` for `acceptRange` (Metis v5 §7.6). Returns the chosen
/// publications, or None while no exact cover exists. Searches all choices,
/// so a publication that leads to a dead end does not hide a valid cover.
pub fn cover(
    hashes: &[B256],
    publications: &[crate::db::Publication],
) -> Option<Vec<crate::db::Publication>> {
    fn from(
        offset: usize,
        hashes: &[B256],
        publications: &[crate::db::Publication],
        chosen: &mut Vec<crate::db::Publication>,
    ) -> bool {
        if offset == hashes.len() {
            return true;
        }
        for p in publications {
            let n = p.versioned_hashes.len();
            let fits = p.blob_offset as usize == offset
                && n > 0
                && offset + n <= hashes.len()
                && p.versioned_hashes
                    .iter()
                    .zip(&hashes[offset..])
                    .all(|(a, b)| a.as_slice() == b.as_slice());
            if fits {
                chosen.push(p.clone());
                if from(offset + n, hashes, publications, chosen) {
                    return true;
                }
                chosen.pop();
            }
        }
        false
    }
    let mut chosen = Vec::new();
    from(0, hashes, publications, &mut chosen).then_some(chosen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Publication;

    fn publication(offset: i32, hashes: &[u8]) -> Publication {
        Publication {
            publication_id: vec![offset as u8],
            batch_id: vec![0; 32],
            blob_offset: offset,
            versioned_hashes: hashes.iter().map(|b| vec![*b; 32]).collect(),
            l1_block_number: 1,
            l1_block_hash: vec![0; 32],
            l1_block_time: 0,
        }
    }

    #[test]
    fn covers_the_blobs_exactly_once() {
        // Metis v5 §7.6: p1 covers 0..6, p2 6..8, p3 4..8 overlaps p1.
        let hashes: Vec<B256> = (1..=8u8).map(B256::repeat_byte).collect();
        let p1 = publication(0, &[1, 2, 3, 4, 5, 6]);
        let p2 = publication(6, &[7, 8]);
        let p3 = publication(4, &[5, 6, 7, 8]);
        let chosen = cover(&hashes, &[p3.clone(), p1.clone(), p2.clone()]).unwrap();
        let lengths: Vec<usize> = chosen.iter().map(|p| p.versioned_hashes.len()).collect();
        assert_eq!(lengths, vec![6, 2]);
        // p1 then p3 overlaps; without p2 there is no exact cover.
        assert!(cover(&hashes, &[p1.clone(), p3.clone()]).is_none());
        assert!(cover(&hashes, std::slice::from_ref(&p1)).is_none());
        // A dead end listed first does not hide a valid cover: q1 (0..4) can
        // only continue with p3 (4..8).
        let q1 = publication(0, &[1, 2, 3, 4]);
        let chosen = cover(&hashes, &[p1, q1, p3]).unwrap();
        let lengths: Vec<usize> = chosen.iter().map(|p| p.versioned_hashes.len()).collect();
        assert_eq!(lengths, vec![4, 4]);
        // A publication with other hashes at the right offset does not count.
        assert!(
            cover(
                &hashes,
                &[publication(0, &[1, 2, 3, 4, 5, 6]), publication(6, &[7, 9])]
            )
            .is_none()
        );
    }
}
