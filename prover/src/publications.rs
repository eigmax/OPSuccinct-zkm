//! Witness of the Batch registrations and DA publications of a settlement:
//! the account and storage proofs of `L1Settlement` at the checkpoint L1
//! block (`eth_getProof`). The aggregation guest authenticates them
//! (`metis_aggregation::publication`), so the node is not trusted.
use alloy::providers::{DynProvider, Provider};
use alloy_primitives::{Address, B256, U256};
use anyhow::{Context, Result, ensure};
use metis_aggregation::{
    PublicationWitness,
    publication::{
        BATCH_BLOB_COUNT_SLOT, BatchPublications, PUBLICATIONS_SLOT, Publication, mapping_slot,
    },
    witness::account_rlp,
};
use serde_json::Value;

/// Storage keys per `eth_getProof` request.
const KEYS_PER_REQUEST: usize = 100;

/// A Batch and the publications chosen to cover its blobs, in blob order.
pub struct Published {
    pub batch_id: B256,
    /// `abi.encode(BatchManifest)`.
    pub manifest: Vec<u8>,
    /// Per publication, its ID and the blobs it carried.
    pub publications: Vec<(B256, u32)>,
}

impl Published {
    /// The storage slots the guest reads for this Batch: its blob count, then
    /// each publication.
    fn slots(&self) -> Vec<B256> {
        let mut slots = vec![mapping_slot(self.batch_id, BATCH_BLOB_COUNT_SLOT)];
        slots.extend(
            self.publications
                .iter()
                .map(|(id, _)| mapping_slot(*id, PUBLICATIONS_SLOT)),
        );
        slots
    }
}

fn bytes(v: &Value) -> Result<Vec<u8>> {
    Ok(alloy_primitives::hex::decode(
        v.as_str().context("not a hex string")?,
    )?)
}

fn nodes(v: &Value) -> Result<Vec<Vec<u8>>> {
    v.as_array()
        .context("not a proof")?
        .iter()
        .map(bytes)
        .collect()
}

fn quantity(v: &Value) -> Result<U256> {
    Ok(v.as_str().context("not a quantity")?.parse()?)
}

/// The witness of `batches` from `eth_getProof` responses for the settlement,
/// which together hold the storage proofs of every slot of
/// [`Published::slots`], in order.
pub fn from_proofs(responses: &[Value], batches: &[Published]) -> Result<PublicationWitness> {
    let account = responses.first().context("no eth_getProof response")?;
    let mut proofs = responses
        .iter()
        .flat_map(|r| r["storageProof"].as_array().into_iter().flatten());
    let mut next = |slot: B256| -> Result<Vec<Vec<u8>>> {
        let proof = proofs.next().context("storage proof missing")?;
        // Nodes return the key as requested or as a quantity.
        ensure!(
            quantity(&proof["key"])? == U256::from_be_bytes(slot.0),
            "storage proof of another slot"
        );
        nodes(&proof["proof"])
    };
    let batches = batches
        .iter()
        .map(|b| {
            let mut slots = b.slots().into_iter();
            Ok(BatchPublications {
                manifest: b.manifest.clone(),
                registration: next(slots.next().expect("the blob count slot"))?,
                publications: b
                    .publications
                    .iter()
                    .zip(slots)
                    .map(|((_, count), slot)| {
                        Ok(Publication {
                            count: *count,
                            proof: next(slot)?,
                        })
                    })
                    .collect::<Result<_>>()?,
            })
        })
        .collect::<Result<_>>()?;
    Ok(PublicationWitness {
        account: account_rlp(
            quantity(&account["nonce"])?.to(),
            quantity(&account["balance"])?,
            B256::from_slice(&bytes(&account["storageHash"])?),
            B256::from_slice(&bytes(&account["codeHash"])?),
        ),
        account_proof: nodes(&account["accountProof"])?,
        batches,
    })
}

/// Fetch the witness of `batches` in the storage of `settlement` at L1 block
/// `number`: the checkpoint's execution block, which is finalized. The node
/// must still serve state proofs at that block.
pub async fn witness(
    l1: &DynProvider,
    settlement: Address,
    number: u64,
    batches: &[Published],
) -> Result<PublicationWitness> {
    let slots: Vec<B256> = batches.iter().flat_map(Published::slots).collect();
    let mut responses = Vec::new();
    for keys in slots.chunks(KEYS_PER_REQUEST) {
        let response: Value = l1
            .raw_request(
                "eth_getProof".into(),
                (settlement, keys.to_vec(), format!("0x{number:x}")),
            )
            .await
            .with_context(|| format!("eth_getProof of {settlement} at L1 block {number}"))?;
        ensure!(!response.is_null(), "no state proof at L1 block {number}");
        responses.push(response);
    }
    from_proofs(&responses, batches)
}

#[cfg(test)]
mod tests {
    use super::*;
    use metis_aggregation::{authenticate_publications, publication::state_root};
    use serde_json::json;

    /// The proofs of a node (anvil) for three Batches, shaped as its
    /// `eth_getProof` responses of at most two keys each, make a witness the
    /// guest's check accepts.
    #[test]
    fn witness_from_node_proofs() {
        let v: Value = serde_json::from_str(include_str!(
            "../../crates/aggregation/tests/data/publications.json"
        ))
        .unwrap();
        let word = |v: &Value| B256::from_slice(&bytes(v).unwrap());
        let batches: Vec<Published> = v["batches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| Published {
                batch_id: word(&b["id"]),
                manifest: bytes(&b["manifest"]).unwrap(),
                publications: b["publicationIDs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .zip(b["lengths"].as_array().unwrap())
                    .map(|(id, count)| (word(id), count.as_u64().unwrap() as u32))
                    .collect(),
            })
            .collect();
        // Every slot's proof as the node returned it, keyed as geth does: a
        // quantity without leading zeros.
        let mut storage = Vec::new();
        for (b, published) in v["batches"].as_array().unwrap().iter().zip(&batches) {
            let mut proofs = vec![b["registrationProof"].clone()];
            proofs.extend(b["publicationProofs"].as_array().unwrap().iter().cloned());
            for (slot, proof) in published.slots().into_iter().zip(proofs) {
                let key = format!("{:#x}", U256::from_be_bytes(slot.0));
                storage.push(json!({ "key": key, "value": "0x1", "proof": proof }));
            }
        }
        let responses: Vec<Value> = storage
            .chunks(2)
            .map(|chunk| {
                json!({
                    "nonce": v["account"]["nonce"],
                    "balance": v["account"]["balance"],
                    "storageHash": v["account"]["storageHash"],
                    "codeHash": v["account"]["codeHash"],
                    "accountProof": v["accountProof"],
                    "storageProof": chunk,
                })
            })
            .collect();
        let witness = from_proofs(&responses, &batches).unwrap();

        let root = state_root(&bytes(&v["header"]).unwrap()).unwrap();
        let settlement: Address = v["address"].as_str().unwrap().parse().unwrap();
        let ids: Vec<B256> = batches.iter().map(|b| b.batch_id).collect();
        authenticate_publications(&witness, root, settlement, word(&v["instance"]), &ids).unwrap();

        // A response that lacks a slot, or holds another one, is not used.
        assert!(from_proofs(&responses[..responses.len() - 1], &batches).is_err());
        let mut other = responses.clone();
        other.swap(0, 1);
        assert!(from_proofs(&other, &batches).is_err());
    }

    /// Against live nodes: fetch the witness of every covered Batch of a real
    /// `L1Settlement` from an execution node, at its newest block and at the
    /// block of the last publication, and check it as the guest does under
    /// that block's own state root.
    ///
    /// `METIS_LIVE_L1=<execution RPC> METIS_LIVE_SETTLEMENT=<address> cargo test
    /// -p metis-prover --lib live_publication_witness -- --ignored --nocapture`
    #[tokio::test]
    #[ignore = "requires a live L1 execution node with a settlement"]
    async fn live_publication_witness() -> Result<()> {
        use crate::{contracts::IL1Settlement, db::Publication, l1::cover};
        use alloy::{
            providers::ProviderBuilder,
            rpc::types::Filter,
            sol_types::{SolEvent, SolValue},
        };
        use alloy_primitives::keccak256;

        let l1 = ProviderBuilder::new()
            .connect_http(std::env::var("METIS_LIVE_L1")?.parse()?)
            .erased();
        let settlement: Address = std::env::var("METIS_LIVE_SETTLEMENT")?.parse()?;
        let instance = IL1Settlement::new(settlement, &l1)
            .settlementInstance()
            .call()
            .await?;
        let logs = l1
            .get_logs(&Filter::new().address(settlement).from_block(0))
            .await?;
        let mut manifests = Vec::new();
        let mut publications = Vec::new();
        for log in &logs {
            let number = log.block_number.context("log without block")? as i64;
            match log.topic0() {
                Some(&IL1Settlement::BatchRegistered::SIGNATURE_HASH) => {
                    let e = IL1Settlement::BatchRegistered::decode_log(&log.inner)?.data;
                    manifests.push((e.batchID, e.manifest.to_vec()));
                }
                Some(&IL1Settlement::DAPublished::SIGNATURE_HASH) => {
                    let e = IL1Settlement::DAPublished::decode_log(&log.inner)?.data;
                    publications.push(Publication {
                        publication_id: e.publicationID.to_vec(),
                        batch_id: e.batchID.to_vec(),
                        blob_offset: e.blobOffset as i32,
                        versioned_hashes: e.versionedHashes.iter().map(|h| h.to_vec()).collect(),
                        l1_block_number: number,
                        l1_block_hash: log.block_hash.context("log without hash")?.to_vec(),
                        l1_block_time: 0,
                    });
                }
                _ => {}
            }
        }
        let latest = l1.get_block_number().await?;
        let last = publications
            .iter()
            .map(|p| p.l1_block_number as u64)
            .max()
            .context("no publication")?;
        for number in [latest, last] {
            let mut published = Vec::new();
            for (id, manifest) in &manifests {
                let decoded = <metis_da::Manifest as SolValue>::abi_decode(manifest)?;
                let pubs: Vec<_> = publications
                    .iter()
                    .filter(|p| p.batch_id == id.as_slice() && p.l1_block_number as u64 <= number)
                    .cloned()
                    .collect();
                let Some(chosen) = cover(&decoded.blobVersionedHashes, &pubs) else {
                    continue;
                };
                published.push(Published {
                    batch_id: *id,
                    manifest: manifest.clone(),
                    publications: chosen
                        .iter()
                        .map(|p| {
                            (
                                B256::from_slice(&p.publication_id),
                                p.versioned_hashes.len() as u32,
                            )
                        })
                        .collect(),
                });
            }
            ensure!(!published.is_empty(), "no covered Batch at block {number}");
            let witness = witness(&l1, settlement, number, &published).await?;

            // The state root of that block's header, as the guest takes it.
            let block: Value = l1
                .raw_request(
                    "eth_getBlockByNumber".into(),
                    (format!("0x{number:x}"), false),
                )
                .await?;
            let header = metis_aggregation::witness::execution_header_rlp(&block)?;
            ensure!(
                keccak256(&header).to_string() == block["hash"].as_str().unwrap_or_default(),
                "header does not hash to the block"
            );
            let ids: Vec<B256> = published.iter().map(|b| b.batch_id).collect();
            authenticate_publications(&witness, state_root(&header)?, settlement, instance, &ids)?;
            let slots: usize = published.iter().map(|b| b.slots().len()).sum();
            println!(
                "block {number} of {latest}: {} Batches, {slots} storage proofs, account proof of {} nodes: authenticated",
                published.len(),
                witness.account_proof.len(),
            );
        }
        Ok(())
    }
}
