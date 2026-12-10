//! Witness of the DA publications of a settlement: the account proof of
//! `L1Settlement` and one storage proof per Batch of
//! `publishedBitmap[batchID]`, at the checkpoint L1 block (`eth_getProof`).
//! The aggregation guest authenticates them
//! (`metis_aggregation::publication`), so the node is not trusted.
use alloy::providers::{DynProvider, Provider};
use alloy_primitives::{Address, B256, U256};
use anyhow::{Context, Result, ensure};
use metis_aggregation::{
    PublicationWitness,
    publication::{PUBLISHED_BITMAP_SLOT, mapping_slot},
    witness::account_rlp,
};
use serde_json::Value;

/// Storage keys per `eth_getProof` request.
const KEYS_PER_REQUEST: usize = 100;

/// The storage slot of `publishedBitmap[batch]`.
pub fn bitmap_slot(batch: B256) -> B256 {
    mapping_slot(batch, PUBLISHED_BITMAP_SLOT)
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

/// The witness of `batches` (BatchIDs, in height order) from `eth_getProof`
/// responses for the settlement, which together hold the storage proof of
/// every Batch's [`bitmap_slot`], in order.
pub fn from_proofs(responses: &[Value], batches: &[B256]) -> Result<PublicationWitness> {
    let account = responses.first().context("no eth_getProof response")?;
    let mut proofs = responses
        .iter()
        .flat_map(|r| r["storageProof"].as_array().into_iter().flatten());
    let bitmaps = batches
        .iter()
        .map(|batch| {
            let proof = proofs.next().context("storage proof missing")?;
            // Nodes return the key as requested or as a quantity.
            ensure!(
                quantity(&proof["key"])? == U256::from_be_bytes(bitmap_slot(*batch).0),
                "storage proof of another slot"
            );
            nodes(&proof["proof"])
        })
        .collect::<Result<_>>()?;
    ensure!(proofs.next().is_none(), "storage proof of an unasked slot");
    Ok(PublicationWitness {
        account: account_rlp(
            quantity(&account["nonce"])?.to(),
            quantity(&account["balance"])?,
            B256::from_slice(&bytes(&account["storageHash"])?),
            B256::from_slice(&bytes(&account["codeHash"])?),
        ),
        account_proof: nodes(&account["accountProof"])?,
        bitmaps,
    })
}

/// Fetch the witness of `batches` in the storage of `settlement` at L1 block
/// `number`: the checkpoint's execution block, which is finalized. The node
/// must still serve state proofs at that block.
pub async fn witness(
    l1: &DynProvider,
    settlement: Address,
    number: u64,
    batches: &[B256],
) -> Result<PublicationWitness> {
    let slots: Vec<B256> = batches.iter().copied().map(bitmap_slot).collect();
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
    use alloy_sol_types::SolValue;
    use metis_aggregation::{authenticate_publications, publication::state_root};
    use serde_json::json;

    /// The proofs of a node (anvil) for the bitmaps of four Batches, shaped
    /// as its `eth_getProof` responses of at most two keys each, make a
    /// witness the guest's check accepts for the Batches published in full.
    #[test]
    fn witness_from_node_proofs() {
        let v: Value = serde_json::from_str(include_str!(
            "../../crates/aggregation/tests/data/publications.json"
        ))
        .unwrap();
        let word = |v: &Value| B256::from_slice(&bytes(v).unwrap());
        let all = v["batches"].as_array().unwrap();
        let batches: Vec<(B256, u32)> = all
            .iter()
            .map(|b| {
                let manifest =
                    metis_da::Manifest::abi_decode(&bytes(&b["manifest"]).unwrap()).unwrap();
                assert_eq!(manifest.id(), word(&b["id"]));
                // The slot is the contract's `keccak256(abi.encode(id, 10))`.
                assert_eq!(bitmap_slot(manifest.id()), word(&b["slot"]));
                // The vector's third Batch fills 133 blobs, more bytes than a
                // registered Batch may have: its count is taken as given.
                let blobs = b["blobs"].as_u64().unwrap() as u32;
                if let Ok(counted) = crate::l1::blob_count(&manifest) {
                    assert_eq!(counted, blobs);
                }
                (manifest.id(), blobs)
            })
            .collect();
        let ids: Vec<B256> = batches.iter().map(|b| b.0).collect();
        // Every slot's proof as the node returned it, keyed as geth does: a
        // quantity without leading zeros.
        let storage: Vec<Value> = all
            .iter()
            .zip(&ids)
            .map(|(b, id)| {
                let key = format!("{:#x}", U256::from_be_bytes(bitmap_slot(*id).0));
                json!({ "key": key, "value": b["bitmap"], "proof": b["proof"] })
            })
            .collect();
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
        let root = state_root(&bytes(&v["header"]).unwrap()).unwrap();
        let settlement: Address = v["address"].as_str().unwrap().parse().unwrap();

        // The first three Batches are published in full.
        let witness = from_proofs(&responses, &ids).unwrap();
        let full = PublicationWitness {
            bitmaps: witness.bitmaps[..3].to_vec(),
            ..witness.clone()
        };
        authenticate_publications(&full, root, settlement, &batches[..3]).unwrap();
        // The fourth lacks a position: its bitmap is proven, and is not full.
        let error = authenticate_publications(&witness, root, settlement, &batches)
            .unwrap_err()
            .to_string();
        assert!(error.contains("is not published in full"), "{error}");
        // The witness of a subset, in another order than the responses'.
        let some = [ids[2], ids[0]];
        let keyed = |index: usize| {
            json!({
                "nonce": v["account"]["nonce"],
                "balance": v["account"]["balance"],
                "storageHash": v["account"]["storageHash"],
                "codeHash": v["account"]["codeHash"],
                "accountProof": v["accountProof"],
                "storageProof": [storage[index]],
            })
        };
        let subset = from_proofs(&[keyed(2), keyed(0)], &some).unwrap();
        authenticate_publications(&subset, root, settlement, &[batches[2], batches[0]]).unwrap();

        // A response that lacks a slot, or holds another one, is not used.
        assert!(from_proofs(&responses[..responses.len() - 1], &ids).is_err());
        let mut other = responses.clone();
        other.swap(0, 1);
        assert!(from_proofs(&other, &ids).is_err());
        assert!(from_proofs(&responses, &ids[..3]).is_err());
        assert!(from_proofs(&[], &[]).is_err());
    }

    /// Against live nodes: fetch the witness of every fully published Batch
    /// of a real `L1Settlement` from an execution node at its newest block,
    /// and check it as the guest does under that block's own state root.
    ///
    /// `METIS_LIVE_L1=<execution RPC> METIS_LIVE_SETTLEMENT=<address> cargo test
    /// -p metis-prover --lib live_publication_witness -- --ignored --nocapture`
    #[tokio::test]
    #[ignore = "requires a live L1 execution node with a settlement"]
    async fn live_publication_witness() -> Result<()> {
        use crate::contracts::IL1Settlement;
        use alloy::{providers::ProviderBuilder, rpc::types::Filter, sol_types::SolEvent};
        use alloy_primitives::keccak256;
        use metis_aggregation::publication::full_bitmap;

        let l1 = ProviderBuilder::new()
            .connect_http(std::env::var("METIS_LIVE_L1")?.parse()?)
            .erased();
        let settlement: Address = std::env::var("METIS_LIVE_SETTLEMENT")?.parse()?;
        let contract = IL1Settlement::new(settlement, &l1);
        let logs = l1
            .get_logs(
                &Filter::new()
                    .address(settlement)
                    .event_signature(IL1Settlement::BatchRegistered::SIGNATURE_HASH)
                    .from_block(0),
            )
            .await?;
        let number = l1.get_block_number().await?;
        let mut batches = Vec::new();
        for log in &logs {
            let e = IL1Settlement::BatchRegistered::decode_log(&log.inner)?.data;
            let manifest = metis_da::Manifest::abi_decode(&e.manifest)?;
            let blobs = crate::l1::blob_count(&manifest)?;
            let bitmap = contract
                .publishedBitmap(e.batchID)
                .block(number.into())
                .call()
                .await?;
            if bitmap == full_bitmap(blobs)? {
                batches.push((e.batchID, blobs));
            }
        }
        ensure!(
            !batches.is_empty(),
            "no fully published Batch at block {number}"
        );
        let ids: Vec<B256> = batches.iter().map(|b| b.0).collect();
        let witness = witness(&l1, settlement, number, &ids).await?;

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
        authenticate_publications(&witness, state_root(&header)?, settlement, &batches)?;
        println!(
            "block {number}: {} Batches, account proof of {} nodes: authenticated",
            batches.len(),
            witness.account_proof.len(),
        );
        Ok(())
    }
}
