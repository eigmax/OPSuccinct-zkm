//! Authentication of Batch registrations and DA publications in the storage
//! of `L1Settlement`, under the state root of the checkpoint L1 block.
//!
//! `publishDA` registers a Batch by `batchBlobCount[BatchID] = blobs` and
//! records each blob transaction by `publications[PublicationID] = true`.
//! Neither is ever cleared, so what holds in the checkpoint L1 block's state
//! holds in every later one. The aggregation guest proves both slots there
//! instead of `acceptRange` reading them for manifests in calldata.
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::SolType;
use alloy_trie::{Nibbles, proof::verify_proof};
use anyhow::{Context, Result, ensure};
use metis_da::Manifest;
use serde::{Deserialize, Serialize};

use crate::history::rlp_item;

/// Storage slot of `L1Settlement.batchBlobCount`.
pub const BATCH_BLOB_COUNT_SLOT: u64 = 10;
/// Storage slot of `L1Settlement.publications`.
pub const PUBLICATIONS_SLOT: u64 = 11;
/// Domain of a PublicationID (`BatchManifest.sol`).
pub const PUBLICATION_TAG: &[u8] = b"METIS_PUBLICATION_V1";

/// One blob transaction of a Batch.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Publication {
    /// Blobs it carried.
    pub count: u32,
    /// Storage proof of `publications[PublicationID]`.
    pub proof: Vec<Vec<u8>>,
}

/// The registration and publications of one Batch.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BatchPublications {
    /// `abi.encode(BatchManifest)`.
    pub manifest: Vec<u8>,
    /// Storage proof of `batchBlobCount[BatchID]`.
    pub registration: Vec<Vec<u8>>,
    /// Adjacent publications covering every blob once, in blob order.
    pub publications: Vec<Publication>,
}

/// What authenticates the Batches of a settlement as registered and
/// published. Nothing in it is trusted.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PublicationWitness {
    /// RLP of the settlement's account in the checkpoint L1 block's state.
    pub account: Vec<u8>,
    /// Its proof under that block's state root.
    pub account_proof: Vec<Vec<u8>>,
    /// One per Batch, in height order.
    pub batches: Vec<BatchPublications>,
}

/// `stateRoot` of an RLP execution header: its field 3.
pub fn state_root(raw: &[u8]) -> Result<B256> {
    let (mut rest, tail) = rlp_item(raw, true)?;
    ensure!(tail.is_empty(), "bytes after the execution header");
    for _ in 0..3 {
        rest = rlp_item(rest, false).context("short execution header")?.1;
    }
    let (root, _) = rlp_item(rest, false).context("short execution header")?;
    ensure!(root.len() == 32, "execution header state root");
    Ok(B256::from_slice(root))
}

/// `storageRoot` of an RLP account: its field 2.
fn storage_root(account: &[u8]) -> Result<B256> {
    let (mut rest, tail) = rlp_item(account, true)?;
    ensure!(tail.is_empty(), "bytes after the account");
    for _ in 0..2 {
        rest = rlp_item(rest, false).context("short account")?.1;
    }
    let (root, _) = rlp_item(rest, false).context("short account")?;
    ensure!(root.len() == 32, "account storage root");
    Ok(B256::from_slice(root))
}

/// Slot of `mapping[key]` for the mapping at `slot`.
pub fn mapping_slot(key: B256, slot: u64) -> B256 {
    let mut preimage = [0u8; 64];
    preimage[..32].copy_from_slice(key.as_slice());
    preimage[56..].copy_from_slice(&slot.to_be_bytes());
    keccak256(preimage)
}

/// `publicationId(instance, batch, offset, hashes)` of `BatchManifest.sol`.
pub fn publication_id(instance: B256, batch: B256, offset: u32, hashes: &[B256]) -> B256 {
    let mut preimage = Vec::with_capacity(32 * (6 + hashes.len()));
    preimage.extend_from_slice(keccak256(PUBLICATION_TAG).as_slice());
    preimage.extend_from_slice(instance.as_slice());
    preimage.extend_from_slice(batch.as_slice());
    preimage.extend_from_slice(&U256::from(offset).to_be_bytes::<32>());
    preimage.extend_from_slice(&U256::from(5 * 32).to_be_bytes::<32>());
    preimage.extend_from_slice(&U256::from(hashes.len()).to_be_bytes::<32>());
    for hash in hashes {
        preimage.extend_from_slice(hash.as_slice());
    }
    keccak256(preimage)
}

/// Require storage slot `slot` under `root` to hold the nonzero `value`.
fn prove_slot(root: B256, slot: B256, value: u32, proof: &[Vec<u8>]) -> Result<()> {
    // A storage value is the RLP of its big-endian bytes without leading zeros.
    let bytes = value.to_be_bytes();
    let trimmed = &bytes[value.leading_zeros() as usize / 8..];
    let mut expected = Vec::with_capacity(5);
    if trimmed.len() != 1 || trimmed[0] >= 0x80 {
        expected.push(0x80 + trimmed.len() as u8);
    }
    expected.extend_from_slice(trimmed);
    let nodes: Vec<Bytes> = proof.iter().map(|n| Bytes::copy_from_slice(n)).collect();
    verify_proof(
        root,
        Nibbles::unpack(keccak256(slot)),
        Some(expected),
        &nodes,
    )
    .map_err(|e| anyhow::anyhow!("storage proof: {e}"))
}

/// Require every Batch of `batches` (BatchIDs in height order) to be
/// registered and its blobs covered exactly once by recorded publications, in
/// the storage of `settlement` under `state_root`.
pub fn authenticate_publications(
    witness: &PublicationWitness,
    state_root: B256,
    settlement: Address,
    instance: B256,
    batches: &[B256],
) -> Result<()> {
    let nodes: Vec<Bytes> = witness
        .account_proof
        .iter()
        .map(|n| Bytes::copy_from_slice(n))
        .collect();
    verify_proof(
        state_root,
        Nibbles::unpack(keccak256(settlement)),
        Some(witness.account.clone()),
        &nodes,
    )
    .map_err(|e| anyhow::anyhow!("settlement account proof: {e}"))?;
    let storage = storage_root(&witness.account)?;

    ensure!(
        witness.batches.len() == batches.len(),
        "one publication witness per Batch"
    );
    for (batch, id) in witness.batches.iter().zip(batches) {
        let manifest =
            <Manifest as SolType>::abi_decode(&batch.manifest).context("Batch manifest")?;
        ensure!(manifest.id() == *id, "manifest is not the Batch's");
        let hashes = &manifest.blobVersionedHashes;
        let total = u32::try_from(hashes.len()).context("blob count")?;
        ensure!(total != 0, "Batch without blobs");
        prove_slot(
            storage,
            mapping_slot(*id, BATCH_BLOB_COUNT_SLOT),
            total,
            &batch.registration,
        )
        .context("Batch is not registered")?;

        let mut offset = 0u32;
        for publication in &batch.publications {
            let end = offset
                .checked_add(publication.count)
                .filter(|end| publication.count != 0 && *end <= total)
                .context("publication outside the Batch")?;
            let slice = &hashes[offset as usize..end as usize];
            prove_slot(
                storage,
                mapping_slot(
                    publication_id(instance, *id, offset, slice),
                    PUBLICATIONS_SLOT,
                ),
                1,
                &publication.proof,
            )
            .context("publication is not recorded")?;
            offset = end;
        }
        ensure!(offset == total, "publications do not cover the Batch");
    }
    Ok(())
}
