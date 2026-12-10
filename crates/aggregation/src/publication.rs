//! Authentication of DA publications in the storage of `L1Settlement`, under
//! the state root of the checkpoint L1 block.
//!
//! `publishDA` authenticates the blobs of its transaction against the
//! position-bound `blobHashesRoot` of the Manifest and sets their positions in
//! `publishedBitmap[BatchID]`, one bit per blob position. A bit is never
//! cleared, so what holds in the checkpoint L1 block's state holds in every
//! later one. The aggregation guest proves the bitmap of every Batch there
//! and requires all `N` bits of a Batch of `N` blobs, `2^N - 1`. `N` is the
//! `blobCount` the Batch's DA proof commits, which it derived from the
//! Manifest's `encodedLength` as the contract does.
//!
//! The BatchID commits to the Manifest and so to its `blobHashesRoot`: the
//! published blobs are the ones the DA proof opened.
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_trie::{Nibbles, proof::verify_proof};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::history::rlp_item;

/// Storage slot of `L1Settlement.publishedBitmap`
/// (`L1Settlement.PUBLISHED_BITMAP_SLOT`).
pub const PUBLISHED_BITMAP_SLOT: u64 = 10;
/// Most blobs of a Batch the bitmap has a bit for. The protocol's limit is
/// lower: 133, the blobs of 16 MiB.
pub const MAX_BLOBS: u32 = 256;

/// What authenticates the Batches of a settlement as published. Nothing in
/// it is trusted.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PublicationWitness {
    /// RLP of the settlement's account in the checkpoint L1 block's state.
    pub account: Vec<u8>,
    /// Its proof under that block's state root.
    pub account_proof: Vec<Vec<u8>>,
    /// Per Batch, in height order, the storage proof of
    /// `publishedBitmap[BatchID]`.
    pub bitmaps: Vec<Vec<Vec<u8>>>,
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

/// The value of `publishedBitmap[BatchID]` once every one of `blobs` blob
/// positions is published: `2^blobs - 1`.
pub fn full_bitmap(blobs: u32) -> Result<U256> {
    ensure!(
        (1..=MAX_BLOBS).contains(&blobs),
        "blob count outside the bitmap"
    );
    Ok(U256::MAX >> (MAX_BLOBS - blobs))
}

/// Require storage slot `slot` under `root` to hold the nonzero `value`.
fn prove_slot(root: B256, slot: B256, value: U256, proof: &[Vec<u8>]) -> Result<()> {
    ensure!(!value.is_zero(), "a zero slot has no leaf");
    // A storage value is the RLP of its big-endian bytes without leading zeros.
    let bytes = value.to_be_bytes::<32>();
    let trimmed = &bytes[value.leading_zeros() / 8..];
    let mut expected = Vec::with_capacity(33);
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

/// Require every blob position of every Batch of `batches` (BatchID and blob
/// count, in height order) to be published in the storage of `settlement`
/// under `state_root`.
pub fn authenticate_publications(
    witness: &PublicationWitness,
    state_root: B256,
    settlement: Address,
    batches: &[(B256, u32)],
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
        witness.bitmaps.len() == batches.len(),
        "one publication witness per Batch"
    );
    for (proof, (id, blobs)) in witness.bitmaps.iter().zip(batches) {
        prove_slot(
            storage,
            mapping_slot(*id, PUBLISHED_BITMAP_SLOT),
            full_bitmap(*blobs)?,
            proof,
        )
        .with_context(|| format!("Batch {id} is not published in full"))?;
    }
    Ok(())
}
