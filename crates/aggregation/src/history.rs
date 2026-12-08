//! Authentication of the History Facts under a finalized Ethereum checkpoint
//! registered in Metis `HistoryRegistry`.
//!
//! A [`Fact`] names an L1 source the replay used: a finalized Beacon block,
//! by slot and root, and the execution block Metis pairs with it. The guest
//! authenticates every fact of a settlement from one checkpoint, along the
//! execution chain only:
//!
//! 1. The checkpoint is the finalized Beacon block `HistoryRegistry`
//!    registered from EIP-4788. Its ID is recomputed from its preimage, so
//!    `L1Settlement`'s check that the ID is registered binds every field.
//! 2. An SSZ branch from the checkpoint block's `body_root` gives the
//!    **checkpoint L1 block hash**: the hash of the block's own execution
//!    payload before Gloas, of the parent of its bid's block from Gloas on.
//! 3. Execution headers hash-link that block down to the oldest fact's. Every
//!    fact's execution hash is one of them. This authenticates what a source
//!    gives the L2 state: its execution header holds the state root, time and
//!    fee fields the replay checks the source against.
//! 4. Before Gloas, a fact's Beacon header hashes to its Beacon root and
//!    holds its slot, and that block is shown to be the one that carried the
//!    execution block:
//!    - it is an ancestor of the checkpoint: its root is the
//!      `parent_beacon_block_root` (EIP-4788) of the header above the
//!      execution block, or the checkpoint's block root for the checkpoint L1
//!      block itself. Where
//!      Gloas blocks without a payload of the chain lie in between, their
//!      Beacon headers link to it by `parent_root`;
//!    - its `parent_root` is the `parent_beacon_block_root` of the execution
//!      block. One Beacon block of a chain has a given parent, so it is the
//!      block that carried the payload.
//!
//! 5. From Gloas on, a fact's Beacon block is an ancestor of the checkpoint
//!    block: Beacon headers hash-link the checkpoint block down to the oldest
//!    such fact by `parent_root`, and the fact's root and slot are those of
//!    one of them.
//!
//! No Beacon state is read: the witness is the checkpoint block's header and
//! execution branch, the execution headers, one Beacon header per fact before
//! Gloas, the Beacon headers of that gap at the fork, and the Beacon headers
//! from the checkpoint down to the oldest fact from Gloas on.
//!
//! **Step 5 does not tie a Gloas Beacon block to its execution block.** A
//! Gloas (EIP-7732) Beacon block carries a builder's bid, and Metis pairs it
//! with the parent of the bid's block, so no execution header names it. The
//! range guest checks that pairing: the fact's Beacon header proves the
//! execution hash in its body (Metis `l1::external`). Here the Beacon block
//! is shown to be finalized, and the execution block too.
//!
//! Metis defines the checkpoint ID (`HistoryRegistry.sol`). The History Facts
//! encoding and digest are defined here, since only the range and aggregation
//! programs read them. [`Fact::encode`] holds the fields of Metis
//! `metis-da range-input` facts.
use alloy_primitives::{B256, U256, keccak256};
use alloy_sol_types::SolValue;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Domain of the checkpoint ID (Metis `HistoryRegistry.DOMAIN`).
pub const CHECKPOINT_TAG: &[u8] = b"METIS_HISTORY_CHECKPOINT_V1";

/// Generalized index of `execution_payload.block_hash` in a Deneb to Fulu
/// `BeaconBlockBody` (go-ethereum `BodyIndexExecBlockHashDeneb`).
pub const BLOCK_HASH_GINDEX: u64 = 812;
/// Generalized index of `signed_execution_payload_bid.message.parent_block_hash`
/// in a Gloas `BeaconBlockBody` (go-ethereum `BodyIndexExecBlockHashGloas`).
pub const GLOAS_PARENT_HASH_GINDEX: u64 = 2856;
/// Generalized index of `execution_payload` in the same body.
const PAYLOAD_GINDEX: u64 = 25;
/// Index of `block_hash` among the `ExecutionPayloadHeader` fields.
const BLOCK_HASH_FIELD: usize = 12;

/// Encoded length of a [`Fact`].
pub const FACT_LEN: usize = 72;

/// An L1 source the replay used: the finalized Beacon block of `slot` has
/// root `beacon`, and `execution` is the execution block it carries (before
/// Gloas) or the parent of its bid's block (from Gloas on).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fact {
    pub slot: u64,
    pub beacon: B256,
    pub execution: B256,
}

impl Fact {
    /// `slot ‖ beacon ‖ execution`, the slot 8 bytes big-endian, so that
    /// encoded facts order by slot.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FACT_LEN);
        out.extend_from_slice(&self.slot.to_be_bytes());
        out.extend_from_slice(self.beacon.as_slice());
        out.extend_from_slice(self.execution.as_slice());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() == FACT_LEN, "wrong fact length");
        Ok(Self {
            slot: u64::from_be_bytes(bytes[..8].try_into().expect("8 bytes")),
            beacon: B256::from_slice(&bytes[8..40]),
            execution: B256::from_slice(&bytes[40..]),
        })
    }
}

/// A `BeaconBlockHeader`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconHeader {
    pub slot: u64,
    pub proposer_index: u64,
    pub parent_root: [u8; 32],
    pub state_root: [u8; 32],
    pub body_root: [u8; 32],
}

impl BeaconHeader {
    /// SSZ hash tree root: the Beacon block root.
    pub fn root(&self) -> B256 {
        let zero = [0; 32];
        merkle_root(&[
            word(self.slot),
            word(self.proposer_index),
            self.parent_root,
            self.state_root,
            self.body_root,
            zero,
            zero,
            zero,
        ])
        .into()
    }
}

/// The finalized checkpoint the facts are authenticated under.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Checkpoint {
    /// `HistoryRegistry.network`.
    pub network: [u8; 32],
    /// `HistoryRegistry.instance`.
    pub instance: [u8; 32],
    /// `HistoryRegistry.historyProfile`.
    pub profile: [u8; 32],
    /// Finalized checkpoint epoch the registry registered the block under.
    pub epoch: u64,
    /// Header of the finalized Beacon block.
    pub header: BeaconHeader,
    /// Hash of the execution block the finalized Beacon block carries, or
    /// from Gloas on of the parent of its bid's block.
    pub execution: [u8; 32],
    /// SSZ siblings from `execution` to `header.body_root`, leaf first, at
    /// [`BLOCK_HASH_GINDEX`], or from Gloas on at [`GLOAS_PARENT_HASH_GINDEX`].
    pub execution_branch: Vec<[u8; 32]>,
}

/// What authenticates the merged History Facts of a settlement. Nothing in
/// it is trusted.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HistoryWitness {
    pub checkpoint: Checkpoint,
    /// RLP execution headers, newest first: the checkpoint's execution block,
    /// then each one's parent, down to the oldest fact's execution block.
    pub headers: Vec<Vec<u8>>,
    /// Beacon header of every merged fact before Gloas, in the facts' order.
    pub beacons: Vec<BeaconHeader>,
    /// Beacon headers of the Gloas blocks between the last block before Gloas
    /// and the first block above it that the execution chain names, newest
    /// first. Empty unless a fact is of that last block and the payloads of
    /// the first Gloas slots are not in the chain.
    pub bridge: Vec<BeaconHeader>,
    /// Beacon headers from the checkpoint block's parent down to the block of
    /// the oldest fact from Gloas on, newest first. Empty if no such fact is
    /// below the checkpoint block.
    pub ancestors: Vec<BeaconHeader>,
}

/// The ID `HistoryRegistry.registerFinalizedCheckpoint` registers:
/// `keccak256(abi.encode(keccak256(CHECKPOINT_TAG), network, instance, epoch,
/// slot, blockRoot, stateRoot, historyProfile))`.
pub fn checkpoint_id(
    network: B256,
    instance: B256,
    epoch: u64,
    slot: u64,
    block_root: B256,
    state_root: B256,
    profile: B256,
) -> B256 {
    keccak256(
        (
            keccak256(CHECKPOINT_TAG),
            network,
            instance,
            epoch,
            slot,
            block_root,
            state_root,
            profile,
        )
            .abi_encode_params(),
    )
}

/// Authenticate every merged History Fact under the witness's checkpoint and
/// return the checkpoint's ID.
///
/// `facts` are the encoded facts of all range proofs, strictly ascending.
/// `gloas_slot` is the first Gloas slot the range proofs committed.
pub fn authenticate_history(
    witness: &HistoryWitness,
    facts: &[&[u8]],
    gloas_slot: u64,
) -> Result<B256> {
    let checkpoint = &witness.checkpoint;
    let head = &checkpoint.header;
    let gloas_checkpoint = head.slot >= gloas_slot;
    let block_root = head.root();
    ensure!(
        branch_root(
            checkpoint.execution,
            &checkpoint.execution_branch,
            if gloas_checkpoint {
                GLOAS_PARENT_HASH_GINDEX
            } else {
                BLOCK_HASH_GINDEX
            }
        )? == head.body_root,
        "execution branch differs from the checkpoint block body"
    );

    // The execution chain below the checkpoint: each header's hash and the
    // root of the Beacon block before the one that committed it.
    let mut chain = Vec::with_capacity(witness.headers.len());
    let mut expected = B256::from(checkpoint.execution);
    for raw in &witness.headers {
        let hash = keccak256(raw);
        ensure!(hash == expected, "execution headers do not hash-link");
        let (parent, parent_beacon) = header_links(raw)?;
        chain.push((hash, parent_beacon));
        expected = parent;
    }

    // The Beacon chain below the checkpoint, from Gloas on: each block's
    // root and slot.
    let mut canon = Vec::with_capacity(witness.ancestors.len() + 1);
    canon.push((block_root, head.slot));
    let mut expected = B256::from(head.parent_root);
    for header in &witness.ancestors {
        ensure!(
            header.root() == expected && header.slot >= gloas_slot,
            "Beacon headers below the checkpoint do not hash-link"
        );
        canon.push((expected, header.slot));
        expected = header.parent_root.into();
    }
    let mut on = 0;

    ensure!(!facts.is_empty(), "no history fact");
    // Newest fact first, as the chain runs: a later slot never has an earlier
    // execution block. Before Gloas it has a later one, since every Beacon
    // block carries its own; from Gloas on blocks can share one.
    let mut beacons = witness.beacons.iter().rev();
    let mut bridge = witness.bridge.iter();
    let mut at = 0;
    let mut oldest = None;
    let mut newer: Option<u64> = None;
    for bytes in facts.iter().rev() {
        let fact = Fact::decode(bytes)?;
        ensure!(
            newer.is_none_or(|slot| fact.slot < slot),
            "facts of one slot differ"
        );
        newer = Some(fact.slot);
        while chain
            .get(at)
            .is_some_and(|(hash, _)| *hash != fact.execution)
        {
            at += 1;
        }
        ensure!(
            at < chain.len(),
            "fact is not in the checkpoint's execution history"
        );
        oldest = Some(at);
        if fact.slot >= gloas_slot {
            while canon.get(on).is_some_and(|(root, _)| *root != fact.beacon) {
                on += 1;
            }
            ensure!(
                canon.get(on).is_some_and(|(_, slot)| *slot == fact.slot),
                "fact's Beacon block is not in the checkpoint's history"
            );
            continue;
        }
        let beacon = beacons.next().context("missing Beacon header")?;
        ensure!(
            beacon.slot == fact.slot && beacon.root() == fact.beacon,
            "Beacon header differs from its fact"
        );
        // A Beacon block of the checkpoint's chain at or above the fact's.
        let mut ancestor = match at.checked_sub(1) {
            // The block before the one that committed the header above.
            Some(above) => chain[above].1,
            // The checkpoint block, which carries the checkpoint L1 block.
            None if !gloas_checkpoint => block_root,
            // The block before the checkpoint block, which builds on it.
            None => head.parent_root.into(),
        };
        while ancestor != fact.beacon {
            let link = bridge
                .next()
                .context("fact's Beacon block is not in the checkpoint's history")?;
            ensure!(
                link.root() == ancestor,
                "Beacon headers above the fact do not hash-link"
            );
            ancestor = link.parent_root.into();
        }
        ensure!(
            chain[at].1 == B256::from(beacon.parent_root),
            "fact's Beacon block does not carry its execution block"
        );
        at += 1;
    }
    ensure!(beacons.next().is_none(), "Beacon header without a fact");
    ensure!(bridge.next().is_none(), "Beacon header above no fact");
    // `on` is the oldest fact from Gloas on, if there is one.
    ensure!(
        on + 1 == canon.len(),
        "Beacon headers below the oldest fact"
    );
    ensure!(
        oldest.is_some_and(|at| at + 1 == chain.len()),
        "execution headers below the oldest fact"
    );

    Ok(checkpoint_id(
        checkpoint.network.into(),
        checkpoint.instance.into(),
        checkpoint.epoch,
        head.slot,
        block_root,
        head.state_root.into(),
        checkpoint.profile.into(),
    ))
}

/// `parentHash` and `parentBeaconBlockRoot` of an RLP execution header: its
/// fields 0 and 19.
pub fn header_links(raw: &[u8]) -> Result<(B256, B256)> {
    const PARENT_BEACON_ROOT_FIELD: usize = 19;
    let (mut rest, tail) = rlp_item(raw, true)?;
    ensure!(tail.is_empty(), "bytes after the execution header");
    let mut parent = None;
    for field in 0..=PARENT_BEACON_ROOT_FIELD {
        let (item, tail) = rlp_item(rest, false).context("short execution header")?;
        rest = tail;
        if field == 0 || field == PARENT_BEACON_ROOT_FIELD {
            ensure!(item.len() == 32, "execution header hash field");
            let hash = B256::from_slice(item);
            match parent {
                None => parent = Some(hash),
                Some(parent) => return Ok((parent, hash)),
            }
        }
    }
    unreachable!("the loop returns at the last field")
}

/// Split the first RLP item off `bytes`: its payload and what follows. The
/// item must be a list if `list`, else a string.
pub(crate) fn rlp_item(bytes: &[u8], list: bool) -> Result<(&[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first().context("empty RLP")?;
    let (short, long) = if list { (0xc0, 0xf7) } else { (0x80, 0xb7) };
    if !list && tag < 0x80 {
        return Ok(bytes.split_at(1));
    }
    ensure!(tag >= short && (list || tag < 0xc0), "unexpected RLP kind");
    let (len, rest) = if tag <= long {
        (usize::from(tag - short), rest)
    } else {
        let width = usize::from(tag - long);
        let (digits, rest) = rest.split_at_checked(width).context("short RLP length")?;
        ensure!(width <= 4, "RLP length too long");
        let len = digits
            .iter()
            .fold(0usize, |n, d| (n << 8) | usize::from(*d));
        (len, rest)
    };
    rest.split_at_checked(len).context("short RLP payload")
}

fn pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// SSZ `uint64`: little-endian in a 32-byte chunk.
fn word(n: u64) -> [u8; 32] {
    let mut out = [0; 32];
    out[..8].copy_from_slice(&n.to_le_bytes());
    out
}

/// Layers of the binary Merkle tree over `leaves` (a power of two), leaves first.
fn merkle_layers(leaves: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    debug_assert!(leaves.len().is_power_of_two());
    let mut layers = vec![leaves.to_vec()];
    while layers[layers.len() - 1].len() > 1 {
        let next = layers[layers.len() - 1]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[left, right]| pair(left, right))
            .collect();
        layers.push(next);
    }
    layers
}

fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    merkle_layers(leaves).pop().expect("root layer")[0]
}

/// Root of the tree that holds `leaf` at generalized index `gindex` with
/// these siblings, leaf first. The branch must be exactly as deep as the index.
pub fn branch_root(leaf: [u8; 32], siblings: &[[u8; 32]], mut gindex: u64) -> Result<[u8; 32]> {
    ensure!(
        siblings.len() == gindex.ilog2() as usize,
        "wrong branch depth"
    );
    Ok(siblings.iter().fold(leaf, |node, sibling| {
        let parent = if gindex & 1 == 1 {
            pair(sibling, &node)
        } else {
            pair(&node, sibling)
        };
        gindex >>= 1;
        parent
    }))
}

/// A Deneb to Fulu `ExecutionPayloadHeader`, as a Beacon light-client header
/// carries it. Host side: it turns the light-client proof of a finalized block
/// into [`Checkpoint::execution_branch`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PayloadHeader {
    pub parent_hash: B256,
    pub fee_recipient: [u8; 20],
    pub state_root: B256,
    pub receipts_root: B256,
    pub logs_bloom: Vec<u8>,
    pub prev_randao: B256,
    pub block_number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub extra_data: Vec<u8>,
    pub base_fee_per_gas: U256,
    pub block_hash: B256,
    pub transactions_root: B256,
    pub withdrawals_root: B256,
    pub blob_gas_used: u64,
    pub excess_blob_gas: u64,
}

impl PayloadHeader {
    /// The branch from `block_hash` to the block's `body_root` at
    /// [`BLOCK_HASH_GINDEX`]: the siblings inside the payload header, then
    /// `payload_branch`, the light-client `execution_branch` from the payload
    /// root to the body root.
    pub fn block_hash_branch(&self, payload_branch: &[[u8; 32]]) -> Result<Vec<[u8; 32]>> {
        ensure!(
            payload_branch.len() == PAYLOAD_GINDEX.ilog2() as usize,
            "wrong payload branch depth"
        );
        ensure!(self.logs_bloom.len() == 256, "logs bloom length");
        ensure!(self.extra_data.len() <= 32, "extra data length");
        let bloom = self.logs_bloom.as_chunks::<32>().0;
        let padded = |bytes: &[u8]| {
            let mut out = [0; 32];
            out[..bytes.len()].copy_from_slice(bytes);
            out
        };
        let mut leaves = vec![[0; 32]; 32];
        for (leaf, root) in leaves.iter_mut().zip([
            self.parent_hash.0,
            padded(&self.fee_recipient),
            self.state_root.0,
            self.receipts_root.0,
            merkle_root(bloom),
            self.prev_randao.0,
            word(self.block_number),
            word(self.gas_limit),
            word(self.gas_used),
            word(self.timestamp),
            // List[byte, 32]: one chunk, mixed with the length.
            pair(
                &padded(&self.extra_data),
                &word(self.extra_data.len() as u64),
            ),
            self.base_fee_per_gas.to_le_bytes(),
            self.block_hash.0,
            self.transactions_root.0,
            self.withdrawals_root.0,
            word(self.blob_gas_used),
            word(self.excess_blob_gas),
        ]) {
            *leaf = root;
        }
        let layers = merkle_layers(&leaves);
        let mut branch: Vec<[u8; 32]> = layers[..layers.len() - 1]
            .iter()
            .enumerate()
            .map(|(depth, layer)| layer[(BLOCK_HASH_FIELD >> depth) ^ 1])
            .collect();
        branch.extend_from_slice(payload_branch);
        Ok(branch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rlp_items_split() {
        // ["cat", "", 0x7f, <56 bytes>]
        let long = [5u8; 56];
        let mut payload = vec![0x83, b'c', b'a', b't', 0x80, 0x7f, 0xb8, 56];
        payload.extend_from_slice(&long);
        let mut raw = vec![0xf8, payload.len() as u8];
        raw.extend_from_slice(&payload);

        let (mut rest, tail) = rlp_item(&raw, true).unwrap();
        assert!(tail.is_empty());
        for expected in [&b"cat"[..], b"", &[0x7f], &long] {
            let (item, tail) = rlp_item(rest, false).unwrap();
            assert_eq!(item, expected);
            rest = tail;
        }
        assert!(rest.is_empty());

        assert!(rlp_item(&raw, false).is_err(), "a list read as a string");
        assert!(rlp_item(&raw[..raw.len() - 1], true).is_err(), "truncated");
        assert!(rlp_item(&[], false).is_err());
        assert!(rlp_item(&[0xb8], false).is_err(), "missing length");
    }

    #[test]
    fn branch_depth_is_exact() {
        let leaf = [1; 32];
        let siblings = vec![[2; 32]; 9];
        assert!(branch_root(leaf, &siblings, BLOCK_HASH_GINDEX).is_ok());
        assert!(branch_root(leaf, &siblings[..8], BLOCK_HASH_GINDEX).is_err());
        assert!(branch_root(leaf, &[siblings.clone(), vec![[0; 32]]].concat(), 812).is_err());
        // Index 0b1100: a left child twice, then a right child.
        let first = pair(&leaf, &siblings[0]);
        let second = pair(&first, &siblings[1]);
        assert_eq!(
            branch_root(leaf, &siblings[..3], 0b1100).unwrap(),
            pair(&siblings[2], &second)
        );
    }
}
