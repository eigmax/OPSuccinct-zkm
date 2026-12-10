//! Strict decoding of the sub-proofs' public values.
//!
//! The journal of a signature proof is a fixed layout of its own, see
//! [`decode_signature`].
//!
//! Every field of `DaPublicValues` and `RangePublicValues` is static
//! (`bytes32`, `uint32`, `uint64`, `bool`), so `abi.encode` is one 32-byte word
//! per field, nested structs inline. Reading the words directly gives the same
//! values as alloy's `abi_decode` and is far cheaper in the zkVM. Exact length
//! and zero padding are required, so only the canonical encoding is accepted.
use crate::{
    OutboxCheckpoint, RangePublicValues, SIGNATURE_JOURNAL_BYTES, SignatureJournal, StateAnchor,
};
use alloy_primitives::B256;
use anyhow::{Result, anyhow, ensure};
use metis_da::DaPublicValues;

struct Words<'a>(core::slice::Iter<'a, [u8; 32]>);

impl<'a> Words<'a> {
    fn new(bytes: &'a [u8], count: usize) -> Result<Self> {
        let (words, rest) = bytes.as_chunks::<32>();
        ensure!(
            rest.is_empty() && words.len() == count,
            "wrong public values length"
        );
        Ok(Self(words.iter()))
    }

    fn next(&mut self) -> &'a [u8; 32] {
        self.0.next().expect("length checked")
    }

    fn bytes32(&mut self) -> B256 {
        B256::from(*self.next())
    }

    fn uint<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (padding, value) = self.next().split_at(32 - N);
        ensure!(padding.iter().all(|b| *b == 0), "noncanonical integer");
        Ok(value.try_into().expect("N bytes"))
    }

    fn uint64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.uint()?))
    }

    fn uint32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.uint()?))
    }

    fn boolean(&mut self) -> Result<bool> {
        match self.uint::<1>()? {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(anyhow!("noncanonical bool")),
        }
    }

    fn anchor(&mut self) -> Result<StateAnchor> {
        Ok(StateAnchor {
            consensusHeight: self.uint64()?,
            consensusBlockID: self.bytes32(),
            consensusStateRoot: self.bytes32(),
            executionHeight: self.uint64()?,
            executionBlockHash: self.bytes32(),
            executionStateRoot: self.bytes32(),
            outbox: OutboxCheckpoint {
                present: self.boolean()?,
                identity: self.bytes32(),
                root: self.bytes32(),
                count: self.uint64()?,
            },
        })
    }
}

/// `abi.encode(DaPublicValues)`: 13 words.
pub fn decode_da(bytes: &[u8]) -> Result<DaPublicValues> {
    let mut w = Words::new(bytes, 13)?;
    Ok(DaPublicValues {
        network: w.bytes32(),
        instance: w.bytes32(),
        sourceProtocolProfile: w.bytes32(),
        daCodecVersion: w.uint32()?,
        blockIdDomain: w.bytes32(),
        batch: w.bytes32(),
        startHeight: w.uint64()?,
        endHeight: w.uint64()?,
        parentBlockId: w.bytes32(),
        lastBlockId: w.bytes32(),
        replay: w.bytes32(),
        authListCommitment: w.bytes32(),
        blobCount: w.uint32()?,
    })
}

/// `abi.encode(RangePublicValues)`: 13 words, then two 10-word anchors.
pub fn decode_range(bytes: &[u8]) -> Result<RangePublicValues> {
    let mut w = Words::new(bytes, 33)?;
    Ok(RangePublicValues {
        network: w.bytes32(),
        instance: w.bytes32(),
        profile: w.bytes32(),
        batch: w.bytes32(),
        rollupConfigHash: w.bytes32(),
        startHeight: w.uint64()?,
        endHeight: w.uint64()?,
        accumulatorBefore: w.bytes32(),
        accumulatorAfter: w.bytes32(),
        authBefore: w.bytes32(),
        authAfter: w.bytes32(),
        historyFactsDigest: w.bytes32(),
        gloasSlot: w.uint64()?,
        parent: w.anchor()?,
        post: w.anchor()?,
    })
}

/// The 208-byte journal of a signature proof. It is not ABI: the heights are
/// 8 bytes, so every byte string of the right length is one journal.
pub fn decode_signature(bytes: &[u8]) -> Result<SignatureJournal> {
    ensure!(
        bytes.len() == SIGNATURE_JOURNAL_BYTES,
        "wrong signature journal length"
    );
    let word = |at: usize| B256::from_slice(&bytes[at..at + 32]);
    let height = |at: usize| u64::from_be_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
    Ok(SignatureJournal {
        network: word(0),
        source_profile: word(32),
        signature_profile: word(64),
        start_height: height(96),
        end_height: height(104),
        parent_block_id: word(112),
        last_block_id: word(144),
        auth_list_commitment: word(176),
    })
}
