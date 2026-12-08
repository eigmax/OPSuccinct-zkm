//! Strict decoding of the sub-proofs' public values.
//!
//! Every field of `DaPublicValues` and `RangePublicValues` is static
//! (`bytes32`, `uint32`, `uint64`, `bool`), so `abi.encode` is one 32-byte word
//! per field, nested structs inline. Reading the words directly gives the same
//! values as alloy's `abi_decode` and is far cheaper in the zkVM. Exact length
//! and zero padding are required, so only the canonical encoding is accepted.
use crate::{OutboxCheckpoint, RangePublicValues, StateAnchor};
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

/// `abi.encode(DaPublicValues)`: 12 words.
pub fn decode_da(bytes: &[u8]) -> Result<DaPublicValues> {
    let mut w = Words::new(bytes, 12)?;
    Ok(DaPublicValues {
        network: w.bytes32(),
        instance: w.bytes32(),
        profile: w.bytes32(),
        sourceProtocolProfile: w.bytes32(),
        daCodecVersion: w.uint32()?,
        blockIdDomain: w.bytes32(),
        batch: w.bytes32(),
        startHeight: w.uint64()?,
        endHeight: w.uint64()?,
        parentBlockId: w.bytes32(),
        lastBlockId: w.bytes32(),
        replay: w.bytes32(),
    })
}

/// `abi.encode(RangePublicValues)`: 11 words, then two 10-word anchors.
pub fn decode_range(bytes: &[u8]) -> Result<RangePublicValues> {
    let mut w = Words::new(bytes, 31)?;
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
        historyFactsDigest: w.bytes32(),
        gloasSlot: w.uint64()?,
        parent: w.anchor()?,
        post: w.anchor()?,
    })
}
