//! The replay commitment of a Batch's records.
//!
//! This is Metis's `ReplayAccumulator` (`metis-da-blob`), with one difference
//! in how it is computed: each record is hashed with a single `keccak256`
//! call. In the Ziren zkVM that call runs on the keccak precompile, while the
//! incremental hasher Metis uses runs in software, at about 250 cycles per
//! record byte. The digests are the same; `tests/equivalence.rs` checks that
//! against Metis's accumulator.

use alloy_primitives::{B256, keccak256};
use anyhow::{Result, anyhow, ensure};
use metis_da_blob::manifest::BatchManifest;
use metis_protocol::{BlockIDDomain, Hash, HeaderRoot, derive_block_id, normal::ReplayRecord};
use ssz::{Decode, Encode};
use tree_hash::TreeHash;

/// Record byte limit (Metis `metis-da-blob`).
const MAX_RECORD_BYTES: u32 = 2 << 20;
/// Bytes hashed before a record: its domain, height and length.
const RECORD_PREFIX_BYTES: usize = 32 + 8 + 4;

/// Accumulates the records of one Batch in order, checking each against the
/// Manifest and the record before it.
pub struct Replay<'a> {
    manifest: &'a BatchManifest,
    domain: BlockIDDomain,
    digest: B256,
    parent: B256,
    count: u64,
    execution_profile: Option<[u8; 32]>,
    step_domain: B256,
    /// The record preimage, reused across records; starts with the record domain.
    preimage: Vec<u8>,
}

impl<'a> Replay<'a> {
    pub fn new(manifest: &'a BatchManifest, domain: BlockIDDomain) -> Result<Self> {
        ensure!(
            manifest.startHeight > 0 && manifest.endHeight >= manifest.startHeight,
            "invalid batch range"
        );
        let mut initial = Vec::with_capacity(32 * 3 + 8 * 2);
        initial.extend_from_slice(keccak256(b"METIS_REPLAY_INIT_V1").as_slice());
        initial.extend_from_slice(manifest.networkInstanceId.as_slice());
        initial.extend_from_slice(&manifest.startHeight.to_be_bytes());
        initial.extend_from_slice(&manifest.endHeight.to_be_bytes());
        initial.extend_from_slice(manifest.parentBlockId.as_slice());
        Ok(Self {
            manifest,
            domain,
            digest: keccak256(&initial),
            parent: manifest.parentBlockId,
            count: 0,
            execution_profile: None,
            step_domain: keccak256(b"METIS_REPLAY_STEP_V1"),
            preimage: keccak256(b"METIS_REPLAY_RECORD_V1").to_vec(),
        })
    }

    /// Checks one record's encoding, height, profiles and parent, then adds it.
    pub fn push(&mut self, bytes: &[u8]) -> Result<()> {
        let len = u32::try_from(bytes.len())?;
        ensure!(len <= MAX_RECORD_BYTES, "oversized record");
        let r = ReplayRecord::from_ssz_bytes(bytes)
            .map_err(|e| anyhow!("invalid record SSZ: {e:?}"))?;
        ensure!(r.as_ssz_bytes() == bytes, "noncanonical record");
        let h = &r.header;
        let height = self
            .manifest
            .startHeight
            .checked_add(self.count)
            .ok_or_else(|| anyhow!("height overflow"))?;
        ensure!(
            height <= self.manifest.endHeight
                && h.height == height
                && h.instance == self.manifest.networkInstanceId.0
                && h.protocol_profile == self.manifest.sourceProtocolProfileId.0
                && h.parent_id == self.parent.0,
            "record outside manifest history"
        );
        ensure!(
            self.execution_profile
                .is_none_or(|p| p == h.execution_profile)
                && r.open.execution_profile == h.execution_profile
                && r.open.protocol_profile == h.protocol_profile
                && r.open.height == height
                && r.open.instance == h.instance
                && r.open.parent.block_id == h.parent_id,
            "record context differs from batch profile or header"
        );

        self.preimage.truncate(32);
        self.preimage.reserve(RECORD_PREFIX_BYTES - 32 + bytes.len());
        self.preimage.extend_from_slice(&height.to_be_bytes());
        self.preimage.extend_from_slice(&len.to_be_bytes());
        self.preimage.extend_from_slice(bytes);
        let record = keccak256(&self.preimage);

        let mut step = [0; 96];
        step[..32].copy_from_slice(self.step_domain.as_slice());
        step[32..64].copy_from_slice(self.digest.as_slice());
        step[64..].copy_from_slice(record.as_slice());
        self.digest = keccak256(step);
        self.execution_profile = Some(h.execution_profile);
        self.parent = B256::from(
            derive_block_id(HeaderRoot(Hash(h.tree_hash_root().0)), self.domain)
                .0
                .0,
        );
        self.count += 1;
        Ok(())
    }

    /// The commitment so far.
    pub fn digest(&self) -> B256 {
        self.digest
    }

    /// Checks that the records are exactly the Manifest's: their count, the
    /// last BlockID and the commitment.
    pub fn finish(self) -> Result<B256> {
        ensure!(
            self.count == self.manifest.endHeight - self.manifest.startHeight + 1
                && self.parent == self.manifest.lastBlockId
                && self.digest == self.manifest.replayCommitment,
            "batch replay commitment or terminal identity mismatch"
        );
        Ok(self.digest)
    }
}
