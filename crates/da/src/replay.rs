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

/// Whether `bytes`, which decoded to `record`, is the SSZ encoding of
/// `record`: `record.as_ssz_bytes() == bytes`, without encoding
/// `original_input`.
///
/// The derived `as_ssz_bytes` writes a container as its fixed part, where a
/// variable-length field is the offset of its bytes, followed by the bytes of
/// the variable-length fields in order. It appends `original_input`, nearly
/// all of a record, one byte per call. This builds the fixed part the same way
/// and compares it and every other variable-length field with `bytes`, and
/// the total length.
///
/// `original_input` itself needs no comparison. When the fixed parts are
/// equal, the offsets in `bytes` are the encoding's, so the decoder
/// (`ssz::SszDecoderBuilder`) took `original_input` from the very range the
/// encoding puts it in; a byte list decodes from (`VariableList<u8, _>`) and
/// encodes to its bytes unchanged.
pub fn is_canonical(record: &ReplayRecord, bytes: &[u8]) -> bool {
    /// The encoding so far: the fixed part, and per variable-length field the
    /// position of its offset in the fixed part and its bytes if they are
    /// compared, else only their length.
    #[derive(Default)]
    struct Parts {
        fixed: Vec<u8>,
        variable: Vec<(usize, Option<Vec<u8>>, usize)>,
    }
    impl Parts {
        fn field<T: Encode>(&mut self, field: &T) {
            if T::is_ssz_fixed_len() {
                field.ssz_append(&mut self.fixed);
            } else {
                let encoded = field.as_ssz_bytes();
                let len = encoded.len();
                self.variable.push((self.fixed.len(), Some(encoded), len));
                self.fixed
                    .extend_from_slice(&[0; ssz::BYTES_PER_LENGTH_OFFSET]);
            }
        }
        fn byte_list(&mut self, len: usize) {
            self.variable.push((self.fixed.len(), None, len));
            self.fixed
                .extend_from_slice(&[0; ssz::BYTES_PER_LENGTH_OFFSET]);
        }
    }
    // Every field, in declaration order.
    let ReplayRecord {
        open,
        open_signature,
        descriptor,
        bid,
        bid_signature,
        other_bids,
        selection,
        selection_signature,
        original_input,
        body,
        header,
        signature,
    } = record;
    let mut parts = Parts::default();
    parts.field(open);
    parts.field(open_signature);
    parts.field(descriptor);
    parts.field(bid);
    parts.field(bid_signature);
    parts.field(other_bids);
    parts.field(selection);
    parts.field(selection_signature);
    parts.byte_list(original_input.len());
    parts.field(body);
    parts.field(header);
    parts.field(signature);

    let Parts {
        mut fixed,
        variable,
    } = parts;
    let mut end = fixed.len();
    for (at, encoded, len) in variable {
        fixed[at..at + ssz::BYTES_PER_LENGTH_OFFSET].copy_from_slice(&ssz::encode_length(end));
        let Some(next) = end.checked_add(len) else {
            return false;
        };
        if let Some(encoded) = encoded
            && bytes.get(end..next) != Some(&encoded[..])
        {
            return false;
        }
        end = next;
    }
    end == bytes.len() && bytes[..fixed.len()] == fixed
}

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
        ensure!(is_canonical(&r, bytes), "noncanonical record");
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
        self.preimage
            .reserve(RECORD_PREFIX_BYTES - 32 + bytes.len());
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
