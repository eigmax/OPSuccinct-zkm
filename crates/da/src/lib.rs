//! The Metis DA guest: proves that the blobs of one Batch are the blobs its
//! Manifest's versioned hashes commit to, and that they decode to the
//! ReplayRecords the Manifest commits to.
//!
//! The checks are Metis's (`metis-da-blob`, `BatchManifest::bind_replay`); the
//! blob evaluation and the replay commitment are reimplemented here for the
//! zkVM precompiles and tested for equality with Metis's:
//!
//! - the Manifest has the claimed BatchID and the development codec version;
//! - there are exactly `ceil(encodedLength / 126976)` blobs, one per listed
//!   versioned hash;
//! - every field element starts with a zero byte, and only the last blob is
//!   partly used, with zero padding;
//! - per blob, the challenge `z = HashToField(METIS_KZG_BINDING_V1, network,
//!   settlement instance, BatchID, index, versioned hash, keccak256(blob))`
//!   and the evaluation `y` of the blob polynomial at `z`;
//! - per blob, the KZG commitment is the one its versioned hash commits to
//!   (`0x01 ‖ sha256(commitment)[1..]`), and the KZG proof shows that the
//!   committed polynomial is `y` at `z`. All openings of the Batch are checked
//!   with one batched pairing check (`kzg-rs`). Since `z` is derived from the
//!   blob itself, this binds the decoded blob to the versioned hash;
//! - the BatchStream splits into Segments that decode exactly (NONE or Zstd),
//!   within the Segment and Batch size limits;
//! - the records are canonical SSZ, at consecutive heights from `startHeight`
//!   to `endHeight`, of the Manifest's network and source profile, each the
//!   child of the previous BlockID starting from `parentBlockId`, ending at
//!   `lastBlockId`, and their accumulator equals `replayCommitment`.
//!
//! The BatchID commits to every versioned hash, and `L1Settlement.acceptRange`
//! checks that those hashes are exactly the blobs registered by `publishDA`;
//! it does not open blobs itself. The aggregation guest checks that the DA
//! public values equal its own.
use alloy_primitives::{B256, Keccak256, keccak256};
use alloy_sol_types::{SolType, SolValue, sol};
use anyhow::{Result, anyhow, ensure};
use ark_ff::PrimeField;
use kzg_rs::{Bytes32, Bytes48, KzgProof, get_kzg_settings, kzg_proof};
use metis_da_blob::{
    BLOB_BYTES, Position, decode_segment,
    manifest::BatchManifest,
};
use metis_protocol::{BlockIDDomain, Hash};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod fr;
pub mod replay;

pub use metis_da_blob::{CAPACITY as BLOB_CAPACITY, manifest::BatchManifest as Manifest};

/// Input of the DA guest. Nothing in it is trusted: every field either is
/// checked here or appears in the public values.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaInput {
    /// `abi.encode(BatchManifest)`, as registered by `publishDA`.
    pub manifest: Vec<u8>,
    /// Settlement instance ID; part of every blob's KZG challenge. Public.
    pub settlement_instance: [u8; 32],
    /// BlockID domain of the source profile, used to chain BlockIDs. Public.
    pub block_id_domain: [u8; 32],
    /// The Batch's blobs, 131072 bytes each, concatenated in Manifest order.
    pub blobs: Vec<u8>,
    /// Per blob, in Manifest order, its 48-byte KZG commitment and then the
    /// 48-byte KZG proof of its evaluation at the blob's challenge `z`.
    pub kzg: Vec<u8>,
}

/// Bytes of one blob's commitment and proof in [`DaInput::kzg`].
pub const KZG_BYTES_PER_BLOB: usize = 96;

sol! {
    /// Public values of the DA guest, committed as `abi.encode(DaPublicValues)`.
    #[derive(Debug, PartialEq, Eq)]
    struct DaPublicValues {
        /// Manifest `networkInstanceId`.
        bytes32 network;
        /// Settlement instance the KZG challenges were bound to.
        bytes32 instance;
        /// Manifest `settlementProfileId`.
        bytes32 profile;
        /// Manifest `sourceProtocolProfileId`; every record is of this profile.
        bytes32 sourceProtocolProfile;
        /// Manifest `daCodecVersion`.
        uint32 daCodecVersion;
        /// BlockID domain the records were chained under.
        bytes32 blockIdDomain;
        /// BatchID, `keccak256(abi.encode(keccak256("METIS_BATCH_V1"), manifest))`.
        bytes32 batch;
        /// First record height.
        uint64 startHeight;
        /// Last record height.
        uint64 endHeight;
        /// BlockID of the parent of the first record.
        bytes32 parentBlockId;
        /// BlockID of the last record.
        bytes32 lastBlockId;
        /// Manifest `replayCommitment`, recomputed from the decoded records.
        bytes32 replay;
    }
}

impl DaPublicValues {
    /// The bytes the guest commits.
    pub fn encode(&self) -> Vec<u8> {
        self.abi_encode()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        <Self as SolType>::abi_decode(bytes).map_err(|e| anyhow!("invalid DA public values: {e}"))
    }
}

/// Development codec version (Metis `metis-da-blob`).
const DEVELOPMENT_CODEC_VERSION: u32 = 1;
/// Batch encoded and raw byte limit (Metis `metis-da-blob`).
const MAX_BATCH_BYTES: usize = 16 << 20;
/// Segment raw byte limit (Metis `metis-da-blob`).
const MAX_SEGMENT_BYTES: usize = 4 << 20;
/// Bytes of the Segment header `(codec u16, count u32, raw u64, encoded u64)`.
const SEGMENT_HEADER_BYTES: usize = 22;

/// Runs every DA check and returns the public values. Fails, so the guest
/// panics and no proof exists, if any check fails.
///
/// This is Metis `BatchManifest::bind_replay` with the blob binding of
/// [`bind`]; `tests/equivalence.rs` checks both against Metis.
pub fn verify(input: &DaInput) -> Result<DaPublicValues> {
    let manifest = <BatchManifest as SolType>::abi_decode(&input.manifest)
        .map_err(|e| anyhow!("invalid manifest encoding: {e}"))?;
    ensure!(
        manifest.abi_encode() == input.manifest,
        "noncanonical manifest encoding"
    );
    let (blobs, rest) = input.blobs.as_chunks::<BLOB_BYTES>();
    ensure!(rest.is_empty(), "blob bytes are not whole blobs");

    let batch = manifest.id();
    let instance = B256::from(input.settlement_instance);
    ensure!(
        manifest.daCodecVersion == DEVELOPMENT_CODEC_VERSION,
        "unexpected batch or codec"
    );
    let mut replay = replay::Replay::new(&manifest, BlockIDDomain(Hash(input.block_id_domain)))?;
    let length = usize::try_from(manifest.encodedLength)?;
    ensure!(
        (1..=MAX_BATCH_BYTES).contains(&length)
            && blobs.len() == length.div_ceil(BLOB_CAPACITY)
            && blobs.len() == manifest.blobVersionedHashes.len(),
        "invalid carrier length"
    );
    let (kzg, rest) = input.kzg.as_chunks::<KZG_BYTES_PER_BLOB>();
    ensure!(
        rest.is_empty() && kzg.len() == blobs.len(),
        "one KZG commitment and proof per blob"
    );

    let domain = fr::Domain::new();
    let mut stream = Vec::with_capacity(length);
    let mut commitments = Vec::with_capacity(blobs.len());
    let mut proofs = Vec::with_capacity(blobs.len());
    let mut points = Vec::with_capacity(blobs.len());
    let mut claims = Vec::with_capacity(blobs.len());
    for (index, ((blob, hash), kzg)) in blobs
        .iter()
        .zip(&manifest.blobVersionedHashes)
        .zip(kzg)
        .enumerate()
    {
        let (commitment, proof) = kzg.split_at(48);
        ensure!(
            *hash == versioned_hash(commitment),
            "KZG commitment of blob {index} does not match its versioned hash"
        );
        let position = Position {
            network: manifest.networkInstanceId.0,
            settlement: instance.0,
            batch: batch.0,
            index: index.try_into()?,
        };
        let used = (length - stream.len()).min(BLOB_CAPACITY);
        let bound = bind(&position, blob, hash.0, used, &domain)?;
        commitments.push(g1(commitment)?);
        proofs.push(g1(proof)?);
        points.push(scalar(bound.point)?);
        claims.push(scalar(bound.claim)?);
        stream.extend(bound.payload);
    }
    ensure!(
        KzgProof::verify_kzg_proof_batch(
            &commitments,
            &points,
            &claims,
            &proofs,
            &get_kzg_settings()
        )
        .map_err(|e| anyhow!("invalid KZG input: {e:?}"))?,
        "KZG proofs do not open the blobs' commitments"
    );

    let mut budget = MAX_BATCH_BYTES;
    let mut segments = stream.as_slice();
    while !segments.is_empty() {
        let header = segments
            .get(..SEGMENT_HEADER_BYTES)
            .ok_or_else(|| anyhow!("short segment header"))?;
        let encoded = usize::try_from(u64::from_le_bytes(header[14..22].try_into()?))?;
        let size = encoded
            .checked_add(header.len())
            .ok_or_else(|| anyhow!("segment size overflow"))?;
        let (segment, tail) = segments
            .split_at_checked(size)
            .ok_or_else(|| anyhow!("short segment"))?;
        let declared = usize::try_from(u64::from_le_bytes(header[6..14].try_into()?))?;
        ensure!(declared <= budget, "batch raw byte budget exceeded");
        let raw = decode_segment(segment, MAX_SEGMENT_BYTES)?;
        budget -= raw.len();
        // decode_segment has already checked every record extent and the count.
        let mut records = raw.as_slice();
        while !records.is_empty() {
            let len = u32::from_le_bytes(records[..4].try_into()?) as usize;
            let (bytes, rest) = records[4..].split_at(len);
            replay.push(bytes)?;
            records = rest;
        }
        segments = tail;
    }
    replay.finish()?;

    Ok(DaPublicValues {
        network: manifest.networkInstanceId,
        instance,
        profile: manifest.settlementProfileId,
        sourceProtocolProfile: manifest.sourceProtocolProfileId,
        daCodecVersion: manifest.daCodecVersion,
        blockIdDomain: B256::from(input.block_id_domain),
        batch,
        startHeight: manifest.startHeight,
        endHeight: manifest.endHeight,
        parentBlockId: manifest.parentBlockId,
        lastBlockId: manifest.lastBlockId,
        replay: manifest.replayCommitment,
    })
}

/// EIP-4844 versioned hash of a KZG commitment: `0x01 ‖ sha256(commitment)[1..]`.
pub fn versioned_hash(commitment: &[u8]) -> B256 {
    let mut hash: [u8; 32] = Sha256::digest(commitment).into();
    hash[0] = 1;
    hash.into()
}

/// A compressed G1 point, on the curve and in the prime-order subgroup.
fn g1(bytes: &[u8]) -> Result<bls12_381::G1Affine> {
    kzg_proof::safe_g1_affine_from_bytes(
        &Bytes48::from_slice(bytes).map_err(|e| anyhow!("invalid G1 bytes: {e:?}"))?,
    )
    .map_err(|e| anyhow!("invalid G1 point: {e:?}"))
}

/// A canonical big-endian scalar.
fn scalar(bytes: [u8; 32]) -> Result<bls12_381::Scalar> {
    kzg_proof::safe_scalar_affine_from_bytes(
        &Bytes32::from_slice(&bytes).map_err(|e| anyhow!("invalid scalar bytes: {e:?}"))?,
    )
    .map_err(|e| anyhow!("invalid scalar: {e:?}"))
}

/// Host side: [`DaInput::kzg`] for a Batch, computed with `c-kzg` from the
/// blobs and the challenges [`bind`] derives. Also checks that `c-kzg`'s
/// evaluation equals [`bind`]'s and that each commitment matches its
/// versioned hash.
#[cfg(feature = "prove")]
pub fn kzg_witness(
    manifest: &[u8],
    settlement_instance: [u8; 32],
    blobs: &[u8],
) -> Result<Vec<u8>> {
    let manifest = <BatchManifest as SolType>::abi_decode(manifest)
        .map_err(|e| anyhow!("invalid manifest encoding: {e}"))?;
    let (blobs, rest) = blobs.as_chunks::<BLOB_BYTES>();
    ensure!(rest.is_empty(), "blob bytes are not whole blobs");
    ensure!(
        blobs.len() == manifest.blobVersionedHashes.len(),
        "one blob per versioned hash"
    );
    let settings = c_kzg::ethereum_kzg_settings(0);
    let domain = fr::Domain::new();
    let length = usize::try_from(manifest.encodedLength)?;
    let batch = manifest.id();
    let mut out = Vec::with_capacity(blobs.len() * KZG_BYTES_PER_BLOB);
    for (index, (blob, hash)) in blobs.iter().zip(&manifest.blobVersionedHashes).enumerate() {
        let position = Position {
            network: manifest.networkInstanceId.0,
            settlement: settlement_instance,
            batch: batch.0,
            index: index.try_into()?,
        };
        let used = length
            .saturating_sub(index * BLOB_CAPACITY)
            .min(BLOB_CAPACITY);
        let bound = bind(&position, blob, hash.0, used, &domain)?;
        let carrier = c_kzg::Blob::from_bytes(blob)?;
        let commitment = settings.blob_to_kzg_commitment(&carrier)?;
        ensure!(
            versioned_hash(commitment.as_slice()) == *hash,
            "blob {index} does not match its versioned hash"
        );
        let (proof, y) = settings.compute_kzg_proof(&carrier, &c_kzg::Bytes32::new(bound.point))?;
        ensure!(
            *y == bound.claim,
            "c-kzg evaluation of blob {index} differs"
        );
        out.extend_from_slice(commitment.as_slice());
        out.extend_from_slice(proof.as_slice());
    }
    Ok(out)
}

/// One blob's KZG challenge, evaluation and payload.
pub struct BoundBlob {
    pub point: [u8; 32],
    pub claim: [u8; 32],
    pub payload: Vec<u8>,
}

/// Metis `Position::bind`: the challenge `z` from the binding transcript, the
/// blob polynomial at `z`, and the payload, checking element high bytes and
/// zero padding. Evaluates over a precomputed [`fr::Domain`], with
/// precompile-backed multiplication in the zkVM.
pub fn bind(
    position: &Position,
    blob: &[u8; BLOB_BYTES],
    versioned_hash: [u8; 32],
    used: usize,
    domain: &fr::Domain,
) -> Result<BoundBlob> {
    ensure!(
        (1..=BLOB_CAPACITY).contains(&used),
        "invalid blob payload length"
    );
    let mut transcript = Keccak256::new();
    transcript.update(keccak256(b"METIS_KZG_BINDING_V1"));
    transcript.update(position.network);
    transcript.update(position.settlement);
    transcript.update(position.batch);
    transcript.update(position.index.to_be_bytes());
    transcript.update(versioned_hash);
    transcript.update(keccak256(blob));
    let mut wide = [0; 64];
    for (counter, half) in wide.as_chunks_mut::<32>().0.iter_mut().enumerate() {
        let mut tagged = transcript.clone();
        tagged.update([counter as u8]);
        tagged.finalize_into_array(half);
    }
    let point = fr::Fr::from_ark(ark_bls12_381::Fr::from_be_bytes_mod_order(&wide));

    let mut values = Vec::with_capacity(fr::DOMAIN_SIZE);
    let mut payload = Vec::with_capacity(used);
    for element in blob.as_chunks::<32>().0 {
        let n = (used - payload.len()).min(31);
        ensure!(
            element[0] == 0 && element[1 + n..].iter().all(|&b| b == 0),
            "invalid blob element or padding"
        );
        values.push(fr::Fr::from_element(element));
        payload.extend_from_slice(&element[1..1 + n]);
    }
    Ok(BoundBlob {
        point: point.to_be_bytes(),
        claim: domain.evaluate(&values, point).to_be_bytes(),
        payload,
    })
}
