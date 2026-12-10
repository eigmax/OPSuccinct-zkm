//! Metis test vectors `spec/testvectors/da/segment` (one record in one Zstd
//! segment in one blob, with the challenge and evaluation Metis's Go
//! publisher computed) and `spec/testvectors/da/pair` (two records over two
//! blobs), both of metis fcc4a12. KZG commitments and proofs come from
//! `c-kzg`.
use alloy_primitives::B256;
use alloy_sol_types::SolValue;
use metis_da::{DaInput, DaPublicValues, Manifest, blob_hashes, kzg_witness, verify};

struct Vector {
    manifest: Manifest,
    hashes: Vec<B256>,
    batch: B256,
    settlement: B256,
    block_domain: B256,
    point: B256,
    claim: B256,
}

fn vector() -> Vector {
    let v: serde_json::Value = serde_json::from_str(include_str!("data/manifest.json")).unwrap();
    let hash = |name: &str| -> B256 { v[name].as_str().unwrap().parse().unwrap() };
    Vector {
        manifest: serde_json::from_value(v["Manifest"].clone()).unwrap(),
        hashes: serde_json::from_value(v["BlobVersionedHashes"].clone()).unwrap(),
        batch: hash("Batch"),
        settlement: hash("Settlement"),
        block_domain: hash("BlockDomain"),
        point: hash("Point"),
        claim: hash("Claim"),
    }
}

fn input(v: &Vector) -> DaInput {
    with_instance(v, v.settlement.0)
}

/// The vector's input under another settlement instance, with the KZG proofs
/// for that instance's challenges.
fn with_instance(v: &Vector, instance: [u8; 32]) -> DaInput {
    let manifest = v.manifest.abi_encode();
    let blobs = include_bytes!("data/blob.bin").to_vec();
    let kzg = kzg_witness(&manifest, instance, &blobs).unwrap();
    // The hashes of the commitments are the vector's.
    assert_eq!(blob_hashes(&kzg), v.hashes.concat());
    DaInput {
        blob_hashes: blob_hashes(&kzg),
        kzg,
        manifest,
        settlement_instance: instance,
        block_id_domain: v.block_domain.0,
        blobs,
    }
}

#[test]
fn public_values_match_metis_vector() {
    let v = vector();
    let public = verify(&input(&v)).unwrap();
    let m = &v.manifest;
    // The challenge and evaluation are Metis's, so a proof at them verifies.
    let position = metis_da_blob::Position {
        network: m.networkInstanceId.0,
        settlement: v.settlement.0,
        batch: v.batch.0,
        index: 0,
    };
    let bound = metis_da::bind(
        &position,
        include_bytes!("data/blob.bin"),
        v.hashes[0].0,
        usize::try_from(m.encodedLength).unwrap(),
        &metis_da::fr::Domain::new(),
    )
    .unwrap();
    assert_eq!((bound.point, bound.claim), (v.point.0, v.claim.0));
    assert_eq!(
        public,
        DaPublicValues {
            network: m.networkInstanceId,
            instance: v.settlement,
            sourceProtocolProfile: source_profile(),
            daCodecVersion: m.daCodecVersion,
            blockIdDomain: v.block_domain,
            batch: v.batch,
            startHeight: m.startHeight,
            endHeight: m.endHeight,
            parentBlockId: m.parentBlockId,
            lastBlockId: m.lastBlockId,
            replay: m.replayCommitment,
            authListCommitment: m.authListCommitment,
            blobCount: 1,
        }
    );
    // Thirteen static words.
    assert_eq!(public.encode().len(), 13 * 32);
    assert_eq!(DaPublicValues::decode(&public.encode()).unwrap(), public);
}

#[test]
fn rejects_altered_blob() {
    let v = vector();
    // A payload byte of the record stream.
    let mut changed = input(&v);
    changed.blobs[40] ^= 1;
    assert!(verify(&changed).is_err());
    // A nonzero high byte of a field element.
    let mut changed = input(&v);
    changed.blobs[32] = 1;
    assert!(verify(&changed).is_err());
    // Nonzero padding after the encoded length.
    let mut changed = input(&v);
    *changed.blobs.last_mut().unwrap() = 1;
    assert!(verify(&changed).is_err());
    // A truncated blob.
    let mut changed = input(&v);
    changed.blobs.pop();
    assert!(verify(&changed).is_err());
}

#[test]
fn rejects_altered_manifest_or_context() {
    let v = vector();
    let with = |f: &dyn Fn(&mut Manifest)| {
        let mut m = v.manifest.clone();
        f(&mut m);
        DaInput {
            manifest: m.abi_encode(),
            ..input(&v)
        }
    };
    for changed in [
        with(&|m| m.replayCommitment = B256::repeat_byte(1)),
        with(&|m| m.lastBlockId = B256::repeat_byte(1)),
        with(&|m| m.parentBlockId = B256::repeat_byte(1)),
        with(&|m| m.endHeight += 1),
        with(&|m| m.encodedLength += 1),
        with(&|m| m.daCodecVersion = 2),
        with(&|m| m.authListCommitment = B256::repeat_byte(1)),
        with(&|m| m.blobHashesRoot = B256::repeat_byte(1)),
        with(&|m| m.networkInstanceId = B256::repeat_byte(1)),
        // A second blob position: the root and the blob count no longer match.
        with(&|m| m.encodedLength += metis_da::BLOB_CAPACITY as u64),
        with(&|m| m.encodedLength = 0),
        DaInput {
            block_id_domain: [1; 32],
            ..input(&v)
        },
    ] {
        assert!(verify(&changed).is_err());
    }

    // The settlement instance changes the challenge, so the proofs must change with it.
    assert!(
        verify(&DaInput {
            settlement_instance: [9; 32],
            ..input(&v)
        })
        .is_err()
    );
    let other = verify(&with_instance(&v, [9; 32])).unwrap();
    assert_eq!(other.instance, B256::repeat_byte(9));

    let mut padded = input(&v);
    padded.manifest.push(0);
    assert!(verify(&padded).is_err());
}

/// The ordered versioned hashes must be the ones the Manifest's root commits
/// to, one per blob.
#[test]
fn rejects_other_blob_hashes() {
    let v = vector();
    let with = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut changed = input(&v);
        f(&mut changed.blob_hashes);
        verify(&changed)
    };
    with(&|_| {}).unwrap();
    assert!(with(&|h| h[5] ^= 1).is_err());
    assert!(with(&|h| h[0] = 2).is_err());
    assert!(with(&|h| h.clear()).is_err());
    assert!(with(&|h| h.extend_from_within(..)).is_err());
    assert!(
        with(&|h| {
            h.pop();
        })
        .is_err()
    );
    // A root over another hash, with the blob of the vector: the commitment
    // is not that hash's.
    let other = B256::repeat_byte(1);
    let mut manifest = v.manifest.clone();
    manifest.blobHashesRoot = metis_da_blob::manifest::blob_hash_root(&[other]);
    let changed = DaInput {
        manifest: manifest.abi_encode(),
        blob_hashes: other.to_vec(),
        ..input(&v)
    };
    assert!(verify(&changed).is_err());
}

/// The source profile of the vector's record: Metis's development profile.
fn source_profile() -> B256 {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("data/signature-public-values.json")).unwrap();
    v["values"]["SourceProfileID"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

/// The two-blob vector: the stream fills the first blob and part of the
/// second, and the Manifest's root is over both hashes in order.
#[test]
fn two_blob_batch() {
    let manifest: Manifest = serde_json::from_str(include_str!("data/pair/manifest.json")).unwrap();
    // network, settlement, BatchID, the two versioned hashes, last blob length.
    let context = &include_bytes!("data/pair/public.bin")[..164];
    let word = |i: usize| B256::from_slice(&context[32 * i..32 * (i + 1)]);
    assert_eq!(manifest.id(), word(2));
    let blobs = include_bytes!("data/pair/blob.bin").to_vec();
    let encoded = manifest.abi_encode();
    let kzg = kzg_witness(&encoded, word(1).0, &blobs).unwrap();
    assert_eq!(blob_hashes(&kzg), context[96..160]);
    let input = DaInput {
        manifest: encoded,
        blob_hashes: blob_hashes(&kzg),
        settlement_instance: word(1).0,
        block_id_domain: vector().block_domain.0,
        blobs,
        kzg,
    };
    let public = verify(&input).unwrap();
    assert_eq!(public.blobCount, 2);
    assert_eq!((public.startHeight, public.endHeight), (1, 2));
    assert_eq!(public.batch, word(2));
    assert_eq!(public.authListCommitment, manifest.authListCommitment);
    assert_eq!(public.sourceProtocolProfile, source_profile());

    // The hashes, the blobs and the openings are bound to their positions.
    let swap = |bytes: &mut Vec<u8>| {
        let half = bytes.len() / 2;
        bytes.rotate_left(half);
    };
    let mut changed = input.clone();
    swap(&mut changed.blob_hashes);
    assert!(verify(&changed).is_err());
    let mut changed = input.clone();
    swap(&mut changed.blob_hashes);
    swap(&mut changed.blobs);
    swap(&mut changed.kzg);
    assert!(verify(&changed).is_err());
    // One blob of the two.
    let mut changed = input.clone();
    changed.blob_hashes.truncate(32);
    changed.blobs.truncate(131072);
    changed.kzg.truncate(96);
    assert!(verify(&changed).is_err());
    // The host side rejects blobs that are not the Manifest's.
    let mut other = input.blobs.clone();
    swap(&mut other);
    assert!(kzg_witness(&input.manifest, word(1).0, &other).is_err());
}

#[test]
fn rejects_wrong_kzg() {
    let v = vector();
    // A commitment byte: no longer the versioned hash's commitment.
    let mut changed = input(&v);
    changed.kzg[5] ^= 1;
    assert!(verify(&changed).is_err());
    // A proof byte: not a point, or a proof of another value.
    let mut changed = input(&v);
    changed.kzg[60] ^= 1;
    assert!(verify(&changed).is_err());
    // The commitment as its own proof.
    let mut changed = input(&v);
    let commitment = changed.kzg[..48].to_vec();
    changed.kzg[48..].copy_from_slice(&commitment);
    assert!(verify(&changed).is_err());
    // Missing or extra bytes.
    let mut changed = input(&v);
    changed.kzg.pop();
    assert!(verify(&changed).is_err());
    let mut changed = input(&v);
    changed.kzg.extend_from_slice(&[0; 96]);
    assert!(verify(&changed).is_err());
}

/// The measuring Batch made from the two-blob vector verifies, with other
/// commitments than the vector's.
#[test]
fn dense_batch_verifies() {
    let manifest: Manifest = serde_json::from_str(include_str!("data/pair/manifest.json")).unwrap();
    let context = &include_bytes!("data/pair/public.bin")[..164];
    let instance: [u8; 32] = context[32..64].try_into().unwrap();
    let blobs = include_bytes!("data/pair/blob.bin").to_vec();
    let encoded = manifest.abi_encode();
    let kzg = kzg_witness(&encoded, instance, &blobs).unwrap();
    let input = DaInput {
        manifest: encoded,
        blob_hashes: blob_hashes(&kzg),
        settlement_instance: instance,
        block_id_domain: vector().block_domain.0,
        blobs,
        kzg,
    };
    let dense = metis_da::dense_batch(&input).unwrap();
    let public = verify(&dense).unwrap();
    assert_ne!(public.batch, manifest.id());
    assert_ne!(public.replay, manifest.replayCommitment);
    assert_eq!(public.blobCount, 2);
    assert_eq!(public.lastBlockId, manifest.lastBlockId);
}
