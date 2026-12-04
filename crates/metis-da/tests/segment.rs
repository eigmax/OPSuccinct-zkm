//! Metis test vector `spec/testvectors/da/segment` (metis 157a98c): one record
//! in one Zstd segment in one blob, with the challenge and evaluation Metis's
//! Go publisher computed. KZG commitments and proofs come from `c-kzg`.
use alloy_primitives::B256;
use alloy_sol_types::SolValue;
use metis_da::{DaInput, DaPublicValues, Manifest, kzg_witness, verify};

struct Vector {
    manifest: Manifest,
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
    DaInput {
        kzg: kzg_witness(&manifest, instance, &blobs).unwrap(),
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
        m.blobVersionedHashes[0].0,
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
            profile: m.settlementProfileId,
            sourceProtocolProfile: m.sourceProtocolProfileId,
            daCodecVersion: m.daCodecVersion,
            blockIdDomain: v.block_domain,
            batch: v.batch,
            startHeight: m.startHeight,
            endHeight: m.endHeight,
            parentBlockId: m.parentBlockId,
            lastBlockId: m.lastBlockId,
            replay: m.replayCommitment,
        }
    );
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
        with(&|m| m.sourceProtocolProfileId = B256::repeat_byte(1)),
        with(&|m| m.blobVersionedHashes.push(m.blobVersionedHashes[0])),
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
