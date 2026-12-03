//! Metis test vector `spec/testvectors/da/segment` (metis 157a98c): one record
//! in one Zstd segment in one blob, with the openings Metis's Go publisher computed.
use alloy_primitives::B256;
use alloy_sol_types::SolValue;
use metis_da::{DaInput, DaPublicValues, Manifest, verify};
use metis_da_blob::settlement::{OpeningPosition, opening_digest};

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
    DaInput {
        manifest: v.manifest.abi_encode(),
        settlement_instance: v.settlement.0,
        block_id_domain: v.block_domain.0,
        blobs: include_bytes!("data/blob.bin").to_vec(),
    }
}

#[test]
fn public_values_match_metis_vector() {
    let v = vector();
    let public = verify(&input(&v)).unwrap();
    let m = &v.manifest;
    let openings = opening_digest(&[OpeningPosition {
        index: 0,
        versionedHash: m.blobVersionedHashes[0],
        z: v.point,
        y: v.claim,
    }]);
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
            openings,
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

    // The settlement instance only changes the challenge, so it shows in the openings.
    let other = verify(&DaInput {
        settlement_instance: [9; 32],
        ..input(&v)
    })
    .unwrap();
    let public = verify(&input(&v)).unwrap();
    assert_eq!(other.instance, B256::repeat_byte(9));
    assert_ne!(other.openings, public.openings);

    let mut padded = input(&v);
    padded.manifest.push(0);
    assert!(verify(&padded).is_err());
}
