//! The reimplemented blob binding, replay commitment and `verify` equal Metis
//! `metis-da-blob`.
use alloy_primitives::B256;
use alloy_sol_types::SolValue;
use ark_ff::{FftField, Field};
use metis_da::{
    BLOB_CAPACITY, DaInput, Manifest, bind,
    fr::{Domain, Fr},
    replay::Replay,
    verify,
};
use metis_da_blob::{BLOB_BYTES, Position, decode_segment, manifest::ReplayAccumulator};
use metis_protocol::{BlockIDDomain, Hash};

fn hash(v: &serde_json::Value, name: &str) -> [u8; 32] {
    v[name].as_str().unwrap().parse::<B256>().unwrap().0
}

fn position(index: u32) -> Position {
    Position {
        network: [1; 32],
        settlement: [2; 32],
        batch: [3; 32],
        index,
    }
}

/// A blob carrying `used` pseudo-random payload bytes.
fn blob(seed: u64, used: usize) -> Box<[u8; BLOB_BYTES]> {
    let mut state = seed;
    let mut payload = vec![0u8; used];
    for byte in &mut payload {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *byte = (state >> 56) as u8;
    }
    let mut blob = Box::new([0u8; BLOB_BYTES]);
    for (element, chunk) in blob
        .as_chunks_mut::<32>()
        .0
        .iter_mut()
        .zip(payload.chunks(31))
    {
        element[1..1 + chunk.len()].copy_from_slice(chunk);
    }
    blob
}

fn assert_same(position: &Position, blob: &[u8; BLOB_BYTES], hash: [u8; 32], used: usize) {
    let domain = Domain::new();
    let ours = bind(position, blob, hash, used, &domain).unwrap();
    let metis = position.bind(blob, hash, used).unwrap();
    assert_eq!(ours.point, metis.point);
    assert_eq!(ours.claim, metis.claim);
    assert_eq!(ours.payload, metis.payload);
}

#[test]
fn bind_equals_metis() {
    let versioned_hash = [1; 32];
    for (seed, used) in [
        (1, BLOB_CAPACITY),
        (2, 1),
        (3, 1000),
        (4, BLOB_CAPACITY - 30),
    ] {
        assert_same(
            &position(seed as u32),
            &blob(seed, used),
            versioned_hash,
            used,
        );
    }
    // All-zero blob.
    assert_same(&position(9), &blob(0, 0), versioned_hash, BLOB_CAPACITY);
    // The Metis segment vector's blob.
    let mut vector = Box::new([0u8; BLOB_BYTES]);
    vector.copy_from_slice(include_bytes!("data/blob.bin"));
    assert_same(&position(0), &vector, versioned_hash, 1438);
}

#[test]
fn bind_rejects_what_metis_rejects() {
    let domain = Domain::new();
    let mut nonzero_high = blob(5, 100);
    nonzero_high[32] = 1;
    let mut nonzero_padding = blob(5, 100);
    nonzero_padding[BLOB_BYTES - 1] = 1;
    for (b, used) in [
        (&nonzero_high, 100),
        (&nonzero_padding, 100),
        (&blob(5, 100), 99),
        (&blob(5, 100), 0),
    ] {
        assert!(bind(&position(0), b, [1; 32], used, &domain).is_err());
        assert!(position(0).bind(b, [1; 32], used).is_err());
    }
}

/// Metis `spec/testvectors/da/blob-position.json`: a sparse blob whose
/// element 3 holds 7, and its Go-computed z and y.
#[test]
fn sparse_vector() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("data/blob-position.json")).unwrap();
    let position = Position {
        network: hash(&v, "network"),
        settlement: hash(&v, "settlement"),
        batch: hash(&v, "batch"),
        index: v["index"].as_u64().unwrap() as u32,
    };
    let mut blob = Box::new([0u8; BLOB_BYTES]);
    blob[127] = 7;
    let bound = bind(
        &position,
        &blob,
        hash(&v, "versionedHash"),
        124,
        &Domain::new(),
    )
    .unwrap();
    assert_eq!(bound.point, hash(&v, "z"));
    assert_eq!(bound.claim, hash(&v, "y"));
}

/// A point on the domain returns the matching value, as in Metis.
#[test]
fn evaluation_at_a_root() {
    let domain = Domain::new();
    let mut values = vec![Fr::ZERO; 4096];
    values[3] = Fr::from_ark(ark_bls12_381::Fr::from(7u64));
    let omega = ark_bls12_381::Fr::get_root_of_unity(4096).unwrap();
    let point = Fr::from_ark(omega.pow([3072]));
    assert_eq!(domain.evaluate(&values, point), values[3]);
}

#[test]
fn field_arithmetic_matches_ark() {
    let mut x = ark_bls12_381::Fr::from(3u64);
    let y = ark_bls12_381::Fr::get_root_of_unity(4096).unwrap();
    for _ in 0..50 {
        let (a, b) = (Fr::from_ark(x), Fr::from_ark(y));
        assert_eq!((a * b).to_ark(), x * y);
        assert_eq!((a + b).to_ark(), x + y);
        assert_eq!((a - b).to_ark(), x - y);
        assert_eq!((b - a).to_ark(), y - x);
        assert_eq!(a.inverse().to_ark(), x.inverse().unwrap());
        x = x * x + y;
    }
    assert_eq!(Fr::ZERO.inverse(), Fr::ZERO);
}

/// `verify` derives the challenges Metis `bind_replay` derives: it accepts KZG
/// proofs made at Metis's challenges, and the evaluations there are Metis's.
#[test]
fn verify_equals_metis_bind_replay() {
    let v: serde_json::Value = serde_json::from_str(include_str!("data/manifest.json")).unwrap();
    let manifest: Manifest = serde_json::from_value(v["Manifest"].clone()).unwrap();
    let blob: &[u8; BLOB_BYTES] = include_bytes!("data/blob.bin");
    let points = manifest
        .bind_replay(
            hash(&v, "Batch").into(),
            hash(&v, "Settlement").into(),
            BlockIDDomain(Hash(hash(&v, "BlockDomain"))),
            std::slice::from_ref(blob),
            usize::MAX,
        )
        .unwrap();
    let settings = c_kzg::ethereum_kzg_settings(0);
    let carrier = c_kzg::Blob::from_bytes(blob).unwrap();
    let mut kzg = settings
        .blob_to_kzg_commitment(&carrier)
        .unwrap()
        .as_slice()
        .to_vec();
    let (proof, y) = settings
        .compute_kzg_proof(&carrier, &c_kzg::Bytes32::new(points[0].0.0))
        .unwrap();
    assert_eq!(*y, points[0].1.0);
    kzg.extend_from_slice(proof.as_slice());
    let ours = verify(&DaInput {
        manifest: manifest.abi_encode(),
        settlement_instance: hash(&v, "Settlement"),
        block_id_domain: hash(&v, "BlockDomain"),
        blobs: blob.to_vec(),
        kzg,
    })
    .unwrap();
    assert_eq!(ours.batch, manifest.id());
}

/// The records of the segment vector, as `verify` reads them from its blob.
fn vector_records(manifest: &Manifest, v: &serde_json::Value) -> Vec<Vec<u8>> {
    let blob: &[u8; BLOB_BYTES] = include_bytes!("data/blob.bin");
    let position = Position {
        network: manifest.networkInstanceId.0,
        settlement: hash(v, "Settlement"),
        batch: hash(v, "Batch"),
        index: 0,
    };
    let used = usize::try_from(manifest.encodedLength).unwrap();
    let stream = bind(&position, blob, manifest.blobVersionedHashes[0].0, used, &Domain::new())
        .unwrap()
        .payload;
    let raw = decode_segment(&stream, 4 << 20).unwrap();
    let mut records = Vec::new();
    let mut rest = raw.as_slice();
    while !rest.is_empty() {
        let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
        records.push(rest[4..4 + len].to_vec());
        rest = &rest[4 + len..];
    }
    records
}

/// `Replay` reaches the digests of Metis's accumulator and accepts and rejects
/// the same records and Manifests.
#[test]
fn replay_equals_metis_accumulator() {
    let v: serde_json::Value = serde_json::from_str(include_str!("data/manifest.json")).unwrap();
    let manifest: Manifest = serde_json::from_value(v["Manifest"].clone()).unwrap();
    let domain = || BlockIDDomain(Hash(hash(&v, "BlockDomain")));
    let records = vector_records(&manifest, &v);
    assert!(!records.is_empty());

    let run = |manifest: &Manifest, records: &[Vec<u8>]| {
        let ours = Replay::new(manifest, domain()).and_then(|mut replay| {
            let mut digests = Vec::new();
            for record in records {
                replay.push(record)?;
                digests.push(replay.digest());
            }
            Ok((digests, replay.finish()?))
        });
        let metis = ReplayAccumulator::new(manifest, domain()).and_then(|mut replay| {
            let mut digests = Vec::new();
            for record in records {
                digests.push(replay.push(record)?);
            }
            Ok((digests, replay.finish()?))
        });
        match (ours, metis) {
            (Ok(ours), Ok(metis)) => {
                assert_eq!(ours, metis);
                true
            }
            (Err(_), Err(_)) => false,
            (ours, metis) => panic!("ours {:?}, Metis {:?}", ours.is_ok(), metis.is_ok()),
        }
    };
    assert!(run(&manifest, &records));

    // A changed record byte, in the header and in the body.
    for at in [0, records[0].len() / 2, records[0].len() - 1] {
        let mut changed = records.clone();
        changed[0][at] ^= 1;
        assert!(!run(&manifest, &changed), "record byte {at}");
    }
    // A missing, a repeated and a truncated record.
    assert!(!run(&manifest, &[]));
    assert!(!run(&manifest, &[records[0].clone(), records[0].clone()]));
    assert!(!run(&manifest, &[records[0][..records[0].len() - 1].to_vec()]));
    // A Manifest that names another history.
    let with = |change: &dyn Fn(&mut Manifest)| {
        let mut m = manifest.clone();
        change(&mut m);
        m
    };
    for changed in [
        with(&|m| m.replayCommitment = B256::repeat_byte(1)),
        with(&|m| m.parentBlockId = B256::repeat_byte(1)),
        with(&|m| m.lastBlockId = B256::repeat_byte(1)),
        with(&|m| m.networkInstanceId = B256::repeat_byte(1)),
        with(&|m| m.sourceProtocolProfileId = B256::repeat_byte(1)),
        with(&|m| m.startHeight += 1),
        with(&|m| m.endHeight += 1),
        with(&|m| m.startHeight = 0),
    ] {
        assert!(!run(&changed, &records));
    }
}
