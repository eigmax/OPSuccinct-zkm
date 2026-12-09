//! `kzg::verify_batch` decides as `kzg-rs`'s `verify_kzg_proof_batch`, and its
//! point arithmetic equals `bls12_381`'s.
use bls12_381::{G1Affine, G1Projective, Scalar};
use kzg_rs::{Bytes32, Bytes48, KzgProof, get_kzg_settings, kzg_proof};
use metis_da::kzg::{G1, add, double, from_g1, signed_digits, to_g1, verify_batch};

const BLOB_BYTES: usize = 131072;

/// A blob whose first `elements` field elements are pseudo-random.
fn blob(seed: u64, elements: usize) -> Vec<u8> {
    let mut state = seed;
    let mut blob = vec![0u8; BLOB_BYTES];
    for element in blob.as_chunks_mut::<32>().0.iter_mut().take(elements) {
        for byte in &mut element[1..] {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (state >> 56) as u8;
        }
    }
    blob
}

fn scalar(bytes: [u8; 32]) -> Scalar {
    kzg_proof::safe_scalar_affine_from_bytes(&Bytes32::from_slice(&bytes).unwrap()).unwrap()
}

fn point(bytes: &[u8]) -> G1Affine {
    kzg_proof::safe_g1_affine_from_bytes(&Bytes48::from_slice(bytes).unwrap()).unwrap()
}

/// Commitments, points, claims and proofs of a batch.
#[derive(Clone)]
struct Openings {
    commitments: Vec<G1Affine>,
    zs: Vec<Scalar>,
    ys: Vec<Scalar>,
    proofs: Vec<G1Affine>,
}

impl Openings {
    /// `c-kzg`'s commitment and proof for each blob at a point of its own.
    fn of(blobs: &[Vec<u8>]) -> Self {
        let settings = c_kzg::ethereum_kzg_settings(0);
        let mut openings = Self {
            commitments: Vec::new(),
            zs: Vec::new(),
            ys: Vec::new(),
            proofs: Vec::new(),
        };
        for (i, blob) in blobs.iter().enumerate() {
            let carrier = c_kzg::Blob::from_bytes(blob).unwrap();
            let mut z = [0x5a; 32];
            z[0] = 0;
            z[31] = i as u8;
            let (proof, y) = settings
                .compute_kzg_proof(&carrier, &c_kzg::Bytes32::new(z))
                .unwrap();
            let commitment = settings.blob_to_kzg_commitment(&carrier).unwrap();
            openings.commitments.push(point(commitment.as_slice()));
            openings.zs.push(scalar(z));
            openings.ys.push(scalar(*y));
            openings.proofs.push(point(proof.as_slice()));
        }
        openings
    }

    /// The decision of `verify_batch`, which must be `kzg-rs`'s.
    fn verify(&self) -> bool {
        let points = |points: &[G1Affine]| points.iter().map(|p| G1::from(*p)).collect::<Vec<_>>();
        let ours = verify_batch(
            &points(&self.commitments),
            &self.zs,
            &self.ys,
            &points(&self.proofs),
        )
        .unwrap();
        let theirs = KzgProof::verify_kzg_proof_batch(
            &self.commitments,
            &self.zs,
            &self.ys,
            &self.proofs,
            &get_kzg_settings(),
        )
        .unwrap();
        assert_eq!(ours, theirs);
        ours
    }
}

#[test]
fn verify_batch_decides_as_kzg_rs() {
    // Dense, sparse and all-zero blobs (the last has the identity as commitment
    // and proof), and one blob twice.
    let blobs = [
        blob(1, 4096),
        blob(2, 3),
        blob(0, 0),
        blob(3, 100),
        blob(1, 4096),
    ];
    let valid = Openings::of(&blobs);
    assert!(valid.commitments[2].is_identity().unwrap_u8() == 1);
    assert!(valid.verify());
    for n in 1..blobs.len() {
        assert!(Openings::of(&blobs[..n]).verify());
    }

    let other = G1Affine::from(G1Projective::generator() * Scalar::from(7));
    for i in 0..blobs.len() {
        let mut changed = valid.clone();
        changed.commitments[i] = other;
        assert!(!changed.verify(), "commitment {i}");
        let mut changed = valid.clone();
        changed.commitments[i] = G1Affine::identity();
        assert_eq!(changed.verify(), i == 2, "identity as commitment {i}");
        let mut changed = valid.clone();
        changed.proofs[i] = other;
        assert!(!changed.verify(), "proof {i}");
        let mut changed = valid.clone();
        changed.proofs[i] = -changed.proofs[i];
        assert_eq!(changed.verify(), i == 2, "negated proof {i}");
        let mut changed = valid.clone();
        changed.zs[i] += Scalar::one();
        assert_eq!(changed.verify(), i == 2, "point {i}");
        let mut changed = valid.clone();
        changed.ys[i] += Scalar::one();
        assert!(!changed.verify(), "claim {i}");
    }
    // Openings of one blob exchanged with another's.
    let mut changed = valid.clone();
    changed.proofs.swap(0, 3);
    assert!(!changed.verify());
    let mut changed = valid.clone();
    changed.ys.swap(0, 1);
    assert!(!changed.verify());
}

#[test]
fn point_arithmetic_equals_bls12_381() {
    let g = G1Projective::generator();
    let p = G1Affine::from(g * Scalar::from(5));
    let q = G1Affine::from(g * Scalar::from(11));
    let sum = |a: &G1Affine, b: &G1Affine| {
        let mut sum = from_g1(a);
        add(&mut sum, &from_g1(b));
        to_g1(&sum)
    };
    assert_eq!(to_g1(&from_g1(&p)), p);
    assert_eq!(sum(&p, &q), G1Affine::from(g * Scalar::from(16)));
    // The same point, its negative and the identity on either side.
    assert_eq!(sum(&p, &p), G1Affine::from(g * Scalar::from(10)));
    assert_eq!(sum(&p, &-p), G1Affine::identity());
    assert_eq!(sum(&p, &G1Affine::identity()), p);
    assert_eq!(sum(&G1Affine::identity(), &p), p);
    assert_eq!(
        sum(&G1Affine::identity(), &G1Affine::identity()),
        G1Affine::identity()
    );
    let mut twice = from_g1(&q);
    double(&mut twice);
    assert_eq!(to_g1(&twice), G1Affine::from(g * Scalar::from(22)));
    let mut identity = from_g1(&G1Affine::identity());
    double(&mut identity);
    assert_eq!(to_g1(&identity), G1Affine::identity());
}

#[test]
fn signed_digits_sum_to_the_value() {
    let mut values = vec![
        [0; 8],
        [u32::MAX; 8],
        [1, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 1 << 31],
    ];
    let mut state = 7u64;
    for _ in 0..200 {
        values.push(core::array::from_fn(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 32) as u32
        }));
    }
    for value in values {
        let digits = signed_digits(&value);
        // Σ digits[i]·2^i from the top, as nine 32-bit words (wrapping).
        let mut sum = [0u32; 9];
        let mut zeros = 4;
        for digit in digits.iter().rev() {
            let mut carry = 0;
            for word in &mut sum {
                (*word, carry) = (*word << 1 | carry, *word >> 31);
            }
            let mut add = i64::from(*digit);
            for word in &mut sum {
                add += i64::from(*word);
                *word = add as u32;
                add >>= 32;
            }
            if *digit == 0 {
                zeros += 1;
            } else {
                assert!(digit % 2 != 0 && digit.abs() < 16 && zeros >= 4);
                zeros = 0;
            }
        }
        assert_eq!(sum[..8], value);
        assert_eq!(sum[8], 0);
    }
}

/// `G1::from_compressed` accepts what `G1Affine::from_compressed` accepts,
/// with the same point.
#[test]
fn decoding_equals_bls12_381() {
    let mut accepted = 0;
    let mut outside_subgroup = 0;
    let mut check = |bytes: [u8; 48]| {
        let ours = G1::from_compressed(&bytes).map(|p| *p.affine());
        let theirs: Option<G1Affine> = G1Affine::from_compressed(&bytes).into();
        assert_eq!(ours, theirs, "{bytes:02x?}");
        accepted += usize::from(theirs.is_some());
        let on_curve: Option<G1Affine> = G1Affine::from_compressed_unchecked(&bytes).into();
        outside_subgroup += usize::from(on_curve.is_some() && theirs.is_none());
    };
    // Points of the subgroup, with every flag and a few coordinate bits changed.
    let mut points = vec![G1Affine::identity(), G1Affine::generator()];
    for k in 2..40u64 {
        points.push((G1Projective::generator() * Scalar::from(k * k * 0x1_0001 + 3)).into());
    }
    for point in &points {
        let bytes = point.to_compressed();
        check(bytes);
        for (at, mask) in [
            (0, 0x80),
            (0, 0x40),
            (0, 0x20),
            (0, 0xe0),
            (0, 0x10),
            (47, 1),
            (20, 4),
        ] {
            let mut changed = bytes;
            changed[at] ^= mask;
            check(changed);
        }
    }
    // Small and pseudo-random x: about half are on the curve, and nearly none
    // of those in the subgroup. Then x = p - 1, p and p + 1.
    let mut state = 11u64;
    for i in 0..300u64 {
        let mut bytes = [0; 48];
        if i < 100 {
            bytes[40..].copy_from_slice(&i.to_be_bytes());
        } else {
            for byte in &mut bytes {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *byte = (state >> 56) as u8;
            }
            bytes[0] &= 0x0f;
        }
        for flags in [0x80, 0xa0] {
            bytes[0] = bytes[0] & 0x1f | flags;
            check(bytes);
        }
    }
    let modulus: [u8; 48] = [
        0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6, 0x43, 0x4b, 0xac,
        0xd7, 0x64, 0x77, 0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf, 0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0,
        0xf6, 0x24, 0x1e, 0xab, 0xff, 0xfe, 0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff,
        0xff, 0xaa, 0xab,
    ];
    for last in [0xaa, 0xab, 0xac] {
        let mut bytes = modulus;
        bytes[47] = last;
        bytes[0] |= 0x80;
        check(bytes);
    }
    assert!(
        accepted >= points.len() && outside_subgroup > 50,
        "{accepted} {outside_subgroup}"
    );
}
