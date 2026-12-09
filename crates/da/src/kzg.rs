//! The batched KZG opening check of `kzg-rs`, with its linear combinations
//! computed on the G1 addition and doubling precompiles.
//!
//! The statement is `KzgProof::verify_kzg_proof_batch`'s: with the powers
//! `r^i` of `kzg-rs`'s Fiat-Shamir challenge,
//!
//! ```text
//! e(Σ r^i·proof_i, [τ]₂) = e(Σ r^i·(C_i - y_i·G) + Σ r^i·z_i·proof_i, G₂)
//! ```
//!
//! `kzg-rs` multiplies the generator by every `y_i` and runs three bucketed
//! multi-scalar multiplications in projective coordinates, each field
//! operation a precompile call. Here `Σ r^i·y_i` is summed in the scalar field
//! and multiplies the generator once, and both sides are accumulated in one
//! pass over the scalar bits (Straus, width-5 signed windows) on affine
//! points, one precompile call per point addition or doubling. A proof's table
//! of multiples serves both sides. `tests/kzg.rs` checks the result against
//! `kzg-rs`.
use crate::fr::Fr;
use anyhow::{Result, anyhow, ensure};
use bls12_381::{G1Affine, G2Affine, Scalar};
use kzg_rs::{get_kzg_settings, kzg_proof::compute_r_powers, pairings_verify};

/// The base field modulus p as little-endian 32-bit words.
const BASE_MODULUS: [u32; 12] = {
    let limbs: [u64; 6] = [
        0xb9fe_ffff_ffff_aaab,
        0x1eab_fffe_b153_ffff,
        0x6730_d2a0_f6b0_f624,
        0x6477_4b84_f385_12bf,
        0x4b1b_a7b6_434b_acd7,
        0x1a01_11ea_397f_e69a,
    ];
    let mut words = [0; 12];
    let mut i = 0;
    while i < 6 {
        words[2 * i] = limbs[i] as u32;
        words[2 * i + 1] = (limbs[i] >> 32) as u32;
        i += 1;
    }
    words
};

/// A point of the curve other than the identity: x then y, each below p, as
/// little-endian 32-bit words. This is the layout the precompiles read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(4))]
pub struct Affine([u32; 24]);

/// A point of the curve; `None` is the identity.
pub type Point = Option<Affine>;

pub fn from_g1(point: &G1Affine) -> Point {
    if point.is_identity().into() {
        return None;
    }
    // x then y, 48 big-endian bytes each.
    let bytes = point.to_uncompressed();
    let mut words = [0; 24];
    for (coordinate, bytes) in words
        .as_chunks_mut::<12>()
        .0
        .iter_mut()
        .zip(bytes.as_chunks::<48>().0)
    {
        for (word, chunk) in coordinate.iter_mut().rev().zip(bytes.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(*chunk);
        }
    }
    Some(Affine(words))
}

pub fn to_g1(point: &Point) -> G1Affine {
    let Some(point) = point else {
        return G1Affine::identity();
    };
    let mut bytes = [0; 96];
    for (coordinate, bytes) in point
        .0
        .as_chunks::<12>()
        .0
        .iter()
        .zip(bytes.as_chunks_mut::<48>().0)
    {
        for (word, chunk) in coordinate.iter().rev().zip(bytes.as_chunks_mut::<4>().0) {
            *chunk = word.to_be_bytes();
        }
    }
    Option::from(G1Affine::from_uncompressed_unchecked(&bytes)).expect("coordinates below p")
}

impl Affine {
    fn x(&self) -> &[u32] {
        &self.0[..12]
    }

    fn y(&self) -> &[u32] {
        &self.0[12..]
    }

    /// `-self`: the same x and `p - y`. No point of the curve has y = 0 (its
    /// group order is odd), so `p - y` is below p.
    fn negate(&self) -> Self {
        let mut out = *self;
        let mut borrow = false;
        for (y, p) in out.0[12..].iter_mut().zip(&BASE_MODULUS) {
            let (d, b1) = p.overflowing_sub(*y);
            let (d, b2) = d.overflowing_sub(borrow as u32);
            *y = d;
            borrow = b1 || b2;
        }
        out
    }

    /// `self += other`, for points with different x: the precompile's formula
    /// divides by the difference.
    #[cfg(target_os = "zkvm")]
    #[inline(always)]
    fn add_distinct(&mut self, other: &Self) {
        // SAFETY: both pointers are four-byte aligned and valid for 24 words.
        unsafe { syscall_bls12381_add(&mut self.0, &other.0) };
    }

    #[cfg(not(target_os = "zkvm"))]
    fn add_distinct(&mut self, other: &Self) {
        let sum = bls12_381::G1Projective::from(to_g1(&Some(*self))) + to_g1(&Some(*other));
        *self = from_g1(&sum.into()).expect("points with different x");
    }

    #[cfg(target_os = "zkvm")]
    #[inline(always)]
    fn double(&mut self) {
        // SAFETY: the pointer is four-byte aligned and valid for 24 words.
        unsafe { syscall_bls12381_double(&mut self.0) };
    }

    #[cfg(not(target_os = "zkvm"))]
    fn double(&mut self) {
        let twice = bls12_381::G1Projective::from(to_g1(&Some(*self))).double();
        *self = from_g1(&twice.into()).expect("no point of order two");
    }
}

#[cfg(target_os = "zkvm")]
unsafe extern "C" {
    // Provided by `zkm-zkvm`, linked into the guest.
    fn syscall_bls12381_add(p: *mut [u32; 24], q: *const [u32; 24]);
    fn syscall_bls12381_double(p: *mut [u32; 24]);
}

/// `sum += point`, for any two points of the curve.
pub fn add(sum: &mut Point, point: &Point) {
    let Some(point) = point else {
        return;
    };
    match sum {
        None => *sum = Some(*point),
        Some(s) if s.x() != point.x() => s.add_distinct(point),
        // Equal x: the same point or, the curve being y² = x³ + 4, its negative.
        Some(s) if s.y() == point.y() => s.double(),
        Some(_) => *sum = None,
    }
}

/// `point = 2·point`. The curve has no point of order two, so a point other
/// than the identity doubles to another.
pub fn double(point: &mut Point) {
    if let Some(point) = point {
        point.double();
    }
}

/// A point of G1, as `bls12_381` holds it and as the precompiles read it.
#[derive(Clone, Copy, Debug)]
pub struct G1 {
    affine: G1Affine,
    point: Point,
}

impl From<G1Affine> for G1 {
    fn from(affine: G1Affine) -> Self {
        Self {
            affine,
            point: from_g1(&affine),
        }
    }
}

impl G1 {
    /// A compressed point, on the curve and in the prime-order subgroup: what
    /// `G1Affine::from_compressed` accepts. That checks the subgroup with an
    /// endomorphism, about 60 thousand cycles of field precompile calls per
    /// point; this multiplies by the group order r on the point precompiles.
    pub fn from_compressed(bytes: &[u8; 48]) -> Option<Self> {
        let affine: Option<G1Affine> = G1Affine::from_compressed_unchecked(bytes).into();
        let point = Self::from(affine?);
        multiply(&point.point, &crate::fr::MODULUS)
            .is_none()
            .then_some(point)
    }

    pub fn affine(&self) -> &G1Affine {
        &self.affine
    }
}

/// Bits of a window: digits are odd and between -2^(w-1) and 2^(w-1).
const WINDOW: usize = 5;
/// Odd multiples in a point's table: 1, 3, ..., 2^(w-1) - 1.
const MULTIPLES: usize = 1 << (WINDOW - 2);
/// Digit positions of a 256-bit value: one more than its bits, for the carry.
const DIGITS: usize = 257;

/// The odd multiples of a point and their negatives: `[k] = [(2k+1)·P, -(2k+1)·P]`.
type Table = [[Point; 2]; MULTIPLES];

fn table(point: Point) -> Table {
    let mut twice = point;
    double(&mut twice);
    let mut table = [[None; 2]; MULTIPLES];
    let mut multiple = point;
    for (k, entry) in table.iter_mut().enumerate() {
        if k > 0 {
            add(&mut multiple, &twice);
        }
        *entry = [multiple, multiple.map(|m| m.negate())];
    }
    table
}

/// The width-5 non-adjacent form of a value given as little-endian words:
/// `value = Σ digits[i]·2^i`, every nonzero digit odd and followed by at least
/// four zeros.
pub fn signed_digits(value: &[u32; 8]) -> [i8; DIGITS] {
    let bit = |i: usize| value.get(i / 32).map_or(0, |word| word >> (i % 32) & 1);
    let mut digits = [0; DIGITS];
    let mut carry = 0;
    let mut i = 0;
    while i < 256 {
        // With the carry, the remaining value is even here: no digit.
        if bit(i) == carry {
            i += 1;
            continue;
        }
        let mut window = carry;
        for j in 0..WINDOW {
            window += bit(i + j) << j;
        }
        // Odd, so not 2^(w-1): above it the digit is negative and carries.
        carry = window >> (WINDOW - 1);
        digits[i] = window as i8 - ((carry as i8) << WINDOW);
        i += WINDOW;
    }
    // A carry is left only after the top bit, at position 256.
    digits[256] = carry as i8;
    digits
}

/// The table's entry for a nonzero digit.
fn multiple(table: &Table, digit: i8) -> &Point {
    &table[usize::from(digit.unsigned_abs() / 2)][usize::from(digit < 0)]
}

/// `scalar · point` for a scalar given as little-endian words.
fn multiply(point: &Point, scalar: &[u32; 8]) -> Point {
    let table = table(*point);
    let mut product = None;
    for digit in signed_digits(scalar).iter().rev() {
        double(&mut product);
        if *digit != 0 {
            add(&mut product, multiple(&table, *digit));
        }
    }
    product
}

/// One product `scalar · point` of a side of the pairing equation.
struct Term {
    /// Index of the scalar's digits.
    digits: usize,
    /// Index of the point's table.
    table: usize,
    /// The side the product is added to.
    side: usize,
}

/// Whether every `proofs[i]` opens `commitments[i]` to `ys[i]` at `zs[i]`:
/// the check of `kzg_rs::KzgProof::verify_kzg_proof_batch`, on the Ethereum
/// trusted setup.
pub fn verify_batch(
    commitments: &[G1],
    zs: &[Scalar],
    ys: &[Scalar],
    proofs: &[G1],
) -> Result<bool> {
    let n = commitments.len();
    ensure!(
        zs.len() == n && ys.len() == n && proofs.len() == n,
        "one point, claim and proof per commitment"
    );
    let affine = |points: &[G1]| points.iter().map(|p| p.affine).collect::<Vec<_>>();
    let powers = compute_r_powers(&affine(commitments), zs, ys, &affine(proofs))
        .map_err(|e| anyhow!("invalid KZG input: {e:?}"))?;
    let scalar = |s: &Scalar| Fr::from_le_bytes(&s.to_bytes());

    // Left: Σ r^i·proof_i. Right: Σ r^i·C_i + Σ r^i·z_i·proof_i - (Σ r^i·y_i)·G.
    const LEFT: usize = 0;
    const RIGHT: usize = 1;
    let mut digits = Vec::with_capacity(2 * n + 1);
    let mut tables = Vec::with_capacity(2 * n + 1);
    let mut terms = Vec::with_capacity(3 * n + 1);
    let mut claims = Fr::ZERO;
    for i in 0..n {
        let power = scalar(&powers[i]);
        claims = claims + power * scalar(&ys[i]);
        let (power_digits, at_point_digits) = (digits.len(), digits.len() + 1);
        digits.push(signed_digits(&power.0));
        digits.push(signed_digits(&(power * scalar(&zs[i])).0));
        let (proof, commitment) = (tables.len(), tables.len() + 1);
        tables.push(table(proofs[i].point));
        tables.push(table(commitments[i].point));
        terms.push(Term {
            digits: power_digits,
            table: proof,
            side: LEFT,
        });
        terms.push(Term {
            digits: at_point_digits,
            table: proof,
            side: RIGHT,
        });
        terms.push(Term {
            digits: power_digits,
            table: commitment,
            side: RIGHT,
        });
    }
    digits.push(signed_digits(&(Fr::ZERO - claims).0));
    tables.push(table(from_g1(&G1Affine::generator())));
    terms.push(Term {
        digits: digits.len() - 1,
        table: tables.len() - 1,
        side: RIGHT,
    });

    let mut sides = [None; 2];
    for position in (0..DIGITS).rev() {
        for side in &mut sides {
            double(side);
        }
        for term in &terms {
            let digit = digits[term.digits][position];
            if digit != 0 {
                add(&mut sides[term.side], multiple(&tables[term.table], digit));
            }
        }
    }
    Ok(pairings_verify(
        to_g1(&sides[LEFT]),
        get_kzg_settings().g2_points[1],
        to_g1(&sides[RIGHT]),
        G2Affine::generator(),
    ))
}
