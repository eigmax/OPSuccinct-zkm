//! BLS12-381 scalar field elements for the blob evaluation.
//!
//! In the Ziren zkVM, multiplication is the `uint256_mulmod` precompile;
//! natively it is ark-ff. Both return the canonical residue, so the guest and
//! native results are identical.

use ark_ff::{BigInt, Field, PrimeField};
use core::ops::{Add, Mul, Sub};

/// The scalar field modulus r as little-endian 32-bit words:
/// `0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001`.
pub const MODULUS: [u32; 8] = [
    0x0000_0001,
    0xffff_ffff,
    0xfffe_5bfe,
    0x53bd_a402,
    0x09a1_d805,
    0x3339_d808,
    0x299d_7d48,
    0x73ed_a753,
];

/// r - 2, the inversion exponent.
const MODULUS_MINUS_TWO: [u32; 8] = {
    let mut words = MODULUS;
    // r ends in ...00000001, so r - 2 borrows from the second word only.
    words[0] = 0xffff_ffff;
    words[1] = 0xffff_fffe;
    words
};

/// A field element: canonical (less than r), little-endian 32-bit words.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C, align(4))]
pub struct Fr(pub [u32; 8]);

impl Fr {
    pub const ZERO: Self = Self([0; 8]);
    pub const ONE: Self = Self([1, 0, 0, 0, 0, 0, 0, 0]);

    /// A blob field element whose high byte is zero, so it is below r.
    pub fn from_element(bytes: &[u8; 32]) -> Self {
        debug_assert_eq!(bytes[0], 0);
        Self::from_be_bytes_unchecked(bytes)
    }

    fn from_be_bytes_unchecked(bytes: &[u8; 32]) -> Self {
        let mut words = [0; 8];
        for (i, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
            words[7 - i] = u32::from_be_bytes(*chunk);
        }
        Self(words)
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut bytes = [0; 32];
        for (i, chunk) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            *chunk = self.0[7 - i].to_be_bytes();
        }
        bytes
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0; 8]
    }

    pub fn from_ark(value: ark_bls12_381::Fr) -> Self {
        let limbs = value.into_bigint().0;
        let mut words = [0; 8];
        for (i, limb) in limbs.iter().enumerate() {
            words[2 * i] = *limb as u32;
            words[2 * i + 1] = (*limb >> 32) as u32;
        }
        Self(words)
    }

    pub fn to_ark(self) -> ark_bls12_381::Fr {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            *limb = self.0[2 * i] as u64 | (self.0[2 * i + 1] as u64) << 32;
        }
        ark_bls12_381::Fr::from_bigint(BigInt(limbs)).expect("canonical field element")
    }

    fn add_mod(self, other: Self) -> Self {
        // Both are below r < 2^255, so the sum fits in 256 bits.
        let (sum, _) = add_words(&self.0, &other.0);
        if geq(&sum, &MODULUS) {
            Self(sub_words(&sum, &MODULUS).0)
        } else {
            Self(sum)
        }
    }

    fn sub_mod(self, other: Self) -> Self {
        let (difference, borrow) = sub_words(&self.0, &other.0);
        if borrow {
            Self(add_words(&difference, &MODULUS).0)
        } else {
            Self(difference)
        }
    }

    #[cfg(target_os = "zkvm")]
    fn mul_mod(self, other: Self) -> Self {
        /// `y` followed by the modulus, as the precompile reads them.
        #[repr(C, align(4))]
        struct Operand([u32; 16]);
        unsafe extern "C" {
            // Provided by `zkm-zkvm`, linked into the guest.
            fn syscall_uint256_mulmod(x: *mut [u32; 8], y: *const [u32; 8]);
        }
        let mut x = self.0;
        let mut operand = Operand([0; 16]);
        operand.0[..8].copy_from_slice(&other.0);
        operand.0[8..].copy_from_slice(&MODULUS);
        // SAFETY: both pointers are four-byte aligned and the operand holds y then the modulus.
        unsafe { syscall_uint256_mulmod(&mut x, operand.0.as_ptr().cast()) };
        Self(x)
    }

    #[cfg(not(target_os = "zkvm"))]
    fn mul_mod(self, other: Self) -> Self {
        Self::from_ark(self.to_ark() * other.to_ark())
    }

    pub fn square(self) -> Self {
        self.mul(self)
    }

    /// `self^(r-2)`; zero maps to zero.
    pub fn inverse(self) -> Self {
        let mut result = Self::ONE;
        for word in MODULUS_MINUS_TWO.iter().rev() {
            for bit in (0..32).rev() {
                result = result.square();
                if word >> bit & 1 == 1 {
                    result = result.mul(self);
                }
            }
        }
        result
    }
}

impl Add for Fr {
    type Output = Self;
    fn add(self, other: Self) -> Self {
        self.add_mod(other)
    }
}

impl Sub for Fr {
    type Output = Self;
    fn sub(self, other: Self) -> Self {
        self.sub_mod(other)
    }
}

/// In the zkVM, one `uint256_mulmod` precompile call.
impl Mul for Fr {
    type Output = Self;
    fn mul(self, other: Self) -> Self {
        self.mul_mod(other)
    }
}

fn add_words(a: &[u32; 8], b: &[u32; 8]) -> ([u32; 8], bool) {
    let mut out = [0; 8];
    let mut carry = false;
    for i in 0..8 {
        let (s, c1) = a[i].overflowing_add(b[i]);
        let (s, c2) = s.overflowing_add(carry as u32);
        out[i] = s;
        carry = c1 || c2;
    }
    (out, carry)
}

fn sub_words(a: &[u32; 8], b: &[u32; 8]) -> ([u32; 8], bool) {
    let mut out = [0; 8];
    let mut borrow = false;
    for i in 0..8 {
        let (d, b1) = a[i].overflowing_sub(b[i]);
        let (d, b2) = d.overflowing_sub(borrow as u32);
        out[i] = d;
        borrow = b1 || b2;
    }
    (out, borrow)
}

fn geq(a: &[u32; 8], b: &[u32; 8]) -> bool {
    for i in (0..8).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

/// Roots of unity of the 4096-element evaluation domain in Ethereum's
/// bit-reversed order, `roots[brp(i)] = ω^i`, and 1/4096. Computed once per Batch.
pub struct Domain {
    pub roots: Vec<Fr>,
    pub inverse_size: Fr,
}

pub const DOMAIN_SIZE: usize = 4096;

impl Domain {
    pub fn new() -> Self {
        let omega = Fr::from_ark(
            <ark_bls12_381::Fr as ark_ff::FftField>::get_root_of_unity(DOMAIN_SIZE as u64)
                .expect("4096th root of unity"),
        );
        let mut roots = vec![Fr::ZERO; DOMAIN_SIZE];
        let mut root = Fr::ONE;
        for i in 0..DOMAIN_SIZE {
            roots[i.reverse_bits() >> (usize::BITS - DOMAIN_SIZE.ilog2())] = root;
            root = root.mul(omega);
        }
        let inverse_size = Fr::from_ark(
            ark_bls12_381::Fr::from(DOMAIN_SIZE as u64)
                .inverse()
                .expect("nonzero"),
        );
        Self {
            roots,
            inverse_size,
        }
    }

    /// The polynomial with evaluations `values` on the domain, at `point`
    /// (barycentric formula, as Metis `metis-da-blob` computes it).
    pub fn evaluate(&self, values: &[Fr], point: Fr) -> Fr {
        assert_eq!(values.len(), DOMAIN_SIZE);
        if let Some(i) = self.roots.iter().position(|r| *r == point) {
            return values[i];
        }
        // Batch inversion of (point - root_i).
        let mut denominators: Vec<Fr> = self.roots.iter().map(|r| point.sub(*r)).collect();
        let mut prefix = Vec::with_capacity(DOMAIN_SIZE);
        let mut product = Fr::ONE;
        for d in &denominators {
            prefix.push(product);
            product = product.mul(*d);
        }
        let mut inverse = product.inverse();
        for i in (0..DOMAIN_SIZE).rev() {
            let next = inverse.mul(denominators[i]);
            denominators[i] = inverse.mul(prefix[i]);
            inverse = next;
        }
        let mut sum = Fr::ZERO;
        for ((value, root), inverse) in values.iter().zip(&self.roots).zip(&denominators) {
            if !value.is_zero() {
                sum = sum.add(value.mul(*root).mul(*inverse));
            }
        }
        let mut power = point;
        for _ in 0..DOMAIN_SIZE.ilog2() {
            power = power.square();
        }
        sum.mul(power.sub(Fr::ONE)).mul(self.inverse_size)
    }
}

impl Default for Domain {
    fn default() -> Self {
        Self::new()
    }
}
