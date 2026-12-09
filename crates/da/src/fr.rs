//! BLS12-381 scalar field elements for the blob evaluation.
//!
//! In the Ziren zkVM, multiplication is the `uint256_mulmod` precompile;
//! natively it is ark-ff. Both return the canonical residue, so the guest and
//! native results are identical. The evaluation also adds with a precompile
//! (`add_assign`).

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

    /// A value below r from its little-endian bytes.
    pub fn from_le_bytes(bytes: &[u8; 32]) -> Self {
        let mut words = [0; 8];
        for (word, chunk) in words.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*chunk);
        }
        Self(words)
    }

    /// A 512-bit big-endian value modulo r: `high·2^256 + low`, each half and
    /// 2^256 reduced by a multiplication.
    pub fn from_be_bytes_wide(bytes: &[u8; 64]) -> Self {
        let [high, low] = bytes.as_chunks::<32>().0 else {
            unreachable!("64 bytes are two halves")
        };
        // 2^256 mod r, as 2^255 times two.
        let mut shift = [0; 8];
        shift[7] = 1 << 31;
        mul_assign(&mut shift, &Operand::new(Self([2, 0, 0, 0, 0, 0, 0, 0])));
        let mut high = Self::from_be_bytes_unchecked(high);
        mul_assign(&mut high.0, &Operand::new(Self(shift)));
        let mut low = Self::from_be_bytes_unchecked(low);
        mul_assign(&mut low.0, &Operand::new(Self::ONE));
        high.add_mod(low)
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut bytes = [0; 32];
        for (i, chunk) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            *chunk = self.0[7 - i].to_be_bytes();
        }
        bytes
    }

    pub fn is_zero(&self) -> bool {
        self.0.iter().fold(0, |any, word| any | word) == 0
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

    fn mul_mod(mut self, other: Self) -> Self {
        mul_assign(&mut self.0, &Operand::new(other));
        self
    }

    pub fn square(self) -> Self {
        self.mul(self)
    }

    /// `self^(r-2)`; zero maps to zero.
    pub fn inverse(self) -> Self {
        let base = Operand::new(self);
        let mut result = Self::ONE.0;
        let mut square = Operand::new(Self::ZERO);
        for word in MODULUS_MINUS_TWO.iter().rev() {
            for bit in (0..32).rev() {
                *square.value_mut() = result;
                mul_assign(&mut result, &square);
                if word >> bit & 1 == 1 {
                    mul_assign(&mut result, &base);
                }
            }
        }
        Self(result)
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

/// The right operand of a multiplication: a value followed by the modulus, as
/// the `uint256_mulmod` precompile reads it.
#[repr(C, align(4))]
struct Operand([u32; 16]);

impl Operand {
    fn new(value: Fr) -> Self {
        let mut words = [0; 16];
        words[..8].copy_from_slice(&value.0);
        words[8..].copy_from_slice(&MODULUS);
        Self(words)
    }

    fn value(&self) -> &[u32; 8] {
        self.0.first_chunk().expect("sixteen words")
    }

    fn value_mut(&mut self) -> &mut [u32; 8] {
        self.0.first_chunk_mut().expect("sixteen words")
    }
}

/// A 256-bit value in the twelve words the BLS12-381 base field precompiles
/// read; the top four stay zero.
#[repr(C, align(4))]
struct Wide([u32; 12]);

impl Wide {
    fn value_mut(&mut self) -> &mut [u32; 8] {
        self.0.first_chunk_mut().expect("twelve words")
    }
}

#[cfg(target_os = "zkvm")]
unsafe extern "C" {
    // Provided by `zkm-zkvm`, linked into the guest.
    fn syscall_uint256_mulmod(x: *mut [u32; 8], y: *const [u32; 8]);
    fn syscall_bls12381_fp_addmod(x: *mut u32, y: *const u32);
}

/// `x = x * y mod r`, canonical. The precompile's quotient has 256 bits, so
/// one of `x` and `y` must be below r; the other may be any 256-bit value.
#[cfg(target_os = "zkvm")]
#[inline(always)]
fn mul_assign(x: &mut [u32; 8], y: &Operand) {
    // SAFETY: both pointers are four-byte aligned and `y` holds the value then the modulus.
    unsafe { syscall_uint256_mulmod(x, y.0.as_ptr().cast()) };
}

#[cfg(not(target_os = "zkvm"))]
fn mul_assign(x: &mut [u32; 8], y: &Operand) {
    *x = Fr::from_ark(reduce(x) * reduce(y.value())).0;
}

/// `x = x + y` for `x` and `y` below r. This is the addition precompile of
/// the BLS12-381 base field, one call instead of a carry chain: the sum is
/// below 2r, so it fits 256 bits and, being below the 381-bit base field
/// modulus, is not reduced.
#[cfg(target_os = "zkvm")]
#[inline(always)]
fn add_assign(x: &mut Wide, y: &Wide) {
    // SAFETY: both pointers are four-byte aligned and valid for twelve words.
    unsafe { syscall_bls12381_fp_addmod(x.0.as_mut_ptr(), y.0.as_ptr()) };
}

#[cfg(not(target_os = "zkvm"))]
fn add_assign(x: &mut Wide, y: &Wide) {
    let mut carry = false;
    for (a, b) in x.0.iter_mut().zip(&y.0) {
        let (s, c1) = a.overflowing_add(*b);
        let (s, c2) = s.overflowing_add(carry as u32);
        *a = s;
        carry = c1 || c2;
    }
}

/// `x = x - 1 mod r` for a canonical `x`.
#[inline(always)]
fn decrement(x: &mut [u32; 8]) {
    if x[0] != 0 {
        x[0] -= 1;
    } else if *x == [0; 8] {
        *x = MODULUS;
        x[0] -= 1;
    } else {
        *x = sub_words(x, &Fr::ONE.0).0;
    }
}

#[cfg(not(target_os = "zkvm"))]
fn reduce(words: &[u32; 8]) -> ark_bls12_381::Fr {
    let mut bytes = [0; 32];
    for (chunk, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *chunk = word.to_le_bytes();
    }
    ark_bls12_381::Fr::from_le_bytes_mod_order(&bytes)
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

/// The 4096-element evaluation domain in Ethereum's bit-reversed order:
/// `roots[brp(i)] = ω^i`, their inverses in the same order, and 1/4096.
/// Computed once per Batch.
pub struct Domain {
    pub roots: Vec<Fr>,
    pub inverse_roots: Vec<Fr>,
    pub inverse_size: Fr,
}

pub const DOMAIN_SIZE: usize = 4096;

impl Domain {
    pub fn new() -> Self {
        let omega = Fr::from_ark(
            <ark_bls12_381::Fr as ark_ff::FftField>::get_root_of_unity(DOMAIN_SIZE as u64)
                .expect("4096th root of unity"),
        );
        let reverse = |i: usize| i.reverse_bits() >> (usize::BITS - DOMAIN_SIZE.ilog2());
        let mut roots = vec![Fr::ZERO; DOMAIN_SIZE];
        let mut root = Fr::ONE;
        for i in 0..DOMAIN_SIZE {
            roots[reverse(i)] = root;
            root = root.mul(omega);
        }
        // 1/ω^i = ω^(4096-i).
        let inverse_roots = (0..DOMAIN_SIZE)
            .map(|i| roots[reverse((DOMAIN_SIZE - reverse(i)) % DOMAIN_SIZE)])
            .collect();
        let inverse_size = Fr::from_ark(
            ark_bls12_381::Fr::from(DOMAIN_SIZE as u64)
                .inverse()
                .expect("nonzero"),
        );
        Self {
            roots,
            inverse_roots,
            inverse_size,
        }
    }

    /// The polynomial with evaluations `values` on the domain, at `point`: the
    /// barycentric formula Metis `metis-da-blob` computes,
    /// `(z^4096 - 1)/4096 · Σ v_i·ω_i/(z - ω_i)`.
    ///
    /// Each term is `v_i/e_i` with `e_i = z/ω_i - 1`. The terms are summed as
    /// one fraction N/D, `N ← N·e_i + v_i·D`, `D ← D·e_i`, and divided once.
    /// A zero value adds nothing and is skipped. Per value that is four
    /// multiplications and one addition, all precompile calls in the zkVM.
    pub fn evaluate(&self, values: &[Fr], point: Fr) -> Fr {
        assert_eq!(values.len(), DOMAIN_SIZE);
        self.evaluate_with(point, |i, value| {
            *value = values[i].0;
            !values[i].is_zero()
        })
    }

    /// [`Self::evaluate`] of a blob's field elements, each big-endian with a
    /// zero high byte.
    pub fn evaluate_elements(&self, elements: &[[u8; 32]], point: Fr) -> Fr {
        assert_eq!(elements.len(), DOMAIN_SIZE);
        self.evaluate_with(point, |i, value| {
            // The words as stored, tested for zero before their bytes are swapped.
            let mut words = [0; 8];
            for (word, chunk) in words.iter_mut().zip(elements[i].as_chunks::<4>().0) {
                *word = u32::from_ne_bytes(*chunk);
            }
            if words.iter().fold(0, |any, word| any | word) == 0 {
                return false;
            }
            for (out, word) in value.iter_mut().rev().zip(words) {
                *out = u32::from_be(word);
            }
            true
        })
    }

    /// [`Self::evaluate`], with `load` writing the value at an index unless it
    /// is zero, and returning whether it is not.
    fn evaluate_with(&self, point: Fr, load: impl Fn(usize, &mut [u32; 8]) -> bool) -> Fr {
        let mut power = point;
        for _ in 0..DOMAIN_SIZE.ilog2() {
            power = power.square();
        }
        // z^4096 is one exactly at the roots, where the formula divides by zero.
        if power == Fr::ONE {
            let i = self.roots.iter().position(|r| *r == point);
            let mut value = Fr::ZERO;
            load(i.expect("a 4096th root of unity"), &mut value.0);
            return value;
        }
        let point = Operand::new(point);
        let mut e = Operand::new(Fr::ZERO);
        let mut denominator = Operand::new(Fr::ONE);
        // The numerator stays below 2r: a product and one added product.
        let mut numerator = Wide([0; 12]);
        let mut term = Wide([0; 12]);
        for (i, inverse_root) in self.inverse_roots.iter().enumerate() {
            if !load(i, term.value_mut()) {
                continue;
            }
            *e.value_mut() = inverse_root.0;
            mul_assign(e.value_mut(), &point);
            decrement(e.value_mut());
            mul_assign(term.value_mut(), &denominator);
            mul_assign(numerator.value_mut(), &e);
            add_assign(&mut numerator, &term);
            mul_assign(denominator.value_mut(), &e);
        }
        // No e_i is zero, so the denominator has an inverse.
        let inverse = Operand::new(Fr(*denominator.value()).inverse());
        mul_assign(numerator.value_mut(), &inverse);
        Fr(*numerator.value_mut())
            .mul(power.sub(Fr::ONE))
            .mul(self.inverse_size)
    }
}

impl Default for Domain {
    fn default() -> Self {
        Self::new()
    }
}
