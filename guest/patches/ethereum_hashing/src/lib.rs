//! Drop-in replacement for `ethereum_hashing` 0.8.0 (sigp/ethereum_hashing)
//! with the same public API, always using the `sha2` crate.
//!
//! Upstream requires `ring` on every architecture other than x86_64, and
//! `ring` does not build for `mipsel-zkm-zkvm-elf`. `tree_hash` (SSZ hash tree
//! roots of Metis records) is the only user; the results are identical.

use sha2::Digest;
#[cfg(feature = "zero_hash_cache")]
use std::sync::LazyLock;

pub use self::DynamicContext as Context;

/// Length of a SHA256 hash in bytes.
pub const HASH_LEN: usize = 32;

/// Returns the digest of `input`.
pub fn hash(input: &[u8]) -> Vec<u8> {
    DynamicImpl::best().hash(input)
}

/// Hash function returning a fixed-size array.
pub fn hash_fixed(input: &[u8]) -> [u8; HASH_LEN] {
    DynamicImpl::best().hash_fixed(input)
}

/// Compute the hash of two slices concatenated.
pub fn hash32_concat(h1: &[u8], h2: &[u8]) -> [u8; 32] {
    let mut ctxt = DynamicContext::new();
    ctxt.update(h1);
    ctxt.update(h2);
    ctxt.finalize()
}

/// Context trait for abstracting over implementation contexts.
pub trait Sha256Context {
    fn new() -> Self;

    fn update(&mut self, bytes: &[u8]);

    fn finalize(self) -> [u8; HASH_LEN];
}

/// Top-level hashing trait.
pub trait Sha256 {
    type Context: Sha256Context;

    fn hash(&self, input: &[u8]) -> Vec<u8>;

    fn hash_fixed(&self, input: &[u8]) -> [u8; HASH_LEN];
}

/// The only implementation: the `sha2` crate.
pub enum DynamicImpl {
    Sha2,
}

/// Always false: there is no runtime CPU feature selection.
pub fn have_sha_extensions() -> bool {
    false
}

impl DynamicImpl {
    #[inline(always)]
    pub fn best() -> Self {
        Self::Sha2
    }
}

impl Sha256 for DynamicImpl {
    type Context = DynamicContext;

    fn hash(&self, input: &[u8]) -> Vec<u8> {
        sha2::Sha256::digest(input).to_vec()
    }

    fn hash_fixed(&self, input: &[u8]) -> [u8; HASH_LEN] {
        sha2::Sha256::digest(input).into()
    }
}

/// Hashing context.
pub enum DynamicContext {
    Sha2(sha2::Sha256),
}

impl Sha256Context for DynamicContext {
    fn new() -> Self {
        Self::Sha2(sha2::Sha256::new())
    }

    fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha2(ctxt) => Digest::update(ctxt, bytes),
        }
    }

    fn finalize(self) -> [u8; HASH_LEN] {
        match self {
            Self::Sha2(ctxt) => ctxt.finalize().into(),
        }
    }
}

/// The max index that can be used with `ZERO_HASHES`.
#[cfg(feature = "zero_hash_cache")]
pub const ZERO_HASHES_MAX_INDEX: usize = 48;

/// Cached zero hashes where `ZERO_HASHES[i]` is the hash of a Merkle tree with 2^i zero leaves.
#[cfg(feature = "zero_hash_cache")]
pub static ZERO_HASHES: LazyLock<Vec<[u8; HASH_LEN]>> = LazyLock::new(|| {
    let mut hashes = vec![[0; HASH_LEN]; ZERO_HASHES_MAX_INDEX + 1];
    for i in 0..ZERO_HASHES_MAX_INDEX {
        hashes[i + 1] = hash32_concat(&hashes[i], &hashes[i]);
    }
    hashes
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_world() {
        assert_eq!(
            hash(b"hello world"),
            [
                0xb9, 0x4d, 0x27, 0xb9, 0x93, 0x4d, 0x3e, 0x08, 0xa5, 0x2e, 0x52, 0xd7, 0xda, 0x7d,
                0xab, 0xfa, 0xc4, 0x84, 0xef, 0xe3, 0x7a, 0x53, 0x80, 0xee, 0x90, 0x88, 0xf7, 0xac,
                0xe2, 0xef, 0xcd, 0xe9
            ]
        );
        assert_eq!(ZERO_HASHES[1], hash32_concat(&[0; 32], &[0; 32]));
    }
}
