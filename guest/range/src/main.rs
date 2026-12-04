//! Metis range guest: replay consecutive heights of one Batch (see `metis_range`).
//!
//! Input (`ZKMStdin`): `write(&RangeInput)`.
//!
//! Output: `abi.encode(RangePublicValues)`.
//!
//! Not production-ready: the rollup config hash and History Facts encodings
//! are drafts, and the History Facts are not yet authenticated by aggregation.
#![no_main]
zkm_zkvm::entrypoint!(main);

use alloy_sol_types::SolValue;
use metis_range::{RangeInput, replay};

/// `alloy_primitives::keccak256` with the `native-keccak` feature calls this;
/// it runs on Ziren's keccak sponge precompile.
///
/// The precompile returns wrong digests for inputs of more than 2^18 sponge
/// words (7282 blocks, 990216 bytes or more). Those are hashed in software.
///
/// # Safety
///
/// `bytes` must be valid for `len` bytes and `output` for 32 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn native_keccak256(bytes: *const u8, len: usize, output: *mut u8) {
    const PRECOMPILE_MAX_LEN: usize = 7281 * 136 - 1;
    let input = unsafe { core::slice::from_raw_parts(bytes, len) };
    let digest: [u8; 32] = if len <= PRECOMPILE_MAX_LEN {
        zkm_zkvm::lib::keccak256::keccak256(input)
    } else {
        <sha3::Keccak256 as sha3::Digest>::digest(input).into()
    };
    unsafe { core::ptr::copy_nonoverlapping(digest.as_ptr(), output, 32) };
}

pub fn main() {
    let input = zkm_zkvm::io::read::<RangeInput>();
    let output = replay(&input).expect("range replay failed");
    zkm_zkvm::io::commit_slice(&output.public_values.abi_encode());
}
