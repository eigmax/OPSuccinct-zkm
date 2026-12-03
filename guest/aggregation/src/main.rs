//! Metis aggregation guest: one proof per settlement (see `metis_aggregation`).
//!
//! Input (`ZKMStdin`): `write(&AggregationInput)`, then one `write_proof` per
//! sub-proof in the order the guest verifies them: every DA proof, then every
//! range proof.
//!
//! Output: `abi.encode(SettlementPublicValues)`.
//!
//! Not production-ready: the History Facts are not yet authenticated under the
//! checkpoint (`metis_aggregation::authenticate_history`).
#![no_main]
zkm_zkvm::entrypoint!(main);

use metis_aggregation::{AggregationInput, aggregate};
use sha2::{Digest, Sha256};

/// `alloy_primitives::keccak256` with the `native-keccak` feature calls this;
/// it runs on Ziren's keccak sponge precompile.
///
/// # Safety
///
/// `bytes` must be valid for `len` bytes and `output` for 32 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn native_keccak256(bytes: *const u8, len: usize, output: *mut u8) {
    let input = unsafe { core::slice::from_raw_parts(bytes, len) };
    let digest = zkm_zkvm::lib::keccak256::keccak256(input);
    unsafe { core::ptr::copy_nonoverlapping(digest.as_ptr(), output, 32) };
}

pub fn main() {
    let input = zkm_zkvm::io::read::<AggregationInput>();
    // A sub-proof's public values digest is the sha256 of the bytes it committed.
    let public = aggregate(&input, |vkey, public_values| {
        zkm_zkvm::lib::verify::verify_zkm_proof(vkey, &Sha256::digest(public_values).into());
    })
    .expect("aggregation failed");
    zkm_zkvm::io::commit_slice(&public.encode());
}
