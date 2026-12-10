//! Runs the DA guest ELF in the Ziren executor, checks that it commits the
//! same public values as `metis_da::verify`, and reports the cycle count.
//!
//! Without an archive it runs the Metis segment test vector (one blob), with
//! KZG proofs from `c-kzg`. With Metis's
//! `spec/testvectors/settlement-capacity/history.tar.gz` it runs that
//! archive's Batch (133 blobs, the 16 MiB maximum) with the commitments and
//! proofs Metis's Go publisher computed, or with `dense` that Batch carrying
//! pseudo-random bytes (`metis_da::dense_batch`).
//!
//! ```sh
//! guest/build.sh da
//! cargo run --release -p metis-host --bin execute-da -- \
//!     guest/da/target/mipsel-zkm-zkvm-elf/release/metis-da-program [archive [dense]]
//! ```
use alloy_primitives::{B256, Bytes};
use alloy_sol_types::SolValue;
use metis_da::{DaInput, DaPublicValues, Manifest, blob_hashes, kzg_witness, verify};
use zkm_core_executor::{Executor, Program};
use zkm_pcs::ZKMCoreOpts;

fn main() -> anyhow::Result<()> {
    let elf_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "guest/da/target/mipsel-zkm-zkvm-elf/release/metis-da-program".into());
    let elf = std::fs::read(&elf_path)?;
    let input = match std::env::args().nth(2) {
        Some(archive) => capacity_batch(std::path::Path::new(&archive))?,
        None => segment_vector()?,
    };
    // `dense` as a third argument: the same Batch carrying pseudo-random bytes.
    let input = match std::env::args().nth(3).as_deref() {
        Some("dense") => metis_da::dense_batch(&input)?,
        Some(other) => anyhow::bail!("unknown option {other}"),
        None => input,
    };
    let expected = verify(&input)?;

    let stdin = stdin(&input)?;
    let mut executor = Executor::new(Program::from(&elf)?, ZKMCoreOpts::default());
    executor.write_vecs(&stdin);
    executor.run_fast()?;

    let committed = DaPublicValues::decode(&executor.state.public_values_stream)?;
    anyhow::ensure!(
        committed == expected,
        "guest public values differ from metis_da::verify"
    );
    println!(
        "public values match; blobs: {}; cycles: {}",
        input.blobs.len() / metis_da_blob::BLOB_BYTES,
        executor.state.global_clk
    );
    // Scopes the guest marks with `cycle-tracker-report-start/end: <name>`.
    let mut scopes: Vec<_> = executor.report.cycle_tracker.iter().collect();
    scopes.sort();
    for (name, cycles) in scopes {
        println!("  {name}: {cycles}");
    }
    Ok(())
}

/// The guest's read order: two `read::<[u8; 32]>()` (settlement instance,
/// BlockID domain), then four `read_vec()`: `abi.encode(Manifest)`, the
/// ordered blob versioned hashes, the blobs, the KZG commitment and proof
/// pairs.
fn stdin(input: &DaInput) -> anyhow::Result<Vec<Vec<u8>>> {
    Ok(vec![
        bincode::serialize(&input.settlement_instance)?,
        bincode::serialize(&input.block_id_domain)?,
        input.manifest.clone(),
        input.blob_hashes.clone(),
        input.blobs.clone(),
        input.kzg.clone(),
    ])
}

/// BlockID domain of the development profile (Metis `genesis/profile.json`).
const BLOCK_ID_DOMAIN: &str = "0x4d455449535f424c4f434b5f4944000000000000000000000000000000000000";

/// The Metis segment test vector, with KZG proofs at its challenges.
fn segment_vector() -> anyhow::Result<DaInput> {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../crates/da/tests/data/manifest.json"))?;
    let hash =
        |name: &str| -> anyhow::Result<B256> { Ok(v[name].as_str().unwrap_or_default().parse()?) };
    let manifest: Manifest = serde_json::from_value(v["Manifest"].clone())?;
    let manifest = manifest.abi_encode();
    let settlement_instance = hash("Settlement")?.0;
    let blobs = include_bytes!("../../crates/da/tests/data/blob.bin").to_vec();
    let kzg = kzg_witness(&manifest, settlement_instance, &blobs)?;
    // The hashes of the commitments are the ones the vector published.
    let published: Vec<B256> = serde_json::from_value(v["BlobVersionedHashes"].clone())?;
    anyhow::ensure!(
        blob_hashes(&kzg) == published.concat(),
        "the vector's blob is not the one it published"
    );
    Ok(DaInput {
        blob_hashes: published.concat(),
        kzg,
        manifest,
        settlement_instance,
        block_id_domain: hash("BlockDomain")?.0,
        blobs,
    })
}

/// The Batch of Metis's settlement-capacity archive, with the settlement
/// instance of its recorded acceptRange, the versioned hashes it published
/// and Go's commitments and proofs.
fn capacity_batch(path: &std::path::Path) -> anyhow::Result<DaInput> {
    let archive = metis_range::archive::Archive::open(path)?;
    let inputs: serde_json::Value = serde_json::from_slice(archive.read("gloas.inputs.json")?)?;
    let accepted: serde_json::Value = serde_json::from_slice(archive.read("gloas.accepted.json")?)?;
    let manifest: Manifest = serde_json::from_value(inputs["Prepared"]["Manifest"].clone())?;
    // The recorded public values start with the network and the settlement instance.
    let values: Bytes = serde_json::from_value(accepted["publicValues"].clone())?;
    let settlement_instance: [u8; 32] = values[32..64].try_into()?;
    let published: Vec<B256> =
        serde_json::from_value(inputs["Prepared"]["BlobVersionedHashes"].clone())?;
    let mut kzg = Vec::new();
    for opening in inputs["Openings"].as_array().unwrap_or(&Vec::new()) {
        for key in ["Commitment", "Proof"] {
            let bytes: Bytes = serde_json::from_value(opening[key].clone())?;
            kzg.extend_from_slice(&bytes);
        }
    }
    Ok(DaInput {
        manifest: manifest.abi_encode(),
        blob_hashes: published.concat(),
        settlement_instance,
        block_id_domain: BLOCK_ID_DOMAIN.parse::<B256>()?.0,
        blobs: archive.read("gloas.blobs")?.to_vec(),
        kzg,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The inputs this binary gives the guest pass the native check, and the
    /// stdin holds the guest's six items in its read order.
    #[test]
    fn segment_vector_verifies_natively() {
        let input = segment_vector().unwrap();
        let public = verify(&input).unwrap();
        assert_eq!(public.blobCount, 1);
        let stdin = stdin(&input).unwrap();
        assert_eq!(stdin.len(), 6);
        assert_eq!(stdin[0], input.settlement_instance);
        assert_eq!(stdin[1], input.block_id_domain);
        assert_eq!(stdin[2], input.manifest);
        assert_eq!(stdin[3], input.blob_hashes);
        assert_eq!(stdin[3].len(), 32);
        assert_eq!(stdin[4].len(), metis_da_blob::BLOB_BYTES);
        assert_eq!(stdin[5].len(), metis_da::KZG_BYTES_PER_BLOB);
    }

    /// Metis's settlement-capacity archive, when its checkout is beside this
    /// repository: 133 blobs with the publisher's hashes and proofs.
    #[test]
    fn capacity_batch_verifies_natively() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../metis-v2/spec/testvectors/settlement-capacity/history.tar.gz");
        if !path.exists() {
            eprintln!("skipped: {} not found", path.display());
            return;
        }
        let input = capacity_batch(&path).unwrap();
        assert_eq!(input.blob_hashes.len(), 133 * 32);
        let public = verify(&input).unwrap();
        assert_eq!(public.blobCount, 133);
        assert_eq!((public.startHeight, public.endHeight), (1, 39));
    }
}
