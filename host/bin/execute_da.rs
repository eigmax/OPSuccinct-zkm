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
use metis_da::{DaInput, DaPublicValues, Manifest, kzg_witness, verify};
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

    // The guest's read order: two `read::<[u8; 32]>()`, then two `read_vec()`.
    let stdin = vec![
        bincode::serialize(&input.settlement_instance)?,
        bincode::serialize(&input.block_id_domain)?,
        input.manifest.clone(),
        input.blobs.clone(),
        input.kzg.clone(),
    ];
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
    Ok(DaInput {
        kzg: kzg_witness(&manifest, settlement_instance, &blobs)?,
        manifest,
        settlement_instance,
        block_id_domain: hash("BlockDomain")?.0,
        blobs,
    })
}

/// The Batch of Metis's settlement-capacity archive, with the settlement
/// instance of its recorded acceptRange and Go's commitments and proofs.
fn capacity_batch(path: &std::path::Path) -> anyhow::Result<DaInput> {
    let archive = metis_range::archive::Archive::open(path)?;
    let inputs: serde_json::Value = serde_json::from_slice(archive.read("gloas.inputs.json")?)?;
    let accepted: serde_json::Value = serde_json::from_slice(archive.read("gloas.accepted.json")?)?;
    let manifest: Manifest = serde_json::from_value(inputs["Prepared"]["Manifest"].clone())?;
    // The recorded public values start with the network and the settlement instance.
    let values: Bytes = serde_json::from_value(accepted["publicValues"].clone())?;
    let settlement_instance: [u8; 32] = values[32..64].try_into()?;
    let mut kzg = Vec::new();
    for opening in inputs["Openings"].as_array().unwrap_or(&Vec::new()) {
        for key in ["Commitment", "Proof"] {
            let bytes: Bytes = serde_json::from_value(opening[key].clone())?;
            kzg.extend_from_slice(&bytes);
        }
    }
    Ok(DaInput {
        manifest: manifest.abi_encode(),
        settlement_instance,
        block_id_domain: BLOCK_ID_DOMAIN.parse::<B256>()?.0,
        blobs: archive.read("gloas.blobs")?.to_vec(),
        kzg,
    })
}
