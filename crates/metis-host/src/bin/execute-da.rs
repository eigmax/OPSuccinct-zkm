//! Runs the DA guest ELF in the Ziren executor on the Metis segment test
//! vector, checks that it commits the same public values as `metis_da::verify`,
//! and reports the cycle count.
//!
//! ```sh
//! guest/build.sh da
//! cargo run --release -p metis-host --bin execute-da -- \
//!     guest/da/target/mipsel-zkm-zkvm-elf/release/metis-da-program
//! ```
use alloy_primitives::B256;
use alloy_sol_types::SolValue;
use metis_da::{DaInput, DaPublicValues, Manifest, verify};
use zkm_core_executor::{Executor, Program};
use zkm_pcs::ZKMCoreOpts;

fn main() -> anyhow::Result<()> {
    let elf_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "guest/da/target/mipsel-zkm-zkvm-elf/release/metis-da-program".into());
    let elf = std::fs::read(&elf_path)?;

    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../../metis-da/tests/data/manifest.json"))?;
    let hash =
        |name: &str| -> anyhow::Result<B256> { Ok(v[name].as_str().unwrap_or_default().parse()?) };
    let manifest: Manifest = serde_json::from_value(v["Manifest"].clone())?;
    let input = DaInput {
        manifest: manifest.abi_encode(),
        settlement_instance: hash("Settlement")?.0,
        block_id_domain: hash("BlockDomain")?.0,
        blobs: include_bytes!("../../../metis-da/tests/data/blob.bin").to_vec(),
    };
    let expected = verify(&input)?;

    // The guest's read order: two `read::<[u8; 32]>()`, then two `read_vec()`.
    let stdin = vec![
        bincode::serialize(&input.settlement_instance)?,
        bincode::serialize(&input.block_id_domain)?,
        input.manifest.clone(),
        input.blobs.clone(),
    ];
    let mut executor = Executor::new(Program::from(&elf)?, ZKMCoreOpts::default());
    executor.write_vecs(&stdin);
    executor.run_fast()?;

    let committed = DaPublicValues::decode(&executor.state.public_values_stream)?;
    anyhow::ensure!(
        committed == expected,
        "guest public values differ from metis_da::verify"
    );
    println!("public values match; cycles: {}", executor.state.global_clk);
    // Scopes the guest marks with `cycle-tracker-report-start/end: <name>`.
    let mut scopes: Vec<_> = executor.report.cycle_tracker.iter().collect();
    scopes.sort();
    for (name, cycles) in scopes {
        println!("  {name}: {cycles}");
    }
    Ok(())
}
