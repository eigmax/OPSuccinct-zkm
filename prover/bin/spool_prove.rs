//! Answer the requests of a spool directory (`PROVER_BACKEND=spool`), each
//! with a proof made by the Ziren SDK in this process.
//!
//! `spool-prove --backend cuda <spool directory>` proves every request that
//! is ready and exits; with `--watch` it keeps waiting for new ones.
use anyhow::Result;
use clap::Parser;
use metis_prover::proving::{Backend, prove_spooled, spooled_requests};
use std::{path::PathBuf, time::Duration};
use zkm_sdk::ProverClient;

#[derive(Parser)]
struct Args {
    /// mock, cpu or cuda.
    #[arg(long, env = "PROVER_BACKEND", value_enum, default_value = "cpu")]
    backend: Backend,
    /// Keep waiting for requests instead of exiting when none is ready.
    #[arg(long)]
    watch: bool,
    spool: PathBuf,
}

fn main() -> Result<()> {
    zkm_sdk::utils::setup_logger();
    let args = Args::parse();
    let client = match args.backend {
        Backend::Mock => ProverClient::mock(),
        Backend::Cpu => ProverClient::cpu(),
        Backend::Cuda => ProverClient::cuda(),
        Backend::Network | Backend::Spool => {
            anyhow::bail!("spool-prove proves in this process: mock, cpu or cuda")
        }
    };
    let mut failed = 0;
    loop {
        let requests = spooled_requests(&args.spool)?;
        for request in &requests {
            println!("proving {}", request.display());
            let start = std::time::Instant::now();
            match prove_spooled(&client, request, args.backend == Backend::Mock) {
                Ok(()) => println!("proved {} in {:?}", request.display(), start.elapsed()),
                Err(e) => {
                    failed += 1;
                    println!("failed {}: {e:#}", request.display());
                }
            }
        }
        if !args.watch && requests.is_empty() {
            break;
        }
        if requests.is_empty() {
            std::thread::sleep(Duration::from_secs(2));
        }
    }
    anyhow::ensure!(failed == 0, "{failed} requests failed");
    Ok(())
}
