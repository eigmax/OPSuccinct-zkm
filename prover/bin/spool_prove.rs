//! Answer the requests of a spool directory (`PROVER_BACKEND=spool`), each
//! with a proof made by the Ziren SDK.
//!
//! `spool-prove --backend cuda <spool directory>` proves every request that
//! is ready and exits; with `--watch` it keeps waiting for new ones.
//!
//! Each request is proven by a child process (`--request`), because a failed
//! proof can take the process down: the SDK panics on some failures and its
//! Groth16 and PLONK provers abort. The parent then answers the request with
//! the child's exit status, so the service does not wait for it forever.
use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use metis_prover::proving::{Backend, fail_spooled, prove_spooled, spooled_requests};
use std::{
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use zkm_sdk::ProverClient;

#[derive(Parser)]
struct Args {
    /// mock, cpu or cuda.
    #[arg(long, env = "PROVER_BACKEND", value_enum, default_value = "cpu")]
    backend: Backend,
    /// Keep waiting for requests instead of exiting when none is ready.
    #[arg(long)]
    watch: bool,
    /// Prove this one request in this process.
    #[arg(long, hide = true)]
    request: Option<PathBuf>,
    spool: PathBuf,
}

fn prove_here(backend: Backend, request: &Path) -> Result<()> {
    let client = match backend {
        Backend::Mock => ProverClient::mock(),
        Backend::Cpu => ProverClient::cpu(),
        Backend::Cuda => ProverClient::cuda(),
        Backend::Network | Backend::Spool => unreachable!("checked in main"),
    };
    prove_spooled(&client, request, backend == Backend::Mock)
}

/// Prove `request` in a child, and answer for a child that did not.
fn prove_in_child(backend: Backend, spool: &Path, request: &Path) -> Result<bool> {
    let name = backend.to_possible_value().expect("no skipped variant");
    let status = Command::new(std::env::current_exe()?)
        .args(["--backend", name.get_name(), "--request"])
        .arg(request)
        .arg(spool)
        .status()
        .context("start the proving process")?;
    if !status.success() {
        fail_spooled(request, &format!("the proving process ended with {status}"))?;
    }
    Ok(status.success())
}

fn main() -> Result<()> {
    zkm_sdk::utils::setup_logger();
    let args = Args::parse();
    anyhow::ensure!(
        !matches!(args.backend, Backend::Network | Backend::Spool),
        "spool-prove proves in its own processes: mock, cpu or cuda"
    );
    if let Some(request) = &args.request {
        return prove_here(args.backend, request);
    }
    let mut failed = 0;
    loop {
        let requests = spooled_requests(&args.spool)?;
        for request in &requests {
            println!("proving {}", request.display());
            let start = std::time::Instant::now();
            if prove_in_child(args.backend, &args.spool, request)? {
                println!("proved {} in {:?}", request.display(), start.elapsed());
            } else {
                failed += 1;
                println!("failed {}", request.display());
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
