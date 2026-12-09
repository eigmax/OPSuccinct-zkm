//! `spool-prove` against a spool directory, with the mock backend.
use metis_prover::proving::{ProofKind, Spool, spooled_requests};
use std::{path::PathBuf, process::Command, time::Duration};
use zkm_sdk::ZKMStdin;

fn spool(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("metis-spool-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// A program the SDK cannot load makes it panic. The prover must still
/// answer, or the service would wait for the request forever.
#[test]
#[ignore = "sets the SDK's prover up: run with --release"]
fn a_prover_that_dies_answers_with_an_error() {
    let dir = spool("dies");
    let service = std::thread::spawn({
        let dir = dir.clone();
        move || {
            Spool::open(&dir)
                .unwrap()
                .prove(
                    ProofKind::Compressed,
                    b"not an ELF",
                    &ZKMStdin::default(),
                    Some(Duration::from_secs(300)),
                )
                .unwrap_err()
                .to_string()
        }
    });
    while !dir.exists() || spooled_requests(&dir).unwrap().is_empty() {
        std::thread::sleep(Duration::from_millis(20));
    }
    let status = Command::new(env!("CARGO_BIN_EXE_spool-prove"))
        .args(["--backend", "mock"])
        .arg(&dir)
        .status()
        .unwrap();
    assert!(!status.success());
    let error = service.join().unwrap();
    assert!(error.contains("the proving process ended with"), "{error}");
    // The failed request is not offered again.
    assert!(spooled_requests(&dir).unwrap().is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}
