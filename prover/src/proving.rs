//! Proving with the Ziren SDK: in this process, on a proving network that
//! the SDK sends the program and its input to, or by another process that
//! takes requests from a spool directory (see [`Spool`]).
//!
//! DA, signature and range proofs are compressed, so that the aggregation
//! guest can verify them recursively; the aggregation proof is Groth16 or PLONK for the
//! on-chain verifier. In mock mode every guest is only executed: proofs are
//! placeholders, and the aggregation skips the recursive checks. A proving
//! network makes compressed and Groth16 proofs, so the aggregation proof is
//! Groth16 there.
use alloy_primitives::B256;
use anyhow::{Context, Result};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use zkm_sdk::{
    HashableKey, NetworkProver, ProverClient, ZKMProof, ZKMProofWithPublicValues, ZKMProvingKey,
    ZKMStdin, ZKMVerifyingKey,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Backend {
    /// Execute only; placeholder proofs.
    Mock,
    /// Local CPU proving.
    Cpu,
    /// Local GPU proving (Ziren's CUDA prover server).
    Cuda,
    /// A Ziren proving network. The programs are set up locally for their
    /// keys; the proofs are requested over RPC and polled.
    Network,
    /// Another process proves: each request is a directory under the spool
    /// directory, and its proof is read back from there. For a machine whose
    /// GPUs are only given to scheduled jobs without network access.
    Spool,
}

/// How to reach the proving network of [`Backend::Network`].
#[derive(Debug, Clone, Default)]
pub struct Network {
    /// gRPC endpoint; `https://` uses TLS.
    pub endpoint: Option<String>,
    /// File holding the user token sent with every request.
    pub token_file: Option<String>,
    /// Give up on a proof after this long. None waits without limit.
    pub timeout: Option<Duration>,
}

impl Network {
    /// The settings a network backend cannot start without, and the proof
    /// system it cannot make.
    pub fn check(&self, aggregation_mode: AggregationMode) -> Result<(&str, &str)> {
        let endpoint = self
            .endpoint
            .as_deref()
            .filter(|v| !v.is_empty())
            .context("the network backend needs ENDPOINT")?;
        let token_file = self
            .token_file
            .as_deref()
            .filter(|v| !v.is_empty())
            .context("the network backend needs FLEET_TOKEN_FILE")?;
        anyhow::ensure!(
            aggregation_mode == AggregationMode::Groth16,
            "the proving network makes Groth16 proofs, not PLONK"
        );
        Ok((endpoint, token_file))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum AggregationMode {
    Groth16,
    Plonk,
}

pub struct Program {
    pub elf: Vec<u8>,
    pub pk: ZKMProvingKey,
    pub vk: ZKMVerifyingKey,
}

impl Program {
    /// The key digest guests commit (`vkey_commitment` input), eight words.
    pub fn vkey_words(&self) -> [u32; 8] {
        self.vk.hash_u32()
    }

    /// The on-chain program key (BN254 hash), as `aggregationVkey` of Metis `ZirenRangeVerifier`.
    pub fn vkey_bytes32(&self) -> B256 {
        self.vk.bytes32().parse().expect("bytes32 is hex")
    }
}

/// The program a sub-proof of an aggregation is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sub {
    Da,
    Signature,
    Range,
}

/// Paths of the four guest ELFs, as built by `guest/build.sh`.
#[derive(Debug, Clone, Copy)]
pub struct Elfs<'a> {
    pub da: &'a Path,
    pub signature: &'a Path,
    pub range: &'a Path,
    pub aggregation: &'a Path,
}

pub struct Prover {
    pub client: ProverClient,
    pub backend: Backend,
    pub aggregation_mode: AggregationMode,
    /// Limit of one network or spooled proof.
    pub timeout: Option<Duration>,
    /// Spool directory of [`Backend::Spool`].
    pub spool: Option<Spool>,
    pub da: Program,
    pub signature: Program,
    pub range: Program,
    pub aggregation: Program,
}

/// A finished proof: what the guest committed and the stored proof bytes.
pub struct Proved {
    pub public_values: Vec<u8>,
    /// bincode of the `ZKMProofWithPublicValues`.
    pub proof: Vec<u8>,
    pub cycles: Option<u64>,
    pub duration_ms: u64,
}

impl Prover {
    pub fn new(
        backend: Backend,
        aggregation_mode: AggregationMode,
        network: &Network,
        spool_dir: Option<&Path>,
        elfs: Elfs<'_>,
    ) -> Result<Self> {
        let spool = match backend {
            Backend::Spool => Some(Spool::open(
                spool_dir.context("the spool backend needs SPOOL_DIR")?,
            )?),
            _ => None,
        };
        let client = match backend {
            Backend::Mock => ProverClient::mock(),
            // Spool: this process only sets the programs up, for their keys.
            Backend::Cpu | Backend::Spool => ProverClient::cpu(),
            Backend::Cuda => ProverClient::cuda(),
            Backend::Network => {
                let (endpoint, token_file) = network.check(aggregation_mode)?;
                ProverClient {
                    prover: Box::new(NetworkProver::with_overrides(
                        Some(token_file.to_owned()),
                        Some(endpoint.to_owned()),
                    )?),
                }
            }
        };
        let load = |path: &Path| -> Result<Program> {
            let elf = std::fs::read(path).with_context(|| {
                format!(
                    "read guest ELF {} (build the guests with guest/build.sh)",
                    path.display()
                )
            })?;
            let (pk, vk) = client.setup(&elf);
            Ok(Program { elf, pk, vk })
        };
        Ok(Self {
            da: load(elfs.da)?,
            signature: load(elfs.signature)?,
            range: load(elfs.range)?,
            aggregation: load(elfs.aggregation)?,
            client,
            backend,
            aggregation_mode,
            timeout: network.timeout,
            spool,
        })
    }

    fn cycles(&self, elf: &[u8], stdin: &ZKMStdin) -> Result<u64> {
        let (_, report) = self
            .client
            .execute(elf, stdin)
            .set_skip_deferred_proof_verification(true)
            .run()?;
        Ok(report.total_instruction_count())
    }

    fn finish(
        proof: ZKMProofWithPublicValues,
        cycles: Option<u64>,
        start: Instant,
    ) -> Result<Proved> {
        Ok(Proved {
            public_values: proof.public_values.to_vec(),
            proof: bincode::serialize(&proof)?,
            cycles,
            duration_ms: start.elapsed().as_millis() as u64,
        })
    }

    /// The program of a sub-proof kind.
    pub fn program(&self, sub: Sub) -> &Program {
        match sub {
            Sub::Da => &self.da,
            Sub::Signature => &self.signature,
            Sub::Range => &self.range,
        }
    }

    /// A compressed proof of the DA, signature or range guest.
    pub fn prove_compressed(&self, program: &Program, stdin: ZKMStdin) -> Result<Proved> {
        let start = Instant::now();
        let cycles = (self.backend == Backend::Mock)
            .then(|| self.cycles(&program.elf, &stdin))
            .transpose()?;
        if let Some(spool) = &self.spool {
            let proof = spool.prove(ProofKind::Compressed, &program.elf, &stdin, self.timeout)?;
            return Self::finish(proof, cycles, start);
        }
        let mut prove = self.client.prove(&program.pk, stdin).compressed();
        if let Some(timeout) = self.timeout {
            prove = prove.timeout(timeout);
        }
        let proof = prove.run()?;
        Self::finish(proof, cycles, start)
    }

    /// The aggregation proof. `subproofs` are the stored compressed proofs in
    /// the order the guest verifies them: every DA proof, then every
    /// signature proof, then every range proof
    /// (`inputs::aggregation_parts`). They are written to the stdin in that
    /// order, each with the key of its program.
    pub fn prove_aggregation(
        &self,
        mut stdin: ZKMStdin,
        subproofs: &[(Vec<u8>, Sub)],
    ) -> Result<Proved> {
        let start = Instant::now();
        let mock = self.backend == Backend::Mock;
        if !mock {
            for (bytes, sub) in subproofs {
                let proof: ZKMProofWithPublicValues = bincode::deserialize(bytes)?;
                let ZKMProof::Compressed(reduced) = proof.proof else {
                    anyhow::bail!("sub-proof is not compressed");
                };
                stdin.write_proof(*reduced, self.program(*sub).vk.vk.clone());
            }
        }
        let cycles = mock
            .then(|| self.cycles(&self.aggregation.elf, &stdin))
            .transpose()?;
        if let Some(spool) = &self.spool {
            let kind = match self.aggregation_mode {
                AggregationMode::Groth16 => ProofKind::Groth16,
                AggregationMode::Plonk => ProofKind::Plonk,
            };
            let proof = spool.prove(kind, &self.aggregation.elf, &stdin, self.timeout)?;
            return Self::finish(proof, cycles, start);
        }
        let mut prove = self
            .client
            .prove(&self.aggregation.pk, stdin)
            .set_skip_deferred_proof_verification(mock);
        if let Some(timeout) = self.timeout {
            prove = prove.timeout(timeout);
        }
        let proof = match self.aggregation_mode {
            AggregationMode::Groth16 => prove.groth16().run()?,
            AggregationMode::Plonk => prove.plonk().run()?,
        };
        Self::finish(proof, cycles, start)
    }
}

/// The proof a spooled request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofKind {
    Compressed,
    Groth16,
    Plonk,
}

impl ProofKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Compressed => "compressed",
            Self::Groth16 => "groth16",
            Self::Plonk => "plonk",
        }
    }

    fn parse(text: &str) -> Result<Self> {
        Ok(match text.trim() {
            "compressed" => Self::Compressed,
            "groth16" => Self::Groth16,
            "plonk" => Self::Plonk,
            other => anyhow::bail!("unknown proof kind {other:?}"),
        })
    }
}

/// A directory through which another process proves.
///
/// A request is a subdirectory holding `program.elf`, `stdin.bin` (bincode of
/// the `ZKMStdin`, recursion inputs included) and `kind`, then an empty
/// `ready`, written last. The other side ([`prove_spooled`]) answers with
/// `proof.bin`, bincode of the `ZKMProofWithPublicValues`, or `error.txt`;
/// both appear by rename, so a file that exists is whole.
#[derive(Debug, Clone)]
pub struct Spool {
    dir: PathBuf,
}

const READY: &str = "ready";
const PROOF: &str = "proof.bin";
const ERROR: &str = "error.txt";
const SPOOL_POLL: Duration = Duration::from_secs(2);

impl Spool {
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    /// Write a request and wait for its answer.
    pub fn prove(
        &self,
        kind: ProofKind,
        elf: &[u8],
        stdin: &ZKMStdin,
        timeout: Option<Duration>,
    ) -> Result<ZKMProofWithPublicValues> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis();
        let request = self.dir.join(format!(
            "{}-{stamp}-{}-{}",
            kind.as_str(),
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&request)?;
        std::fs::write(request.join("program.elf"), elf)?;
        std::fs::write(request.join("stdin.bin"), bincode::serialize(stdin)?)?;
        std::fs::write(request.join("kind"), kind.as_str())?;
        std::fs::write(request.join(READY), b"")?;

        let start = Instant::now();
        loop {
            if request.join(PROOF).exists() {
                let proof = bincode::deserialize(&std::fs::read(request.join(PROOF))?)
                    .context("spooled proof")?;
                std::fs::remove_dir_all(&request)?;
                return Ok(proof);
            }
            if request.join(ERROR).exists() {
                let error = std::fs::read_to_string(request.join(ERROR))?;
                anyhow::bail!(
                    "spooled request {} failed: {}",
                    request.display(),
                    error.trim()
                );
            }
            if timeout.is_some_and(|limit| start.elapsed() > limit) {
                // Leave no request behind that a prover would still pick up.
                std::fs::remove_dir_all(&request)?;
                anyhow::bail!("spooled proof timed out");
            }
            std::thread::sleep(SPOOL_POLL);
        }
    }
}

/// The requests of a spool directory that are ready and not answered.
pub fn spooled_requests(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.join(READY).exists() && !path.join(PROOF).exists() && !path.join(ERROR).exists() {
            out.push(path);
        }
    }
    out.sort();
    Ok(out)
}

/// Answer one spooled request with `client`. A failure to prove that returns
/// is written to the request as `error.txt` and returned.
pub fn prove_spooled(client: &ProverClient, request: &Path, mock: bool) -> Result<()> {
    let prove = || -> Result<Vec<u8>> {
        let kind = ProofKind::parse(&std::fs::read_to_string(request.join("kind"))?)?;
        let elf = std::fs::read(request.join("program.elf"))?;
        let stdin: ZKMStdin = bincode::deserialize(&std::fs::read(request.join("stdin.bin"))?)?;
        let (pk, _) = client.setup(&elf);
        let prove = client
            .prove(&pk, stdin)
            .set_skip_deferred_proof_verification(mock);
        let proof = match kind {
            ProofKind::Compressed => prove.compressed().run()?,
            ProofKind::Groth16 => prove.groth16().run()?,
            ProofKind::Plonk => prove.plonk().run()?,
        };
        Ok(bincode::serialize(&proof)?)
    };
    match prove() {
        Ok(proof) => answer(request, PROOF, &proof),
        Err(e) => {
            answer(request, ERROR, format!("{e:#}").as_bytes())?;
            Err(e)
        }
    }
}

/// Answer a spooled request with an error, unless it is answered already.
/// For a prover that died without answering: the SDK panics on some
/// failures, and its Groth16 and PLONK provers abort the process.
pub fn fail_spooled(request: &Path, error: &str) -> Result<()> {
    if request.join(PROOF).exists() || request.join(ERROR).exists() {
        return Ok(());
    }
    answer(request, ERROR, error.as_bytes())
}

fn answer(request: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let tmp = request.join(format!("{name}.tmp"));
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(tmp, request.join(name))?;
    Ok(())
}

/// The proof bytes `acceptRange` passes to its verifier.
pub fn onchain_proof(stored: &[u8]) -> Result<Vec<u8>> {
    let proof: ZKMProofWithPublicValues = bincode::deserialize(stored)?;
    proof.bytes()
}

pub type SharedProver = Arc<Prover>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spool_round_trip() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("metis-spool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let spool = Spool::open(&dir)?;
        assert!(spooled_requests(&dir)?.is_empty());

        // The other side: answer the first request with a mock proof.
        let elf = include_bytes!("../../guest/aggregation/Cargo.toml").to_vec();
        let answer = std::thread::spawn({
            let dir = dir.clone();
            move || -> Result<PathBuf> {
                loop {
                    if let Some(request) = spooled_requests(&dir)?.pop() {
                        assert_eq!(std::fs::read_to_string(request.join("kind"))?, "groth16");
                        let stdin: ZKMStdin =
                            bincode::deserialize(&std::fs::read(request.join("stdin.bin"))?)?;
                        assert_eq!(stdin.buffer, vec![vec![7u8, 8, 9]]);
                        std::fs::write(request.join("error.txt.tmp"), "no prover here")?;
                        std::fs::rename(request.join("error.txt.tmp"), request.join("error.txt"))?;
                        return Ok(request);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        });
        let mut stdin = ZKMStdin::default();
        stdin.buffer.push(vec![7, 8, 9]);
        let error = spool
            .prove(ProofKind::Groth16, &elf, &stdin, None)
            .unwrap_err()
            .to_string();
        let request = answer.join().unwrap()?;
        assert!(error.contains("no prover here"), "{error}");
        assert_eq!(std::fs::read(request.join("program.elf"))?, elf);
        // An answered request is no longer offered.
        assert!(spooled_requests(&dir)?.is_empty());

        // A request nobody answers is withdrawn at the timeout.
        let error = spool
            .prove(ProofKind::Compressed, &elf, &stdin, Some(Duration::ZERO))
            .unwrap_err()
            .to_string();
        assert_eq!(error, "spooled proof timed out");
        assert_eq!(std::fs::read_dir(&dir)?.count(), 1);
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn network_settings_are_checked() {
        let full = Network {
            endpoint: Some("https://prover.example".into()),
            token_file: Some("/run/secrets/token".into()),
            timeout: None,
        };
        assert_eq!(
            full.check(AggregationMode::Groth16).unwrap(),
            ("https://prover.example", "/run/secrets/token")
        );
        assert_eq!(
            full.check(AggregationMode::Plonk).unwrap_err().to_string(),
            "the proving network makes Groth16 proofs, not PLONK"
        );
        let no_endpoint = Network {
            endpoint: Some(String::new()),
            ..full.clone()
        };
        assert_eq!(
            no_endpoint
                .check(AggregationMode::Groth16)
                .unwrap_err()
                .to_string(),
            "the network backend needs ENDPOINT"
        );
        let no_token = Network {
            token_file: None,
            ..full
        };
        assert_eq!(
            no_token
                .check(AggregationMode::Groth16)
                .unwrap_err()
                .to_string(),
            "the network backend needs FLEET_TOKEN_FILE"
        );
    }
}
