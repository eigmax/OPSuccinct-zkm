//! Proving with the Ziren SDK: in this process, or on a proving network that
//! the SDK sends the program and its input to.
//!
//! DA and state proofs are compressed, so that the aggregation guest can
//! verify them recursively; the aggregation proof is Groth16 or PLONK for the
//! on-chain verifier. In mock mode every guest is only executed: proofs are
//! placeholders, and the aggregation skips the recursive checks. A proving
//! network makes compressed and Groth16 proofs, so the aggregation proof is
//! Groth16 there.
use alloy_primitives::B256;
use anyhow::{Context, Result};
use std::{
    path::Path,
    sync::Arc,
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

    /// The on-chain program key (BN254 hash), as `ProofConfig.aggregationVkey` of Metis `L1Settlement`.
    pub fn vkey_bytes32(&self) -> B256 {
        self.vk.bytes32().parse().expect("bytes32 is hex")
    }
}

pub struct Prover {
    pub client: ProverClient,
    pub backend: Backend,
    pub aggregation_mode: AggregationMode,
    /// Limit of one network proof.
    pub timeout: Option<Duration>,
    pub da: Program,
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
        elfs: [&Path; 3],
    ) -> Result<Self> {
        let client = match backend {
            Backend::Mock => ProverClient::mock(),
            Backend::Cpu => ProverClient::cpu(),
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
            let elf = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
            let (pk, vk) = client.setup(&elf);
            Ok(Program { elf, pk, vk })
        };
        Ok(Self {
            da: load(elfs[0])?,
            range: load(elfs[1])?,
            aggregation: load(elfs[2])?,
            client,
            backend,
            aggregation_mode,
            timeout: network.timeout,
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

    /// A compressed proof of the DA or state guest.
    pub fn prove_compressed(&self, program: &Program, stdin: ZKMStdin) -> Result<Proved> {
        let start = Instant::now();
        let cycles = (self.backend == Backend::Mock)
            .then(|| self.cycles(&program.elf, &stdin))
            .transpose()?;
        let mut prove = self.client.prove(&program.pk, stdin).compressed();
        if let Some(timeout) = self.timeout {
            prove = prove.timeout(timeout);
        }
        let proof = prove.run()?;
        Self::finish(proof, cycles, start)
    }

    /// The aggregation proof. `subproofs` are the stored compressed DA proofs,
    /// then the state proofs, in the order the guest verifies them.
    pub fn prove_aggregation(
        &self,
        mut stdin: ZKMStdin,
        subproofs: &[(Vec<u8>, bool)],
    ) -> Result<Proved> {
        let start = Instant::now();
        let mock = self.backend == Backend::Mock;
        if !mock {
            for (bytes, is_da) in subproofs {
                let proof: ZKMProofWithPublicValues = bincode::deserialize(bytes)?;
                let ZKMProof::Compressed(reduced) = proof.proof else {
                    anyhow::bail!("sub-proof is not compressed");
                };
                let vk = if *is_da { &self.da.vk } else { &self.range.vk };
                stdin.write_proof(*reduced, vk.vk.clone());
            }
        }
        let cycles = mock
            .then(|| self.cycles(&self.aggregation.elf, &stdin))
            .transpose()?;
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
