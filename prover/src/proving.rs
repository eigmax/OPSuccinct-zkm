//! Proving with the Ziren SDK, in this process.
//!
//! DA and state proofs are compressed, so that the aggregation guest can
//! verify them recursively; the aggregation proof is Groth16 or PLONK for the
//! on-chain verifier. In mock mode every guest is only executed: proofs are
//! placeholders, and the aggregation skips the recursive checks.
use alloy_primitives::B256;
use anyhow::{Context, Result};
use std::{path::Path, sync::Arc, time::Instant};
use zkm_sdk::{
    HashableKey, ProverClient, ZKMProof, ZKMProofWithPublicValues, ZKMProvingKey, ZKMStdin,
    ZKMVerifyingKey,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Backend {
    /// Execute only; placeholder proofs.
    Mock,
    /// Local CPU proving.
    Cpu,
    /// Local GPU proving (Ziren's CUDA prover server).
    Cuda,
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
        elfs: [&Path; 3],
    ) -> Result<Self> {
        let client = match backend {
            Backend::Mock => ProverClient::mock(),
            Backend::Cpu => ProverClient::cpu(),
            Backend::Cuda => ProverClient::cuda(),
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
        let proof = self.client.prove(&program.pk, stdin).compressed().run()?;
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
        let prove = self
            .client
            .prove(&self.aggregation.pk, stdin)
            .set_skip_deferred_proof_verification(mock);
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
