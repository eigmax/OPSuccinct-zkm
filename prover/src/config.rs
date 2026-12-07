use crate::proving::{AggregationMode, Backend};
use alloy::eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256};
use clap::Parser;
use std::path::PathBuf;

/// Prover service settings, from the environment (or a `.env` file) or flags.
#[derive(Parser, Debug, Clone)]
#[command(version, about)]
pub struct Config {
    /// Postgres connection string.
    #[arg(long, env = "DATABASE_URL")]
    pub database_url: String,

    /// L1 execution JSON-RPC.
    #[arg(long, env = "L1_RPC")]
    pub l1_rpc: String,
    /// L1 beacon REST API, for blobs.
    #[arg(long, env = "L1_BEACON_RPC")]
    pub l1_beacon_rpc: String,
    /// Metis node JSON-RPC serving `metis_getReplayInput`.
    #[arg(long, env = "METIS_RPC")]
    pub metis_rpc: String,

    /// L1Settlement (proxy) address.
    #[arg(long, env = "SETTLEMENT_ADDRESS")]
    pub settlement_address: Address,
    /// First L1 block to scan (the settlement deployment block).
    #[arg(long, env = "L1_START_BLOCK", default_value_t = 0)]
    pub l1_start_block: u64,
    /// Scan L1 up to this block tag: latest, safe or finalized.
    #[arg(long, env = "L1_BLOCK_TAG", default_value = "safe")]
    pub l1_block_tag: BlockNumberOrTag,

    /// Private key of an authorized prover (`acceptRange` sender).
    #[arg(long, env = "PROVER_PRIVATE_KEY", hide_env_values = true)]
    pub prover_private_key: String,
    /// Mock mode only: the key that may `pin` proofs on Metis's
    /// `DevelopmentProofFixtures` verifier (its deployer).
    #[arg(long, env = "PIN_PRIVATE_KEY", hide_env_values = true)]
    pub pin_private_key: Option<String>,

    /// Proving backend.
    #[arg(long, env = "PROVER_BACKEND", value_enum, default_value = "mock")]
    pub backend: Backend,
    /// Proof system of the aggregation proof.
    #[arg(
        long,
        env = "AGGREGATION_PROOF_MODE",
        value_enum,
        default_value = "groth16"
    )]
    pub aggregation_mode: AggregationMode,
    /// Guest ELFs, as built by `guest/build.sh`.
    #[arg(
        long,
        env = "DA_ELF",
        default_value = "guest/da/target/mipsel-zkm-zkvm-elf/release/metis-da-program"
    )]
    pub da_elf: PathBuf,
    #[arg(
        long,
        env = "RANGE_ELF",
        default_value = "guest/range/target/mipsel-zkm-zkvm-elf/release/metis-range-program"
    )]
    pub range_elf: PathBuf,
    #[arg(
        long,
        env = "AGGREGATION_ELF",
        default_value = "guest/aggregation/target/mipsel-zkm-zkvm-elf/release/metis-aggregation-program"
    )]
    pub aggregation_elf: PathBuf,

    /// Heights per state proof; a Batch is split into proofs of at most this many.
    #[arg(long, env = "STATE_PROOF_HEIGHTS", default_value_t = 10)]
    pub state_proof_heights: u64,
    /// Settle once this many contiguous Batches are proven.
    #[arg(long, env = "MIN_SETTLEMENT_BATCHES", default_value_t = 1)]
    pub min_settlement_batches: usize,
    /// Most Batches per settlement. The contract sets no cap: this keeps the
    /// settlement transaction within L1's gas and size limits.
    #[arg(long, env = "MAX_SETTLEMENT_BATCHES", default_value_t = 16)]
    pub max_settlement_batches: usize,
    /// Settle fewer than `MIN_SETTLEMENT_BATCHES` when the oldest unsettled
    /// Batch has waited this long (seconds) since its proofs were complete.
    #[arg(long, env = "MAX_SETTLEMENT_DELAY", default_value_t = 600)]
    pub max_settlement_delay: u64,
    /// Proofs generated at once.
    #[arg(long, env = "MAX_CONCURRENT_PROOFS", default_value_t = 1)]
    pub max_concurrent_proofs: usize,
    /// Attempts per request before the service stops retrying it.
    #[arg(long, env = "MAX_ATTEMPTS", default_value_t = 3)]
    pub max_attempts: i64,
    /// Seconds between loop iterations.
    #[arg(long, env = "LOOP_INTERVAL", default_value_t = 30)]
    pub loop_interval: u64,

    /// Execution height of Metis Genesis (part of the rollup configuration).
    #[arg(long, env = "EXECUTION_GENESIS", default_value_t = 0)]
    pub execution_genesis: u64,
    /// History checkpoint to name in settlements. Default: the latest
    /// registered one. The aggregation guest does not yet authenticate
    /// History Facts under it (see `crates/aggregation`).
    #[arg(long, env = "HISTORY_CHECKPOINT_ID")]
    pub history_checkpoint_id: Option<B256>,
}
