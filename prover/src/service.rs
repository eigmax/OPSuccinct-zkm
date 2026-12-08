//! The main loop: Postgres holds every
//! request, and each iteration derives from L1 what is still missing.
//!
//! 1. Index new L1 events (Batches, publications, checkpoints).
//! 2. Read the Accepted cursor; cancel requests it has settled.
//! 3. Plan the frontier: contiguous registered Batches from the cursor whose
//!    blobs are fully published, at most the settlement cap.
//! 4. Ask for a DA proof per frontier Batch and state proofs over its heights.
//! 5. When enough leading Batches are proven, ask for an aggregation proof.
//! 6. Start queued requests while proving slots are free.
//! 7. Submit a finished aggregation with `acceptRange`.
use crate::{
    blobs::Beacon,
    config::Config,
    contracts::{IDevelopmentProofFixtures, IL1Settlement, StateAnchor, settlement_claim},
    db::{Batch, Commitments, Db, Request, RequestMode, RequestStatus, RequestType},
    inputs::{self, BatchInfo, Settlement},
    l1::{Indexer, cover},
    metis_rpc::{MetisRpc, ReplayConfig},
    proving::{Backend, Prover, onchain_proof},
};
use alloy::{
    network::EthereumWallet,
    providers::{DynProvider, Provider, ProviderBuilder},
    signers::local::PrivateKeySigner,
};
use alloy_primitives::{Address, B256, Bytes, keccak256};
use alloy_sol_types::SolValue;
use anyhow::{Context, Result, bail, ensure};
use metis_aggregation::{AggregationInput, aggregate};
use metis_range::{RollupConfig, Schedule};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use zkm_sdk::ZKMStdin;

/// `METIS_BLOCK_ID`, right-padded: the BlockID domain Metis derives BlockIDs
/// under (`genesis/profile.json` `BlockIDDomain`, `normal::Header::head`).
pub const BLOCK_ID_DOMAIN: B256 = {
    let mut d = [0u8; 32];
    let s = b"METIS_BLOCK_ID";
    let mut i = 0;
    while i < s.len() {
        d[i] = s[i];
        i += 1;
    }
    B256::new(d)
};

/// Everything a proving task needs; shared by all tasks.
struct Shared {
    config: Config,
    db: Db,
    rpc: MetisRpc,
    beacon: Beacon,
    replay_config: ReplayConfig,
    rollup: RollupConfig,
    settlement: Settlement,
    prover: Arc<Prover>,
    l1: DynProvider,
    settlement_address: Address,
    registry: Address,
}

pub struct Service {
    ctx: Arc<Shared>,
    indexer: Indexer,
    sender: DynProvider,
    pinner: Option<DynProvider>,
    commitments: Commitments,
    mode: RequestMode,
    tasks: HashMap<i64, JoinHandle<Result<()>>>,
}

impl Service {
    pub async fn new(config: Config) -> Result<Self> {
        let network = crate::proving::Network {
            endpoint: config.network_endpoint.clone(),
            token_file: config.network_token_file.clone(),
            timeout: config
                .network_proof_timeout_secs
                .map(std::time::Duration::from_secs),
        };
        // Before any connection: a network backend that cannot start.
        if config.backend == Backend::Network {
            network.check(config.aggregation_mode)?;
        }
        if config.backend == Backend::Spool {
            anyhow::ensure!(
                config.spool_dir.is_some(),
                "the spool backend needs SPOOL_DIR"
            );
        }
        let l1 = ProviderBuilder::new()
            .connect(&config.l1_rpc)
            .await?
            .erased();
        let chain_id = l1.get_chain_id().await?;
        let contract = IL1Settlement::new(config.settlement_address, &l1);
        let registry = contract.historyRegistry().call().await?;
        let outbox_domain = contract.outboxDomain().call().await?;
        let successor = contract.successorOutboxDomain().call().await?;
        let activation = contract.outboxActivationE().call().await?;
        let settlement = Settlement {
            network: contract.network().call().await?,
            instance: contract.settlementInstance().call().await?,
            profile: contract.settlementProfile().call().await?,
            execution_genesis: config.execution_genesis,
            outbox: (outbox_domain != B256::ZERO).then_some(Schedule {
                initial: outbox_domain,
                successor: (activation != 0).then_some((activation, successor)),
            }),
        };
        ensure!(
            config.max_settlement_batches >= 1,
            "MAX_SETTLEMENT_BATCHES must be at least 1"
        );

        let rpc = MetisRpc::new(&config.metis_rpc);
        let replay_config = rpc.replay_config().await?;
        let rollup = inputs::rollup_config(&replay_config, &settlement)?;
        ensure!(
            rollup.instance == settlement.network,
            "Metis node serves another network than the settlement"
        );
        let beacon = Beacon::connect(&config.l1_beacon_rpc).await?;

        let prover = {
            let c = config.clone();
            tokio::task::spawn_blocking(move || {
                Prover::new(
                    c.backend,
                    c.aggregation_mode,
                    &network,
                    c.spool_dir.as_deref(),
                    [&c.da_elf, &c.range_elf, &c.aggregation_elf],
                )
            })
            .await??
        };
        let commitments = Commitments {
            da_vkey: metis_aggregation::vkey_commitment(&prover.da.vkey_words()),
            range_vkey: metis_aggregation::vkey_commitment(&prover.range.vkey_words()),
            aggregation_vkey: prover.aggregation.vkey_bytes32(),
            rollup_config_hash: rollup.hash(),
        };
        info!(
            da_vkey = %commitments.da_vkey,
            range_vkey = %commitments.range_vkey,
            aggregation_vkey = %commitments.aggregation_vkey,
            rollup_config_hash = %commitments.rollup_config_hash,
            "programs set up"
        );
        // L1Settlement verifies a proof of the named configuration's
        // aggregation key over that configuration's rollup config hash and
        // range and DA key commitments, so a proof under any other would be
        // rejected. The development verifier of mock mode accepts pinned pairs
        // whatever the configuration holds, as long as the name is set.
        let stored = contract
            .proofConfigs(config.proof_config_name)
            .call()
            .await?;
        ensure!(
            stored.aggregationVkey != B256::ZERO,
            "the settlement has no proof configuration named {}",
            config.proof_config_name
        );
        if config.backend != Backend::Mock {
            let pinned = Commitments {
                da_vkey: stored.daVkeyCommitment,
                range_vkey: stored.rangeVkeyCommitment,
                aggregation_vkey: stored.aggregationVkey,
                rollup_config_hash: stored.rollupConfigHash,
            };
            ensure!(
                pinned.rollup_config_hash == commitments.rollup_config_hash,
                "rollup config hash {} differs from the settlement's {}",
                commitments.rollup_config_hash,
                pinned.rollup_config_hash
            );
            ensure!(
                pinned.da_vkey == commitments.da_vkey
                    && pinned.range_vkey == commitments.range_vkey
                    && pinned.aggregation_vkey == commitments.aggregation_vkey,
                "program keys differ from the settlement's: DA {}, range {}, aggregation {}",
                pinned.da_vkey,
                pinned.range_vkey,
                pinned.aggregation_vkey
            );
        }

        let db = Db::connect(&config.database_url, chain_id, config.settlement_address).await?;
        db.lock().await?;
        let cancelled = db.cancel_interrupted().await?;
        if cancelled > 0 {
            warn!(
                cancelled,
                "requests interrupted by the last shutdown; they will be asked again"
            );
        }

        let signer = |key: &str| -> Result<EthereumWallet> {
            Ok(EthereumWallet::from(key.parse::<PrivateKeySigner>()?))
        };
        let sender = ProviderBuilder::new()
            .wallet(signer(&config.prover_private_key)?)
            .connect(&config.l1_rpc)
            .await?
            .erased();
        let pinner = match (&config.pin_private_key, config.backend) {
            (Some(key), Backend::Mock) => Some(
                ProviderBuilder::new()
                    .wallet(signer(key)?)
                    .connect(&config.l1_rpc)
                    .await?
                    .erased(),
            ),
            (None, Backend::Mock) => {
                bail!("mock mode needs PIN_PRIVATE_KEY for the development verifier")
            }
            _ => None,
        };
        let mode = if config.backend == Backend::Mock {
            RequestMode::Mock
        } else {
            RequestMode::Real
        };

        Ok(Self {
            indexer: Indexer {
                provider: l1.clone(),
                settlement: config.settlement_address,
                registry,
                start_block: config.l1_start_block,
                tag: config.l1_block_tag,
            },
            ctx: Arc::new(Shared {
                settlement_address: config.settlement_address,
                registry,
                config,
                db,
                rpc,
                beacon,
                replay_config,
                rollup,
                settlement,
                prover: Arc::new(prover),
                l1,
            }),
            sender,
            pinner,
            commitments,
            mode,
            tasks: HashMap::new(),
        })
    }

    pub async fn run(&mut self) -> Result<()> {
        loop {
            if let Err(e) = self.iteration().await {
                error!("loop iteration failed: {e:#}");
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
            tokio::time::sleep(Duration::from_secs(self.ctx.config.loop_interval)).await;
        }
    }

    async fn iteration(&mut self) -> Result<()> {
        let ctx = self.ctx.clone();
        let l1_head = self.indexer.sync(&ctx.db).await?;
        let contract = IL1Settlement::new(ctx.settlement_address, &ctx.l1);
        let anchor = contract.currentAnchor().call().await?;
        let accepted = anchor.consensusHeight;
        let cancelled = ctx.db.cancel_settled(accepted).await?;
        if cancelled > 0 {
            info!(cancelled, accepted, "requests settled elsewhere cancelled");
        }
        self.reap().await?;

        let frontier = self.frontier(&anchor).await?;
        info!(l1_head, accepted, frontier = frontier.len(), "loop");
        self.ask_batch_proofs(&frontier).await?;
        self.ask_aggregation(&anchor, &frontier).await?;
        self.start_queued().await?;
        self.relay(&anchor).await?;
        ctx.db.refresh_lock().await?;
        Ok(())
    }

    /// Contiguous registered Batches from the Accepted cursor whose blobs are
    /// fully covered by publications.
    async fn frontier(&self, anchor: &StateAnchor) -> Result<Vec<Batch>> {
        let mut out = Vec::new();
        let mut start = anchor.consensusHeight + 1;
        let mut parent = anchor.consensusBlockID;
        while out.len() < self.ctx.config.max_settlement_batches {
            let mut next = None;
            for b in self.ctx.db.batches_at(start, parent).await? {
                let manifest = metis_da::Manifest::abi_decode(&b.manifest)?;
                let pubs = self
                    .ctx
                    .db
                    .publications(B256::from_slice(&b.batch_id))
                    .await?;
                if cover(&manifest.blobVersionedHashes, &pubs).is_some() {
                    next = Some(b);
                    break;
                }
            }
            let Some(b) = next else { break };
            start = b.end_height as u64 + 1;
            parent = B256::from_slice(&b.last_block_id);
            out.push(b);
        }
        Ok(out)
    }

    fn state_ranges(&self, b: &Batch) -> Vec<(u64, u64)> {
        state_ranges(
            b.start_height as u64,
            b.end_height as u64,
            self.ctx.config.state_proof_heights,
        )
    }

    async fn ask(
        &self,
        t: RequestType,
        start: u64,
        end: u64,
        batches: &[B256],
        checkpoint: Option<B256>,
    ) -> Result<()> {
        let db = &self.ctx.db;
        if db.failures(t, start, end, batches, checkpoint).await? >= self.ctx.config.max_attempts {
            warn!(?t, start, end, "request failed too often; not retrying");
            return Ok(());
        }
        db.insert_request(
            t,
            self.mode,
            start,
            end,
            batches,
            checkpoint,
            &self.commitments,
        )
        .await?;
        info!(?t, start, end, "request added");
        Ok(())
    }

    async fn ask_batch_proofs(&self, frontier: &[Batch]) -> Result<()> {
        let Some(first) = frontier.first() else {
            return Ok(());
        };
        let after = first.start_height as u64 - 1;
        let db = &self.ctx.db;
        let da = db
            .live_requests(RequestType::Da, after, &self.commitments)
            .await?;
        let state = db
            .live_requests(RequestType::State, after, &self.commitments)
            .await?;
        for b in frontier {
            let id = B256::from_slice(&b.batch_id);
            let ids = [id];
            if !da.iter().any(|r| r.batch_ids() == ids) {
                self.ask(
                    RequestType::Da,
                    b.start_height as u64,
                    b.end_height as u64,
                    &ids,
                    None,
                )
                .await?;
            }
            for (s, e) in self.state_ranges(b) {
                let have = state.iter().any(|r| {
                    r.batch_ids() == ids && r.start_height as u64 == s && r.end_height as u64 == e
                });
                if !have {
                    self.ask(RequestType::State, s, e, &ids, None).await?;
                }
            }
        }
        Ok(())
    }

    /// The leading frontier Batches whose DA and state proofs are complete.
    async fn proven_prefix(
        &self,
        frontier: &[Batch],
    ) -> Result<(Vec<Batch>, Option<chrono::NaiveDateTime>)> {
        let Some(first) = frontier.first() else {
            return Ok((vec![], None));
        };
        let after = first.start_height as u64 - 1;
        let db = &self.ctx.db;
        let done = |r: &Request| r.status == RequestStatus::Complete;
        let da = db
            .live_requests(RequestType::Da, after, &self.commitments)
            .await?;
        let state = db
            .live_requests(RequestType::State, after, &self.commitments)
            .await?;
        let mut out = Vec::new();
        let mut oldest = None;
        for b in frontier {
            let ids = [B256::from_slice(&b.batch_id)];
            let Some(d) = da.iter().find(|r| r.batch_ids() == ids && done(r)) else {
                break;
            };
            let complete = self.state_ranges(b).iter().all(|(s, e)| {
                state.iter().any(|r| {
                    r.batch_ids() == ids
                        && r.start_height as u64 == *s
                        && r.end_height as u64 == *e
                        && done(r)
                })
            });
            if !complete {
                break;
            }
            oldest = oldest.or(Some(d.created_at));
            out.push(b.clone());
        }
        Ok((out, oldest))
    }

    async fn ask_aggregation(&self, anchor: &StateAnchor, frontier: &[Batch]) -> Result<()> {
        let start = anchor.consensusHeight + 1;
        let db = &self.ctx.db;
        let live = db
            .live_requests(RequestType::Aggregation, start - 1, &self.commitments)
            .await?;
        if live.iter().any(|r| r.start_height as u64 == start) {
            return Ok(());
        }
        // One settlement holds Batches of one source profile only; the
        // aggregation guest rejects any other.
        let manifests: Vec<&[u8]> = frontier.iter().map(|b| b.manifest.as_slice()).collect();
        let group = &frontier[..same_source_prefix(&manifests)?];
        let (proven, oldest) = self.proven_prefix(group).await?;
        if proven.is_empty() {
            return Ok(());
        }
        // A group that ends at a source profile change cannot grow.
        let closed = proven.len() == group.len() && group.len() < frontier.len();
        let waited = oldest
            .map(|t| (chrono::Utc::now().naive_utc() - t).num_seconds() as u64)
            .unwrap_or_default();
        if !closed
            && proven.len() < self.ctx.config.min_settlement_batches
            && waited < self.ctx.config.max_settlement_delay
        {
            return Ok(());
        }
        let ids: Vec<B256> = proven
            .iter()
            .map(|b| B256::from_slice(&b.batch_id))
            .collect();
        let registry = self.indexer.registry;
        let checkpoint = match self.ctx.config.history_checkpoint_id {
            Some(id) => db
                .checkpoint(registry, id)
                .await?
                .with_context(|| format!("HISTORY_CHECKPOINT_ID {id} is not registered"))?,
            None => match db.latest_checkpoint(registry).await? {
                Some(c) => c,
                None => {
                    warn!("no history checkpoint registered yet; waiting");
                    return Ok(());
                }
            },
        };
        // The checkpoint must not be older than any L1 source the range
        // proofs used: the facts are authenticated below its block.
        let state = db
            .live_requests(RequestType::State, start - 1, &self.commitments)
            .await?;
        let mut newest = None;
        for r in state.iter().filter(|r| {
            r.status == RequestStatus::Complete && r.batch_ids().iter().all(|id| ids.contains(id))
        }) {
            let facts = request_facts(r)?;
            newest = newest.max(crate::history::newest_slot(
                facts.iter().map(Vec::as_slice),
            )?);
        }
        if newest.is_some_and(|slot| slot > checkpoint.slot) {
            warn!(
                checkpoint = %checkpoint.id,
                slot = checkpoint.slot,
                newest,
                "history checkpoint is older than the newest L1 source; waiting for a later one"
            );
            return Ok(());
        }
        // Nor older than any publication of the Batches: the proof reads
        // their registrations and publications in the state of its block.
        // From Gloas on that is the block below the checkpoint's.
        let authority =
            serde_json::from_str(&self.ctx.rollup.authority).context("authority JSON")?;
        let gloas = metis_range::gloas_slot(&authority)?;
        let mut published = None;
        for b in &proven {
            let manifest = metis_da::Manifest::abi_decode(&b.manifest)?;
            let pubs = db.publications(B256::from_slice(&b.batch_id)).await?;
            let chosen = cover(&manifest.blobVersionedHashes, &pubs)
                .context("publications no longer cover the Batch")?;
            for p in chosen {
                published = published.max(Some(self.ctx.beacon.slot_at(p.l1_block_time as u64)));
            }
        }
        if published.is_some_and(|slot| !state_includes(checkpoint.slot, slot, gloas)) {
            warn!(
                checkpoint = %checkpoint.id,
                slot = checkpoint.slot,
                published,
                "history checkpoint is older than the newest publication; waiting for a later one"
            );
            return Ok(());
        }
        let end = proven.last().expect("non-empty").end_height as u64;
        self.ask(
            RequestType::Aggregation,
            start,
            end,
            &ids,
            Some(checkpoint.id),
        )
        .await
    }

    /// Collect finished tasks; a task error fails its request.
    async fn reap(&mut self) -> Result<()> {
        let finished: Vec<i64> = self
            .tasks
            .iter()
            .filter(|(_, h)| h.is_finished())
            .map(|(id, _)| *id)
            .collect();
        for id in finished {
            let handle = self.tasks.remove(&id).expect("listed");
            let outcome = match handle.await {
                Ok(r) => r,
                Err(e) => Err(anyhow::anyhow!("task panicked: {e}")),
            };
            if let Err(e) = outcome {
                error!(id, "request failed: {e:#}");
                if e.is::<InputUnavailable>() {
                    self.ctx.db.fail_input(id, &format!("{e:#}")).await?;
                } else {
                    self.ctx.db.fail(id, &format!("{e:#}")).await?;
                }
            }
        }
        Ok(())
    }

    async fn start_queued(&mut self) -> Result<()> {
        while (self.ctx.db.in_progress().await? as usize) < self.ctx.config.max_concurrent_proofs {
            let Some(request) = self.ctx.db.next_unrequested(&self.commitments).await? else {
                break;
            };
            if !self
                .ctx
                .db
                .transition(
                    request.id,
                    RequestStatus::Unrequested,
                    RequestStatus::WitnessGeneration,
                )
                .await?
            {
                continue;
            }
            info!(id = request.id, ?request.req_type, request.start_height, request.end_height, "proving");
            let ctx = self.ctx.clone();
            let id = request.id;
            self.tasks
                .insert(id, tokio::spawn(async move { prove(ctx, request).await }));
        }
        Ok(())
    }

    /// Submit the finished aggregation that starts at the Accepted cursor.
    async fn relay(&self, anchor: &StateAnchor) -> Result<()> {
        let ctx = &self.ctx;
        let start = anchor.consensusHeight + 1;
        let live = ctx
            .db
            .live_requests(RequestType::Aggregation, start - 1, &self.commitments)
            .await?;
        let Some(request) = live
            .into_iter()
            .find(|r| r.start_height as u64 == start && r.status == RequestStatus::Complete)
        else {
            return Ok(());
        };
        let guest = metis_aggregation::SettlementPublicValues::abi_decode(
            request
                .public_values
                .as_deref()
                .context("aggregation without public values")?,
        )?;
        let claim = settlement_claim(&guest);
        if StateAnchor::from(guest.parent.clone()) != *anchor {
            warn!(
                id = request.id,
                "aggregation does not start at the current anchor; cancelling"
            );
            ctx.db
                .transition(
                    request.id,
                    RequestStatus::Complete,
                    RequestStatus::Cancelled,
                )
                .await?;
            return Ok(());
        }

        // The bytes the settlement will verify the proof over: its own
        // identity and current anchor, the claim and the named configuration's
        // values.
        let values = IL1Settlement::new(ctx.settlement_address, &ctx.l1)
            .proofPublicValues(ctx.config.proof_config_name, claim.clone())
            .call()
            .await?;
        let proof = match &self.pinner {
            // Mock: there is no proof. The development verifier accepts
            // pinned pairs only, whatever the configuration holds.
            Some(pinner) => {
                let proof = Bytes::from(keccak256(&values).to_vec());
                let verifier = IL1Settlement::new(ctx.settlement_address, &ctx.l1)
                    .rangeVerifier()
                    .call()
                    .await?;
                let fixtures = IDevelopmentProofFixtures::new(verifier, pinner);
                if !fixtures
                    .verify(values.clone(), proof.clone())
                    .call()
                    .await?
                {
                    let receipt = fixtures
                        .pin(values.clone(), proof.clone())
                        .send()
                        .await?
                        .get_receipt()
                        .await?;
                    ensure!(receipt.status(), "pin reverted");
                }
                proof
            }
            // A real proof verifies only over the bytes the guest committed.
            None => {
                ensure!(
                    values.as_ref() == guest.abi_encode().as_slice(),
                    "the settlement would verify other public values than the proof commits: \
                     another network, instance, settlement, profile, parent anchor or proof configuration"
                );
                Bytes::from(onchain_proof(
                    request
                        .proof
                        .as_deref()
                        .context("aggregation without proof")?,
                )?)
            }
        };
        let contract = IL1Settlement::new(ctx.settlement_address, &self.sender);
        let call = contract.acceptRange(ctx.config.proof_config_name, claim, proof);
        call.call().await.context("acceptRange would revert")?;
        let receipt = call.send().await?.get_receipt().await?;
        ensure!(
            receipt.status(),
            "acceptRange reverted: {}",
            receipt.transaction_hash
        );
        ctx.db.relayed(request.id, receipt.transaction_hash).await?;
        info!(id = request.id, tx = %receipt.transaction_hash, start, end = request.end_height, "settled");
        Ok(())
    }
}

/// Split heights `start..=end` of a Batch into state proofs of at most `size` heights.
/// Length of the leading run of `manifests` (`abi.encode(BatchManifest)`, in
/// height order) with the source protocol profile of the first: the Batches
/// one settlement can hold, by the boundary the aggregation guest enforces.
pub fn same_source_prefix(manifests: &[&[u8]]) -> Result<usize> {
    let mut first = None;
    for (i, manifest) in manifests.iter().enumerate() {
        let source = metis_da::Manifest::abi_decode(manifest)?.sourceProtocolProfileId;
        if *first.get_or_insert(source) != source {
            return Ok(i);
        }
    }
    Ok(manifests.len())
}

/// Whether the L1 state the checkpoint at slot `checkpoint` proves holds what
/// the block of slot `slot` wrote. Before Gloas a checkpoint proves its own
/// block's execution state; from Gloas on, that of the last block executed
/// before it.
pub fn state_includes(checkpoint: u64, slot: u64, gloas_slot: u64) -> bool {
    if checkpoint >= gloas_slot {
        slot < checkpoint
    } else {
        slot <= checkpoint
    }
}

pub fn state_ranges(start: u64, end: u64, size: u64) -> Vec<(u64, u64)> {
    let size = size.max(1);
    let mut out = Vec::new();
    let mut s = start;
    while s <= end {
        let e = s.saturating_add(size - 1).min(end);
        out.push((s, e));
        s = e + 1;
    }
    out
}

/// The encoded History Facts a completed state request stored.
fn request_facts(r: &Request) -> Result<Vec<Vec<u8>>> {
    let facts: Vec<String> = serde_json::from_value(r.facts.clone().unwrap_or_default())?;
    Ok(facts
        .iter()
        .map(alloy_primitives::hex::decode)
        .collect::<Result<Vec<_>, _>>()?)
}

/// Build the input of `request`, prove it and store the result.
/// Marks an error of building a proof's input: the L1 or Metis node did not
/// serve what the input needs, for example state it has pruned. Such a
/// failure is retried without counting against `MAX_ATTEMPTS`, and the next
/// request may name a later checkpoint.
#[derive(Debug)]
struct InputUnavailable;

impl std::fmt::Display for InputUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("proof input unavailable")
    }
}

impl std::error::Error for InputUnavailable {}

async fn prove(ctx: Arc<Shared>, request: Request) -> Result<()> {
    let started = std::time::Instant::now();
    let (stdin, facts, subproofs) = input(&ctx, &request)
        .await
        .map_err(|e| e.context(InputUnavailable))?;
    prove_input(ctx, request, started, stdin, facts, subproofs).await
}

async fn input(ctx: &Shared, request: &Request) -> Result<Input> {
    Ok(match request.req_type {
        RequestType::Da => (da_stdin(ctx, request).await?, None, vec![]),
        RequestType::State => {
            let (stdin, facts) = state_stdin(ctx, request).await?;
            (stdin, Some(facts), vec![])
        }
        RequestType::Aggregation => {
            let (stdin, subproofs) = aggregation_stdin(ctx, request).await?;
            (stdin, None, subproofs)
        }
    })
}

/// A proof's stdin, the facts a state proof stores, and an aggregation's
/// subproofs.
type Input = (ZKMStdin, Option<serde_json::Value>, Vec<(Vec<u8>, bool)>);

async fn prove_input(
    ctx: Arc<Shared>,
    request: Request,
    started: std::time::Instant,
    stdin: ZKMStdin,
    facts: Option<serde_json::Value>,
    subproofs: Vec<(Vec<u8>, bool)>,
) -> Result<()> {
    ctx.db
        .set_witnessgen_duration(request.id, started.elapsed().as_millis() as u64)
        .await?;
    if !ctx
        .db
        .transition(
            request.id,
            RequestStatus::WitnessGeneration,
            RequestStatus::Prove,
        )
        .await?
    {
        return Ok(()); // cancelled meanwhile
    }
    let prover = ctx.prover.clone();
    let req_type = request.req_type;
    let proved = tokio::task::spawn_blocking(move || match req_type {
        RequestType::Da => prover.prove_compressed(&prover.da, stdin),
        RequestType::State => prover.prove_compressed(&prover.range, stdin),
        RequestType::Aggregation => prover.prove_aggregation(stdin, &subproofs),
    })
    .await??;
    ctx.db
        .complete(
            request.id,
            &proved.public_values,
            facts,
            &proved.proof,
            proved.cycles,
            proved.duration_ms,
        )
        .await?;
    info!(id = request.id, ?req_type, cycles = ?proved.cycles, ms = proved.duration_ms, "proved");
    Ok(())
}

async fn da_stdin(ctx: &Shared, request: &Request) -> Result<ZKMStdin> {
    let id = request.batch_ids()[0];
    let b = ctx.db.batch(id).await?;
    let manifest = metis_da::Manifest::abi_decode(&b.manifest)?;
    let pubs = ctx.db.publications(id).await?;
    let blobs = ctx
        .beacon
        .batch_blobs(&manifest.blobVersionedHashes, &pubs)
        .await?;
    let instance = ctx.settlement.instance.0;
    let input = metis_da::DaInput {
        kzg: metis_da::kzg_witness(&b.manifest, instance, &blobs)?,
        manifest: b.manifest.clone(),
        settlement_instance: instance,
        block_id_domain: BLOCK_ID_DOMAIN.0,
        blobs,
    };
    // Admission: the Batch must verify natively before proving.
    metis_da::verify(&input).context("Batch rejected by the native DA check")?;
    let mut stdin = ZKMStdin::new();
    stdin.write(&input.settlement_instance);
    stdin.write(&input.block_id_domain);
    stdin.write_vec(input.manifest);
    stdin.write_vec(input.blobs);
    stdin.write_vec(input.kzg);
    Ok(stdin)
}

async fn state_stdin(ctx: &Shared, request: &Request) -> Result<(ZKMStdin, serde_json::Value)> {
    let id = request.batch_ids()[0];
    let b = ctx.db.batch(id).await?;
    let anchor = IL1Settlement::new(ctx.settlement_address, &ctx.l1)
        .currentAnchor()
        .call()
        .await?;
    let batch = BatchInfo {
        id,
        start: b.start_height as u64,
        end: b.end_height as u64,
        parent_block_id: B256::from_slice(&b.parent_block_id),
    };
    let input = inputs::state_input(
        &ctx.rpc,
        &ctx.replay_config,
        &ctx.rollup,
        &ctx.settlement,
        &anchor.into(),
        &batch,
        request.start_height as u64,
        request.end_height as u64,
    )
    .await?;
    let output = tokio::task::spawn_blocking({
        let input = input.clone();
        move || metis_range::replay(&input)
    })
    .await?
    .context("heights rejected by the native replay")?;
    let facts = serde_json::to_value(
        output
            .facts
            .iter()
            .map(alloy_primitives::hex::encode_prefixed)
            .collect::<Vec<_>>(),
    )?;
    let mut stdin = ZKMStdin::new();
    stdin.write(&input);
    Ok((stdin, facts))
}

/// The aggregation input and, in the guest's order, the sub-proofs (DA
/// proofs, then state proofs; `true` marks a DA proof).
async fn aggregation_stdin(
    ctx: &Shared,
    request: &Request,
) -> Result<(ZKMStdin, Vec<(Vec<u8>, bool)>)> {
    let c = &ctx.prover;
    let after = request.start_height as u64 - 1;
    let commitments = Commitments {
        da_vkey: metis_aggregation::vkey_commitment(&c.da.vkey_words()),
        range_vkey: metis_aggregation::vkey_commitment(&c.range.vkey_words()),
        aggregation_vkey: c.aggregation.vkey_bytes32(),
        rollup_config_hash: ctx.rollup.hash(),
    };
    let da = ctx
        .db
        .live_requests(RequestType::Da, after, &commitments)
        .await?;
    let state = ctx
        .db
        .live_requests(RequestType::State, after, &commitments)
        .await?;
    let complete = |r: &&Request| r.status == RequestStatus::Complete;
    let mut input = AggregationInput {
        da_vkey: c.da.vkey_words(),
        range_vkey: c.range.vkey_words(),
        da: vec![],
        ranges: vec![],
        facts: vec![],
        history: Default::default(),
        settlement: ctx.config.settlement_address.into(),
        publications: Default::default(),
    };
    let checkpoint = B256::from(
        request
            .history_checkpoint_id
            .as_deref()
            .map(<[u8; 32]>::try_from)
            .transpose()?
            .context("aggregation without checkpoint")?,
    );
    let mut da_proofs = Vec::new();
    let mut state_proofs = Vec::new();
    for id in request.batch_ids() {
        let ids = [id];
        let d = da
            .iter()
            .filter(complete)
            .find(|r| r.batch_ids() == ids)
            .context("missing DA proof")?;
        input.da.push(
            d.public_values
                .clone()
                .context("DA proof without public values")?,
        );
        da_proofs.push((d.proof.clone().context("DA proof missing")?, true));
        let mut ranges: Vec<&Request> = state
            .iter()
            .filter(complete)
            .filter(|r| r.batch_ids() == ids)
            .collect();
        ranges.sort_by_key(|r| r.start_height);
        for r in ranges {
            input.ranges.push(
                r.public_values
                    .clone()
                    .context("state proof without public values")?,
            );
            input.facts.push(request_facts(r)?);
            state_proofs.push((r.proof.clone().context("state proof missing")?, false));
        }
    }
    // The L1 history the facts are authenticated with, under the checkpoint.
    let mut merged: Vec<&[u8]> = input.facts.iter().flatten().map(Vec::as_slice).collect();
    merged.sort_unstable();
    merged.dedup();
    let registered = ctx
        .db
        .checkpoint(ctx.registry, checkpoint)
        .await?
        .with_context(|| format!("checkpoint {checkpoint} is not indexed"))?;
    let authority = serde_json::from_str(&ctx.rollup.authority).context("authority JSON")?;
    input.history = crate::history::witness(
        &ctx.l1,
        &ctx.beacon,
        ctx.registry,
        registered,
        &merged,
        metis_range::gloas_slot(&authority)?,
    )
    .await
    .context("history witness")?;
    // The registrations and publications of the Batches, in the state of the
    // checkpoint's execution block.
    let number =
        crate::history::block_number(&ctx.l1, input.history.checkpoint.execution.into()).await?;
    let mut published = Vec::new();
    for id in request.batch_ids() {
        let b = ctx.db.batch(id).await?;
        let manifest = metis_da::Manifest::abi_decode(&b.manifest)?;
        // Only what that block's state holds.
        let pubs: Vec<_> = ctx
            .db
            .publications(id)
            .await?
            .into_iter()
            .filter(|p| p.l1_block_number as u64 <= number)
            .collect();
        let chosen = cover(&manifest.blobVersionedHashes, &pubs)
            .context("publications at the checkpoint block do not cover the Batch")?;
        published.push(crate::publications::Published {
            batch_id: id,
            manifest: b.manifest,
            publications: chosen
                .iter()
                .map(|p| {
                    (
                        B256::from_slice(&p.publication_id),
                        p.versioned_hashes.len() as u32,
                    )
                })
                .collect(),
        });
    }
    input.publications =
        crate::publications::witness(&ctx.l1, ctx.config.settlement_address, number, &published)
            .await
            .context("publication witness")?;
    // Admission: the sub-proofs must join up before the expensive proof.
    let expected = aggregate(&input, |_, _| {}).context("sub-proofs do not aggregate")?;
    ensure!(
        expected.historyCheckpointID == checkpoint,
        "aggregation names another checkpoint"
    );
    let mut stdin = ZKMStdin::new();
    stdin.write(&input);
    da_proofs.extend(state_proofs);
    Ok((stdin, da_proofs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_a_batch_into_state_ranges() {
        assert_eq!(
            state_ranges(1, 39, 10),
            vec![(1, 10), (11, 20), (21, 30), (31, 39)]
        );
        assert_eq!(state_ranges(40, 40, 10), vec![(40, 40)]);
        assert_eq!(
            state_ranges(5, 9, 0),
            vec![(5, 5), (6, 6), (7, 7), (8, 8), (9, 9)]
        );
    }

    #[test]
    fn a_settlement_group_ends_at_a_source_profile_change() {
        use alloy_sol_types::SolValue;
        let manifest = |source: u8| {
            metis_da::Manifest {
                networkInstanceId: B256::ZERO,
                settlementProfileId: B256::ZERO,
                sourceProtocolProfileId: B256::repeat_byte(source),
                daCodecVersion: 1,
                startHeight: 1,
                endHeight: 1,
                parentBlockId: B256::ZERO,
                lastBlockId: B256::ZERO,
                replayCommitment: B256::ZERO,
                encodedLength: 1,
                blobVersionedHashes: vec![B256::ZERO],
            }
            .abi_encode()
        };
        let of = |sources: &[u8]| {
            let manifests: Vec<Vec<u8>> = sources.iter().map(|s| manifest(*s)).collect();
            let manifests: Vec<&[u8]> = manifests.iter().map(Vec::as_slice).collect();
            same_source_prefix(&manifests).unwrap()
        };
        assert_eq!(of(&[]), 0);
        assert_eq!(of(&[1]), 1);
        assert_eq!(of(&[1, 1, 1]), 3);
        assert_eq!(of(&[1, 1, 2, 2]), 2);
        assert_eq!(of(&[1, 2, 1]), 1);
        assert!(same_source_prefix(&[b"not a manifest"]).is_err());
    }

    #[test]
    fn a_checkpoint_state_holds_publications_up_to_its_executed_block() {
        const GLOAS: u64 = 100;
        // Before Gloas: the checkpoint's own block.
        assert!(state_includes(50, 49, GLOAS));
        assert!(state_includes(50, 50, GLOAS));
        assert!(!state_includes(50, 51, GLOAS));
        // From Gloas on: the block before the checkpoint's.
        assert!(state_includes(100, 99, GLOAS));
        assert!(!state_includes(100, 100, GLOAS));
        assert!(state_includes(120, 119, GLOAS));
        assert!(!state_includes(120, 120, GLOAS));
    }

    #[test]
    fn block_id_domain_is_the_profile_value() {
        // Metis genesis/profile.json "BlockIDDomain".
        let profile: B256 = "0x4d455449535f424c4f434b5f4944000000000000000000000000000000000000"
            .parse()
            .unwrap();
        assert_eq!(BLOCK_ID_DOMAIN, profile);
    }

    #[test]
    fn claim_is_what_the_settlement_cannot_derive() {
        let anchor = |h: u64| metis_aggregation::StateAnchor {
            consensusHeight: h,
            consensusBlockID: B256::repeat_byte(h as u8),
            consensusStateRoot: B256::repeat_byte(2),
            executionHeight: h,
            executionBlockHash: B256::repeat_byte(3),
            executionStateRoot: B256::repeat_byte(4),
            outbox: metis_aggregation::OutboxCheckpoint {
                present: true,
                identity: B256::repeat_byte(5),
                root: B256::repeat_byte(6),
                count: 7,
            },
        };
        let guest = metis_aggregation::SettlementPublicValues {
            network: B256::repeat_byte(0x10),
            instance: B256::repeat_byte(0x11),
            settlement: alloy_primitives::Address::repeat_byte(0x19),
            profile: B256::repeat_byte(0x12),
            batch: B256::repeat_byte(0x13),
            replay: B256::repeat_byte(0x14),
            historyCheckpointID: B256::repeat_byte(0x15),
            rollupConfigHash: B256::repeat_byte(0x16),
            rangeVkeyCommitment: B256::repeat_byte(0x17),
            daVkeyCommitment: B256::repeat_byte(0x18),
            parent: anchor(9),
            post: anchor(20),
        };
        let claim = settlement_claim(&guest);
        // Same encoding as Metis's `SettlementClaim` built field by field.
        let expected = (
            guest.batch,
            guest.replay,
            guest.historyCheckpointID,
            StateAnchor::from(guest.post.clone()),
        )
            .abi_encode_params();
        assert_eq!(claim.abi_encode(), expected);
        assert_eq!(claim.abi_encode().len(), 13 * 32);
        assert_eq!(metis_aggregation::StateAnchor::from(claim.post), guest.post);
    }
}
