//! Runs the aggregation guest ELF in the Ziren executor on a synthetic,
//! consistent settlement of `batches` Batches with `ranges` range proofs each,
//! whose L1 facts lie in `l1_blocks` L1 blocks below the history checkpoint,
//! checks that it commits the same public values as `metis_aggregation::aggregate`,
//! and reports the cycle count. An optional first Gloas slot of that L1
//! (at least 1) puts the facts from it on under Gloas.
//!
//! Sub-proofs are not verified (deferred proof verification is off), so this
//! measures the aggregation checks only, not recursive verification.
//!
//! ```sh
//! guest/build.sh aggregation
//! cargo run --release -p metis-host --bin execute-aggregation -- \
//!     guest/aggregation/target/mipsel-zkm-zkvm-elf/release/metis-aggregation-program 2 4 400
//! ```
use alloy_primitives::{B256, keccak256};
use alloy_sol_types::{SolType, SolValue};
use metis_aggregation::{
    AggregationInput, OutboxCheckpoint, RangePublicValues, SettlementPublicValues, StateAnchor,
    aggregate, history_facts_digest, replay_init, witness::SyntheticL1,
};
use metis_da::DaPublicValues;
use zkm_core_executor::{Executor, Program, ZKMContext};
use zkm_pcs::ZKMCoreOpts;

fn h(label: &str, i: u64) -> B256 {
    keccak256((label, i).abi_encode())
}

fn anchor(height: u64) -> StateAnchor {
    StateAnchor {
        consensusHeight: height,
        consensusBlockID: h("block", height),
        consensusStateRoot: h("cl", height),
        executionHeight: height,
        executionBlockHash: h("el", height),
        executionStateRoot: h("state", height),
        outbox: OutboxCheckpoint {
            present: true,
            identity: h("outbox", 0),
            root: h("outbox root", height),
            count: height,
        },
    }
}

/// `batches` Batches of 30 heights, each split into `ranges` range proofs.
/// The history checkpoint is the last of `l1_blocks` L1 blocks, and `gloas`
/// the first Gloas slot.
fn input(batches: u64, ranges: u64, l1_blocks: u64, gloas: u64) -> AggregationInput {
    const SIZE: u64 = 30;
    let mut input = AggregationInput {
        da_vkey: [1; 8],
        range_vkey: [2; 8],
        ..Default::default()
    };
    let l1 = SyntheticL1::with_gloas(l1_blocks, gloas);
    // Every range starts from the source of slot 0 and switches to its own,
    // the sources spread over the L1 blocks below the checkpoint.
    let step = (l1_blocks - 2) / (batches * ranges);
    let mut slots = vec![0];
    for b in 0..batches {
        let (start, end) = (1 + b * SIZE, (b + 1) * SIZE);
        let da = DaPublicValues {
            network: h("network", 0),
            instance: h("instance", 0),
            profile: h("profile", 0),
            sourceProtocolProfile: h("source", 0),
            daCodecVersion: 1,
            blockIdDomain: h("domain", 0),
            batch: h("batch", start),
            startHeight: start,
            endHeight: end,
            parentBlockId: h("block", start - 1),
            lastBlockId: h("block", end),
            replay: h("replay", start),
        };
        let mut before = replay_init(da.network, start, end, da.parentBlockId);
        let bounds: Vec<u64> = (0..=ranges).map(|i| start + i * SIZE / ranges).collect();
        for pair in bounds.windows(2) {
            let (s, e) = (pair[0], pair[1] - 1);
            let after = if e == end {
                da.replay
            } else {
                h("accumulator", e)
            };
            let own = slots.len() as u64 * step;
            slots.push(own);
            let facts = vec![l1.fact(0).encode(), l1.fact(own).encode()];
            input.ranges.push(
                RangePublicValues {
                    network: da.network,
                    instance: da.instance,
                    profile: da.profile,
                    batch: da.batch,
                    rollupConfigHash: h("rollup", 0),
                    startHeight: s,
                    endHeight: e,
                    accumulatorBefore: before,
                    accumulatorAfter: after,
                    historyFactsDigest: history_facts_digest(&facts),
                    gloasSlot: gloas,
                    parent: anchor(s - 1),
                    post: anchor(e),
                }
                .encode(),
            );
            input.facts.push(facts);
            before = after;
        }
        input.da.push(da.encode());
    }
    input.history = l1.witness(l1_blocks - 1, &slots);
    input
}

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let elf_path = args.next().unwrap_or_else(|| {
        "guest/aggregation/target/mipsel-zkm-zkvm-elf/release/metis-aggregation-program".into()
    });
    let batches = args.next().map_or(Ok(2), |a| a.parse())?;
    let ranges = args.next().map_or(Ok(4), |a| a.parse())?;
    let l1_blocks = args.next().map_or(Ok(400), |a| a.parse())?;
    let gloas = args.next().map_or(Ok(u64::MAX), |a| a.parse())?;
    anyhow::ensure!(
        batches > 0 && (1..=30).contains(&ranges),
        "1 <= ranges <= 30"
    );
    anyhow::ensure!(
        l1_blocks >= batches * ranges + 2,
        "an L1 block per range proof, and two more"
    );
    let elf = std::fs::read(&elf_path)?;

    let input = input(batches, ranges, l1_blocks, gloas);
    let expected = aggregate(&input, |_, _| {})?;

    let context = ZKMContext::builder()
        .set_skip_deferred_proof_verification(true)
        .build();
    let mut executor =
        Executor::with_context(Program::from(&elf)?, ZKMCoreOpts::default(), context);
    executor.write_vecs(&[bincode::serialize(&input)?]);
    executor.run_fast()?;

    let committed =
        <SettlementPublicValues as SolType>::abi_decode(&executor.state.public_values_stream)?;
    anyhow::ensure!(
        committed == expected,
        "guest public values differ from metis_aggregation::aggregate"
    );
    println!(
        "{batches} Batches x {ranges} range proofs, {l1_blocks} L1 blocks: public values match; cycles: {}",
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
