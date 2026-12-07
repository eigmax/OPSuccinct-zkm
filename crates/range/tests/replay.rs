//! Range replay of Metis test vector `spec/testvectors/source-history.tar.gz`
//! (metis 157a98c): heights 1..=5 from Genesis, with a source switch at 4.
use alloy_primitives::B256;
use alloy_sol_types::SolValue;
use anyhow::Result;
use metis_aggregation::{AggregationInput, aggregate, replay_init};
use metis_da::DaPublicValues;
use metis_da_blob::manifest::{BatchManifest, ReplayAccumulator};
use metis_protocol::{BlockIDDomain, Hash, normal::ReplayRecord};
use metis_range::{RangeInput, RangeOutput, Start, archive::Archive, replay};
use ssz::Decode;
use std::{path::Path, sync::OnceLock};

const LAST: u64 = 5;
/// The parent of the second range: the witness of 4 opens the L1 source leaf.
const SPLIT: u64 = 3;

fn archive() -> &'static Archive {
    static ARCHIVE: OnceLock<Archive> = OnceLock::new();
    ARCHIVE.get_or_init(|| {
        Archive::open(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/source-history.tar.gz"),
        )
        .unwrap()
    })
}

fn batch() -> B256 {
    B256::repeat_byte(0xba)
}

fn a0() -> Result<B256> {
    let a = archive();
    Ok(replay_init(
        a.config()?.instance,
        1,
        LAST,
        a.genesis_head()?.block_id.into(),
    ))
}

fn input(start: Start, heights: std::ops::RangeInclusive<u64>, before: B256) -> Result<RangeInput> {
    let a = archive();
    Ok(RangeInput {
        config: a.config()?,
        settlement_instance: B256::repeat_byte(0x11),
        settlement_profile: B256::repeat_byte(0x22),
        batch: batch(),
        accumulator_before: before,
        start,
        heights: heights.map(|h| a.height(h)).collect::<Result<_>>()?,
    })
}

/// The second range, resumed after `SPLIT`, with the pending History supplied again.
fn resumed(before: B256) -> Result<RangeInput> {
    let a = archive();
    let (parent, pending_history) = a.replay_to(SPLIT)?;
    assert!(
        parent.pending().is_some(),
        "vector has no pending source at the split"
    );
    let mut input = input(a.resume(SPLIT, &parent)?, SPLIT + 1..=LAST, before)?;
    assert!(input.heights[0].history.is_none());
    input.heights[0].history = pending_history;
    Ok(input)
}

fn whole() -> &'static RangeOutput {
    static WHOLE: OnceLock<RangeOutput> = OnceLock::new();
    WHOLE.get_or_init(|| {
        replay(&input(archive().genesis().unwrap(), 1..=LAST, a0().unwrap()).unwrap()).unwrap()
    })
}

/// One range over the whole Batch ends at the archive head, and its
/// accumulator is the replay commitment Metis computes over the same records.
#[test]
fn whole_batch() -> Result<()> {
    let a = archive();
    let out = whole();
    let v = &out.public_values;
    let head: serde_json::Value = serde_json::from_slice(a.read("head.json")?)?;
    assert_eq!((v.startHeight, v.endHeight), (1, LAST));
    assert_eq!(v.parent.consensusHeight, 0);
    assert_eq!(
        v.post.consensusBlockID,
        serde_json::from_value::<B256>(head["BlockID"].clone())?
    );
    assert_eq!(v.accumulatorBefore, a0()?);
    assert_eq!(v.network, a.config()?.instance);
    assert_eq!(v.rollupConfigHash, a.config()?.hash());
    // Genesis source and the History of heights 1 and 2.
    assert_eq!(out.facts.len(), 3);
    assert!(out.facts.windows(2).all(|p| p[0] < p[1]));
    assert_eq!(
        v.historyFactsDigest,
        metis_aggregation::history_facts_digest(&out.facts)
    );

    let first = ReplayRecord::from_ssz_bytes(a.read("1.ssz")?).unwrap();
    let manifest = BatchManifest {
        networkInstanceId: v.network,
        settlementProfileId: v.profile,
        sourceProtocolProfileId: first.header.protocol_profile.into(),
        daCodecVersion: 1,
        startHeight: 1,
        endHeight: LAST,
        parentBlockId: v.parent.consensusBlockID,
        lastBlockId: v.post.consensusBlockID,
        replayCommitment: v.accumulatorAfter,
        encodedLength: 0,
        blobVersionedHashes: vec![],
    };
    let mut accumulator =
        ReplayAccumulator::new(&manifest, BlockIDDomain(Hash(domain(b"METIS_BLOCK_ID"))))?;
    for h in 1..=LAST {
        accumulator.push(a.read(&format!("{h}.ssz"))?)?;
    }
    accumulator.finish()?;
    Ok(())
}

/// Splitting the Batch at `SPLIT` gives two range proofs that chain into the
/// whole one, and the aggregation accepts them with the Batch's DA values.
#[test]
fn split_batch_aggregates() -> Result<()> {
    let whole = &whole().public_values;
    let first = replay(&input(archive().genesis()?, 1..=SPLIT, a0()?)?)?;
    let second = replay(&resumed(first.public_values.accumulatorAfter)?)?;
    let (r1, r2) = (&first.public_values, &second.public_values);
    assert_eq!(r1.post, r2.parent);
    assert_eq!(r1.parent, whole.parent);
    assert_eq!(r2.post, whole.post);
    assert_eq!(r2.accumulatorAfter, whole.accumulatorAfter);

    let da = DaPublicValues {
        network: whole.network,
        instance: whole.instance,
        profile: whole.profile,
        sourceProtocolProfile: B256::repeat_byte(0x33),
        daCodecVersion: 1,
        blockIdDomain: domain(b"METIS_BLOCK_ID").into(),
        batch: batch(),
        startHeight: 1,
        endHeight: LAST,
        parentBlockId: whole.parent.consensusBlockID,
        lastBlockId: whole.post.consensusBlockID,
        replay: whole.accumulatorAfter,
    };
    let settlement = aggregate(
        &AggregationInput {
            da_vkey: [1; 8],
            range_vkey: [2; 8],
            da: vec![da.abi_encode()],
            ranges: vec![r1.abi_encode(), r2.abi_encode()],
            facts: vec![first.facts.clone(), second.facts.clone()],
            history_checkpoint_id: [0; 32],
        },
        |_, _| {},
    )?;
    assert_eq!(settlement.parent, whole.parent);
    assert_eq!(settlement.post, whole.post);
    assert_eq!(settlement.replay, whole.accumulatorAfter);
    Ok(())
}

/// A resumed range must supply the pending source's History again, and must
/// claim the L1 source the parent CL state publishes.
#[test]
fn resume_checks() -> Result<()> {
    let before = B256::repeat_byte(1);
    let mut input = resumed(before)?;
    input.heights[0].history = None;
    assert_eq!(
        replay(&input).unwrap_err().to_string(),
        "missing authenticated publication"
    );

    let mut input = resumed(before)?;
    let Start::Resume(resume) = &mut input.start else {
        unreachable!()
    };
    resume.published.slot += 1;
    assert!(replay(&input).is_err());

    let mut input = resumed(before)?;
    let Start::Resume(resume) = &mut input.start else {
        unreachable!()
    };
    resume.parent_header[0] ^= 1;
    assert!(replay(&input).is_err());
    Ok(())
}

/// A resumed range commits to its starting parent L1 anchor, as a Genesis range
/// does, besides the sources its History authenticates.
#[test]
fn resumed_range_keeps_parent_fact() -> Result<()> {
    let (parent, _) = archive().replay_to(SPLIT)?;
    let out = replay(&resumed(B256::repeat_byte(1))?)?;
    let mut facts = vec![
        metis_range::fact(parent.published()),
        metis_range::fact(parent.pending().unwrap()),
    ];
    facts.sort();
    assert_eq!(out.facts, facts);
    assert_eq!(
        out.public_values.historyFactsDigest,
        metis_aggregation::history_facts_digest(&out.facts)
    );
    Ok(())
}

/// A range must start at the replay's next height and be replayed in order.
#[test]
fn rejects_out_of_order_heights() -> Result<()> {
    let mut input = input(archive().genesis()?, 1..=3, a0()?)?;
    input.heights.swap(1, 2);
    assert!(replay(&input).is_err());
    let mut input = self::input(archive().genesis()?, 2..=3, a0()?)?;
    input.heights.truncate(1);
    assert!(replay(&input).is_err());
    Ok(())
}

/// A domain tag right-padded to 32 bytes.
fn domain(tag: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out[..tag.len()].copy_from_slice(tag);
    out
}
