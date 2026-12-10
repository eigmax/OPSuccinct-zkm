//! Range replay of Metis test vectors `spec/testvectors/source-history.tar.gz`
//! (heights 1..=5 from Genesis, with a source switch at 4) and
//! `gloas-history.tar.gz` (the same over an L1 that activates Gloas), both of
//! metis fcc4a12.
use alloy_primitives::B256;
use alloy_sol_types::SolValue;
use anyhow::{Context, Result};
use metis_aggregation::{
    AggregationInput, Fact, HistoryWitness, SignatureJournal, aggregate_proofs, auth_init,
    authenticate_history, history::checkpoint_id, replay_init, witness,
};
use metis_da::DaPublicValues;
use metis_da_blob::manifest::{BatchManifest, ReplayAccumulator};
use metis_protocol::{BlockIDDomain, Hash, normal::ReplayInputs};
use metis_range::{RangeInput, RangeOutput, Start, archive::Archive, replay};
use metis_signature::{HeightInput, SIGNATURE_PROFILE_ID, SignatureInput};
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

/// The source protocol profile of the archive's records.
fn source_profile(a: &Archive) -> Result<B256> {
    Ok(a.signed_record(1)?.open.protocol_profile.into())
}

/// The replay accumulator and the obligations commitment the Batch of the
/// archive's heights `1..=LAST` starts from.
fn initial(a: &Archive) -> Result<(B256, B256)> {
    let (network, parent) = (a.config()?.instance, a.genesis_head()?.block_id.into());
    Ok((
        replay_init(network, 1, LAST, parent),
        auth_init(network, source_profile(a)?, 1, LAST, parent),
    ))
}

fn a0() -> Result<(B256, B256)> {
    initial(archive())
}

/// Some accumulator and obligations commitment in the middle of a Batch.
fn middle() -> (B256, B256) {
    (B256::repeat_byte(1), B256::repeat_byte(2))
}

fn input(
    start: Start,
    heights: std::ops::RangeInclusive<u64>,
    before: (B256, B256),
) -> Result<RangeInput> {
    let a = archive();
    Ok(RangeInput {
        config: a.config()?,
        settlement_instance: B256::repeat_byte(0x11),
        settlement_profile: B256::repeat_byte(0x22),
        batch: batch(),
        accumulator_before: before.0,
        auth_before: before.1,
        start,
        heights: heights.map(|h| a.height(h)).collect::<Result<_>>()?,
    })
}

/// The second range, resumed after `SPLIT`, with the pending History supplied again.
fn resumed(before: (B256, B256)) -> Result<RangeInput> {
    let a = archive();
    let (parent, pending_history) = a.replay_to(SPLIT)?;
    assert!(
        parent.pending().is_some(),
        "vector has no pending source at the split"
    );
    let mut input = input(a.start_after(SPLIT, &parent)?, SPLIT + 1..=LAST, before)?;
    assert!(input.heights[0].history.is_none());
    input.heights[0].history = pending_history;
    Ok(input)
}

/// L1 evidence files of an archive, oldest first, each as a History.
fn evidence(a: &Archive, names: &[&str]) -> Vec<serde_json::Value> {
    names
        .iter()
        .map(|name| {
            let json: serde_json::Value = serde_json::from_slice(a.read(name).unwrap()).unwrap();
            if json["Evidence"].is_null() {
                serde_json::json!({ "Evidence": json })
            } else {
                json
            }
        })
        .collect()
}

fn finalized(history: &serde_json::Value) -> &serde_json::Value {
    &history["Evidence"]["light"]["data"]["finalized_header"]
}

/// The witness authenticating `facts` under the newest of these histories as
/// the checkpoint: its light-client header, the execution headers down to the
/// oldest history's block, and the Beacon headers of the facts before Gloas.
fn history_of(
    evidence: &[serde_json::Value],
    facts: &[Vec<u8>],
    gloas_slot: u64,
) -> Result<HistoryWitness> {
    let checkpoint = witness::checkpoint(
        finalized(evidence.last().unwrap()),
        B256::repeat_byte(0x41),
        B256::repeat_byte(0x42),
        B256::repeat_byte(0x43),
        4,
        gloas_slot,
    )?;
    let mut headers = Vec::new();
    for e in evidence.iter().rev() {
        headers.push(witness::execution_header_rlp(&e["Evidence"]["header"])?);
        for h in e["Execution"].as_array().into_iter().flatten() {
            headers.push(witness::execution_header_rlp(h)?);
        }
    }
    let mut beacons = Vec::new();
    for fact in facts {
        let fact = Fact::decode(fact)?;
        if fact.slot < gloas_slot {
            beacons.push(
                evidence
                    .iter()
                    .map(|e| witness::beacon_header(&finalized(e)["beacon"]).unwrap())
                    .find(|h| h.root() == fact.beacon)
                    .expect("a source of the archive"),
            );
        }
    }
    // Beacon headers from the checkpoint block's parent down to the oldest
    // fact from Gloas on.
    let known: Vec<_> = evidence
        .iter()
        .flat_map(|e| {
            std::iter::once(&finalized(e)["beacon"])
                .chain(e["Beacon"].as_array().into_iter().flatten())
        })
        .map(|h| witness::beacon_header(h).unwrap())
        .collect();
    let mut ancestors = Vec::new();
    let oldest = facts
        .iter()
        .map(|f| Fact::decode(f).unwrap())
        .find(|f| f.slot >= gloas_slot);
    if let Some(oldest) = oldest {
        let mut root = B256::from(checkpoint.header.root());
        let mut parent = B256::from(checkpoint.header.parent_root);
        while root != oldest.beacon {
            let header = known
                .iter()
                .find(|h| h.root() == parent)
                .expect("a Beacon header of the archive");
            (root, parent) = (parent, header.parent_root.into());
            ancestors.push(header.clone());
        }
    }
    Ok(HistoryWitness {
        checkpoint,
        headers,
        beacons,
        bridge: Vec::new(),
        ancestors,
    })
}

/// The Genesis source, then the History of heights 1 and 2.
const SOURCES: [&str; 3] = ["evidence.json", "1.history.json", "2.history.json"];

fn history(facts: &[Vec<u8>]) -> Result<HistoryWitness> {
    history_of(&evidence(archive(), &SOURCES), facts, u64::MAX)
}

fn whole() -> &'static RangeOutput {
    static WHOLE: OnceLock<RangeOutput> = OnceLock::new();
    WHOLE.get_or_init(|| {
        replay(&input(archive().genesis().unwrap(), 1..=LAST, a0().unwrap()).unwrap()).unwrap()
    })
}

/// The replay runs no light client: it reads a source's finalized header and
/// execution header only, and still binds the source's fields to that
/// execution header.
#[test]
fn sources_bound_to_execution_headers() -> Result<()> {
    let a = archive();
    let run = |change: &dyn Fn(&mut serde_json::Value)| -> Result<RangeOutput> {
        let mut evidence =
            metis_range::bare_evidence(&serde_json::from_slice(a.read("evidence.json")?)?);
        assert!(evidence["bootstrap"].is_null() && evidence["updates"].is_null());
        change(&mut evidence);
        let start = Start::Genesis {
            head: ssz::Encode::as_ssz_bytes(&a.genesis_head()?),
            evidence: evidence.to_string(),
        };
        replay(&input(start, 1..=1, a0()?)?)
    };
    let honest = run(&|_| {})?;
    for field in [
        "stateRoot",
        "number",
        "timestamp",
        "baseFeePerGas",
        "excessBlobGas",
    ] {
        assert!(
            run(&|e| e["header"][field] = "0x11".into()).is_err(),
            "accepted a changed {field}"
        );
    }
    // Whether the source is finalized history is not the replay's to tell:
    // another Beacon header over the same body is replayed, and committed as
    // another fact, which aggregation rejects under the checkpoint
    // (`facts_authenticate_under_a_checkpoint`).
    let other = run(&|e| {
        e["light"]["data"]["finalized_header"]["beacon"]["state_root"] =
            format!("{}", B256::repeat_byte(9)).into()
    })?;
    assert_ne!(other.facts[0], honest.facts[0]);
    assert_eq!(other.facts[0][40..], honest.facts[0][40..]);
    Ok(())
}

/// The signature program's input for the archive's heights `1..=LAST`, to
/// prove the journal whose obligations commitment is `auth`.
fn signature_input(a: &Archive, out: &RangeOutput, auth: B256) -> Result<SignatureInput> {
    let v = &out.public_values;
    Ok(SignatureInput {
        journal: SignatureJournal {
            network: v.network,
            source_profile: source_profile(a)?,
            signature_profile: SIGNATURE_PROFILE_ID,
            start_height: 1,
            end_height: LAST,
            parent_block_id: v.parent.consensusBlockID,
            last_block_id: v.post.consensusBlockID,
            auth_list_commitment: auth,
        }
        .encode(),
        heights: (1..=LAST)
            .map(|h| HeightInput::from_signed_record(a.read(&format!("{h}.ssz"))?))
            .collect::<Result<_>>()?,
    })
}

/// One range over the whole Batch ends at the archive head. Its accumulator
/// is the replay commitment and its obligations commitment the
/// `authListCommitment` Metis computes over the same records, and the
/// signature program proves the signatures of exactly those obligations.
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
    assert_eq!((v.accumulatorBefore, v.authBefore), a0()?);
    assert_eq!(v.network, a.config()?.instance);
    assert_eq!(v.rollupConfigHash, a.config()?.hash());
    // Genesis source and the History of heights 1 and 2.
    assert_eq!(out.facts.len(), 3);
    assert!(out.facts.windows(2).all(|p| p[0] < p[1]));
    assert_eq!(
        v.historyFactsDigest,
        metis_aggregation::history_facts_digest(&out.facts)
    );
    // The archive's L1 schedules no Gloas.
    assert_eq!(v.gloasSlot, u64::MAX);

    // The DA side: Metis's accumulator over the same unsigned records ends
    // at both commitments.
    let manifest = BatchManifest {
        networkInstanceId: v.network,
        daCodecVersion: 1,
        authListCommitment: v.authAfter,
        startHeight: 1,
        endHeight: LAST,
        parentBlockId: v.parent.consensusBlockID,
        lastBlockId: v.post.consensusBlockID,
        replayCommitment: v.accumulatorAfter,
        encodedLength: 1,
        blobHashesRoot: B256::ZERO,
    };
    let domain = BlockIDDomain(Hash(domain(b"METIS_BLOCK_ID")));
    let mut accumulator = ReplayAccumulator::new(&manifest, domain)?;
    for h in 1..=LAST {
        let record = ReplayInputs::from_ssz_bytes(&a.height(h)?.record).unwrap();
        accumulator.push_replay(&record)?;
    }
    accumulator.finish()?;
    // Another obligations commitment is not the records'.
    let mut other = manifest.clone();
    other.authListCommitment = B256::repeat_byte(9);
    let mut accumulator = ReplayAccumulator::new(&other, domain)?;
    for h in 1..=LAST {
        let record = ReplayInputs::from_ssz_bytes(&a.height(h)?.record).unwrap();
        accumulator.push_replay(&record)?;
    }
    assert!(accumulator.finish().is_err());

    // The signature side: the archive's signatures are of the obligations
    // the replay derived from the parent roles, and of no other list.
    let signatures = signature_input(a, out, v.authAfter)?;
    assert_eq!(
        metis_signature::verify(&signatures)?.as_slice(),
        signatures.journal
    );
    let other = signature_input(a, out, B256::repeat_byte(9))?;
    assert!(metis_signature::verify(&other).is_err());
    Ok(())
}

/// The replay pins the profiles: a record that names another source protocol
/// profile or execution profile than the configuration gives for its height
/// is rejected, whatever it is signed with.
#[test]
fn rejects_another_profile() -> Result<()> {
    use ssz::Encode;
    let a = archive();
    let run = |change: &dyn Fn(&mut ReplayInputs)| -> Result<RangeOutput> {
        let mut input = input(a.genesis()?, 1..=1, a0()?)?;
        let mut record = ReplayInputs::from_ssz_bytes(&input.heights[0].record).unwrap();
        change(&mut record);
        input.heights[0].record = record.as_ssz_bytes();
        replay(&input)
    };
    run(&|_| {})?;
    for (what, change) in [
        (
            "source protocol profile",
            (&|r: &mut ReplayInputs| r.open.protocol_profile[0] ^= 1) as &dyn Fn(&mut ReplayInputs),
        ),
        ("execution profile", &|r| r.open.execution_profile[0] ^= 1),
        ("network", &|r| r.open.instance[0] ^= 1),
    ] {
        assert_eq!(
            run(change).unwrap_err().to_string(),
            "signed instance or profile mismatch",
            "{what}"
        );
    }
    // The configured execution profile must be the protocol's.
    let mut other = input(a.genesis()?, 1..=1, a0()?)?;
    other.config.execution_profile.0[0] ^= 1;
    assert_eq!(
        replay(&other).unwrap_err().to_string(),
        "unsupported Genesis execution profile"
    );
    Ok(())
}

/// The obligations commitment is a fold from the given start: the same
/// heights from another start end elsewhere, and every height moves it.
#[test]
fn obligations_fold_from_the_given_start() -> Result<()> {
    use metis_protocol::signature_batch::append_auth_height;
    let a = archive();
    let whole = &whole().public_values;
    let domain = BlockIDDomain(Hash(domain(b"METIS_BLOCK_ID")));
    // Height by height, over the roots Metis derives from the records.
    let mut auth = a0()?.1;
    let mut steps = vec![auth];
    for h in 1..=LAST {
        let record = ReplayInputs::from_ssz_bytes(&a.height(h)?.record).unwrap();
        auth = append_auth_height(auth, h, &record.auth_roots(domain)?)?;
        steps.push(auth);
    }
    assert_eq!(auth, whole.authAfter);
    steps.sort();
    steps.dedup();
    assert_eq!(steps.len() as u64, LAST + 1);

    let other = replay(&input(a.genesis()?, 1..=LAST, (a0()?.0, middle().1))?)?;
    assert_eq!(other.public_values.authBefore, middle().1);
    assert_ne!(other.public_values.authAfter, whole.authAfter);
    // The start is committed as given and changes nothing else.
    assert_eq!(other.public_values.post, whole.post);
    assert_eq!(other.public_values.accumulatorAfter, whole.accumulatorAfter);
    Ok(())
}

/// Splitting the Batch at `SPLIT` gives two range proofs that chain into the
/// whole one, and the aggregation accepts them with the Batch's DA values
/// and signature journal.
#[test]
fn split_batch_aggregates() -> Result<()> {
    let a = archive();
    let whole = &whole().public_values;
    let first = replay(&input(a.genesis()?, 1..=SPLIT, a0()?)?)?;
    let (r1, _) = (&first.public_values, ());
    let second = replay(&resumed((r1.accumulatorAfter, r1.authAfter))?)?;
    let r2 = &second.public_values;
    assert_eq!(r1.post, r2.parent);
    assert_eq!(r1.parent, whole.parent);
    assert_eq!(r2.post, whole.post);
    assert_eq!(r2.accumulatorAfter, whole.accumulatorAfter);
    assert_eq!(r2.authAfter, whole.authAfter);
    assert_ne!(r1.authAfter, whole.authAfter);

    let da = DaPublicValues {
        network: whole.network,
        instance: whole.instance,
        sourceProtocolProfile: source_profile(a)?,
        daCodecVersion: 1,
        blockIdDomain: domain(b"METIS_BLOCK_ID").into(),
        batch: batch(),
        startHeight: 1,
        endHeight: LAST,
        parentBlockId: whole.parent.consensusBlockID,
        lastBlockId: whole.post.consensusBlockID,
        replay: whole.accumulatorAfter,
        authListCommitment: whole.authAfter,
        blobCount: 1,
    };
    // The journal the signature program proves for the archive's records.
    let signatures = signature_input(a, self::whole(), whole.authAfter)?;
    let journal = metis_signature::verify(&signatures)?.to_vec();
    // The vector's L1 state is not at hand, so without the publications.
    let input = AggregationInput {
        da_vkey: [1; 8],
        signature_vkey: [3; 8],
        range_vkey: [2; 8],
        da: vec![da.abi_encode()],
        signatures: vec![journal],
        ranges: vec![r1.abi_encode(), r2.abi_encode()],
        facts: vec![first.facts.clone(), second.facts.clone()],
        history: history(&self::whole().facts)?,
        ..Default::default()
    };
    let settlement = aggregate_proofs(&input, |_, _| {})?;
    let checkpoint = history(&self::whole().facts)?.checkpoint;
    assert_eq!(
        settlement.historyCheckpointID,
        checkpoint_id(
            checkpoint.network.into(),
            checkpoint.instance.into(),
            checkpoint.epoch,
            checkpoint.header.slot,
            checkpoint.header.root(),
            checkpoint.header.state_root.into(),
            checkpoint.profile.into(),
        )
    );
    assert_eq!(settlement.parent, whole.parent);
    assert_eq!(settlement.post, whole.post);
    assert_eq!(settlement.replay, whole.accumulatorAfter);
    assert_eq!(settlement.profile, B256::repeat_byte(0x22));

    // A second range that does not continue the first's obligations, and a
    // DA proof under another source profile, whose initial commitment the
    // range proofs do not start from.
    let loose = replay(&resumed((r1.accumulatorAfter, middle().1))?)?;
    let mut broken = input.clone();
    broken.ranges[1] = loose.public_values.abi_encode();
    assert!(aggregate_proofs(&broken, |_, _| {}).is_err());
    let mut broken = input.clone();
    let mut other = da.clone();
    other.sourceProtocolProfile = B256::repeat_byte(0x33);
    broken.da[0] = other.abi_encode();
    let mut journal = SignatureJournal::decode(&input.signatures[0])?;
    journal.source_profile = other.sourceProtocolProfile;
    broken.signatures[0] = journal.encode();
    assert!(aggregate_proofs(&broken, |_, _| {}).is_err());
    Ok(())
}

/// The facts of the archive's replay are authenticated along its real L1
/// execution chain, and only as that chain has them.
#[test]
fn facts_authenticate_under_a_checkpoint() -> Result<()> {
    let facts = &whole().facts;
    fn refs(facts: &[Vec<u8>]) -> Vec<&[u8]> {
        facts.iter().map(Vec::as_slice).collect()
    }
    let full = history(facts)?;
    // Slots 64, 96 and 128 carry execution blocks 31, 63 and 95.
    assert_eq!(full.headers.len(), 65);
    assert_eq!(full.checkpoint.header.slot, 128);
    authenticate_history(&full, &refs(facts), u64::MAX)?;
    let rejects = |w: &HistoryWitness, facts: &[Vec<u8>], gloas: u64, what: &str| {
        assert!(
            authenticate_history(w, &refs(facts), gloas).is_err(),
            "accepted: {what}"
        );
    };

    // An older checkpoint cannot authenticate a newer fact.
    let evidence = evidence(archive(), &SOURCES);
    let older = finalized(&evidence[1]);
    let mut w = full.clone();
    w.checkpoint = witness::checkpoint(older, B256::ZERO, B256::ZERO, B256::ZERO, 3, u64::MAX)?;
    w.headers.drain(..32);
    rejects(&w, facts, u64::MAX, "fact newer than the checkpoint");
    // It authenticates the two facts it covers, the newer one as its own block.
    w.beacons.pop();
    authenticate_history(&w, &refs(&facts[..2]), u64::MAX)?;

    // A fact naming another execution block, Beacon block or slot.
    for (at, what) in [(71, "execution hash"), (39, "Beacon root"), (7, "slot")] {
        for i in 0..facts.len() {
            let mut facts = facts.clone();
            facts[i][at] ^= 1;
            rejects(&full, &facts, u64::MAX, what);
        }
    }
    // A fact pairing a Beacon block with the execution block below its own.
    let mut shifted = facts.clone();
    let below = alloy_primitives::keccak256(&full.headers[33]);
    shifted[1][40..].copy_from_slice(below.as_slice());
    rejects(&full, &shifted, u64::MAX, "neighbouring execution block");

    // A broken or incomplete header chain.
    let mut w = full.clone();
    w.headers.swap(10, 11);
    rejects(&w, facts, u64::MAX, "unlinked headers");
    let mut w = full.clone();
    w.headers.pop();
    rejects(&w, facts, u64::MAX, "chain short of the oldest fact");
    let mut w = full.clone();
    w.headers.remove(0);
    rejects(&w, facts, u64::MAX, "chain not starting at the checkpoint");

    // The checkpoint's execution block is bound to its Beacon block body.
    let mut w = full.clone();
    w.checkpoint.execution_branch[0][0] ^= 1;
    rejects(&w, facts, u64::MAX, "execution branch");
    let mut w = full.clone();
    w.checkpoint.execution_branch.pop();
    rejects(&w, facts, u64::MAX, "short execution branch");

    // The checkpoint block is read as a block of its fork.
    rejects(&full, facts, 128, "Fulu checkpoint read as a Gloas one");
    authenticate_history(&full, &refs(facts), 129)?;
    Ok(())
}

/// The replay of an L1 that activates Gloas at slot 192: its sources are the
/// Fulu block of slot 64 and the Gloas blocks of slots 192 and 224.
#[test]
fn gloas_facts_authenticate() -> Result<()> {
    const GLOAS: u64 = 192;
    fn refs(facts: &[Vec<u8>]) -> Vec<&[u8]> {
        facts.iter().map(Vec::as_slice).collect()
    }
    let a = Archive::open(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/gloas-history.tar.gz"),
    )?;
    let before = initial(&a)?;
    let out = replay(&RangeInput {
        config: a.config()?,
        settlement_instance: B256::repeat_byte(0x11),
        settlement_profile: B256::repeat_byte(0x22),
        batch: batch(),
        accumulator_before: before.0,
        auth_before: before.1,
        start: a.genesis()?,
        heights: (1..=LAST).map(|h| a.height(h)).collect::<Result<_>>()?,
    })?;
    assert_eq!(out.public_values.gloasSlot, GLOAS);
    let facts = &out.facts;
    let slots: Vec<u64> = facts
        .iter()
        .map(|f| Fact::decode(f).unwrap().slot)
        .collect();
    assert_eq!(slots, [64, 192, 224]);

    let evidence = evidence(&a, &SOURCES);
    let full = history_of(&evidence, facts, GLOAS)?;
    // The checkpoint, the Gloas block of slot 224, proves the parent of its
    // bid's block: execution block 223, not the block it bids on.
    let bid: serde_json::Value = serde_json::from_slice(a.read("bid.json")?)?;
    let hash = |key: &str| serde_json::from_value::<B256>(bid[key].clone()).unwrap();
    assert_eq!(full.checkpoint.header.slot, 224);
    assert_eq!(
        B256::from(full.checkpoint.execution),
        hash("parent_block_hash")
    );
    assert_ne!(hash("block_hash"), hash("parent_block_hash"));
    assert_eq!(full.checkpoint.execution_branch.len(), 11);
    // Blocks 223 down to 64, and one Beacon header: the Fulu fact's.
    assert_eq!((full.headers.len(), full.beacons.len()), (160, 1));
    authenticate_history(&full, &refs(facts), GLOAS)?;

    let rejects = |w: &HistoryWitness, facts: &[Vec<u8>], gloas: u64, what: &str| {
        assert!(
            authenticate_history(w, &refs(facts), gloas).is_err(),
            "accepted: {what}"
        );
    };
    rejects(
        &full,
        facts,
        u64::MAX,
        "Gloas checkpoint read as a Fulu one",
    );
    // The checkpoint cannot prove the block its bid is on.
    let mut w = full.clone();
    w.checkpoint.execution = hash("block_hash").0;
    rejects(&w, facts, GLOAS, "the bid's block");
    for i in 0..facts.len() {
        let mut changed = facts.clone();
        changed[i][71] ^= 1;
        rejects(&full, &changed, GLOAS, "execution hash");
    }
    // Every fact is bound to its Beacon block and slot: the Gloas facts along
    // the 32 Beacon headers of slots 223 to 192 below the checkpoint.
    assert_eq!(full.ancestors.len(), 32);
    for i in 0..facts.len() {
        for byte in [7, 39] {
            let mut changed = facts.clone();
            changed[i][byte] ^= 1;
            rejects(&full, &changed, GLOAS, "slot or Beacon root");
        }
    }
    let mut w = full.clone();
    w.ancestors.pop();
    rejects(
        &w,
        facts,
        GLOAS,
        "Beacon headers short of the oldest Gloas fact",
    );

    // The fork boundary: the Fulu block of slot 191 carries the last payload
    // before Gloas, execution block 191. It is not a source of the replay, so
    // its fact is made here from the archive's headers.
    let first = self::evidence(&a, &["evidence.json", "1.history.json"]);
    let block = witness::beacon_header(&first[1]["Beacon"][0])?;
    assert_eq!(block.slot, GLOAS - 1);
    let mut w = history_of(&first, &[], GLOAS)?;
    assert_eq!(w.checkpoint.header.slot, GLOAS);
    let last = [Fact {
        slot: block.slot,
        beacon: block.root(),
        execution: w.checkpoint.execution.into(),
    }
    .encode()];
    // Under the first Gloas checkpoint it is the checkpoint L1 block, with
    // no header above it.
    w.headers.truncate(1);
    w.beacons = vec![block.clone()];
    authenticate_history(&w, &refs(&last), GLOAS)?;
    // Under a later one the first Gloas payload names it.
    let mut later = full.clone();
    later.headers.truncate(33);
    later.beacons = vec![block.clone()];
    later.ancestors.clear();
    authenticate_history(&later, &refs(&last), GLOAS)?;
    // Not the Fulu block before it.
    let before = witness::beacon_header(&first[1]["Beacon"][1])?;
    let mut wrong = Fact::decode(&last[0])?;
    (wrong.slot, wrong.beacon) = (before.slot, before.root());
    for mut witness in [w.clone(), later.clone()] {
        witness.beacons = vec![before.clone()];
        rejects(&witness, &[wrong.encode()], GLOAS, "another Fulu block");
    }

    // A Fulu checkpoint served in the Gloas format: slot 160, whose own
    // payload is execution block 160. It covers the Fulu fact only.
    let transition = self::evidence(&a, &["evidence.json", "transition.history.json"]);
    let w = history_of(&transition, &facts[..1], GLOAS)?;
    assert_eq!(w.checkpoint.header.slot, 160);
    assert_eq!(w.checkpoint.execution_branch.len(), 9);
    authenticate_history(&w, &refs(&facts[..1]), GLOAS)?;
    rejects(&w, facts, GLOAS, "facts newer than the checkpoint");
    Ok(())
}

/// A resumed range must supply the pending source's History again, and must
/// claim the L1 source the parent CL state publishes.
#[test]
fn resume_checks() -> Result<()> {
    let before = middle();
    let mut input = resumed(before)?;
    input.heights[0].history = None;
    assert_eq!(
        replay(&input).unwrap_err().to_string(),
        "missing authenticated publication"
    );

    let mut input = resumed(before)?;
    let Start::Parent(resume) = &mut input.start else {
        unreachable!()
    };
    resume.published.slot += 1;
    assert!(replay(&input).is_err());

    let mut input = resumed(before)?;
    let Start::Parent(resume) = &mut input.start else {
        unreachable!()
    };
    resume.header[0] ^= 1;
    assert!(replay(&input).is_err());

    // The execution header is the one the parent header names: it gives the
    // execution height and state root of the parent.
    let mut input = resumed(before)?;
    let Start::Parent(resume) = &mut input.start else {
        unreachable!()
    };
    let at = resume.execution_header.len() - 1;
    resume.execution_header[at] ^= 1;
    assert_eq!(
        replay(&input).unwrap_err().to_string(),
        "parent execution header mismatch"
    );
    let mut input = resumed(before)?;
    let Start::Parent(resume) = &mut input.start else {
        unreachable!()
    };
    resume.execution_header.clear();
    assert!(replay(&input).is_err());
    Ok(())
}

/// A resumed range commits to its starting parent L1 anchor, as a Genesis range
/// does, besides the sources its History authenticates.
#[test]
fn resumed_range_keeps_parent_fact() -> Result<()> {
    let (parent, _) = archive().replay_to(SPLIT)?;
    let out = replay(&resumed(middle())?)?;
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

/// The openings a Metis node exports at each height of the archive
/// (`metis_getReplayParent`): the result header, the execution header it
/// names, the published L1 source leaf under the consensus root, and
/// L1Origin's latest record under the execution root.
fn exported_resume(
    parent: u64,
    replay: &metis_execution_stf::replay::RangeReplay,
) -> Result<Start> {
    let all: serde_json::Value =
        serde_json::from_str(include_str!("data/source-history-resume.json"))?;
    let bytes = |v: &serde_json::Value| -> Result<Vec<u8>> {
        Ok(v.as_str()
            .context("not a string")?
            .parse::<alloy_primitives::Bytes>()?
            .to_vec())
    };
    let at = &all[parent.to_string()];
    let Start::Parent(mut resume) = archive().start_after(parent, replay)? else {
        unreachable!()
    };
    // The node serves the same result header and execution header as the
    // archive's records and witnesses give.
    assert_eq!(resume.header, bytes(&at["header"])?);
    assert_eq!(resume.execution_header, bytes(&at["executionHeader"])?);
    resume.source_frontier = bytes(&at["sourceFrontier"])?;
    resume.origin_nodes = at["originNodes"]
        .as_array()
        .context("no origin nodes")?
        .iter()
        .map(bytes)
        .collect::<Result<_>>()?;
    Ok(Start::Parent(resume))
}

/// A range resumed where no source is pending, whose heights supply no
/// History, still commits the L1 source its parent publishes. Without that
/// Fact it would commit none, and the checkpoint of its settlement would
/// authenticate nothing.
///
/// The witness of the next height does not open the source leaf here, so
/// the openings are the ones the node exports at the parent.
#[test]
fn resumed_range_without_history_keeps_parent_fact() -> Result<()> {
    let a = archive();
    let parent = LAST - 1;
    let (cursor, _) = a.replay_to(parent)?;
    assert!(
        cursor.pending().is_none(),
        "a source is pending at the parent"
    );
    let before = middle();
    let input = input(exported_resume(parent, &cursor)?, LAST..=LAST, before)?;
    assert!(input.heights.iter().all(|h| h.history.is_none()));

    let out = replay(&input)?;
    assert_eq!(out.facts, vec![metis_range::fact(cursor.published())]);
    assert_eq!(
        out.public_values.historyFactsDigest,
        metis_aggregation::history_facts_digest(&out.facts)
    );

    // The same range from the witness of the next height cannot start.
    let mut from_witness = input.clone();
    from_witness.start = a.start_after(parent, &cursor)?;
    assert_eq!(
        replay(&from_witness).unwrap_err().to_string(),
        "missing native witness path"
    );

    // A source the parent does not publish is rejected under the exported opening.
    let mut other = input;
    let Start::Parent(resume) = &mut other.start else {
        unreachable!()
    };
    resume.published.slot += 1;
    assert!(replay(&other).is_err());
    Ok(())
}

/// With the exported openings a replay resumes after every height of the
/// archive, and ends where the replay from Genesis does.
#[test]
fn resumes_after_every_height() -> Result<()> {
    let a = archive();
    let whole = &whole().public_values;
    for parent in 1..LAST {
        let (cursor, pending) = a.replay_to(parent)?;
        let mut input = input(
            exported_resume(parent, &cursor)?,
            parent + 1..=LAST,
            middle(),
        )?;
        if cursor.pending().is_some() && input.heights[0].history.is_none() {
            input.heights[0].history = pending;
        }
        let out = replay(&input)?;
        assert_eq!(out.public_values.post, whole.post, "resumed after {parent}");
    }
    Ok(())
}
