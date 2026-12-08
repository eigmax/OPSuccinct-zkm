//! Aggregation checks on a two-Batch settlement whose first Batch is split
//! into two range proofs, and vectors shared with Metis and Solidity.
use alloy_primitives::{Address, B256, U256, address, b256, keccak256};
use alloy_sol_types::SolValue;
use metis_aggregation::{
    AggregationInput, BATCHES_TAG, Fact, HistoryWitness, OutboxCheckpoint, REPLAYS_TAG,
    RangePublicValues, SettlementPublicValues, StateAnchor, aggregate, authenticate_history,
    chain_digest, check_anchors,
    history::checkpoint_id,
    history_facts_digest, replay_init, vkey_commitment,
    witness::{SyntheticL1, SyntheticSettlement},
};
use metis_da::{DaPublicValues, Manifest};
use std::sync::OnceLock;

/// Slot of the checkpoint the scenario's facts are authenticated under.
const CHECKPOINT: u64 = 8;

fn l1() -> &'static SyntheticL1 {
    static L1: OnceLock<SyntheticL1> = OnceLock::new();
    L1.get_or_init(|| SyntheticL1::with_state(12, u64::MAX, &[], state().witness(&[]).0))
}

const SETTLEMENT: Address = address!("00000000000000000000000000000000005e771e");
/// The Batches the settlement registered, each with the blobs of its
/// publications.
const PUBLISHED: [(u64, u64, &[u32]); 3] = [(10, 19, &[2, 1]), (20, 25, &[1]), (26, 30, &[3, 2])];

fn manifest(start: u64, end: u64) -> Manifest {
    let blobs = PUBLISHED
        .iter()
        .find(|(s, e, _)| (*s, *e) == (start, end))
        .map_or(1, |(_, _, lengths)| lengths.iter().sum::<u32>() as u64);
    Manifest {
        networkInstanceId: h("network", 0),
        settlementProfileId: h("profile", 0),
        sourceProtocolProfileId: h("source", 0),
        daCodecVersion: 1,
        startHeight: start,
        endHeight: end,
        parentBlockId: h("block", start - 1),
        lastBlockId: h("block", end),
        replayCommitment: h("replay", start),
        encodedLength: blobs,
        blobVersionedHashes: (0..blobs).map(|i| h("blob", start * 1000 + i)).collect(),
    }
}

/// The L1 state: the settlement among 500 other accounts, its registrations
/// and publications among 500 other slots.
fn state() -> &'static SyntheticSettlement {
    static STATE: OnceLock<SyntheticSettlement> = OnceLock::new();
    STATE.get_or_init(|| {
        let batches = PUBLISHED
            .iter()
            .map(|(start, end, lengths)| (manifest(*start, *end).abi_encode(), lengths.to_vec()))
            .collect();
        SyntheticSettlement::new(SETTLEMENT, h("instance", 0), batches, 500, 500)
    })
}

const DA_VKEY: [u32; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
const RANGE_VKEY: [u32; 8] = [9, 10, 11, 12, 13, 14, 15, 16];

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

fn da(start: u64, end: u64) -> DaPublicValues {
    DaPublicValues {
        network: h("network", 0),
        instance: h("instance", 0),
        profile: h("profile", 0),
        sourceProtocolProfile: h("source", 0),
        daCodecVersion: 1,
        blockIdDomain: h("domain", 0),
        batch: manifest(start, end).id(),
        startHeight: start,
        endHeight: end,
        parentBlockId: h("block", start - 1),
        lastBlockId: h("block", end),
        replay: h("replay", start),
    }
}

/// A range proof of `start..=end` inside `batch`, its accumulator running
/// from `before` to `after`.
fn range(
    batch: &DaPublicValues,
    start: u64,
    end: u64,
    before: B256,
    after: B256,
) -> RangePublicValues {
    RangePublicValues {
        network: batch.network,
        instance: batch.instance,
        profile: batch.profile,
        batch: batch.batch,
        rollupConfigHash: h("rollup", 0),
        startHeight: start,
        endHeight: end,
        accumulatorBefore: before,
        accumulatorAfter: after,
        historyFactsDigest: history_facts_digest(&facts(start)),
        gloasSlot: u64::MAX,
        parent: anchor(start - 1),
        post: anchor(end),
    }
}

fn facts(start: u64) -> Vec<Vec<u8>> {
    // Every range starts from the source of slot 2 and switches to one of its
    // own: slot 3, 4, 5 or 6. The lists are ascending.
    vec![l1().fact(2).encode(), l1().fact(start / 5 + 1).encode()]
}

/// The slots of the merged facts, ascending.
fn slots(facts: &[Vec<Vec<u8>>]) -> Vec<u64> {
    let mut slots: Vec<u64> = facts
        .iter()
        .flatten()
        .filter_map(|f| Fact::decode(f).ok())
        .map(|f| f.slot)
        .collect();
    slots.sort_unstable();
    slots.dedup();
    slots
}

fn a0(d: &DaPublicValues) -> B256 {
    replay_init(d.network, d.startHeight, d.endHeight, d.parentBlockId)
}

/// Batches H10..=19 (ranges 10..=14, 15..=19) and H20..=25 (one range).
struct Scenario {
    das: Vec<DaPublicValues>,
    ranges: Vec<RangePublicValues>,
    facts: Vec<Vec<Vec<u8>>>,
}

fn scenario() -> Scenario {
    let (b1, b2) = (da(10, 19), da(20, 25));
    let mid = h("accumulator", 14);
    let ranges = vec![
        range(&b1, 10, 14, a0(&b1), mid),
        range(&b1, 15, 19, mid, b1.replay),
        range(&b2, 20, 25, a0(&b2), b2.replay),
    ];
    Scenario {
        das: vec![b1, b2],
        ranges,
        facts: vec![facts(10), facts(15), facts(20)],
    }
}

impl Scenario {
    fn input(&self) -> AggregationInput {
        AggregationInput {
            da_vkey: DA_VKEY,
            range_vkey: RANGE_VKEY,
            da: self.das.iter().map(DaPublicValues::encode).collect(),
            ranges: self.ranges.iter().map(RangePublicValues::encode).collect(),
            facts: self.facts.clone(),
            history: l1().witness(CHECKPOINT, &slots(&self.facts)),
            settlement: SETTLEMENT.into(),
            publications: state().witness(&self.published()).1,
        }
    }

    /// Indices in [`PUBLISHED`] of the scenario's Batches that are in it.
    fn published(&self) -> Vec<usize> {
        self.das
            .iter()
            .filter_map(|d| {
                PUBLISHED
                    .iter()
                    .position(|(start, end, _)| manifest(*start, *end).id() == d.batch)
            })
            .collect()
    }

    fn run(&self) -> anyhow::Result<SettlementPublicValues> {
        aggregate(&self.input(), |_, _| {})
    }

    fn rejects(&self, what: &str) {
        assert!(self.run().is_err(), "accepted: {what}");
    }
}

/// The registered ID of a witness's checkpoint.
fn id(history: &HistoryWitness) -> B256 {
    let c = &history.checkpoint;
    checkpoint_id(
        c.network.into(),
        c.instance.into(),
        c.epoch,
        c.header.slot,
        c.header.root(),
        c.header.state_root.into(),
        c.profile.into(),
    )
}

#[test]
fn aggregates_two_batches() {
    let s = scenario();
    let mut verified = Vec::new();
    let input = s.input();
    let out = aggregate(&input, |vkey, bytes| verified.push((*vkey, bytes.to_vec()))).unwrap();

    // Every sub-proof is verified under its program's key, with its exact bytes.
    let expected: Vec<_> = input
        .da
        .iter()
        .map(|b| (DA_VKEY, b.clone()))
        .chain(input.ranges.iter().map(|b| (RANGE_VKEY, b.clone())))
        .collect();
    assert_eq!(verified, expected);

    let (b1, b2) = (&s.das[0], &s.das[1]);
    assert_eq!(
        out,
        SettlementPublicValues {
            network: b1.network,
            instance: b1.instance,
            settlement: SETTLEMENT,
            profile: b1.profile,
            batch: chain_digest(BATCHES_TAG, &[b1.batch, b2.batch]).unwrap(),
            replay: chain_digest(REPLAYS_TAG, &[b1.replay, b2.replay]).unwrap(),
            historyCheckpointID: id(&input.history),
            rollupConfigHash: h("rollup", 0),
            rangeVkeyCommitment: vkey_commitment(&RANGE_VKEY),
            daVkeyCommitment: vkey_commitment(&DA_VKEY),
            parent: anchor(9),
            post: anchor(25),
        }
    );
}

#[test]
fn one_batch_keeps_its_own_values() {
    let mut s = scenario();
    s.das.truncate(1);
    s.ranges.truncate(2);
    s.facts.truncate(2);
    let out = s.run().unwrap();
    let b1 = &s.das[0];
    assert_eq!((out.batch, out.replay), (b1.batch, b1.replay));
    assert_eq!(out.post, anchor(19));
}

/// A change that must make aggregation fail.
type Change = Box<dyn Fn(&mut Scenario)>;

#[test]
fn rejects_broken_links() {
    let base = scenario();
    let cases: Vec<(&str, Change)> = vec![
        ("no Batch", Box::new(|s| s.das.clear())),
        (
            "no range proof",
            Box::new(|s| {
                s.ranges.clear();
                s.facts.clear();
            }),
        ),
        (
            "missing facts list",
            Box::new(|s| {
                s.facts.pop();
            }),
        ),
        ("Batch height gap", Box::new(|s| s.das[1].startHeight = 21)),
        (
            "Batch BlockID link",
            Box::new(|s| s.das[1].parentBlockId = h("other", 0)),
        ),
        (
            "other source profile",
            Box::new(|s| s.das[1].sourceProtocolProfile = h("other", 0)),
        ),
        (
            "other network",
            Box::new(|s| s.das[1].network = h("other", 0)),
        ),
        (
            "other instance in a range",
            Box::new(|s| s.ranges[2].instance = h("other", 0)),
        ),
        (
            "other rollup config",
            Box::new(|s| s.ranges[1].rollupConfigHash = h("other", 0)),
        ),
        (
            "range starts after A0",
            Box::new(|s| s.ranges[0].accumulatorBefore = h("other", 0)),
        ),
        (
            "range starts late",
            Box::new(|s| {
                s.ranges[0].startHeight = 11;
                s.ranges[0].parent = anchor(10);
            }),
        ),
        (
            "range parent off the Batch parent",
            Box::new(|s| s.ranges[0].parent.consensusBlockID = h("other", 0)),
        ),
        (
            "accumulator gap inside a Batch",
            Box::new(|s| s.ranges[1].accumulatorBefore = h("other", 0)),
        ),
        (
            "range ends before the Batch",
            Box::new(|s| s.ranges[1].accumulatorAfter = h("other", 0)),
        ),
        (
            "last BlockID",
            Box::new(|s| {
                s.ranges[1].post.consensusBlockID = h("other", 0);
                s.ranges[2].parent.consensusBlockID = h("other", 0);
            }),
        ),
        (
            "last BlockID of the last Batch",
            Box::new(|s| s.ranges[2].post.consensusBlockID = h("other", 0)),
        ),
        (
            "state differs across the Batch boundary",
            Box::new(|s| s.ranges[2].parent.executionStateRoot = h("other", 0)),
        ),
        (
            "state differs inside a Batch",
            Box::new(|s| s.ranges[1].parent.outbox.count += 1),
        ),
        (
            "range of another Batch",
            Box::new(|s| s.ranges[1].batch = s.das[1].batch),
        ),
        (
            "Batch without range proofs",
            Box::new(|s| {
                s.ranges.truncate(2);
                s.facts.truncate(2);
            }),
        ),
        (
            "range proof beyond the last Batch",
            Box::new(|s| {
                // Continues the last state, so only the coverage check rejects it.
                let next = da(26, 30);
                s.ranges.push(range(&next, 26, 30, a0(&next), next.replay));
                s.facts.push(facts(26));
            }),
        ),
        (
            "range heights against its anchors",
            Box::new(|s| s.ranges[2].post.consensusHeight = 24),
        ),
        ("facts digest", Box::new(|s| s.facts[0].push(vec![9]))),
        (
            "unsorted facts",
            Box::new(|s| {
                s.facts[0].reverse();
                s.ranges[0].historyFactsDigest = history_facts_digest(&s.facts[0]);
            }),
        ),
        (
            "Gloas slot differs",
            Box::new(|s| s.ranges[1].gloasSlot = u64::MAX - 1),
        ),
        (
            // The checkpoint's branch then has the wrong depth.
            "Gloas slot below a Fulu checkpoint",
            Box::new(|s| s.ranges.iter_mut().for_each(|r| r.gloasSlot = CHECKPOINT)),
        ),
        (
            "two facts of one slot",
            Box::new(|s| {
                let mut other = l1().fact(3);
                other.execution = l1().fact(4).execution;
                s.facts[1].insert(1, other.encode());
                s.ranges[1].historyFactsDigest = history_facts_digest(&s.facts[1]);
            }),
        ),
    ];
    for (what, change) in cases {
        let mut s = scenario();
        change(&mut s);
        s.rejects(what);
    }
    base.run().unwrap();

    // Noncanonical public values bytes.
    let mut input = base.input();
    input.ranges[0].push(0);
    assert!(aggregate(&input, |_, _| {}).is_err());
    let mut input = base.input();
    input.da[0].push(0);
    assert!(aggregate(&input, |_, _| {}).is_err());
}

/// A change to a history witness.
type Tamper<'a> = &'a dyn Fn(&mut HistoryWitness);

/// The merged facts are authenticated under the witness's checkpoint, whose
/// ID is committed.
#[test]
fn history_is_authenticated() {
    let s = scenario();
    let run = |change: Tamper| {
        let mut input = s.input();
        change(&mut input.history);
        aggregate(&input, |_, _| {}).map(|out| (out.historyCheckpointID, id(&input.history)))
    };
    let (committed, expected) = run(&|_| {}).unwrap();
    assert_eq!(committed, expected);

    // The guest does not know which checkpoints are registered: a changed
    // preimage gives another ID, which `L1Settlement` finds unregistered.
    for change in [
        (&|w: &mut HistoryWitness| w.checkpoint.network[0] ^= 1) as Tamper,
        &|w| w.checkpoint.instance[0] ^= 1,
        &|w| w.checkpoint.profile[0] ^= 1,
        &|w| w.checkpoint.epoch += 1,
        &|w| w.checkpoint.header.slot += 1,
        &|w| w.checkpoint.header.state_root[0] ^= 1,
    ] {
        let (committed, expected) = run(change).unwrap();
        assert_eq!(committed, expected);
        assert_ne!(committed, run(&|_| {}).unwrap().0);
    }

    // The newest fact's own block as the checkpoint, and a much later one.
    let merged = slots(&s.facts);
    for checkpoint in [5, 11] {
        run(&|w| *w = l1().witness(checkpoint, &merged)).unwrap();
    }
    // A checkpoint older than a fact.
    assert!(run(&|w| *w = l1().witness(4, &merged)).is_err());

    let rejected: [(&str, Tamper); 9] = [
        ("checkpoint block body", &|w| {
            w.checkpoint.header.body_root[0] ^= 1
        }),
        ("checkpoint execution block", &|w| {
            w.checkpoint.execution[0] ^= 1
        }),
        ("execution branch", &|w| {
            w.checkpoint.execution_branch[3][0] ^= 1
        }),
        ("header bytes", &|w| w.headers[2][40] ^= 1),
        ("missing header", &|w| {
            w.headers.remove(1);
        }),
        ("headers below the oldest fact", &|w| {
            *w = l1().witness(CHECKPOINT, &[1, 2, 3, 4, 5]);
            w.beacons.remove(0);
        }),
        ("missing Beacon header", &|w| {
            w.beacons.pop();
        }),
        ("another Beacon header", &|w| w.beacons.swap(0, 1)),
        ("Beacon header of another slot", &|w| w.beacons[1].slot += 1),
    ];
    for (what, change) in rejected {
        assert!(run(change).is_err(), "accepted: {what}");
    }
}

/// From Gloas on a Beacon block proves the parent of its bid's block, and a
/// fact's Beacon side is not authenticated.
/// Every Batch must be registered and its blobs covered once by recorded
/// publications, in the settlement's storage under the checkpoint L1 block's
/// state root.
#[test]
fn publications_are_authenticated() {
    let s = scenario();
    let run = |change: &dyn Fn(&mut AggregationInput)| {
        let mut input = s.input();
        change(&mut input);
        aggregate(&input, |_, _| {}).map(|out| out.settlement)
    };
    // Each case is rejected by the check it is about.
    let rejects = |what: &str, why: &str, change: &dyn Fn(&mut AggregationInput)| {
        let error = format!("{:#}", run(change).expect_err(what));
        assert!(error.contains(why), "{what}: {error}");
    };
    assert_eq!(run(&|_| {}).unwrap(), SETTLEMENT);
    // The first Batch was published by a transaction of 2 blobs and one of 1.
    assert_eq!(s.input().publications.batches[0].publications.len(), 2);

    // The account: another address, another account, a proof under another
    // state root.
    rejects("another settlement", "settlement account proof", &|i| {
        i.settlement[19] ^= 1
    });
    rejects("another storage root", "settlement account proof", &|i| {
        let at = i.publications.account.len() - 40;
        i.publications.account[at] ^= 1;
    });
    rejects(
        "an account proof node changed",
        "settlement account proof",
        &|i| i.publications.account_proof[0][5] ^= 1,
    );
    rejects("no account proof", "settlement account proof", &|i| {
        i.publications.account_proof.clear()
    });
    // The state root is the one of the checkpoint L1 block's header.
    let (root, witness) = state().witness(&[0, 1]);
    let ids = [s.das[0].batch, s.das[1].batch];
    let under = |root| {
        metis_aggregation::authenticate_publications(
            &witness,
            root,
            SETTLEMENT,
            h("instance", 0),
            &ids,
        )
    };
    let header = &s.input().history.headers[0];
    assert_eq!(
        metis_aggregation::publication::state_root(header).unwrap(),
        root
    );
    under(root).unwrap();
    let error = format!("{:#}", under(h("state", 0)).unwrap_err());
    assert!(error.contains("settlement account proof"), "{error}");

    // The Batches: one witness each, in order, with the Batch's own manifest.
    rejects(
        "a Batch without witness",
        "one publication witness per Batch",
        &|i| {
            i.publications.batches.pop();
        },
    );
    rejects(
        "a witness without Batch",
        "one publication witness per Batch",
        &|i| {
            let extra = i.publications.batches[0].clone();
            i.publications.batches.push(extra);
        },
    );
    rejects(
        "witnesses in another order",
        "manifest is not the Batch's",
        &|i| i.publications.batches.swap(0, 1),
    );
    rejects(
        "the manifest of another Batch",
        "manifest is not the Batch's",
        &|i| {
            i.publications.batches[1].manifest = manifest(26, 30).abi_encode();
        },
    );
    rejects("not a manifest", "Batch manifest", &|i| {
        i.publications.batches[0].manifest.pop();
    });

    // The registration: the slot of this Batch, holding its blob count.
    rejects(
        "the registration proof of another Batch",
        "not registered",
        &|i| {
            i.publications.batches[0].registration = i.publications.batches[1].registration.clone();
        },
    );
    rejects("no registration proof", "not registered", &|i| {
        i.publications.batches[0].registration.clear()
    });
    rejects(
        "a Batch the settlement never registered",
        "not registered",
        &|i| {
            // 31..=35 is consecutive to nothing, so replace the second Batch by
            // one of the same heights and another replay commitment.
            let mut other = manifest(20, 25);
            other.replayCommitment = h("replay", 99);
            let d = &mut s.das.clone()[1];
            d.batch = other.id();
            d.replay = other.replayCommitment;
            i.da[1] = d.encode();
            let mut range = s.ranges[2].clone();
            range.batch = d.batch;
            range.accumulatorAfter = d.replay;
            i.ranges[2] = range.encode();
            i.publications.batches[1].manifest = other.abi_encode();
        },
    );
    rejects(
        "a manifest with one blob more",
        "manifest is not the Batch's",
        &|i| {
            // Its ID is not the Batch's.
            let mut longer = manifest(10, 19);
            longer.blobVersionedHashes.push(h("blob", 0));
            i.publications.batches[0].manifest = longer.abi_encode();
        },
    );

    // The cover: adjacent recorded publications, every blob once.
    rejects("blobs left uncovered", "do not cover", &|i| {
        i.publications.batches[0].publications.pop();
    });
    rejects("no publication", "do not cover", &|i| {
        i.publications.batches[0].publications.clear()
    });
    rejects("a publication twice", "outside the Batch", &|i| {
        let again = i.publications.batches[0].publications[0].clone();
        i.publications.batches[0].publications.insert(0, again);
    });
    rejects("publications in another order", "not recorded", &|i| {
        i.publications.batches[0].publications.swap(0, 1)
    });
    rejects("an empty publication", "outside the Batch", &|i| {
        i.publications.batches[0].publications[1].count = 0
    });
    rejects(
        "a publication past the last blob",
        "outside the Batch",
        &|i| i.publications.batches[0].publications[1].count = 2,
    );
    rejects(
        "blobs split as no transaction carried them",
        "not recorded",
        &|i| {
            let all = &mut i.publications.batches[0].publications;
            (all[0].count, all[1].count) = (1, 2);
        },
    );
    rejects(
        "one publication for the blobs of two",
        "not recorded",
        &|i| {
            let all = &mut i.publications.batches[0].publications;
            all.pop();
            all[0].count = 3;
        },
    );
    rejects("a publication proof node changed", "not recorded", &|i| {
        let node = i.publications.batches[0].publications[0]
            .proof
            .last_mut()
            .unwrap();
        *node.last_mut().unwrap() ^= 1;
    });
    rejects(
        "the publication of another settlement instance",
        "not recorded",
        &|i| {
            // The same blobs published under another instance are another slot.
            let other = SyntheticSettlement::new(
                SETTLEMENT,
                h("instance", 1),
                vec![(manifest(10, 19).abi_encode(), vec![2, 1])],
                500,
                500,
            );
            i.publications.batches[0].publications =
                other.witness(&[0]).1.batches[0].publications.clone();
        },
    );

    // Without the check the same inputs aggregate: nothing else rejects them.
    let mut input = s.input();
    input.publications = Default::default();
    assert!(aggregate(&input, |_, _| {}).is_err());
    assert!(metis_aggregation::aggregate_proofs(&input, |_, _| {}).is_ok());
}

#[test]
fn gloas_history() {
    const GLOAS: u64 = 6;
    let l1 = SyntheticL1::with_gloas(12, GLOAS);
    let run = |checkpoint: u64, facts: &[Fact], gloas: u64| {
        let slots: Vec<u64> = facts.iter().map(|f| f.slot).collect();
        let encoded: Vec<Vec<u8>> = facts.iter().map(Fact::encode).collect();
        let refs: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
        authenticate_history(&l1.witness(checkpoint, &slots), &refs, gloas)
    };
    let facts: Vec<Fact> = [2, 4, 7, 9].map(|slot| l1.fact(slot)).to_vec();
    // A Gloas fact names the block below its slot's: the first Gloas block
    // and the last Fulu block share one.
    assert_eq!(l1.fact(GLOAS).execution, l1.fact(GLOAS - 1).execution);

    // Under a Gloas checkpoint, and the Fulu facts under a Fulu one.
    run(10, &facts, GLOAS).unwrap();
    run(9, &facts, GLOAS).unwrap();
    run(5, &facts[..2], GLOAS).unwrap();
    // The branch of a checkpoint is read at its fork's index.
    assert!(run(10, &facts, u64::MAX).is_err());
    assert!(run(5, &facts[..2], 5).is_err());

    let with = |at: usize, change: &dyn Fn(&mut Fact)| {
        let mut facts = facts.clone();
        change(&mut facts[at]);
        run(10, &facts, GLOAS)
    };
    // A Fulu fact is authenticated whole.
    assert!(with(1, &|f| f.beacon.0[0] ^= 1).is_err());
    assert!(with(1, &|f| f.execution.0[0] ^= 1).is_err());
    // A Gloas fact too: its Beacon block and slot along the Beacon headers
    // below the checkpoint, its execution block along the execution headers.
    assert!(with(2, &|f| f.execution.0[0] ^= 1).is_err());
    assert!(with(3, &|f| f.execution = l1.fact(3).execution).is_err());
    assert!(with(2, &|f| f.beacon.0[0] ^= 1).is_err());
    assert!(with(2, &|f| f.slot += 1).is_err());
    assert!(with(3, &|f| f.beacon = l1.fact(8).beacon).is_err());
    // A fact cannot change fork to get the other check.
    assert!(with(1, &|f| f.slot = GLOAS).is_err());
    assert!(with(2, &|f| f.slot = GLOAS - 1).is_err());
    // Which execution block a Gloas Beacon block builds on is not told here:
    // Gloas blocks can share one, and the range guest checks the pairing.
    with(3, &|f| f.execution = facts[2].execution).unwrap();

    // The Beacon headers run from the checkpoint block's parent down to the
    // oldest Gloas fact, here slots 9 to 7 under the checkpoint of slot 10.
    let slots = [2, 4, 7, 9];
    let encoded: Vec<Vec<u8>> = facts.iter().map(Fact::encode).collect();
    let refs: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
    let full = l1.witness(10, &slots);
    assert_eq!(full.ancestors.len(), 3);
    type Tamper<'a> = &'a dyn Fn(&mut HistoryWitness);
    let cases: [(&str, Tamper); 5] = [
        ("no Beacon ancestors", &|w| w.ancestors.clear()),
        ("ancestors short of the oldest fact", &|w| {
            w.ancestors.pop();
        }),
        ("ancestors past the oldest fact", &|w| {
            w.ancestors = l1.witness(10, &[6]).ancestors
        }),
        ("ancestors out of order", &|w| w.ancestors.swap(0, 1)),
        ("changed ancestor", &|w| w.ancestors[2].slot += 1),
    ];
    for (what, tamper) in cases {
        let mut w = full.clone();
        tamper(&mut w);
        assert!(
            authenticate_history(&w, &refs, GLOAS).is_err(),
            "accepted: {what}"
        );
    }
    // A fact of the checkpoint block itself needs none.
    assert!(l1.witness(9, &[9]).ancestors.is_empty());
    run(9, &[l1.fact(9)], GLOAS).unwrap();

    // The last payload before Gloas is the checkpoint L1 block of the first
    // Gloas checkpoint:
    // that block's parent is the Beacon block carrying it.
    let last = [l1.fact(GLOAS - 1)];
    run(GLOAS, &last, GLOAS).unwrap();
    run(GLOAS + 1, &last, GLOAS).unwrap();
    // Not another Fulu block for that payload, as an older fact would be.
    let mut other = l1.fact(GLOAS - 2);
    other.execution = last[0].execution;
    assert!(run(GLOAS, &[other], GLOAS).is_err());
}

/// Gloas slots that withhold their payload have a Beacon block and no
/// execution block.
#[test]
fn withheld_payloads() {
    const GLOAS: u64 = 6;
    let run = |l1: &SyntheticL1, checkpoint: u64, slots: &[u64]| {
        let encoded: Vec<Vec<u8>> = slots.iter().map(|s| l1.fact(*s).encode()).collect();
        let refs: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
        authenticate_history(&l1.witness(checkpoint, slots), &refs, GLOAS)
    };

    // Slots 8 and 9 withhold: the blocks of 8, 9 and 10 all build on the
    // payload of slot 7, and so do their sources.
    let l1 = SyntheticL1::with_withheld(14, GLOAS, &[8, 9]);
    assert_eq!(l1.fact(8).execution, l1.fact(10).execution);
    assert_ne!(l1.fact(8).execution, l1.fact(11).execution);
    run(&l1, 13, &[2, 4, 8, 9, 10, 12]).unwrap();
    // A checkpoint whose own payload is withheld, or that builds on a
    // withheld slot.
    run(&l1, 9, &[2, 4, 8]).unwrap();
    run(&l1, 10, &[2, 4, 8, 9]).unwrap();
    // The witness holds one header per payload, not per slot: those of
    // slots 12, 11, 10 and 7.
    assert_eq!(l1.witness(13, &[8]).headers.len(), 4);

    // The first Gloas slots withhold: the first payload after the fork names
    // the Beacon block before its own, not the last Fulu block. The Beacon
    // headers of slots 7 and 6 link it down to that block.
    let l1 = SyntheticL1::with_withheld(14, GLOAS, &[GLOAS, GLOAS + 1]);
    run(&l1, 13, &[2, 4, GLOAS, 9]).unwrap();
    let last = [GLOAS - 1];
    let facts = [l1.fact(GLOAS - 1).encode()];
    let refs = [facts[0].as_slice()];
    let full = l1.witness(13, &last);
    assert_eq!(full.bridge.len(), 2);
    authenticate_history(&full, &refs, GLOAS).unwrap();
    // Under a checkpoint below the first payload after the fork, the bridge
    // starts at the checkpoint block's parent.
    assert_eq!(l1.witness(GLOAS + 1, &last).bridge.len(), 1);
    run(&l1, GLOAS + 1, &last).unwrap();
    run(&l1, GLOAS + 2, &last).unwrap();

    type Tamper<'a> = &'a dyn Fn(&mut HistoryWitness);
    let cases: [(&str, Tamper); 5] = [
        ("no bridge", &|w| w.bridge.clear()),
        ("short bridge", &|w| {
            w.bridge.pop();
        }),
        ("bridge out of order", &|w| w.bridge.swap(0, 1)),
        ("changed bridge header", &|w| {
            w.bridge[1].proposer_index += 1
        }),
        ("bridge past the fact", &|w| {
            let below = w.beacons[0].clone();
            w.bridge.push(below)
        }),
    ];
    for (what, tamper) in cases {
        let mut w = full.clone();
        tamper(&mut w);
        assert!(
            authenticate_history(&w, &refs, GLOAS).is_err(),
            "accepted: {what}"
        );
    }
    // The bridge cannot give that payload to an older Fulu block: it is not
    // the block the payload names as its parent's child.
    let mut older = l1.fact(GLOAS - 2);
    older.execution = l1.fact(GLOAS - 1).execution;
    let mut w = full.clone();
    w.bridge.push(w.beacons[0].clone());
    w.beacons = l1.witness(13, &[GLOAS - 2]).beacons;
    let encoded = older.encode();
    assert!(authenticate_history(&w, &[encoded.as_slice()], GLOAS).is_err());
}

/// Same ID as Metis `HistoryRegistry` registered on a devnet
/// (`tools/genesis/register-checkpoint.mjs`).
#[test]
fn checkpoint_id_vector() {
    assert_eq!(
        checkpoint_id(
            b256!("d01bbaac48bfe663008ec5882d3bec8c8ebab0f1f9199684386dcb222a40d43c"),
            b256!("3d9dbdb26608ad84a87d29b894edf203909fae598e92074f5ce709f7479ea9bd"),
            9,
            72,
            b256!("70e07224e1002d4f6d515132c1f60487f8d348b3ae2035f5a51d475f27356d0e"),
            b256!("ba874bf2bac62a5367f47f42b071b28d03c29ab81d45be9b23617e33d035e7dc"),
            b256!("7981d0abe0d2a852d114acc5e500ba6297e2345e380bf448a0dbd27f1a8f1cb4"),
        ),
        b256!("a119db26a9d3c45e343704d4b09c2cde92e17c34309e259b3d3b8a4081f3660a")
    );
}

/// The anchor checks of `L1Settlement.acceptRange` hold for the settled
/// transition, here from H9 to H25.
#[test]
fn settled_transition_checks() {
    let (parent, post) = (anchor(9), anchor(25));
    check_anchors(&parent, &post).unwrap();
    let absent = OutboxCheckpoint {
        present: false,
        identity: B256::ZERO,
        root: B256::ZERO,
        count: 0,
    };
    type Edit = Box<dyn Fn(&mut StateAnchor, &mut StateAnchor)>;
    let rejected: Vec<(&str, Edit)> = vec![
        (
            "consensus height does not advance",
            Box::new(|parent, post| post.consensusHeight = parent.consensusHeight),
        ),
        (
            "execution height goes back or outruns the consensus height",
            Box::new(|parent, post| post.executionHeight = parent.executionHeight - 1),
        ),
        (
            "execution height goes back or outruns the consensus height",
            Box::new(|parent, post| post.executionHeight = parent.executionHeight + 17),
        ),
        (
            "execution state changes at an unchanged execution height",
            Box::new(|parent, post| {
                post.executionHeight = parent.executionHeight;
                post.executionBlockHash = parent.executionBlockHash;
                post.outbox = parent.outbox.clone();
            }),
        ),
        (
            "execution state changes at an unchanged execution height",
            Box::new(|parent, post| {
                post.executionHeight = parent.executionHeight;
                post.executionBlockHash = parent.executionBlockHash;
                post.executionStateRoot = parent.executionStateRoot;
            }),
        ),
        (
            "absent Outbox is not zero",
            Box::new(|parent, post| {
                parent.outbox.present = false;
                post.outbox.present = false;
            }),
        ),
        (
            "Outbox disappears",
            Box::new(move |_, post| post.outbox = absent.clone()),
        ),
        (
            "Outbox loses messages",
            Box::new(|parent, post| post.outbox.count = parent.outbox.count - 1),
        ),
        (
            "Outbox root changes without a message",
            Box::new(|parent, post| post.outbox.count = parent.outbox.count),
        ),
    ];
    for (error, edit) in rejected {
        let (mut parent, mut post) = (parent.clone(), post.clone());
        edit(&mut parent, &mut post);
        assert_eq!(
            check_anchors(&parent, &post).unwrap_err().to_string(),
            error
        );
    }

    type Keep = Box<dyn Fn(&mut StateAnchor, &mut StateAnchor)>;
    let accepted: Vec<(&str, Keep)> = vec![
        (
            "no execution block",
            Box::new(|parent, post| {
                post.executionHeight = parent.executionHeight;
                post.executionBlockHash = parent.executionBlockHash;
                post.executionStateRoot = parent.executionStateRoot;
                post.outbox = parent.outbox.clone();
            }),
        ),
        (
            "Outbox appears",
            Box::new(|parent, _| {
                parent.outbox = OutboxCheckpoint {
                    present: false,
                    identity: B256::ZERO,
                    root: B256::ZERO,
                    count: 0,
                }
            }),
        ),
        (
            "successor Outbox domain restarts its count",
            Box::new(|_, post| {
                post.outbox.identity = h("outbox", 1);
                post.outbox.count = 0;
            }),
        ),
    ];
    for (what, edit) in accepted {
        let (mut parent, mut post) = (parent.clone(), post.clone());
        edit(&mut parent, &mut post);
        check_anchors(&parent, &post).unwrap_or_else(|e| panic!("{what}: {e}"));
    }

    // The aggregation applies them to the first parent and the last post.
    let mut s = scenario();
    s.ranges[2].post.outbox.count = 1;
    assert_eq!(s.run().unwrap_err().to_string(), "Outbox loses messages");
    let mut s = scenario();
    s.ranges[2].post.executionHeight = 100;
    assert_eq!(
        s.run().unwrap_err().to_string(),
        "execution height goes back or outruns the consensus height"
    );
}

#[test]
#[should_panic(expected = "rejected proof")]
fn a_failed_sub_proof_aborts() {
    let s = scenario();
    let bad = s.input().ranges[1].clone();
    let _ = aggregate(&s.input(), |_, bytes| {
        if bytes == bad.as_slice() {
            panic!("rejected proof");
        }
    });
}

/// The Rust struct encodes as `abi.encode` of metis `SettlementProofValues`;
/// the hash is pinned in metis `testProofPublicValuesMatchAggregationProgram`.
#[test]
fn settlement_public_values_abi() {
    let word = |i: u64| B256::from(U256::from(i));
    let anchor = |height: u64, base: u64, count: u64| StateAnchor {
        consensusHeight: height,
        consensusBlockID: word(base),
        consensusStateRoot: word(base + 1),
        executionHeight: height - 1,
        executionBlockHash: word(base + 2),
        executionStateRoot: word(base + 3),
        outbox: OutboxCheckpoint {
            present: true,
            identity: word(base + 4),
            root: word(base + 5),
            count,
        },
    };
    let v = SettlementPublicValues {
        network: word(1),
        instance: word(2),
        settlement: Address::left_padding_from(&[6]),
        profile: word(3),
        batch: word(4),
        replay: word(5),
        historyCheckpointID: word(7),
        rollupConfigHash: word(8),
        rangeVkeyCommitment: word(9),
        daVkeyCommitment: word(10),
        parent: anchor(100, 17, 7),
        post: anchor(130, 33, 9),
    };
    assert_eq!(v.encode().len(), 960);
    assert_eq!(
        keccak256(v.encode()),
        b256!("bfa36d4c545c14c866eb73cd55531b61906c1b2a77813111cb0f45f9427f36b0")
    );
}

/// Same vectors as metis `testChainDigestVector` and `chain_digest_matches_solidity`.
#[test]
fn chain_digest_vectors() {
    let (a, b) = (keccak256(b"a"), keccak256(b"b"));
    assert_eq!(chain_digest(BATCHES_TAG, &[]), None);
    assert_eq!(chain_digest(BATCHES_TAG, &[a]), Some(a));
    for (tag, expected) in [
        (
            BATCHES_TAG,
            b256!("b3fcca22893900f3105818da6f3f3bd5d9870650ab79b6370735ea50116663d1"),
        ),
        (
            REPLAYS_TAG,
            b256!("56ffcc711787e70fa38f1f9209aeda3b140a085b24ffecfd7fc8e4ab1adabc41"),
        ),
    ] {
        assert_eq!(chain_digest(tag, &[a, b]), Some(expected));
    }
}

/// `replay_init` is Metis's A0: on the one-record segment vector, A0 stepped
/// over the record gives the Manifest's `replayCommitment`, and the same record
/// pushed into Metis's `ReplayAccumulator` gives the same value.
#[test]
fn replay_init_is_metis_a0() {
    use metis_da_blob::{
        BLOB_BYTES, Position, decode_segment,
        manifest::{BatchManifest, ReplayAccumulator},
    };
    use metis_protocol::{BlockIDDomain, Hash};
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../da/tests/data/manifest.json")).unwrap();
    let hash = |name: &str| -> B256 { v[name].as_str().unwrap().parse().unwrap() };
    let m: BatchManifest = serde_json::from_value(v["Manifest"].clone()).unwrap();
    let blob: &[u8; BLOB_BYTES] = include_bytes!("../../da/tests/data/blob.bin");
    let position = Position {
        network: m.networkInstanceId.0,
        settlement: hash("Settlement").0,
        batch: hash("Batch").0,
        index: 0,
    };
    let payload = position
        .bind(blob, m.blobVersionedHashes[0].0, m.encodedLength as usize)
        .unwrap()
        .payload;
    let raw = decode_segment(&payload, 4 << 20).unwrap();
    let len = u32::from_le_bytes(raw[..4].try_into().unwrap());
    let record = &raw[4..];
    assert_eq!(record.len(), len as usize);
    assert_eq!(m.startHeight, m.endHeight);

    let a0 = replay_init(
        m.networkInstanceId,
        m.startHeight,
        m.endHeight,
        m.parentBlockId,
    );
    let mut record_hash = keccak256(b"METIS_REPLAY_RECORD_V1").to_vec();
    record_hash.extend_from_slice(&m.startHeight.to_be_bytes());
    record_hash.extend_from_slice(&len.to_be_bytes());
    record_hash.extend_from_slice(record);
    let mut step = keccak256(b"METIS_REPLAY_STEP_V1").to_vec();
    step.extend_from_slice(a0.as_slice());
    step.extend_from_slice(keccak256(record_hash).as_slice());
    assert_eq!(keccak256(step), m.replayCommitment);

    let mut metis = ReplayAccumulator::new(&m, BlockIDDomain(Hash(hash("BlockDomain").0))).unwrap();
    assert_eq!(metis.push(record).unwrap(), m.replayCommitment);
}

/// The word decoders equal alloy's `abi_decode` and reject what it would not
/// produce: other lengths, nonzero integer padding, bools other than 0 and 1.
#[test]
fn word_decoders_are_strict_abi() {
    use alloy_sol_types::SolType;
    use metis_aggregation::{decode_da, decode_range};
    let s = scenario();
    for da in &s.das {
        let bytes = da.encode();
        assert_eq!(&decode_da(&bytes).unwrap(), da);
        assert_eq!(
            &<DaPublicValues as SolType>::abi_decode(&bytes).unwrap(),
            da
        );
    }
    for range in &s.ranges {
        let bytes = range.encode();
        assert_eq!(&decode_range(&bytes).unwrap(), range);
        assert_eq!(
            &<RangePublicValues as SolType>::abi_decode(&bytes).unwrap(),
            range
        );
    }
    let da = s.das[0].encode();
    let range = s.ranges[0].encode();
    let mut longer = da.clone();
    longer.extend([0; 32]);
    assert!(decode_da(&longer).is_err());
    assert!(decode_da(&da[..da.len() - 1]).is_err());
    assert!(decode_range(&da).is_err());
    // daCodecVersion is word 4 (uint32); its padding must be zero.
    let mut padded = da.clone();
    padded[4 * 32] = 1;
    assert!(decode_da(&padded).is_err());
    // startHeight is word 5 (uint64).
    let mut padded = range.clone();
    padded[5 * 32 + 23] = 1;
    assert!(decode_range(&padded).is_err());
    // gloasSlot is word 10 (uint64).
    let mut padded = range.clone();
    padded[10 * 32] = 1;
    assert!(decode_range(&padded).is_err());
    // parent.outbox.present is word 17 (bool).
    let mut flag = range.clone();
    flag[17 * 32 + 31] = 2;
    assert!(decode_range(&flag).is_err());
    flag[17 * 32 + 31] = 0;
    assert!(!decode_range(&flag).unwrap().parent.outbox.present);
}

/// Proofs of a node (`eth_getProof` of anvil) for a contract holding
/// `batchBlobCount` and `publications` at the slots of `L1Settlement`,
/// written with `batchId` and `publicationId` of Metis `BatchManifest.sol`:
/// three Batches of 3, 1 and 133 blobs in 2, 1 and 23 publications.
#[test]
fn node_proofs_authenticate() {
    use alloy_primitives::hex;
    use metis_aggregation::{
        PublicationWitness, authenticate_publications,
        publication::{BatchPublications, Publication, state_root},
        witness::account_rlp,
    };
    let v: serde_json::Value =
        serde_json::from_str(include_str!("data/publications.json")).unwrap();
    let bytes = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();
    let word = |v: &serde_json::Value| B256::from_slice(&bytes(v));
    let nodes = |v: &serde_json::Value| -> Vec<Vec<u8>> {
        v.as_array().unwrap().iter().map(bytes).collect()
    };
    let number = |v: &serde_json::Value| -> U256 { v.as_str().unwrap().parse().unwrap() };

    // The state root is the header's, and the header the block's.
    let header = bytes(&v["header"]);
    assert_eq!(keccak256(&header), word(&v["blockHash"]));
    let root = state_root(&header).unwrap();
    assert_eq!(root, word(&v["stateRoot"]));

    let account = &v["account"];
    let batches = v["batches"].as_array().unwrap();
    let witness = PublicationWitness {
        account: account_rlp(
            number(&account["nonce"]).to(),
            number(&account["balance"]),
            word(&account["storageHash"]),
            word(&account["codeHash"]),
        ),
        account_proof: nodes(&v["accountProof"]),
        batches: batches
            .iter()
            .map(|b| BatchPublications {
                manifest: bytes(&b["manifest"]),
                registration: nodes(&b["registrationProof"]),
                publications: b["lengths"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .zip(b["publicationProofs"].as_array().unwrap())
                    .map(|(count, proof)| Publication {
                        count: count.as_u64().unwrap() as u32,
                        proof: nodes(proof),
                    })
                    .collect(),
            })
            .collect(),
    };
    let ids: Vec<B256> = batches.iter().map(|b| word(&b["id"])).collect();
    let settlement: Address = v["address"].as_str().unwrap().parse().unwrap();
    let instance = word(&v["instance"]);
    authenticate_publications(&witness, root, settlement, instance, &ids).unwrap();
    assert_eq!(witness.batches[2].publications.len(), 23);

    // Under another instance the publications are other slots.
    let error = authenticate_publications(&witness, root, settlement, B256::ZERO, &ids);
    assert!(format!("{:#}", error.unwrap_err()).contains("not recorded"));
}
