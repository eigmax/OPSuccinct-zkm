//! Guest inputs built from a Metis node's replay RPC, against a mock node
//! that serves Metis's `source-history` archive (five heights: two L1
//! sources, a rejected candidate) the way `rpc/replay.go` does, with the
//! `metis_getReplayParent` openings a real node exported for it.
use alloy_primitives::{B256, hex, keccak256};
use metis_aggregation::{OutboxCheckpoint, RangePublicValues, StateAnchor};
use metis_prover::{
    inputs::{self, BatchInfo, Settlement, SignedRecordUnavailable},
    metis_rpc::MetisRpc,
};
use metis_range::{L1Source, archive::Archive, replay};
use serde_json::{Value, json};
use ssz::Encode;
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const LAST: u64 = 5;
/// Bytes per Witness part: small, so that every Witness has several.
const PART: usize = 100_000;

fn archive() -> Archive {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crates/range/tests/data/source-history.tar.gz");
    Archive::open(&path).unwrap()
}

struct Node {
    archive: Archive,
    parents: Value,
    /// Heights the node recovered without signatures.
    unsigned: Vec<u64>,
}

fn quantity(v: u64) -> String {
    format!("{v:#x}")
}

fn source(s: &L1Source) -> Value {
    let fee = |bytes: &[u8]| format!("{:#x}", alloy_primitives::U256::from_be_slice(bytes));
    json!({
        "anchorRoot": B256::ZERO,
        "finalized": s.finalized,
        "forkVersion": hex::encode_prefixed(s.fork_version),
        "slot": quantity(s.slot),
        "execution": s.execution,
        "number": quantity(s.number),
        "state": s.state,
        "time": quantity(s.time),
        "baseFee": fee(&s.base_fee),
        "blobFee": fee(&s.blob_fee),
        "input": "0x",
    })
}

impl Node {
    fn height(params: &Value, index: usize) -> u64 {
        let text = params[index].as_str().expect("hex quantity");
        u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap()
    }

    /// `metis_getReplayInput(h)`. The state after `h` is replayed once for
    /// all tests: it does not depend on which records are signed.
    fn input(&self, h: u64) -> anyhow::Result<Value> {
        static INPUTS: std::sync::OnceLock<Vec<Value>> = std::sync::OnceLock::new();
        let inputs = INPUTS.get_or_init(|| {
            (1..=LAST)
                .map(|h| Self::signed_input(&self.archive, h).unwrap())
                .collect()
        });
        anyhow::ensure!((1..=LAST).contains(&h), "height not installed");
        let mut input = inputs[h as usize - 1].clone();
        if self.unsigned.contains(&h) {
            input["record"] = Value::Null;
        }
        Ok(input)
    }

    fn signed_input(a: &Archive, h: u64) -> anyhow::Result<Value> {
        let signed = a.signed_record(h)?;
        let at = a.height(h)?;
        // The state after `h`: the published source, and whether the
        // successor the record plans is still pending.
        let (cursor, last_history) = a.replay_to(h)?;
        let raw = |name: &str| -> Value {
            a.read(&format!("{h}.{name}"))
                .map_or(Value::Null, |b| hex::encode_prefixed(b).into())
        };
        let history = |text: &Option<String>| -> Value {
            text.as_deref()
                .map_or(Value::Null, |t| serde_json::from_str(t).unwrap())
        };
        Ok(json!({
            "head": {},
            "record": hex::encode_prefixed(signed.as_ssz_bytes()),
            "replay": hex::encode_prefixed(&at.record),
            "witnessLength": quantity(at.witness.len() as u64),
            "witnessHash": keccak256(&at.witness),
            "witnessPartBytes": quantity(PART as u64),
            "witnessParts": quantity(at.witness.len().div_ceil(PART) as u64),
            "header": if signed.header.kind == 1 { raw("header.rlp") } else { Value::Null },
            "candidateHeader": raw("candidate-header.rlp"),
            "history": history(&at.history),
            "pendingHistory": if cursor.pending().is_some() {
                history(&last_history)
            } else {
                Value::Null
            },
            "published": source(&L1Source::from(cursor.published())),
        }))
    }

    fn call(&self, method: &str, params: &Value) -> anyhow::Result<Value> {
        let a = &self.archive;
        Ok(match method {
            "metis_getReplayConfig" => {
                let file = |name: &str| a.read(name).map(hex::encode_prefixed);
                json!({
                    "manifest": file("manifest.json")?,
                    "authority": file("authority.json")?,
                    "evidence": file("evidence.json")?,
                    "commitments": file("commitments.json")?,
                })
            }
            "metis_getReplayInput" => self.input(Self::height(params, 0))?,
            "metis_getReplayWitness" => {
                let witness = a.height(Self::height(params, 0))?.witness;
                let part = Self::height(params, 1) as usize;
                let chunk = witness.chunks(PART).nth(part);
                hex::encode_prefixed(chunk.ok_or_else(|| anyhow::anyhow!("no such part"))?).into()
            }
            "metis_getReplayParent" => {
                let at = &self.parents[Self::height(params, 0).to_string()];
                anyhow::ensure!(!at.is_null(), "height not exported");
                at.clone()
            }
            other => anyhow::bail!("unknown method {other}"),
        })
    }
}

/// Serve `node` as JSON-RPC over HTTP on a local port. Returns its URL.
async fn serve(node: Node) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let node = Arc::new(node);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let node = node.clone();
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                loop {
                    // One request: headers, then `content-length` bytes.
                    let (head, length) = loop {
                        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buffer[..end]).to_lowercase();
                            let length: usize = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .map_or(0, |v| v.trim().parse().unwrap());
                            break (end + 4, length);
                        }
                        let mut chunk = [0u8; 8192];
                        match stream.read(&mut chunk).await {
                            Ok(n) if n > 0 => buffer.extend_from_slice(&chunk[..n]),
                            _ => return,
                        }
                    };
                    while buffer.len() < head + length {
                        let mut chunk = [0u8; 8192];
                        match stream.read(&mut chunk).await {
                            Ok(n) if n > 0 => buffer.extend_from_slice(&chunk[..n]),
                            _ => return,
                        }
                    }
                    let request: Value =
                        serde_json::from_slice(&buffer[head..head + length]).unwrap();
                    buffer.drain(..head + length);
                    let method = request["method"].as_str().unwrap().to_owned();
                    let params = request["params"].clone();
                    let node = node.clone();
                    let result = tokio::task::spawn_blocking(move || node.call(&method, &params))
                        .await
                        .unwrap();
                    let reply = match result {
                        Ok(result) => {
                            json!({"jsonrpc": "2.0", "id": request["id"], "result": result})
                        }
                        Err(e) => json!({"jsonrpc": "2.0", "id": request["id"],
                            "error": {"code": -32000, "message": e.to_string()}}),
                    }
                    .to_string();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{reply}",
                        reply.len()
                    );
                    if stream.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    url
}

async fn node(unsigned: &[u64]) -> MetisRpc {
    let parents = serde_json::from_str(include_str!(
        "../../crates/range/tests/data/source-history-resume.json"
    ))
    .unwrap();
    let url = serve(Node {
        archive: archive(),
        parents,
        unsigned: unsigned.to_vec(),
    })
    .await;
    MetisRpc::new(&url)
}

fn genesis_anchor(head: &metis_protocol::normal::Head) -> StateAnchor {
    StateAnchor {
        consensusHeight: 0,
        consensusBlockID: head.block_id.into(),
        consensusStateRoot: head.consensus_root.into(),
        executionHeight: 0,
        executionBlockHash: head.execution_hash.into(),
        executionStateRoot: head.execution_root.into(),
        outbox: OutboxCheckpoint {
            present: false,
            identity: B256::ZERO,
            root: B256::ZERO,
            count: 0,
        },
    }
}

struct World {
    rpc: MetisRpc,
    config: metis_prover::metis_rpc::ReplayConfig,
    rollup: metis_range::RollupConfig,
    settlement: Settlement,
    genesis: StateAnchor,
}

async fn world(unsigned: &[u64]) -> World {
    let rpc = node(unsigned).await;
    let config = rpc.replay_config().await.unwrap();
    let expected = archive().config().unwrap();
    let settlement = Settlement {
        network: expected.instance,
        instance: B256::repeat_byte(0x11),
        profile: B256::repeat_byte(0x22),
        execution_genesis: 0,
        outbox: None,
    };
    let rollup = inputs::rollup_config(&config, &settlement).unwrap();
    // The configuration built from the node's files is the archive's.
    assert_eq!(rollup.hash(), expected.hash());
    let head = inputs::genesis_head(&config).unwrap();
    assert_eq!(head, archive().genesis_head().unwrap());
    World {
        genesis: genesis_anchor(&head),
        rpc,
        config,
        rollup,
        settlement,
    }
}

impl World {
    async fn range(
        &self,
        accepted: &StateAnchor,
        batch: &BatchInfo,
        start: u64,
        end: u64,
    ) -> RangePublicValues {
        let input = inputs::state_input(
            &self.rpc,
            &self.config,
            &self.rollup,
            &self.settlement,
            accepted,
            batch,
            start,
            end,
        )
        .await
        .unwrap_or_else(|e| panic!("input of {start}..={end}: {e:#}"));
        assert_eq!(input.heights.len() as u64, end - start + 1);
        tokio::task::spawn_blocking(move || replay(&input))
            .await
            .unwrap()
            .unwrap_or_else(|e| panic!("replay of {start}..={end}: {e:#}"))
            .public_values
    }
}

/// Range proofs of one Batch, split at every height, built from the node:
/// each replays natively, and they chain (anchors, replay accumulator,
/// obligations commitment) to what the one range over the whole Batch
/// commits. The second range of every split starts from the node's parent
/// openings, with the Outbox checkpoint of a native replay from the accepted
/// height, and where a source is pending with its History supplied again.
#[tokio::test(flavor = "multi_thread")]
async fn ranges_of_a_batch_chain() {
    let w = world(&[]).await;
    let batch = BatchInfo {
        id: B256::repeat_byte(0xba),
        start: 1,
        end: LAST,
        parent_block_id: w.genesis.consensusBlockID,
    };
    let whole = w.range(&w.genesis, &batch, 1, LAST).await;
    assert_eq!(whole.parent, w.genesis);
    assert_eq!(whole.batch, batch.id);
    assert_eq!(
        (whole.instance, whole.profile),
        (w.settlement.instance, w.settlement.profile)
    );
    // A Batch starts from the values its Manifest fixes.
    let records = {
        let mut records = Vec::new();
        for h in 1..=LAST {
            records.push(w.rpc.replay_input(h).await.unwrap().replay);
        }
        records
    };
    let source_profile: B256 = inputs::unsigned_record(1, &records[0])
        .unwrap()
        .open
        .protocol_profile
        .into();
    let start = inputs::fold(w.settlement.network, source_profile, &batch, &[]).unwrap();
    let end = inputs::fold(w.settlement.network, source_profile, &batch, &records).unwrap();
    assert_eq!(
        (whole.accumulatorBefore, whole.authBefore),
        (start.accumulator, start.auth)
    );
    assert_eq!(
        (whole.accumulatorAfter, whole.authAfter),
        (end.accumulator, end.auth)
    );

    for split in 1..LAST {
        let first = w.range(&w.genesis, &batch, 1, split).await;
        let second = w.range(&w.genesis, &batch, split + 1, LAST).await;
        assert_eq!(first.parent, w.genesis, "split {split}");
        assert_eq!(first.post, second.parent, "split {split}");
        assert_eq!(second.post, whole.post, "split {split}");
        assert_eq!(first.accumulatorBefore, start.accumulator);
        assert_eq!(first.accumulatorAfter, second.accumulatorBefore);
        assert_eq!(second.accumulatorAfter, whole.accumulatorAfter);
        assert_eq!(first.authBefore, start.auth);
        assert_eq!(first.authAfter, second.authBefore);
        assert_eq!(second.authAfter, whole.authAfter);
    }
}

/// A later Batch, after a settlement: the anchor on L1 is the post-state of
/// height 2, the Batch holds heights 3..=5, and its second range starts
/// inside it.
#[tokio::test(flavor = "multi_thread")]
async fn ranges_of_a_later_batch() {
    let w = world(&[]).await;
    let first = BatchInfo {
        id: B256::repeat_byte(0xb1),
        start: 1,
        end: 2,
        parent_block_id: w.genesis.consensusBlockID,
    };
    let settled = w.range(&w.genesis, &first, 1, 2).await.post;
    assert_eq!(settled.consensusHeight, 2);
    let batch = BatchInfo {
        id: B256::repeat_byte(0xb2),
        start: 3,
        end: LAST,
        parent_block_id: settled.consensusBlockID,
    };
    let whole = w.range(&settled, &batch, 3, LAST).await;
    assert_eq!(whole.parent, settled);
    let head = w.range(&settled, &batch, 3, 3).await;
    let tail = w.range(&settled, &batch, 4, LAST).await;
    assert_eq!(head.post, tail.parent);
    assert_eq!(tail.post, whole.post);
    assert_eq!(head.accumulatorBefore, whole.accumulatorBefore);
    assert_eq!(head.accumulatorAfter, tail.accumulatorBefore);
    assert_eq!(tail.accumulatorAfter, whole.accumulatorAfter);
    assert_eq!(head.authAfter, tail.authBefore);
    assert_eq!(tail.authAfter, whole.authAfter);

    // Heights the settlement already holds are not proven again.
    let error = inputs::state_input(
        &w.rpc,
        &w.config,
        &w.rollup,
        &w.settlement,
        &settled,
        &first,
        1,
        2,
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("already settled"), "{error:#}");
}

/// The Manifest of the Batch of heights `1..=LAST`, as far as the signature
/// input reads it, from what the range proof over the Batch commits.
fn manifest(whole: &RangePublicValues, network: B256) -> metis_da::Manifest {
    metis_da::Manifest {
        networkInstanceId: network,
        daCodecVersion: 1,
        authListCommitment: whole.authAfter,
        startHeight: 1,
        endHeight: LAST,
        parentBlockId: whole.parent.consensusBlockID,
        lastBlockId: whole.post.consensusBlockID,
        replayCommitment: whole.accumulatorAfter,
        encodedLength: 1,
        blobHashesRoot: B256::ZERO,
    }
}

/// The signature input of a Batch from the node's signed records verifies
/// for the journal the Manifest gives, and the obligations it proves are the
/// ones the range proof of the Batch commits.
#[tokio::test(flavor = "multi_thread")]
async fn signatures_of_a_batch() {
    let w = world(&[]).await;
    let batch = BatchInfo {
        id: B256::repeat_byte(0xba),
        start: 1,
        end: LAST,
        parent_block_id: w.genesis.consensusBlockID,
    };
    let whole = w.range(&w.genesis, &batch, 1, LAST).await;
    let manifest = manifest(&whole, w.settlement.network);
    let records = inputs::batch_records(&w.rpc, &manifest).await.unwrap();
    assert!(records.iter().all(|(signed, _)| signed.is_some()));
    let input = inputs::signature_input(&manifest, &records).unwrap();
    assert_eq!(input.heights.len() as u64, LAST);
    let journal = metis_signature::verify(&input).unwrap();
    assert_eq!(journal[..], input.journal[..]);
    let decoded = metis_aggregation::decode_signature(&journal).unwrap();
    assert_eq!(decoded.auth_list_commitment, whole.authAfter);
    assert_eq!(
        decoded.signature_profile,
        metis_signature::SIGNATURE_PROFILE_ID
    );
    assert_eq!(decoded.last_block_id, whole.post.consensusBlockID);

    // A Manifest that commits other obligations is not proven.
    let mut other = manifest.clone();
    other.authListCommitment = B256::repeat_byte(1);
    let input = inputs::signature_input(&other, &records).unwrap();
    assert!(metis_signature::verify(&input).is_err());
    // Nor are records that are not the Batch's heights.
    assert!(inputs::signature_input(&manifest, &records[1..]).is_err());
}

/// A node that recovered a height without signatures serves no signed
/// record for it. The range inputs are still built; the signature input of
/// the Batch fails, naming the height.
#[tokio::test(flavor = "multi_thread")]
async fn a_height_without_signatures_fails_the_signature_input() {
    let w = world(&[3]).await;
    let batch = BatchInfo {
        id: B256::repeat_byte(0xba),
        start: 1,
        end: LAST,
        parent_block_id: w.genesis.consensusBlockID,
    };
    let whole = w.range(&w.genesis, &batch, 1, LAST).await;
    let manifest = manifest(&whole, w.settlement.network);
    let records = inputs::batch_records(&w.rpc, &manifest).await.unwrap();
    assert!(records[2].0.is_none());
    let error = inputs::signature_input(&manifest, &records).unwrap_err();
    assert_eq!(
        error.downcast_ref::<SignedRecordUnavailable>(),
        Some(&SignedRecordUnavailable { height: 3 })
    );
    assert!(
        error.to_string().contains("no signed record of height 3"),
        "{error:#}"
    );
}
