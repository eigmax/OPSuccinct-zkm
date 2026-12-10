//! Client for the Metis node's replay-input RPC (`metis_getReplayInput`,
//! `metis_getReplayWitness`, `metis_getReplayParent`, `metis_getReplayConfig`).
use alloy_primitives::{B256, Bytes, U64, U256};
use anyhow::{Context, Result, bail, ensure};
use metis_range::L1Source;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering};

pub struct MetisRpc {
    url: String,
    client: reqwest::Client,
    id: AtomicU64,
}

/// The Genesis files of the network the node runs, as exact text.
#[derive(Clone, Debug)]
pub struct ReplayConfig {
    pub manifest: String,
    pub authority: String,
    pub evidence: String,
    pub commitments: String,
}

/// What the node keeps of one installed height (`metis_getReplayInput`),
/// without its Witness.
#[derive(Clone, Debug)]
pub struct ReplayInput {
    /// SSZ `ReplayRecord`: the signed record. `None` for a height the node
    /// recovered without signatures (from DA).
    pub record: Option<Vec<u8>>,
    /// SSZ `ReplayInputs`: the same record without its signatures, as a
    /// Batch's blobs carry it and the replay consumes it.
    pub replay: Vec<u8>,
    /// Length, Keccak256 and number of parts of the RLP Witness.
    pub witness_length: u64,
    pub witness_hash: B256,
    pub witness_parts: u64,
    /// RLP execution header, for NORMAL records.
    pub header: Option<Vec<u8>>,
    /// RLP execution header of the candidate this height rejected for its
    /// execution hash.
    pub candidate_header: Option<Vec<u8>>,
    /// L1 History archived with this height.
    pub history: Option<String>,
    /// The L1 source published as of this height.
    pub published: L1Source,
    /// History of the successor this height's record plans, while no NORMAL
    /// has published it.
    pub pending_history: Option<String>,
}

/// What a replay resumed after a height authenticates in that height's state
/// (`metis_getReplayParent`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayParent {
    /// SSZ result header of the height.
    pub header: Vec<u8>,
    /// RLP of the execution header that result header names by hash.
    pub execution_header: Vec<u8>,
    /// RLP frontier opening the published L1 source under the consensus root.
    pub source_frontier: Vec<u8>,
    /// Trie nodes opening L1Origin's latest record under the execution root.
    pub origin_nodes: Vec<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawInput {
    record: Option<Bytes>,
    replay: Bytes,
    witness_length: U64,
    witness_hash: B256,
    witness_parts: U64,
    header: Option<Bytes>,
    candidate_header: Option<Bytes>,
    history: Option<Box<serde_json::value::RawValue>>,
    published: RawSource,
    pending_history: Option<Box<serde_json::value::RawValue>>,
}
// Also on the wire, unused here: `head`, `witnessPartBytes`, and `published.anchorRoot` /
// `published.input` (the raw SSZ anchor).

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSource {
    finalized: B256,
    fork_version: Bytes,
    slot: U64,
    execution: B256,
    number: U64,
    state: B256,
    time: U64,
    /// Quantities on the wire; `L1Source` holds big-endian bytes.
    base_fee: U256,
    blob_fee: U256,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawParent {
    header: Bytes,
    execution_header: Bytes,
    source_frontier: Bytes,
    origin_nodes: Vec<Bytes>,
}

/// `BigUint::to_bytes_be` form: minimal big-endian, `[0]` for zero.
fn be_bytes(v: U256) -> Vec<u8> {
    let bytes = v.to_be_bytes_trimmed_vec();
    if bytes.is_empty() { vec![0] } else { bytes }
}

/// The four network files, as hex of their exact bytes.
#[derive(Deserialize)]
struct RawConfig {
    manifest: Bytes,
    authority: Bytes,
    evidence: Bytes,
    commitments: Bytes,
}

impl TryFrom<RawInput> for ReplayInput {
    type Error = anyhow::Error;

    fn try_from(raw: RawInput) -> Result<Self> {
        let p = raw.published;
        Ok(Self {
            record: raw.record.map(|r| r.to_vec()),
            replay: raw.replay.to_vec(),
            witness_length: raw.witness_length.to(),
            witness_hash: raw.witness_hash,
            witness_parts: raw.witness_parts.to(),
            header: raw.header.map(|h| h.to_vec()),
            candidate_header: raw.candidate_header.map(|h| h.to_vec()),
            history: raw.history.map(|h| bare(h.get())).transpose()?,
            published: L1Source {
                finalized: p.finalized,
                fork_version: p.fork_version.as_ref().try_into().context("fork version")?,
                slot: p.slot.to(),
                execution: p.execution,
                number: p.number.to(),
                state: p.state,
                time: p.time.to(),
                base_fee: be_bytes(p.base_fee),
                blob_fee: be_bytes(p.blob_fee),
            },
            pending_history: raw.pending_history.map(|h| bare(h.get())).transpose()?,
        })
    }
}

impl From<RawParent> for ReplayParent {
    fn from(raw: RawParent) -> Self {
        Self {
            header: raw.header.to_vec(),
            execution_header: raw.execution_header.to_vec(),
            source_frontier: raw.source_frontier.to_vec(),
            origin_nodes: raw.origin_nodes.iter().map(|n| n.to_vec()).collect(),
        }
    }
}

impl TryFrom<RawConfig> for ReplayConfig {
    type Error = anyhow::Error;

    fn try_from(c: RawConfig) -> Result<Self> {
        let text = |b: Bytes| String::from_utf8(b.to_vec()).context("network file is not UTF-8");
        Ok(Self {
            manifest: text(c.manifest)?,
            authority: text(c.authority)?,
            // The replay runs no light client: it reads two headers of this.
            evidence: metis_range::bare_evidence(
                &serde_json::from_str(&text(c.evidence)?).context("evidence JSON")?,
            )
            .to_string(),
            commitments: text(c.commitments)?,
        })
    }
}

/// Decode the result of `metis_getReplayInput`.
pub fn decode_input(result: Value) -> Result<ReplayInput> {
    serde_json::from_value::<RawInput>(result)
        .context("metis_getReplayInput result")?
        .try_into()
}

/// Decode the result of `metis_getReplayParent`.
pub fn decode_parent(result: Value) -> Result<ReplayParent> {
    Ok(serde_json::from_value::<RawParent>(result)
        .context("metis_getReplayParent result")?
        .into())
}

/// Decode the result of `metis_getReplayConfig`.
pub fn decode_config(result: Value) -> Result<ReplayConfig> {
    serde_json::from_value::<RawConfig>(result)
        .context("metis_getReplayConfig result")?
        .try_into()
}

impl MetisRpc {
    pub fn new(url: &str) -> Self {
        Self {
            url: url.into(),
            client: reqwest::Client::new(),
            id: AtomicU64::new(1),
        }
    }

    async fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T> {
        let id = self.id.fetch_add(1, Ordering::Relaxed);
        let body = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let reply: Value = self
            .client
            .post(&self.url)
            .json(&body)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if let Some(e) = reply.get("error").filter(|e| !e.is_null()) {
            bail!("{method}: {e}");
        }
        Ok(serde_json::from_value(
            reply.get("result").cloned().context("no result")?,
        )?)
    }

    pub async fn replay_config(&self) -> Result<ReplayConfig> {
        decode_config(self.call("metis_getReplayConfig", json!([])).await?)
    }

    /// What a replay resumed after `height` authenticates in the state of
    /// `height`: its result header, the execution header that gives its
    /// execution height and state root, the RLP frontier opening the
    /// published L1 source under its consensus root, and the trie nodes
    /// opening L1Origin's latest record under its execution root.
    pub async fn replay_parent(&self, height: u64) -> Result<ReplayParent> {
        let result: Value = self
            .call("metis_getReplayParent", json!([format!("{height:#x}")]))
            .await
            .with_context(|| format!("height {height}"))?;
        decode_parent(result).with_context(|| format!("height {height}"))
    }

    /// The retained inputs of `height`, without its Witness.
    pub async fn replay_input(&self, height: u64) -> Result<ReplayInput> {
        let result: Value = self
            .call("metis_getReplayInput", json!([format!("{height:#x}")]))
            .await
            .with_context(|| format!("height {height}"))?;
        decode_input(result).with_context(|| format!("height {height}"))
    }

    /// The Witness of `height`: its parts joined, with the length and hash
    /// `input` names.
    pub async fn replay_witness(&self, height: u64, input: &ReplayInput) -> Result<Vec<u8>> {
        let h = format!("{height:#x}");
        let mut witness = Vec::with_capacity(usize::try_from(input.witness_length)?);
        for part in 0..input.witness_parts {
            let bytes: Bytes = self
                .call("metis_getReplayWitness", json!([h, format!("{part:#x}")]))
                .await?;
            witness.extend_from_slice(&bytes);
        }
        ensure!(
            witness.len() as u64 == input.witness_length,
            "height {height}: witness length mismatch"
        );
        ensure!(
            alloy_primitives::keccak256(&witness) == input.witness_hash,
            "height {height}: witness hash mismatch"
        );
        Ok(witness)
    }
}

/// The part of a History the replay reads (`metis_range::bare_history`).
fn bare(history: &str) -> Result<String> {
    let history = serde_json::from_str(history).context("History JSON")?;
    Ok(metis_range::bare_history(&history).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fees_match_biguint_bytes() {
        assert_eq!(be_bytes(U256::ZERO), vec![0]);
        assert_eq!(be_bytes(U256::from(0x1234u64)), vec![0x12, 0x34]);
    }

    /// The JSON of the node's `rpc.ReplayInput` (`rpc/replay.go`), every key
    /// of it, as go-ethereum's `hexutil` types and `protocol.Head` marshal.
    fn wire_input() -> Value {
        let history = json!({
            "Evidence": {
                "light": {"version": "fulu", "data": {
                    "finalized_header": {"beacon": {"slot": "64"}},
                    "sync_aggregate": {"sync_committee_bits": "0xff"},
                }},
                "header": {"number": "0x10"},
                "bootstrap": {"dropped": true},
            },
            "Ancestry": ["0x01"],
        });
        json!({
            "head": {
                "H": 7, "E": 5, "Time": 1700000000,
                "BlockID": format!("{:#x}", B256::repeat_byte(1)),
                "ConsensusRoot": format!("{:#x}", B256::repeat_byte(2)),
                "ExecutionHash": format!("{:#x}", B256::repeat_byte(3)),
                "ExecutionRoot": format!("{:#x}", B256::repeat_byte(4)),
            },
            "record": "0x0102",
            "replay": "0x01",
            "witnessLength": "0x2",
            "witnessHash": format!("{:#x}", alloy_primitives::keccak256([9u8, 8])),
            "witnessPartBytes": "0x400000",
            "witnessParts": "0x1",
            "header": "0xf90200",
            "candidateHeader": null,
            "history": history,
            "pendingHistory": history,
            "published": {
                "anchorRoot": format!("{:#x}", B256::repeat_byte(5)),
                "finalized": format!("{:#x}", B256::repeat_byte(6)),
                "forkVersion": "0x01020304",
                "slot": "0x5",
                "execution": format!("{:#x}", B256::repeat_byte(7)),
                "number": "0x6",
                "state": format!("{:#x}", B256::repeat_byte(8)),
                "time": "0x7",
                "baseFee": "0x3b9aca00",
                "blobFee": "0x0",
                "input": "0xabcdef",
            },
        })
    }

    #[test]
    fn decodes_a_replay_input() {
        let input = decode_input(wire_input()).unwrap();
        assert_eq!(input.record.as_deref(), Some(&[1u8, 2][..]));
        assert_eq!(input.replay, vec![1]);
        assert_eq!((input.witness_length, input.witness_parts), (2, 1));
        assert_eq!(input.header.as_deref(), Some(&[0xf9u8, 2, 0][..]));
        assert_eq!(input.candidate_header, None);
        let p = &input.published;
        assert_eq!(p.finalized, B256::repeat_byte(6));
        assert_eq!(p.fork_version, [1, 2, 3, 4]);
        assert_eq!((p.slot, p.number, p.time), (5, 6, 7));
        assert_eq!(p.execution, B256::repeat_byte(7));
        assert_eq!(p.state, B256::repeat_byte(8));
        assert_eq!(p.base_fee, vec![0x3b, 0x9a, 0xca, 0x00]);
        assert_eq!(p.blob_fee, vec![0]);
        // A History is cut down to what the replay reads.
        let history: Value = serde_json::from_str(input.history.as_deref().unwrap()).unwrap();
        assert_eq!(
            history,
            json!({"Evidence": {
                "light": {"version": "fulu", "data": {"finalized_header": {"beacon": {"slot": "64"}}}},
                "header": {"number": "0x10"},
            }})
        );
        assert_eq!(input.pending_history, input.history);
    }

    /// A height the node recovered from DA has no signed record; a height
    /// without a History, an execution header or a pending source has nulls.
    #[test]
    fn decodes_nulls() {
        let mut wire = wire_input();
        for key in ["record", "header", "history", "pendingHistory"] {
            wire[key] = Value::Null;
        }
        wire["candidateHeader"] = json!("0xc0");
        let input = decode_input(wire).unwrap();
        assert_eq!(input.record, None);
        assert_eq!(input.replay, vec![1]);
        assert_eq!(input.header, None);
        assert_eq!(input.candidate_header.as_deref(), Some(&[0xc0u8][..]));
        assert_eq!(input.history, None);
        assert_eq!(input.pending_history, None);
    }

    #[test]
    fn rejects_a_malformed_input() {
        // The unsigned record is never null.
        let mut wire = wire_input();
        wire["replay"] = Value::Null;
        assert!(decode_input(wire).is_err());
        // The previous protocol's shape had no `replay`.
        let mut wire = wire_input();
        wire.as_object_mut().unwrap().remove("replay");
        assert!(decode_input(wire).is_err());
        let mut wire = wire_input();
        wire.as_object_mut().unwrap().remove("published");
        assert!(decode_input(wire).is_err());
        let mut wire = wire_input();
        wire["published"]["forkVersion"] = json!("0x010203");
        assert!(decode_input(wire).is_err());
    }

    /// `rpc.ReplayParent`, as a node exported it for the range program's
    /// test archive (`metis_getReplayParent` at height 1).
    #[test]
    fn decodes_a_replay_parent() {
        let exported: Value = serde_json::from_str(include_str!(
            "../../crates/range/tests/data/source-history-resume.json"
        ))
        .unwrap();
        let wire = &exported["1"];
        let parent = decode_parent(wire.clone()).unwrap();
        let bytes = |v: &Value| alloy_primitives::hex::decode(v.as_str().unwrap()).unwrap();
        assert_eq!(parent.header, bytes(&wire["header"]));
        assert_eq!(parent.execution_header, bytes(&wire["executionHeader"]));
        assert_eq!(parent.source_frontier, bytes(&wire["sourceFrontier"]));
        assert_eq!(
            parent.origin_nodes.len(),
            wire["originNodes"].as_array().unwrap().len()
        );
        assert!(!parent.origin_nodes[0].is_empty());
        // The SSZ result header is fixed-size; the execution header is RLP.
        assert_eq!(parent.header.len(), 177);
        assert_eq!(parent.execution_header[0], 0xf9);

        // The previous protocol's shape, without the two headers.
        let old = json!({"sourceFrontier": "0x", "originNodes": []});
        assert!(decode_parent(old).is_err());
    }

    #[test]
    fn decodes_a_replay_config() {
        let hex = |s: &str| alloy_primitives::hex::encode_prefixed(s.as_bytes());
        let evidence = r#"{"light":{"version":"fulu","data":{"finalized_header":{"a":1},"x":2}},"header":{"h":3},"y":4}"#;
        let config = decode_config(json!({
            "manifest": hex(r#"{"Instance": "0x01"}"#),
            "authority": hex("{ \"genesis\": 1 }\n"),
            "evidence": hex(evidence),
            "commitments": hex("{}"),
        }))
        .unwrap();
        // Exact text: the authority's hash is part of the rollup config hash.
        assert_eq!(config.authority, "{ \"genesis\": 1 }\n");
        assert_eq!(config.manifest, r#"{"Instance": "0x01"}"#);
        assert_eq!(
            serde_json::from_str::<Value>(&config.evidence).unwrap(),
            json!({"light": {"version": "fulu", "data": {"finalized_header": {"a": 1}}}, "header": {"h": 3}})
        );
    }
}
