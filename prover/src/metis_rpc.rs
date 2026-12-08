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

/// What the replay needs from one height.
#[derive(Clone, Debug)]
pub struct ReplayInput {
    /// SSZ `ReplayRecord`.
    pub record: Vec<u8>,
    /// RLP witness, all parts joined.
    pub witness: Vec<u8>,
    /// RLP execution header, for NORMAL records.
    pub header: Option<Vec<u8>>,
    /// RLP execution header of the candidate this height rejected for its
    /// execution hash.
    pub candidate_header: Option<Vec<u8>>,
    /// L1 History supplied at this height.
    pub history: Option<String>,
    /// The L1 source published as of this height.
    pub published: Option<L1Source>,
    /// History of a source authenticated but not yet published as of this height.
    pub pending_history: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawInput {
    record: Bytes,
    witness_length: U64,
    witness_hash: B256,
    witness_parts: U64,
    header: Option<Bytes>,
    candidate_header: Option<Bytes>,
    history: Option<Box<serde_json::value::RawValue>>,
    published: Option<RawSource>,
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
        if let Some(e) = reply.get("error") {
            bail!("{method}: {e}");
        }
        Ok(serde_json::from_value(
            reply.get("result").cloned().context("no result")?,
        )?)
    }

    pub async fn replay_config(&self) -> Result<ReplayConfig> {
        let c: RawConfig = self.call("metis_getReplayConfig", json!([])).await?;
        let text = |b: Bytes| String::from_utf8(b.to_vec()).context("network file is not UTF-8");
        Ok(ReplayConfig {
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

    /// What a replay resumed after `height` authenticates in the state of
    /// `height`: the RLP frontier opening the published L1 source under its
    /// consensus root, and the trie nodes opening L1Origin's latest record
    /// under its execution root.
    pub async fn replay_parent(&self, height: u64) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Raw {
            source_frontier: Bytes,
            origin_nodes: Vec<Bytes>,
        }
        let raw: Raw = self
            .call("metis_getReplayParent", json!([format!("{height:#x}")]))
            .await?;
        Ok((
            raw.source_frontier.to_vec(),
            raw.origin_nodes.iter().map(|n| n.to_vec()).collect(),
        ))
    }

    pub async fn replay_input(&self, height: u64) -> Result<ReplayInput> {
        let h = format!("{height:#x}");
        let raw: RawInput = self.call("metis_getReplayInput", json!([h])).await?;
        let (length, parts) = (
            raw.witness_length.to::<u64>(),
            raw.witness_parts.to::<u64>(),
        );
        let mut witness = Vec::with_capacity(length as usize);
        for part in 0..parts {
            let bytes: Bytes = self
                .call("metis_getReplayWitness", json!([h, format!("{part:#x}")]))
                .await?;
            witness.extend_from_slice(&bytes);
        }
        ensure!(
            witness.len() as u64 == length,
            "height {height}: witness length mismatch"
        );
        ensure!(
            alloy_primitives::keccak256(&witness) == raw.witness_hash,
            "height {height}: witness hash mismatch"
        );
        Ok(ReplayInput {
            record: raw.record.to_vec(),
            witness,
            header: raw.header.map(|h| h.to_vec()),
            candidate_header: raw.candidate_header.map(|h| h.to_vec()),
            history: raw.history.map(|h| bare(h.get())).transpose()?,
            published: raw
                .published
                .map(|p| -> Result<L1Source> {
                    Ok(L1Source {
                        finalized: p.finalized,
                        fork_version: p.fork_version.as_ref().try_into().context("fork version")?,
                        slot: p.slot.to(),
                        execution: p.execution,
                        number: p.number.to(),
                        state: p.state,
                        time: p.time.to(),
                        base_fee: be_bytes(p.base_fee),
                        blob_fee: be_bytes(p.blob_fee),
                    })
                })
                .transpose()?,
            pending_history: raw.pending_history.map(|h| bare(h.get())).transpose()?,
        })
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

    #[test]
    fn decodes_the_wire_shape() {
        let raw: RawInput = serde_json::from_value(json!({
            "head": {}, "record": "0x01", "witnessLength": "0x2", "witnessHash": format!("{:#x}", B256::ZERO),
            "witnessPartBytes": "0x400000", "witnessParts": "0x1", "header": null, "candidateHeader": null,
            "history": {"a": 1}, "pendingHistory": null,
            "published": {"anchorRoot": format!("{:#x}", B256::ZERO), "finalized": format!("{:#x}", B256::ZERO),
                "forkVersion": "0x01020304", "slot": "0x5", "execution": format!("{:#x}", B256::ZERO), "number": "0x6",
                "state": format!("{:#x}", B256::ZERO), "time": "0x7", "baseFee": "0x3b9aca00", "blobFee": "0x1", "input": "0x"}
        }))
        .unwrap();
        assert_eq!(raw.witness_parts.to::<u64>(), 1);
        assert_eq!(raw.history.unwrap().get(), r#"{"a":1}"#);
        let p = raw.published.unwrap();
        assert_eq!(p.slot.to::<u64>(), 5);
        assert_eq!(be_bytes(p.base_fee), vec![0x3b, 0x9a, 0xca, 0x00]);
    }
}
