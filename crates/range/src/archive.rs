//! Range inputs from a Metis history archive (`spec/testvectors/*history.tar.gz`):
//! `manifest.json`, `authority.json`, `evidence.json`, `commitments.json`
//! and, per height h, the signed record `h.ssz`, `h.witness.rlp`, the
//! execution or candidate header and `h.history.json` where the height needs
//! one. The range inputs carry the unsigned `ReplayInputs` of each record,
//! as a Batch's blobs do.
use crate::{HeightInput, L1Source, OutboxState, ParentInput, RollupConfig, Start};
use alloy_primitives::B256;
use alloy_rlp::Header;
use anyhow::{Context, Result};
use metis_execution_stf::replay::RangeReplay;
use metis_protocol::normal::{Head, ReplayInputs, ReplayRecord, WitnessSections};
use serde_json::Value;
use ssz::{Decode, Encode};
use std::{collections::HashMap, io::Read, path::Path};

pub struct Archive {
    files: HashMap<String, Vec<u8>>,
}

impl Archive {
    pub fn open(path: &Path) -> Result<Self> {
        let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(file));
        let mut files = HashMap::new();
        for entry in archive.entries()? {
            let mut entry = entry?;
            if entry.header().entry_type().is_file() {
                let name = entry.path()?.to_string_lossy().into_owned();
                let mut bytes = Vec::new();
                entry.read_to_end(&mut bytes)?;
                files.insert(name, bytes);
            }
        }
        Ok(Self { files })
    }

    pub fn read(&self, name: &str) -> Result<&[u8]> {
        self.files
            .get(name)
            .map(Vec::as_slice)
            .with_context(|| format!("missing {name}"))
    }

    fn text(&self, name: &str) -> Result<String> {
        Ok(String::from_utf8(self.read(name)?.to_vec())?)
    }

    fn json(&self, name: &str) -> Result<Value> {
        Ok(serde_json::from_slice(self.read(name)?)?)
    }

    /// The archive network, with no Outbox and Genesis at execution height 0.
    pub fn config(&self) -> Result<RollupConfig> {
        let manifest = self.json("manifest.json")?;
        let hash =
            |key: &str| -> Result<B256> { Ok(serde_json::from_value(manifest[key].clone())?) };
        Ok(RollupConfig {
            instance: hash("Instance")?,
            chain_id: manifest["ChainID"].as_u64().context("ChainID")?,
            execution_profile: hash("ExecutionProfileID")?,
            upgrades: serde_json::from_value(manifest["HubUpgrades"].clone()).unwrap_or_default(),
            execution_genesis: 0,
            outbox: None,
            authority: self.text("authority.json")?,
        })
    }

    pub fn genesis_head(&self) -> Result<Head> {
        let c = self.json("commitments.json")?;
        let hash = |key: &str| -> Result<[u8; 32]> {
            Ok(serde_json::from_value::<B256>(c[key].clone())?.0)
        };
        let initial = metis_protocol::l1::external(
            &self.json("authority.json")?,
            &self.json("evidence.json")?,
        )?;
        Ok(Head {
            h: 0,
            e: 0,
            time: initial.time,
            block_id: hash("GenesisBlockID")?,
            consensus_root: hash("ConsensusStateRoot")?,
            execution_hash: hash("ExecutionBlockHash")?,
            execution_root: hash("ExecutionStateRoot")?,
        })
    }

    pub fn genesis(&self) -> Result<Start> {
        Ok(Start::Genesis {
            head: self.genesis_head()?.as_ssz_bytes(),
            evidence: crate::bare_evidence(&self.json("evidence.json")?).to_string(),
        })
    }

    /// Replay heights `1..=parent` natively from Genesis. Returns the cursor
    /// after `parent` and the last History supplied on the way, which a
    /// resumed range must supply again while that source is pending.
    pub fn replay_to(&self, parent: u64) -> Result<(RangeReplay, Option<String>)> {
        let mut replay = RangeReplay::from_genesis(
            self.genesis_head()?,
            serde_json::from_value(self.json("manifest.json")?)?,
            None,
            self.json("authority.json")?,
            metis_protocol::l1::Finality::External,
            &self.json("evidence.json")?,
        )?;
        let mut last = None;
        for h in 1..=parent {
            let input = self.height(h)?;
            let history: Option<Value> = input
                .history
                .as_deref()
                .map(serde_json::from_str)
                .transpose()?;
            let record = ReplayInputs::from_ssz_bytes(&input.record)
                .map_err(|e| anyhow::anyhow!("record SSZ: {e:?}"))?;
            replay.advance_unsigned(
                record,
                &input.witness,
                &input.header,
                &[],
                &[],
                history.as_ref(),
            )?;
            if input.history.is_some() {
                last = input.history;
            }
        }
        Ok((replay, last))
    }

    /// The signed record of height `h`, as the archive holds it.
    pub fn signed_record(&self, h: u64) -> Result<ReplayRecord> {
        ReplayRecord::decode_canonical(self.read(&format!("{h}.ssz"))?)
    }

    /// Start after `parent`, whose cursor `parent_replay` holds. The L1
    /// source and L1Origin record are opened by the witness of `parent + 1`,
    /// which must open the `L1_ANCHOR` leaf; its execution witness also
    /// carries the execution header the parent names.
    pub fn start_after(&self, parent: u64, parent_replay: &RangeReplay) -> Result<Start> {
        let record = self.signed_record(parent)?;
        let witness = self.read(&format!("{}.witness.rlp", parent + 1))?;
        let sections = WitnessSections::decode(witness)?;
        // geth ExtWitness: [headers, codes, nodes, keys].
        let execution = rlp_items(sections.execution)?;
        let nodes = rlp_items(execution.get(2).context("missing witness nodes")?)?
            .into_iter()
            .map(|node| Ok(Header::decode_bytes(&mut &node[..], false)?.to_vec()))
            .collect::<Result<Vec<_>>>()?;
        let execution_header = rlp_items(execution.first().context("missing witness headers")?)?
            .into_iter()
            .find(|raw| alloy_primitives::keccak256(raw).0 == record.header.execution_hash)
            .context("missing parent execution header")?
            .to_vec();
        Ok(Start::Parent(Box::new(ParentInput {
            header: record.header.as_ssz_bytes(),
            execution_header,
            outbox: parent_replay.outbox().map(|c| OutboxState {
                identity: c.identity,
                root: c.root,
                count: c.count,
            }),
            published: L1Source::from(parent_replay.published()),
            source_frontier: sections.native_frontier.to_vec(),
            origin_nodes: nodes,
        })))
    }

    /// The inputs of height `h`.
    pub fn height(&self, h: u64) -> Result<HeightInput> {
        let r = self.signed_record(h)?;
        let record = r.replay_inputs().as_ssz_bytes();
        let header = match (r.header.kind, r.body.predicate) {
            (1, _) => self.read(&format!("{h}.header.rlp"))?.to_vec(),
            (3, 2) => self.read(&format!("{h}.candidate-header.rlp"))?.to_vec(),
            _ => vec![],
        };
        Ok(HeightInput {
            record,
            witness: self.read(&format!("{h}.witness.rlp"))?.to_vec(),
            header,
            requests: vec![],
            release_code: vec![],
            history: self
                .json(&format!("{h}.history.json"))
                .ok()
                .map(|history| crate::bare_history(&history).to_string()),
        })
    }
}

/// The RLP items of the list `raw`, each with its header.
fn rlp_items(raw: &[u8]) -> Result<Vec<&[u8]>> {
    let mut payload = raw;
    let mut list = Header::decode_bytes(&mut payload, true)?;
    let mut out = vec![];
    while !list.is_empty() {
        let item = list;
        let header = Header::decode(&mut list)?;
        list = &list[header.payload_length..];
        out.push(&item[..item.len() - list.len()]);
    }
    Ok(out)
}
