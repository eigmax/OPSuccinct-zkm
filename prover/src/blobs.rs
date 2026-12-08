//! Blob download from a beacon node (Metis v5 §7.6 "下载 blob"). A blob is
//! accepted only if its KZG commitment hashes to the wanted versioned hash,
//! so the beacon node is not trusted.
use crate::db::Publication;
use alloy_primitives::B256;
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::collections::HashMap;

pub struct Beacon {
    url: String,
    client: reqwest::Client,
    genesis_time: u64,
    seconds_per_slot: u64,
}

impl Beacon {
    pub async fn connect(url: &str) -> Result<Self> {
        let client = reqwest::Client::new();
        let get = |path: &str| {
            let client = client.clone();
            let url = format!("{}{path}", url.trim_end_matches('/'));
            async move {
                client
                    .get(&url)
                    .send()
                    .await?
                    .error_for_status()?
                    .json::<Value>()
                    .await
            }
        };
        let genesis = get("/eth/v1/beacon/genesis").await?;
        let spec = get("/eth/v1/config/spec").await?;
        let number =
            |v: &Value| -> Result<u64> { Ok(v.as_str().context("not a string")?.parse()?) };
        Ok(Self {
            url: url.trim_end_matches('/').into(),
            client,
            genesis_time: number(&genesis["data"]["genesis_time"])?,
            seconds_per_slot: number(&spec["data"]["SECONDS_PER_SLOT"])?,
        })
    }

    /// The slot of the L1 block with timestamp `time`.
    pub fn slot_at(&self, time: u64) -> u64 {
        (time - self.genesis_time) / self.seconds_per_slot
    }

    pub async fn get(&self, path: &str) -> Result<Value> {
        Ok(self
            .client
            .get(format!("{}{path}", self.url))
            .send()
            .await?
            .error_for_status()
            .with_context(|| format!("beacon {path}"))?
            .json()
            .await?)
    }

    /// The blobs of a Batch, in Manifest order (`hashes`), from the beacon
    /// blocks of its publications.
    pub async fn batch_blobs(
        &self,
        hashes: &[B256],
        publications: &[Publication],
    ) -> Result<Vec<u8>> {
        let settings = c_kzg::ethereum_kzg_settings(0);
        let mut found: HashMap<B256, Vec<u8>> = HashMap::new();
        let mut slots: Vec<u64> = publications
            .iter()
            .map(|p| self.slot_at(p.l1_block_time as u64))
            .collect();
        slots.sort_unstable();
        slots.dedup();
        for slot in slots {
            let header = self.get(&format!("/eth/v1/beacon/headers/{slot}")).await?;
            let root = header["data"]["root"]
                .as_str()
                .context("header root")?
                .to_owned();
            let blobs = self.get(&format!("/eth/v1/beacon/blobs/{root}")).await?;
            for blob in blobs["data"].as_array().context("blobs")? {
                let bytes = alloy_primitives::hex::decode(blob.as_str().context("blob hex")?)?;
                let commitment = settings
                    .blob_to_kzg_commitment(&c_kzg::Blob::from_bytes(&bytes)?)?
                    .to_bytes();
                found.insert(metis_da::versioned_hash(commitment.as_slice()), bytes);
            }
        }
        let mut out = Vec::with_capacity(hashes.len() * metis_da_blob::BLOB_BYTES);
        for h in hashes {
            let blob = found
                .get(h)
                .with_context(|| format!("blob {h} not served by the beacon node"))?;
            ensure!(
                blob.len() == metis_da_blob::BLOB_BYTES,
                "blob {h} has the wrong size"
            );
            out.extend_from_slice(blob);
        }
        Ok(out)
    }
}
