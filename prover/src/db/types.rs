use alloy_primitives::B256;
use chrono::NaiveDateTime;
use sqlx::FromRow;

/// Where a request is. Proving runs in this process, so there is no
/// separate execution state.
#[derive(sqlx::Type, Debug, Copy, Clone, PartialEq, Eq)]
#[sqlx(type_name = "smallint")]
#[repr(i16)]
pub enum RequestStatus {
    /// Waiting for a proving slot.
    Unrequested = 0,
    /// Fetching data and building the guest input.
    WitnessGeneration = 1,
    /// Being proven.
    Prove = 2,
    /// Proof stored.
    Complete = 3,
    /// Aggregation only: `acceptRange` succeeded.
    Relayed = 4,
    /// Gave up; a new request replaces it.
    Failed = 5,
    /// No longer needed (settled by someone else, or a program changed).
    Cancelled = 6,
}

#[derive(sqlx::Type, Debug, Copy, Clone, PartialEq, Eq)]
#[sqlx(type_name = "smallint")]
#[repr(i16)]
pub enum RequestType {
    /// One Batch's blobs (DA guest).
    Da = 0,
    /// Consecutive heights of one Batch (range guest).
    State = 1,
    /// One settlement (aggregation guest).
    Aggregation = 2,
    /// One Batch's signatures (signature guest).
    Signature = 3,
}

#[derive(sqlx::Type, Debug, Copy, Clone, PartialEq, Eq)]
#[sqlx(type_name = "smallint")]
#[repr(i16)]
pub enum RequestMode {
    Real = 0,
    Mock = 1,
}

#[derive(FromRow, Debug, Clone)]
pub struct Request {
    pub id: i64,
    pub req_type: RequestType,
    pub status: RequestStatus,
    pub mode: RequestMode,
    pub start_height: i64,
    pub end_height: i64,
    pub batch_ids: Vec<Vec<u8>>,
    pub history_checkpoint_id: Option<Vec<u8>>,
    pub public_values: Option<Vec<u8>>,
    pub facts: Option<serde_json::Value>,
    pub proof: Option<Vec<u8>>,
    pub attempts: i32,
    pub created_at: NaiveDateTime,
}

impl Request {
    pub fn batch_ids(&self) -> Vec<B256> {
        self.batch_ids.iter().map(|b| B256::from_slice(b)).collect()
    }
}

/// A registered Batch (`BatchRegistered`).
#[derive(FromRow, Debug, Clone)]
pub struct Batch {
    pub batch_id: Vec<u8>,
    /// `abi.encode(BatchManifest)`, as emitted.
    pub manifest: Vec<u8>,
    pub start_height: i64,
    pub end_height: i64,
    pub parent_block_id: Vec<u8>,
    pub last_block_id: Vec<u8>,
    pub blob_count: i32,
}

/// One blob transaction of a Batch (`DAPublished`): it set the blob
/// positions `blob_offset..blob_offset + versioned_hashes.len()` in the
/// Batch's `publishedBitmap`.
#[derive(FromRow, Debug, Clone)]
pub struct Publication {
    pub batch_id: Vec<u8>,
    pub tx_hash: Vec<u8>,
    pub log_index: i64,
    pub blob_offset: i32,
    /// The versioned hashes of the transaction's blobs, in order.
    pub versioned_hashes: Vec<Vec<u8>>,
    pub l1_block_number: i64,
    pub l1_block_hash: Vec<u8>,
    pub l1_block_time: i64,
}

/// The program keys and configuration a request is made under.
#[derive(Debug, Clone, Copy)]
pub struct Commitments {
    pub da_vkey: B256,
    pub signature_vkey: B256,
    pub range_vkey: B256,
    pub aggregation_vkey: B256,
    pub rollup_config_hash: B256,
}
