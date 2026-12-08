//! Prover service for Metis settlement: watches L1Settlement, proves Batches
//! with the DA, state and aggregation guests and submits `acceptRange`.
//! After op-succinct's validity proposer (`validity/`).
pub mod blobs;
pub mod config;
pub mod contracts;
pub mod db;
pub mod history;
pub mod inputs;
pub mod l1;
pub mod metis_rpc;
pub mod proving;
pub mod publications;
pub mod service;
