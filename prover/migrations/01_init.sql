-- Metis prover state. Like op-succinct's validity proposer, the requests
-- table is the state machine; everything else is an index of L1 events that
-- can be rebuilt by rescanning.

-- Every proof the service asks for.
CREATE TABLE requests (
    id BIGSERIAL PRIMARY KEY,
    -- RequestType: 0 DA (one Batch), 1 State (heights of one Batch),
    -- 2 Aggregation (one settlement).
    req_type SMALLINT NOT NULL,
    -- RequestStatus, see src/db/types.rs.
    status SMALLINT NOT NULL,
    -- RequestMode: 0 Real, 1 Mock.
    mode SMALLINT NOT NULL,
    -- Heights covered, inclusive. DA: the Batch. State: a sub-range of one
    -- Batch. Aggregation: the whole settlement.
    start_height BIGINT NOT NULL,
    end_height BIGINT NOT NULL,
    -- DA and State: their Batch. Aggregation: the settled Batches, in order.
    batch_ids BYTEA[] NOT NULL,
    -- Aggregation: the history checkpoint the settlement names.
    history_checkpoint_id BYTEA,
    -- Program keys and rollup configuration the proof was made under; rows
    -- under other values are ignored, so upgrading a program retires them.
    da_vkey BYTEA NOT NULL,
    range_vkey BYTEA NOT NULL,
    aggregation_vkey BYTEA NOT NULL,
    rollup_config_hash BYTEA NOT NULL,
    -- Committed public values (abi.encode of the guest's output).
    public_values BYTEA,
    -- State: the History Facts consumed, as a JSON array of hex strings.
    facts JSONB,
    -- bincode(ZKMProofWithPublicValues): compressed for DA and State, the
    -- on-chain proof for Aggregation.
    proof BYTEA,
    cycles BIGINT,
    witnessgen_duration_ms BIGINT,
    prove_duration_ms BIGINT,
    attempts INT NOT NULL DEFAULT 0,
    error TEXT,
    relay_tx_hash BYTEA,
    l1_chain_id BIGINT NOT NULL,
    settlement_address BYTEA NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT now(),
    updated_at TIMESTAMP NOT NULL DEFAULT now()
);
CREATE INDEX requests_lookup ON requests (l1_chain_id, settlement_address, req_type, status, start_height);

-- BatchRegistered: the Manifest of every registered Batch.
CREATE TABLE batches (
    l1_chain_id BIGINT NOT NULL,
    settlement_address BYTEA NOT NULL,
    batch_id BYTEA NOT NULL,
    manifest BYTEA NOT NULL,
    start_height BIGINT NOT NULL,
    end_height BIGINT NOT NULL,
    parent_block_id BYTEA NOT NULL,
    last_block_id BYTEA NOT NULL,
    blob_count INT NOT NULL,
    l1_block_number BIGINT NOT NULL,
    PRIMARY KEY (l1_chain_id, settlement_address, batch_id)
);
CREATE INDEX batches_start ON batches (l1_chain_id, settlement_address, start_height);

-- DAPublished: one row per blob transaction.
CREATE TABLE publications (
    l1_chain_id BIGINT NOT NULL,
    settlement_address BYTEA NOT NULL,
    publication_id BYTEA NOT NULL,
    batch_id BYTEA NOT NULL,
    blob_offset INT NOT NULL,
    versioned_hashes BYTEA[] NOT NULL,
    l1_block_number BIGINT NOT NULL,
    l1_block_hash BYTEA NOT NULL,
    l1_block_time BIGINT NOT NULL,
    PRIMARY KEY (l1_chain_id, settlement_address, publication_id)
);
CREATE INDEX publications_batch ON publications (l1_chain_id, settlement_address, batch_id);

-- HistoryRegistry CheckpointRegistered.
CREATE TABLE checkpoints (
    l1_chain_id BIGINT NOT NULL,
    registry_address BYTEA NOT NULL,
    checkpoint_id BYTEA NOT NULL,
    epoch BIGINT NOT NULL,
    slot BIGINT NOT NULL,
    l1_block_number BIGINT NOT NULL,
    PRIMARY KEY (l1_chain_id, registry_address, checkpoint_id)
);

-- Last L1 block scanned for the events above.
CREATE TABLE scan_cursor (
    l1_chain_id BIGINT NOT NULL,
    settlement_address BYTEA NOT NULL,
    l1_block_number BIGINT NOT NULL,
    PRIMARY KEY (l1_chain_id, settlement_address)
);

-- One service per settlement contract and database.
CREATE TABLE chain_locks (
    l1_chain_id BIGINT NOT NULL,
    settlement_address BYTEA NOT NULL,
    locked_at TIMESTAMP NOT NULL,
    PRIMARY KEY (l1_chain_id, settlement_address)
);
