-- Settlement by claim: signature proofs, and publications as blob positions.

-- A request is also made under the signature program's key. Rows written
-- before it are of other programs and match no current key.
ALTER TABLE requests ADD COLUMN signature_vkey BYTEA NOT NULL DEFAULT ''::bytea;
-- RequestType 3 is Signature: the signature proof of one Batch, with
-- start_height, end_height and batch_ids as for its DA proof.

-- DAPublished(batchID, offset, count) carries no publication ID and no
-- hashes any more: a publication is the blob transaction that set blob
-- positions offset..offset+count of the Batch, and its versioned hashes are
-- that transaction's.
DROP TABLE publications;
CREATE TABLE publications (
    l1_chain_id BIGINT NOT NULL,
    settlement_address BYTEA NOT NULL,
    batch_id BYTEA NOT NULL,
    tx_hash BYTEA NOT NULL,
    log_index BIGINT NOT NULL,
    blob_offset INT NOT NULL,
    versioned_hashes BYTEA[] NOT NULL,
    l1_block_number BIGINT NOT NULL,
    l1_block_hash BYTEA NOT NULL,
    l1_block_time BIGINT NOT NULL,
    PRIMARY KEY (l1_chain_id, settlement_address, tx_hash, log_index)
);
CREATE INDEX publications_batch ON publications (l1_chain_id, settlement_address, batch_id);

-- The index is rebuilt by scanning L1 again from L1_START_BLOCK: the
-- publications above are gone, and the Manifests indexed so far are of the
-- previous encoding.
DELETE FROM batches;
DELETE FROM scan_cursor;
