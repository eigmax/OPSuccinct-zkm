//! Host side: the parts of a [`HistoryWitness`](crate::HistoryWitness) from
//! what Ethereum nodes serve, the execution JSON-RPC and the Beacon REST API.
use crate::history::{
    BLOCK_HASH_GINDEX, BeaconHeader, Checkpoint, GLOAS_PARENT_HASH_GINDEX, PayloadHeader,
    branch_root,
};
use alloy_primitives::{B256, U256, hex, keccak256};
use alloy_rlp::Encodable;
use alloy_sol_types::SolValue;
use anyhow::{Context, Result, ensure};
use serde_json::Value;

fn text<'a>(v: &'a Value, name: &str) -> Result<&'a str> {
    v[name].as_str().with_context(|| format!("missing {name}"))
}

fn bytes(v: &Value, name: &str) -> Result<Vec<u8>> {
    let encoded = text(v, name)?;
    hex::decode(encoded.strip_prefix("0x").context("hex prefix")?)
        .with_context(|| format!("bad {name}"))
}

fn fixed<const N: usize>(v: &Value, name: &str) -> Result<[u8; N]> {
    bytes(v, name)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("wrong {name} length"))
}

fn decimal(v: &Value, name: &str) -> Result<u64> {
    text(v, name)?
        .parse()
        .with_context(|| format!("bad {name}"))
}

/// The RLP of an execution header from its JSON-RPC form
/// (`eth_getBlockByHash`), Cancun to Amsterdam. It must hash to the header's
/// `hash`.
pub fn execution_header_rlp(header: &Value) -> Result<Vec<u8>> {
    // Field and byte width; 0 for a quantity, `None` for any length.
    let mut fields = vec![
        ("parentHash", Some(32)),
        ("sha3Uncles", Some(32)),
        ("miner", Some(20)),
        ("stateRoot", Some(32)),
        ("transactionsRoot", Some(32)),
        ("receiptsRoot", Some(32)),
        ("logsBloom", Some(256)),
        ("difficulty", Some(0)),
        ("number", Some(0)),
        ("gasLimit", Some(0)),
        ("gasUsed", Some(0)),
        ("timestamp", Some(0)),
        ("extraData", None),
        ("mixHash", Some(32)),
        ("nonce", Some(8)),
        ("baseFeePerGas", Some(0)),
        ("withdrawalsRoot", Some(32)),
        ("blobGasUsed", Some(0)),
        ("excessBlobGas", Some(0)),
        ("parentBeaconBlockRoot", Some(32)),
        ("requestsHash", Some(32)),
    ];
    if !header["blockAccessListHash"].is_null() || !header["slotNumber"].is_null() {
        fields.extend([("blockAccessListHash", Some(32)), ("slotNumber", Some(0))]);
    }
    let mut payload = Vec::new();
    for (name, width) in fields {
        let value = match width {
            Some(0) => {
                let digits = text(header, name)?
                    .strip_prefix("0x")
                    .context("quantity prefix")?;
                let n = U256::from_str_radix(digits, 16).with_context(|| format!("bad {name}"))?;
                n.to_be_bytes_trimmed_vec()
            }
            _ => {
                let value = bytes(header, name)?;
                ensure!(
                    width.is_none_or(|w| value.len() == w),
                    "wrong {name} length"
                );
                value
            }
        };
        value.as_slice().encode(&mut payload);
    }
    let mut out = Vec::with_capacity(payload.len() + 3);
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(&payload);
    ensure!(
        keccak256(&out).0 == fixed::<32>(header, "hash")?,
        "header fields do not hash to its hash"
    );
    Ok(out)
}

/// A `BeaconBlockHeader` from its Beacon API JSON form.
pub fn beacon_header(header: &Value) -> Result<BeaconHeader> {
    Ok(BeaconHeader {
        slot: decimal(header, "slot")?,
        proposer_index: decimal(header, "proposer_index")?,
        parent_root: fixed(header, "parent_root")?,
        state_root: fixed(header, "state_root")?,
        body_root: fixed(header, "body_root")?,
    })
}

fn nodes(branch: &Value) -> Result<Vec<[u8; 32]>> {
    branch
        .as_array()
        .context("missing execution_branch")?
        .iter()
        .map(|node| {
            let node = node.as_str().context("branch node")?;
            let node = hex::decode(node.strip_prefix("0x").context("hex prefix")?)?;
            <[u8; 32]>::try_from(node).map_err(|_| anyhow::anyhow!("branch node length"))
        })
        .collect()
}

/// The [`Checkpoint`] of a finalized block from its light-client header, as
/// the Beacon API serves it in a bootstrap or a finality update, and the
/// registry's identity. `gloas_slot` is the first Gloas slot.
///
/// A Fulu response holds `beacon`, the `execution` payload header and its
/// `execution_branch` to the body. A Gloas response holds `beacon`,
/// `execution_block_hash` and an `execution_branch` of the Gloas depth, padded
/// with zero nodes in front for a block before Gloas.
pub fn checkpoint(
    light_header: &Value,
    network: B256,
    instance: B256,
    profile: B256,
    epoch: u64,
    gloas_slot: u64,
) -> Result<Checkpoint> {
    let header = beacon_header(&light_header["beacon"])?;
    let branch = nodes(&light_header["execution_branch"])?;
    let (execution, execution_branch) = if light_header["execution"].is_null() {
        let gindex = if header.slot >= gloas_slot {
            GLOAS_PARENT_HASH_GINDEX
        } else {
            BLOCK_HASH_GINDEX
        };
        let padding = branch
            .len()
            .checked_sub(gindex.ilog2() as usize)
            .context("short execution branch")?;
        let (padding, siblings) = branch.split_at(padding);
        ensure!(
            padding.iter().all(|node| *node == [0; 32]),
            "execution branch padding"
        );
        (
            fixed(light_header, "execution_block_hash")?,
            siblings.to_vec(),
        )
    } else {
        ensure!(header.slot < gloas_slot, "payload header in a Gloas block");
        let payload = payload_header(&light_header["execution"])?;
        (payload.block_hash.0, payload.block_hash_branch(&branch)?)
    };
    Ok(Checkpoint {
        network: network.0,
        instance: instance.0,
        profile: profile.0,
        epoch,
        header,
        execution,
        execution_branch,
    })
}

fn payload_header(p: &Value) -> Result<PayloadHeader> {
    Ok(PayloadHeader {
        parent_hash: fixed(p, "parent_hash")?.into(),
        fee_recipient: fixed(p, "fee_recipient")?,
        state_root: fixed(p, "state_root")?.into(),
        receipts_root: fixed(p, "receipts_root")?.into(),
        logs_bloom: bytes(p, "logs_bloom")?,
        prev_randao: fixed(p, "prev_randao")?.into(),
        block_number: decimal(p, "block_number")?,
        gas_limit: decimal(p, "gas_limit")?,
        gas_used: decimal(p, "gas_used")?,
        timestamp: decimal(p, "timestamp")?,
        extra_data: bytes(p, "extra_data")?,
        base_fee_per_gas: text(p, "base_fee_per_gas")?
            .parse()
            .context("bad base_fee_per_gas")?,
        block_hash: fixed(p, "block_hash")?.into(),
        transactions_root: fixed(p, "transactions_root")?.into(),
        withdrawals_root: fixed(p, "withdrawals_root")?.into(),
        blob_gas_used: decimal(p, "blob_gas_used")?,
        excess_blob_gas: decimal(p, "excess_blob_gas")?,
    })
}

/// A made-up L1 for tests and cycle measurements: every slot from 0 has a
/// Beacon block and an execution block. Before `gloas` the Beacon block of
/// slot `n` carries execution block `n`; from `gloas` on it holds a bid on
/// block `n`, whose parent is block `n - 1`. A Gloas slot can withhold its
/// payload: it then has a Beacon block and no execution block, and the next
/// bid builds on the same parent.
pub struct SyntheticL1 {
    beacons: Vec<BeaconHeader>,
    headers: Vec<Vec<u8>>,
    /// Per slot, the number of execution blocks up to and including it.
    revealed: Vec<usize>,
    gloas: u64,
}

impl SyntheticL1 {
    /// Generalized index of the execution hash in the body of slot `slot`.
    fn gindex(&self, slot: u64) -> u64 {
        if slot >= self.gloas {
            GLOAS_PARENT_HASH_GINDEX
        } else {
            BLOCK_HASH_GINDEX
        }
    }

    /// Index of the execution block the body of slot `slot` proves: its own
    /// before Gloas, the last one revealed before it from Gloas on.
    fn executed(&self, slot: u64) -> usize {
        let through = if slot >= self.gloas { slot - 1 } else { slot };
        self.revealed[through as usize] - 1
    }

    /// Siblings of that execution block hash in the body of slot `slot`.
    fn siblings(&self, slot: u64) -> Vec<[u8; 32]> {
        (0..self.gindex(slot).ilog2())
            .map(|depth| keccak256((slot, depth as u64).abi_encode()).0)
            .collect()
    }

    /// An L1 without Gloas.
    pub fn new(slots: u64) -> Self {
        Self::with_gloas(slots, u64::MAX)
    }

    /// An L1 whose first Gloas slot is `gloas`, at least 1.
    pub fn with_gloas(slots: u64, gloas: u64) -> Self {
        Self::with_withheld(slots, gloas, &[])
    }

    /// The same, where the Gloas slots `withheld` reveal no payload.
    pub fn with_withheld(slots: u64, gloas: u64, withheld: &[u64]) -> Self {
        assert!(gloas > 0, "a Gloas block needs an executed parent");
        assert!(withheld.iter().all(|slot| *slot >= gloas));
        let mut l1 = Self {
            beacons: Vec::new(),
            headers: Vec::new(),
            revealed: Vec::new(),
            gloas,
        };
        let (mut parent, mut parent_beacon) = (B256::ZERO, B256::ZERO);
        for slot in 0..slots {
            if withheld.contains(&slot) {
                l1.revealed.push(l1.headers.len());
                l1.push_beacon(slot, &mut parent_beacon);
                continue;
            }
            // A 21-field header as long as a real one; only the number and
            // the two hash links are filled in.
            let mut payload = Vec::new();
            for field in 0..21 {
                match field {
                    0 => parent.as_slice().encode(&mut payload),
                    2 => [0u8; 20].as_slice().encode(&mut payload),
                    6 => [0u8; 256].as_slice().encode(&mut payload),
                    8 => U256::from(slot)
                        .to_be_bytes_trimmed_vec()
                        .as_slice()
                        .encode(&mut payload),
                    14 => [0u8; 8].as_slice().encode(&mut payload),
                    19 => parent_beacon.as_slice().encode(&mut payload),
                    1 | 3 | 4 | 5 | 13 | 16 | 20 => [0u8; 32].as_slice().encode(&mut payload),
                    _ => [0u8; 0].as_slice().encode(&mut payload),
                }
            }
            let mut header = Vec::new();
            alloy_rlp::Header {
                list: true,
                payload_length: payload.len(),
            }
            .encode(&mut header);
            header.extend_from_slice(&payload);
            parent = keccak256(&header);
            l1.headers.push(header);
            l1.revealed.push(l1.headers.len());
            l1.push_beacon(slot, &mut parent_beacon);
        }
        l1
    }

    /// Append the Beacon block of `slot` on `parent`, and move `parent` to it.
    fn push_beacon(&mut self, slot: u64, parent: &mut B256) {
        let proven = keccak256(&self.headers[self.executed(slot)]);
        let beacon = BeaconHeader {
            slot,
            proposer_index: slot % 7,
            parent_root: parent.0,
            state_root: keccak256(("state", slot).abi_encode()).0,
            body_root: branch_root(proven.0, &self.siblings(slot), self.gindex(slot))
                .expect("full branch"),
        };
        *parent = beacon.root();
        self.beacons.push(beacon);
    }

    /// The fact of the Beacon block at `slot`.
    pub fn fact(&self, slot: u64) -> crate::Fact {
        crate::Fact {
            slot,
            beacon: self.beacons[slot as usize].root(),
            execution: keccak256(&self.headers[self.executed(slot)]),
        }
    }

    /// The witness authenticating the facts of `slots`, ascending, under the
    /// block at `checkpoint` as the finalized checkpoint.
    pub fn witness(&self, checkpoint: u64, slots: &[u64]) -> crate::HistoryWitness {
        let top = self.executed(checkpoint);
        let bottom = slots.first().map_or(top, |slot| self.executed(*slot));
        crate::HistoryWitness {
            checkpoint: Checkpoint {
                network: [0x41; 32],
                instance: [0x42; 32],
                profile: [0x43; 32],
                epoch: checkpoint / 32,
                header: self.beacons[checkpoint as usize].clone(),
                execution: keccak256(&self.headers[top]).0,
                execution_branch: self.siblings(checkpoint),
            },
            headers: (bottom..=top)
                .rev()
                .map(|n| self.headers[n].clone())
                .collect(),
            beacons: slots
                .iter()
                .filter(|slot| **slot < self.gloas)
                .map(|slot| self.beacons[*slot as usize].clone())
                .collect(),
            bridge: self.bridge(checkpoint, slots),
            ancestors: slots.iter().find(|slot| **slot >= self.gloas).map_or(
                Vec::new(),
                |oldest| {
                    (*oldest..checkpoint)
                        .rev()
                        .map(|slot| self.beacons[slot as usize].clone())
                        .collect()
                },
            ),
        }
    }

    /// The Gloas Beacon headers between the last block before Gloas, if a
    /// fact is of it, and the block the execution chain names above it.
    fn bridge(&self, checkpoint: u64, slots: &[u64]) -> Vec<BeaconHeader> {
        let Some(last) = self.gloas.checked_sub(1).filter(|s| slots.contains(s)) else {
            return Vec::new();
        };
        // The first slot after Gloas whose payload is in the chain, or the
        // checkpoint when none is below it.
        let next = (self.gloas..checkpoint)
            .find(|slot| self.revealed[*slot as usize] > self.revealed[last as usize])
            .unwrap_or(checkpoint);
        (last + 1..next)
            .rev()
            .map(|slot| self.beacons[slot as usize].clone())
            .collect()
    }
}
