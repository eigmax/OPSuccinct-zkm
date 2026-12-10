//! The service against the real L1 contracts on a local `anvil`: the range
//! verifier's pinned values, the bytes checked before a submission, the L1
//! index and the published-bitmap witness.
//!
//! Needs `anvil` and `cast` (Foundry) and Metis's compiled contracts
//! (`contracts/out` of the Metis checkout beside this repository); the test
//! says so and passes when one is missing. The index part also needs
//! `TEST_DATABASE_URL`.
use alloy::{
    eips::BlockNumberOrTag,
    network::{EthereumWallet, TransactionBuilder},
    providers::{DynProvider, Provider, ProviderBuilder},
    rpc::types::TransactionRequest,
    signers::local::PrivateKeySigner,
    sol,
};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::{SolCall, SolValue};
use metis_aggregation::{
    SettlementPublicValues, authenticate_publications,
    publication::{full_bitmap, state_root},
};
use metis_prover::{
    contracts::{
        IL1Settlement, IZirenRangeVerifier, Programs, check_adapter, check_submission,
        settlement_claim,
    },
    db::Db,
    l1::{Indexer, blob_count, published, published_bitmap},
    publications, service,
};
use std::{
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

sol! {
    struct SourceProfileRange {
        uint64 start;
        bytes32 profile;
    }

    struct GenesisAnchor {
        bytes32 consensusBlockID;
        bytes32 consensusStateRoot;
        bytes32 executionBlockHash;
        bytes32 executionStateRoot;
    }

    function initialize(
        address owner,
        bytes32 network,
        bytes32 instance,
        bytes32 settlementProfile,
        SourceProfileRange[] profiles,
        GenesisAnchor anchor
    );

    function setDAPublisher(address publisher, bool authorized);
}

/// anvil's first development account.
const KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const PUBLISH_DA: &str = "publishDA((bytes32,uint32,bytes32,uint64,uint64,bytes32,bytes32,bytes32,uint64,bytes32),uint32,bytes32[])";

fn tool(name: &str) -> Option<PathBuf> {
    let home = std::env::var("HOME").unwrap_or_default();
    [format!("{home}/.foundry/bin/{name}"), name.to_owned()]
        .into_iter()
        .map(PathBuf::from)
        .find(|path| {
            Command::new(path)
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        })
}

fn artifacts() -> Option<PathBuf> {
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../metis-v2/contracts/out");
    out.join("L1Settlement.sol/L1Settlement.json")
        .exists()
        .then_some(out)
}

/// Stops the node it started when dropped.
struct Anvil {
    child: Child,
    url: String,
}

impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn anvil(binary: &Path) -> Anvil {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let child = Command::new(binary)
        .args([
            "--port",
            &port.to_string(),
            "--hardfork",
            "osaka",
            "--silent",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start anvil");
    let node = Anvil {
        child,
        url: format!("http://127.0.0.1:{port}"),
    };
    let probe = ProviderBuilder::new().connect_http(node.url.parse().unwrap());
    for _ in 0..100 {
        if probe.get_chain_id().await.is_ok() {
            return node;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("anvil did not start");
}

fn bytecode(out: &Path, artifact: &str) -> Vec<u8> {
    let json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join(artifact)).unwrap()).unwrap();
    alloy_primitives::hex::decode(json["bytecode"]["object"].as_str().unwrap()).unwrap()
}

async fn send(l1: &DynProvider, tx: TransactionRequest) -> alloy::rpc::types::TransactionReceipt {
    let receipt = l1
        .send_transaction(tx)
        .await
        .expect("send")
        .get_receipt()
        .await
        .expect("receipt");
    assert!(receipt.status(), "transaction reverted");
    receipt
}

async fn deploy(l1: &DynProvider, out: &Path, artifact: &str, args: Vec<u8>) -> Address {
    let mut code = bytecode(out, artifact);
    code.extend(args);
    send(l1, TransactionRequest::default().with_deploy_code(code))
        .await
        .contract_address
        .expect("deployed")
}

/// `cast send --blob`: a transaction with the blob `cast` makes of `file`.
/// Returns the transaction hash.
fn blob_transaction(cast: &Path, url: &str, file: &Path, to: Address, call: &[String]) -> B256 {
    let output = Command::new(cast)
        .args(["send", "--rpc-url", url, "--private-key", KEY, "--json"])
        .args(["--blob", "--path"])
        .arg(file)
        .arg(to.to_string())
        .args(call)
        .output()
        .expect("cast send");
    assert!(
        output.status.success(),
        "cast send: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let receipt: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(receipt["status"], "0x1", "blob transaction reverted");
    receipt["transactionHash"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

/// The versioned hash of the one blob of transaction `hash`.
async fn blob_hash(l1: &DynProvider, hash: B256) -> B256 {
    let tx: serde_json::Value = l1
        .raw_request("eth_getTransactionByHash".into(), (hash,))
        .await
        .unwrap();
    let hashes: Vec<B256> = serde_json::from_value(tx["blobVersionedHashes"].clone())
        .unwrap_or_else(|e| panic!("blob hashes of {tx}: {e}"));
    assert_eq!(hashes.len(), 1, "one blob per transaction");
    hashes[0]
}

/// `keccak256(abi.encode(METIS_BLOB_LEAF_V1, index, hash))`: a leaf of the
/// Manifest's blob hash tree, which a publication of the other blob of a
/// two-blob Batch gives as its range proof.
fn leaf(index: u32, hash: B256) -> B256 {
    keccak256((keccak256(b"METIS_BLOB_LEAF_V1"), index, hash).abi_encode_params())
}

struct Header {
    number: u64,
    state_root: B256,
}

/// The state root of block `number`, from its header as the guest takes it.
async fn header(l1: &DynProvider, number: u64) -> Header {
    let block: serde_json::Value = l1
        .raw_request(
            "eth_getBlockByNumber".into(),
            (format!("{number:#x}"), false),
        )
        .await
        .unwrap();
    let rlp = metis_aggregation::witness::execution_header_rlp(&block).unwrap();
    assert_eq!(
        keccak256(&rlp).to_string(),
        block["hash"].as_str().unwrap(),
        "header does not hash to the block"
    );
    Header {
        number,
        state_root: state_root(&rlp).unwrap(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn settlement_on_anvil() {
    let (Some(anvil_bin), Some(cast), Some(out)) = (tool("anvil"), tool("cast"), artifacts())
    else {
        eprintln!("skipped: needs anvil, cast and ../metis-v2/contracts/out");
        return;
    };
    let node = anvil(&anvil_bin).await;
    let signer: PrivateKeySigner = KEY.parse().unwrap();
    let owner = signer.address();
    let l1 = ProviderBuilder::new()
        .wallet(EthereumWallet::from(signer))
        .connect_http(node.url.parse().unwrap())
        .erased();

    // What the range verifier is deployed for.
    let own = Programs {
        aggregation_vkey: keccak256(b"aggregation vkey"),
        range_vkey: B256::with_last_byte(9),
        da_vkey: B256::with_last_byte(10),
        signature_vkey: B256::with_last_byte(11),
        rollup_config_hash: B256::with_last_byte(8),
    };
    let (network, instance, profile) = (
        keccak256(b"network"),
        keccak256(b"instance"),
        keccak256(b"settlement profile"),
    );
    let source_profile = keccak256(b"source profile");

    let pinned = deploy(
        &l1,
        &out,
        "ZirenRangeVerifier.t.sol/PinnedZirenVerifier.json",
        vec![],
    )
    .await;
    let registry = deploy(
        &l1,
        &out,
        "HistoryRegistry.sol/HistoryRegistry.json",
        (
            network,
            keccak256(b"history"),
            keccak256(b"history profile"),
            u64::MAX,
            32u64,
        )
            .abi_encode_params(),
    )
    .await;
    let adapter = deploy(
        &l1,
        &out,
        "ZirenRangeVerifier.sol/ZirenRangeVerifier.json",
        (
            pinned,
            own.aggregation_vkey,
            own.range_vkey,
            own.da_vkey,
            own.signature_vkey,
            own.rollup_config_hash,
            profile,
        )
            .abi_encode_params(),
    )
    .await;
    let implementation = deploy(
        &l1,
        &out,
        "L1Settlement.sol/L1Settlement.json",
        (registry, adapter, B256::ZERO, B256::ZERO, 0u64, B256::ZERO).abi_encode_params(),
    )
    .await;
    let genesis = GenesisAnchor {
        consensusBlockID: keccak256(b"genesis block"),
        consensusStateRoot: keccak256(b"genesis cl"),
        executionBlockHash: keccak256(b"genesis el"),
        executionStateRoot: keccak256(b"genesis state"),
    };
    let initialize = initializeCall {
        owner,
        network,
        instance,
        settlementProfile: profile,
        profiles: vec![SourceProfileRange {
            start: 1,
            profile: source_profile,
        }],
        anchor: genesis.clone(),
    }
    .abi_encode();
    let settlement = deploy(
        &l1,
        &out,
        "ERC1967Proxy.sol/ERC1967Proxy.default.json",
        (implementation, Bytes::from(initialize)).abi_encode_params(),
    )
    .await;
    let contract = IL1Settlement::new(settlement, &l1);

    // Startup: the settlement names its range verifier, and the verifier
    // what it pins.
    assert_eq!(contract.rangeVerifier().call().await.unwrap(), adapter);
    assert_eq!(contract.historyRegistry().call().await.unwrap(), registry);
    let (read, adapter_profile) = service::adapter_programs(&l1, adapter).await.unwrap();
    assert_eq!(read, own);
    let settlement_profile = contract.settlementProfile().call().await.unwrap();
    check_adapter(&own, &read, adapter_profile, settlement_profile).unwrap();
    for other in [
        Programs {
            signature_vkey: B256::with_last_byte(12),
            ..own
        },
        Programs {
            da_vkey: B256::with_last_byte(12),
            ..own
        },
        Programs {
            range_vkey: B256::with_last_byte(12),
            ..own
        },
        Programs {
            aggregation_vkey: B256::with_last_byte(12),
            ..own
        },
        Programs {
            rollup_config_hash: B256::with_last_byte(12),
            ..own
        },
    ] {
        assert!(check_adapter(&other, &read, adapter_profile, settlement_profile).is_err());
    }
    // A contract that is no Ziren range verifier has no such values.
    assert!(service::adapter_programs(&l1, registry).await.is_err());

    // Before a submission: the settlement builds the values it hands its
    // verifier from the claim and its own state, and the verifier the bytes
    // the proof must commit. They are the guest's for a proof of this
    // settlement, these programs and the current anchor, and of no other.
    let anchor = contract.currentAnchor().call().await.unwrap();
    assert_eq!(anchor.consensusHeight, 0);
    assert_eq!(anchor.consensusBlockID, genesis.consensusBlockID);
    let mut post: metis_aggregation::StateAnchor = anchor.clone().into();
    post.consensusHeight = 39;
    post.consensusBlockID = keccak256(b"block 39");
    post.executionHeight = 39;
    let guest = SettlementPublicValues {
        network,
        instance,
        profile,
        settlement,
        batch: keccak256(b"batches"),
        replay: keccak256(b"replays"),
        rollupConfigHash: own.rollup_config_hash,
        rangeVkeyCommitment: own.range_vkey,
        daVkeyCommitment: own.da_vkey,
        signatureVkeyCommitment: own.signature_vkey,
        historyCheckpointID: keccak256(b"checkpoint"),
        parent: anchor.clone().into(),
        post,
    };
    let values = contract
        .proofPublicValues(settlement_claim(&guest))
        .call()
        .await
        .unwrap();
    let verifier = IZirenRangeVerifier::new(adapter, &l1);
    let rebuilt = verifier
        .proofValues(settlement, values.clone())
        .call()
        .await
        .unwrap();
    let committed = guest.abi_encode();
    assert_eq!(rebuilt.to_vec(), committed);
    check_submission(&committed, &values, Some(&rebuilt)).unwrap();
    check_submission(&committed, &values, None).unwrap();
    // A proof for another settlement, or made under other programs or from
    // another anchor, does not pass.
    let changed = |change: &dyn Fn(&mut SettlementPublicValues)| {
        let mut other = guest.clone();
        change(&mut other);
        other.abi_encode()
    };
    for other in [
        changed(&|g| g.settlement = registry),
        changed(&|g| g.signatureVkeyCommitment = B256::with_last_byte(12)),
        changed(&|g| g.rollupConfigHash = B256::with_last_byte(12)),
        changed(&|g| g.parent.consensusBlockID = keccak256(b"another parent")),
        changed(&|g| g.instance = keccak256(b"another instance")),
    ] {
        assert!(check_submission(&other, &values, Some(&rebuilt)).is_err());
    }

    // Publications: a Batch of two blobs, published one blob at a time, the
    // second position first.
    assert_eq!(
        contract.PUBLISHED_BITMAP_SLOT().call().await.unwrap(),
        U256::from(metis_aggregation::publication::PUBLISHED_BITMAP_SLOT)
    );
    send(
        &l1,
        TransactionRequest::default()
            .with_to(settlement)
            .with_input(
                setDAPublisherCall {
                    publisher: owner,
                    authorized: true,
                }
                .abi_encode(),
            ),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("metis-prover-l1-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let files = [dir.join("blob0"), dir.join("blob1")];
    std::fs::write(&files[0], b"the first blob of the Batch").unwrap();
    std::fs::write(&files[1], b"the second blob of the Batch").unwrap();
    // The hashes `cast` gives these files, from transactions to nobody.
    let nobody = Address::repeat_byte(0xee);
    let mut hashes = Vec::new();
    for file in &files {
        let tx = blob_transaction(&cast, &node.url, file, nobody, &[]);
        hashes.push(blob_hash(&l1, tx).await);
    }
    assert_ne!(hashes[0], hashes[1]);
    let manifest = metis_da::Manifest {
        networkInstanceId: network,
        daCodecVersion: 1,
        authListCommitment: keccak256(b"obligations"),
        startHeight: 1,
        endHeight: 39,
        parentBlockId: genesis.consensusBlockID,
        lastBlockId: keccak256(b"block 39"),
        replayCommitment: keccak256(b"replay"),
        encodedLength: metis_da::BLOB_CAPACITY as u64 + 1,
        blobHashesRoot: metis_da_blob::manifest::blob_hash_root(&hashes),
    };
    manifest.verify_blob_hashes(&hashes).unwrap();
    assert_eq!(blob_count(&manifest).unwrap(), 2);
    let id = manifest.id();
    let tuple = format!(
        "({},{},{},{},{},{},{},{},{},{})",
        manifest.networkInstanceId,
        manifest.daCodecVersion,
        manifest.authListCommitment,
        manifest.startHeight,
        manifest.endHeight,
        manifest.parentBlockId,
        manifest.lastBlockId,
        manifest.replayCommitment,
        manifest.encodedLength,
        manifest.blobHashesRoot,
    );
    let publish = |position: u32| {
        let other = 1 - position;
        let call = [
            PUBLISH_DA.to_owned(),
            tuple.clone(),
            position.to_string(),
            format!("[{}]", leaf(other, hashes[other as usize])),
        ];
        blob_transaction(
            &cast,
            &node.url,
            &files[position as usize],
            settlement,
            &call,
        )
    };
    let bitmap = || async { contract.publishedBitmap(id).call().await.unwrap() };
    let batches = [(id, 2u32)];
    let ids = [id];
    let witness_at = |number: u64| publications::witness(&l1, settlement, number, &ids);

    assert_eq!(bitmap().await, U256::ZERO);
    let tx = publish(1);
    assert_eq!(blob_hash(&l1, tx).await, hashes[1]);
    assert_eq!(bitmap().await, U256::from(0b10));
    let partial = header(&l1, l1.get_block_number().await.unwrap()).await;
    let tx = publish(0);
    assert_eq!(blob_hash(&l1, tx).await, hashes[0]);
    assert_eq!(bitmap().await, full_bitmap(2).unwrap());
    let full = header(&l1, l1.get_block_number().await.unwrap()).await;
    assert!(partial.number < full.number);

    // The witness the aggregation guest checks: the bitmap is full in the
    // state of the block that published the last position, and in no earlier
    // one.
    let witness = witness_at(full.number).await.unwrap();
    assert_eq!(witness.bitmaps.len(), 1);
    authenticate_publications(&witness, full.state_root, settlement, &batches).unwrap();
    let error =
        authenticate_publications(&witness, partial.state_root, settlement, &batches).unwrap_err();
    assert!(!error.to_string().is_empty());
    let earlier = witness_at(partial.number).await.unwrap();
    let error = authenticate_publications(&earlier, partial.state_root, settlement, &batches)
        .unwrap_err()
        .to_string();
    assert!(error.contains("is not published in full"), "{error}");
    // A Batch the settlement never saw has no bitmap.
    let unknown = [(keccak256(b"unknown"), 1u32)];
    let absent = publications::witness(&l1, settlement, full.number, &[unknown[0].0])
        .await
        .unwrap();
    assert!(authenticate_publications(&absent, full.state_root, settlement, &unknown).is_err());

    // The index: the Batch from `BatchRegistered`, its publications from
    // `DAPublished` and the transactions' blob hashes.
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("index not checked: TEST_DATABASE_URL is not set");
        return;
    };
    let db = Db::connect(&url, l1.get_chain_id().await.unwrap(), settlement)
        .await
        .unwrap();
    let indexer = Indexer {
        provider: l1.clone(),
        settlement,
        registry,
        start_block: 0,
        tag: BlockNumberOrTag::Latest,
    };
    assert_eq!(indexer.sync(&db).await.unwrap(), full.number);
    // A second pass finds nothing new.
    indexer.sync(&db).await.unwrap();
    let batch = db.batch(id).await.unwrap();
    assert_eq!(batch.manifest, manifest.abi_encode());
    assert_eq!(
        (batch.start_height, batch.end_height, batch.blob_count),
        (1, 39, 2)
    );
    let found = db.batches_at(1, genesis.consensusBlockID).await.unwrap();
    assert_eq!(found.len(), 1);
    let pubs = db.publications(id).await.unwrap();
    assert_eq!(pubs.len(), 2);
    assert_eq!((pubs[0].blob_offset, pubs[1].blob_offset), (1, 0));
    assert_eq!(pubs[0].l1_block_number as u64, partial.number);
    assert_eq!(pubs[1].l1_block_number as u64, full.number);
    assert_eq!(published(2, &pubs[..1]).unwrap(), None);
    let done = published(2, &pubs).unwrap().unwrap();
    assert_eq!(done.hashes, hashes);
    assert_eq!(done.completed_by, 1);
    assert_eq!(published_bitmap(&pubs).unwrap(), bitmap().await);
    assert_eq!(published_bitmap(&pubs[..1]).unwrap(), U256::from(0b10));
    let _ = std::fs::remove_dir_all(&dir);
}
