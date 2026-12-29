// SPDX-License-Identifier: Apache-2.0

use noid_poseidon2b::primitives::{derive_address as derive_addr_inner, Address, SpendSecret};
use noid_tx::{
    native_assets::{
        launch::LaunchSide,
        trade::{wire::TradeOwnerIntent, TradeIntent, TradePolicy},
        transition::{NativeContext, NativeInputClaim, NativeOperation, NativeOutputClaim},
        wire::NativeIntent,
        AssetId, GenesisAnchor, NativeOpening, NftCollection, TokenBalance,
    },
    TxBody, TxInput, TxOutput, TxPage, PAGED_SPEND_END_BIT, PAGED_SPEND_START_BIT, TX_INPUTS,
    TX_OUTPUTS,
};
use parano1d_authorization::{
    history,
    native::{
        header,
        types::{NativeClientIntentKind, NativeClientPlan, NativeClientReview, NativeWalletRequest},
        NativeOperationPlan,
    },
    Operation,
};
use parano1d_prover_wasm::{
    error::ProverErrorCode,
    media, operations, verify,
    wallet::{self, master},
};

const FIXTURE_SECRET_HEX: &str =
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const EXPECTED_RAW_ADDRESS: &str = "o136nxs2wr0aqmkgmd50cew6tahaz7uf2lhxh0tnxz3wpevwwq90fst76rjj";
const EXPECTED_IDX0_ADDRESS: &str = "o1wrznmh6td3mgg9mu0a3kkxxn2lnfu827uykrnpaa90mex8su9zcs5sjxrk";
const EXPECTED_IDX1_ADDRESS: &str = "o1e7mkgm5cm9ngrexup6wpgkzzy9qzp25fwl223epu2llkpa7ftz9sx0fcsx";
const EXPECTED_IDX99999_ADDRESS: &str =
    "o17s6hfan2mlr0x0d8aw5g3247jcv4kvf7mk2dc2jvdk9vj6sfzugs44290s";

fn secret_bytes(hex_str: &str) -> [u8; 32] {
    hex::decode(hex_str).unwrap().try_into().unwrap()
}

fn header_to_bytes(hdr: &header::BlockHeader) -> Vec<u8> {
    let mut out = Vec::with_capacity(212);
    out.extend_from_slice(&hdr.prev_block_hash);
    out.extend_from_slice(&hdr.state_root);
    out.extend_from_slice(&hdr.tx_root);
    out.extend_from_slice(&hdr.timestamp.to_le_bytes());
    out.extend_from_slice(&hdr.height.to_le_bytes());
    out.extend_from_slice(hdr.miner_address.as_bytes());
    out.extend_from_slice(&hdr.nonce.to_le_bytes());
    out.extend_from_slice(&hdr.difficulty_target);
    out.extend_from_slice(&hdr.log_slots.to_le_bytes());
    out.extend_from_slice(&hdr.active_slot_count.to_le_bytes());
    out.extend_from_slice(&hdr.alloc_counter.to_le_bytes());
    assert_eq!(out.len(), 212);
    out
}

fn make_parent_header(owner: Address, candidate_height: u64, tx_root: [u8; 32]) -> (header::BlockHeader, Vec<u8>, [u8; 32]) {
    let parent = header::BlockHeader {
        prev_block_hash: [0x22u8; 32],
        state_root: [0x33u8; 32],
        tx_root,
        timestamp: 1_790_000_000,
        height: candidate_height - 1,
        miner_address: owner,
        nonce: 12345,
        difficulty_target: [0xffu8; 32],
        log_slots: 12,
        active_slot_count: 100,
        alloc_counter: 50,
    };
    let bytes = header_to_bytes(&parent);
    let id = header::block_id(&parent);
    (parent, bytes, id)
}

fn make_plan_id(
    parent_bytes: &[u8],
    owner: &Address,
    epoch_anchor: &[u8; 32],
    request: &NativeWalletRequest,
    unsigned_intent_bytes: &[u8],
) -> String {
    let request_bytes = serde_json::to_vec(request).unwrap();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"NOIDNativeClientPlan1");
    hasher.update(parent_bytes);
    hasher.update(&owner.0);
    hasher.update(epoch_anchor);
    hasher.update(&(request_bytes.len() as u32).to_le_bytes());
    hasher.update(&request_bytes);
    hasher.update(unsigned_intent_bytes);
    hasher.finalize().to_hex().to_string()
}

fn build_create_collection_plan(owner: Address, name: &str) -> (NativeOperationPlan, String, String, Vec<u8>, Vec<u8>) {
    let chain = [0x42u8; 32];
    let epoch_anchor = [0x11u8; 32];
    let candidate_height = 280_000u64;
    let fee = 1_000_000u64;

    let manifest_json = serde_json::json!({
        "schema": 1,
        "kind": "collection",
        "name": name,
        "description": "Real ZK proof generated in Rust test",
        "website": "https://parano1d.org"
    })
    .to_string();
    let metadata_hex = media::hash_metadata_manifest(&manifest_json).unwrap();
    let metadata_hash: [u8; 32] = hex::decode(&metadata_hex).unwrap().try_into().unwrap();

    let funding_input = TxInput {
        slot_index: 10,
        amount: 10_000_000,
        creation_id: 7,
    };
    let anchor = GenesisAnchor {
        chain,
        owner,
        input: funding_input,
    };
    let collection = NftCollection::from_genesis(&anchor, 1, metadata_hash).unwrap();
    let collection_opening = NativeOpening::NftCollection(collection);
    let collection_root = collection_opening.root();
    let collection_amount = collection_opening.amount_micronoid();
    let change_amount = funding_input.amount - fee - collection_amount;

    let ctx = NativeContext {
        chain,
        height: candidate_height,
        authority: owner,
        fee,
    };
    let intent = NativeIntent::from_claims(
        &ctx,
        epoch_anchor,
        NativeOperation::CreateCollection { funding_input: 0 },
        vec![NativeInputClaim {
            input: funding_input,
            root: owner,
            opening: None,
        }],
        vec![
            NativeOutputClaim {
                output: TxOutput {
                    slot_index: 20,
                    amount: collection_amount,
                    owner: collection_root,
                },
                opening: Some(collection_opening),
            },
            NativeOutputClaim {
                output: TxOutput {
                    slot_index: 21,
                    amount: change_amount,
                    owner,
                },
                opening: None,
            },
        ],
    )
    .unwrap();
    let unsigned_intent_bytes = intent.to_bytes().unwrap();
    let facts = intent.validate_structure().unwrap();
    let intent_id_hex = hex::encode(facts.logical_txid.0);
    let (parent, parent_bytes, parent_id) = make_parent_header(owner, candidate_height, [0x44u8; 32]);

    let request = NativeWalletRequest::CreateCollection {
        maximum_items: "1".to_owned(),
        metadata_hash: metadata_hex.clone(),
    };
    let plan_id = make_plan_id(&parent_bytes, &owner, &epoch_anchor, &request, &unsigned_intent_bytes);
    let op_plan = NativeOperationPlan {
        native_plan: NativeClientPlan {
            schema_version: 1,
            plan_id,
            intent_id: intent_id_hex.clone(),
            owner: owner.to_bech32(),
            candidate_height,
            parent_header_hex: hex::encode(&parent_bytes),
            chain_id: hex::encode(chain),
            epoch_anchor: hex::encode(epoch_anchor),
            owner_authorization_version: 4,
            intent_kind: NativeClientIntentKind::Operation,
            unsigned_intent_hex: hex::encode(&unsigned_intent_bytes),
            review: NativeClientReview {
                parent_hash: hex::encode(parent_id),
                state_root: hex::encode(parent.state_root),
                request: request.clone(),
                fee_micronoid: fee.to_string(),
                fee_limit_micronoid: None,
                noid_debit_micronoid: fee.to_string(),
                noid_credit_micronoid: "0".to_owned(),
                reserve_deposit_micronoid: None,
                initial_buy_cost_micronoid: None,
                redemption_micronoid: None,
                quoted_output: None,
                minimum_output: None,
                valid_until: None,
                asset_id: None,
                collection_id: Some(hex::encode(collection.collection.0)),
                serial: None,
                last_serial: None,
                input_count: 1,
                output_count: 2,
                pending_quote: None,
            },
        },
        expected_request: request,
        expected_chain: hex::encode(chain),
        expected_parent_hash: hex::encode(parent_id),
        maximum_fee_micronoid: fee.to_string(),
    };
    (op_plan, intent_id_hex, metadata_hex, parent_bytes, unsigned_intent_bytes)
}

fn build_single_page_payment_op(owner: Address, recipient: Address) -> (Operation, TxPage) {
    let input = TxInput {
        slot_index: 5,
        amount: 5_000_000,
        creation_id: 9,
    };
    let output = TxOutput {
        slot_index: 6,
        amount: 4_000_000,
        owner: recipient,
    };
    let mut inputs = [TxInput::dummy(); TX_INPUTS];
    inputs[0] = input;
    let mut outputs = [TxOutput::dummy(); TX_OUTPUTS];
    outputs[0] = output;
    let body = TxBody {
        epoch_anchor: [0x11u8; 32],
        fee: 1_000_000,
        input_owner: owner,
        inputs,
        outputs,
        validity_bitmap: 1 | (1 << 8) | PAGED_SPEND_START_BIT | PAGED_SPEND_END_BIT,
        is_coinbase: false,
    };
    let page = TxPage::new(body).unwrap();
    let op = Operation {
        pages_hex: hex::encode(page.to_bytes().unwrap()),
        opening_hex: None,
        call_height: None,
    };
    (op, page)
}

fn build_trade_plan(
    owner: Address,
    slippage_bps: u16,
) -> (NativeOperationPlan, String, u64) {
    let chain = [0x42u8; 32];
    let epoch_anchor = [0x11u8; 32];
    let asset_id = AssetId([0x77u8; 32]);
    let candidate_height = 280_000u64;
    let valid_until = candidate_height + 3;
    let gross_input = 1_000_000u64;
    let quote = 10_000u64;
    let fee_limit = 500_000u64;
    let minimum_output = if slippage_bps < 10_000 {
        ((u128::from(quote) * u128::from(10_000 - slippage_bps)).div_ceil(10_000) as u64).max(1)
    } else {
        1
    };

    let policy = TradePolicy {
        chain,
        epoch_anchor,
        owner,
        asset: asset_id,
        recipient: owner,
        side: LaunchSide::Buy,
        gross_input,
        minimum_output,
        fee_limit,
        valid_from: candidate_height,
        valid_until,
    };
    let trade_intent = TradeIntent {
        policy,
        funding: vec![NativeInputClaim {
            input: TxInput {
                slot_index: 10,
                amount: 2_000_000,
                creation_id: 7,
            },
            root: owner,
            opening: None,
        }],
    };
    let wire = TradeOwnerIntent {
        intent: trade_intent.clone(),
        authorization_bytes: Vec::new(),
    };
    let unsigned_bytes = wire.to_bytes().unwrap();
    let intent_id_hex = hex::encode(trade_intent.authorization_id().unwrap().0);
    let (parent, parent_bytes, parent_id) = make_parent_header(owner, candidate_height, [0x44u8; 32]);

    let request = NativeWalletRequest::Trade {
        asset_id: hex::encode(asset_id.0),
        buy: true,
        gross_input: gross_input.to_string(),
        minimum_output: None,
        slippage_bps: Some(slippage_bps),
        valid_until: Some(valid_until),
    };
    let plan_id = make_plan_id(&parent_bytes, &owner, &epoch_anchor, &request, &unsigned_bytes);
    let op_plan = NativeOperationPlan {
        native_plan: NativeClientPlan {
            schema_version: 1,
            plan_id,
            intent_id: intent_id_hex.clone(),
            owner: owner.to_bech32(),
            candidate_height,
            parent_header_hex: hex::encode(&parent_bytes),
            chain_id: hex::encode(chain),
            epoch_anchor: hex::encode(epoch_anchor),
            owner_authorization_version: 4,
            intent_kind: NativeClientIntentKind::Trade,
            unsigned_intent_hex: hex::encode(&unsigned_bytes),
            review: NativeClientReview {
                parent_hash: hex::encode(parent_id),
                state_root: hex::encode(parent.state_root),
                request: request.clone(),
                fee_micronoid: fee_limit.to_string(),
                fee_limit_micronoid: Some(fee_limit.to_string()),
                noid_debit_micronoid: (gross_input + fee_limit).to_string(),
                noid_credit_micronoid: "0".to_owned(),
                reserve_deposit_micronoid: None,
                initial_buy_cost_micronoid: None,
                redemption_micronoid: None,
                quoted_output: Some(quote.to_string()),
                minimum_output: Some(minimum_output.to_string()),
                valid_until: Some(valid_until),
                asset_id: Some(hex::encode(asset_id.0)),
                collection_id: None,
                serial: None,
                last_serial: None,
                input_count: 1,
                output_count: 0,
                pending_quote: None,
            },
        },
        expected_request: request,
        expected_chain: hex::encode(chain),
        expected_parent_hash: hex::encode(parent_id),
        maximum_fee_micronoid: fee_limit.to_string(),
    };
    (op_plan, intent_id_hex, candidate_height)
}

#[test]
fn sdk_info_and_constants_match_upstream() {
    let info: serde_json::Value = serde_json::from_str(&operations::get_sdk_info().unwrap()).unwrap();
    assert_eq!(info["crate_version"], "0.1.0");
    assert_eq!(info["upstream_commit"], "6ecef54dc40a7eed96be1a5481ed744592928b60");
    assert_eq!(info["protocol_version"], "2.1.0");
    assert_eq!(info["owner_authorization_version"], 4);
    assert_eq!(info["max_address_index"], 99_999);
    assert_eq!(info["threads"], 1);

    let c: serde_json::Value = serde_json::from_str(&operations::get_constants().unwrap()).unwrap();
    assert_eq!(c["max_operation_bytes"], 786_432);
    assert_eq!(c["max_job_bytes"], 860_176);
    assert_eq!(c["history_max_blocks"], 512);
    assert_eq!(c["history_max_response_bytes"], 524_288);
    assert_eq!(c["max_image_bytes"], 4_194_304);
    assert_eq!(c["max_manifest_bytes"], 8_192);
    assert_eq!(c["oracle_bytes"], 65_536);
    assert_eq!(c["max_request_bytes"], 73_728);
    assert_eq!(c["tx_body_wire_size"], 323);
    assert_eq!(c["max_paged_spend_pages"], 128);
    assert_eq!(c["max_paged_spend_inputs"], 1_020);
    assert_eq!(c["max_tx_authorization_bytes"], 262_144);
    assert_eq!(c["max_paged_spend_intent_bytes"], 303_495);
    assert_eq!(c["block_header_wire_size"], 212);
    assert_eq!(c["intent_magic"], "NOIDV2TX");
    assert_eq!(c["native_intent_magic"], "NOIDNT21");
    assert_eq!(c["trade_owner_intent_magic"], "NOIDTO21");
    assert_eq!(c["object_version"], 3);
    assert_eq!(c["token_decimals"], 6);
    assert_eq!(c["token_units"], 1_000_000);
    assert_eq!(c["nft_fee_credit"], 100_000);
    assert_eq!(c["market_request_fee_credit"], 100_000);
    assert_eq!(c["launch_min_whole_tokens"], 100_000);
    assert_eq!(c["max_address_index"], 99_999);
}

#[test]
fn wallet_master_secret_and_fields_address_parity() {
    let raw = secret_bytes(FIXTURE_SECRET_HEX);
    assert!(wallet::validate_secret_bytes(&raw));
    assert!(!wallet::validate_secret_bytes(&raw[..31]));

    let gen = wallet::generate_secret_bytes().unwrap();
    assert_eq!(gen.len(), 32);

    let raw_addr = wallet::derive_address(&raw).unwrap();
    assert_eq!(raw_addr, EXPECTED_RAW_ADDRESS);

    // MasterSecret fixture vectors 0, 1, 99_999
    let addr_0 = master::derive_address_from_master(&raw, 0).unwrap();
    let addr_1 = master::derive_address_from_master(&raw, 1).unwrap();
    let addr_max = master::derive_address_from_master(&raw, master::MAX_ADDRESS_INDEX).unwrap();
    assert_eq!(addr_0, EXPECTED_IDX0_ADDRESS);
    assert_eq!(addr_1, EXPECTED_IDX1_ADDRESS);
    assert_eq!(addr_max, EXPECTED_IDX99999_ADDRESS);

    // Derived spend secret bytes match raw SpendSecret derivation for indices 0..5.
    for idx in 0..5u32 {
        let derived_bytes = master::derive_spend_secret_bytes(&raw, idx).unwrap();
        let addr_from_raw = wallet::derive_address(&*derived_bytes).unwrap();
        let addr_from_master = master::derive_address_from_master(&raw, idx).unwrap();
        assert_eq!(addr_from_raw, addr_from_master);
    }

    // fields_address round-trips Address::as_fields identically.
    let parsed = Address::parse(&addr_0).unwrap();
    let [f0, f1] = parsed.as_fields();
    let roundtrip = wallet::fields_address(&f0.0.to_le_bytes(), &f1.0.to_le_bytes()).unwrap();
    assert_eq!(roundtrip, addr_0);

    // Error codes
    assert_eq!(
        wallet::derive_address(&[0u8; 16]).unwrap_err().code,
        ProverErrorCode::InvalidSecret
    );
    assert_eq!(
        master::derive_address_from_master(&[0u8; 16], 0).unwrap_err().code,
        ProverErrorCode::InvalidMasterSecret
    );
    assert_eq!(
        master::derive_address_from_master(&raw, master::MAX_ADDRESS_INDEX + 1)
            .unwrap_err()
            .code,
        ProverErrorCode::InvalidIndex
    );
    assert_eq!(
        wallet::fields_address(&[0u8; 15], &f1.0.to_le_bytes()).unwrap_err().code,
        ProverErrorCode::InvalidInput
    );
}

#[test]
fn media_validation_limits_and_casing() {
    assert_eq!(media::MAX_IMAGE_BYTES, 4 * 1024 * 1024);
    assert_eq!(media::MAX_MANIFEST_BYTES, 8192);
    assert!(media::valid_website("https://parano1d.org"));
    assert!(!media::valid_website("http://parano1d.org"));
    assert!(!media::valid_website("https://user:pass@parano1d.org"));

    let img = b"\x89PNG\r\n\x1a\ntest-image";
    let img_hash = media::hash_image_bytes(img);
    let mut h = blake3::Hasher::new();
    h.update(b"Parano1d/native-image/v1\0");
    h.update(img);
    assert_eq!(img_hash, h.finalize().to_hex().to_string());

    let manifest_json = serde_json::json!({
        "schema": 1,
        "kind": "collection",
        "name": "Test Collection",
        "description": "Created in unit test",
        "website": "https://parano1d.org",
        "image": {
            "hash": img_hash,
            "media_type": "image/png",
            "width": 512,
            "height": 512,
            "bytes": img.len()
        }
    })
    .to_string();

    media::validate_manifest(&manifest_json).unwrap();
    let canonical = media::manifest_canonical_bytes(&manifest_json).unwrap();
    assert!(canonical.ends_with(b"\n"));
    let digest = media::hash_metadata_manifest(&manifest_json).unwrap();
    let checked: serde_json::Value =
        serde_json::from_str(&media::checked_metadata_manifest(&manifest_json).unwrap()).unwrap();
    assert_eq!(checked["metadata_hash"], digest);
    assert_eq!(checked["manifest_hex"], hex::encode(&canonical));

    // Uppercase digest rejected
    let upper_img_manifest = serde_json::json!({
        "schema": 1,
        "kind": "nft",
        "name": "Bad Case NFT",
        "image": {
            "hash": img_hash.to_uppercase(),
            "media_type": "image/png",
            "width": 512,
            "height": 512,
            "bytes": img.len()
        }
    })
    .to_string();
    assert_eq!(
        media::validate_manifest(&upper_img_manifest).unwrap_err().code,
        ProverErrorCode::InvalidMedia
    );

    // Unknown field rejected (deny_unknown_fields)
    let unknown_field = serde_json::json!({
        "schema": 1,
        "kind": "collection",
        "name": "Extra",
        "extra": true
    })
    .to_string();
    assert_eq!(
        media::validate_manifest(&unknown_field).unwrap_err().code,
        ProverErrorCode::InvalidMedia
    );

    // Oversized image bytes rejected
    let big_img_manifest = serde_json::json!({
        "schema": 1,
        "kind": "nft",
        "name": "Too Big",
        "image": {
            "hash": img_hash,
            "media_type": "image/png",
            "width": 512,
            "height": 512,
            "bytes": media::MAX_IMAGE_BYTES + 1
        }
    })
    .to_string();
    assert_eq!(
        media::validate_manifest(&big_img_manifest).unwrap_err().code,
        ProverErrorCode::SizeLimitExceeded
    );
}

#[test]
fn history_validation_and_limits() {
    let lower_chain = "a".repeat(64);
    let lower_asset = "b".repeat(64);
    let upper_chain = "A".repeat(64);
    assert!(operations::validate_history_digest(&lower_chain));
    assert!(!operations::validate_history_digest(&upper_chain));

    let p1 = serde_json::json!({ "noid": 100, "tokens": 50 }).to_string();
    let p2 = serde_json::json!({ "noid": 300, "tokens": 100 }).to_string();
    let p_zero = serde_json::json!({ "noid": 0, "tokens": 10 }).to_string();
    assert_eq!(operations::price_value(&p1).unwrap(), 2.0);
    assert!(operations::price_valid(&p1).unwrap());
    assert!(!operations::price_valid(&p_zero).unwrap());
    assert_eq!(operations::price_cmp(&p1, &p2).unwrap(), -1);
    assert_eq!(operations::price_cmp(&p2, &p1).unwrap(), 1);
    assert_eq!(operations::price_cmp(&p1, &p1).unwrap(), 0);

    let candle1 = operations::candle_record(None, &p1).unwrap();
    let candle2 = operations::candle_record(Some(&candle1), &p2).unwrap();
    assert!(operations::candle_valid(&candle2).unwrap());

    // >48 trades invalid
    let mut bad_candle: history::Candle = serde_json::from_str(&candle2).unwrap();
    bad_candle.trades = 49;
    assert!(!operations::candle_valid(&serde_json::to_string(&bad_candle).unwrap()).unwrap());

    let hdr = serde_json::json!({
        "height": 100,
        "hash": "1".repeat(64),
        "prev_hash": "0".repeat(64),
        "timestamp": 1_790_000_000
    });
    assert!(operations::header_valid(&hdr.to_string()).unwrap());

    // Empty blocks: [] MUST pass upstream validate()
    let empty_history = serde_json::json!({
        "schema": 1,
        "chain": lower_chain,
        "asset": lower_asset,
        "through": hdr,
        "blocks": []
    })
    .to_string();
    operations::validate_history(&empty_history, &lower_chain, &lower_asset, 100).unwrap();

    // Uppercase chain rejected
    assert_eq!(
        operations::validate_history(&empty_history, &upper_chain, &lower_asset, 100)
            .unwrap_err()
            .code,
        ProverErrorCode::InvalidHistory
    );

    // Unknown field rejected
    let bad_history = serde_json::json!({
        "schema": 1,
        "chain": lower_chain,
        "asset": lower_asset,
        "through": hdr,
        "blocks": [],
        "extra": 1
    })
    .to_string();
    assert_eq!(
        operations::validate_history(&bad_history, &lower_chain, &lower_asset, 100)
            .unwrap_err()
            .code,
        ProverErrorCode::InvalidHistory
    );

    // MAX_BLOCKS = 512 ok, 513 rejected
    let make_blocks = |count: usize| -> (serde_json::Value, serde_json::Value) {
        let mut blocks = Vec::with_capacity(count);
        let mut prev = "0".repeat(64);
        let mut last = hdr.clone();
        for i in 0..count {
            let h = format!("{:064x}", i + 1);
            let cur = serde_json::json!({
                "height": 100 + i as u64,
                "hash": h,
                "prev_hash": prev,
                "timestamp": 1_790_000_000 + i as u64
            });
            prev = h;
            last = cur.clone();
            blocks.push(serde_json::json!({ "header": cur, "candle": null }));
        }
        (last, serde_json::Value::Array(blocks))
    };

    let (through_512, blocks_512) = make_blocks(512);
    let h512 = serde_json::json!({
        "schema": 1,
        "chain": lower_chain,
        "asset": lower_asset,
        "through": through_512,
        "blocks": blocks_512
    })
    .to_string();
    operations::validate_history(&h512, &lower_chain, &lower_asset, 700).unwrap();

    let (through_513, blocks_513) = make_blocks(513);
    let h513 = serde_json::json!({
        "schema": 1,
        "chain": lower_chain,
        "asset": lower_asset,
        "through": through_513,
        "blocks": blocks_513
    })
    .to_string();
    assert_eq!(
        operations::validate_history(&h513, &lower_chain, &lower_asset, 700)
            .unwrap_err()
            .code,
        ProverErrorCode::InvalidHistory
    );

    // MAX_RESPONSE_BYTES exceeded
    let oversized = " ".repeat(history::MAX_RESPONSE_BYTES + 1);
    assert_eq!(
        operations::validate_history(&oversized, &lower_chain, &lower_asset, 700)
            .unwrap_err()
            .code,
        ProverErrorCode::SizeLimitExceeded
    );
}

#[test]
fn native_header_receipt_and_view_parity() {
    let raw = secret_bytes(FIXTURE_SECRET_HEX);
    let owner = derive_addr_inner(&SpendSecret::from_bytes(raw));
    let (op, page) = build_single_page_payment_op(owner, owner);
    let tx_id = noid_tx::validate_paged_spend(&[page]).unwrap().logical_txid.0;

    let mut parent = header::BlockHeader {
        prev_block_hash: [0x12u8; 32],
        state_root: [0x34u8; 32],
        tx_root: [0u8; 32],
        timestamp: 1_790_000_000,
        height: 279_999,
        miner_address: owner,
        nonce: 7,
        difficulty_target: [0xffu8; 32],
        log_slots: 12,
        active_slot_count: 50,
        alloc_counter: 10,
    };
    let parent_bytes = header_to_bytes(&parent);
    let parent_id = header::block_id(&parent);

    // Build tx_root for [tx_id] using Poseidon2b 256-leaf tree (matching upstream tx_tree).
    let mut layer = vec![[0u8; 32]; 256];
    layer[0] = tx_id;
    while layer.len() > 1 {
        layer = layer
            .chunks_exact(2)
            .map(|pair| noid_poseidon2b::native::compress(&pair[0], &pair[1]))
            .collect();
    }
    let mut count_digest = [0u8; 32];
    count_digest[..16].copy_from_slice(&(1u128).to_le_bytes());
    let tx_root = noid_poseidon2b::native::compress_with_tag(
        noid_poseidon2b::native::domain::TAG_TXROOT,
        &layer[0],
        &count_digest,
    );
    parent.prev_block_hash = parent_id;
    parent.height = 280_000;
    parent.tx_root = tx_root;
    let block_bytes = header_to_bytes(&parent);
    let expected_block_id = hex::encode(header::block_id(&parent));
    let expected_sem_id = hex::encode(header::semantic_header_id(&parent));

    let parsed: serde_json::Value =
        serde_json::from_str(&operations::parse_block_header(&block_bytes).unwrap()).unwrap();
    assert_eq!(parsed["height"], 280_000);
    assert_eq!(parsed["miner_address"], owner.to_bech32());
    assert_eq!(operations::hash_block_header(&block_bytes).unwrap(), expected_block_id);
    assert_eq!(operations::block_id(&block_bytes).unwrap(), expected_block_id);
    assert_eq!(operations::semantic_header_id(&block_bytes).unwrap(), expected_sem_id);
    assert_eq!(
        operations::parse_block_header(&[0u8; 211]).unwrap_err().code,
        ProverErrorCode::InvalidHeader
    );

    // header_from_rpc valid + hash mismatch
    let rpc_hdr = serde_json::json!({
        "prev_hash": hex::encode(parent.prev_block_hash),
        "state_root": hex::encode(parent.state_root),
        "tx_root": hex::encode(parent.tx_root),
        "timestamp": parent.timestamp,
        "height": parent.height,
        "miner": owner.to_bech32(),
        "nonce_hex": hex::encode(parent.nonce.to_le_bytes()),
        "difficulty_target": hex::encode(parent.difficulty_target),
        "log_slots": parent.log_slots,
        "active_slot_count": parent.active_slot_count,
        "alloc_counter": parent.alloc_counter,
        "hash": expected_block_id,
    });
    assert_eq!(operations::header_from_rpc(&rpc_hdr.to_string()).unwrap(), block_bytes);

    let mut bad_rpc = rpc_hdr.clone();
    bad_rpc["hash"] = serde_json::json!("0".repeat(64));
    assert_eq!(
        operations::header_from_rpc(&bad_rpc.to_string()).unwrap_err().code,
        ProverErrorCode::InvalidHeader
    );

    // build_receipt valid + invalid index
    let intent_bytes = operations::operation_encode_intent(&serde_json::to_string(&op).unwrap(), &[]).unwrap();
    let hashes_json = serde_json::json!([hex::encode(tx_id)]).to_string();
    let receipt_bytes = operations::build_receipt(&block_bytes, &parent_bytes, &intent_bytes, 0, &hashes_json).unwrap();
    assert!(!receipt_bytes.is_empty());
    assert_eq!(
        operations::build_receipt(&block_bytes, &parent_bytes, &intent_bytes, 1, &hashes_json)
            .unwrap_err()
            .code,
        ProverErrorCode::InvalidReceipt
    );

    // inspect_holding & inspect_items with real TokenBalance opening
    // Native asset openings require NATIVE_CREATION_TAG (1 << 62) on creation_id.
    let native_creation_id = (1u64 << 62) | 123;
    let balance = TokenBalance {
        asset: AssetId([0x55u8; 32]),
        owner,
        units: 42_000_000,
        unlock_height: 0,
    };
    let opening = NativeOpening::TokenBalance(balance);
    let opening_bytes = opening.to_bytes().unwrap();
    let holding = serde_json::json!({
        "opening_hex": hex::encode(&opening_bytes),
        "root": hex::encode(opening.root().0),
        "kind": opening.kind() as u16,
        "slot_index": 12,
        "amount_micronoid": opening.amount_micronoid().to_string(),
        "creation_id": native_creation_id.to_string(),
        "reserved": false
    });
    let inspected: serde_json::Value =
        serde_json::from_str(&operations::inspect_holding(&holding.to_string()).unwrap()).unwrap();
    assert_eq!(inspected["type"], "token");
    assert_eq!(inspected["units"], "42000000");
    assert_eq!(inspected["sequence"], native_creation_id.to_string());

    let items_json = serde_json::json!({
        "items": [{ "primary": holding, "related": [] }]
    })
    .to_string();
    let items: serde_json::Value =
        serde_json::from_str(&operations::inspect_items(&items_json).unwrap()).unwrap();
    assert_eq!(items.as_array().unwrap().len(), 1);

    let mut bad_holding = holding.clone();
    bad_holding["root"] = serde_json::json!("f".repeat(64));
    assert_eq!(
        operations::inspect_holding(&bad_holding.to_string()).unwrap_err().code,
        ProverErrorCode::InvalidView
    );
}

#[test]
fn operation_trade_strictness_and_hex_casing() {
    let raw = secret_bytes(FIXTURE_SECRET_HEX);
    let owner = derive_addr_inner(&SpendSecret::from_bytes(raw));
    let (op, _) = build_single_page_payment_op(owner, owner);
    let op_json = serde_json::to_string(&op).unwrap();

    let pages: serde_json::Value = serde_json::from_str(&operations::operation_pages(&op_json).unwrap()).unwrap();
    assert_eq!(pages["page_count"], 1);
    let opening: serde_json::Value = serde_json::from_str(&operations::operation_opening(&op_json).unwrap()).unwrap();
    assert_eq!(opening["present"], false);
    let stmt: serde_json::Value = serde_json::from_str(&operations::operation_statement(&op_json).unwrap()).unwrap();
    assert_eq!(stmt["address_bech32"], owner.to_bech32());
    let rev: serde_json::Value = serde_json::from_str(&operations::operation_review(&op_json).unwrap()).unwrap();
    assert_eq!(rev["kind"], "payment");
    let wrev: serde_json::Value = serde_json::from_str(&operations::wallet_operation_review(&op_json).unwrap()).unwrap();
    assert_eq!(wrev["kind"], "payment");

    // Operation hex accepts uppercase/mixed-case (matching upstream hex::decode)
    let mut upper_op = op.clone();
    upper_op.pages_hex = upper_op.pages_hex.to_uppercase();
    assert!(operations::operation_statement(&serde_json::to_string(&upper_op).unwrap()).is_ok());

    // Trade: slippage_bps == 9_999 accepted, 10_000 rejected!
    let (trade_ok, _, _) = build_trade_plan(owner, 9_999);
    let trade_ok_json = serde_json::to_string(&trade_ok).unwrap();
    assert!(operations::native_plan_statement(&trade_ok_json).is_ok());
    let trade_rev: serde_json::Value =
        serde_json::from_str(&operations::native_plan_review(&trade_ok_json).unwrap()).unwrap();
    assert_eq!(trade_rev["kind"], "trade");

    // Mixed-case expected_chain accepted on native plan (upstream native::hash uses hex::decode)
    let mut mixed_chain_plan = trade_ok.clone();
    mixed_chain_plan.expected_chain = mixed_chain_plan.expected_chain.to_uppercase();
    assert!(operations::native_plan_statement(&serde_json::to_string(&mixed_chain_plan).unwrap()).is_ok());

    let (trade_bad, _, _) = build_trade_plan(owner, 10_000);
    let err = operations::native_plan_statement(&serde_json::to_string(&trade_bad).unwrap()).unwrap_err();
    assert_eq!(err.code, ProverErrorCode::PlanMismatch);

    // Trade: serde 1.x accepts omitted Option<T> keys as None even without #[serde(default)]
    // (note: upstream serde_json::to_vec always emits them as null, and TS types mark them required nullable).
    let mut missing_key_val: serde_json::Value = serde_json::to_value(&trade_ok).unwrap();
    missing_key_val["expected_request"]
        .as_object_mut()
        .unwrap()
        .remove("minimum_output");
    assert!(operations::native_plan_statement(&missing_key_val.to_string()).is_ok());

    // Trade: wrong type / null on non-nullable required field rejected
    let mut missing_req_val: serde_json::Value = serde_json::to_value(&trade_ok).unwrap();
    missing_req_val["expected_request"]
        .as_object_mut()
        .unwrap()
        .remove("gross_input");
    assert_eq!(
        operations::native_plan_statement(&missing_req_val.to_string())
            .unwrap_err()
            .code,
        ProverErrorCode::InvalidPlan
    );

    // Unknown field on NativeOperationPlan rejected
    let mut unknown_val: serde_json::Value = serde_json::to_value(&trade_ok).unwrap();
    unknown_val.as_object_mut().unwrap().insert("extra".into(), serde_json::json!(1));
    assert_eq!(
        operations::native_plan_statement(&unknown_val.to_string())
            .unwrap_err()
            .code,
        ProverErrorCode::InvalidPlan
    );
}

#[test]
fn staged_flow_real_proving_and_both_verifiers() {
    let raw = secret_bytes(FIXTURE_SECRET_HEX);
    let raw_owner = derive_addr_inner(&SpendSecret::from_bytes(raw));
    let master_secret = master::MasterSecret::from_bytes(&raw).unwrap();
    let idx0_owner = derive_addr_inner(&master_secret.derive_spend_secret(0).unwrap());

    // 1. Real NOIDNT21 proving via one-shot prove_native_intent + verify_authorized_intent
    let (op_plan, intent_id, _, _, _) = build_create_collection_plan(raw_owner, "Parity Test NFT");
    let plan_json = serde_json::to_string(&op_plan).unwrap();
    let proven = operations::prove_native_intent(&raw, &plan_json).unwrap();
    assert_eq!(proven.intent_id, intent_id);
    assert!(proven.authorized_intent_hex.starts_with("4e4f49444e543231"));
    let auth_bytes = hex::decode(&proven.authorized_intent_hex).unwrap();

    let v = verify::verify_authorized_intent(&auth_bytes, &plan_json);
    assert!(v.valid, "verify_authorized_intent failed: {:?}", v.error);
    assert_eq!(v.error_code, None);

    // Tampered NOIDNT21 must fail
    let mut tampered = auth_bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let v_bad = verify::verify_authorized_intent(&tampered, &plan_json);
    assert!(!v_bad.valid);
    assert_eq!(v_bad.error_code, Some(ProverErrorCode::VerificationFailed));

    // verify_intent MUST reject NOIDNT21
    let vi_wrong = verify::verify_intent(&auth_bytes, 280_000);
    assert!(!vi_wrong.valid);
    assert_eq!(vi_wrong.error_code, Some(ProverErrorCode::InvalidIntent));

    // 2. Real NOIDNT21 proving via MasterSecret index 0
    let (m_plan, m_intent_id, _, _, _) = build_create_collection_plan(idx0_owner, "Master Parity NFT");
    let m_plan_json = serde_json::to_string(&m_plan).unwrap();
    assert_eq!(
        operations::prove_native_intent_from_master(&raw, 1, &m_plan_json)
            .unwrap_err()
            .code,
        ProverErrorCode::PlanMismatch
    );
    let m_proven = operations::prove_native_intent_from_master(&raw, 0, &m_plan_json).unwrap();
    assert_eq!(m_proven.intent_id, m_intent_id);
    assert_eq!(m_proven.owner, EXPECTED_IDX0_ADDRESS);
    let m_auth_bytes = hex::decode(&m_proven.authorized_intent_hex).unwrap();
    assert!(verify::verify_authorized_intent(&m_auth_bytes, &m_plan_json).valid);

    // 3. Staged prepare -> begin -> parse_job -> prove_job -> finish on PagedSpendIntent (0xA3)
    let (pay_op, _) = build_single_page_payment_op(raw_owner, idx0_owner);
    let pay_json = serde_json::to_string(&pay_op).unwrap();

    // Invalid handle error
    assert_eq!(
        operations::begin_prepared(999_999).unwrap_err().code,
        ProverErrorCode::InvalidHandle
    );

    // Drop handle & clear_state
    let h_drop = operations::prepare_operation(&raw, &pay_json).unwrap();
    assert!(operations::drop_handle(h_drop));
    assert!(!operations::drop_handle(h_drop));
    let h_clear = operations::prepare_operation(&raw, &pay_json).unwrap();
    operations::clear_state();
    assert_eq!(
        operations::begin_prepared(h_clear).unwrap_err().code,
        ProverErrorCode::InvalidHandle
    );

    // Full staged flow
    let prepared_id = operations::prepare_operation(&raw, &pay_json).unwrap();
    let begun = operations::begin_prepared(prepared_id).unwrap();
    // Prepared handle was consumed
    assert_eq!(
        operations::begin_prepared(prepared_id).unwrap_err().code,
        ProverErrorCode::InvalidHandle
    );
    let job_info: serde_json::Value =
        serde_json::from_str(&operations::parse_job(&begun.job_bytes).unwrap()).unwrap();
    assert_eq!(job_info["statement"]["address_bech32"], EXPECTED_RAW_ADDRESS);

    // Tampered job rejected
    let mut bad_job = begun.job_bytes.clone();
    bad_job[0] ^= 0xff;
    assert_eq!(
        operations::parse_job(&bad_job).unwrap_err().code,
        ProverErrorCode::InvalidJob
    );

    let proof_bytes = operations::prove_job(&begun.job_bytes).unwrap();
    let paged_intent_bytes = operations::finish_pending(begun.pending_id, &proof_bytes).unwrap();
    assert_eq!(paged_intent_bytes[0], 0xA3);

    // verify_intent accepts 0xA3 PagedSpendIntent
    let vi = verify::verify_intent(&paged_intent_bytes, 280_000);
    assert!(vi.valid, "verify_intent failed: {:?}", vi.error);
    assert!(vi.txid.is_some());

    // verify_authorized_intent MUST reject 0xA3 PagedSpendIntent
    let va_wrong = verify::verify_authorized_intent(&paged_intent_bytes, &plan_json);
    assert!(!va_wrong.valid);
    assert_eq!(va_wrong.error_code, Some(ProverErrorCode::InvalidIntent));

    // 4. Real NOIDTO21 trade proving & verify_authorized_intent + verify_intent rejection
    let (trade_plan, trade_id, _) = build_trade_plan(raw_owner, 9_999);
    let trade_json = serde_json::to_string(&trade_plan).unwrap();
    let trade_proven = operations::prove_native_intent(&raw, &trade_json).unwrap();
    assert_eq!(trade_proven.intent_id, trade_id);
    assert_eq!(trade_proven.intent_kind, "trade");
    assert!(trade_proven.authorized_intent_hex.starts_with("4e4f4944544f3231"));
    let trade_bytes = hex::decode(&trade_proven.authorized_intent_hex).unwrap();
    let vt = verify::verify_authorized_intent(&trade_bytes, &trade_json);
    assert!(vt.valid, "trade verify_authorized_intent failed: {:?}", vt.error);
    let vi_trade = verify::verify_intent(&trade_bytes, 280_000);
    assert!(!vi_trade.valid);
    assert_eq!(vi_trade.error_code, Some(ProverErrorCode::InvalidIntent));
}
