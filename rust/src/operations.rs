// SPDX-License-Identifier: Apache-2.0

//! Full `parano1d-authorization` surface: constants, metadata, `Operation`,
//! `NativeOperationPlan`, `WalletOperation`, staged handle-based proving,
//! one-shot proving, `history`, `native::header`, `native::receipt`, and `native::view`.

use crate::codec::{from_json_owned, now_ms, parse_hashes_array, to_json};
use crate::error::{
    map_native_plan_error, map_operation_error, ProverError, ProverErrorCode, ProverResult,
};
use crate::media::{MAX_IMAGE_BYTES, MAX_MANIFEST_BYTES};
use crate::wallet::{
    master::{MasterSecret, MASTER_DERIVATION_SOURCE, MAX_ADDRESS_INDEX},
    spend_secret_from_bytes,
};
use noid_core::Block128;
use noid_gkr::zk_authorization::{web3, ZkAuthCapsuleOwnerStatement};
use noid_poseidon2b::primitives::{derive_address as derive_addr_inner, SpendSecret};
use noid_tx::{
    experimental_object::{INTENT_MAGIC, OBJECT_VERSION, OPENING_BYTES},
    native_assets::{
        launch::LAUNCH_MIN_WHOLE_TOKENS,
        market::MARKET_REQUEST_FEE_CREDIT,
        nft_market::NFT_FEE_CREDIT,
        trade::wire::{TradeOwnerIntent, TRADE_OWNER_INTENT_MAGIC},
        wire::{NativeIntent, NATIVE_INTENT_MAGIC},
        MAX_NATIVE_OPENING_BYTES, TOKEN_DECIMALS, TOKEN_UNITS,
    },
    MAX_PAGED_SPEND_INPUTS, MAX_PAGED_SPEND_INTENT_BYTES, MAX_PAGED_SPEND_PAGES,
    MAX_TX_AUTHORIZATION_BYTES, TX_BODY_WIRE_SIZE,
};
use parano1d_authorization::{
    fields_address, history,
    native::{header, receipt, types::NativeClientIntentKind, view, NativeOperationPlan},
    parse_job as upstream_parse_job, prepare as upstream_prepare, prove_job as upstream_prove_job,
    Operation, Pending, Prepared, WalletOperation, MAX_JOB_BYTES, MAX_OPERATION_BYTES,
};
use serde::Serialize;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::str::from_utf8;

pub const UPSTREAM_REPO: &str = "https://github.com/ignotusnemo/parano1d-sdk";
pub const UPSTREAM_COMMIT: &str = "6ecef54dc40a7eed96be1a5481ed744592928b60";
pub const PROTOCOL_VERSION: &str = "2.1.0";
pub const OWNER_AUTHORIZATION_VERSION: u8 = 4;
pub const BLOCK_HEADER_WIRE_SIZE: usize = 212;

#[derive(Serialize)]
struct SdkInfo {
    crate_version: &'static str,
    upstream_repo: &'static str,
    upstream_commit: &'static str,
    protocol_version: &'static str,
    owner_authorization_version: u8,
    max_address_index: u32,
    master_derivation_source: &'static str,
    simd128: bool,
    threads: u8,
}

#[derive(Serialize)]
struct ProverConstants {
    max_operation_bytes: usize,
    max_job_bytes: usize,
    history_max_blocks: usize,
    history_max_response_bytes: usize,
    max_image_bytes: usize,
    max_manifest_bytes: usize,
    oracle_bytes: usize,
    max_request_bytes: usize,
    tx_body_wire_size: usize,
    max_paged_spend_pages: usize,
    max_paged_spend_inputs: usize,
    max_tx_authorization_bytes: usize,
    max_paged_spend_intent_bytes: usize,
    opening_bytes: usize,
    max_native_opening_bytes: usize,
    block_header_wire_size: usize,
    intent_magic: &'static str,
    native_intent_magic: &'static str,
    trade_owner_intent_magic: &'static str,
    object_version: u16,
    token_decimals: u8,
    token_units: u64,
    nft_fee_credit: u64,
    market_request_fee_credit: u64,
    launch_min_whole_tokens: u64,
    max_address_index: u32,
    protocol_version: &'static str,
    owner_authorization_version: u8,
    upstream_commit: &'static str,
    master_derivation_source: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatementDto {
    /// Two 16-byte little-endian `Block128` words encoded as lowercase hex.
    pub tx_body_hash: [String; 2],
    /// Two 16-byte little-endian `Block128` words encoded as lowercase hex.
    pub address: [String; 2],
    /// Canonical 32-byte lowercase hex `tx_body_hash`.
    pub tx_body_hash_hex: String,
    /// Canonical `o1...` bech32m owner/authority address.
    pub address_bech32: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OperationOpeningDto {
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opening_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OperationPagesDto {
    pub page_count: usize,
    pub total_bytes: usize,
    pub pages_hex: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct JobInfoDto {
    pub operation: WalletOperation,
    pub request_bytes_len: usize,
    pub statement: StatementDto,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProveResult {
    pub intent_id: String,
    pub plan_id: String,
    pub owner: String,
    pub intent_kind: &'static str,
    pub authorized_intent_hex: String,
    pub authorization_bytes_len: usize,
    pub owner_authorization_version: u8,
    pub proving_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProveOperationResult {
    pub intent_kind: &'static str,
    pub txid: String,
    pub authority: String,
    pub authorized_intent_hex: String,
    pub proving_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BlockHeaderDto {
    pub prev_block_hash: String,
    pub state_root: String,
    pub tx_root: String,
    pub timestamp: u64,
    pub height: u64,
    pub miner_address: String,
    pub miner_address_hex: String,
    /// 16-byte little-endian PoW nonce encoded as lowercase hex.
    pub nonce_hex: String,
    pub difficulty_target: String,
    pub log_slots: u32,
    pub active_slot_count: u64,
    pub alloc_counter: u64,
}

#[derive(Debug)]
pub struct BeginPreparedOutput {
    pub pending_id: u32,
    pub job_bytes: Vec<u8>,
}

struct PreparedEntry {
    prepared: Prepared,
    operation: WalletOperation,
}

struct HandleStore {
    next_id: u32,
    prepared: BTreeMap<u32, PreparedEntry>,
    pending: BTreeMap<u32, Pending>,
}

impl HandleStore {
    const fn new() -> Self {
        Self {
            next_id: 1,
            prepared: BTreeMap::new(),
            pending: BTreeMap::new(),
        }
    }

    fn alloc_id(&mut self) -> ProverResult<u32> {
        let start = self.next_id;
        loop {
            let candidate = self.next_id;
            self.next_id = self.next_id.checked_add(1).unwrap_or(1);
            if candidate != 0
                && !self.prepared.contains_key(&candidate)
                && !self.pending.contains_key(&candidate)
            {
                return Ok(candidate);
            }
            if self.next_id == start {
                return Err(ProverError::new(
                    ProverErrorCode::InternalError,
                    "Handle table exhausted",
                ));
            }
        }
    }

    fn clear(&mut self) {
        self.prepared.clear();
        self.pending.clear();
    }
}

thread_local! {
    static HANDLES: RefCell<HandleStore> = const { RefCell::new(HandleStore::new()) };
}

fn fields_to_hex_pair(fields: [Block128; 2]) -> [String; 2] {
    [
        hex::encode(fields[0].0.to_le_bytes()),
        hex::encode(fields[1].0.to_le_bytes()),
    ]
}

fn fields_to_digest_hex(fields: [Block128; 2]) -> String {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(&fields[0].0.to_le_bytes());
    bytes[16..].copy_from_slice(&fields[1].0.to_le_bytes());
    hex::encode(bytes)
}

fn statement_dto(statement: ZkAuthCapsuleOwnerStatement) -> StatementDto {
    StatementDto {
        tx_body_hash: fields_to_hex_pair(statement.tx_body_hash),
        address: fields_to_hex_pair(statement.address),
        tx_body_hash_hex: fields_to_digest_hex(statement.tx_body_hash),
        address_bech32: fields_address(statement.address).to_bech32(),
    }
}

fn check_operation_size(json: &str) -> ProverResult<()> {
    if json.len() > MAX_OPERATION_BYTES {
        return Err(ProverError::new(
            ProverErrorCode::SizeLimitExceeded,
            format!(
                "Operation JSON exceeds MAX_OPERATION_BYTES ({} > {MAX_OPERATION_BYTES})",
                json.len()
            ),
        ));
    }
    Ok(())
}

fn parse_operation(op_json: &str) -> ProverResult<Operation> {
    check_operation_size(op_json)?;
    from_json_owned(op_json, ProverErrorCode::InvalidOperation, "Operation")
}

fn parse_native_plan(plan_json: &str) -> ProverResult<NativeOperationPlan> {
    check_operation_size(plan_json)?;
    from_json_owned(plan_json, ProverErrorCode::InvalidPlan, "NativeOperationPlan")
}

fn parse_wallet_operation(op_json: &str) -> ProverResult<WalletOperation> {
    check_operation_size(op_json)?;
    from_json_owned(op_json, ProverErrorCode::InvalidOperation, "WalletOperation")
}

fn map_wallet_operation_error(op: &WalletOperation, raw: String) -> ProverError {
    match op {
        WalletOperation::Spend(_) => map_operation_error(raw),
        WalletOperation::Native(_) => map_native_plan_error(raw),
    }
}

fn magic_str(bytes: &'static [u8; 8]) -> &'static str {
    from_utf8(bytes).unwrap_or("")
}

/// Return pinned upstream SDK metadata and build features as JSON.
pub fn get_sdk_info() -> ProverResult<String> {
    to_json(&SdkInfo {
        crate_version: env!("CARGO_PKG_VERSION"),
        upstream_repo: UPSTREAM_REPO,
        upstream_commit: UPSTREAM_COMMIT,
        protocol_version: PROTOCOL_VERSION,
        owner_authorization_version: OWNER_AUTHORIZATION_VERSION,
        max_address_index: MAX_ADDRESS_INDEX,
        master_derivation_source: MASTER_DERIVATION_SOURCE,
        simd128: cfg!(target_feature = "simd128"),
        threads: 1,
    })
}

/// Return all upstream protocol, wire, and validation constants as JSON.
pub fn get_constants() -> ProverResult<String> {
    to_json(&ProverConstants {
        max_operation_bytes: MAX_OPERATION_BYTES,
        max_job_bytes: MAX_JOB_BYTES,
        history_max_blocks: history::MAX_BLOCKS,
        history_max_response_bytes: history::MAX_RESPONSE_BYTES,
        max_image_bytes: MAX_IMAGE_BYTES,
        max_manifest_bytes: MAX_MANIFEST_BYTES,
        oracle_bytes: web3::ORACLE_BYTES,
        max_request_bytes: web3::MAX_REQUEST_BYTES,
        tx_body_wire_size: TX_BODY_WIRE_SIZE,
        max_paged_spend_pages: MAX_PAGED_SPEND_PAGES,
        max_paged_spend_inputs: MAX_PAGED_SPEND_INPUTS,
        max_tx_authorization_bytes: MAX_TX_AUTHORIZATION_BYTES,
        max_paged_spend_intent_bytes: MAX_PAGED_SPEND_INTENT_BYTES,
        opening_bytes: OPENING_BYTES,
        max_native_opening_bytes: MAX_NATIVE_OPENING_BYTES,
        block_header_wire_size: BLOCK_HEADER_WIRE_SIZE,
        intent_magic: magic_str(INTENT_MAGIC),
        native_intent_magic: magic_str(NATIVE_INTENT_MAGIC),
        trade_owner_intent_magic: magic_str(TRADE_OWNER_INTENT_MAGIC),
        object_version: OBJECT_VERSION,
        token_decimals: TOKEN_DECIMALS,
        token_units: TOKEN_UNITS,
        nft_fee_credit: NFT_FEE_CREDIT,
        market_request_fee_credit: MARKET_REQUEST_FEE_CREDIT,
        launch_min_whole_tokens: LAUNCH_MIN_WHOLE_TOKENS,
        max_address_index: MAX_ADDRESS_INDEX,
        protocol_version: PROTOCOL_VERSION,
        owner_authorization_version: OWNER_AUTHORIZATION_VERSION,
        upstream_commit: UPSTREAM_COMMIT,
        master_derivation_source: MASTER_DERIVATION_SOURCE,
    })
}

// ---------------------------------------------------------------------------
// Operation / NativeOperationPlan / WalletOperation
// ---------------------------------------------------------------------------

pub fn operation_pages(op_json: &str) -> ProverResult<String> {
    let op = parse_operation(op_json)?;
    let pages = op.pages().map_err(map_operation_error)?;
    let mut pages_hex = Vec::with_capacity(pages.len());
    for page in &pages {
        let bytes = page
            .to_bytes()
            .map_err(|e| ProverError::new(ProverErrorCode::InvalidOperation, e.to_string()))?;
        pages_hex.push(hex::encode(bytes));
    }
    to_json(&OperationPagesDto {
        page_count: pages.len(),
        total_bytes: pages.len() * TX_BODY_WIRE_SIZE,
        pages_hex,
    })
}

pub fn operation_opening(op_json: &str) -> ProverResult<String> {
    let op = parse_operation(op_json)?;
    let opening = op.opening().map_err(map_operation_error)?;
    let dto = match opening {
        Some(o) => {
            let bytes = o
                .to_bytes()
                .map_err(|e| ProverError::new(ProverErrorCode::InvalidOperation, e.to_string()))?;
            OperationOpeningDto {
                present: true,
                root_hex: Some(hex::encode(o.root().0)),
                opening_hex: Some(hex::encode(bytes)),
            }
        }
        None => OperationOpeningDto {
            present: false,
            root_hex: None,
            opening_hex: None,
        },
    };
    to_json(&dto)
}

pub fn operation_statement(op_json: &str) -> ProverResult<String> {
    let op = parse_operation(op_json)?;
    let statement = op.statement().map_err(map_operation_error)?;
    to_json(&statement_dto(statement))
}

pub fn operation_review(op_json: &str) -> ProverResult<String> {
    let op = parse_operation(op_json)?;
    let review = op.review().map_err(map_operation_error)?;
    to_json(&review)
}

pub fn operation_encode_intent(op_json: &str, proof_bytes: &[u8]) -> ProverResult<Vec<u8>> {
    let op = parse_operation(op_json)?;
    op.encode_intent(proof_bytes.to_vec())
        .map_err(map_operation_error)
}

pub fn native_plan_statement(plan_json: &str) -> ProverResult<String> {
    let plan = parse_native_plan(plan_json)?;
    let statement = plan.statement().map_err(map_native_plan_error)?;
    to_json(&statement_dto(statement))
}

pub fn native_plan_review(plan_json: &str) -> ProverResult<String> {
    let plan = parse_native_plan(plan_json)?;
    let review = plan.review().map_err(map_native_plan_error)?;
    to_json(&review)
}

pub fn native_plan_encode_intent(plan_json: &str, proof_bytes: &[u8]) -> ProverResult<Vec<u8>> {
    let plan = parse_native_plan(plan_json)?;
    plan.encode_intent(proof_bytes.to_vec())
        .map_err(map_native_plan_error)
}

pub fn wallet_operation_statement(op_json: &str) -> ProverResult<String> {
    let op = parse_wallet_operation(op_json)?;
    let statement = op
        .statement()
        .map_err(|e| map_wallet_operation_error(&op, e))?;
    to_json(&statement_dto(statement))
}

pub fn wallet_operation_review(op_json: &str) -> ProverResult<String> {
    let op = parse_wallet_operation(op_json)?;
    let review = op.review().map_err(|e| map_wallet_operation_error(&op, e))?;
    to_json(&review)
}

pub fn wallet_operation_encode_intent(op_json: &str, proof_bytes: &[u8]) -> ProverResult<Vec<u8>> {
    let op = parse_wallet_operation(op_json)?;
    op.encode_intent(proof_bytes.to_vec())
        .map_err(|e| map_wallet_operation_error(&op, e))
}

// ---------------------------------------------------------------------------
// Staged handle-based proving flow
// ---------------------------------------------------------------------------

fn prepare_with_secret(secret: &SpendSecret, operation_json: &str) -> ProverResult<u32> {
    let operation = parse_wallet_operation(operation_json)?;
    let statement = operation
        .statement()
        .map_err(|e| map_wallet_operation_error(&operation, e))?;
    let expected_owner = fields_address(statement.address).to_bech32();
    let derived_owner = derive_addr_inner(secret).to_bech32();
    if derived_owner != expected_owner {
        return Err(ProverError::new(
            ProverErrorCode::PlanMismatch,
            "Spend secret does not match operation authority address",
        ));
    }
    let prepared = upstream_prepare(secret)
        .map_err(|e| ProverError::with_detail(ProverErrorCode::ProveFailed, "Prepare failed", e))?;
    HANDLES.with(|store| {
        let mut store = store.borrow_mut();
        let id = store.alloc_id()?;
        store.prepared.insert(id, PreparedEntry { prepared, operation });
        Ok(id)
    })
}

/// Stage 1: prepare a `WalletOperation` with a raw 32-byte spend secret and store the
/// opaque `Prepared` handle inside WASM memory.
pub fn prepare_operation(secret_bytes: &[u8], operation_json: &str) -> ProverResult<u32> {
    let secret = spend_secret_from_bytes(secret_bytes)?;
    prepare_with_secret(&secret, operation_json)
}

/// Stage 1 (master variant): derive the spend secret strictly inside WASM from a
/// 32-byte `MasterSecret` and address index (`0..=99_999`), then store `Prepared`.
pub fn prepare_operation_from_master(
    master_bytes: &[u8],
    address_index: u32,
    operation_json: &str,
) -> ProverResult<u32> {
    let master = MasterSecret::from_bytes(master_bytes)?;
    let secret = master.derive_spend_secret(address_index)?;
    prepare_with_secret(&secret, operation_json)
}

/// Stage 2: consume a `Prepared` handle, produce the `N1DWEB34` proving job bytes,
/// and store the opaque `Pending` handle inside WASM memory.
pub fn begin_prepared(handle_id: u32) -> ProverResult<BeginPreparedOutput> {
    let entry = HANDLES
        .with(|store| store.borrow_mut().prepared.remove(&handle_id))
        .ok_or_else(|| {
            ProverError::new(
                ProverErrorCode::InvalidHandle,
                format!("Prepared handle {handle_id} not found or already consumed"),
            )
        })?;
    let (job_bytes, pending) = entry
        .prepared
        .begin(entry.operation)
        .map_err(|e| ProverError::with_detail(ProverErrorCode::ProveFailed, "Begin failed", e))?;
    let pending_id = HANDLES.with(|store| {
        let mut store = store.borrow_mut();
        let id = store.alloc_id()?;
        store.pending.insert(id, pending);
        Ok::<u32, ProverError>(id)
    })?;
    Ok(BeginPreparedOutput {
        pending_id,
        job_bytes,
    })
}

/// Inspect and validate an `N1DWEB34` proving job buffer without executing the prover.
pub fn parse_job(job_bytes: &[u8]) -> ProverResult<String> {
    if job_bytes.len() > MAX_JOB_BYTES {
        return Err(ProverError::new(
            ProverErrorCode::SizeLimitExceeded,
            format!(
                "Job exceeds MAX_JOB_BYTES ({} > {MAX_JOB_BYTES})",
                job_bytes.len()
            ),
        ));
    }
    let (operation, request) = upstream_parse_job(job_bytes)
        .map_err(|e| ProverError::new(ProverErrorCode::InvalidJob, e))?;
    let statement = operation
        .statement()
        .map_err(|e| map_wallet_operation_error(&operation, e))?;
    to_json(&JobInfoDto {
        operation,
        request_bytes_len: request.len(),
        statement: statement_dto(statement),
    })
}

/// Stage 3: execute the prover on an `N1DWEB34` job buffer and return raw proof response bytes.
pub fn prove_job(job_bytes: &[u8]) -> ProverResult<Vec<u8>> {
    if job_bytes.len() > MAX_JOB_BYTES {
        return Err(ProverError::new(
            ProverErrorCode::SizeLimitExceeded,
            format!(
                "Job exceeds MAX_JOB_BYTES ({} > {MAX_JOB_BYTES})",
                job_bytes.len()
            ),
        ));
    }
    upstream_parse_job(job_bytes)
        .map_err(|e| ProverError::new(ProverErrorCode::InvalidJob, e))?;
    upstream_prove_job(job_bytes)
        .map_err(|e| ProverError::with_detail(ProverErrorCode::ProveFailed, "Prove job failed", e))
}

/// Stage 4: consume a `Pending` handle and finalize the authorized wire intent bytes.
pub fn finish_pending(handle_id: u32, proof_bytes: &[u8]) -> ProverResult<Vec<u8>> {
    let pending = HANDLES
        .with(|store| store.borrow_mut().pending.remove(&handle_id))
        .ok_or_else(|| {
            ProverError::new(
                ProverErrorCode::InvalidHandle,
                format!("Pending handle {handle_id} not found or already consumed"),
            )
        })?;
    pending
        .finish(proof_bytes)
        .map_err(|e| ProverError::new(ProverErrorCode::ProveFailed, e))
}

/// Drop an opaque `Prepared` or `Pending` handle, immediately freeing and zeroizing its state.
pub fn drop_handle(handle_id: u32) -> bool {
    HANDLES.with(|store| {
        let mut store = store.borrow_mut();
        store.prepared.remove(&handle_id).is_some() || store.pending.remove(&handle_id).is_some()
    })
}

/// Drop all retained `Prepared` and `Pending` handles, zeroizing all secret-bearing state.
pub fn clear_state() {
    HANDLES.with(|store| store.borrow_mut().clear());
}

// ---------------------------------------------------------------------------
// One-shot proving helpers
// ---------------------------------------------------------------------------

/// Prove any `WalletOperation` (`Spend` or `Native`) in one call via the staged flow.
pub fn prove_operation(secret_bytes: &[u8], operation_json: &str) -> ProverResult<String> {
    let started = now_ms();
    let op = parse_wallet_operation(operation_json)?;
    let stmt = op
        .statement()
        .map_err(|e| map_wallet_operation_error(&op, e))?;
    let dto = statement_dto(stmt);
    let intent_kind = match &op {
        WalletOperation::Spend(_) => "spend",
        WalletOperation::Native(plan) => match plan.native_plan.intent_kind {
            NativeClientIntentKind::Operation => "operation",
            NativeClientIntentKind::Trade => "trade",
        },
    };
    let secret = spend_secret_from_bytes(secret_bytes)?;
    let derived_owner = derive_addr_inner(&secret).to_bech32();
    if derived_owner != dto.address_bech32 {
        return Err(ProverError::new(
            ProverErrorCode::PlanMismatch,
            "Spend secret does not match operation authority address",
        ));
    }
    let (job_bytes, pending) = upstream_prepare(&secret)
        .map_err(|e| ProverError::with_detail(ProverErrorCode::ProveFailed, "Prepare failed", e))?
        .begin(op)
        .map_err(|e| ProverError::with_detail(ProverErrorCode::ProveFailed, "Begin failed", e))?;
    let proof_response = upstream_prove_job(&job_bytes).map_err(|e| {
        ProverError::with_detail(ProverErrorCode::ProveFailed, "Prove job failed", e)
    })?;
    let authorized_intent = pending
        .finish(&proof_response)
        .map_err(|e| ProverError::new(ProverErrorCode::ProveFailed, e))?;
    let proving_ms = (now_ms() - started).max(0.0);
    to_json(&ProveOperationResult {
        intent_kind,
        txid: dto.tx_body_hash_hex,
        authority: dto.address_bech32,
        authorized_intent_hex: hex::encode(authorized_intent),
        proving_ms,
    })
}

fn prove_native_intent_with_secret(
    secret: &SpendSecret,
    operation_plan_json: &str,
) -> ProverResult<ProveResult> {
    let started = now_ms();
    let plan = parse_native_plan(operation_plan_json)?;
    let derived = derive_addr_inner(secret).to_bech32();
    if derived != plan.native_plan.owner {
        return Err(ProverError::new(
            ProverErrorCode::PlanMismatch,
            "Spend secret does not match plan owner address",
        ));
    }
    let intent_id = plan.native_plan.intent_id.clone();
    let plan_id = plan.native_plan.plan_id.clone();
    let owner = plan.native_plan.owner.clone();
    let intent_kind = match plan.native_plan.intent_kind {
        NativeClientIntentKind::Operation => "operation",
        NativeClientIntentKind::Trade => "trade",
    };

    let (job_request, pending) = upstream_prepare(secret)
        .map_err(|e| ProverError::with_detail(ProverErrorCode::ProveFailed, "Prepare failed", e))?
        .begin(WalletOperation::Native(plan))
        .map_err(map_native_plan_error)?;
    let proof_response = upstream_prove_job(&job_request).map_err(|e| {
        ProverError::with_detail(ProverErrorCode::ProveFailed, "Prove job failed", e)
    })?;
    let authorized_intent = pending
        .finish(&proof_response)
        .map_err(|e| ProverError::new(ProverErrorCode::ProveFailed, e))?;

    let auth_len = if intent_kind == "operation" {
        NativeIntent::from_bytes(&authorized_intent)
            .map_err(|e| ProverError::new(ProverErrorCode::InvalidIntent, e.to_string()))?
            .authorization_bytes
            .len()
    } else {
        TradeOwnerIntent::from_bytes(&authorized_intent)
            .map_err(|e| ProverError::new(ProverErrorCode::InvalidIntent, e.to_string()))?
            .authorization_bytes
            .len()
    };

    let proving_ms = (now_ms() - started).max(0.0);
    Ok(ProveResult {
        intent_id,
        plan_id,
        owner,
        intent_kind,
        authorized_intent_hex: hex::encode(&authorized_intent),
        authorization_bytes_len: auth_len,
        owner_authorization_version: OWNER_AUTHORIZATION_VERSION,
        proving_ms,
    })
}

/// Prove a `NativeOperationPlan` JSON completely locally from a raw 32-byte spend secret.
pub fn prove_native_intent(
    secret_bytes: &[u8],
    operation_plan_json: &str,
) -> ProverResult<ProveResult> {
    let secret = spend_secret_from_bytes(secret_bytes)?;
    prove_native_intent_with_secret(&secret, operation_plan_json)
}

/// Prove a `NativeOperationPlan` JSON completely locally from a raw 32-byte `MasterSecret`
/// and address index (`0..=99_999`). Derived spend secret never leaves WASM.
pub fn prove_native_intent_from_master(
    master_bytes: &[u8],
    address_index: u32,
    operation_plan_json: &str,
) -> ProverResult<ProveResult> {
    let master = MasterSecret::from_bytes(master_bytes)?;
    let secret = master.derive_spend_secret(address_index)?;
    prove_native_intent_with_secret(&secret, operation_plan_json)
}

// ---------------------------------------------------------------------------
// history::*
// ---------------------------------------------------------------------------

pub fn validate_history_digest(value: &str) -> bool {
    history::digest(value)
}

pub fn price_value(price_json: &str) -> ProverResult<f64> {
    let price: history::Price =
        from_json_owned(price_json, ProverErrorCode::InvalidHistory, "Price")?;
    Ok(price.value())
}

pub fn price_valid(price_json: &str) -> ProverResult<bool> {
    let price: history::Price =
        from_json_owned(price_json, ProverErrorCode::InvalidHistory, "Price")?;
    Ok(price.valid())
}

pub fn price_cmp(a_json: &str, b_json: &str) -> ProverResult<i8> {
    let a: history::Price = from_json_owned(a_json, ProverErrorCode::InvalidHistory, "Price a")?;
    let b: history::Price = from_json_owned(b_json, ProverErrorCode::InvalidHistory, "Price b")?;
    Ok(match a.cmp(b) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    })
}

pub fn candle_record(candle_json: Option<&str>, price_json: &str) -> ProverResult<String> {
    let mut candle: Option<history::Candle> = match candle_json {
        Some(s) if !s.trim().is_empty() && s.trim() != "null" => {
            Some(from_json_owned(s, ProverErrorCode::InvalidHistory, "Candle")?)
        }
        _ => None,
    };
    let price: history::Price =
        from_json_owned(price_json, ProverErrorCode::InvalidHistory, "Price")?;
    history::Candle::record(&mut candle, price)
        .map_err(|e| ProverError::new(ProverErrorCode::InvalidHistory, e))?;
    to_json(&candle)
}

pub fn candle_valid(candle_json: &str) -> ProverResult<bool> {
    let candle: history::Candle =
        from_json_owned(candle_json, ProverErrorCode::InvalidHistory, "Candle")?;
    Ok(candle.valid())
}

pub fn header_valid(header_json: &str) -> ProverResult<bool> {
    let hdr: history::Header =
        from_json_owned(header_json, ProverErrorCode::InvalidHistory, "history Header")?;
    Ok(hdr.valid())
}

/// Validate a price `History` JSON document against `chain`, `asset`, and `max_height`.
/// Preserves upstream rule allowing empty `blocks: []`.
pub fn validate_history(
    history_json: &str,
    chain: &str,
    asset: &str,
    max_height: u64,
) -> ProverResult<()> {
    if history_json.len() > history::MAX_RESPONSE_BYTES {
        return Err(ProverError::new(
            ProverErrorCode::SizeLimitExceeded,
            format!(
                "History response exceeds MAX_RESPONSE_BYTES ({} > {})",
                history_json.len(),
                history::MAX_RESPONSE_BYTES
            ),
        ));
    }
    let parsed: history::History =
        from_json_owned(history_json, ProverErrorCode::InvalidHistory, "History")?;
    parsed
        .validate(chain, asset, max_height)
        .map_err(|e| ProverError::new(ProverErrorCode::InvalidHistory, e))
}

// ---------------------------------------------------------------------------
// native::header::*
// ---------------------------------------------------------------------------

fn decode_block_header(bytes: &[u8]) -> ProverResult<header::BlockHeader> {
    header::BlockHeader::from_bytes(bytes)
        .map_err(|e| ProverError::new(ProverErrorCode::InvalidHeader, e))
}

pub fn parse_block_header(bytes: &[u8]) -> ProverResult<String> {
    let hdr = decode_block_header(bytes)?;
    to_json(&BlockHeaderDto {
        prev_block_hash: hex::encode(hdr.prev_block_hash),
        state_root: hex::encode(hdr.state_root),
        tx_root: hex::encode(hdr.tx_root),
        timestamp: hdr.timestamp,
        height: hdr.height,
        miner_address: hdr.miner_address.to_bech32(),
        miner_address_hex: hex::encode(hdr.miner_address.0),
        nonce_hex: hex::encode(hdr.nonce.to_le_bytes()),
        difficulty_target: hex::encode(hdr.difficulty_target),
        log_slots: hdr.log_slots,
        active_slot_count: hdr.active_slot_count,
        alloc_counter: hdr.alloc_counter,
    })
}

pub fn hash_block_header(bytes: &[u8]) -> ProverResult<String> {
    let hdr = decode_block_header(bytes)?;
    Ok(hex::encode(header::hash_block_header(&hdr)))
}

pub fn block_id(bytes: &[u8]) -> ProverResult<String> {
    let hdr = decode_block_header(bytes)?;
    Ok(hex::encode(header::block_id(&hdr)))
}

pub fn semantic_header_id(bytes: &[u8]) -> ProverResult<String> {
    let hdr = decode_block_header(bytes)?;
    Ok(hex::encode(header::semantic_header_id(&hdr)))
}

// ---------------------------------------------------------------------------
// native::receipt::*
// ---------------------------------------------------------------------------

pub fn header_from_rpc(rpc_json: &str) -> ProverResult<Vec<u8>> {
    let value: serde_json::Value =
        from_json_owned(rpc_json, ProverErrorCode::InvalidHeader, "RPC header")?;
    receipt::header_from_rpc(&value)
        .map_err(|e| ProverError::new(ProverErrorCode::InvalidHeader, e))
}

pub fn build_receipt(
    header_bytes: &[u8],
    parent_bytes: &[u8],
    intent_bytes: &[u8],
    index: u32,
    hashes_json: &str,
) -> ProverResult<Vec<u8>> {
    let hashes = parse_hashes_array(hashes_json, ProverErrorCode::InvalidReceipt)?;
    receipt::build(header_bytes, parent_bytes, intent_bytes, index as usize, &hashes)
        .map_err(|e| ProverError::new(ProverErrorCode::InvalidReceipt, e))
}

// ---------------------------------------------------------------------------
// native::view::*
// ---------------------------------------------------------------------------

pub fn inspect_holding(value_json: &str) -> ProverResult<String> {
    let value: serde_json::Value =
        from_json_owned(value_json, ProverErrorCode::InvalidView, "holding")?;
    let inspected = view::inspect_holding(&value)
        .map_err(|e| ProverError::new(ProverErrorCode::InvalidView, e))?;
    to_json(&inspected)
}

pub fn inspect_items(value_json: &str) -> ProverResult<String> {
    let value: serde_json::Value =
        from_json_owned(value_json, ProverErrorCode::InvalidView, "discovery items")?;
    let inspected = view::inspect_items(&value)
        .map_err(|e| ProverError::new(ProverErrorCode::InvalidView, e))?;
    to_json(&inspected)
}
