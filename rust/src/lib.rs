// SPDX-License-Identifier: Apache-2.0

//! Thin WebAssembly bindings for Parano1d v2.1 client-side ZK authorization proving.
//!
//! Wraps `ignotusnemo/parano1d-sdk` (`crates/authorization`) pinned to commit
//! `6ecef54dc40a7eed96be1a5481ed744592928b60`, plus the separated `MasterSecret`
//! wallet derivation port from `ignotusnemo/parano1d@848209d5`
//! (`noid_node/src/wallet/keystore.rs:75-93`).
//!
//! All expected validation errors reject with structured JSON:
//! `{"code":"...","message":"...","detail"?: "..."}`.

pub mod codec;
pub mod error;
pub mod media;
pub mod operations;
pub mod verify;
pub mod wallet;

use error::ProverError;
use wasm_bindgen::prelude::*;

#[wasm_bindgen(typescript_custom_section)]
const TS_BEGIN_PREPARED_RESULT: &str = r#"
export interface BeginPreparedResult {
  pending_id: number;
  job_bytes: Uint8Array;
}
"#;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(typescript_type = "BeginPreparedResult")]
    pub type BeginPreparedResultJs;
}

fn to_js<T>(result: error::ProverResult<T>) -> Result<T, JsValue> {
    result.map_err(|e: ProverError| e.to_js_value())
}

// ---------------------------------------------------------------------------
// Metadata & constants
// ---------------------------------------------------------------------------

/// Return pinned upstream SDK metadata and build features as JSON.
#[wasm_bindgen]
pub fn get_sdk_info() -> Result<String, JsValue> {
    to_js(operations::get_sdk_info())
}

/// Return all upstream protocol, wire, and validation constants as JSON.
#[wasm_bindgen]
pub fn get_constants() -> Result<String, JsValue> {
    to_js(operations::get_constants())
}

// ---------------------------------------------------------------------------
// Wallet & keys (raw 32-byte Uint8Array inputs; zeroized immediately in Rust)
// ---------------------------------------------------------------------------

/// Generate a fresh 32-byte cryptographically random spend secret.
#[wasm_bindgen]
pub fn generate_secret() -> Result<Vec<u8>, JsValue> {
    to_js(wallet::generate_secret_bytes()).map(|b| b.to_vec())
}

/// Validate that a spend secret buffer is exactly 32 bytes.
#[wasm_bindgen]
pub fn validate_secret(secret_bytes: &[u8]) -> bool {
    wallet::validate_secret_bytes(secret_bytes)
}

/// Derive the canonical `o1...` bech32m address from a 32-byte spend secret.
#[wasm_bindgen]
pub fn derive_address(secret_bytes: &[u8]) -> Result<String, JsValue> {
    to_js(wallet::derive_address(secret_bytes))
}

/// Convert two 16-byte little-endian `Block128` words to an `o1...` bech32m address,
/// matching upstream `parano1d_authorization::fields_address`.
#[wasm_bindgen]
pub fn fields_address(field0_le: &[u8], field1_le: &[u8]) -> Result<String, JsValue> {
    to_js(wallet::fields_address(field0_le, field1_le))
}

/// Derive the canonical `o1...` bech32m address from a 32-byte `MasterSecret`
/// and address index (`0..=99_999`), ported from `parano1d@848209d5`
/// `noid_node/src/wallet/keystore.rs:75-93`. Derived spend secrets never leave WASM.
#[wasm_bindgen]
pub fn derive_address_from_master(
    master_bytes: &[u8],
    address_index: u32,
) -> Result<String, JsValue> {
    to_js(wallet::master::derive_address_from_master(
        master_bytes,
        address_index,
    ))
}

// ---------------------------------------------------------------------------
// Media metadata & image hashing
// ---------------------------------------------------------------------------

/// Validate an asset metadata `Manifest` JSON document (metadata only, not PNG bytes).
#[wasm_bindgen]
pub fn validate_manifest(manifest_json: &str) -> Result<(), JsValue> {
    to_js(media::validate_manifest(manifest_json))
}

/// Return canonical JSON bytes (with trailing `\n`) for a valid `Manifest`.
#[wasm_bindgen]
pub fn manifest_canonical_bytes(manifest_json: &str) -> Result<Vec<u8>, JsValue> {
    to_js(media::manifest_canonical_bytes(manifest_json))
}

/// Validate and hash a `Manifest` JSON using BLAKE3 domain `"Parano1d/native-metadata/v1\0"`.
#[wasm_bindgen]
pub fn hash_metadata_manifest(manifest_json: &str) -> Result<String, JsValue> {
    to_js(media::hash_metadata_manifest(manifest_json))
}

/// Validate a `Manifest` JSON and return `{ metadata_hash, manifest_hex, manifest }` JSON.
#[wasm_bindgen]
pub fn checked_metadata_manifest(manifest_json: &str) -> Result<String, JsValue> {
    to_js(media::checked_metadata_manifest(manifest_json))
}

/// Hash raw image bytes using BLAKE3 domain `"Parano1d/native-image/v1\0"`.
#[wasm_bindgen]
pub fn hash_image_bytes(bytes: &[u8]) -> String {
    media::hash_image_bytes(bytes)
}

/// Validate an HTTPS project website URL matching upstream `media::valid_website`.
#[wasm_bindgen]
pub fn valid_website(value: &str) -> bool {
    media::valid_website(value)
}

// ---------------------------------------------------------------------------
// Operation / NativeOperationPlan / WalletOperation
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub fn operation_pages(operation_json: &str) -> Result<String, JsValue> {
    to_js(operations::operation_pages(operation_json))
}

#[wasm_bindgen]
pub fn operation_opening(operation_json: &str) -> Result<String, JsValue> {
    to_js(operations::operation_opening(operation_json))
}

#[wasm_bindgen]
pub fn operation_statement(operation_json: &str) -> Result<String, JsValue> {
    to_js(operations::operation_statement(operation_json))
}

#[wasm_bindgen]
pub fn operation_review(operation_json: &str) -> Result<String, JsValue> {
    to_js(operations::operation_review(operation_json))
}

#[wasm_bindgen]
pub fn operation_encode_intent(
    operation_json: &str,
    proof_bytes: &[u8],
) -> Result<Vec<u8>, JsValue> {
    to_js(operations::operation_encode_intent(
        operation_json,
        proof_bytes,
    ))
}

#[wasm_bindgen]
pub fn native_plan_statement(plan_json: &str) -> Result<String, JsValue> {
    to_js(operations::native_plan_statement(plan_json))
}

#[wasm_bindgen]
pub fn native_plan_review(plan_json: &str) -> Result<String, JsValue> {
    to_js(operations::native_plan_review(plan_json))
}

#[wasm_bindgen]
pub fn native_plan_encode_intent(plan_json: &str, proof_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    to_js(operations::native_plan_encode_intent(plan_json, proof_bytes))
}

#[wasm_bindgen]
pub fn wallet_operation_statement(operation_json: &str) -> Result<String, JsValue> {
    to_js(operations::wallet_operation_statement(operation_json))
}

#[wasm_bindgen]
pub fn wallet_operation_review(operation_json: &str) -> Result<String, JsValue> {
    to_js(operations::wallet_operation_review(operation_json))
}

#[wasm_bindgen]
pub fn wallet_operation_encode_intent(
    operation_json: &str,
    proof_bytes: &[u8],
) -> Result<Vec<u8>, JsValue> {
    to_js(operations::wallet_operation_encode_intent(
        operation_json,
        proof_bytes,
    ))
}

// ---------------------------------------------------------------------------
// Staged handle-based proving flow
// ---------------------------------------------------------------------------

/// Prepare a `WalletOperation` with a raw 32-byte spend secret and return an opaque handle ID.
#[wasm_bindgen]
pub fn prepare_operation(secret_bytes: &[u8], operation_json: &str) -> Result<u32, JsValue> {
    to_js(operations::prepare_operation(secret_bytes, operation_json))
}

/// Prepare a `WalletOperation` with a 32-byte `MasterSecret` + index and return an opaque handle ID.
#[wasm_bindgen]
pub fn prepare_operation_from_master(
    master_bytes: &[u8],
    address_index: u32,
    operation_json: &str,
) -> Result<u32, JsValue> {
    to_js(operations::prepare_operation_from_master(
        master_bytes,
        address_index,
        operation_json,
    ))
}

/// Consume a `Prepared` handle and return `{ pending_id, job_bytes }`.
#[wasm_bindgen]
pub fn begin_prepared(handle_id: u32) -> Result<BeginPreparedResultJs, JsValue> {
    let out = to_js(operations::begin_prepared(handle_id))?;
    let obj = js_sys::Object::new();
    let job = js_sys::Uint8Array::from(out.job_bytes.as_slice());
    js_sys::Reflect::set(&obj, &JsValue::from_str("pending_id"), &JsValue::from(out.pending_id))?;
    js_sys::Reflect::set(&obj, &JsValue::from_str("job_bytes"), &job)?;
    Ok(obj.unchecked_into::<BeginPreparedResultJs>())
}

/// Validate and inspect an `N1DWEB34` proving job buffer without executing the prover.
#[wasm_bindgen]
pub fn parse_job(job_bytes: &[u8]) -> Result<String, JsValue> {
    to_js(operations::parse_job(job_bytes))
}

/// Execute the prover on an `N1DWEB34` job buffer and return raw proof response bytes.
#[wasm_bindgen]
pub fn prove_job(job_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    to_js(operations::prove_job(job_bytes))
}

/// Consume a `Pending` handle and finalize the authorized wire intent bytes.
#[wasm_bindgen]
pub fn finish_pending(handle_id: u32, proof_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    to_js(operations::finish_pending(handle_id, proof_bytes))
}

/// Drop an opaque `Prepared` or `Pending` handle, immediately zeroizing its retained state.
#[wasm_bindgen]
pub fn drop_handle(handle_id: u32) -> bool {
    operations::drop_handle(handle_id)
}

/// Clear and zeroize all retained `Prepared` and `Pending` handles inside WASM.
#[wasm_bindgen]
pub fn clear_state() {
    operations::clear_state();
}

// ---------------------------------------------------------------------------
// One-shot proving
// ---------------------------------------------------------------------------

/// Prove any `WalletOperation` (`Spend` or `Native`) locally from a 32-byte spend secret.
#[wasm_bindgen]
pub fn prove_operation(secret_bytes: &[u8], operation_json: &str) -> Result<String, JsValue> {
    to_js(operations::prove_operation(secret_bytes, operation_json))
}

/// Prove a `NativeOperationPlan` JSON locally from a 32-byte spend secret.
#[wasm_bindgen]
pub fn prove_native_intent(
    secret_bytes: &[u8],
    operation_plan_json: &str,
) -> Result<String, JsValue> {
    let result = to_js(operations::prove_native_intent(
        secret_bytes,
        operation_plan_json,
    ))?;
    to_js(codec::to_json(&result))
}

/// Prove a `NativeOperationPlan` JSON locally from a 32-byte `MasterSecret` and address index.
/// The derived spend secret stays strictly inside WASM and is zeroized on drop.
#[wasm_bindgen]
pub fn prove_native_intent_from_master(
    master_bytes: &[u8],
    address_index: u32,
    operation_plan_json: &str,
) -> Result<String, JsValue> {
    let result = to_js(operations::prove_native_intent_from_master(
        master_bytes,
        address_index,
        operation_plan_json,
    ))?;
    to_js(codec::to_json(&result))
}

// ---------------------------------------------------------------------------
// Price history validation
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub fn validate_history_digest(value: &str) -> bool {
    operations::validate_history_digest(value)
}

#[wasm_bindgen]
pub fn price_value(price_json: &str) -> Result<f64, JsValue> {
    to_js(operations::price_value(price_json))
}

#[wasm_bindgen]
pub fn price_valid(price_json: &str) -> Result<bool, JsValue> {
    to_js(operations::price_valid(price_json))
}

#[wasm_bindgen]
pub fn price_cmp(a_json: &str, b_json: &str) -> Result<i8, JsValue> {
    to_js(operations::price_cmp(a_json, b_json))
}

#[wasm_bindgen]
pub fn candle_record(candle_json: Option<String>, price_json: &str) -> Result<String, JsValue> {
    to_js(operations::candle_record(candle_json.as_deref(), price_json))
}

#[wasm_bindgen]
pub fn candle_valid(candle_json: &str) -> Result<bool, JsValue> {
    to_js(operations::candle_valid(candle_json))
}

#[wasm_bindgen]
pub fn header_valid(header_json: &str) -> Result<bool, JsValue> {
    to_js(operations::header_valid(header_json))
}

#[wasm_bindgen]
pub fn validate_history(
    history_json: &str,
    chain: &str,
    asset: &str,
    max_height: u64,
) -> Result<(), JsValue> {
    to_js(operations::validate_history(
        history_json,
        chain,
        asset,
        max_height,
    ))
}

// ---------------------------------------------------------------------------
// Native block headers, receipts, and discovery views
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub fn parse_block_header(bytes: &[u8]) -> Result<String, JsValue> {
    to_js(operations::parse_block_header(bytes))
}

#[wasm_bindgen]
pub fn hash_block_header(bytes: &[u8]) -> Result<String, JsValue> {
    to_js(operations::hash_block_header(bytes))
}

#[wasm_bindgen]
pub fn block_id(bytes: &[u8]) -> Result<String, JsValue> {
    to_js(operations::block_id(bytes))
}

#[wasm_bindgen]
pub fn semantic_header_id(bytes: &[u8]) -> Result<String, JsValue> {
    to_js(operations::semantic_header_id(bytes))
}

#[wasm_bindgen]
pub fn header_from_rpc(rpc_json: &str) -> Result<Vec<u8>, JsValue> {
    to_js(operations::header_from_rpc(rpc_json))
}

#[wasm_bindgen]
pub fn build_receipt(
    header_bytes: &[u8],
    parent_bytes: &[u8],
    intent_bytes: &[u8],
    index: u32,
    hashes_json: &str,
) -> Result<Vec<u8>, JsValue> {
    to_js(operations::build_receipt(
        header_bytes,
        parent_bytes,
        intent_bytes,
        index,
        hashes_json,
    ))
}

#[wasm_bindgen]
pub fn inspect_holding(value_json: &str) -> Result<String, JsValue> {
    to_js(operations::inspect_holding(value_json))
}

#[wasm_bindgen]
pub fn inspect_items(value_json: &str) -> Result<String, JsValue> {
    to_js(operations::inspect_items(value_json))
}

// ---------------------------------------------------------------------------
// Consensus verifiers
// ---------------------------------------------------------------------------

/// Verify a `NOIDV2TX` (`ObjectIntent`) or `0xA3` (`PagedSpendIntent`) wire buffer.
/// Rejects `NOIDNT21` and `NOIDTO21` with `error_code: "INVALID_INTENT"`.
/// Returns JSON `{ valid, txid, error, error_code }`.
#[wasm_bindgen]
pub fn verify_intent(intent_bytes: &[u8], expected_height: u64) -> Result<String, JsValue> {
    to_js(codec::to_json(&verify::verify_intent(
        intent_bytes,
        expected_height,
    )))
}

/// Verify an authorized `NOIDNT21` or `NOIDTO21` intent buffer against its `NativeOperationPlan` JSON.
/// Rejects `NOIDV2TX` / `0xA3` and mismatched magic with `error_code: "INVALID_INTENT"`.
/// Returns JSON `{ valid, intent_id, owner, intent_kind, error, error_code }`.
#[wasm_bindgen]
pub fn verify_authorized_intent(
    intent_bytes: &[u8],
    operation_plan_json: &str,
) -> Result<String, JsValue> {
    to_js(codec::to_json(&verify::verify_authorized_intent(
        intent_bytes,
        operation_plan_json,
    )))
}
