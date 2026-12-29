// SPDX-License-Identifier: Apache-2.0

//! Consensus authorization verifiers for BOTH wire formats:
//!
//! 1. `verify_intent`: exact upstream `parano1d_authorization::verify_intent`
//!    (`NOIDV2TX` `ObjectIntent` and `0xA3` `PagedSpendIntent` ONLY).
//! 2. `verify_authorized_intent`: native asset and trade authorization verifier
//!    (`NOIDNT21` `NativeIntent` and `NOIDTO21` `TradeOwnerIntent` ONLY) bound
//!    against its `NativeOperationPlan`.

use crate::codec::{decode_hex_any_case, from_json_owned, parse_hash_32_any_case};
use crate::error::{map_native_plan_error, ProverError, ProverErrorCode, ProverResult};
use noid_gkr::{
    wallet_authorization::{
        verify_native_asset_authorization, verify_native_financial_authorization,
        verify_native_trade_authorization,
    },
    WalletAuthorizationBundle,
};
use noid_tx::{
    experimental_object::INTENT_MAGIC as OBJECT_INTENT_MAGIC,
    native_assets::{
        nft_market::NftRoundContext,
        trade::wire::{TradeOwnerIntent, TRADE_OWNER_INTENT_MAGIC},
        transition::NativeOperation,
        wire::{NativeIntent, NATIVE_INTENT_MAGIC},
    },
    paged_spend::PAGED_SPEND_INTENT_MARKER,
    OwnerAuthorizationVersion,
};
use parano1d_authorization::native::{header, types::NativeClientIntentKind, NativeOperationPlan};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct VerifyIntentResult {
    pub valid: bool,
    pub txid: Option<String>,
    pub error: Option<String>,
    pub error_code: Option<ProverErrorCode>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyResult {
    pub valid: bool,
    pub intent_id: String,
    pub owner: String,
    pub intent_kind: &'static str,
    pub error: Option<String>,
    pub error_code: Option<ProverErrorCode>,
}

/// Core verifier matching upstream `parano1d_authorization::verify_intent` strictly:
/// accepts `NOIDV2TX` (`ObjectIntent`) and `0xA3` (`PagedSpendIntent`) ONLY.
/// Explicitly rejects `NOIDNT21` (`NativeIntent`) and `NOIDTO21` (`TradeOwnerIntent`).
pub fn verify_intent_inner(intent_bytes: &[u8], expected_height: u64) -> ProverResult<String> {
    if intent_bytes.is_empty() {
        return Err(ProverError::new(
            ProverErrorCode::InvalidIntent,
            "Intent bytes are empty",
        ));
    }
    if intent_bytes.starts_with(NATIVE_INTENT_MAGIC)
        || intent_bytes.starts_with(TRADE_OWNER_INTENT_MAGIC)
    {
        return Err(ProverError::new(
            ProverErrorCode::InvalidIntent,
            "verify_intent accepts only NOIDV2TX (ObjectIntent) or 0xA3 (PagedSpendIntent); use verify_authorized_intent for NOIDNT21/NOIDTO21",
        ));
    }
    let is_object = intent_bytes.starts_with(OBJECT_INTENT_MAGIC);
    let is_paged = intent_bytes[0] == PAGED_SPEND_INTENT_MARKER;
    if !is_object && !is_paged {
        return Err(ProverError::new(
            ProverErrorCode::InvalidIntent,
            "Unsupported intent magic (expected NOIDV2TX or 0xA3 PagedSpendIntent)",
        ));
    }
    parano1d_authorization::verify_intent(intent_bytes, expected_height)
        .map_err(|e| ProverError::new(ProverErrorCode::VerificationFailed, e))
}

/// Verify a `NOIDV2TX` (`ObjectIntent`) or `0xA3` (`PagedSpendIntent`) wire buffer.
pub fn verify_intent(intent_bytes: &[u8], expected_height: u64) -> VerifyIntentResult {
    match verify_intent_inner(intent_bytes, expected_height) {
        Ok(txid) => VerifyIntentResult {
            valid: true,
            txid: Some(txid),
            error: None,
            error_code: None,
        },
        Err(err) => VerifyIntentResult {
            valid: false,
            txid: None,
            error: Some(err.message),
            error_code: Some(err.code),
        },
    }
}

/// Verify an authorized `NOIDNT21` (`NativeIntent`) or `NOIDTO21` (`TradeOwnerIntent`)
/// byte buffer against its `NativeOperationPlan` JSON using the exact upstream consensus verifiers.
///
/// Explicitly rejects `NOIDV2TX` (`ObjectIntent`), `0xA3` (`PagedSpendIntent`), and any magic
/// that does not match `plan.native_plan.intent_kind`.
pub fn verify_authorized_intent(intent_bytes: &[u8], operation_plan_json: &str) -> VerifyResult {
    let plan: NativeOperationPlan = match from_json_owned(
        operation_plan_json,
        ProverErrorCode::InvalidPlan,
        "NativeOperationPlan",
    ) {
        Ok(p) => p,
        Err(e) => {
            return VerifyResult {
                valid: false,
                intent_id: String::new(),
                owner: String::new(),
                intent_kind: "operation",
                error: Some(e.message),
                error_code: Some(e.code),
            };
        }
    };

    let intent_id = plan.native_plan.intent_id.clone();
    let owner = plan.native_plan.owner.clone();
    let intent_kind = match plan.native_plan.intent_kind {
        NativeClientIntentKind::Operation => "operation",
        NativeClientIntentKind::Trade => "trade",
    };

    let run = || -> ProverResult<()> {
        // Re-validate plan integrity, parent header binding, request terms, and empty unsigned bytes.
        let _expected_statement = plan.statement().map_err(map_native_plan_error)?;

        if intent_bytes.is_empty() {
            return Err(ProverError::new(
                ProverErrorCode::InvalidIntent,
                "Authorized intent bytes are empty",
            ));
        }

        let p = &plan.native_plan;
        let chain =
            parse_hash_32_any_case(&plan.expected_chain, ProverErrorCode::InvalidPlan, "expected_chain")?;
        let epoch =
            parse_hash_32_any_case(&p.epoch_anchor, ProverErrorCode::InvalidPlan, "epoch_anchor")?;
        let version = OwnerAuthorizationVersion::from_wire(p.owner_authorization_version)
            .ok_or_else(|| {
                ProverError::new(
                    ProverErrorCode::InvalidPlan,
                    "Unsupported owner authorization version",
                )
            })?;

        match p.intent_kind {
            NativeClientIntentKind::Operation => {
                if !intent_bytes.starts_with(NATIVE_INTENT_MAGIC) {
                    return Err(ProverError::new(
                        ProverErrorCode::InvalidIntent,
                        "Expected NOIDNT21 magic for native operation intent",
                    ));
                }
                let intent = NativeIntent::from_bytes(intent_bytes)
                    .map_err(|e| ProverError::new(ProverErrorCode::InvalidIntent, e.to_string()))?;
                let unsigned_bytes =
                    decode_hex_any_case(&p.unsigned_intent_hex, "unsigned_intent_hex")?;
                let unsigned = NativeIntent::from_bytes(&unsigned_bytes)
                    .map_err(|e| ProverError::new(ProverErrorCode::InvalidIntent, e.to_string()))?;
                if intent.pages != unsigned.pages
                    || intent.input_openings != unsigned.input_openings
                    || intent.output_openings != unsigned.output_openings
                    || intent.dependencies != unsigned.dependencies
                {
                    return Err(ProverError::new(
                        ProverErrorCode::PlanMismatch,
                        "Authorized intent body does not match prepared plan",
                    ));
                }
                let bundle = WalletAuthorizationBundle::from_bytes(&intent.authorization_bytes)
                    .map_err(|e| {
                        ProverError::new(ProverErrorCode::VerificationFailed, e.to_string())
                    })?;
                let pages = intent
                    .validate_structure()
                    .map_err(|e| ProverError::new(ProverErrorCode::InvalidIntent, e.to_string()))?;
                if matches!(pages.operation, NativeOperation::Financial(_)) {
                    let parent_bytes =
                        decode_hex_any_case(&p.parent_header_hex, "parent_header_hex")?;
                    let parent = header::BlockHeader::from_bytes(&parent_bytes)
                        .map_err(|e| ProverError::new(ProverErrorCode::InvalidHeader, e))?;
                    let round = NftRoundContext::new(
                        p.candidate_height,
                        header::block_id(&parent),
                        parent.alloc_counter,
                    )
                    .map_err(|e| ProverError::new(ProverErrorCode::InvalidPlan, e.to_string()))?;
                    verify_native_financial_authorization(&intent, chain, round, &bundle, version)
                        .map_err(|e| {
                            ProverError::new(ProverErrorCode::VerificationFailed, e.to_string())
                        })
                } else {
                    verify_native_asset_authorization(
                        &intent,
                        chain,
                        p.candidate_height,
                        &bundle,
                        version,
                    )
                    .map_err(|e| {
                        ProverError::new(ProverErrorCode::VerificationFailed, e.to_string())
                    })
                }
            }
            NativeClientIntentKind::Trade => {
                if !intent_bytes.starts_with(TRADE_OWNER_INTENT_MAGIC) {
                    return Err(ProverError::new(
                        ProverErrorCode::InvalidIntent,
                        "Expected NOIDTO21 magic for trade owner intent",
                    ));
                }
                let wire = TradeOwnerIntent::from_bytes(intent_bytes)
                    .map_err(|e| ProverError::new(ProverErrorCode::InvalidIntent, e.to_string()))?;
                let unsigned_bytes =
                    decode_hex_any_case(&p.unsigned_intent_hex, "unsigned_intent_hex")?;
                let unsigned = TradeOwnerIntent::from_bytes(&unsigned_bytes)
                    .map_err(|e| ProverError::new(ProverErrorCode::InvalidIntent, e.to_string()))?;
                if wire.intent != unsigned.intent {
                    return Err(ProverError::new(
                        ProverErrorCode::PlanMismatch,
                        "Authorized trade body does not match prepared plan",
                    ));
                }
                let bundle = WalletAuthorizationBundle::from_bytes(&wire.authorization_bytes)
                    .map_err(|e| {
                        ProverError::new(ProverErrorCode::VerificationFailed, e.to_string())
                    })?;
                verify_native_trade_authorization(
                    &wire.intent,
                    chain,
                    epoch,
                    p.candidate_height,
                    &bundle,
                    version,
                )
                .map_err(|e| ProverError::new(ProverErrorCode::VerificationFailed, e.to_string()))
            }
        }
    };

    match run() {
        Ok(()) => VerifyResult {
            valid: true,
            intent_id,
            owner,
            intent_kind,
            error: None,
            error_code: None,
        },
        Err(err) => VerifyResult {
            valid: false,
            intent_id,
            owner,
            intent_kind,
            error: Some(err.message),
            error_code: Some(err.code),
        },
    }
}
