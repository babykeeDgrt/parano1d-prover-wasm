// SPDX-License-Identifier: Apache-2.0

//! Structured error codes and JSON serialization for the WASM boundary.

use serde::{Deserialize, Serialize};
use std::fmt;
use wasm_bindgen::JsValue;

/// Machine-readable error codes returned by `parano1d-prover-wasm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProverErrorCode {
    InvalidSecret,
    InvalidMasterSecret,
    InvalidIndex,
    InvalidHex,
    InvalidInput,
    InvalidOperation,
    InvalidPlan,
    InvalidMedia,
    InvalidHistory,
    InvalidHeader,
    InvalidReceipt,
    InvalidView,
    InvalidHandle,
    InvalidJob,
    InvalidIntent,
    PlanMismatch,
    SizeLimitExceeded,
    VerificationFailed,
    ProveFailed,
    SerializationError,
    InternalError,
}

/// Structured error payload serialized across the WASM boundary as JSON:
/// `{"code":"...","message":"...","detail":"..."}` (`detail` omitted when `None`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProverError {
    pub code: ProverErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

pub type ProverResult<T> = std::result::Result<T, ProverError>;

impl ProverError {
    pub fn new(code: ProverErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail: None,
        }
    }

    pub fn with_detail(
        code: ProverErrorCode,
        message: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            detail: Some(detail.into()),
        }
    }

    /// Serialize as a JSON string for rejection across `wasm-bindgen`.
    pub fn to_json_string(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            r#"{"code":"SERIALIZATION_ERROR","message":"Failed to serialize error payload"}"#
                .to_owned()
        })
    }

    pub fn to_js_value(&self) -> JsValue {
        JsValue::from_str(&self.to_json_string())
    }
}

impl fmt::Display for ProverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.detail {
            Some(detail) => write!(f, "{:?}: {} ({})", self.code, self.message, detail),
            None => write!(f, "{:?}: {}", self.code, self.message),
        }
    }
}

impl std::error::Error for ProverError {}

/// Classify an upstream `parano1d-authorization` `NativeOperationPlan` error string.
pub fn map_native_plan_error(raw: String) -> ProverError {
    let lower = raw.to_ascii_lowercase();
    let code = if lower.contains("differs from the approved terms") || lower.contains("mismatch") {
        ProverErrorCode::PlanMismatch
    } else if lower.contains("parent header") {
        ProverErrorCode::InvalidHeader
    } else if lower.contains("native intent") {
        ProverErrorCode::InvalidIntent
    } else if lower.contains("too large") || lower.contains("size limit") {
        ProverErrorCode::SizeLimitExceeded
    } else {
        ProverErrorCode::InvalidPlan
    };
    ProverError::new(code, raw)
}

/// Classify an upstream `parano1d-authorization` `Operation` error string.
pub fn map_operation_error(raw: String) -> ProverError {
    let lower = raw.to_ascii_lowercase();
    let code = if lower.contains("too many pages")
        || lower.contains("too large")
        || lower.contains("size limit")
    {
        ProverErrorCode::SizeLimitExceeded
    } else if lower.contains("encoding") || lower.contains("hex") {
        ProverErrorCode::InvalidHex
    } else {
        ProverErrorCode::InvalidOperation
    };
    ProverError::new(code, raw)
}

/// Classify an upstream `media` error string.
pub fn map_media_error(raw: String) -> ProverError {
    let lower = raw.to_ascii_lowercase();
    let code = if lower.contains("size limit") {
        ProverErrorCode::SizeLimitExceeded
    } else {
        ProverErrorCode::InvalidMedia
    };
    ProverError::new(code, raw)
}
