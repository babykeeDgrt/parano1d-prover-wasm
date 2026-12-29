// SPDX-License-Identifier: Apache-2.0

//! Byte, hex, JSON, and clock helpers with zeroizing secret conversion.

use crate::error::{ProverError, ProverErrorCode, ProverResult};
use serde::{de::DeserializeOwned, Serialize};
use zeroize::{Zeroize, Zeroizing};

/// Copy an exact 32-byte slice into a zeroizing fixed array.
pub fn secret_bytes_to_array(
    bytes: &[u8],
    code: ProverErrorCode,
    label: &str,
) -> ProverResult<Zeroizing<[u8; 32]>> {
    if bytes.len() != 32 {
        return Err(ProverError::new(
            code,
            format!("{label} must be exactly 32 bytes (got {})", bytes.len()),
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(bytes);
    Ok(out)
}

/// Decode a 32-byte secret from hex (optional whitespace and `0x`/`0X` prefix, either case).
/// Intended for Rust helpers and fixture parsing; WASM entrypoints take raw `&[u8]`.
pub fn decode_hex_32_any_case(
    value: &str,
    code: ProverErrorCode,
    label: &str,
) -> ProverResult<Zeroizing<[u8; 32]>> {
    let trimmed = value.trim();
    let hex_body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex_body.len() != 64 || !hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ProverError::new(
            code,
            format!("{label} must be 64 hexadecimal characters (optional 0x prefix)"),
        ));
    }
    let mut raw = Zeroizing::new(
        hex::decode(hex_body).map_err(|_| ProverError::new(code, format!("invalid {label} hex")))?,
    );
    if raw.len() != 32 {
        return Err(ProverError::new(
            code,
            format!("{label} must decode to exactly 32 bytes"),
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&raw);
    raw.zeroize();
    Ok(out)
}

/// Decode a 32-byte identity hash matching upstream `native::hash` (`hex::decode`, either case,
/// exactly 64 ASCII hex characters, no `0x` prefix or whitespace).
pub fn parse_hash_32_any_case(
    value: &str,
    code: ProverErrorCode,
    label: &str,
) -> ProverResult<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ProverError::new(
            code,
            format!("{label} must be 64 hexadecimal characters"),
        ));
    }
    hex::decode(value)
        .map_err(|_| ProverError::new(ProverErrorCode::InvalidHex, format!("invalid {label} hex")))?
        .try_into()
        .map_err(|_| ProverError::new(code, format!("{label} must be 32 bytes")))
}

/// Decode arbitrary-length hex matching upstream `hex::decode` (either case, no `0x` prefix).
pub fn decode_hex_any_case(value: &str, label: &str) -> ProverResult<Vec<u8>> {
    hex::decode(value).map_err(|_| {
        ProverError::new(ProverErrorCode::InvalidHex, format!("invalid {label} hex"))
    })
}

/// Strictly match upstream `media::digest` and `history::digest`: lowercase `[0-9a-f]{64}`.
pub fn is_lowercase_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parse a JSON array of 32-byte hex hashes (`Vec<String>` -> `Vec<[u8; 32]>`).
pub fn parse_hashes_array(hashes_json: &str, code: ProverErrorCode) -> ProverResult<Vec<[u8; 32]>> {
    let raw: Vec<String> = from_json(hashes_json, code, "transaction hashes")?;
    raw.iter()
        .enumerate()
        .map(|(i, h)| parse_hash_32_any_case(h, code, &format!("hash[{i}]")))
        .collect()
}

/// Parse a 16-byte little-endian `Block128` limb slice.
pub fn bytes_16_to_u128(bytes: &[u8], label: &str) -> ProverResult<u128> {
    let arr: [u8; 16] = bytes.try_into().map_err(|_| {
        ProverError::new(
            ProverErrorCode::InvalidInput,
            format!("{label} must be exactly 16 little-endian bytes (got {})", bytes.len()),
        )
    })?;
    Ok(u128::from_le_bytes(arr))
}

pub fn to_json<T: Serialize>(value: &T) -> ProverResult<String> {
    serde_json::to_string(value).map_err(|e| {
        ProverError::with_detail(
            ProverErrorCode::SerializationError,
            "JSON serialization failed",
            e.to_string(),
        )
    })
}

pub fn from_json<'a, T: serde::Deserialize<'a>>(
    input: &'a str,
    code: ProverErrorCode,
    label: &str,
) -> ProverResult<T> {
    serde_json::from_str(input).map_err(|e| {
        ProverError::with_detail(code, format!("Invalid {label} JSON"), e.to_string())
    })
}

pub fn from_json_owned<T: DeserializeOwned>(
    input: &str,
    code: ProverErrorCode,
    label: &str,
) -> ProverResult<T> {
    serde_json::from_str(input).map_err(|e| {
        ProverError::with_detail(code, format!("Invalid {label} JSON"), e.to_string())
    })
}

pub fn now_ms() -> f64 {
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::Date::now()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64() * 1000.0)
            .unwrap_or(0.0)
    }
}
