// SPDX-License-Identifier: Apache-2.0

//! Off-chain native asset metadata manifest and image hashing helpers wrapping
//! `parano1d_authorization::media`.
//!
//! Digest fields in `Manifest.image.hash` enforce strict lowercase `[0-9a-f]{64}`
//! matching upstream `media::digest`. `Manifest::validate` checks metadata only
//! (not raw PNG bytes or pixel dimensions).

use crate::codec::{from_json_owned, to_json};
use crate::error::{map_media_error, ProverError, ProverErrorCode, ProverResult};
use parano1d_authorization::media::{checked_manifest, image_hash, valid_website as upstream_valid_website, Manifest};

/// Maximum PNG image size declared by upstream `crates/authorization/src/media.rs:4`.
pub const MAX_IMAGE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum canonical manifest size (including trailing newline) declared by upstream
/// `crates/authorization/src/media.rs:5`.
pub const MAX_MANIFEST_BYTES: usize = 8192;

fn parse_manifest(manifest_json: &str) -> ProverResult<Manifest> {
    from_json_owned(manifest_json, ProverErrorCode::InvalidMedia, "asset manifest")
}

fn check_manifest_size_override(manifest: &Manifest) -> ProverResult<()> {
    if let Some(image) = &manifest.image {
        if image.bytes as usize > MAX_IMAGE_BYTES {
            return Err(ProverError::new(
                ProverErrorCode::SizeLimitExceeded,
                format!(
                    "Asset image size exceeds MAX_IMAGE_BYTES ({} > {MAX_IMAGE_BYTES})",
                    image.bytes
                ),
            ));
        }
    }
    Ok(())
}

/// Validate a `Manifest` JSON document against upstream `media::Manifest::validate`.
pub fn validate_manifest(manifest_json: &str) -> ProverResult<()> {
    let manifest = parse_manifest(manifest_json)?;
    manifest.validate().map_err(|e| {
        if let Err(size_err) = check_manifest_size_override(&manifest) {
            size_err
        } else {
            map_media_error(e)
        }
    })
}

/// Return canonical JSON bytes (with trailing `\n`) for a valid `Manifest`.
pub fn manifest_canonical_bytes(manifest_json: &str) -> ProverResult<Vec<u8>> {
    let manifest = parse_manifest(manifest_json)?;
    manifest.canonical_bytes().map_err(|e| {
        if let Err(size_err) = check_manifest_size_override(&manifest) {
            size_err
        } else {
            map_media_error(e)
        }
    })
}

/// Hash a valid `Manifest` using BLAKE3 domain `"Parano1d/native-metadata/v1\0"`.
pub fn hash_metadata_manifest(manifest_json: &str) -> ProverResult<String> {
    let manifest = parse_manifest(manifest_json)?;
    manifest.hash().map_err(|e| {
        if let Err(size_err) = check_manifest_size_override(&manifest) {
            size_err
        } else {
            map_media_error(e)
        }
    })
}

/// Validate a `Manifest` JSON value and return `{ metadata_hash, manifest_hex, manifest }`.
pub fn checked_metadata_manifest(manifest_json: &str) -> ProverResult<String> {
    let value: serde_json::Value =
        from_json_owned(manifest_json, ProverErrorCode::InvalidMedia, "asset manifest")?;
    let checked = checked_manifest(&value).map_err(|e| {
        if let Ok(manifest) = serde_json::from_value::<Manifest>(value.clone()) {
            if let Err(size_err) = check_manifest_size_override(&manifest) {
                return size_err;
            }
        }
        map_media_error(e)
    })?;
    to_json(&checked)
}

/// Hash raw image bytes using BLAKE3 domain `"Parano1d/native-image/v1\0"`.
/// Matches upstream `media::image_hash` verbatim (does not enforce `MAX_IMAGE_BYTES`).
pub fn hash_image_bytes(bytes: &[u8]) -> String {
    image_hash(bytes)
}

/// Validate an HTTPS website URL matching upstream `media::valid_website`.
pub fn valid_website(value: &str) -> bool {
    upstream_valid_website(value)
}
