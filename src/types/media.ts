// SPDX-License-Identifier: Apache-2.0

/**
 * Matches `parano1d_authorization::media::Kind`.
 */
export type MediaKind = "token" | "collection" | "nft";

/**
 * Matches `parano1d_authorization::media::Image` (`#[serde(deny_unknown_fields)]`).
 *
 * Hex casing: `hash` must be exactly 64 lowercase hexadecimal characters (`[0-9a-f]{64}`).
 */
export interface MediaImage {
  hash: string;
  media_type: "image/png";
  width: number;
  height: number;
  bytes: number;
}

/**
 * Matches `parano1d_authorization::media::Manifest` (`#[serde(deny_unknown_fields)]`).
 *
 * Field declaration order (`schema`, `kind`, `name`, `symbol`, `description`,
 * `website`, `image`) matters for `Manifest::canonical_bytes` and
 * `Manifest::hash`, which hash the `serde_json::to_vec` output plus trailing `\n`.
 *
 * Note: `Manifest::validate` validates metadata fields only; it does not parse
 * or verify actual PNG bytes or pixel dimensions. Use `hashImageBytes` for raw
 * image bytes separately.
 */
export interface MediaManifest {
  schema: 1;
  kind: MediaKind;
  name: string;
  symbol?: string;
  description?: string;
  website?: string;
  image?: MediaImage;
}

/**
 * Matches the JSON object returned by `parano1d_authorization::media::checked_manifest`.
 */
export interface CheckedManifestResult {
  metadata_hash: string;
  manifest_hex: string;
  manifest: MediaManifest;
}
