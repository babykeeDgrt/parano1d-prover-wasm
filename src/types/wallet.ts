// SPDX-License-Identifier: Apache-2.0

/**
 * Input format accepted for 32-byte `SpendSecret` or `MasterSecret` values.
 *
 * When a caller passes a `Uint8Array` or hex string, the client creates an
 * internal temporary `Uint8Array` copy, passes it to WASM (where Rust wraps
 * it in `Zeroizing<[u8; 32]>`), and zeroes the temporary copy in `finally`.
 * Callers remain responsible for zeroing any secret buffer they own.
 */
export type SecretInput = Uint8Array | string;

/**
 * Input format accepted for fixed byte values that may be supplied as raw bytes
 * or hexadecimal text (such as 16-byte LE `Block128` words or intent wire bytes).
 */
export type BytesInput = Uint8Array | string;

/**
 * Matches `parano1d_authorization::Operation` (`#[serde(deny_unknown_fields)]`).
 *
 * Note: `pages_hex` and `opening_hex` use Rust `hex::decode`, which accepts
 * both lowercase and uppercase hexadecimal.
 */
export interface Operation {
  pages_hex: string;
  opening_hex?: string | null;
  call_height?: string | null;
}

/**
 * Matches the JSON object returned by `operation_pages`.
 */
export interface OperationPagesResult {
  page_count: number;
  total_bytes: number;
  pages_hex: string[];
}

/**
 * Matches the JSON object returned by `operation_opening`.
 */
export interface OperationOpeningResult {
  present: boolean;
  root_hex?: string;
  opening_hex?: string;
}

/**
 * Matches `parano1d_authorization::InputReview`.
 */
export interface InputReview {
  slot_index: number;
  creation_id: string;
  amount_micronoid: string;
}

/**
 * Matches `parano1d_authorization::OutputReview`.
 */
export interface OutputReview {
  address: string;
  amount_micronoid: string;
  slot_index: number;
}

/**
 * Matches `parano1d_authorization::Review` returned by `operationReview`.
 */
export interface Review {
  kind: "payment" | "contract";
  txid: string;
  authority: string;
  fee_micronoid: string;
  inputs: number;
  input_refs: InputReview[];
  outputs: OutputReview[];
  contract_address: string | null;
  terminal: boolean | null;
  call_height: string | null;
  successor_opening_hex: string | null;
}

/**
 * Matches the `StatementDto` returned by `operationStatement`,
 * `nativePlanStatement`, `walletOperationStatement`, and inside `parseJob`.
 * Tuple elements are 16-byte little-endian `Block128` words encoded as lowercase hex.
 */
export interface OwnerStatement {
  tx_body_hash: [string, string];
  address: [string, string];
  tx_body_hash_hex: string;
  address_bech32: string;
}
