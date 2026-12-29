// SPDX-License-Identifier: Apache-2.0

import type { Operation, OwnerStatement } from "./wallet.js";

/**
 * Matches `parano1d_authorization::native::types::NativeClientIntentKind`.
 */
export type NativeClientIntentKind = "operation" | "trade";

/**
 * `transfer_token` variant of `NativeWalletRequest`.
 */
export interface TransferTokenRequest {
  action: "transfer_token";
  asset_id: string;
  units: string;
  recipient: string;
}

/**
 * `burn_token` variant of `NativeWalletRequest`.
 */
export interface BurnTokenRequest {
  action: "burn_token";
  asset_id: string;
  units: string;
}

/**
 * `trade` variant of `NativeWalletRequest`.
 *
 * Known differences and notes vs `@parano1d/sdk`:
 * - Nullable keys: `minimum_output`, `slippage_bps`, and `valid_until` are typed
 *   as required nullable (`| null`) so callers send explicit keys matching Rust
 *   `serde_json::to_vec` output (which always emits them as `null` when unset).
 *   Empirically, Rust `serde 1.0.230` accepts omitted `Option<T>` keys and defaults
 *   them to `None` even without `#[serde(default)]`, but explicit `null` keeps
 *   serialized request objects canonical.
 * - Slippage upper bound: Rust `native.rs` requires `slippage_bps < 10_000`
 *   (maximum `9_999`), whereas `@parano1d/sdk` allows `<= 10_000`.
 * - Field order matters: `NativeOperationPlan::context` computes `plan_id` over
 *   `serde_json::to_vec(&expected_request)`, which preserves Rust struct field order.
 * - Hex casing: `native::hash` uses `hex::decode` and accepts both uppercase and
 *   lowercase 64-char hex, unlike `history::digest` and `media::digest` which require lowercase.
 */
export interface TradeRequest {
  action: "trade";
  asset_id: string;
  buy: boolean;
  gross_input: string;
  minimum_output: string | null;
  slippage_bps: number | null;
  valid_until: number | null;
}

/**
 * `create_token` variant of `NativeWalletRequest`.
 * `initial_buy_units` has `#[serde(default, skip_serializing_if = "Option::is_none")]` in Rust.
 */
export interface CreateTokenRequest {
  action: "create_token";
  whole_tokens: string;
  metadata_hash: string;
  initial_buy_units?: string;
}

/**
 * `create_collection` variant of `NativeWalletRequest`.
 */
export interface CreateCollectionRequest {
  action: "create_collection";
  maximum_items: string;
  metadata_hash: string;
}

/**
 * `mint_nft` variant of `NativeWalletRequest`.
 */
export interface MintNftRequest {
  action: "mint_nft";
  collection_id: string;
  metadata_hash: string;
}

/**
 * `mint_nfts` variant of `NativeWalletRequest`.
 */
export interface MintNftsRequest {
  action: "mint_nfts";
  collection_id: string;
  metadata_hashes: string[];
}

/**
 * `transfer_nft` variant of `NativeWalletRequest`.
 */
export interface TransferNftRequest {
  action: "transfer_nft";
  collection_id: string;
  serial: string;
  recipient: string;
}

/**
 * `burn_nft` variant of `NativeWalletRequest`.
 */
export interface BurnNftRequest {
  action: "burn_nft";
  collection_id: string;
  serial: string;
}

/**
 * `list_nft` variant of `NativeWalletRequest`.
 */
export interface ListNftRequest {
  action: "list_nft";
  collection_id: string;
  serial: string;
  ask_micronoid: string;
  expiry_height: number;
}

/**
 * `buy_nft` variant of `NativeWalletRequest`.
 */
export interface BuyNftRequest {
  action: "buy_nft";
  collection_id: string;
  serial: string;
  maximum_ask_micronoid: string;
}

/**
 * `cancel_listing` variant of `NativeWalletRequest`.
 */
export interface CancelListingRequest {
  action: "cancel_listing";
  collection_id: string;
  serial: string;
}

/**
 * Matches all 12 variants of `parano1d_authorization::native::types::NativeWalletRequest`
 * (`#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]`).
 *
 * Note: `plan_id` hashes `serde_json::to_vec(&expected_request)`, so field order
 * in each variant matches the Rust enum definition.
 */
export type NativeWalletRequest =
  | TransferTokenRequest
  | BurnTokenRequest
  | TradeRequest
  | CreateTokenRequest
  | CreateCollectionRequest
  | MintNftRequest
  | MintNftsRequest
  | TransferNftRequest
  | BurnNftRequest
  | ListNftRequest
  | BuyNftRequest
  | CancelListingRequest;

/**
 * Matches `parano1d_authorization::native::types::NativePendingQuote`.
 * Rust does not apply `deny_unknown_fields` on this struct.
 */
export interface NativePendingQuote {
  pending_policies: number;
  selected_policies: number;
  selected_markets: number;
  position: number | null;
  output: string | null;
  spent_input: string | null;
  market_fee: string | null;
  network_fee: string | null;
  confirmed_output: string | null;
}

/**
 * Matches `parano1d_authorization::native::types::NativeClientReview`.
 * Rust does not apply `deny_unknown_fields` on this struct.
 */
export interface NativeClientReview {
  parent_hash: string;
  state_root: string;
  request: NativeWalletRequest;
  fee_micronoid: string;
  fee_limit_micronoid: string | null;
  noid_debit_micronoid: string;
  noid_credit_micronoid: string;
  reserve_deposit_micronoid: string | null;
  initial_buy_cost_micronoid: string | null;
  redemption_micronoid: string | null;
  quoted_output: string | null;
  minimum_output: string | null;
  valid_until: number | null;
  asset_id: string | null;
  collection_id: string | null;
  serial: string | null;
  last_serial: string | null;
  input_count: number;
  output_count: number;
  pending_quote: NativePendingQuote | null;
}

/**
 * Matches `parano1d_authorization::native::types::NativeClientPlan`.
 * Rust does not apply `deny_unknown_fields` on this struct.
 */
export interface NativeClientPlan {
  schema_version: number;
  plan_id: string;
  intent_id: string;
  owner: string;
  candidate_height: number;
  parent_header_hex: string;
  chain_id: string;
  epoch_anchor: string;
  owner_authorization_version: number;
  intent_kind: NativeClientIntentKind;
  unsigned_intent_hex: string;
  review: NativeClientReview;
}

/**
 * Matches `parano1d_authorization::native::NativeOperationPlan`
 * (`#[serde(deny_unknown_fields)]`).
 */
export interface NativeOperationPlan {
  native_plan: NativeClientPlan;
  expected_request: NativeWalletRequest;
  expected_chain: string;
  expected_parent_hash: string;
  maximum_fee_micronoid: string;
}

/**
 * Matches `parano1d_authorization::WalletOperation` (`#[serde(untagged)]`).
 */
export type WalletOperation = Operation | NativeOperationPlan;

/**
 * Matches the JSON object returned by `nativePlanReview`.
 */
export interface NativeReview extends NativeClientReview {
  kind: "native" | "trade";
  authority: string;
  txid: string;
  candidate_height: number;
}

/**
 * Result returned by `beginPrepared`.
 */
export interface BeginPreparedResult {
  pending_id: number;
  job_bytes: Uint8Array;
}

/**
 * Result returned by `parseJob`.
 */
export interface ParsedJobResult {
  operation: WalletOperation;
  request_bytes_len: number;
  statement: OwnerStatement;
}

/**
 * Result returned by `proveOperation`.
 */
export interface ProveOperationResult {
  intent_kind: "spend" | "operation" | "trade";
  txid: string;
  authority: string;
  authorized_intent_hex: string;
  proving_ms: number;
}

/**
 * Matches `parano1d_authorization::history::Price` (`#[serde(deny_unknown_fields)]`).
 */
export interface HistoryPrice {
  noid: number;
  tokens: number;
}

/**
 * Matches `parano1d_authorization::history::Candle` (`#[serde(deny_unknown_fields)]`).
 */
export interface HistoryCandle {
  open: HistoryPrice;
  high: HistoryPrice;
  low: HistoryPrice;
  close: HistoryPrice;
  trades: number;
}

/**
 * Matches `parano1d_authorization::history::Header` (`#[serde(deny_unknown_fields)]`).
 *
 * Hex casing: `hash` and `prev_hash` must be 64 lowercase hex characters (`[0-9a-f]{64}`).
 */
export interface HistoryHeader {
  height: number;
  hash: string;
  prev_hash: string;
  timestamp: number;
}

/**
 * Matches `parano1d_authorization::history::Block` (`#[serde(deny_unknown_fields)]`).
 */
export interface HistoryBlock {
  header: HistoryHeader;
  candle: HistoryCandle | null;
}

/**
 * Matches `parano1d_authorization::history::History` (`#[serde(deny_unknown_fields)]`).
 *
 * Note: upstream `History::validate` allows `blocks: []`.
 */
export interface History {
  schema: number;
  chain: string;
  asset: string;
  through: HistoryHeader;
  blocks: HistoryBlock[];
}

/**
 * Parsed representation of `parano1d_authorization::native::header::BlockHeader`
 * (212-byte canonical wire format), returned by `parseBlockHeader`.
 */
export interface BlockHeader {
  prev_block_hash: string;
  state_root: string;
  tx_root: string;
  timestamp: number;
  height: number;
  miner_address: string;
  miner_address_hex: string;
  nonce_hex: string;
  difficulty_target: string;
  log_slots: number;
  active_slot_count: number;
  alloc_counter: number;
}

/**
 * Input shape accepted by `parano1d_authorization::native::receipt::header_from_rpc`.
 * Note field names differ from `BlockHeader` (`prev_hash`, `miner`, `nonce_hex`, `hash`).
 */
export interface RpcBlockHeader {
  prev_hash: string;
  state_root: string;
  tx_root: string;
  timestamp: number;
  height: number;
  miner: string;
  nonce_hex: string;
  difficulty_target: string;
  log_slots: number;
  active_slot_count: number;
  alloc_counter: number;
  hash: string;
}

/**
 * Input shape accepted by `parano1d_authorization::native::view::inspect_holding`.
 * Note: native asset `creation_id` values must include `NATIVE_CREATION_TAG` (`1n << 62n`)
 * for upstream provenance checks.
 */
export interface RawHoldingInput {
  opening_hex: string;
  root: string;
  kind: number;
  dependency_hex?: string | null;
  slot_index: number;
  amount_micronoid: string;
  creation_id: string;
  reserved?: boolean;
}

/**
 * Input item accepted by `parano1d_authorization::native::view::inspect_items`.
 */
export interface RawDiscoveryItemInput {
  primary: RawHoldingInput;
  related?: RawHoldingInput[];
}

/**
 * Top-level input accepted by `parano1d_authorization::native::view::inspect_items`.
 */
export interface RawDiscoveryItemsInput {
  items: RawDiscoveryItemInput[];
}

interface HoldingViewBase {
  root: string;
  sequence: string;
  unlock_height: string;
  reserved: boolean;
}

export interface TokenDefinitionView extends HoldingViewBase {
  type: "token_definition";
  asset_id: string;
  creator: string;
  supply: string;
  metadata_hash: string;
}

export interface TokenView extends HoldingViewBase {
  type: "token";
  asset_id: string;
  owner: string;
  units: string;
  created_sequence?: string;
  metadata_hash?: string;
  creator?: string;
  supply?: string;
  reserve_micronoid?: string;
  outstanding_units?: string;
}

export interface ReserveView extends HoldingViewBase {
  type: "reserve";
  asset_id: string;
  reserve_micronoid: string;
  outstanding_units: string;
}

export interface CollectionView extends HoldingViewBase {
  type: "collection";
  collection_id: string;
  creator: string;
  maximum_items: string;
  issued_items: string;
  metadata_hash: string;
}

export interface NftView extends HoldingViewBase {
  type: "nft";
  collection_id: string;
  serial: string;
  owner: string;
  metadata_hash: string;
}

export interface CurveView extends HoldingViewBase {
  type: "curve";
  asset_id: string;
  sold_units: string;
  supply: string;
  sale_units: string;
  cash_micronoid: string;
  graduation_cash_micronoid: string;
  price_numerator: string;
  price_denominator: string;
  created_sequence?: string;
  metadata_hash?: string;
  creator?: string;
  reserve_micronoid?: string;
  outstanding_units?: string;
}

export interface DexView extends HoldingViewBase {
  type: "dex";
  asset_id: string;
  base_reserve: string;
  quote_reserve: string;
  permanent_liquidity: boolean;
  price_numerator: string;
  price_denominator: string;
  created_sequence?: string;
  metadata_hash?: string;
  creator?: string;
  supply?: string;
  reserve_micronoid?: string;
  outstanding_units?: string;
}

export interface ListingView extends HoldingViewBase {
  type: "listing";
  collection_id: string;
  serial: string;
  seller: string;
  ask_micronoid: string;
  expiry_height: string;
  metadata_hash: string;
}

/**
 * Discriminated union matching `parano1d_authorization::native::view::inspect_holding`.
 *
 * Note: `sequence` clears only the coinbase bit (`creation_id & !(1 << 63)`).
 * It does not clear `NATIVE_CREATION_TAG` (`1 << 62`) if present.
 */
export type HoldingView =
  | TokenDefinitionView
  | TokenView
  | ReserveView
  | CollectionView
  | NftView
  | CurveView
  | DexView
  | ListingView;
