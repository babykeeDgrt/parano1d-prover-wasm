// SPDX-License-Identifier: Apache-2.0

import type { ProverErrorCode } from "../errors.js";
import type {
  BeginPreparedResult,
  BlockHeader,
  History,
  HistoryCandle,
  HistoryHeader,
  HistoryPrice,
  HoldingView,
  NativeOperationPlan,
  NativeReview,
  ParsedJobResult,
  ProveOperationResult,
  RawDiscoveryItemsInput,
  RawHoldingInput,
  RpcBlockHeader,
  WalletOperation,
} from "./intent.js";
import type { CheckedManifestResult, MediaManifest } from "./media.js";
import type {
  BytesInput,
  Operation,
  OperationOpeningResult,
  OperationPagesResult,
  OwnerStatement,
  Review,
  SecretInput,
} from "./wallet.js";

/**
 * Input accepted by `init()` to load the WebAssembly module.
 */
export type InitInput =
  | URL
  | string
  | Response
  | ArrayBuffer
  | Uint8Array
  | ArrayBufferView
  | WebAssembly.Module;

/**
 * Options for `createWorkerClient()`.
 */
export interface WorkerClientOptions {
  /** Optional custom `.wasm` binary input forwarded to `init()` inside the worker. */
  wasmInput?: InitInput;
  /** Optional custom ES module Web Worker URL. Defaults to `./worker-entry.js`. */
  workerUrl?: URL | string;
}

/**
 * Build and compatibility metadata returned by `getSdkInfo()`.
 */
export interface SdkInfo {
  crate_version: string;
  upstream_repo: string;
  upstream_commit: string;
  protocol_version: string;
  owner_authorization_version: number;
  max_address_index: number;
  master_derivation_source: string;
  simd128: boolean;
  threads: number;
}

/**
 * Protocol and authorization limits exported by `getConstants()`.
 */
export interface ProverConstants {
  max_operation_bytes: number;
  max_job_bytes: number;
  history_max_blocks: number;
  history_max_response_bytes: number;
  max_image_bytes: number;
  max_manifest_bytes: number;
  oracle_bytes: number;
  max_request_bytes: number;
  tx_body_wire_size: number;
  max_paged_spend_pages: number;
  max_paged_spend_inputs: number;
  max_tx_authorization_bytes: number;
  max_paged_spend_intent_bytes: number;
  opening_bytes: number;
  max_native_opening_bytes: number;
  block_header_wire_size: number;
  intent_magic: string;
  native_intent_magic: string;
  trade_owner_intent_magic: string;
  object_version: number;
  token_decimals: number;
  token_units: number;
  nft_fee_credit: number;
  market_request_fee_credit: number;
  launch_min_whole_tokens: number;
  max_address_index: number;
  protocol_version: string;
  owner_authorization_version: number;
  upstream_commit: string;
  master_derivation_source: string;
}

/**
 * Result returned by `proveNativeIntent` and `proveNativeIntentFromMaster`.
 */
export interface ProveResult {
  intent_id: string;
  plan_id: string;
  owner: string;
  intent_kind: "operation" | "trade";
  authorized_intent_hex: string;
  authorization_bytes_len: number;
  owner_authorization_version: number;
  proving_ms: number;
}

/**
 * Result returned by `verifyAuthorizedIntent` (`NOIDNT21` and `NOIDTO21`).
 */
export interface VerifyResult {
  valid: boolean;
  intent_id: string;
  owner: string;
  intent_kind: "operation" | "trade";
  error: string | null;
  error_code: ProverErrorCode | null;
}

/**
 * Result returned by `verifyIntent` (`NOIDV2TX` and `0xA3` `PagedSpendIntent`).
 */
export interface VerifyIntentResult {
  valid: boolean;
  txid: string | null;
  error: string | null;
  error_code: ProverErrorCode | null;
}

/**
 * Async client interface implemented by the ES module Web Worker bridge.
 * Derived spend secrets from `MasterSecret` stay strictly inside WASM and are never returned.
 */
export interface ProverClient {
  getSdkInfo(): Promise<SdkInfo>;
  getConstants(): Promise<ProverConstants>;
  generateSecret(): Promise<Uint8Array>;
  validateSecret(secret: SecretInput): Promise<boolean>;
  deriveAddress(secret: SecretInput): Promise<string>;
  deriveAddressFromMaster(master: SecretInput, addressIndex?: number): Promise<string>;
  fieldsAddress(field0Le: BytesInput, field1Le: BytesInput): Promise<string>;
  validateManifest(manifest: MediaManifest | string): Promise<void>;
  manifestCanonicalBytes(manifest: MediaManifest | string): Promise<Uint8Array>;
  hashMetadataManifest(manifest: MediaManifest | string): Promise<string>;
  checkedMetadataManifest(manifest: MediaManifest | string): Promise<CheckedManifestResult>;
  hashImageBytes(bytes: Uint8Array): Promise<string>;
  validWebsite(url: string): Promise<boolean>;
  validateHistoryDigest(value: string): Promise<boolean>;
  priceValue(price: HistoryPrice): Promise<number>;
  priceValid(price: HistoryPrice): Promise<boolean>;
  priceCmp(a: HistoryPrice, b: HistoryPrice): Promise<-1 | 0 | 1>;
  candleRecord(candle: HistoryCandle | null | undefined, price: HistoryPrice): Promise<HistoryCandle>;
  candleValid(candle: HistoryCandle): Promise<boolean>;
  headerValid(header: HistoryHeader): Promise<boolean>;
  validateHistory(
    history: History | string,
    chain: string,
    asset: string,
    maxHeight: number | bigint,
  ): Promise<void>;
  parseBlockHeader(bytes: Uint8Array): Promise<BlockHeader>;
  hashBlockHeader(bytes: Uint8Array): Promise<string>;
  blockId(bytes: Uint8Array): Promise<string>;
  semanticHeaderId(bytes: Uint8Array): Promise<string>;
  headerFromRpc(rpcHeader: RpcBlockHeader | string): Promise<Uint8Array>;
  buildReceipt(
    headerBytes: Uint8Array,
    parentBytes: Uint8Array,
    intentBytes: Uint8Array,
    index: number,
    hashes: string[],
  ): Promise<Uint8Array>;
  inspectHolding(holding: RawHoldingInput | string): Promise<HoldingView>;
  inspectItems(items: RawDiscoveryItemsInput | string): Promise<HoldingView[]>;
  operationPages(operation: Operation | string): Promise<OperationPagesResult>;
  operationOpening(operation: Operation | string): Promise<OperationOpeningResult>;
  operationStatement(operation: Operation | string): Promise<OwnerStatement>;
  operationReview(operation: Operation | string): Promise<Review>;
  operationEncodeIntent(operation: Operation | string, proofBytes: Uint8Array): Promise<Uint8Array>;
  nativePlanStatement(plan: NativeOperationPlan | string): Promise<OwnerStatement>;
  nativePlanReview(plan: NativeOperationPlan | string): Promise<NativeReview>;
  nativePlanEncodeIntent(
    plan: NativeOperationPlan | string,
    proofBytes: Uint8Array,
  ): Promise<Uint8Array>;
  walletOperationStatement(operation: WalletOperation | string): Promise<OwnerStatement>;
  walletOperationReview(operation: WalletOperation | string): Promise<Review | NativeReview>;
  walletOperationEncodeIntent(
    operation: WalletOperation | string,
    proofBytes: Uint8Array,
  ): Promise<Uint8Array>;
  prepareOperation(secret: SecretInput, operation: WalletOperation | string): Promise<number>;
  prepareOperationFromMaster(
    master: SecretInput,
    addressIndex: number,
    operation: WalletOperation | string,
  ): Promise<number>;
  beginPrepared(handleId: number): Promise<BeginPreparedResult>;
  parseJob(jobBytes: Uint8Array): Promise<ParsedJobResult>;
  proveJob(jobBytes: Uint8Array): Promise<Uint8Array>;
  finishPending(handleId: number, proofBytes: Uint8Array): Promise<Uint8Array>;
  dropHandle(handleId: number): Promise<boolean>;
  proveOperation(
    secret: SecretInput,
    operation: WalletOperation | string,
  ): Promise<ProveOperationResult>;
  proveNativeIntent(
    secret: SecretInput,
    operationPlan: NativeOperationPlan | string,
  ): Promise<ProveResult>;
  proveNativeIntentFromMaster(
    master: SecretInput,
    addressIndex: number,
    operationPlan: NativeOperationPlan | string,
  ): Promise<ProveResult>;
  verifyIntent(
    intent: BytesInput,
    expectedHeight: number | bigint,
  ): Promise<VerifyIntentResult>;
  verifyAuthorizedIntent(
    intent: BytesInput,
    operationPlan: NativeOperationPlan | string,
  ): Promise<VerifyResult>;
  clearState(): Promise<void>;
  dispose(): void;
}
