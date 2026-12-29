// SPDX-License-Identifier: Apache-2.0

import {
  parseJsonResult,
  toJsonArg,
  toU64BigInt,
  validateAddressIndex,
  validateU32,
  withTempBytes,
  withTempSecret,
} from "./codec.js";
import { ProverError, parseWasmError } from "./errors.js";
import type {
  ProverConstants,
  ProveResult,
  SdkInfo,
  VerifyIntentResult,
  VerifyResult,
} from "./types/client.js";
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
} from "./types/intent.js";
import type { CheckedManifestResult, MediaManifest } from "./types/media.js";
import type {
  BytesInput,
  Operation,
  OperationOpeningResult,
  OperationPagesResult,
  OwnerStatement,
  Review,
  SecretInput,
} from "./types/wallet.js";
import { requireWasm } from "./wasm.js";

function callWasm<T>(fallbackMessage: string, fn: () => T): T {
  try {
    return fn();
  } catch (err) {
    throw parseWasmError(err, fallbackMessage);
  }
}

function assertUint8Array(value: Uint8Array, label: string): void {
  if (!(value instanceof Uint8Array)) {
    throw new ProverError("INVALID_INPUT", `${label} must be a Uint8Array`);
  }
}

/** Return pinned upstream SDK metadata and build features. */
export function getSdkInfo(): SdkInfo {
  const wasm = requireWasm();
  return parseJsonResult<SdkInfo>(
    callWasm("Failed to get SDK info", () => wasm.get_sdk_info()),
    "SdkInfo",
  );
}

/** Return all upstream protocol, wire, and validation constants. */
export function getConstants(): ProverConstants {
  const wasm = requireWasm();
  return parseJsonResult<ProverConstants>(
    callWasm("Failed to get constants", () => wasm.get_constants()),
    "ProverConstants",
  );
}

/** Generate a fresh 32-byte cryptographically random spend secret. Callers should zero it when done. */
export function generateSecret(): Uint8Array {
  const wasm = requireWasm();
  return callWasm("Failed to generate secret", () => wasm.generate_secret());
}

/** Validate that a secret input decodes to exactly 32 bytes. */
export function validateSecret(secret: SecretInput): boolean {
  const wasm = requireWasm();
  try {
    return withTempSecret(secret, "secret", "INVALID_SECRET", (copy) =>
      wasm.validate_secret(copy),
    );
  } catch {
    return false;
  }
}

/** Derive the canonical `o1...` bech32m address from a 32-byte spend secret. */
export function deriveAddress(secret: SecretInput): string {
  const wasm = requireWasm();
  return withTempSecret(secret, "secret", "INVALID_SECRET", (copy) =>
    callWasm("Failed to derive address", () => wasm.derive_address(copy)),
  );
}

/**
 * Derive the canonical `o1...` bech32m address from a 32-byte `MasterSecret`
 * and address index (`0..=99_999`). Ported from `parano1d@848209d5`
 * `noid_node/src/wallet/keystore.rs:75-93`; derived spend secrets never leave WASM.
 */
export function deriveAddressFromMaster(master: SecretInput, addressIndex = 0): string {
  const wasm = requireWasm();
  const idx = validateAddressIndex(addressIndex);
  return withTempSecret(master, "masterSecret", "INVALID_MASTER_SECRET", (copy) =>
    callWasm("Failed to derive address from master secret", () =>
      wasm.derive_address_from_master(copy, idx),
    ),
  );
}

/** Convert two 16-byte little-endian `Block128` words to an `o1...` bech32m address. */
export function fieldsAddress(field0Le: BytesInput, field1Le: BytesInput): string {
  const wasm = requireWasm();
  return withTempBytes(field0Le, "field0Le", 16, "INVALID_INPUT", (f0) =>
    withTempBytes(field1Le, "field1Le", 16, "INVALID_INPUT", (f1) =>
      callWasm("Failed to convert field pair to address", () => wasm.fields_address(f0, f1)),
    ),
  );
}

/** Validate an asset metadata `Manifest` (metadata only, not PNG bytes). */
export function validateManifest(manifest: MediaManifest | string): void {
  const wasm = requireWasm();
  const json = toJsonArg(manifest, "manifest");
  callWasm("Invalid manifest", () => wasm.validate_manifest(json));
}

/** Return canonical JSON bytes (with trailing `\n`) for a valid `Manifest`. */
export function manifestCanonicalBytes(manifest: MediaManifest | string): Uint8Array {
  const wasm = requireWasm();
  const json = toJsonArg(manifest, "manifest");
  return callWasm("Failed to encode canonical manifest", () =>
    wasm.manifest_canonical_bytes(json),
  );
}

/** Validate and hash a `Manifest` using BLAKE3 domain `"Parano1d/native-metadata/v1\0"`. */
export function hashMetadataManifest(manifest: MediaManifest | string): string {
  const wasm = requireWasm();
  const json = toJsonArg(manifest, "manifest");
  return callWasm("Failed to hash metadata manifest", () =>
    wasm.hash_metadata_manifest(json),
  );
}

/** Validate a `Manifest` and return `{ metadata_hash, manifest_hex, manifest }`. */
export function checkedMetadataManifest(
  manifest: MediaManifest | string,
): CheckedManifestResult {
  const wasm = requireWasm();
  const json = toJsonArg(manifest, "manifest");
  return parseJsonResult<CheckedManifestResult>(
    callWasm("Failed to validate metadata manifest", () =>
      wasm.checked_metadata_manifest(json),
    ),
    "CheckedManifestResult",
  );
}

/** Hash raw image bytes using BLAKE3 domain `"Parano1d/native-image/v1\0"`. */
export function hashImageBytes(bytes: Uint8Array): string {
  const wasm = requireWasm();
  assertUint8Array(bytes, "bytes");
  return callWasm("Failed to hash image bytes", () => wasm.hash_image_bytes(bytes));
}

/** Validate an HTTPS project website URL matching upstream `media::valid_website`. */
export function validWebsite(value: string): boolean {
  const wasm = requireWasm();
  return callWasm("Failed to validate website", () => wasm.valid_website(value));
}

/** Validate a 64-character lowercase hexadecimal history digest. */
export function validateHistoryDigest(value: string): boolean {
  const wasm = requireWasm();
  return callWasm("Failed to validate history digest", () =>
    wasm.validate_history_digest(value),
  );
}

/** Compute the floating-point ratio `price.noid / price.tokens`. */
export function priceValue(price: HistoryPrice): number {
  const wasm = requireWasm();
  const json = toJsonArg(price, "price");
  return callWasm("Failed to compute price value", () => wasm.price_value(json));
}

/** Check whether a `HistoryPrice` has positive `noid` and `tokens`. */
export function priceValid(price: HistoryPrice): boolean {
  const wasm = requireWasm();
  const json = toJsonArg(price, "price");
  return callWasm("Failed to validate price", () => wasm.price_valid(json));
}

/** Compare two `HistoryPrice` values (`-1`, `0`, or `1`). */
export function priceCmp(a: HistoryPrice, b: HistoryPrice): -1 | 0 | 1 {
  const wasm = requireWasm();
  const aJson = toJsonArg(a, "priceA");
  const bJson = toJsonArg(b, "priceB");
  return callWasm("Failed to compare prices", () => wasm.price_cmp(aJson, bJson)) as -1 | 0 | 1;
}

/** Record a trade `HistoryPrice` into an optional `HistoryCandle`. */
export function candleRecord(
  candle: HistoryCandle | null | undefined,
  price: HistoryPrice,
): HistoryCandle {
  const wasm = requireWasm();
  const candleJson =
    candle === null || candle === undefined ? null : toJsonArg(candle, "candle");
  const priceJson = toJsonArg(price, "price");
  return parseJsonResult<HistoryCandle>(
    callWasm("Failed to record candle price", () => wasm.candle_record(candleJson, priceJson)),
    "HistoryCandle",
  );
}

/** Check whether a `HistoryCandle` satisfies upstream bounds and ordering invariants. */
export function candleValid(candle: HistoryCandle): boolean {
  const wasm = requireWasm();
  const json = toJsonArg(candle, "candle");
  return callWasm("Failed to validate candle", () => wasm.candle_valid(json));
}

/** Check whether a `HistoryHeader` has valid lowercase 64-hex digests. */
export function headerValid(header: HistoryHeader): boolean {
  const wasm = requireWasm();
  const json = toJsonArg(header, "header");
  return callWasm("Failed to validate history header", () => wasm.header_valid(json));
}

/** Validate a price `History` document against `chain`, `asset`, and `maxHeight`. */
export function validateHistory(
  history: History | string,
  chain: string,
  asset: string,
  maxHeight: number | bigint,
): void {
  const wasm = requireWasm();
  const json = toJsonArg(history, "history");
  const height = toU64BigInt(maxHeight, "maxHeight");
  callWasm("Invalid history", () => wasm.validate_history(json, chain, asset, height));
}

/** Parse a 212-byte canonical `BlockHeader`. */
export function parseBlockHeader(bytes: Uint8Array): BlockHeader {
  const wasm = requireWasm();
  assertUint8Array(bytes, "bytes");
  return parseJsonResult<BlockHeader>(
    callWasm("Failed to parse block header", () => wasm.parse_block_header(bytes)),
    "BlockHeader",
  );
}

/** Hash a 212-byte canonical `BlockHeader` using `TAG_BLOCKHDR`. */
export function hashBlockHeader(bytes: Uint8Array): string {
  const wasm = requireWasm();
  assertUint8Array(bytes, "bytes");
  return callWasm("Failed to hash block header", () => wasm.hash_block_header(bytes));
}

/** Compute the consensus semantic `block_id` for a 212-byte canonical `BlockHeader`. */
export function blockId(bytes: Uint8Array): string {
  const wasm = requireWasm();
  assertUint8Array(bytes, "bytes");
  return callWasm("Failed to compute block ID", () => wasm.block_id(bytes));
}

/** Compute the nonce-free `semantic_header_id` for a 212-byte canonical `BlockHeader`. */
export function semanticHeaderId(bytes: Uint8Array): string {
  const wasm = requireWasm();
  assertUint8Array(bytes, "bytes");
  return callWasm("Failed to compute semantic header ID", () => wasm.semantic_header_id(bytes));
}

/** Convert an RPC block header JSON object to canonical 212-byte wire format. */
export function headerFromRpc(rpcHeader: RpcBlockHeader | string): Uint8Array {
  const wasm = requireWasm();
  const json = toJsonArg(rpcHeader, "rpcHeader");
  return callWasm("Failed to convert RPC header", () => wasm.header_from_rpc(json));
}

/** Build a serialized inclusion receipt matching `native::receipt::build`. */
export function buildReceipt(
  headerBytes: Uint8Array,
  parentBytes: Uint8Array,
  intentBytes: Uint8Array,
  index: number,
  hashes: string[],
): Uint8Array {
  const wasm = requireWasm();
  assertUint8Array(headerBytes, "headerBytes");
  assertUint8Array(parentBytes, "parentBytes");
  assertUint8Array(intentBytes, "intentBytes");
  const idx = validateU32(index, "index", "INVALID_RECEIPT");
  const hashesJson = toJsonArg(hashes, "hashes");
  return callWasm("Failed to build receipt", () =>
    wasm.build_receipt(headerBytes, parentBytes, intentBytes, idx, hashesJson),
  );
}

/** Validate and decode a single raw holding opening into a typed `HoldingView`. */
export function inspectHolding(holding: RawHoldingInput | string): HoldingView {
  const wasm = requireWasm();
  const json = toJsonArg(holding, "holding");
  return parseJsonResult<HoldingView>(
    callWasm("Failed to inspect holding", () => wasm.inspect_holding(json)),
    "HoldingView",
  );
}

/** Validate and decode discovery items into typed `HoldingView` entries. */
export function inspectItems(items: RawDiscoveryItemsInput | string): HoldingView[] {
  const wasm = requireWasm();
  const json = toJsonArg(items, "items");
  return parseJsonResult<HoldingView[]>(
    callWasm("Failed to inspect discovery items", () => wasm.inspect_items(json)),
    "HoldingView[]",
  );
}

/** Decode transaction pages from an `Operation`. */
export function operationPages(operation: Operation | string): OperationPagesResult {
  const wasm = requireWasm();
  const json = toJsonArg(operation, "operation");
  return parseJsonResult<OperationPagesResult>(
    callWasm("Failed to parse operation pages", () => wasm.operation_pages(json)),
    "OperationPagesResult",
  );
}

/** Decode the optional contract opening from an `Operation`. */
export function operationOpening(operation: Operation | string): OperationOpeningResult {
  const wasm = requireWasm();
  const json = toJsonArg(operation, "operation");
  return parseJsonResult<OperationOpeningResult>(
    callWasm("Failed to parse operation opening", () => wasm.operation_opening(json)),
    "OperationOpeningResult",
  );
}

/** Compute the owner authorization statement for an `Operation`. */
export function operationStatement(operation: Operation | string): OwnerStatement {
  const wasm = requireWasm();
  const json = toJsonArg(operation, "operation");
  return parseJsonResult<OwnerStatement>(
    callWasm("Failed to compute operation statement", () => wasm.operation_statement(json)),
    "OwnerStatement",
  );
}

/** Produce a validated review summary for an `Operation`. */
export function operationReview(operation: Operation | string): Review {
  const wasm = requireWasm();
  const json = toJsonArg(operation, "operation");
  return parseJsonResult<Review>(
    callWasm("Failed to review operation", () => wasm.operation_review(json)),
    "Review",
  );
}

/** Encode an authorized wire intent from an `Operation` and proof bundle bytes. */
export function operationEncodeIntent(
  operation: Operation | string,
  proofBytes: Uint8Array,
): Uint8Array {
  const wasm = requireWasm();
  assertUint8Array(proofBytes, "proofBytes");
  const json = toJsonArg(operation, "operation");
  return callWasm("Failed to encode operation intent", () =>
    wasm.operation_encode_intent(json, proofBytes),
  );
}

/** Compute the owner authorization statement for a `NativeOperationPlan`. */
export function nativePlanStatement(plan: NativeOperationPlan | string): OwnerStatement {
  const wasm = requireWasm();
  const json = toJsonArg(plan, "plan");
  return parseJsonResult<OwnerStatement>(
    callWasm("Failed to compute native plan statement", () => wasm.native_plan_statement(json)),
    "OwnerStatement",
  );
}

/** Produce a validated review summary for a `NativeOperationPlan`. */
export function nativePlanReview(plan: NativeOperationPlan | string): NativeReview {
  const wasm = requireWasm();
  const json = toJsonArg(plan, "plan");
  return parseJsonResult<NativeReview>(
    callWasm("Failed to review native plan", () => wasm.native_plan_review(json)),
    "NativeReview",
  );
}

/** Encode an authorized wire intent from a `NativeOperationPlan` and proof bundle bytes. */
export function nativePlanEncodeIntent(
  plan: NativeOperationPlan | string,
  proofBytes: Uint8Array,
): Uint8Array {
  const wasm = requireWasm();
  assertUint8Array(proofBytes, "proofBytes");
  const json = toJsonArg(plan, "plan");
  return callWasm("Failed to encode native plan intent", () =>
    wasm.native_plan_encode_intent(json, proofBytes),
  );
}

/** Compute the owner authorization statement for any `WalletOperation`. */
export function walletOperationStatement(operation: WalletOperation | string): OwnerStatement {
  const wasm = requireWasm();
  const json = toJsonArg(operation, "operation");
  return parseJsonResult<OwnerStatement>(
    callWasm("Failed to compute wallet operation statement", () =>
      wasm.wallet_operation_statement(json),
    ),
    "OwnerStatement",
  );
}

/** Produce a validated review summary for any `WalletOperation`. */
export function walletOperationReview(
  operation: WalletOperation | string,
): Review | NativeReview {
  const wasm = requireWasm();
  const json = toJsonArg(operation, "operation");
  return parseJsonResult<Review | NativeReview>(
    callWasm("Failed to review wallet operation", () => wasm.wallet_operation_review(json)),
    "WalletReview",
  );
}

/** Encode an authorized wire intent from any `WalletOperation` and proof bundle bytes. */
export function walletOperationEncodeIntent(
  operation: WalletOperation | string,
  proofBytes: Uint8Array,
): Uint8Array {
  const wasm = requireWasm();
  assertUint8Array(proofBytes, "proofBytes");
  const json = toJsonArg(operation, "operation");
  return callWasm("Failed to encode wallet operation intent", () =>
    wasm.wallet_operation_encode_intent(json, proofBytes),
  );
}

/** Stage 1: prepare a `WalletOperation` with a spend secret and return an opaque handle ID. */
export function prepareOperation(
  secret: SecretInput,
  operation: WalletOperation | string,
): number {
  const wasm = requireWasm();
  const json = toJsonArg(operation, "operation");
  return withTempSecret(secret, "secret", "INVALID_SECRET", (copy) =>
    callWasm("Failed to prepare operation", () => wasm.prepare_operation(copy, json)),
  );
}

/** Stage 1 (master variant): prepare a `WalletOperation` using a `MasterSecret` and address index. */
export function prepareOperationFromMaster(
  master: SecretInput,
  addressIndex: number,
  operation: WalletOperation | string,
): number {
  const wasm = requireWasm();
  const idx = validateAddressIndex(addressIndex);
  const json = toJsonArg(operation, "operation");
  return withTempSecret(master, "masterSecret", "INVALID_MASTER_SECRET", (copy) =>
    callWasm("Failed to prepare operation from master secret", () =>
      wasm.prepare_operation_from_master(copy, idx, json),
    ),
  );
}

/** Stage 2: consume a `Prepared` handle and return `{ pending_id, job_bytes }`. */
export function beginPrepared(handleId: number): BeginPreparedResult {
  const wasm = requireWasm();
  const id = validateU32(handleId, "handleId", "INVALID_HANDLE");
  return callWasm("Failed to begin prepared operation", () => wasm.begin_prepared(id));
}

/** Validate and inspect an `N1DWEB34` proving job buffer without executing the prover. */
export function parseJob(jobBytes: Uint8Array): ParsedJobResult {
  const wasm = requireWasm();
  assertUint8Array(jobBytes, "jobBytes");
  return parseJsonResult<ParsedJobResult>(
    callWasm("Failed to parse job", () => wasm.parse_job(jobBytes)),
    "ParsedJobResult",
  );
}

/** Stage 3: execute the prover on an `N1DWEB34` job buffer and return proof response bytes. */
export function proveJob(jobBytes: Uint8Array): Uint8Array {
  const wasm = requireWasm();
  assertUint8Array(jobBytes, "jobBytes");
  return callWasm("Failed to prove job", () => wasm.prove_job(jobBytes));
}

/** Stage 4: consume a `Pending` handle and finalize the authorized wire intent bytes. */
export function finishPending(handleId: number, proofBytes: Uint8Array): Uint8Array {
  const wasm = requireWasm();
  const id = validateU32(handleId, "handleId", "INVALID_HANDLE");
  assertUint8Array(proofBytes, "proofBytes");
  return callWasm("Failed to finish pending operation", () =>
    wasm.finish_pending(id, proofBytes),
  );
}

/** Drop an opaque `Prepared` or `Pending` handle, immediately zeroizing its retained state. */
export function dropHandle(handleId: number): boolean {
  const wasm = requireWasm();
  const id = validateU32(handleId, "handleId", "INVALID_HANDLE");
  return callWasm("Failed to drop handle", () => wasm.drop_handle(id));
}

/** Clear and zeroize all retained `Prepared` and `Pending` handles inside WASM. */
export function clearState(): void {
  const wasm = requireWasm();
  callWasm("Failed to clear WASM state", () => wasm.clear_state());
}

/** Prove any `WalletOperation` (`Spend` or `Native`) locally from a spend secret. */
export function proveOperation(
  secret: SecretInput,
  operation: WalletOperation | string,
): ProveOperationResult {
  const wasm = requireWasm();
  const json = toJsonArg(operation, "operation");
  return withTempSecret(secret, "secret", "INVALID_SECRET", (copy) =>
    parseJsonResult<ProveOperationResult>(
      callWasm("Failed to prove operation", () => wasm.prove_operation(copy, json)),
      "ProveOperationResult",
    ),
  );
}

/** Prove a `NativeOperationPlan` locally from a spend secret. */
export function proveNativeIntent(
  secret: SecretInput,
  operationPlan: NativeOperationPlan | string,
): ProveResult {
  const wasm = requireWasm();
  const json = toJsonArg(operationPlan, "operationPlan");
  return withTempSecret(secret, "secret", "INVALID_SECRET", (copy) =>
    parseJsonResult<ProveResult>(
      callWasm("Failed to prove native intent", () => wasm.prove_native_intent(copy, json)),
      "ProveResult",
    ),
  );
}

/**
 * Prove a `NativeOperationPlan` locally from a `MasterSecret` and address index.
 * The derived spend secret stays strictly inside WASM and is zeroized on drop.
 */
export function proveNativeIntentFromMaster(
  master: SecretInput,
  addressIndex: number,
  operationPlan: NativeOperationPlan | string,
): ProveResult {
  const wasm = requireWasm();
  const idx = validateAddressIndex(addressIndex);
  const json = toJsonArg(operationPlan, "operationPlan");
  return withTempSecret(master, "masterSecret", "INVALID_MASTER_SECRET", (copy) =>
    parseJsonResult<ProveResult>(
      callWasm("Failed to prove native intent from master secret", () =>
        wasm.prove_native_intent_from_master(copy, idx, json),
      ),
      "ProveResult",
    ),
  );
}

/**
 * Verify a `NOIDV2TX` (`ObjectIntent`) or `0xA3` (`PagedSpendIntent`) wire intent.
 * Rejects `NOIDNT21` and `NOIDTO21` with `error_code: "INVALID_INTENT"`.
 */
export function verifyIntent(
  intent: BytesInput,
  expectedHeight: number | bigint,
): VerifyIntentResult {
  const wasm = requireWasm();
  const height = toU64BigInt(expectedHeight, "expectedHeight");
  return withTempBytes(intent, "intent", undefined, "INVALID_INTENT", (copy) =>
    parseJsonResult<VerifyIntentResult>(
      callWasm("Failed to verify intent", () => wasm.verify_intent(copy, height)),
      "VerifyIntentResult",
    ),
  );
}

/**
 * Verify an authorized `NOIDNT21` or `NOIDTO21` intent against its `NativeOperationPlan`.
 * Rejects `NOIDV2TX`, `0xA3`, and mismatched magic with `error_code: "INVALID_INTENT"`.
 */
export function verifyAuthorizedIntent(
  intent: BytesInput,
  operationPlan: NativeOperationPlan | string,
): VerifyResult {
  const wasm = requireWasm();
  const json = toJsonArg(operationPlan, "operationPlan");
  return withTempBytes(intent, "intent", undefined, "INVALID_INTENT", (copy) =>
    parseJsonResult<VerifyResult>(
      callWasm("Failed to verify authorized intent", () =>
        wasm.verify_authorized_intent(copy, json),
      ),
      "VerifyResult",
    ),
  );
}
