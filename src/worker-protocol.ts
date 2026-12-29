// SPDX-License-Identifier: Apache-2.0

import type { SerializedProverError } from "./errors.js";

export type WorkerInitPayload =
  | undefined
  | string
  | ArrayBuffer
  | Uint8Array
  | WebAssembly.Module;

export type WorkerMethod =
  | "init"
  | "getSdkInfo"
  | "getConstants"
  | "generateSecret"
  | "validateSecret"
  | "deriveAddress"
  | "deriveAddressFromMaster"
  | "fieldsAddress"
  | "validateManifest"
  | "manifestCanonicalBytes"
  | "hashMetadataManifest"
  | "checkedMetadataManifest"
  | "hashImageBytes"
  | "validWebsite"
  | "validateHistoryDigest"
  | "priceValue"
  | "priceValid"
  | "priceCmp"
  | "candleRecord"
  | "candleValid"
  | "headerValid"
  | "validateHistory"
  | "parseBlockHeader"
  | "hashBlockHeader"
  | "blockId"
  | "semanticHeaderId"
  | "headerFromRpc"
  | "buildReceipt"
  | "inspectHolding"
  | "inspectItems"
  | "operationPages"
  | "operationOpening"
  | "operationStatement"
  | "operationReview"
  | "operationEncodeIntent"
  | "nativePlanStatement"
  | "nativePlanReview"
  | "nativePlanEncodeIntent"
  | "walletOperationStatement"
  | "walletOperationReview"
  | "walletOperationEncodeIntent"
  | "prepareOperation"
  | "prepareOperationFromMaster"
  | "beginPrepared"
  | "parseJob"
  | "proveJob"
  | "finishPending"
  | "dropHandle"
  | "proveOperation"
  | "proveNativeIntent"
  | "proveNativeIntentFromMaster"
  | "verifyIntent"
  | "verifyAuthorizedIntent"
  | "clearState"
  | "dispose";

export interface WorkerRequest {
  id: number;
  method: WorkerMethod;
  args: unknown[];
}

export interface WorkerSuccessResponse {
  id: number;
  ok: true;
  result: unknown;
}

export interface WorkerErrorResponse {
  id: number;
  ok: false;
  error: SerializedProverError;
}

export type WorkerResponse = WorkerSuccessResponse | WorkerErrorResponse;
