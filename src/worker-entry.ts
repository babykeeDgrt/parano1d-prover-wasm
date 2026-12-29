// SPDX-License-Identifier: Apache-2.0

import { zeroBytes } from "./codec.js";
import * as direct from "./direct.js";
import { ProverError, serializeProverError } from "./errors.js";
import type { InitInput } from "./types/client.js";
import type { HistoryCandle, HistoryPrice } from "./types/intent.js";
import { init, isInitialized } from "./wasm.js";
import type { WorkerRequest, WorkerResponse } from "./worker-protocol.js";

const workerScope = self as unknown as DedicatedWorkerGlobalScope;

// Strict FIFO queue ensures concurrent postMessage calls never race on WASM state.
let queue: Promise<void> = Promise.resolve();

function asBytes(value: unknown, label: string): Uint8Array {
  if (value instanceof Uint8Array) {
    return value;
  }
  throw new ProverError("INVALID_INPUT", `${label} must be a Uint8Array`);
}

function asString(value: unknown, label: string): string {
  if (typeof value === "string") {
    return value;
  }
  throw new ProverError("INVALID_INPUT", `${label} must be a string`);
}

function asNumber(value: unknown, label: string): number {
  if (typeof value === "number") {
    return value;
  }
  throw new ProverError("INVALID_INPUT", `${label} must be a number`);
}

function asBigInt(value: unknown, label: string): bigint {
  if (typeof value === "bigint") {
    return value;
  }
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) {
    return BigInt(value);
  }
  throw new ProverError("INVALID_INPUT", `${label} must be a bigint or non-negative integer`);
}

function post(response: WorkerResponse, transfer: Transferable[] = []): void {
  if (transfer.length > 0) {
    workerScope.postMessage(response, transfer);
  } else {
    workerScope.postMessage(response);
  }
}

async function handleRequest(request: WorkerRequest): Promise<void> {
  const { id, method, args } = request;
  try {
    if (method === "dispose") {
      if (isInitialized()) {
        try {
          direct.clearState();
        } catch {
          // Ignore cleanup errors during shutdown.
        }
      }
      workerScope.close();
      return;
    }

    if (method === "init") {
      const initArg = args[0] as InitInput | undefined;
      args[0] = undefined;
      try {
        await init(initArg);
      } finally {
        if (initArg instanceof Uint8Array) {
          zeroBytes(initArg);
        }
      }
      post({ id, ok: true, result: undefined });
      return;
    }

    if (!isInitialized()) {
      await init();
    }

    let result: unknown;
    const transfer: Transferable[] = [];

    switch (method) {
      case "getSdkInfo":
        result = direct.getSdkInfo();
        break;
      case "getConstants":
        result = direct.getConstants();
        break;
      case "generateSecret": {
        const secret = direct.generateSecret();
        result = secret;
        transfer.push(secret.buffer);
        break;
      }
      case "validateSecret": {
        const bytes = args[0] instanceof Uint8Array ? args[0] : undefined;
        args[0] = undefined;
        try {
          result = bytes ? direct.validateSecret(bytes) : false;
        } finally {
          zeroBytes(bytes);
        }
        break;
      }
      case "deriveAddress": {
        const secret = asBytes(args[0], "secret");
        args[0] = undefined;
        try {
          result = direct.deriveAddress(secret);
        } finally {
          zeroBytes(secret);
        }
        break;
      }
      case "deriveAddressFromMaster": {
        const master = asBytes(args[0], "masterSecret");
        const index = asNumber(args[1], "addressIndex");
        args[0] = undefined;
        try {
          result = direct.deriveAddressFromMaster(master, index);
        } finally {
          zeroBytes(master);
        }
        break;
      }
      case "fieldsAddress": {
        const f0 = asBytes(args[0], "field0Le");
        const f1 = asBytes(args[1], "field1Le");
        args[0] = undefined;
        args[1] = undefined;
        try {
          result = direct.fieldsAddress(f0, f1);
        } finally {
          zeroBytes(f0);
          zeroBytes(f1);
        }
        break;
      }
      case "validateManifest":
        direct.validateManifest(asString(args[0], "manifest"));
        result = undefined;
        break;
      case "manifestCanonicalBytes": {
        const out = direct.manifestCanonicalBytes(asString(args[0], "manifest"));
        result = out;
        transfer.push(out.buffer);
        break;
      }
      case "hashMetadataManifest":
        result = direct.hashMetadataManifest(asString(args[0], "manifest"));
        break;
      case "checkedMetadataManifest":
        result = direct.checkedMetadataManifest(asString(args[0], "manifest"));
        break;
      case "hashImageBytes": {
        const bytes = asBytes(args[0], "bytes");
        args[0] = undefined;
        try {
          result = direct.hashImageBytes(bytes);
        } finally {
          zeroBytes(bytes);
        }
        break;
      }
      case "validWebsite":
        result = direct.validWebsite(asString(args[0], "url"));
        break;
      case "validateHistoryDigest":
        result = direct.validateHistoryDigest(asString(args[0], "value"));
        break;
      case "priceValue":
        result = direct.priceValue(JSON.parse(asString(args[0], "price")) as HistoryPrice);
        break;
      case "priceValid":
        result = direct.priceValid(JSON.parse(asString(args[0], "price")) as HistoryPrice);
        break;
      case "priceCmp":
        result = direct.priceCmp(
          JSON.parse(asString(args[0], "priceA")) as HistoryPrice,
          JSON.parse(asString(args[1], "priceB")) as HistoryPrice,
        );
        break;
      case "candleRecord": {
        const candleRaw = args[0];
        const candle =
          candleRaw === null || candleRaw === undefined
            ? null
            : (JSON.parse(asString(candleRaw, "candle")) as HistoryCandle);
        const price = JSON.parse(asString(args[1], "price")) as HistoryPrice;
        result = direct.candleRecord(candle, price);
        break;
      }
      case "candleValid":
        result = direct.candleValid(JSON.parse(asString(args[0], "candle")) as HistoryCandle);
        break;
      case "headerValid":
        result = direct.headerValid(
          JSON.parse(asString(args[0], "header")) as Parameters<typeof direct.headerValid>[0],
        );
        break;
      case "validateHistory":
        direct.validateHistory(
          asString(args[0], "history"),
          asString(args[1], "chain"),
          asString(args[2], "asset"),
          asBigInt(args[3], "maxHeight"),
        );
        result = undefined;
        break;
      case "parseBlockHeader":
        result = direct.parseBlockHeader(asBytes(args[0], "bytes"));
        break;
      case "hashBlockHeader":
        result = direct.hashBlockHeader(asBytes(args[0], "bytes"));
        break;
      case "blockId":
        result = direct.blockId(asBytes(args[0], "bytes"));
        break;
      case "semanticHeaderId":
        result = direct.semanticHeaderId(asBytes(args[0], "bytes"));
        break;
      case "headerFromRpc": {
        const out = direct.headerFromRpc(asString(args[0], "rpcHeader"));
        result = out;
        transfer.push(out.buffer);
        break;
      }
      case "buildReceipt": {
        const hashes = JSON.parse(asString(args[4], "hashes")) as string[];
        const out = direct.buildReceipt(
          asBytes(args[0], "headerBytes"),
          asBytes(args[1], "parentBytes"),
          asBytes(args[2], "intentBytes"),
          asNumber(args[3], "index"),
          hashes,
        );
        result = out;
        transfer.push(out.buffer);
        break;
      }
      case "inspectHolding":
        result = direct.inspectHolding(asString(args[0], "holding"));
        break;
      case "inspectItems":
        result = direct.inspectItems(asString(args[0], "items"));
        break;
      case "operationPages":
        result = direct.operationPages(asString(args[0], "operation"));
        break;
      case "operationOpening":
        result = direct.operationOpening(asString(args[0], "operation"));
        break;
      case "operationStatement":
        result = direct.operationStatement(asString(args[0], "operation"));
        break;
      case "operationReview":
        result = direct.operationReview(asString(args[0], "operation"));
        break;
      case "operationEncodeIntent": {
        const out = direct.operationEncodeIntent(
          asString(args[0], "operation"),
          asBytes(args[1], "proofBytes"),
        );
        result = out;
        transfer.push(out.buffer);
        break;
      }
      case "nativePlanStatement":
        result = direct.nativePlanStatement(asString(args[0], "plan"));
        break;
      case "nativePlanReview":
        result = direct.nativePlanReview(asString(args[0], "plan"));
        break;
      case "nativePlanEncodeIntent": {
        const out = direct.nativePlanEncodeIntent(
          asString(args[0], "plan"),
          asBytes(args[1], "proofBytes"),
        );
        result = out;
        transfer.push(out.buffer);
        break;
      }
      case "walletOperationStatement":
        result = direct.walletOperationStatement(asString(args[0], "operation"));
        break;
      case "walletOperationReview":
        result = direct.walletOperationReview(asString(args[0], "operation"));
        break;
      case "walletOperationEncodeIntent": {
        const out = direct.walletOperationEncodeIntent(
          asString(args[0], "operation"),
          asBytes(args[1], "proofBytes"),
        );
        result = out;
        transfer.push(out.buffer);
        break;
      }
      case "prepareOperation": {
        const secret = asBytes(args[0], "secret");
        const opJson = asString(args[1], "operation");
        args[0] = undefined;
        try {
          result = direct.prepareOperation(secret, opJson);
        } finally {
          zeroBytes(secret);
        }
        break;
      }
      case "prepareOperationFromMaster": {
        const master = asBytes(args[0], "masterSecret");
        const index = asNumber(args[1], "addressIndex");
        const opJson = asString(args[2], "operation");
        args[0] = undefined;
        try {
          result = direct.prepareOperationFromMaster(master, index, opJson);
        } finally {
          zeroBytes(master);
        }
        break;
      }
      case "beginPrepared": {
        const out = direct.beginPrepared(asNumber(args[0], "handleId"));
        result = out;
        transfer.push(out.job_bytes.buffer);
        break;
      }
      case "parseJob":
        result = direct.parseJob(asBytes(args[0], "jobBytes"));
        break;
      case "proveJob": {
        const out = direct.proveJob(asBytes(args[0], "jobBytes"));
        result = out;
        transfer.push(out.buffer);
        break;
      }
      case "finishPending": {
        const out = direct.finishPending(
          asNumber(args[0], "handleId"),
          asBytes(args[1], "proofBytes"),
        );
        result = out;
        transfer.push(out.buffer);
        break;
      }
      case "dropHandle":
        result = direct.dropHandle(asNumber(args[0], "handleId"));
        break;
      case "proveOperation": {
        const secret = asBytes(args[0], "secret");
        const opJson = asString(args[1], "operation");
        args[0] = undefined;
        try {
          result = direct.proveOperation(secret, opJson);
        } finally {
          zeroBytes(secret);
        }
        break;
      }
      case "proveNativeIntent": {
        const secret = asBytes(args[0], "secret");
        const planJson = asString(args[1], "operationPlan");
        args[0] = undefined;
        try {
          result = direct.proveNativeIntent(secret, planJson);
        } finally {
          zeroBytes(secret);
        }
        break;
      }
      case "proveNativeIntentFromMaster": {
        const master = asBytes(args[0], "masterSecret");
        const index = asNumber(args[1], "addressIndex");
        const planJson = asString(args[2], "operationPlan");
        args[0] = undefined;
        try {
          result = direct.proveNativeIntentFromMaster(master, index, planJson);
        } finally {
          zeroBytes(master);
        }
        break;
      }
      case "verifyIntent":
        result = direct.verifyIntent(
          asBytes(args[0], "intent"),
          asBigInt(args[1], "expectedHeight"),
        );
        break;
      case "verifyAuthorizedIntent":
        result = direct.verifyAuthorizedIntent(
          asBytes(args[0], "intent"),
          asString(args[1], "operationPlan"),
        );
        break;
      case "clearState":
        direct.clearState();
        result = undefined;
        break;
      default:
        throw new ProverError("INVALID_INPUT", `Unknown worker method: ${String(method)}`);
    }

    post({ id, ok: true, result }, transfer);
  } catch (err) {
    post({ id, ok: false, error: serializeProverError(err) });
  }
}

workerScope.addEventListener("message", (event: MessageEvent<WorkerRequest>) => {
  const data = event.data;
  if (!data || typeof data !== "object" || typeof data.id !== "number") {
    return;
  }
  queue = queue.then(() => handleRequest(data));
});
