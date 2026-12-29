// SPDX-License-Identifier: Apache-2.0

import {
  copyBytesInput,
  copyUint8Array,
  toJsonArg,
  toU64BigInt,
  validateAddressIndex,
  validateU32,
  zeroBytes,
} from "./codec.js";
import { ProverError, parseWasmError } from "./errors.js";
import type {
  InitInput,
  ProverClient,
  ProverConstants,
  ProveResult,
  SdkInfo,
  VerifyIntentResult,
  VerifyResult,
  WorkerClientOptions,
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
import type {
  WorkerInitPayload,
  WorkerMethod,
  WorkerRequest,
  WorkerResponse,
} from "./worker-protocol.js";

function disposedError(): ProverError {
  return new ProverError("WORKER_DISPOSED", "Prover worker client has been disposed");
}

function workerEventMessage(event: Event): string {
  const errEvent = event as ErrorEvent;
  if (typeof errEvent.message === "string" && errEvent.message.length > 0) {
    return errEvent.message;
  }
  if (errEvent.error instanceof Error && errEvent.error.message.length > 0) {
    return errEvent.error.message;
  }
  return "WASM prover worker failed";
}

async function prepareInitPayload(
  input?: InitInput,
): Promise<{ payload: WorkerInitPayload; transfer: Transferable[]; temp?: Uint8Array }> {
  if (input === undefined) {
    return { payload: undefined, transfer: [] };
  }
  if (typeof input === "string") {
    return { payload: input, transfer: [] };
  }
  if (input instanceof URL) {
    return { payload: input.href, transfer: [] };
  }
  if (typeof WebAssembly !== "undefined" && input instanceof WebAssembly.Module) {
    return { payload: input, transfer: [] };
  }
  if (typeof Response === "function" && input instanceof Response) {
    const buf = await input.arrayBuffer();
    const copy = new Uint8Array(buf);
    return { payload: copy, transfer: [copy.buffer], temp: copy };
  }
  if (input instanceof ArrayBuffer) {
    const copy = new Uint8Array(input.byteLength);
    copy.set(new Uint8Array(input));
    return { payload: copy, transfer: [copy.buffer], temp: copy };
  }
  if (ArrayBuffer.isView(input)) {
    const view = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    const copy = new Uint8Array(view.byteLength);
    copy.set(view);
    return { payload: copy, transfer: [copy.buffer], temp: copy };
  }
  throw new ProverError("INVALID_INPUT", "Unsupported wasmInput value for worker initialization");
}

class WorkerProverClient implements ProverClient {
  private worker: Worker | null;
  private nextId = 1;
  private disposed = false;
  private pending = new Map<
    number,
    { resolve: (value: unknown) => void; reject: (reason: unknown) => void }
  >();
  private readonly initPromise: Promise<void>;

  constructor(options: WorkerClientOptions) {
    // Keep `new URL(...)` inline inside `new Worker(...)` so Vite and other bundlers
    // detect and bundle the module worker entrypoint and its relative imports.
    this.worker = options.workerUrl
      ? new Worker(options.workerUrl, { type: "module" })
      : new Worker(new URL("./worker-entry.js", import.meta.url), { type: "module" });

    this.worker.addEventListener("message", (event: MessageEvent<WorkerResponse>) => {
      const data = event.data;
      if (!data || typeof data !== "object" || typeof data.id !== "number") {
        return;
      }
      const entry = this.pending.get(data.id);
      if (!entry) {
        return;
      }
      this.pending.delete(data.id);
      if (data.ok) {
        entry.resolve(data.result);
      } else {
        entry.reject(parseWasmError(data.error, "WASM worker error"));
      }
    });

    this.worker.addEventListener("messageerror", () => {
      this.failAll(
        new ProverError("INTERNAL_ERROR", "WASM prover worker failed to deserialize message"),
      );
    });

    this.worker.addEventListener("error", (event) => {
      this.failAll(new ProverError("INTERNAL_ERROR", workerEventMessage(event)));
    });

    this.initPromise = this.initialize(options.wasmInput);
    // Avoid unhandled rejection if the caller never invokes a method before dispose().
    this.initPromise.catch(() => undefined);
  }

  private async initialize(wasmInput?: InitInput): Promise<void> {
    if (this.disposed) {
      throw disposedError();
    }
    const { payload, transfer, temp } = await prepareInitPayload(wasmInput);
    try {
      await this.post<void>("init", [payload], transfer);
    } finally {
      zeroBytes(temp);
    }
  }

  private failAll(err: ProverError): void {
    for (const entry of this.pending.values()) {
      entry.reject(err);
    }
    this.pending.clear();
  }

  private post<T>(
    method: WorkerMethod,
    args: unknown[] = [],
    transfer: Transferable[] = [],
  ): Promise<T> {
    if (this.disposed || !this.worker) {
      return Promise.reject(disposedError());
    }
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, {
        resolve: (value) => resolve(value as T),
        reject,
      });
      const request: WorkerRequest = { id, method, args };
      try {
        if (transfer.length > 0) {
          this.worker!.postMessage(request, transfer);
        } else {
          this.worker!.postMessage(request);
        }
      } catch (err) {
        this.pending.delete(id);
        reject(parseWasmError(err, "Failed to post message to prover worker"));
      }
    });
  }

  private async call<T>(
    method: WorkerMethod,
    args: unknown[] = [],
    transfer: Transferable[] = [],
  ): Promise<T> {
    if (this.disposed) {
      throw disposedError();
    }
    await this.initPromise;
    return this.post<T>(method, args, transfer);
  }

  private async callWithSecret<T>(
    method: WorkerMethod,
    secret: SecretInput,
    label: string,
    errorCode: "INVALID_SECRET" | "INVALID_MASTER_SECRET",
    buildArgs: (secretCopy: Uint8Array) => unknown[],
    extraCopies: Uint8Array[] = [],
  ): Promise<T> {
    if (this.disposed) {
      throw disposedError();
    }
    let secretCopy: Uint8Array | undefined;
    try {
      await this.initPromise;
      if (this.disposed) {
        throw disposedError();
      }
      secretCopy = copyBytesInput(secret, label, 32, errorCode);
      const transfer: Transferable[] = [secretCopy.buffer, ...extraCopies.map((b) => b.buffer)];
      return await this.post<T>(method, buildArgs(secretCopy), transfer);
    } finally {
      zeroBytes(secretCopy);
      for (const extra of extraCopies) {
        zeroBytes(extra);
      }
    }
  }

  private async callWithBytes<T>(
    method: WorkerMethod,
    input: BytesInput,
    label: string,
    expectedLen: number | undefined,
    errorCode: "INVALID_INPUT" | "INVALID_INTENT",
    buildArgs: (copy: Uint8Array) => unknown[],
  ): Promise<T> {
    if (this.disposed) {
      throw disposedError();
    }
    let copy: Uint8Array | undefined;
    try {
      await this.initPromise;
      if (this.disposed) {
        throw disposedError();
      }
      copy = copyBytesInput(input, label, expectedLen, errorCode);
      return await this.post<T>(method, buildArgs(copy), [copy.buffer]);
    } finally {
      zeroBytes(copy);
    }
  }

  async getSdkInfo(): Promise<SdkInfo> {
    return this.call<SdkInfo>("getSdkInfo");
  }

  async getConstants(): Promise<ProverConstants> {
    return this.call<ProverConstants>("getConstants");
  }

  async generateSecret(): Promise<Uint8Array> {
    return this.call<Uint8Array>("generateSecret");
  }

  async validateSecret(secret: SecretInput): Promise<boolean> {
    if (this.disposed) {
      throw disposedError();
    }
    await this.initPromise;
    if (this.disposed) {
      throw disposedError();
    }
    let copy: Uint8Array | undefined;
    try {
      copy = copyBytesInput(secret, "secret", 32, "INVALID_SECRET");
      return await this.post<boolean>("validateSecret", [copy], [copy.buffer]);
    } catch (err) {
      if (err instanceof ProverError && err.code === "WORKER_DISPOSED") {
        throw err;
      }
      return false;
    } finally {
      zeroBytes(copy);
    }
  }

  async deriveAddress(secret: SecretInput): Promise<string> {
    return this.callWithSecret<string>(
      "deriveAddress",
      secret,
      "secret",
      "INVALID_SECRET",
      (copy) => [copy],
    );
  }

  async deriveAddressFromMaster(master: SecretInput, addressIndex = 0): Promise<string> {
    const idx = validateAddressIndex(addressIndex);
    return this.callWithSecret<string>(
      "deriveAddressFromMaster",
      master,
      "masterSecret",
      "INVALID_MASTER_SECRET",
      (copy) => [copy, idx],
    );
  }

  async fieldsAddress(field0Le: BytesInput, field1Le: BytesInput): Promise<string> {
    if (this.disposed) {
      throw disposedError();
    }
    let f0: Uint8Array | undefined;
    let f1: Uint8Array | undefined;
    try {
      await this.initPromise;
      if (this.disposed) {
        throw disposedError();
      }
      f0 = copyBytesInput(field0Le, "field0Le", 16, "INVALID_INPUT");
      f1 = copyBytesInput(field1Le, "field1Le", 16, "INVALID_INPUT");
      return await this.post<string>("fieldsAddress", [f0, f1], [f0.buffer, f1.buffer]);
    } finally {
      zeroBytes(f0);
      zeroBytes(f1);
    }
  }

  async validateManifest(manifest: MediaManifest | string): Promise<void> {
    const json = toJsonArg(manifest, "manifest");
    await this.call<void>("validateManifest", [json]);
  }

  async manifestCanonicalBytes(manifest: MediaManifest | string): Promise<Uint8Array> {
    const json = toJsonArg(manifest, "manifest");
    return this.call<Uint8Array>("manifestCanonicalBytes", [json]);
  }

  async hashMetadataManifest(manifest: MediaManifest | string): Promise<string> {
    const json = toJsonArg(manifest, "manifest");
    return this.call<string>("hashMetadataManifest", [json]);
  }

  async checkedMetadataManifest(
    manifest: MediaManifest | string,
  ): Promise<CheckedManifestResult> {
    const json = toJsonArg(manifest, "manifest");
    return this.call<CheckedManifestResult>("checkedMetadataManifest", [json]);
  }

  async hashImageBytes(bytes: Uint8Array): Promise<string> {
    if (this.disposed) {
      throw disposedError();
    }
    let copy: Uint8Array | undefined;
    try {
      await this.initPromise;
      if (this.disposed) {
        throw disposedError();
      }
      copy = copyUint8Array(bytes, "bytes");
      return await this.post<string>("hashImageBytes", [copy], [copy.buffer]);
    } finally {
      zeroBytes(copy);
    }
  }

  async validWebsite(url: string): Promise<boolean> {
    return this.call<boolean>("validWebsite", [url]);
  }

  async validateHistoryDigest(value: string): Promise<boolean> {
    return this.call<boolean>("validateHistoryDigest", [value]);
  }

  async priceValue(price: HistoryPrice): Promise<number> {
    return this.call<number>("priceValue", [toJsonArg(price, "price")]);
  }

  async priceValid(price: HistoryPrice): Promise<boolean> {
    return this.call<boolean>("priceValid", [toJsonArg(price, "price")]);
  }

  async priceCmp(a: HistoryPrice, b: HistoryPrice): Promise<-1 | 0 | 1> {
    return this.call<-1 | 0 | 1>("priceCmp", [
      toJsonArg(a, "priceA"),
      toJsonArg(b, "priceB"),
    ]);
  }

  async candleRecord(
    candle: HistoryCandle | null | undefined,
    price: HistoryPrice,
  ): Promise<HistoryCandle> {
    const candleJson =
      candle === null || candle === undefined ? null : toJsonArg(candle, "candle");
    return this.call<HistoryCandle>("candleRecord", [candleJson, toJsonArg(price, "price")]);
  }

  async candleValid(candle: HistoryCandle): Promise<boolean> {
    return this.call<boolean>("candleValid", [toJsonArg(candle, "candle")]);
  }

  async headerValid(header: HistoryHeader): Promise<boolean> {
    return this.call<boolean>("headerValid", [toJsonArg(header, "header")]);
  }

  async validateHistory(
    history: History | string,
    chain: string,
    asset: string,
    maxHeight: number | bigint,
  ): Promise<void> {
    const json = toJsonArg(history, "history");
    const height = toU64BigInt(maxHeight, "maxHeight");
    await this.call<void>("validateHistory", [json, chain, asset, height]);
  }

  async parseBlockHeader(bytes: Uint8Array): Promise<BlockHeader> {
    return this.callWithBytes<BlockHeader>(
      "parseBlockHeader",
      bytes,
      "bytes",
      undefined,
      "INVALID_INPUT",
      (copy) => [copy],
    );
  }

  async hashBlockHeader(bytes: Uint8Array): Promise<string> {
    return this.callWithBytes<string>(
      "hashBlockHeader",
      bytes,
      "bytes",
      undefined,
      "INVALID_INPUT",
      (copy) => [copy],
    );
  }

  async blockId(bytes: Uint8Array): Promise<string> {
    return this.callWithBytes<string>(
      "blockId",
      bytes,
      "bytes",
      undefined,
      "INVALID_INPUT",
      (copy) => [copy],
    );
  }

  async semanticHeaderId(bytes: Uint8Array): Promise<string> {
    return this.callWithBytes<string>(
      "semanticHeaderId",
      bytes,
      "bytes",
      undefined,
      "INVALID_INPUT",
      (copy) => [copy],
    );
  }

  async headerFromRpc(rpcHeader: RpcBlockHeader | string): Promise<Uint8Array> {
    return this.call<Uint8Array>("headerFromRpc", [toJsonArg(rpcHeader, "rpcHeader")]);
  }

  async buildReceipt(
    headerBytes: Uint8Array,
    parentBytes: Uint8Array,
    intentBytes: Uint8Array,
    index: number,
    hashes: string[],
  ): Promise<Uint8Array> {
    if (this.disposed) {
      throw disposedError();
    }
    const idx = validateU32(index, "index", "INVALID_RECEIPT");
    const hashesJson = toJsonArg(hashes, "hashes");
    let hdrCopy: Uint8Array | undefined;
    let parentCopy: Uint8Array | undefined;
    let intentCopy: Uint8Array | undefined;
    try {
      await this.initPromise;
      if (this.disposed) {
        throw disposedError();
      }
      hdrCopy = copyUint8Array(headerBytes, "headerBytes");
      parentCopy = copyUint8Array(parentBytes, "parentBytes");
      intentCopy = copyUint8Array(intentBytes, "intentBytes");
      return await this.post<Uint8Array>(
        "buildReceipt",
        [hdrCopy, parentCopy, intentCopy, idx, hashesJson],
        [hdrCopy.buffer, parentCopy.buffer, intentCopy.buffer],
      );
    } finally {
      zeroBytes(hdrCopy);
      zeroBytes(parentCopy);
      zeroBytes(intentCopy);
    }
  }

  async inspectHolding(holding: RawHoldingInput | string): Promise<HoldingView> {
    return this.call<HoldingView>("inspectHolding", [toJsonArg(holding, "holding")]);
  }

  async inspectItems(items: RawDiscoveryItemsInput | string): Promise<HoldingView[]> {
    return this.call<HoldingView[]>("inspectItems", [toJsonArg(items, "items")]);
  }

  async operationPages(operation: Operation | string): Promise<OperationPagesResult> {
    return this.call<OperationPagesResult>("operationPages", [
      toJsonArg(operation, "operation"),
    ]);
  }

  async operationOpening(operation: Operation | string): Promise<OperationOpeningResult> {
    return this.call<OperationOpeningResult>("operationOpening", [
      toJsonArg(operation, "operation"),
    ]);
  }

  async operationStatement(operation: Operation | string): Promise<OwnerStatement> {
    return this.call<OwnerStatement>("operationStatement", [
      toJsonArg(operation, "operation"),
    ]);
  }

  async operationReview(operation: Operation | string): Promise<Review> {
    return this.call<Review>("operationReview", [toJsonArg(operation, "operation")]);
  }

  async operationEncodeIntent(
    operation: Operation | string,
    proofBytes: Uint8Array,
  ): Promise<Uint8Array> {
    const json = toJsonArg(operation, "operation");
    return this.callWithBytes<Uint8Array>(
      "operationEncodeIntent",
      proofBytes,
      "proofBytes",
      undefined,
      "INVALID_INPUT",
      (copy) => [json, copy],
    );
  }

  async nativePlanStatement(plan: NativeOperationPlan | string): Promise<OwnerStatement> {
    return this.call<OwnerStatement>("nativePlanStatement", [toJsonArg(plan, "plan")]);
  }

  async nativePlanReview(plan: NativeOperationPlan | string): Promise<NativeReview> {
    return this.call<NativeReview>("nativePlanReview", [toJsonArg(plan, "plan")]);
  }

  async nativePlanEncodeIntent(
    plan: NativeOperationPlan | string,
    proofBytes: Uint8Array,
  ): Promise<Uint8Array> {
    const json = toJsonArg(plan, "plan");
    return this.callWithBytes<Uint8Array>(
      "nativePlanEncodeIntent",
      proofBytes,
      "proofBytes",
      undefined,
      "INVALID_INPUT",
      (copy) => [json, copy],
    );
  }

  async walletOperationStatement(
    operation: WalletOperation | string,
  ): Promise<OwnerStatement> {
    return this.call<OwnerStatement>("walletOperationStatement", [
      toJsonArg(operation, "operation"),
    ]);
  }

  async walletOperationReview(
    operation: WalletOperation | string,
  ): Promise<Review | NativeReview> {
    return this.call<Review | NativeReview>("walletOperationReview", [
      toJsonArg(operation, "operation"),
    ]);
  }

  async walletOperationEncodeIntent(
    operation: WalletOperation | string,
    proofBytes: Uint8Array,
  ): Promise<Uint8Array> {
    const json = toJsonArg(operation, "operation");
    return this.callWithBytes<Uint8Array>(
      "walletOperationEncodeIntent",
      proofBytes,
      "proofBytes",
      undefined,
      "INVALID_INPUT",
      (copy) => [json, copy],
    );
  }

  async prepareOperation(
    secret: SecretInput,
    operation: WalletOperation | string,
  ): Promise<number> {
    const json = toJsonArg(operation, "operation");
    return this.callWithSecret<number>(
      "prepareOperation",
      secret,
      "secret",
      "INVALID_SECRET",
      (copy) => [copy, json],
    );
  }

  async prepareOperationFromMaster(
    master: SecretInput,
    addressIndex: number,
    operation: WalletOperation | string,
  ): Promise<number> {
    const idx = validateAddressIndex(addressIndex);
    const json = toJsonArg(operation, "operation");
    return this.callWithSecret<number>(
      "prepareOperationFromMaster",
      master,
      "masterSecret",
      "INVALID_MASTER_SECRET",
      (copy) => [copy, idx, json],
    );
  }

  async beginPrepared(handleId: number): Promise<BeginPreparedResult> {
    const id = validateU32(handleId, "handleId", "INVALID_HANDLE");
    return this.call<BeginPreparedResult>("beginPrepared", [id]);
  }

  async parseJob(jobBytes: Uint8Array): Promise<ParsedJobResult> {
    return this.callWithBytes<ParsedJobResult>(
      "parseJob",
      jobBytes,
      "jobBytes",
      undefined,
      "INVALID_INPUT",
      (copy) => [copy],
    );
  }

  async proveJob(jobBytes: Uint8Array): Promise<Uint8Array> {
    return this.callWithBytes<Uint8Array>(
      "proveJob",
      jobBytes,
      "jobBytes",
      undefined,
      "INVALID_INPUT",
      (copy) => [copy],
    );
  }

  async finishPending(handleId: number, proofBytes: Uint8Array): Promise<Uint8Array> {
    const id = validateU32(handleId, "handleId", "INVALID_HANDLE");
    return this.callWithBytes<Uint8Array>(
      "finishPending",
      proofBytes,
      "proofBytes",
      undefined,
      "INVALID_INPUT",
      (copy) => [id, copy],
    );
  }

  async dropHandle(handleId: number): Promise<boolean> {
    const id = validateU32(handleId, "handleId", "INVALID_HANDLE");
    return this.call<boolean>("dropHandle", [id]);
  }

  async proveOperation(
    secret: SecretInput,
    operation: WalletOperation | string,
  ): Promise<ProveOperationResult> {
    const json = toJsonArg(operation, "operation");
    return this.callWithSecret<ProveOperationResult>(
      "proveOperation",
      secret,
      "secret",
      "INVALID_SECRET",
      (copy) => [copy, json],
    );
  }

  async proveNativeIntent(
    secret: SecretInput,
    operationPlan: NativeOperationPlan | string,
  ): Promise<ProveResult> {
    const json = toJsonArg(operationPlan, "operationPlan");
    return this.callWithSecret<ProveResult>(
      "proveNativeIntent",
      secret,
      "secret",
      "INVALID_SECRET",
      (copy) => [copy, json],
    );
  }

  async proveNativeIntentFromMaster(
    master: SecretInput,
    addressIndex: number,
    operationPlan: NativeOperationPlan | string,
  ): Promise<ProveResult> {
    const idx = validateAddressIndex(addressIndex);
    const json = toJsonArg(operationPlan, "operationPlan");
    return this.callWithSecret<ProveResult>(
      "proveNativeIntentFromMaster",
      master,
      "masterSecret",
      "INVALID_MASTER_SECRET",
      (copy) => [copy, idx, json],
    );
  }

  async verifyIntent(
    intent: BytesInput,
    expectedHeight: number | bigint,
  ): Promise<VerifyIntentResult> {
    const height = toU64BigInt(expectedHeight, "expectedHeight");
    return this.callWithBytes<VerifyIntentResult>(
      "verifyIntent",
      intent,
      "intent",
      undefined,
      "INVALID_INTENT",
      (copy) => [copy, height],
    );
  }

  async verifyAuthorizedIntent(
    intent: BytesInput,
    operationPlan: NativeOperationPlan | string,
  ): Promise<VerifyResult> {
    const json = toJsonArg(operationPlan, "operationPlan");
    return this.callWithBytes<VerifyResult>(
      "verifyAuthorizedIntent",
      intent,
      "intent",
      undefined,
      "INVALID_INTENT",
      (copy) => [copy, json],
    );
  }

  async clearState(): Promise<void> {
    await this.call<void>("clearState");
  }

  dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    this.failAll(disposedError());
    if (this.worker) {
      try {
        this.worker.postMessage({ id: 0, method: "dispose", args: [] } satisfies WorkerRequest);
      } catch {
        // Ignore postMessage failures during shutdown.
      }
      this.worker.terminate();
      this.worker = null;
    }
  }
}

/**
 * Create an ES module Web Worker client for Parano1d v2.1 proving and verification.
 * All worker calls are serialized in FIFO order and require no COOP/COEP headers.
 */
export function createWorkerClient(options: WorkerClientOptions = {}): ProverClient {
  return new WorkerProverClient(options);
}
