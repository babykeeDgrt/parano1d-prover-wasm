// SPDX-License-Identifier: Apache-2.0

import wasmInit, * as wasmExports from "../pkg/parano1d_prover_wasm.js";
import { ProverError, parseWasmError } from "./errors.js";
import type { InitInput } from "./types/client.js";

export type WasmModule = typeof wasmExports;

let initialized = false;
let initPromise: Promise<void> | null = null;

interface NodeProcessLike {
  versions?: { node?: string };
}

function isNodeEnvironment(): boolean {
  const proc = (globalThis as { process?: NodeProcessLike }).process;
  return typeof proc?.versions?.node === "string" && typeof window === "undefined";
}

async function readNodeFile(target: URL | string): Promise<Uint8Array> {
  // Variable specifier prevents bundlers from statically resolving node:fs/promises.
  const fsModule = "node:fs/promises";
  const { readFile } = (await import(/* @vite-ignore */ fsModule)) as {
    readFile(path: URL | string): Promise<Uint8Array>;
  };
  const data = await readFile(target);
  return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
}

async function resolveWasmInput(
  input?: InitInput,
): Promise<InitInput | undefined> {
  if (input === undefined) {
    if (isNodeEnvironment()) {
      const wasmUrl = new URL("../pkg/parano1d_prover_wasm_bg.wasm", import.meta.url);
      return readNodeFile(wasmUrl);
    }
    return undefined;
  }

  if (input instanceof URL) {
    if (isNodeEnvironment() && input.protocol === "file:") {
      return readNodeFile(input);
    }
    return input;
  }

  if (typeof input === "string") {
    if (isNodeEnvironment()) {
      if (input.startsWith("file://")) {
        return readNodeFile(new URL(input));
      }
      if (!/^https?:\/\//i.test(input) && !input.startsWith("data:")) {
        return readNodeFile(input);
      }
    }
    return input;
  }

  return input;
}

/**
 * Initialize the single-threaded `+simd128` WebAssembly module.
 *
 * Supports:
 * - omitted input: bundler/browser default URL or local file load in Node.js
 * - `string | URL` (including `file://` URLs and filesystem paths in Node.js)
 * - `ArrayBuffer | Uint8Array | ArrayBufferView`
 * - `WebAssembly.Module`
 * - `Response`
 *
 * Requires no `SharedArrayBuffer`, COOP, or COEP headers.
 */
export async function init(input?: InitInput): Promise<void> {
  if (initialized) {
    return;
  }
  if (!initPromise) {
    initPromise = (async () => {
      try {
        const resolved = await resolveWasmInput(input);
        if (resolved !== undefined) {
          await wasmInit({ module_or_path: resolved });
        } else {
          await wasmInit();
        }
        initialized = true;
      } catch (err) {
        initPromise = null;
        throw parseWasmError(err, "Failed to initialize WebAssembly module");
      }
    })();
  }
  return initPromise;
}

/**
 * Return `true` once `init()` has completed successfully.
 */
export function isInitialized(): boolean {
  return initialized;
}

/**
 * Return the initialized WASM bindings or throw `ProverError("NOT_INITIALIZED", ...)`.
 */
export function requireWasm(): WasmModule {
  if (!initialized) {
    throw new ProverError(
      "NOT_INITIALIZED",
      "parano1d-prover-wasm is not initialized. Call await init() first.",
    );
  }
  return wasmExports;
}
