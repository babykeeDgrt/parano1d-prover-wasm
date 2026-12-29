// SPDX-License-Identifier: Apache-2.0

import { ProverError, type ProverErrorCode } from "./errors.js";
import type { BytesInput, SecretInput } from "./types/wallet.js";

/** Maximum valid wallet address index (`0..=99_999`). */
export const MAX_ADDRESS_INDEX = 99_999;

const MAX_U32 = 0xffff_ffff;
const MAX_U64 = 0xffff_ffff_ffff_ffffn;
const HEX_RE = /^[0-9a-fA-F]*$/;

/**
 * Validate a wallet address index (`0..=99_999`). Throws `ProverError("INVALID_INDEX", ...)`.
 */
export function validateAddressIndex(addressIndex: number): number {
  if (
    typeof addressIndex !== "number" ||
    !Number.isInteger(addressIndex) ||
    addressIndex < 0 ||
    addressIndex > MAX_ADDRESS_INDEX
  ) {
    throw new ProverError(
      "INVALID_INDEX",
      `addressIndex must be an integer between 0 and ${MAX_ADDRESS_INDEX}`,
    );
  }
  return addressIndex;
}

export function validateU32(
  value: number,
  label: string,
  code: ProverErrorCode = "INVALID_INPUT",
): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > MAX_U32) {
    throw new ProverError(code, `${label} must be an integer between 0 and ${MAX_U32}`);
  }
  return value;
}

export function toU64BigInt(value: number | bigint, label: string): bigint {
  if (typeof value === "bigint") {
    if (value < 0n || value > MAX_U64) {
      throw new ProverError("INVALID_INPUT", `${label} must be between 0 and 2^64 - 1`);
    }
    return value;
  }
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) {
    return BigInt(value);
  }
  throw new ProverError("INVALID_INPUT", `${label} must be a non-negative integer or bigint`);
}

function hexNibble(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  return -1;
}

export function decodeHexToCopy(
  hex: string,
  label: string,
  expectedLen?: number,
  lengthErrorCode: ProverErrorCode = "INVALID_INPUT",
): Uint8Array {
  if (typeof hex !== "string") {
    throw new ProverError("INVALID_HEX", `${label} must be a hexadecimal string`);
  }
  if (hex.length % 2 !== 0 || !HEX_RE.test(hex)) {
    throw new ProverError("INVALID_HEX", `${label} is not valid hexadecimal`);
  }
  const byteLen = hex.length / 2;
  if (expectedLen !== undefined && byteLen !== expectedLen) {
    throw new ProverError(
      lengthErrorCode,
      `${label} must be exactly ${expectedLen} bytes (${expectedLen * 2} hex characters)`,
    );
  }
  const out = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i++) {
    const hi = hexNibble(hex.charCodeAt(i * 2));
    const lo = hexNibble(hex.charCodeAt(i * 2 + 1));
    out[i] = (hi << 4) | lo;
  }
  return out;
}

/**
 * Copy a `Uint8Array` or decode a hex string into a fresh caller-owned temporary buffer.
 * Always zero the returned buffer in `finally` if it contains secret material.
 */
export function copyBytesInput(
  input: BytesInput | SecretInput,
  label: string,
  expectedLen?: number,
  errorCode: ProverErrorCode = "INVALID_INPUT",
): Uint8Array {
  if (typeof input === "string") {
    return decodeHexToCopy(input, label, expectedLen, errorCode);
  }
  if (input instanceof Uint8Array) {
    if (expectedLen !== undefined && input.byteLength !== expectedLen) {
      throw new ProverError(errorCode, `${label} must be exactly ${expectedLen} bytes`);
    }
    const copy = new Uint8Array(input.byteLength);
    copy.set(input);
    return copy;
  }
  throw new ProverError(errorCode, `${label} must be a Uint8Array or hexadecimal string`);
}

export function copyUint8Array(input: Uint8Array, label: string): Uint8Array {
  if (!(input instanceof Uint8Array)) {
    throw new ProverError("INVALID_INPUT", `${label} must be a Uint8Array`);
  }
  const copy = new Uint8Array(input.byteLength);
  copy.set(input);
  return copy;
}

/**
 * Zero a temporary `Uint8Array` if it has not been detached by `postMessage` transfer.
 */
export function zeroBytes(bytes: Uint8Array | null | undefined): void {
  if (bytes && bytes.byteLength > 0) {
    bytes.fill(0);
  }
}

export function withTempSecret<T>(
  input: SecretInput,
  label: string,
  errorCode: "INVALID_SECRET" | "INVALID_MASTER_SECRET",
  fn: (secretCopy: Uint8Array) => T,
): T {
  const copy = copyBytesInput(input, label, 32, errorCode);
  try {
    return fn(copy);
  } finally {
    zeroBytes(copy);
  }
}

export function withTempBytes<T>(
  input: BytesInput,
  label: string,
  expectedLen: number | undefined,
  errorCode: ProverErrorCode,
  fn: (copy: Uint8Array) => T,
): T {
  const copy = copyBytesInput(input, label, expectedLen, errorCode);
  try {
    return fn(copy);
  } finally {
    zeroBytes(copy);
  }
}

export function toJsonArg(value: unknown, label: string): string {
  if (typeof value === "string") {
    return value;
  }
  try {
    const encoded = JSON.stringify(value);
    if (encoded === undefined) {
      throw new ProverError("SERIALIZATION_ERROR", `${label} could not be serialized to JSON`);
    }
    return encoded;
  } catch (err) {
    if (err instanceof ProverError) throw err;
    throw new ProverError("SERIALIZATION_ERROR", `${label} could not be serialized to JSON`, {
      detail: err instanceof Error ? err.message : String(err),
      cause: err,
    });
  }
}

export function parseJsonResult<T>(raw: string, label: string): T {
  try {
    return JSON.parse(raw) as T;
  } catch (err) {
    throw new ProverError("SERIALIZATION_ERROR", `Failed to parse ${label} JSON from WASM`, {
      detail: err instanceof Error ? err.message : String(err),
      cause: err,
    });
  }
}

export function isUint8ArrayView(value: unknown): value is ArrayBufferView {
  return ArrayBuffer.isView(value);
}
