// SPDX-License-Identifier: Apache-2.0

/**
 * Structured error codes returned by the Rust WASM core and TypeScript client.
 */
export type ProverErrorCode =
  | "INVALID_SECRET"
  | "INVALID_MASTER_SECRET"
  | "INVALID_INDEX"
  | "INVALID_HEX"
  | "INVALID_INPUT"
  | "INVALID_OPERATION"
  | "INVALID_PLAN"
  | "INVALID_MEDIA"
  | "INVALID_HISTORY"
  | "INVALID_HEADER"
  | "INVALID_RECEIPT"
  | "INVALID_VIEW"
  | "INVALID_HANDLE"
  | "INVALID_JOB"
  | "INVALID_INTENT"
  | "PLAN_MISMATCH"
  | "SIZE_LIMIT_EXCEEDED"
  | "VERIFICATION_FAILED"
  | "PROVE_FAILED"
  | "SERIALIZATION_ERROR"
  | "INTERNAL_ERROR"
  | "NOT_INITIALIZED"
  | "WORKER_DISPOSED";

const KNOWN_ERROR_CODES = new Set<ProverErrorCode>([
  "INVALID_SECRET",
  "INVALID_MASTER_SECRET",
  "INVALID_INDEX",
  "INVALID_HEX",
  "INVALID_INPUT",
  "INVALID_OPERATION",
  "INVALID_PLAN",
  "INVALID_MEDIA",
  "INVALID_HISTORY",
  "INVALID_HEADER",
  "INVALID_RECEIPT",
  "INVALID_VIEW",
  "INVALID_HANDLE",
  "INVALID_JOB",
  "INVALID_INTENT",
  "PLAN_MISMATCH",
  "SIZE_LIMIT_EXCEEDED",
  "VERIFICATION_FAILED",
  "PROVE_FAILED",
  "SERIALIZATION_ERROR",
  "INTERNAL_ERROR",
  "NOT_INITIALIZED",
  "WORKER_DISPOSED",
]);

/**
 * Serialized error payload transferred across the WASM and Web Worker boundaries.
 */
export interface SerializedProverError {
  code: ProverErrorCode;
  message: string;
  detail?: string;
}

/**
 * Typed error raised by all Parano1d WASM prover and verifier entrypoints.
 */
export class ProverError extends Error {
  readonly code: ProverErrorCode;
  readonly detail?: string;
  override readonly cause?: unknown;

  constructor(
    code: ProverErrorCode,
    message: string,
    options?: { detail?: string; cause?: unknown },
  ) {
    super(message);
    this.name = "ProverError";
    this.code = code;
    if (options?.detail !== undefined) {
      this.detail = options.detail;
    }
    if (options !== undefined && "cause" in options) {
      this.cause = options.cause;
    }
    Object.setPrototypeOf(this, new.target.prototype);
  }

  toJSON(): SerializedProverError {
    const out: SerializedProverError = {
      code: this.code,
      message: this.message,
    };
    if (this.detail !== undefined) {
      out.detail = this.detail;
    }
    return out;
  }
}

export function isProverErrorCode(value: unknown): value is ProverErrorCode {
  return typeof value === "string" && KNOWN_ERROR_CODES.has(value as ProverErrorCode);
}

function tryParseErrorJson(raw: string): SerializedProverError | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (
      typeof parsed === "object" &&
      parsed !== null &&
      "code" in parsed &&
      "message" in parsed &&
      isProverErrorCode((parsed as { code: unknown }).code) &&
      typeof (parsed as { message: unknown }).message === "string"
    ) {
      const record = parsed as { code: ProverErrorCode; message: string; detail?: unknown };
      const result: SerializedProverError = {
        code: record.code,
        message: record.message,
      };
      if (typeof record.detail === "string") {
        result.detail = record.detail;
      }
      return result;
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Convert an arbitrary thrown WASM or Worker error value into a typed `ProverError`.
 */
export function parseWasmError(err: unknown, fallbackMessage = "WASM prover error"): ProverError {
  if (err instanceof ProverError) {
    return err;
  }

  if (typeof err === "object" && err !== null && "code" in err && "message" in err) {
    const maybe = err as { code: unknown; message: unknown; detail?: unknown };
    if (isProverErrorCode(maybe.code) && typeof maybe.message === "string") {
      return new ProverError(maybe.code, maybe.message || fallbackMessage, {
        detail: typeof maybe.detail === "string" ? maybe.detail : undefined,
        cause: err,
      });
    }
  }

  if (typeof err === "string") {
    const parsed = tryParseErrorJson(err);
    if (parsed) {
      return new ProverError(parsed.code, parsed.message || fallbackMessage, {
        detail: parsed.detail,
        cause: err,
      });
    }
    return new ProverError("INTERNAL_ERROR", err || fallbackMessage, { cause: err });
  }

  if (err instanceof Error) {
    const parsed = tryParseErrorJson(err.message);
    if (parsed) {
      return new ProverError(parsed.code, parsed.message || fallbackMessage, {
        detail: parsed.detail,
        cause: err,
      });
    }
    return new ProverError("INTERNAL_ERROR", err.message || fallbackMessage, { cause: err });
  }

  return new ProverError("INTERNAL_ERROR", err === undefined || err === null ? fallbackMessage : String(err), {
    cause: err,
  });
}

/**
 * Serialize any error into a structured payload suitable for `postMessage`.
 */
export function serializeProverError(err: unknown): SerializedProverError {
  return parseWasmError(err).toJSON();
}
