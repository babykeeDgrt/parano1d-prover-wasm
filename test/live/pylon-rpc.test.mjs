// SPDX-License-Identifier: Apache-2.0
// Opt-in live read-only RPC schema & local proving compatibility test.
//
// Requires:
//   PYLON_RPC_URL   - HTTPS (or loopback HTTP) JSON-RPC endpoint URL
//   PYLON_API_KEY   - Bearer API key for the endpoint
//
// Optional (for read-only prepare + local WASM prove/verify only; NEVER broadcasts):
//   PARANOID_TEST_ADDRESS       - Disposable o1... address for slot/holding/prepare checks
//   PARANOID_TEST_SECRET        - Disposable 32-byte hex SpendSecret matching PARANOID_TEST_ADDRESS
//   PARANOID_TEST_MASTER_SECRET - Disposable 32-byte hex MasterSecret (uses PARANOID_TEST_ADDRESS_INDEX, default 0)
//   PARANOID_TEST_ADDRESS_INDEX - Address derivation index for PARANOID_TEST_MASTER_SECRET (default 0)
//
// Safety guarantees:
//   - Skips cleanly via node:test when PYLON_RPC_URL or PYLON_API_KEY is unset.
//   - Never logs endpoint URLs, API keys, secrets, or Authorization headers.
//   - Never calls paranoid_submitTxIntent or spends any funds.

import assert from "node:assert/strict";
import { after, before, test } from "node:test";

const RPC_URL = process.env.PYLON_RPC_URL?.trim() ?? "";
const API_KEY = process.env.PYLON_API_KEY?.trim() ?? "";
const TEST_ADDRESS_ENV = process.env.PARANOID_TEST_ADDRESS?.trim() ?? "";
const TEST_SECRET_ENV = process.env.PARANOID_TEST_SECRET?.trim() ?? "";
const TEST_MASTER_ENV = process.env.PARANOID_TEST_MASTER_SECRET?.trim() ?? "";
const TEST_ADDRESS_INDEX = Number.parseInt(process.env.PARANOID_TEST_ADDRESS_INDEX?.trim() || "0", 10);

const SKIP_REASON =
  !RPC_URL || !API_KEY
    ? "Skipping live RPC test: set PYLON_RPC_URL and PYLON_API_KEY to opt in"
    : false;

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
const MIN_SAFE_BIGINT = BigInt(Number.MIN_SAFE_INTEGER);
const MAX_U64 = 18_446_744_073_709_551_615n;
const HEX_64_RE = /^[0-9a-f]{64}$/;
const HEX_64_ANY_RE = /^[0-9a-fA-F]{64}$/;
const ADDRESS_RE = /^o1[a-z0-9]+$/;

const U64_FIELD_KEYS = new Set([
  "value",
  "creation_id",
  "fee_micronoid",
  "fee_rate",
  "net_new_slots",
  "active_slot_count",
  "admitted_height",
  "amount_micronoid",
  "amount",
  "balance_micronoid",
  "base_fee_micronoid",
  "byte_fee_micronoid",
  "slot_fee_micronoid",
  "total_fee_micronoid",
  "minimum_fee_micronoid",
  "maximum_fee_micronoid",
  "fee_limit_micronoid",
  "noid_debit_micronoid",
  "noid_credit_micronoid",
  "reserve_deposit_micronoid",
  "initial_buy_cost_micronoid",
  "redemption_micronoid",
  "maximum_items",
]);

const U64_CONTAINER_KEYS = new Set(["breakdown"]);

function rewriteJsonLosslessly(text) {
  const len = text.length;
  let i = 0;
  let out = "";
  let lastCopied = 0;
  const stack = [];
  const top = () => stack[stack.length - 1];

  while (i < len) {
    const ch = text.charCodeAt(i);
    if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
      i++;
      continue;
    }
    if (ch === 0x7b) {
      const parent = top();
      const preserveChildren =
        parent?.type === "object" &&
        parent.key !== null &&
        U64_CONTAINER_KEYS.has(parent.key);
      stack.push({ type: "object", expectKey: true, key: null, preserveChildren });
      i++;
      continue;
    }
    if (ch === 0x7d || ch === 0x5d) {
      stack.pop();
      const parent = top();
      if (parent?.type === "object") parent.key = null;
      i++;
      continue;
    }
    if (ch === 0x5b) {
      stack.push({ type: "array", expectKey: false, key: null, preserveChildren: false });
      i++;
      continue;
    }
    if (ch === 0x3a) {
      const frame = top();
      if (frame?.type === "object") frame.expectKey = false;
      i++;
      continue;
    }
    if (ch === 0x2c) {
      const frame = top();
      if (frame?.type === "object") {
        frame.expectKey = true;
        frame.key = null;
      }
      i++;
      continue;
    }
    if (ch === 0x22) {
      const start = i;
      i++;
      while (i < len) {
        const sc = text.charCodeAt(i);
        if (sc === 0x5c) {
          i += 2;
          continue;
        }
        if (sc === 0x22) {
          i++;
          break;
        }
        i++;
      }
      const frame = top();
      if (frame?.type === "object" && frame.expectKey) {
        frame.key = JSON.parse(text.slice(start, i));
      } else if (frame?.type === "object") {
        frame.key = null;
      }
      continue;
    }
    if (ch === 0x2d || (ch >= 0x30 && ch <= 0x39)) {
      const start = i;
      if (ch === 0x2d) i++;
      while (i < len && text.charCodeAt(i) >= 0x30 && text.charCodeAt(i) <= 0x39) i++;
      if (i < len && text.charCodeAt(i) === 0x2e) {
        i++;
        while (i < len && text.charCodeAt(i) >= 0x30 && text.charCodeAt(i) <= 0x39) i++;
      }
      if (i < len && (text.charCodeAt(i) === 0x65 || text.charCodeAt(i) === 0x45)) {
        i++;
        if (i < len && (text.charCodeAt(i) === 0x2b || text.charCodeAt(i) === 0x2d)) i++;
        while (i < len && text.charCodeAt(i) >= 0x30 && text.charCodeAt(i) <= 0x39) i++;
      }
      const raw = text.slice(start, i);
      const frame = top();
      const key = frame?.type === "object" ? frame.key : null;
      if (/^-?\d+$/.test(raw)) {
        const n = BigInt(raw);
        const shouldQuote =
          frame?.preserveChildren === true ||
          (key !== null && U64_FIELD_KEYS.has(key)) ||
          n > MAX_SAFE_BIGINT ||
          n < MIN_SAFE_BIGINT;
        if (shouldQuote) {
          out += text.slice(lastCopied, start);
          out += `"${raw}"`;
          lastCopied = i;
        }
      }
      if (frame?.type === "object") frame.key = null;
      continue;
    }
    while (i < len) {
      const lc = text.charCodeAt(i);
      if (lc >= 0x61 && lc <= 0x7a) i++;
      else break;
    }
    const frame = top();
    if (frame?.type === "object") frame.key = null;
  }

  return lastCopied === 0 ? text : out + text.slice(lastCopied);
}

function assertU64String(value, label) {
  assert.equal(typeof value, "string", `${label} must be an exact decimal string`);
  assert.match(value, /^\d+$/, `${label} must contain unsigned decimal digits`);
  const parsed = BigInt(value);
  assert.ok(parsed >= 0n && parsed <= MAX_U64, `${label} must fit in u64`);
  return parsed;
}

function assertSafeNonNegInt(value, label) {
  assert.equal(typeof value, "number", `${label} must be a JS safe integer`);
  assert.ok(Number.isSafeInteger(value) && value >= 0, `${label} must be >= 0 safe integer`);
  return value;
}

function assertEndpointUrlSafe(rawUrl) {
  const parsed = new URL(rawUrl);
  assert.equal(parsed.username, "", "PYLON_RPC_URL must not embed credentials");
  assert.equal(parsed.password, "", "PYLON_RPC_URL must not embed credentials");
  const isLoopback =
    parsed.hostname === "127.0.0.1" ||
    parsed.hostname === "localhost" ||
    parsed.hostname === "::1" ||
    parsed.hostname === "[::1]";
  assert.ok(
    parsed.protocol === "https:" || (parsed.protocol === "http:" && isLoopback),
    "PYLON_RPC_URL must use https: (or http: on loopback only)",
  );
}

let nextRpcId = 1;

async function rpcCall(method, params = []) {
  if (method === "paranoid_submitTxIntent") {
    throw new Error("Refusing to call paranoid_submitTxIntent from read-only live test");
  }
  const id = String(nextRpcId++);
  const res = await fetch(RPC_URL, {
    method: "POST",
    credentials: "omit",
    redirect: "error",
    signal: AbortSignal.timeout(30_000),
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${API_KEY}`,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });

  const bodyText = await res.text();
  assert.ok(res.ok, `${method} returned HTTP ${res.status}`);

  const parsed = JSON.parse(rewriteJsonLosslessly(bodyText));
  assert.equal(parsed.jsonrpc, "2.0", `${method} missing jsonrpc 2.0`);
  assert.equal(String(parsed.id), id, `${method} mismatched JSON-RPC id`);
  assert.ok(!("error" in parsed) || parsed.error == null, `${method} returned RPC error code ${parsed.error?.code}: ${parsed.error?.message}`);
  assert.ok("result" in parsed, `${method} missing result field`);
  return parsed.result;
}

function decodeHexSecret32(hexValue) {
  const cleaned = hexValue.trim().replace(/^0[xX]/, "");
  assert.match(cleaned, HEX_64_ANY_RE, "PARANOID_TEST_SECRET must be 64 hex chars");
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number.parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function validateNativeClientPlanShape(plan, expectedOwner, expectedRequest) {
  assert.equal(typeof plan, "object");
  assert.ok(plan !== null && !Array.isArray(plan));
  assert.equal(plan.schema_version, 1);
  assert.equal(plan.owner_authorization_version, 4);
  assert.equal(plan.owner, expectedOwner);
  assertSafeNonNegInt(plan.candidate_height, "plan.candidate_height");
  assert.match(plan.plan_id, HEX_64_RE);
  assert.match(plan.intent_id, HEX_64_RE);
  assert.match(plan.chain_id, HEX_64_RE);
  assert.match(plan.epoch_anchor, HEX_64_RE);
  assert.match(plan.parent_header_hex, /^[0-9a-f]{424}$/);
  assert.equal(plan.intent_kind, expectedRequest.action === "trade" ? "trade" : "operation");
  const magic = plan.intent_kind === "trade" ? "4e4f4944544f3231" : "4e4f49444e543231";
  assert.match(plan.unsigned_intent_hex, /^(?:[0-9a-f]{2})+$/);
  assert.ok(plan.unsigned_intent_hex.startsWith(magic));

  const review = plan.review;
  assert.equal(typeof review, "object");
  assert.ok(review !== null && !Array.isArray(review));
  assert.match(review.parent_hash, HEX_64_RE);
  assert.match(review.state_root, HEX_64_RE);
  assertU64String(review.fee_micronoid, "review.fee_micronoid");
  assertU64String(review.noid_debit_micronoid, "review.noid_debit_micronoid");
  assertU64String(review.noid_credit_micronoid, "review.noid_credit_micronoid");
  for (const field of [
    "fee_limit_micronoid",
    "reserve_deposit_micronoid",
    "initial_buy_cost_micronoid",
    "redemption_micronoid",
    "quoted_output",
    "minimum_output",
    "serial",
    "last_serial",
  ]) {
    if (review[field] !== null && review[field] !== undefined) {
      assertU64String(review[field], `review.${field}`);
    }
  }
  if (review.valid_until !== null && review.valid_until !== undefined) {
    assertSafeNonNegInt(review.valid_until, "review.valid_until");
  }
  assertSafeNonNegInt(review.input_count, "review.input_count");
  assertSafeNonNegInt(review.output_count, "review.output_count");
}

let prover = null;
let testOwner = "";
let testSlots = [];

before(async () => {
  if (SKIP_REASON) return;
  assertEndpointUrlSafe(RPC_URL);
  const mod = await import("../../dist/index.js");
  await mod.init();
  prover = mod;

  if (TEST_MASTER_ENV) {
    assert.ok(Number.isSafeInteger(TEST_ADDRESS_INDEX) && TEST_ADDRESS_INDEX >= 0, "PARANOID_TEST_ADDRESS_INDEX must be a non-negative integer");
    const master = decodeHexSecret32(TEST_MASTER_ENV);
    try {
      const derived = await prover.deriveAddressFromMaster(master, TEST_ADDRESS_INDEX);
      if (TEST_ADDRESS_ENV) {
        assert.equal(derived, TEST_ADDRESS_ENV, "PARANOID_TEST_ADDRESS does not match PARANOID_TEST_MASTER_SECRET");
      }
      testOwner = derived;
    } finally {
      master.fill(0);
    }
  } else if (TEST_SECRET_ENV) {
    const secret = decodeHexSecret32(TEST_SECRET_ENV);
    try {
      const derived = await prover.deriveAddress(secret);
      if (TEST_ADDRESS_ENV) {
        assert.equal(derived, TEST_ADDRESS_ENV, "PARANOID_TEST_ADDRESS does not match PARANOID_TEST_SECRET");
      }
      testOwner = derived;
    } finally {
      secret.fill(0);
    }
  } else if (TEST_ADDRESS_ENV) {
    assert.match(TEST_ADDRESS_ENV, ADDRESS_RE, "PARANOID_TEST_ADDRESS must be an o1... address");
    testOwner = TEST_ADDRESS_ENV;
  } else {
    const ephemeral = await prover.generateSecret();
    try {
      testOwner = await prover.deriveAddress(ephemeral);
    } finally {
      if (ephemeral instanceof Uint8Array) ephemeral.fill(0);
    }
  }
});

after(() => {
  if (prover) {
    prover.clearState();
    prover = null;
  }
});

test("live: paranoid_getChainInfo returns expected schema", { skip: SKIP_REASON }, async () => {
  const info = await rpcCall("paranoid_getChainInfo", []);
  assert.equal(typeof info, "object");
  assert.ok(info !== null && !Array.isArray(info));
  const height = info.height ?? info.tip_height ?? info.block_height;
  assert.ok(height !== undefined, "chain info must include a height field");
  if (typeof height === "number") {
    assertSafeNonNegInt(height, "chainInfo.height");
  } else {
    assertU64String(String(height), "chainInfo.height");
  }
  const tipHash = info.best_hash ?? info.best_block_hash ?? info.tip_hash;
  assert.ok(tipHash !== undefined, "chain info must include a tip hash field");
  assert.match(tipHash, HEX_64_ANY_RE, "chainInfo tip hash must be 32-byte hex");
  if (info.chain_id !== undefined) {
    assert.match(info.chain_id, HEX_64_ANY_RE, "chainInfo.chain_id must be 32-byte hex");
  }
});

test("live: paranoid_getSlotsByOwner returns lossless u64 slot entries", { skip: SKIP_REASON }, async () => {
  const raw = await rpcCall("paranoid_getSlotsByOwner", [testOwner]);
  const slots = Array.isArray(raw)
    ? raw
    : raw && typeof raw === "object" && Array.isArray(raw.slots)
      ? raw.slots
      : null;
  assert.ok(Array.isArray(slots), "getSlotsByOwner must return an array or { slots: [] }");
  for (const [idx, slot] of slots.entries()) {
    assert.equal(typeof slot, "object", `slot[${idx}] must be an object`);
    assert.ok(slot !== null);
    assertU64String(slot.value, `slot[${idx}].value`);
    if (slot.creation_id !== undefined && slot.creation_id !== null) {
      assertU64String(slot.creation_id, `slot[${idx}].creation_id`);
    }
    if (slot.slot_index !== undefined && slot.slot_index !== null) {
      assertSafeNonNegInt(slot.slot_index, `slot[${idx}].slot_index`);
    }
    if (slot.unlock_height !== undefined && slot.unlock_height !== null) {
      assertSafeNonNegInt(slot.unlock_height, `slot[${idx}].unlock_height`);
    }
  }
  testSlots = slots;
});

test("live: paranoid_getNativeHoldings matches NativeHoldingsPage schema", { skip: SKIP_REASON }, async () => {
  const page = await rpcCall("paranoid_getNativeHoldings", [testOwner, null, 128]);
  assert.equal(typeof page, "object");
  assert.ok(page !== null && !Array.isArray(page));
  assert.equal(page.owner, testOwner);
  assertSafeNonNegInt(page.height, "holdings.height");
  assert.match(page.block_hash, HEX_64_ANY_RE);
  assert.match(page.state_root, HEX_64_ANY_RE);
  assert.ok(Array.isArray(page.holdings), "holdings.holdings must be an array");

  for (const [idx, holding] of page.holdings.entries()) {
    assert.match(holding.root, HEX_64_ANY_RE, `holding[${idx}].root`);
    assertSafeNonNegInt(holding.kind, `holding[${idx}].kind`);
    assert.equal(typeof holding.opening_hex, "string", `holding[${idx}].opening_hex`);
    assert.match(holding.opening_hex, /^(?:[0-9a-fA-F]{2})+$/);
    if (holding.dependency_hex !== null) {
      assert.match(holding.dependency_hex, /^(?:[0-9a-fA-F]{2})+$/);
    }
    assertSafeNonNegInt(holding.slot_index, `holding[${idx}].slot_index`);
    assertU64String(holding.creation_id, `holding[${idx}].creation_id`);
    assertU64String(holding.amount_micronoid, `holding[${idx}].amount_micronoid`);
    assertSafeNonNegInt(holding.unlock_height, `holding[${idx}].unlock_height`);
    assert.equal(typeof holding.reserved, "boolean", `holding[${idx}].reserved`);
  }
});

test("live: paranoid_estimateFeeDetailed returns lossless u64 fees", { skip: SKIP_REASON }, async () => {
  const estimate = await rpcCall("paranoid_estimateFeeDetailed", [1, 2]);
  assert.equal(typeof estimate, "object");
  assert.ok(estimate !== null && !Array.isArray(estimate));
  const fee = assertU64String(estimate.fee_micronoid, "estimate.fee_micronoid");
  assert.ok(fee >= 0n);
  if (estimate.net_new_slots !== undefined) {
    assertU64String(estimate.net_new_slots, "estimate.net_new_slots");
  }
  if (estimate.active_slot_count !== undefined) {
    assertU64String(estimate.active_slot_count, "estimate.active_slot_count");
  }
  if (estimate.breakdown && typeof estimate.breakdown === "object") {
    for (const [k, v] of Object.entries(estimate.breakdown)) {
      if (v !== undefined && v !== null) {
        assertU64String(v, `estimate.breakdown.${k}`);
      }
    }
  }
});

test(
  "live: paranoid_prepareNativeIntent matches prover schema and proves locally (no broadcast)",
  { skip: SKIP_REASON },
  async (t) => {
    if (!TEST_SECRET_ENV && !TEST_MASTER_ENV) {
      t.skip("Set PARANOID_TEST_SECRET or PARANOID_TEST_MASTER_SECRET (and optionally PARANOID_TEST_ADDRESS) to test prepare + local proving");
      return;
    }

    const hasSpendable = testSlots.some((slot) => {
      if (slot.empty === true || slot.is_empty === true || slot.spent === true || slot.reserved === true) {
        return false;
      }
      return BigInt(slot.value) > 0n;
    });
    if (!hasSpendable) {
      t.skip("No spendable slot available for PARANOID_TEST_ADDRESS; skipping prepare + prove");
      return;
    }

    const protocol = await rpcCall("paranoid_getNativeProtocol", []);
    if (!protocol?.active_at_next_block || !protocol?.runtime_available) {
      t.skip("Native protocol not active/available at next block");
      return;
    }

    const manifest = {
      schema: 1,
      kind: "collection",
      name: "Live Read-Only Schema Check",
      description: "Prepared and proved locally only; never broadcast.",
      website: "https://parano1d.org",
    };
    const metadataHash = await prover.hashMetadataManifest(manifest);
    const request = {
      action: "create_collection",
      maximum_items: "1",
      metadata_hash: metadataHash,
    };

    const plan = await rpcCall("paranoid_prepareNativeIntent", [testOwner, request, null]);
    validateNativeClientPlanShape(plan, testOwner, request);

    const operationPlan = {
      expected_chain: plan.chain_id,
      expected_parent_hash: plan.review.parent_hash,
      expected_request: plan.review.request,
      maximum_fee_micronoid: plan.review.fee_limit_micronoid ?? plan.review.fee_micronoid,
      native_plan: plan,
    };

    const secret = decodeHexSecret32(TEST_MASTER_ENV || TEST_SECRET_ENV);
    try {
      const proven = TEST_MASTER_ENV
        ? await prover.proveNativeIntentFromMaster(secret, TEST_ADDRESS_INDEX, operationPlan)
        : await prover.proveNativeIntent(secret, operationPlan);
      assert.equal(proven.intent_id, plan.intent_id);
      assert.equal(proven.owner, testOwner);
      assert.equal(proven.intent_kind, "operation");
      assert.equal(proven.owner_authorization_version, 4);
      assert.ok(proven.authorized_intent_hex.startsWith("4e4f49444e543231"));

      const verified = await prover.verifyAuthorizedIntent(
        proven.authorized_intent_hex,
        operationPlan,
      );
      assert.equal(verified.valid, true, verified.error ?? "local verification failed");
      assert.equal(verified.intent_id, plan.intent_id);
    } finally {
      secret.fill(0);
    }
  },
);
