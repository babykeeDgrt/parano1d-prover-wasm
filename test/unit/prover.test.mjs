// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import {
  MAX_ADDRESS_INDEX,
  ProverError,
  beginPrepared,
  blockId,
  buildReceipt,
  candleRecord,
  candleValid,
  checkedMetadataManifest,
  clearState,
  deriveAddress,
  deriveAddressFromMaster,
  dropHandle,
  fieldsAddress,
  finishPending,
  generateSecret,
  getConstants,
  getSdkInfo,
  hashBlockHeader,
  hashImageBytes,
  hashMetadataManifest,
  headerFromRpc,
  headerValid,
  init,
  inspectHolding,
  inspectItems,
  isInitialized,
  isProverErrorCode,
  manifestCanonicalBytes,
  nativePlanEncodeIntent,
  nativePlanReview,
  nativePlanStatement,
  operationEncodeIntent,
  operationOpening,
  operationPages,
  operationReview,
  operationStatement,
  parseBlockHeader,
  parseJob,
  parseWasmError,
  prepareOperation,
  prepareOperationFromMaster,
  priceCmp,
  priceValid,
  priceValue,
  proveJob,
  proveNativeIntent,
  proveNativeIntentFromMaster,
  proveOperation,
  semanticHeaderId,
  serializeProverError,
  validWebsite,
  validateAddressIndex,
  validateHistory,
  validateHistoryDigest,
  validateManifest,
  validateSecret,
  verifyAuthorizedIntent,
  verifyIntent,
  walletOperationEncodeIntent,
  walletOperationReview,
  walletOperationStatement,
} from "../../dist/index.js";

const fixtureUrl = new URL("../fixtures/fixture-create-collection.json", import.meta.url);
const masterFixtureUrl = new URL("../fixtures/fixture-master-secret.json", import.meta.url);

function hexToBytes(hex) {
  assert.equal(hex.length % 2, 0, "hex length must be even");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function writeU16LE(view, offset, value) {
  view.setUint16(offset, value, true);
}

function writeU32LE(view, offset, value) {
  view.setUint32(offset, value, true);
}

function writeU64LE(view, offset, value) {
  view.setBigUint64(offset, BigInt(value), true);
}

/**
 * Encode a canonical 323-byte single-page TxPage payment body (matching vendor/noid_tx/src/wire.rs).
 */
function buildSinglePagePaymentOp(ownerBytes, recipientBytes, fee = 1_000_000n, inputAmount = 5_000_000n) {
  const buf = new Uint8Array(323);
  const view = new DataView(buf.buffer);
  let off = 0;

  // epoch_anchor [32]
  buf.fill(0x11, off, off + 32);
  off += 32;
  // fee u64 LE
  writeU64LE(view, off, fee);
  off += 8;
  // input_owner [32]
  buf.set(ownerBytes, off);
  off += 32;
  // inputs[8] (each 20 bytes: slot_index u32, amount u64, creation_id u64)
  writeU32LE(view, off, 5);
  writeU64LE(view, off + 4, inputAmount);
  writeU64LE(view, off + 12, 9n);
  off += 8 * 20;
  // outputs[2] (each 44 bytes: slot_index u32, amount u64, owner[32])
  writeU32LE(view, off, 6);
  writeU64LE(view, off + 4, inputAmount - fee);
  buf.set(recipientBytes, off + 12);
  off += 2 * 44;
  // validity_bitmap u16 LE: input 0 | output 0 (bit 8) | START (bit 10) | END (bit 11)
  writeU16LE(view, off, 1 | (1 << 8) | (1 << 10) | (1 << 11));
  off += 2;
  // is_coinbase u8
  buf[off] = 0;
  off += 1;
  assert.equal(off, 323);

  return {
    pages_hex: bytesToHex(buf),
    opening_hex: null,
    call_height: null,
  };
}

function assertProverError(fn, expectedCode, label) {
  let caught;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  assert.ok(caught instanceof ProverError, `${label}: expected ProverError, got ${String(caught)}`);
  assert.equal(caught.code, expectedCode, `${label}: expected code ${expectedCode}, got ${caught.code} (${caught.message})`);
  assert.ok(caught.message.length > 0, `${label}: error message must be non-empty`);
  assert.doesNotMatch(caught.message, /panicked at|unreachable|unwrap\(\)/i, `${label}: must not expose raw panic string`);
  return caught;
}

function spyZeroed32ByteBuffers(fn) {
  const origFill = Uint8Array.prototype.fill;
  const zeroedBuffers = [];
  Uint8Array.prototype.fill = function fillSpy(value, start, end) {
    if (value === 0 && start === undefined && end === undefined && this.byteLength === 32) {
      zeroedBuffers.push(this);
    }
    return origFill.call(this, value, start, end);
  };
  try {
    const result = fn();
    return { result, zeroedBuffers };
  } finally {
    Uint8Array.prototype.fill = origFill;
  }
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
}

test("pre-init calls throw NOT_INITIALIZED and init() succeeds cleanly", async () => {
  assert.equal(isInitialized(), false);
  assertProverError(() => getSdkInfo(), "NOT_INITIALIZED", "getSdkInfo pre-init");
  assertProverError(() => generateSecret(), "NOT_INITIALIZED", "generateSecret pre-init");
  assertProverError(() => deriveAddress("01".repeat(32)), "NOT_INITIALIZED", "deriveAddress pre-init");
  await init();
  assert.equal(isInitialized(), true);
  // Second init() call must be idempotent.
  await init();
  assert.equal(isInitialized(), true);
});

test("sdk info and constants match pinned upstream contract", () => {
  const info = getSdkInfo();
  assert.equal(info.crate_version, "0.1.0");
  assert.equal(info.upstream_commit, "6ecef54dc40a7eed96be1a5481ed744592928b60");
  assert.equal(info.protocol_version, "2.1.0");
  assert.equal(info.owner_authorization_version, 4);
  assert.equal(info.max_address_index, MAX_ADDRESS_INDEX);
  assert.equal(info.max_address_index, 99_999);
  assert.match(info.master_derivation_source, /keystore\.rs:75-93$/);
  assert.equal(info.simd128, true);
  assert.equal(info.threads, 1);

  const c = getConstants();
  assert.equal(c.max_operation_bytes, 786_432);
  assert.equal(c.max_job_bytes, 860_176);
  assert.equal(c.history_max_blocks, 512);
  assert.equal(c.history_max_response_bytes, 524_288);
  assert.equal(c.max_image_bytes, 4_194_304);
  assert.equal(c.max_manifest_bytes, 8_192);
  assert.equal(c.oracle_bytes, 65_536);
  assert.equal(c.max_request_bytes, 73_728);
  assert.equal(c.tx_body_wire_size, 323);
  assert.equal(c.max_paged_spend_pages, 128);
  assert.equal(c.max_paged_spend_inputs, 1_020);
  assert.equal(c.max_tx_authorization_bytes, 262_144);
  assert.equal(c.max_paged_spend_intent_bytes, 303_495);
  assert.equal(c.block_header_wire_size, 212);
  assert.equal(c.intent_magic, "NOIDV2TX");
  assert.equal(c.native_intent_magic, "NOIDNT21");
  assert.equal(c.trade_owner_intent_magic, "NOIDTO21");
  assert.equal(c.object_version, 3);
  assert.equal(c.token_decimals, 6);
  assert.equal(c.token_units, 1_000_000);
  assert.equal(c.nft_fee_credit, 100_000);
  assert.equal(c.market_request_fee_credit, 100_000);
  assert.equal(c.launch_min_whole_tokens, 100_000);
  assert.equal(c.max_address_index, 99_999);
  assert.equal(c.protocol_version, "2.1.0");
  assert.equal(c.owner_authorization_version, 4);
  assert.equal(c.upstream_commit, info.upstream_commit);
  assert.equal(c.master_derivation_source, info.master_derivation_source);
  assert.ok(c.opening_bytes > 0);
  assert.ok(c.max_native_opening_bytes > 0);
});

test("error helpers preserve structured ProverError codes and details", () => {
  assert.equal(isProverErrorCode("INVALID_SECRET"), true);
  assert.equal(isProverErrorCode("WORKER_DISPOSED"), true);
  assert.equal(isProverErrorCode("NOT_A_CODE"), false);

  const jsonErr = JSON.stringify({ code: "PLAN_MISMATCH", message: "bad plan", detail: "fee exceeded" });
  const parsed = parseWasmError(jsonErr);
  assert.ok(parsed instanceof ProverError);
  assert.equal(parsed.code, "PLAN_MISMATCH");
  assert.equal(parsed.message, "bad plan");
  assert.equal(parsed.detail, "fee exceeded");
  assert.deepEqual(serializeProverError(parsed), {
    code: "PLAN_MISMATCH",
    message: "bad plan",
    detail: "fee exceeded",
  });
  assert.equal(parseWasmError("unexpected raw error").code, "INTERNAL_ERROR");
  assert.equal(validateAddressIndex(0), 0);
  assert.equal(validateAddressIndex(99_999), 99_999);
  assertProverError(() => validateAddressIndex(100_000), "INVALID_INDEX", "index 100000");
});

test("wallet keygen, validation, deriveAddress, fieldsAddress, and temp secret zeroing", async () => {
  const fixture = JSON.parse(await readFile(fixtureUrl, "utf8"));
  const secretBytes = hexToBytes(fixture.secret_hex);
  const originalSnapshot = new Uint8Array(secretBytes);

  const generated = generateSecret();
  assert.ok(generated instanceof Uint8Array);
  assert.equal(generated.byteLength, 32);
  assert.equal(validateSecret(generated), true);
  assert.equal(validateSecret(bytesToHex(generated)), true);
  assert.equal(validateSecret(new Uint8Array(31)), false);
  assert.equal(validateSecret("not-a-secret"), false);
  assert.equal(validateSecret("ab".repeat(31)), false);

  // Uint8Array and hex string derive identically; caller buffer is untouched; temp buffer is zeroed.
  const { result: addrFromBytes, zeroedBuffers: zb1 } = spyZeroed32ByteBuffers(() =>
    deriveAddress(secretBytes),
  );
  const { result: addrFromHex, zeroedBuffers: zb2 } = spyZeroed32ByteBuffers(() =>
    deriveAddress(fixture.secret_hex),
  );
  const addrFromUpperHex = deriveAddress(fixture.secret_hex.toUpperCase());
  assert.equal(addrFromBytes, fixture.expected_address);
  assert.equal(addrFromHex, fixture.expected_address);
  assert.equal(addrFromUpperHex, fixture.expected_address);
  assert.match(addrFromBytes, /^o1[a-z0-9]+$/);
  assert.deepEqual(secretBytes, originalSnapshot, "caller secret buffer must not be mutated");
  assert.ok(zb1.length >= 1, "expected internal temp Uint8Array(32) to be zeroed");
  assert.ok(!zb1.includes(secretBytes), "must zero internal copy, not caller buffer");
  assert.ok(zb1.every((b) => b.every((x) => x === 0)));
  assert.ok(zb2.length >= 1 && zb2.every((b) => b.every((x) => x === 0)));

  // fieldsAddress round-trips OwnerStatement.address [f0_le_hex, f1_le_hex]
  const stmt = nativePlanStatement(fixture.operation_plan);
  assert.equal(stmt.address_bech32, fixture.expected_address);
  assert.equal(fieldsAddress(stmt.address[0], stmt.address[1]), fixture.expected_address);
  assert.equal(
    fieldsAddress(hexToBytes(stmt.address[0]), hexToBytes(stmt.address[1])),
    fixture.expected_address,
  );

  // Error paths on secret/field inputs
  assertProverError(() => deriveAddress(new Uint8Array(16)), "INVALID_SECRET", "short secret bytes");
  assertProverError(() => deriveAddress("ab".repeat(31)), "INVALID_SECRET", "short secret hex");
  assertProverError(() => deriveAddress("zz".repeat(32)), "INVALID_HEX", "non-hex secret");
  assertProverError(() => deriveAddress("abc"), "INVALID_HEX", "odd-length hex secret");
  assertProverError(() => fieldsAddress(new Uint8Array(15), new Uint8Array(16)), "INVALID_INPUT", "short field0");
  assertProverError(() => fieldsAddress("zz".repeat(16), "00".repeat(16)), "INVALID_HEX", "bad field0 hex");

  generated.fill(0);
});

test("MasterSecret derivation matches fixture vectors, bounds, and zeroizes temp copy on failure", async () => {
  const mf = JSON.parse(await readFile(masterFixtureUrl, "utf8"));
  const masterBytes = hexToBytes(mf.master_hex);
  const snapshot = new Uint8Array(masterBytes);

  const rawAddr = deriveAddress(masterBytes);
  const addr0 = deriveAddressFromMaster(masterBytes);
  const addr0Hex = deriveAddressFromMaster(mf.master_hex, 0);
  const addr1 = deriveAddressFromMaster(masterBytes, 1);
  const addrMax = deriveAddressFromMaster(masterBytes, MAX_ADDRESS_INDEX);

  assert.equal(rawAddr, mf.raw_spend_address);
  assert.equal(addr0, mf.index_0_address);
  assert.equal(addr0Hex, mf.index_0_address);
  assert.equal(addr1, mf.index_1_address);
  assert.equal(addrMax, mf.index_99999_address);
  assert.notEqual(addr0, addr1);
  assert.notEqual(addr0, rawAddr);
  assert.deepEqual(masterBytes, snapshot);

  // Indices 0..5 are deterministic and mutually distinct.
  const seen = new Set();
  for (let i = 0; i < 6; i++) {
    const a = deriveAddressFromMaster(masterBytes, i);
    assert.match(a, /^o1[a-z0-9]+$/);
    assert.equal(seen.has(a), false);
    seen.add(a);
    assert.equal(deriveAddressFromMaster(mf.master_hex, i), a);
  }

  // Bounds & invalid master errors
  assertProverError(() => deriveAddressFromMaster(masterBytes, 100_000), "INVALID_INDEX", "index 100000");
  assertProverError(() => deriveAddressFromMaster(masterBytes, -1), "INVALID_INDEX", "index -1");
  assertProverError(() => deriveAddressFromMaster(masterBytes, 1.5), "INVALID_INDEX", "index 1.5");
  assertProverError(() => deriveAddressFromMaster(masterBytes, Number.NaN), "INVALID_INDEX", "index NaN");
  assertProverError(() => deriveAddressFromMaster(new Uint8Array(31), 0), "INVALID_MASTER_SECRET", "short master");
  assertProverError(() => deriveAddressFromMaster("zz".repeat(32), 0), "INVALID_HEX", "bad master hex");

  // Temp secret buffer is zeroed even when proving fails on owner mismatch.
  const { zeroedBuffers } = spyZeroed32ByteBuffers(() => {
    assertProverError(
      () => proveNativeIntentFromMaster(masterBytes, 1, mf.operation_plan),
      "PLAN_MISMATCH",
      "wrong master index",
    );
  });
  assert.ok(zeroedBuffers.length >= 1 && zeroedBuffers.every((b) => b.every((x) => x === 0)));
  assert.deepEqual(masterBytes, snapshot);
});

test("media validation, canonical bytes, hashing, website checks, and error codes", async () => {
  const fixture = JSON.parse(await readFile(fixtureUrl, "utf8"));
  const c = getConstants();

  assert.equal(validWebsite("https://parano1d.org"), true);
  assert.equal(validWebsite("http://parano1d.org"), false);
  assert.equal(validWebsite("https://user:pass@parano1d.org"), false);
  assert.equal(validWebsite("not-a-url"), false);

  validateManifest(fixture.manifest);
  const canonical = manifestCanonicalBytes(fixture.manifest);
  assert.ok(canonical instanceof Uint8Array);
  assert.equal(canonical[canonical.length - 1], 0x0a, "canonical manifest ends with newline");

  const hash = hashMetadataManifest(fixture.manifest);
  assert.equal(hash, fixture.expected_metadata_hash);

  const checked = checkedMetadataManifest(fixture.manifest);
  assert.equal(checked.metadata_hash, fixture.expected_metadata_hash);
  assert.equal(checked.manifest_hex, bytesToHex(canonical));
  assert.equal(checked.manifest.name, fixture.manifest.name);

  const pngBytes = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]);
  const imgHash = hashImageBytes(pngBytes);
  assert.match(imgHash, /^[0-9a-f]{64}$/);
  assertProverError(() => hashImageBytes("not-bytes"), "INVALID_INPUT", "hashImageBytes non-Uint8Array");

  // Valid NFT manifest with image
  const nftManifest = {
    schema: 1,
    kind: "nft",
    name: "Unit Test NFT",
    image: {
      hash: imgHash,
      media_type: "image/png",
      width: 512,
      height: 512,
      bytes: pngBytes.byteLength,
    },
  };
  validateManifest(nftManifest);

  // Uppercase image hash rejected (INVALID_MEDIA)
  assertProverError(
    () =>
      validateManifest({
        ...nftManifest,
        image: { ...nftManifest.image, hash: imgHash.toUpperCase() },
      }),
    "INVALID_MEDIA",
    "uppercase image digest",
  );

  // deny_unknown_fields rejected
  assertProverError(
    () => validateManifest({ ...fixture.manifest, extra: true }),
    "INVALID_MEDIA",
    "unknown manifest field",
  );

  // Reserved ticker NOID rejected
  assertProverError(
    () => validateManifest({ schema: 1, kind: "token", name: "Reserved", symbol: "NOID" }),
    "INVALID_MEDIA",
    "reserved NOID symbol",
  );

  // Size limits rejected (SIZE_LIMIT_EXCEEDED)
  assertProverError(
    () =>
      validateManifest({
        ...nftManifest,
        image: { ...nftManifest.image, bytes: c.max_image_bytes + 1 },
      }),
    "SIZE_LIMIT_EXCEEDED",
    "image byte limit exceeded",
  );

  const hugeDesc = "a".repeat(1000);
  // 1000 multi-byte UTF-8 chars exceeds MAX_MANIFEST_BYTES=8192? 1000*4=4000 fits; test >4096 bytes.
  assertProverError(
    () =>
      manifestCanonicalBytes({
        schema: 1,
        kind: "collection",
        name: "Big",
        description: "🔥".repeat(1000) + hugeDesc.slice(0, 1),
      }),
    "INVALID_MEDIA",
    "description over 1000 chars",
  );
  // Description over 1000 chars rejected as INVALID_MEDIA before canonical byte limit.
  assertProverError(
    () =>
      validateManifest(
        JSON.stringify({
          schema: 1,
          kind: "collection",
          name: "X",
          description: "x".repeat(c.max_manifest_bytes),
        }),
      ),
    "INVALID_MEDIA",
    "description exceeds 1000 characters",
  );
});

test("history digest, price, candle, header, empty blocks, MAX_BLOCKS, and limits", () => {
  const c = getConstants();
  const chain = "a".repeat(64);
  const asset = "b".repeat(64);
  assert.equal(validateHistoryDigest(chain), true);
  assert.equal(validateHistoryDigest(chain.toUpperCase()), false);
  assert.equal(validateHistoryDigest("abc"), false);

  const p1 = { noid: 100, tokens: 50 };
  const p2 = { noid: 300, tokens: 100 };
  assert.equal(priceValue(p1), 2);
  assert.equal(priceValid(p1), true);
  assert.equal(priceValid({ noid: 0, tokens: 10 }), false);
  assert.equal(priceCmp(p1, p2), -1);
  assert.equal(priceCmp(p2, p1), 1);
  assert.equal(priceCmp(p1, p1), 0);

  const c1 = candleRecord(null, p1);
  const c2 = candleRecord(c1, p2);
  assert.equal(c2.trades, 2);
  assert.equal(candleValid(c2), true);
  assert.equal(candleValid({ ...c2, trades: 49 }), false);

  const hdr = {
    height: 100,
    hash: "1".repeat(64),
    prev_hash: "0".repeat(64),
    timestamp: 1_790_000_000,
  };
  assert.equal(headerValid(hdr), true);
  assert.equal(headerValid({ ...hdr, hash: "A".repeat(64) }), false);

  // Empty blocks: [] must pass
  const emptyHistory = { schema: 1, chain, asset, through: hdr, blocks: [] };
  validateHistory(emptyHistory, chain, asset, 100);
  validateHistory(emptyHistory, chain, asset, 100n);

  // Invalid height / chain / asset / uppercase digest / unknown field
  assertProverError(() => validateHistory(emptyHistory, chain, asset, 99), "INVALID_HISTORY", "maxHeight < through.height");
  assertProverError(() => validateHistory(emptyHistory, "c".repeat(64), asset, 100), "INVALID_HISTORY", "wrong chain");
  assertProverError(() => validateHistory(emptyHistory, chain, "d".repeat(64), 100), "INVALID_HISTORY", "wrong asset");
  assertProverError(() => validateHistory(emptyHistory, chain.toUpperCase(), asset, 100), "INVALID_HISTORY", "uppercase chain");
  assertProverError(() => validateHistory({ ...emptyHistory, extra: 1 }, chain, asset, 100), "INVALID_HISTORY", "unknown field");

  // MAX_BLOCKS = 512 accepted, 513 rejected
  const makeBlocks = (count) => {
    const blocks = [];
    let prev = "0".repeat(64);
    let last = hdr;
    for (let i = 0; i < count; i++) {
      const h = (i + 1).toString(16).padStart(64, "0");
      const cur = { height: 100 + i, hash: h, prev_hash: prev, timestamp: 1_790_000_000 + i };
      prev = h;
      last = cur;
      blocks.push({ header: cur, candle: null });
    }
    return { last, blocks };
  };
  const b512 = makeBlocks(c.history_max_blocks);
  validateHistory({ schema: 1, chain, asset, through: b512.last, blocks: b512.blocks }, chain, asset, 700);
  const b513 = makeBlocks(c.history_max_blocks + 1);
  assertProverError(
    () => validateHistory({ schema: 1, chain, asset, through: b513.last, blocks: b513.blocks }, chain, asset, 700),
    "INVALID_HISTORY",
    "513 blocks rejected",
  );

  // Oversized response rejected
  assertProverError(
    () => validateHistory(" ".repeat(c.history_max_response_bytes + 1), chain, asset, 700),
    "SIZE_LIMIT_EXCEEDED",
    "oversized history payload",
  );
});

test("native header, receipt, and view helpers + error paths", async () => {
  const fixture = JSON.parse(await readFile(fixtureUrl, "utf8"));
  const parentHex = fixture.operation_plan.native_plan.parent_header_hex;
  const parentBytes = hexToBytes(parentHex);
  const expectedParentId = fixture.operation_plan.expected_parent_hash;

  const parsed = parseBlockHeader(parentBytes);
  assert.equal(parsed.height, fixture.operation_plan.native_plan.candidate_height - 1);
  assert.equal(parsed.miner_address, fixture.expected_address);
  assert.equal(hashBlockHeader(parentBytes), expectedParentId);
  assert.equal(blockId(parentBytes), expectedParentId);
  const semId = semanticHeaderId(parentBytes);
  assert.match(semId, /^[0-9a-f]{64}$/);
  assert.notEqual(semId, expectedParentId);

  // Round-trip via headerFromRpc
  const rpcHeader = {
    prev_hash: parsed.prev_block_hash,
    state_root: parsed.state_root,
    tx_root: parsed.tx_root,
    timestamp: parsed.timestamp,
    height: parsed.height,
    miner: parsed.miner_address,
    nonce_hex: parsed.nonce_hex,
    difficulty_target: parsed.difficulty_target,
    log_slots: parsed.log_slots,
    active_slot_count: parsed.active_slot_count,
    alloc_counter: parsed.alloc_counter,
    hash: expectedParentId,
  };
  assert.deepEqual(headerFromRpc(rpcHeader), parentBytes);

  // Header & receipt error paths
  assertProverError(() => parseBlockHeader(new Uint8Array(211)), "INVALID_HEADER", "short header");
  assertProverError(() => headerFromRpc({ ...rpcHeader, hash: "0".repeat(64) }), "INVALID_HEADER", "rpc header hash mismatch");
  assertProverError(
    () => buildReceipt(parentBytes, parentBytes, new Uint8Array(10), 0, ["0".repeat(64)]),
    "INVALID_RECEIPT",
    "receipt invalid parent link / empty",
  );

  // View error paths (real valid TokenBalance opening vector is verified in rust/tests/parity.rs)
  assertProverError(() => inspectHolding({ opening_hex: "00" }), "INVALID_VIEW", "invalid holding");
  assertProverError(() => inspectItems({ items: "bad" }), "INVALID_VIEW", "missing items array");
  assertProverError(
    () =>
      inspectItems({
        items: Array.from({ length: 257 }, () => ({
          primary: {
            opening_hex: "00",
            root: "0".repeat(64),
            kind: 1,
            slot_index: 0,
            amount_micronoid: "1",
            creation_id: "1",
          },
        })),
      }),
    "INVALID_VIEW",
    "too many discovery items",
  );
});

test("Operation, NativeOperationPlan, WalletOperation inspection, unknown fields, and hex casing", async () => {
  const fixture = JSON.parse(await readFile(fixtureUrl, "utf8"));
  const mf = JSON.parse(await readFile(masterFixtureUrl, "utf8"));
  const opPlan = fixture.operation_plan;

  // NativeOperationPlan + WalletOperation (Native)
  const nStmt = nativePlanStatement(opPlan);
  assert.equal(nStmt.address_bech32, fixture.expected_address);
  assert.equal(nStmt.tx_body_hash_hex, opPlan.native_plan.intent_id);
  const wStmt = walletOperationStatement(opPlan);
  assert.deepEqual(wStmt, nStmt);

  const nRev = nativePlanReview(opPlan);
  assert.equal(nRev.kind, "native");
  assert.equal(nRev.authority, fixture.expected_address);
  assert.equal(nRev.txid, opPlan.native_plan.intent_id);
  assert.equal(nRev.candidate_height, opPlan.native_plan.candidate_height);
  assert.deepEqual(walletOperationReview(opPlan), nRev);

  // Empty proof encodes unsigned-length native intent (magic NOIDNT21).
  const encodedNative = nativePlanEncodeIntent(opPlan, new Uint8Array());
  assert.ok(bytesToHex(encodedNative).startsWith("4e4f49444e543231"));
  assert.deepEqual(walletOperationEncodeIntent(opPlan, new Uint8Array()), encodedNative);

  // Mixed-case expected_chain accepted by native::hash (hex::decode).
  const mixedPlan = { ...opPlan, expected_chain: opPlan.expected_chain.toUpperCase() };
  assert.deepEqual(nativePlanStatement(mixedPlan), nStmt);

  // Unknown field rejected (deny_unknown_fields)
  assertProverError(
    () => nativePlanStatement({ ...opPlan, extra: 1 }),
    "INVALID_PLAN",
    "unknown field on NativeOperationPlan",
  );
  assertProverError(
    () =>
      nativePlanStatement({
        ...opPlan,
        expected_request: { ...opPlan.expected_request, extra: 1 },
      }),
    "INVALID_PLAN",
    "unknown field on expected_request",
  );
  // Missing non-nullable required field on Trade rejected (INVALID_PLAN)
  assertProverError(
    () =>
      nativePlanStatement({
        ...opPlan,
        expected_request: {
          action: "trade",
          asset_id: "77".repeat(32),
          buy: true,
          minimum_output: null,
          slippage_bps: 100,
          valid_until: null,
        },
      }),
    "INVALID_PLAN",
    "missing required Trade gross_input",
  );
  // Plan mismatch checks
  assertProverError(
    () => nativePlanStatement({ ...opPlan, maximum_fee_micronoid: "1" }),
    "PLAN_MISMATCH",
    "maximum_fee_micronoid too low",
  );
  assertProverError(
    () => nativePlanStatement({ ...opPlan, expected_chain: "99".repeat(32) }),
    "PLAN_MISMATCH",
    "chain mismatch",
  );
  assertProverError(
    () =>
      nativePlanStatement({
        ...opPlan,
        native_plan: { ...opPlan.native_plan, owner_authorization_version: 3 },
      }),
    "PLAN_MISMATCH",
    "bad owner_authorization_version",
  );

  // Spend Operation built from OwnerStatement raw 32-byte address
  const ownerBytes = hexToBytes(nStmt.address[0] + nStmt.address[1]);
  const recipientStmt = nativePlanStatement(mf.operation_plan);
  const recipientBytes = hexToBytes(recipientStmt.address[0] + recipientStmt.address[1]);
  const payOp = buildSinglePagePaymentOp(ownerBytes, recipientBytes);

  const pages = operationPages(payOp);
  assert.equal(pages.page_count, 1);
  assert.equal(pages.total_bytes, 323);
  const opening = operationOpening(payOp);
  assert.equal(opening.present, false);
  const oStmt = operationStatement(payOp);
  assert.equal(oStmt.address_bech32, fixture.expected_address);
  assert.deepEqual(walletOperationStatement(payOp), oStmt);
  const oRev = operationReview(payOp);
  assert.equal(oRev.kind, "payment");
  assert.equal(oRev.authority, fixture.expected_address);
  assert.equal(oRev.inputs, 1);
  assert.equal(oRev.outputs.length, 1);
  assert.equal(oRev.fee_micronoid, "1000000");
  assert.deepEqual(walletOperationReview(payOp), oRev);

  // Operation hex accepts uppercase/mixed-case (matching upstream hex::decode).
  const upperPayOp = { ...payOp, pages_hex: payOp.pages_hex.toUpperCase() };
  assert.deepEqual(operationStatement(upperPayOp), oStmt);

  // Unknown field and bad length rejected on Operation.
  assertProverError(
    () => operationStatement({ ...payOp, extra: true }),
    "INVALID_OPERATION",
    "unknown field on Operation",
  );
  assertProverError(
    () => operationStatement({ pages_hex: "00", opening_hex: null, call_height: null }),
    "INVALID_OPERATION",
    "invalid page length",
  );
  const encodedSpend = operationEncodeIntent(payOp, new Uint8Array());
  assert.equal(encodedSpend[0], 0xa3);
});

test("staged prepare -> begin -> parseJob -> proveJob -> finish + dropHandle + clearState + verifyIntent", async () => {
  const fixture = JSON.parse(await readFile(fixtureUrl, "utf8"));
  const mf = JSON.parse(await readFile(masterFixtureUrl, "utf8"));
  const rawSecret = hexToBytes(fixture.secret_hex);
  const ownerStmt = nativePlanStatement(fixture.operation_plan);
  const ownerBytes = hexToBytes(ownerStmt.address[0] + ownerStmt.address[1]);
  const recipientStmt = nativePlanStatement(mf.operation_plan);
  const recipientBytes = hexToBytes(recipientStmt.address[0] + recipientStmt.address[1]);
  const payOp = buildSinglePagePaymentOp(ownerBytes, recipientBytes);

  // Invalid handle error
  assertProverError(() => beginPrepared(999_999), "INVALID_HANDLE", "unknown handle");
  assert.equal(dropHandle(999_999), false);

  // dropHandle
  const hDrop = prepareOperation(rawSecret, payOp);
  assert.equal(dropHandle(hDrop), true);
  assert.equal(dropHandle(hDrop), false);
  assertProverError(() => beginPrepared(hDrop), "INVALID_HANDLE", "dropped handle");

  // clearState
  const hClear = prepareOperation(rawSecret, payOp);
  clearState();
  assertProverError(() => beginPrepared(hClear), "INVALID_HANDLE", "cleared handle");

  // Full staged flow on 0xA3 PagedSpendIntent
  const t0 = performance.now();
  const hPrep = prepareOperation(rawSecret, payOp);
  const begun = beginPrepared(hPrep);
  assertProverError(() => beginPrepared(hPrep), "INVALID_HANDLE", "consumed prepared handle");

  const jobInfo = parseJob(begun.job_bytes);
  assert.equal(jobInfo.statement.address_bech32, fixture.expected_address);
  assert.ok(jobInfo.request_bytes_len > 0);

  // Tampered job rejected
  const badJob = new Uint8Array(begun.job_bytes);
  badJob[0] ^= 0xff;
  assertProverError(() => parseJob(badJob), "INVALID_JOB", "tampered job bytes");

  const proofBytes = proveJob(begun.job_bytes);
  const intentBytes = finishPending(begun.pending_id, proofBytes);
  const stagedMs = performance.now() - t0;
  assert.equal(intentBytes[0], 0xa3, "expected 0xA3 PagedSpendIntent marker");
  assertProverError(() => finishPending(begun.pending_id, proofBytes), "INVALID_HANDLE", "consumed pending handle");

  // verifyIntent accepts 0xA3
  const v0 = performance.now();
  const vi = verifyIntent(intentBytes, 280_000);
  const verifyMs = performance.now() - v0;
  assert.equal(vi.valid, true, `Expected valid 0xA3 proof: ${vi.error}`);
  assert.equal(vi.error_code, null);
  assert.match(vi.txid, /^[0-9a-f]{64}$/);

  // Tampered 0xA3 fails verifyIntent with VERIFICATION_FAILED
  const tamperedSpend = new Uint8Array(intentBytes);
  tamperedSpend[tamperedSpend.length - 1] ^= 0x01;
  const viBad = verifyIntent(tamperedSpend, 280_000);
  assert.equal(viBad.valid, false);
  assert.equal(viBad.error_code, "VERIFICATION_FAILED");

  // verifyAuthorizedIntent rejects 0xA3 with INVALID_INTENT
  const vaWrong = verifyAuthorizedIntent(intentBytes, fixture.operation_plan);
  assert.equal(vaWrong.valid, false);
  assert.equal(vaWrong.error_code, "INVALID_INTENT");

  // proveOperation one-shot on Spend
  const oneShotSpend = proveOperation(rawSecret, payOp);
  assert.equal(oneShotSpend.intent_kind, "spend");
  assert.equal(oneShotSpend.authority, fixture.expected_address);
  assert.equal(verifyIntent(oneShotSpend.authorized_intent_hex, 280_000).valid, true);

  // Staged prepareOperationFromMaster on NOIDNT21
  const hMaster = prepareOperationFromMaster(hexToBytes(mf.master_hex), 0, mf.operation_plan);
  const mBegun = beginPrepared(hMaster);
  const mProof = proveJob(mBegun.job_bytes);
  const mIntentBytes = finishPending(mBegun.pending_id, mProof);
  assert.ok(bytesToHex(mIntentBytes).startsWith("4e4f49444e543231"));
  assert.equal(verifyAuthorizedIntent(mIntentBytes, mf.operation_plan).valid, true);

  console.log(
    `[NODE STAGED 0xA3] prove=${stagedMs.toFixed(1)}ms, verify=${verifyMs.toFixed(1)}ms, intent_bytes=${intentBytes.byteLength}`,
  );
});

test("real NOIDNT21 proving, MasterSecret proving, both verifiers, tamper checks, and benchmarks", async () => {
  const fixture = JSON.parse(await readFile(fixtureUrl, "utf8"));
  const mf = JSON.parse(await readFile(masterFixtureUrl, "utf8"));
  const secretBytes = hexToBytes(fixture.secret_hex);
  const masterBytes = hexToBytes(mf.master_hex);

  // 3 runs for median latency benchmark; also spy temp secret zeroing on run 2.
  const proveSamples = [];
  const verifySamples = [];
  let lastProven;
  let spyZeroed = [];
  for (let i = 0; i < 3; i++) {
    const t0 = performance.now();
    let proven;
    if (i === 1) {
      const spied = spyZeroed32ByteBuffers(() =>
        proveNativeIntent(secretBytes, fixture.operation_plan),
      );
      proven = spied.result;
      spyZeroed = spied.zeroedBuffers;
    } else {
      proven = proveNativeIntent(i === 0 ? fixture.secret_hex : secretBytes, fixture.operation_plan);
    }
    proveSamples.push(performance.now() - t0);

    const v0 = performance.now();
    const verified = verifyAuthorizedIntent(proven.authorized_intent_hex, fixture.operation_plan);
    verifySamples.push(performance.now() - v0);

    assert.equal(verified.valid, true, `Run ${i} failed verify: ${verified.error}`);
    assert.equal(verified.error_code, null);
    assert.equal(verified.intent_id, fixture.operation_plan.native_plan.intent_id);
    lastProven = proven;
  }
  assert.ok(spyZeroed.length >= 1 && spyZeroed.every((b) => b.every((x) => x === 0)));

  assert.equal(lastProven.intent_id, fixture.operation_plan.native_plan.intent_id);
  assert.equal(lastProven.owner, fixture.expected_address);
  assert.equal(lastProven.intent_kind, "operation");
  assert.equal(lastProven.owner_authorization_version, 4);
  assert.ok(lastProven.authorized_intent_hex.startsWith("4e4f49444e543231"));
  assert.ok(lastProven.authorization_bytes_len > 100);

  // Raw bytes input to verifyAuthorizedIntent
  const authBytes = hexToBytes(lastProven.authorized_intent_hex);
  assert.equal(verifyAuthorizedIntent(authBytes, fixture.operation_plan).valid, true);

  // Tampered proof byte rejected with VERIFICATION_FAILED
  const tamperedBytes = new Uint8Array(authBytes);
  tamperedBytes[tamperedBytes.length - 1] ^= 0x01;
  const badByte = verifyAuthorizedIntent(tamperedBytes, fixture.operation_plan);
  assert.equal(badByte.valid, false);
  assert.equal(badByte.error_code, "VERIFICATION_FAILED");

  // Wrong magic rejected with INVALID_INTENT
  const wrongMagic = new Uint8Array(authBytes);
  wrongMagic.set(new TextEncoder().encode("NOIDV2TX"), 0);
  const badMagic = verifyAuthorizedIntent(wrongMagic, fixture.operation_plan);
  assert.equal(badMagic.valid, false);
  assert.equal(badMagic.error_code, "INVALID_INTENT");

  // Wrong height / mutated plan rejected
  const wrongHeightPlan = {
    ...fixture.operation_plan,
    native_plan: { ...fixture.operation_plan.native_plan, candidate_height: 280_001 },
  };
  const badHeight = verifyAuthorizedIntent(authBytes, wrongHeightPlan);
  assert.equal(badHeight.valid, false);
  assert.equal(badHeight.error_code, "PLAN_MISMATCH");

  // verifyIntent MUST reject NOIDNT21 with INVALID_INTENT
  const viWrong = verifyIntent(authBytes, 280_000);
  assert.equal(viWrong.valid, false);
  assert.equal(viWrong.error_code, "INVALID_INTENT");

  // Real MasterSecret index 0 proving + verification
  const m0 = performance.now();
  const mProven = proveNativeIntentFromMaster(masterBytes, 0, mf.operation_plan);
  const mProveMs = performance.now() - m0;
  assert.equal(mProven.owner, mf.index_0_address);
  assert.equal(mProven.intent_id, mf.operation_plan.native_plan.intent_id);
  assert.ok(mProven.authorized_intent_hex.startsWith("4e4f49444e543231"));
  const mv0 = performance.now();
  const mVerified = verifyAuthorizedIntent(mProven.authorized_intent_hex, mf.operation_plan);
  const mVerifyMs = performance.now() - mv0;
  assert.equal(mVerified.valid, true, `MasterSecret verify failed: ${mVerified.error}`);

  console.log(
    `[NODE WASM NOIDNT21] prove_median=${median(proveSamples).toFixed(1)}ms (runs=${proveSamples.map((x) => x.toFixed(1)).join("/")}), ` +
      `verify_median=${median(verifySamples).toFixed(1)}ms, auth_bytes=${lastProven.authorization_bytes_len}`,
  );
  console.log(
    `[NODE WASM MASTER] prove=${mProveMs.toFixed(1)}ms, verify=${mVerifyMs.toFixed(1)}ms, auth_bytes=${mProven.authorization_bytes_len}`,
  );
});
