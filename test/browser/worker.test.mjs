// SPDX-License-Identifier: Apache-2.0
// Real headless Chromium ES module Web Worker verification + benchmarks.
//
// Zero hardcoded workspace/dependency paths. Pass PLAYWRIGHT_MODULE and
// optionally CHROMIUM_EXECUTABLE via environment when Playwright is not
// installed in this repository.
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { extname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const pkgRoot = resolve(fileURLToPath(new URL("../..", import.meta.url)));

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".wasm": "application/wasm",
};

// Deliberately NO COOP/COEP headers to prove zero SharedArrayBuffer requirement.
const server = createServer(async (req, res) => {
  const urlPath = (req.url || "/").split("?")[0];
  if (urlPath === "/") {
    res.writeHead(200, { "Content-Type": MIME[".html"] });
    res.end("<!doctype html><meta charset=utf-8><title>parano1d-prover-wasm worker test</title>");
    return;
  }
  const filePath = resolve(pkgRoot, "." + urlPath);
  if (!filePath.startsWith(pkgRoot + "/") && filePath !== pkgRoot) {
    res.writeHead(403);
    res.end("forbidden");
    return;
  }
  try {
    const body = await readFile(filePath);
    res.writeHead(200, {
      "Content-Type": MIME[extname(filePath)] || "application/octet-stream",
    });
    res.end(body);
  } catch {
    res.writeHead(404);
    res.end("not found");
  }
});

async function loadChromium() {
  const moduleSpec = process.env.PLAYWRIGHT_MODULE?.trim();
  const candidates = moduleSpec
    ? [moduleSpec]
    : ["playwright", "@playwright/test"];
  let lastError;
  for (const spec of candidates) {
    try {
      const mod = await import(spec);
      if (mod?.chromium) {
        return mod.chromium;
      }
    } catch (err) {
      lastError = err;
    }
  }
  throw new Error(
    `Unable to load Playwright (${candidates.join(", ")}). Set PLAYWRIGHT_MODULE to a Playwright entry module.`,
    { cause: lastError },
  );
}

const chromium = await loadChromium();
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const { port } = server.address();
const baseUrl = `http://127.0.0.1:${port}`;

let browser;
try {
  const executablePath = process.env.CHROMIUM_EXECUTABLE?.trim();
  if (executablePath && !existsSync(executablePath)) {
    throw new Error(`CHROMIUM_EXECUTABLE does not exist: ${executablePath}`);
  }
  browser = await chromium.launch({
    headless: true,
    ...(executablePath ? { executablePath } : {}),
  });

  const page = await browser.newPage();
  const pageErrors = [];
  page.on("pageerror", (e) => pageErrors.push(e.message || String(e)));
  await page.goto(baseUrl);

  const result = await page.evaluate(async () => {
    const fixture = await (await fetch("/test/fixtures/fixture-create-collection.json")).json();
    const masterFixture = await (await fetch("/test/fixtures/fixture-master-secret.json")).json();
    const { createWorkerClient, ProverError } = await import("/dist/index.js");

    function hexToBytes(hex) {
      const out = new Uint8Array(hex.length / 2);
      for (let i = 0; i < out.length; i++) {
        out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
      }
      return out;
    }

    function bytesToHex(bytes) {
      return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    }

    function buildSinglePagePaymentOp(ownerBytes, recipientBytes, fee = 1_000_000n, inputAmount = 5_000_000n) {
      const buf = new Uint8Array(323);
      const view = new DataView(buf.buffer);
      let off = 0;
      buf.fill(0x11, off, off + 32);
      off += 32;
      view.setBigUint64(off, fee, true);
      off += 8;
      buf.set(ownerBytes, off);
      off += 32;
      view.setUint32(off, 5, true);
      view.setBigUint64(off + 4, inputAmount, true);
      view.setBigUint64(off + 12, 9n, true);
      off += 8 * 20;
      view.setUint32(off, 6, true);
      view.setBigUint64(off + 4, inputAmount - fee, true);
      buf.set(recipientBytes, off + 12);
      off += 2 * 44;
      view.setUint16(off, 1 | (1 << 8) | (1 << 10) | (1 << 11), true);
      off += 2;
      buf[off] = 0;
      return { pages_hex: bytesToHex(buf), opening_hex: null, call_height: null };
    }

    async function captureError(promise) {
      try {
        await promise;
        return null;
      } catch (err) {
        return {
          isProverError: err instanceof ProverError,
          code: err?.code ?? null,
          message: err?.message ?? "",
          detail: err?.detail ?? null,
        };
      }
    }

    const crossOriginIsolated = globalThis.crossOriginIsolated;
    const worker = createWorkerClient();
    const errorChecks = {};
    try {
      const info = await worker.getSdkInfo();
      const constants = await worker.getConstants();
      const secretBytes = hexToBytes(fixture.secret_hex);
      const secretSnapshot = new Uint8Array(secretBytes);
      const masterBytes = hexToBytes(masterFixture.master_hex);

      const generated = await worker.generateSecret();
      const genValid = await worker.validateSecret(generated);
      const badValid = await worker.validateSecret(new Uint8Array(31));

      const addrFromBytes = await worker.deriveAddress(secretBytes);
      const addrFromHex = await worker.deriveAddress(fixture.secret_hex);
      const callerUnchanged =
        secretBytes.byteLength === 32 &&
        secretBytes.every((b, i) => b === secretSnapshot[i]);

      const masterRawAddr = await worker.deriveAddress(masterBytes);
      const masterAddr0 = await worker.deriveAddressFromMaster(masterBytes, 0);
      const masterAddr1 = await worker.deriveAddressFromMaster(masterBytes, 1);
      const masterAddrMax = await worker.deriveAddressFromMaster(masterBytes, 99_999);

      const stmt = await worker.nativePlanStatement(fixture.operation_plan);
      const roundtripAddr = await worker.fieldsAddress(stmt.address[0], stmt.address[1]);

      const manifestHash = await worker.hashMetadataManifest(fixture.manifest);
      const canonicalManifest = await worker.manifestCanonicalBytes(fixture.manifest);
      const checkedManifest = await worker.checkedMetadataManifest(fixture.manifest);
      const imgBytes = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]);
      const imgHash = await worker.hashImageBytes(imgBytes);
      const imgUnchanged = imgBytes.byteLength === 8 && imgBytes[0] === 137;
      const websiteOk = await worker.validWebsite("https://parano1d.org");
      const websiteBad = await worker.validWebsite("http://parano1d.org");

      const parentBytes = hexToBytes(fixture.operation_plan.native_plan.parent_header_hex);
      const parsedHeader = await worker.parseBlockHeader(parentBytes);
      const hdrId = await worker.blockId(parentBytes);
      const rpcHeaderBytes = await worker.headerFromRpc({
        prev_hash: parsedHeader.prev_block_hash,
        state_root: parsedHeader.state_root,
        tx_root: parsedHeader.tx_root,
        timestamp: parsedHeader.timestamp,
        height: parsedHeader.height,
        miner: parsedHeader.miner_address,
        nonce_hex: parsedHeader.nonce_hex,
        difficulty_target: parsedHeader.difficulty_target,
        log_slots: parsedHeader.log_slots,
        active_slot_count: parsedHeader.active_slot_count,
        alloc_counter: parsedHeader.alloc_counter,
        hash: fixture.operation_plan.expected_parent_hash,
      });

      // Concurrent Promise.all stress check (FIFO serialized inside worker)
      const concurrent = await Promise.all([
        worker.getSdkInfo(),
        worker.deriveAddress(secretBytes),
        worker.deriveAddressFromMaster(masterBytes, 0),
        worker.deriveAddressFromMaster(masterBytes, 1),
        worker.hashMetadataManifest(fixture.manifest),
        worker.hashImageBytes(imgBytes),
        worker.validateHistoryDigest("a".repeat(64)),
      ]);

      // Real NOIDNT21 prove + verify
      const p0 = performance.now();
      const proven = await worker.proveNativeIntent(secretBytes, fixture.operation_plan);
      const proveMs = performance.now() - p0;

      const v0 = performance.now();
      const verified = await worker.verifyAuthorizedIntent(
        proven.authorized_intent_hex,
        fixture.operation_plan,
      );
      const verifyMs = performance.now() - v0;

      // Tamper rejection + cross-verifier rejection
      const authBytes = hexToBytes(proven.authorized_intent_hex);
      const tampered = new Uint8Array(authBytes);
      tampered[tampered.length - 1] ^= 0x01;
      const tamperedResult = await worker.verifyAuthorizedIntent(tampered, fixture.operation_plan);
      const wrongVerifier = await worker.verifyIntent(authBytes, 280_000);

      // MasterSecret index 0 prove + verify
      const m0 = performance.now();
      const masterProven = await worker.proveNativeIntentFromMaster(
        masterBytes,
        0,
        masterFixture.operation_plan,
      );
      const masterProveMs = performance.now() - m0;
      const masterVerified = await worker.verifyAuthorizedIntent(
        masterProven.authorized_intent_hex,
        masterFixture.operation_plan,
      );

      // Staged 0xA3 PagedSpendIntent inside worker
      const recStmt = await worker.nativePlanStatement(masterFixture.operation_plan);
      const payOp = buildSinglePagePaymentOp(
        hexToBytes(stmt.address[0] + stmt.address[1]),
        hexToBytes(recStmt.address[0] + recStmt.address[1]),
      );
      const s0 = performance.now();
      const prepId = await worker.prepareOperation(secretBytes, payOp);
      const begun = await worker.beginPrepared(prepId);
      const parsedJob = await worker.parseJob(begun.job_bytes);
      const jobProof = await worker.proveJob(begun.job_bytes);
      const spendBytes = await worker.finishPending(begun.pending_id, jobProof);
      const stagedMs = performance.now() - s0;
      const spendVerified = await worker.verifyIntent(spendBytes, 280_000);
      const spendWrongVerifier = await worker.verifyAuthorizedIntent(
        spendBytes,
        fixture.operation_plan,
      );

      const dropId = await worker.prepareOperation(secretBytes, payOp);
      const droppedFirst = await worker.dropHandle(dropId);
      const droppedSecond = await worker.dropHandle(dropId);
      await worker.clearState();

      // ProverError preservation across postMessage
      errorChecks.invalidSecret = await captureError(worker.deriveAddress(new Uint8Array(16)));
      errorChecks.invalidMaster = await captureError(worker.deriveAddressFromMaster(new Uint8Array(16), 0));
      errorChecks.invalidIndex = await captureError(worker.deriveAddressFromMaster(masterBytes, 100_000));
      errorChecks.invalidHex = await captureError(worker.deriveAddress("zz".repeat(32)));
      errorChecks.invalidMedia = await captureError(
        worker.validateManifest({ ...fixture.manifest, extra: true }),
      );
      errorChecks.invalidHistory = await captureError(
        worker.validateHistory(
          {
            schema: 1,
            chain: "a".repeat(64),
            asset: "b".repeat(64),
            through: { height: 100, hash: "1".repeat(64), prev_hash: "0".repeat(64), timestamp: 1 },
            blocks: [],
          },
          "A".repeat(64),
          "b".repeat(64),
          100,
        ),
      );
      errorChecks.invalidHeader = await captureError(worker.parseBlockHeader(new Uint8Array(10)));
      errorChecks.invalidHandle = await captureError(worker.beginPrepared(999_999));
      errorChecks.invalidPlan = await captureError(
        worker.nativePlanStatement({ ...fixture.operation_plan, extra: true }),
      );
      errorChecks.planMismatch = await captureError(
        worker.proveNativeIntentFromMaster(masterBytes, 1, masterFixture.operation_plan),
      );
      errorChecks.sizeLimit = await captureError(
        worker.validateManifest({
          schema: 1,
          kind: "nft",
          name: "Too Big",
          image: {
            hash: imgHash,
            media_type: "image/png",
            width: 512,
            height: 512,
            bytes: constants.max_image_bytes + 1,
          },
        }),
      );

      // dispose() rejects in-flight (already posted into worker queue) and subsequent calls with WORKER_DISPOSED
      const inFlightPromise = worker.proveNativeIntent(secretBytes, fixture.operation_plan);
      await Promise.resolve();
      worker.dispose();
      const inFlightError = await captureError(inFlightPromise);
      const afterDisposeError = await captureError(worker.getSdkInfo());
      const afterDisposeValidateError = await captureError(worker.validateSecret(secretBytes));

      return {
        crossOriginIsolated,
        info,
        genLen: generated.byteLength,
        genValid,
        badValid,
        addrFromBytes,
        addrFromHex,
        expectedAddr: fixture.expected_address,
        callerUnchanged,
        masterRawAddr,
        expectedMasterRawAddr: masterFixture.raw_spend_address,
        masterAddr0,
        expectedMasterAddr0: masterFixture.index_0_address,
        masterAddr1,
        expectedMasterAddr1: masterFixture.index_1_address,
        masterAddrMax,
        expectedMasterAddrMax: masterFixture.index_99999_address,
        roundtripAddr,
        manifestHash,
        expectedManifestHash: fixture.expected_metadata_hash,
        canonicalEndsWithLf: canonicalManifest[canonicalManifest.length - 1] === 0x0a,
        checkedHash: checkedManifest.metadata_hash,
        imgHashMatches: /^[0-9a-f]{64}$/.test(imgHash),
        imgUnchanged,
        websiteOk,
        websiteBad,
        hdrId,
        expectedParentHash: fixture.operation_plan.expected_parent_hash,
        rpcRoundtripOk:
          rpcHeaderBytes.byteLength === parentBytes.byteLength &&
          rpcHeaderBytes.every((b, i) => b === parentBytes[i]),
        concurrent,
        proveMs,
        internalProveMs: proven.proving_ms,
        verifyMs,
        authBytesLen: proven.authorization_bytes_len,
        intentPrefix: proven.authorized_intent_hex.slice(0, 16),
        verified,
        tamperedResult,
        wrongVerifier,
        masterProveMs,
        masterAuthBytesLen: masterProven.authorization_bytes_len,
        masterVerified,
        stagedMs,
        parsedJobAddr: parsedJob.statement.address_bech32,
        spendMarker: spendBytes[0],
        spendVerified,
        spendWrongVerifier,
        droppedFirst,
        droppedSecond,
        errorChecks,
        inFlightError,
        afterDisposeError,
        afterDisposeValidateError,
      };
    } finally {
      worker.dispose();
    }
  });

  assert.deepEqual(pageErrors, [], `Unexpected pageerror(s): ${pageErrors.join("; ")}`);
  assert.equal(result.crossOriginIsolated, false);
  assert.equal(result.info.simd128, true);
  assert.equal(result.info.threads, 1);
  assert.equal(result.genLen, 32);
  assert.equal(result.genValid, true);
  assert.equal(result.badValid, false);
  assert.equal(result.addrFromBytes, result.expectedAddr);
  assert.equal(result.addrFromHex, result.expectedAddr);
  assert.equal(result.callerUnchanged, true);
  assert.equal(result.masterRawAddr, result.expectedMasterRawAddr);
  assert.equal(result.masterAddr0, result.expectedMasterAddr0);
  assert.equal(result.masterAddr1, result.expectedMasterAddr1);
  assert.equal(result.masterAddrMax, result.expectedMasterAddrMax);
  assert.equal(result.roundtripAddr, result.expectedAddr);
  assert.equal(result.manifestHash, result.expectedManifestHash);
  assert.equal(result.canonicalEndsWithLf, true);
  assert.equal(result.checkedHash, result.expectedManifestHash);
  assert.equal(result.imgHashMatches, true);
  assert.equal(result.imgUnchanged, true);
  assert.equal(result.websiteOk, true);
  assert.equal(result.websiteBad, false);
  assert.equal(result.hdrId, result.expectedParentHash);
  assert.equal(result.rpcRoundtripOk, true);

  assert.equal(result.concurrent[0].upstream_commit, "6ecef54dc40a7eed96be1a5481ed744592928b60");
  assert.equal(result.concurrent[1], result.expectedAddr);
  assert.equal(result.concurrent[2], result.expectedMasterAddr0);
  assert.equal(result.concurrent[3], result.expectedMasterAddr1);
  assert.equal(result.concurrent[4], result.expectedManifestHash);
  assert.match(result.concurrent[5], /^[0-9a-f]{64}$/);
  assert.equal(result.concurrent[6], true);

  assert.equal(result.intentPrefix, "4e4f49444e543231");
  assert.equal(result.verified.valid, true, result.verified.error ?? "verify failed");
  assert.equal(result.verified.error_code, null);
  assert.equal(result.tamperedResult.valid, false);
  assert.equal(result.tamperedResult.error_code, "VERIFICATION_FAILED");
  assert.equal(result.wrongVerifier.valid, false);
  assert.equal(result.wrongVerifier.error_code, "INVALID_INTENT");

  assert.equal(result.masterVerified.valid, true, result.masterVerified.error ?? "master verify failed");
  assert.equal(result.parsedJobAddr, result.expectedAddr);
  assert.equal(result.spendMarker, 0xa3);
  assert.equal(result.spendVerified.valid, true, result.spendVerified.error ?? "0xA3 verify failed");
  assert.equal(result.spendWrongVerifier.valid, false);
  assert.equal(result.spendWrongVerifier.error_code, "INVALID_INTENT");
  assert.equal(result.droppedFirst, true);
  assert.equal(result.droppedSecond, false);

  const expectedCodes = {
    invalidSecret: "INVALID_SECRET",
    invalidMaster: "INVALID_MASTER_SECRET",
    invalidIndex: "INVALID_INDEX",
    invalidHex: "INVALID_HEX",
    invalidMedia: "INVALID_MEDIA",
    invalidHistory: "INVALID_HISTORY",
    invalidHeader: "INVALID_HEADER",
    invalidHandle: "INVALID_HANDLE",
    invalidPlan: "INVALID_PLAN",
    planMismatch: "PLAN_MISMATCH",
    sizeLimit: "SIZE_LIMIT_EXCEEDED",
  };
  for (const [key, code] of Object.entries(expectedCodes)) {
    const check = result.errorChecks[key];
    assert.ok(check?.isProverError, `${key}: expected ProverError across postMessage`);
    assert.equal(check.code, code, `${key}: expected ${code}, got ${check.code} (${check.message})`);
  }

  for (const [label, check] of [
    ["inFlight", result.inFlightError],
    ["afterDispose", result.afterDisposeError],
    ["afterDisposeValidate", result.afterDisposeValidateError],
  ]) {
    assert.ok(check?.isProverError, `${label}: expected ProverError`);
    assert.equal(check.code, "WORKER_DISPOSED", `${label}: expected WORKER_DISPOSED, got ${check.code}`);
  }

  console.log(
    `[CHROMIUM WORKER WASM] crossOriginIsolated=${result.crossOriginIsolated} ` +
      `prove=${result.proveMs.toFixed(1)}ms (internal=${result.internalProveMs.toFixed(1)}ms) ` +
      `verify=${result.verifyMs.toFixed(1)}ms auth_bytes=${result.authBytesLen} ` +
      `master_prove=${result.masterProveMs.toFixed(1)}ms staged_0xA3=${result.stagedMs.toFixed(1)}ms`,
  );
} finally {
  if (browser) await browser.close();
  server.close();
}
