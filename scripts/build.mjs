// SPDX-License-Identifier: Apache-2.0

import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");
const rustDir = path.join(root, "rust");
const pkgDir = path.join(root, "pkg");
const distDir = path.join(root, "dist");
const wasmArtifact = path.join(
  rustDir,
  "target",
  "wasm32-unknown-unknown",
  "release",
  "parano1d_prover_wasm.wasm",
);
const pkgWasm = path.join(pkgDir, "parano1d_prover_wasm_bg.wasm");
const pkgJs = path.join(pkgDir, "parano1d_prover_wasm.js");

const REQUIRED_DIST_FILES = [
  path.join(distDir, "index.js"),
  path.join(distDir, "index.d.ts"),
  path.join(distDir, "worker-entry.js"),
  path.join(distDir, "worker-entry.d.ts"),
  pkgJs,
  path.join(pkgDir, "parano1d_prover_wasm.d.ts"),
  pkgWasm,
];

function fail(message) {
  console.error(`[build] ${message}`);
  process.exit(1);
}

function run(cmd, args, options = {}) {
  const result = spawnSync(cmd, args, {
    cwd: options.cwd ?? root,
    env: options.env ?? process.env,
    stdio: "inherit",
    shell: false,
  });
  if (result.error) {
    if (result.error.code === "ENOENT") {
      fail(`Required tool "${cmd}" was not found on PATH.`);
    }
    fail(`Failed to execute "${cmd}": ${result.error.message}`);
  }
  if (result.status !== 0) {
    const code = result.status ?? 1;
    fail(`"${cmd} ${args.join(" ")}" exited with code ${code}.`);
  }
}

function appendRustFlag(existing, required) {
  const trimmed = (existing ?? "").trim();
  if (!trimmed) return required;
  if (trimmed.includes(required)) return trimmed;
  return `${trimmed} ${required}`;
}

function buildRustFlags(existing) {
  let flags = (existing ?? "").trim();
  if (!flags.includes("+simd128")) {
    flags = appendRustFlag(flags, "-C target-feature=+simd128");
  }
  const home = os.homedir();
  const cargoHome = process.env.CARGO_HOME || path.join(home, ".cargo");
  const rustupHome = process.env.RUSTUP_HOME || path.join(home, ".rustup");
  const remaps = [
    [home, "/user"],
    [cargoHome, "/cargo"],
    [rustupHome, "/rustup"],
    [root, "/src"],
  ];
  for (const [from, to] of remaps) {
    flags = appendRustFlag(flags, `--remap-path-prefix=${from}=${to}`);
  }
  return flags;
}

function formatBytes(bytes) {
  const kib = (bytes / 1024).toFixed(1);
  return `${bytes.toLocaleString("en-US")} B (${kib} KiB)`;
}

function checkToolchainFile() {
  const toolchainPath = path.join(rustDir, "rust-toolchain.toml");
  if (!existsSync(toolchainPath)) {
    fail(`Missing ${toolchainPath}.`);
  }
  const content = readFileSync(toolchainPath, "utf8");
  if (!content.includes('"1.96.0"')) {
    fail(`Expected rust/rust-toolchain.toml to pin channel "1.96.0".`);
  }
}

function buildWasm() {
  checkToolchainFile();
  const cargoBin = process.env.CARGO || "cargo";
  const wasmBindgenBin = process.env.WASM_BINDGEN || "wasm-bindgen";
  const rustflags = buildRustFlags(process.env.RUSTFLAGS);

  console.log("[build] Building single-threaded +simd128 WASM with cargo +1.96.0...");
  run(
    cargoBin,
    ["+1.96.0", "build", "--release", "--target", "wasm32-unknown-unknown"],
    {
      cwd: rustDir,
      env: { ...process.env, RUSTFLAGS: rustflags },
    },
  );

  if (!existsSync(wasmArtifact)) {
    fail(`Expected compiled WASM artifact at ${wasmArtifact}.`);
  }

  console.log("[build] Generating web bindings with wasm-bindgen...");
  run(wasmBindgenBin, ["--target", "web", "--out-dir", pkgDir, wasmArtifact], {
    cwd: root,
  });

  if (!existsSync(pkgWasm) || !existsSync(pkgJs)) {
    fail("wasm-bindgen did not produce expected pkg/ artifacts.");
  }

  const glue = readFileSync(pkgJs, "utf8");
  if (glue.includes("SharedArrayBuffer") || glue.includes("Atomics")) {
    fail("Generated pkg/parano1d_prover_wasm.js unexpectedly references SharedArrayBuffer or Atomics.");
  }

  const rawBytes = readFileSync(pkgWasm);
  const gzipped = gzipSync(rawBytes, { level: 9 });
  console.log(
    `[build] pkg/parano1d_prover_wasm_bg.wasm: raw ${formatBytes(rawBytes.length)}, gzip ${formatBytes(gzipped.length)}`,
  );
}

function runTsc(extraArgs) {
  const tscBin = process.env.TSC || "tsc";
  const tsconfigPath = path.join(root, "tsconfig.json");
  if (!existsSync(tsconfigPath)) {
    fail(`Missing ${tsconfigPath}.`);
  }
  run(tscBin, ["-p", tsconfigPath, ...extraArgs], { cwd: root });
}

function buildTs() {
  console.log("[build] Compiling TypeScript declarations and ESM output...");
  runTsc([]);
}

function typecheck() {
  console.log("[build] Running TypeScript typecheck...");
  runTsc(["--noEmit"]);
}

function checkDist() {
  const missing = REQUIRED_DIST_FILES.filter((file) => !existsSync(file));
  if (missing.length > 0) {
    fail(
      `Missing build artifacts:\n${missing.map((f) => `  - ${path.relative(root, f)}`).join("\n")}\nRun "npm run build" first.`,
    );
  }
  const wasmSize = statSync(pkgWasm).size;
  if (wasmSize === 0) {
    fail("pkg/parano1d_prover_wasm_bg.wasm is empty.");
  }
  console.log(`[build] Verified ${REQUIRED_DIST_FILES.length} required dist/ and pkg/ artifacts.`);
}

const args = process.argv.slice(2);
if (args.length > 1) {
  fail(`Unexpected arguments: ${args.join(" ")}. Expected one of --wasm, --ts, --typecheck, --check-dist.`);
}

switch (args[0]) {
  case undefined:
    buildWasm();
    buildTs();
    break;
  case "--wasm":
    buildWasm();
    break;
  case "--ts":
    buildTs();
    break;
  case "--typecheck":
    typecheck();
    break;
  case "--check-dist":
    checkDist();
    break;
  default:
    fail(`Unknown flag "${args[0]}". Expected one of --wasm, --ts, --typecheck, --check-dist.`);
}
