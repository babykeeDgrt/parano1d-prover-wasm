# parano1d-prover-wasm

Single-threaded `+simd128` WebAssembly authorization prover, verifier, and validation library for Parano1d v2.1.

Wraps `parano1d-authorization` from `ignotusnemo/parano1d-sdk` at pinned commit `6ecef54dc40a7eed96be1a5481ed744592928b60` (`protocol_version: "2.1.0"`, `owner_authorization_version: 4`).

## Compatibility

- Protocol version: `2.1.0`
- Owner authorization version: `4`
- Upstream SDK commit: `6ecef54dc40a7eed96be1a5481ed744592928b60`
- Node.js: `>=20`
- Browsers: modern ES module and WebAssembly SIMD environments; requires no `SharedArrayBuffer`, COOP, or COEP headers (`crossOriginIsolated` may be `false`).
- Rust toolchain: pinned to `1.96.0` in `rust/rust-toolchain.toml` with target `wasm32-unknown-unknown`

## Installation

```sh
npm install parano1d-prover-wasm
```

Package exports are strict:

- `parano1d-prover-wasm`: direct API, `init()`, `createWorkerClient()`, `ProverError`, constants, and TypeScript types
- `parano1d-prover-wasm/worker`: dedicated ES module Web Worker entrypoint
- `parano1d-prover-wasm/pkg/parano1d_prover_wasm.js`: generated `wasm-bindgen` JS glue
- `parano1d-prover-wasm/pkg/parano1d_prover_wasm_bg.wasm`: compiled single-threaded `+simd128` WebAssembly module

## Usage

### Direct mode (Node.js or main thread)

Call `await init()` once, then invoke direct functions synchronously. Calling any direct function before `init()` resolves throws `ProverError` with code `NOT_INITIALIZED`.

```ts
import {
  init,
  generateSecret,
  deriveAddress,
  proveNativeIntent,
  verifyAuthorizedIntent,
  clearState,
} from "parano1d-prover-wasm";

await init();
const secret = generateSecret();
try {
  const address = deriveAddress(secret);
  const proved = proveNativeIntent(secret, operationPlan);
  const verified = verifyAuthorizedIntent(proved.authorized_intent_hex, operationPlan);
  console.log(address, verified.valid);
} finally {
  secret.fill(0);
  clearState();
}
```

### Worker mode (browser)

```ts
import { createWorkerClient } from "parano1d-prover-wasm";

const client = createWorkerClient();
try {
  const proved = await client.proveNativeIntent(secretBytes, operationPlan);
  const check = await client.verifyAuthorizedIntent(
    proved.authorized_intent_hex,
    operationPlan,
  );
  console.log(check.valid);
} finally {
  client.dispose();
}
```

`createWorkerClient()` serializes requests in FIFO order inside the worker so concurrent `Promise.all` calls never race on WASM state. Calling `dispose()` clears Rust handles best-effort, terminates the worker, and rejects in-flight and subsequent calls with `ProverError` code `WORKER_DISPOSED`.

## API surface

- Metadata and constants: `init`, `isInitialized`, `getSdkInfo`, `getConstants`, `MAX_ADDRESS_INDEX`, `validateAddressIndex`
- Wallet keys: `generateSecret`, `validateSecret`, `deriveAddress`, `fieldsAddress`
- Master derivation (`parano1d@v2.1.0` wallet port): `deriveAddressFromMaster`, `prepareOperationFromMaster`, `proveNativeIntentFromMaster` (derived spend secrets stay strictly inside WASM and are never exposed to JS)
- Media: `validateManifest`, `manifestCanonicalBytes`, `hashMetadataManifest`, `checkedMetadataManifest`, `hashImageBytes`, `validWebsite`
- History: `validateHistoryDigest`, `priceValue`, `priceValid`, `priceCmp`, `candleRecord`, `candleValid`, `headerValid`, `validateHistory`
- Native header, receipt, and view: `parseBlockHeader`, `hashBlockHeader`, `blockId`, `semanticHeaderId`, `headerFromRpc`, `buildReceipt`, `inspectHolding`, `inspectItems`
- Operations: `operationPages`, `operationOpening`, `operationStatement`, `operationReview`, `operationEncodeIntent`, `nativePlanStatement`, `nativePlanReview`, `nativePlanEncodeIntent`, `walletOperationStatement`, `walletOperationReview`, `walletOperationEncodeIntent`
- Staged proving: `prepareOperation`, `prepareOperationFromMaster`, `beginPrepared`, `parseJob`, `proveJob`, `finishPending`, `dropHandle`, `clearState`
- One-shot proving: `proveOperation`, `proveNativeIntent`, `proveNativeIntentFromMaster`
- Verification: `verifyIntent`, `verifyAuthorizedIntent`
- Errors: `ProverError`, `parseWasmError`, `serializeProverError`, `isProverErrorCode`

## Verification split: `verifyIntent` vs `verifyAuthorizedIntent`

- `verifyIntent(intent, expectedHeight)` mirrors upstream `parano1d_authorization::verify_intent` and verifies only `NOIDV2TX` (`ObjectIntent`) and `0xA3` (`PagedSpendIntent`) wire formats. It rejects `NOIDNT21` and `NOIDTO21` with `error_code: "INVALID_INTENT"`. Returns `{ valid, txid, error, error_code }`.
- `verifyAuthorizedIntent(intent, operationPlan)` verifies only `NOIDNT21` (`NativeIntent`, including financial operations with `NftRoundContext`) and `NOIDTO21` (`TradeOwnerIntent`) wire formats against the supplied `NativeOperationPlan`. It rejects `NOIDV2TX`, `0xA3`, and mismatched magic with `error_code: "INVALID_INTENT"`. Returns `{ valid, intent_id, owner, intent_kind, error, error_code }`.

## `MasterSecret` origin

`MasterSecret` derivation (`deriveAddressFromMaster`, `prepareOperationFromMaster`, `proveNativeIntentFromMaster`) is a local port of `ignotusnemo/parano1d@848209d5db75137483cb41a94b310ad11463473f` (`noid_node/src/wallet/keystore.rs:75-93`). It is not part of `parano1d-sdk` (`parano1d_authorization`). Valid address indices are integers `0..=99_999`. Derived spend secrets remain inside WASM and are zeroized on drop.

## Security model

- Single-threaded `+simd128` execution avoids `SharedArrayBuffer`, `Atomics`, and COOP/COEP requirements.
- Secret parameters accept both `Uint8Array` (32 bytes) and hex strings (64 hex characters).
- In Rust, secrets are held in `Zeroizing<[u8; 32]>` wrappers and zeroed on drop.
- In TypeScript (both direct and worker layers), internal temporary `Uint8Array` copies created while decoding or passing secrets are zeroed with `.fill(0)` in `finally` immediately after use.
- In worker mode, image byte copies sent to `hashImageBytes` are zeroed in the worker's `finally` block after hashing, and caller-owned buffers are never detached on transfer.
- Callers remain responsible for zeroing their own secret `Uint8Array` buffers; JavaScript strings are immutable and cannot be overwritten in memory.
- Staged proving state (`Prepared`, `Pending`) stays inside Rust behind opaque numeric handles. Call `dropHandle(handle)` to release individual handles and `clearState()` (or `worker.dispose()`) to drop all retained state.

## Known differences vs `@parano1d/sdk`

- `Trade` nullable keys: `TradeRequest` types `minimum_output`, `slippage_bps`, and `valid_until` as required nullable (`| null`) so callers emit explicit keys matching Rust `serde_json::to_vec` output (which always serializes `None` as `null`). Empirically, Rust `serde 1.0.230` accepts omitted `Option<T>` keys and defaults them to `None` even without `#[serde(default)]`, so the wrapper preserves upstream Rust serde behavior rather than diverging.
- `slippage_bps` upper bound: Rust enforces `slippage_bps < 10_000` (max `9_999`, rejecting `10_000` with `PLAN_MISMATCH`), whereas `@parano1d/sdk` permits `<= 10_000`.
- Field ordering: `plan_id` hashes `serde_json::to_vec(&expected_request)` and `media::Manifest::hash` hashes serialized JSON bytes plus `\n`. Preserve the declared struct field order.
- Hex casing: `history::digest` and `media::digest` require lowercase hex (`[0-9a-f]{64}`). `native::hash`, `Operation::{pages,opening}`, and `header_from_rpc` use `hex::decode`, which accepts both lowercase and uppercase hex.
- `deny_unknown_fields`: enforced on `Operation`, `NativeOperationPlan`, `NativeWalletRequest`, `history::*`, and `media::{Image,Manifest}`; omitted on `NativeClientPlan`, `NativeClientReview`, and `NativePendingQuote`.
- `media::Manifest::validate` validates metadata fields only; it does not inspect PNG bytes or actual pixel dimensions. Invalid format/casing returns `INVALID_MEDIA`, while oversized images (`> 4_194_304` B) or canonical manifests (`> 8_192` B) return `SIZE_LIMIT_EXCEEDED`. Hash raw image bytes separately with `hashImageBytes`.
- `native::view::inspect_holding` requires `NATIVE_CREATION_TAG` (`1n << 62n`) on native asset `creation_id` values for provenance validation; upstream masks only the coinbase bit (`!(1n << 63n)`) when computing `sequence`.
- `history::History::validate` allows an empty `blocks: []` array.

## Error handling

All expected failures throw `ProverError` with a typed `code`, human-readable `message`, and optional `detail` string. Errors crossing the Web Worker `postMessage` boundary preserve `code`, `message`, and `detail` and are reconstructed as `ProverError` instances.

## Build from source

Ensure Rust `1.96.0` (with target `wasm32-unknown-unknown`), `wasm-bindgen` `0.2.129`, and Node.js `>=20` are installed. Prepend `$HOME/.cargo/bin` if Rust tools are installed there:

```sh
export PATH="$HOME/.cargo/bin:$PATH"
npm install
npm run build
npm run typecheck
```

Build behavior:

- `scripts/build.mjs` runs `cargo +1.96.0 build --release --target wasm32-unknown-unknown` from `rust/` with `-C target-feature=+simd128`, then runs `wasm-bindgen --target web --out-dir pkg`.
- `wasm-opt` is intentionally skipped in favor of the Cargo release profile (`opt-level = 3`, `lto = true`, `codegen-units = 1`, `panic = "abort"`).
- All build and typecheck scripts fail closed with a non-zero exit code if `cargo`, `wasm-bindgen`, or `tsc` is missing from `PATH`.
- Raw and gzip sizes of `pkg/parano1d_prover_wasm_bg.wasm` are printed at the end of `build:wasm`.

## Tests

```sh
npm run test:rust
npm run test:unit
PLAYWRIGHT_MODULE=/path/to/playwright npm run test:browser
```

`test:live` (`test/live/pylon-rpc.test.mjs`) is opt-in and skips cleanly unless `PYLON_RPC_URL` and `PYLON_API_KEY` are set in the environment. It never broadcasts transactions.

## License

Apache-2.0. See `LICENSE` and `NOTICE` for upstream attributions.
