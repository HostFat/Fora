---
name: fora-new-contract
description: >-
  Step-by-step procedure for adding a new isolated Freenet contract to
  Fora without altering existing contract/delegate WASM hashes,
  including reproducible `wasm-tool` builds, lazy WASM loading in `ui/`, and
  deterministic CRDT state caps. Use when designing or implementing a new
  Freenet contract crate in this repository.
---

# Adding an Isolated Freenet Contract in Fora

Use the `directory-core` + `directory-contract` architecture as the canonical reference whenever introducing a new Freenet contract.

## 1. Keep Existing Contracts Byte-Identical

- **Do not** add new contract types to `common/` if existing contracts do not need them. Editing `common/` changes `watch_paths` and can trigger unintended rebuilds/re-keying of existing contracts and delegates.
- Instead, create two new crates:
  1. `<feature>-core/` (workspace member): pure state types, validation, PoW/anti-spam rules, deterministic CRDT merge & bounded eviction, and unit tests.
  2. `<feature>-contract/` (excluded from root workspace, own `Cargo.lock`, `crate-type = ["cdylib", "rlib"]`): thin `freenet-stdlib` `ContractInterface` wrapper calling `<feature>-core`.

## 2. Enforce Deterministic CRDT & Size Caps

Before wiring UI code, verify the core state satisfies Freenet CRDT invariants:
- Hard byte cap on serialized CBOR state, summaries, and deltas.
- Deterministic eviction/pruning so `merge(a, b) == merge(b, a)` (commutativity), `merge(a, a) == a` (idempotence), and fixpoint convergence hold under any merge order.
- Signed tombstones where deletion/delisting must prevent stale state resurrection.
- Sybil/spam resistance (e.g., domain-separated BLAKE3 PoW) for permissionless writes.
- Unit tests in `<feature>-core` and `<feature>-contract` proving merge commutativity, idempotence, cap enforcement, and rejection of invalid signatures/PoW.

### Incremental Signature Verification & `update_validates` (from `dapp-builder` v1.45.1)

Every peer hosting a contract executes `update_state` on every update. With hybrid post-quantum signatures (`Ed25519 + ML-DSA-65`), re-verifying the entire state on every update burns massive CPU on host nodes:
- **`update_state` verifies only newly added records:** treat the stored `state` argument as already validated by the node and memoize verified records keyed on `(check_kind, verifying_key, signed_bytes_or_hash, signature)` — **never** on record ID alone (a forged record reusing an existing ID must never skip verification).
- **Keep `validate_state` a full verification** for unseen states.
- **Opt in to `#[contract(update_validates)]`** (`freenet-stdlib >= 0.12.2`, `freenet-macros >= 0.3.2`, honored by `freenet-core >= 0.2.167`) once a unit test proves `update_state` treats every `UpdateData` (including full state) as untrusted and rejects any output that would fail `validate_state`.
- **Compile signature/hash crates at `opt-level = 3`** in `<feature>-contract/Cargo.toml` (`[profile.release.package.ed25519-dalek]`, `curve25519-dalek`, `blake3`, `ml-dsa`, `slh-dsa`, `sha2`, `freenet-crypto`) while keeping the contract itself at `opt-level = "z"`.
- **Test the verification cost, not just correctness:** assert in a unit test that adding 1 new signed record performs O(1) signature checks rather than O(N), and fuzz/compare the memoized path against full `validate_state` (including duplicates and corrupted signatures).
- **Never apply `#[contract(update_validates)]` or profile changes to already-deployed contracts casually** — both alter WASM bytes and re-key the contract; apply them only on brand-new contracts or planned migrations with legacy carry-forward.

## 3. Register Reproducible WASM Build in `tools/wasm-tool`

1. Add the new contract entry to `tools/wasm-tool/src/main.rs` (`watch_paths` pointing only to `<feature>-core/` and `<feature>-contract/`, output to `ui/public/contracts/fora_<feature>_contract.wasm`).
2. Build **only** the new contract reproducibly so existing WASMs remain untouched:
   ```bash
   cargo run --manifest-path tools/wasm-tool/Cargo.toml -- sync --only fora-<feature>-contract
   ```
3. Run `git status --short` and verify **only** the new `.wasm` file appears under `ui/public/contracts/`.

## 4. Wire Lazy WASM Loading & Extension Container Packaging

All contract/delegate WASMs are fetched lazily at runtime and verified against build-time BLAKE3 hashes. For a new isolated `ext` contract, register it in all of the following places:
1. `Cargo.toml` (`members`, `exclude`, `[workspace.dependencies]`) and `ui/Cargo.toml` (for `<feature>-core`).
2. `ui/build.rs` so its expected BLAKE3 hash is emitted at build time.
3. `ui/src/constants.rs`: add a variant to `WasmAsset`, include it in `WasmAsset::ALL`, and mark it in `is_extension_contract()` so it routes to the immutable `ext` contracts container.
4. `deploy-fast.ps1`: add the artifact to `$wasmArtifacts` and `$extContractWasmNames`.
5. `scripts/verify-fora-container.py`: add the filename to `CONTRACT_WASMS` and `EXT_CONTRACT_WASMS`.
6. `.github/workflows/rust.yml`: add watch patterns and contract unit tests to CI.
7. Add a dedicated contract client module under `ui/src/components/app/<feature>_contract.rs` using the lazy asset loader.

## 5. Web-Served Contracts (`/v1/contract/web/<id>/`)

- `freenet-core` serves any contract whose state uses native `WebApp` framing (`[meta_len: u64 BE][meta][web_len: u64 BE][tar_xz]`, including `meta_len = 0`) regardless of `code_hash` (Wasmtime limits: 256 MiB RAM, 50 MiB state, ~5s timeout).
- For content-addressed web pages (`fora-media-page-contract`), verify magic bytes, `SHA-256`, and deterministic `index.html` in streaming inside `validate_state` to prevent squatting and XSS.
- Inside sandboxed web-container HTML: use `target="_top" rel="noopener"` for cross-contract links, never accept an arbitrary target container ID from URL params (anti-phishing), render optional URL text strictly via `textContent`, and pass optional context in query params (`?t=&r=&l=`) so `https://freenet.org/open/#<CID>/?...` keeps a single `#`.

## 6. Verification Before Commit

- Run unit tests for `<feature>-core`, `<feature>-contract`, and `fora-ui`:
  ```bash
  cargo test --locked -p fora-<feature>-core
  cargo test --manifest-path <feature>-contract/Cargo.toml --locked
  cargo check --locked -p fora-ui --target wasm32-unknown-unknown
  cargo test --locked -p fora-ui --bin fora-ui
  ```
- Run `cargo make check-migration` (or directly `cargo run --manifest-path tools/wasm-tool/Cargo.toml -- check`) to confirm no delegate registries were broken.
- Stage files explicitly by name (never `git add -A`/`.`/`-u`).
