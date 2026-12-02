---
name: plaza-new-contract
description: >-
  Step-by-step procedure for adding a new isolated Freenet contract to
  FreeTalk-Plaza without altering existing contract/delegate WASM hashes,
  including reproducible `wasm-tool` builds, lazy WASM loading in `ui/`, and
  deterministic CRDT state caps. Use when designing or implementing a new
  Freenet contract crate in this repository.
---

# Adding an Isolated Freenet Contract in FreeTalk-Plaza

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

## 3. Register Reproducible WASM Build in `tools/wasm-tool`

1. Add the new contract entry to `tools/wasm-tool/src/main.rs` (`watch_paths` pointing only to `<feature>-core/` and `<feature>-contract/`, output to `ui/public/contracts/plaza_<feature>_contract.wasm`).
2. Build **only** the new contract reproducibly so existing WASMs remain untouched:
   ```bash
   cargo run --manifest-path tools/wasm-tool/Cargo.toml -- sync --only plaza-<feature>-contract
   ```
3. Run `git status --short` and verify **only** the new `.wasm` file appears under `ui/public/contracts/`.

## 4. Wire Lazy WASM Loading in `ui/`

All contract/delegate WASMs are fetched lazily at runtime and verified against build-time BLAKE3 hashes:
1. Add the new WASM asset to `ui/build.rs` so its expected BLAKE3 hash is emitted at build time.
2. Add a corresponding variant to `WasmAsset` in `ui/src/constants.rs`.
3. Add a dedicated contract client module under `ui/src/components/app/<feature>_contract.rs` using the lazy asset loader.

## 5. Verification Before Commit

- Run unit tests for `<feature>-core`, `<feature>-contract`, and `plaza-ui`:
  ```bash
  cargo test --locked -p plaza-<feature>-core
  cargo test --manifest-path <feature>-contract/Cargo.toml --locked
  cargo check --locked -p plaza-ui --target wasm32-unknown-unknown
  cargo test --locked -p plaza-ui --bin plaza-ui
  ```
- Run `cargo make check-migration` to confirm no delegate registries were broken.
- Stage files explicitly by name (never `git add -A`/`.`/`-u`).
