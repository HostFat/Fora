---
name: fora-ui-deploy
description: >-
  Checklist for verifying, building CSS, deploying UI-only changes to Freenet
  without rebuilding contract WASMs, and committing cleanly in Fora.
  Use when shipping UI changes in `ui/`.
---

# Fora UI Verification & Deploy Runbook

Follow this sequence whenever modifying `ui/` without changing contract or delegate Rust crates.

## 1. Unit Tests & Static Check

Run the native UI unit test suite with `--features example-data` (which is a strict superset of the default test suite — running all default tests, `example_data`, and 14-language i18n catalog completeness in a single compile/link pass; GitHub Actions CI still tests both default and `--features example-data`):

```bash
cargo test --locked -p fora-ui --bin fora-ui --features example-data
```

When iterating without deploying immediately, run `cargo check --locked -p fora-ui --target wasm32-unknown-unknown`. When proceeding directly to Step 3 (`deploy-fast.ps1`), `dx build` already compiles for `wasm32-unknown-unknown` incrementally, so a separate `cargo check` pass can be skipped.

Confirm zero compile errors and all unit tests pass before building the bundle.

## 2. Rebuild Tailwind CSS

If any Tailwind classes were added or changed in `ui/src/`, rebuild `ui/assets/styles.css` (this also syncs `ui/public/styles.css` and `ui/public/fora_logo.svg` for container-relative mirror loading):

```bash
npm --prefix ui run build:css
```

## 3. Deploy UI Without Rebuilding Contracts

Always skip contract builds for UI-only changes so `ui/public/contracts/*.wasm` stays byte-identical:

- On Windows (PowerShell):
  ```powershell
  .\deploy-fast.ps1 -SkipContractBuild
  ```
  This reuses the cached immutable burn-key contracts container, builds the immutable `mirror-base` Block 1 via pure-Rust `wasm-tool build-mirror-base` (zero Python dependency), and writes `mirror-manifest.json`.
- On Unix/macOS: use the corresponding UI-only deploy command / skip contract rebuilds, never overwriting `ui/public/contracts/*.wasm`.

## 4. Verify Live Container Version & Integrity

After publishing completes:

1. Query `/version.txt` on the target web-container contract from the local Freenet node and confirm it matches the deployed version number printed by the deploy script.
2. Run the container integrity check:
   ```bash
   python3 scripts/verify-fora-container.py <CONTRACT_ID>
   ```
   Confirm `PASS`, all contract & delegate WASMs (currently 27/27) matching source byte-for-byte, and zero external scripts.

## 5. Clean Selective Commit

1. Run `git status --short` and confirm **no** files under `ui/public/contracts/` are modified.
   - If any `.wasm` file was modified unintentionally, restore it immediately:
     `git checkout HEAD -- ui/public/contracts/`
2. Stage **only** the intentionally modified files by explicit path (never `git add -A`, `git add .`, or `git add -u`).
3. Commit with a clear message and push only when requested or part of the established workflow.
