---
name: fora-ui-deploy
description: >-
  Checklist for verifying, building CSS, deploying UI-only changes to Freenet
  without rebuilding contract WASMs, and committing cleanly in Fora.
  Use when shipping UI changes in `ui/`.
---

# Fora UI Verification & Deploy Runbook

Follow this sequence whenever modifying `ui/` without changing contract or delegate Rust crates.

## 1. Static Check & Unit Tests

Run the WASM target compile check and both native UI unit test suites (default and `--features example-data`, matching CI `rust.yml`):

```bash
cargo check --locked -p fora-ui --target wasm32-unknown-unknown
cargo test --locked -p fora-ui --bin fora-ui
cargo test --locked -p fora-ui --bin fora-ui --features example-data
```

Confirm zero compile errors and all unit tests pass before building the bundle (the test suite also enforces 14-language i18n catalog completeness across `ui/i18n/en.json` and `ui/public/i18n/*.json`).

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
