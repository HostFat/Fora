---
name: plaza-ui-deploy
description: >-
  Checklist for verifying, building CSS, deploying UI-only changes to Freenet
  without rebuilding contract WASMs, and committing cleanly in FreeTalk-Plaza.
  Use when shipping UI changes in `ui/`.
---

# FreeTalk-Plaza UI Verification & Deploy Runbook

Follow this sequence whenever modifying `ui/` without changing contract or delegate Rust crates.

## 1. Static Check & Unit Tests

Run both the WASM target compile check and the native UI unit test suite:

```bash
cargo check --locked -p plaza-ui --target wasm32-unknown-unknown
cargo test --locked -p plaza-ui --bin plaza-ui
```

Confirm zero compile errors and all unit tests pass before building the bundle.

## 2. Rebuild Tailwind CSS

If any Tailwind classes were added or changed in `ui/src/`, rebuild `ui/assets/styles.css`:

```bash
cd ui && npm run build:css
```

## 3. Deploy UI Without Rebuilding Contracts

Always skip contract builds for UI-only changes so `ui/public/contracts/*.wasm` stays byte-identical:

- On Windows (PowerShell):
  ```powershell
  .\deploy-fast.ps1 -SkipContractBuild
  ```
- On Unix/macOS: use the corresponding UI-only deploy command / skip contract rebuilds, never overwriting `ui/public/contracts/*.wasm`.

## 4. Verify Live Container Version

After publishing completes, query `/version.txt` on the target web-container contract from the local Freenet node and confirm it matches the deployed version number printed by the deploy script.

## 5. Clean Selective Commit

1. Run `git status --short` and confirm **no** files under `ui/public/contracts/` are modified.
   - If any `.wasm` file was modified unintentionally, restore it immediately:
     `git checkout HEAD -- ui/public/contracts/`
2. Stage **only** the intentionally modified files by explicit path (never `git add -A`, `git add .`, or `git add -u`).
3. Commit with a clear message and push only when requested or part of the established workflow.
