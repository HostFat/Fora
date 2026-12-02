# FreeTalk-Plaza — Agent Guidelines

Project-specific rules for working safely and consistently in `FreeTalk-Plaza`.

## 1. WASM & Git Safety (CRITICAL)

Read and follow `.claude/rules/wasm-safety.md` at all times:

- **Never run `git add -A`, `git add .`, or `git add -u`.** Always stage files explicitly by path so unintentionally rebuilt `.wasm` binaries in `ui/public/contracts/` are never committed.
- **Never rebuild contracts or delegates for UI-only changes.** Deploy UI changes with `-SkipContractBuild` (or the equivalent non-contract build path).
- **Preserve existing contract/delegate keys.** Any byte change to a contract or delegate WASM changes its Freenet key (`BLAKE3(BLAKE3(wasm) || params)`). When adding a new independent feature contract (like `directory-core` + `directory-contract`), place shared types in a dedicated crate rather than modifying `common/` so none of the existing contracts/delegates change bytes.
- **Never hand-edit delegate registry arrays** in `chat_delegate.rs` or `dm_delegate.rs`; use `cargo make add-migration` / `cargo make add-dm-migration` and verify with `cargo make check-migration`.

## 2. Dioxus UI Rules

- **Hook ordering is strict:** Keep every `use_signal`, `use_memo`, `use_effect`, and `use_coroutine` call unconditionally at the top of a component, **before** any early `return rsx! {};`. Conditional hook execution panics at runtime when component visibility changes.
- **Mobile-first actions + Playwright compatibility:** When collapsing action buttons to icon-only on mobile (`hidden sm:inline` on the text label), always preserve the exact accessible button name via `aria_label` (and `title`) so E2E selectors in `ui/tests/` continue matching across viewports.
- **Long text & flex overflow safety:**
  - Always pair truncated/clamped text containers inside flex rows with `min-w-0`.
  - Use `line-clamp-2 break-words` (typically on an inner `<span>` inside clickable buttons) plus a `title` attribute containing the full untruncated text so long user-generated titles/descriptions cannot break card layouts.
- **Tailwind CSS v4:** After introducing new Tailwind utility classes in `ui/src/`, run `npm run build:css` inside `ui/` so `ui/assets/styles.css` includes them.

## 3. Local User Preferences Pattern

- Device-local UI preferences belong in `ui_prefs_v1` (`ui/src/components/app.rs`), persisted safely without breaking deserialization of older stored payloads (`#[serde(default)]` on every new field).
- For features with both a global default and per-board customization (e.g., Public Directory activity sharing):
  - Store the global default plus an explicit per-board override map (`BTreeMap<String, bool>`) keyed by base58 board ID, with a clear reset-to-default action in Board Settings.
  - Keep composer options (`+ Additional Options...`) synchronized with the effective per-board preference.
- Local hiding/blacklists are client-side filters persisted in `ui_prefs_v1`; always provide an easy way to inspect, add by board ID or board URL, and unhide entries.

## 4. Project Skills

Use the workspace skills in `.agents/skills/` when performing these workflows:
- `plaza-ui-deploy`: Check, test, rebuild CSS, deploy UI-only updates without touching WASM contracts, and verify live version.
- `plaza-new-contract`: Add a new isolated Freenet contract crate with reproducible `wasm-tool` builds and lazy UI asset loading.
