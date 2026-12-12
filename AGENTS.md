# Fora (Fora) — Agent Guidelines

Project-specific rules for working safely and consistently in `Fora`.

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
- **Tailwind CSS v4:** After introducing new Tailwind utility classes in `ui/src/`, run `npm run build:css` inside `ui/` so `ui/assets/styles.css` (and `ui/public/styles.css` + `ui/public/fora_logo.svg`) stays in sync.
- **Container-relative static assets (mirror independence):** Never use Dioxus `asset!()` for `styles.css` or `fora_logo.svg` — `dx build --base-path` bakes the official container ID into `fora-ui_bg.wasm` and breaks independent mirrors. Resolve static assets via `crate::util::site_asset_url(...)` and keep `ui/public/styles.css` + `ui/public/fora_logo.svg` synced (handled by `npm --prefix ui run build:css`, `ui/tests/serve-example.mjs`, and `.github/workflows/rust.yml`).
- **Cross-container cold-node warmup:** Whenever fetching a subpath from another Freenet web-container (contracts, mirror-base, remote `site-config.json`), fall back to warming up its container root (`/v1/contract/web/<id>/`) before retrying so cold nodes unpack the archive first.
- **14-language i18n parity:** Every new `t(...)` / `tf(...)` string in `ui/src/` must be added to **both** `ui/i18n/en.json` and all 13 `ui/public/i18n/*.json` catalogs (`ar`, `de`, `es`, `fa`, `fr`, `it`, `ja`, `pt-BR`, `ru`, `tr`, `uk`, `zh-CN`, `zh-TW`), verified via `cargo test --locked -p fora-ui --bin fora-ui`.
- **UI Copywriting (Pinker's *The Sense of Style*):** Write user-facing copy in classic style — direct, concrete, active, and brief. Avoid jargon, hedging, and metadiscourse ("please note that...", "this option allows you to..."); describe what an action actually does in plain words.
- **Top-level route scrolling:** `App()` mounts `Router::<Route> {}` inside `flex-1 min-h-0 overflow-hidden flex flex-col`. Every top-level route view must wrap its content in an outer `div { class: "flex-1 min-h-0 overflow-y-auto", ... }` or vertical scrolling will be clipped.
- **Direct-route hydration & privacy-gated fetches:** Browser refresh (`F5`) or direct hash navigation wipes WASM RAM (`IB_DIRECTORY`, `IB_BOARDS`, `TOPIC_CACHE`) even when the local Freenet node already holds the contracts on disk. Route views rendering synced data must hydrate reactively via `use_effect` once `SYNC_STATUS == Connected && WEB_API.is_some()` — while issuing **zero** background network requests toward NSFW/Spicy contracts before the user enables `Show NSFW`, and **zero** automatic network probes for files whose only known source is a private E2E forum or unlisted imageboard.

## 3. Local User Preferences Pattern

- Device-local UI preferences belong in `ui_prefs_v1` (`ui/src/components/app.rs`), persisted safely without breaking deserialization of older stored payloads (`#[serde(default)]` on every new field).
- For features with both a global default and per-board customization (e.g., Public Directory activity sharing):
  - Store the global default plus an explicit per-board override map (`BTreeMap<String, bool>`) keyed by base58 board ID, with a clear reset-to-default action in Board Settings.
  - Keep composer options (`+ Additional Options...`) synchronized with the effective per-board preference.
- Local hiding/blacklists are client-side filters persisted in `ui_prefs_v1`; always provide an easy way to inspect, add by board ID or board URL, and unhide entries.

## 4. Public Website (`site/` — `freefora.org`)

- **Strict CSP:** Never add inline `<script>` blocks or inline `style="..."` attributes to `site/*.html`.
- **14-language parity & syntax check:** Keep all 14 locales in `site/*.js` synchronized with every `data-*-i18n` key in HTML and run `node --check` on modified JS files before deploying.

## 5. Project Skills

Use the workspace skills in `.agents/skills/` when performing these workflows:
- `fora-ui-deploy`: Check, test, rebuild CSS, deploy UI-only updates without touching WASM contracts, and verify live version.
- `fora-new-contract`: Add a new isolated Freenet contract crate with reproducible `wasm-tool` builds and lazy UI asset loading.

## 6. Hive Mirror Sync (Freenet Git Remote)

- The repository maintains a secondary Freenet Git remote named `hive` (`hive://EmzTkQsZyjpJASb4RtLkU6XCPcjC7YV6Mw6XBzQLqjUS/fora`) powered by `git-remote-hive.exe` in `C:\Users\hostf\AppData\Local\Programs\hive` using this machine's paired device key (`C:\Users\hostf\AppData\Roaming\hive\device.key`).
- **Automatic post-GitHub mirror (non-blocking):** After every `git push origin trunk`, immediately mirror to Hive:
  ```powershell
  $env:PATH = "C:\Users\hostf\AppData\Local\Programs\hive;$env:PATH"; git push hive trunk
  ```
  If the local Freenet node is offline or Hive push fails transiently, report a clear warning without blocking or reverting the GitHub push.
- **Never commit or expose any Hive identity private key** in scripts, environment variables, or CI workflows.
