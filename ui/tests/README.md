# Fora UI tests

Playwright end-to-end tests for the Dioxus UI. They run against the
`example-data` build, so they do not need a Freenet node, a delegate or a
contract.

## Run

From the repository root:

```powershell
pwsh ./test-e2e.ps1
```

Playwright runs `serve-example.mjs`: it builds `fora-ui` with
`example-data,no-sync`, serves the static bundle on port 8082, runs the tests
and stops the server. Building before serving avoids running against a stale
wasm bundle. If a server is already listening on 8082, it is reused.

Manual alternative (with `dx` on `PATH`):

```powershell
cd ui/tests
npm install
npx playwright install chromium firefox webkit
npm test
```

Use `-Project chromium`, `-Project firefox` or `-Project webkit` for one
browser, or `-Headed` to watch the run. The projects are Chromium, Firefox,
WebKit and mobile Chrome. On CI, `.github/workflows/rust.yml` builds the static
`example-data` UI bundle once inside the Nix dev shell (which provides `dx`)
and runs Playwright against that artifact without Nix or Rust.

## Fixtures

`example-data` seeds five boards:

| Board | Visible identity |
|---|---|
| `Public Discussion Forum` | observer |
| `Team Chat Forum` | member; contains `General` (inherits auto-moderation) and `NoAuto` (policy off) |
| `Your Private Forum` | owner |
| `Owner Key, Member Profile` | member on a device that also holds the owner key; owner controls must stay hidden |
| `Missing Key Forum` | private board with no local key; shows the “Forum key missing” screen |

The test files:

- `autoscroll.spec.ts` — a long topic opens pinned to the latest reply.
- `board-navigation.spec.ts` — every fixture board opens instead of staying on “Loading forum…”.
- `board-preferences.spec.ts` — reorder, archive/restore, loading state and the key-missing screen.
- `device-drawer.spec.ts` — identities, backup, and restore inside the device drawer.
- `editing.spec.ts` — editing and deleting a member's own topic.
- `identity-controls.spec.ts` — crown, Manage, groups and sections follow the visible profile.
- `invite-interceptor.spec.ts` — an in-message invite link opens the join screen in place.
- `invite-recovery.spec.ts` — a damaged invite link shows the recovery field.
- `mail-bridge.spec.ts` — mail bridge address and device drawer integration.
- `mentions.spec.ts` — `@` autocomplete inserts a chip and clicking it opens the member info.
- `notifications.spec.ts` — a board can be muted and restored from the notifications page.
- `poll.spec.ts` — poll creation and voting flows.
- `reaction-owners.spec.ts` — long-pressing a reaction on touch shows the reactor tooltip without opening a modal.
- `reactions.spec.ts` — hovering a reaction shows reactor names.
- `section-policy.spec.ts` — the “Moderate replies” checkbox appears in `General` and is absent in `NoAuto`.
- `system-notifications.spec.ts` — browser notification mode controls.
- `touch-actions.spec.ts` — touch-friendly message action behavior.
- `real-node/private-board.spec.ts` — local-only key recovery, DM backup/restore, and valid invite join.
- `real-node/topics.spec.ts` — topic creation, moderation approval, hide/ban flows on a live node.

## Real-node tests

The `real-node/` suite runs against a live local node and the published web
container. It is not part of CI because it needs the node, a board and a valid
invite.

```powershell
$env:FORA_REAL_NODE_URL = "http://127.0.0.1:7509/v1/contract/web/<contract-id>/index.html"
npx playwright test -c playwright.real-node.config.ts
```

It checks that the private board recovers its key after a reload and that a
valid invite opens the join screen and creates a new identity.

## CI

Push and pull request E2E runs live in `.github/workflows/rust.yml`: the
`e2e-build` job builds the static `example-data,no-sync` UI bundle once inside
the Nix dev shell, and the `e2e` matrix downloads it and runs Playwright with
`SKIP_DX_BUILD=1` (Chromium on pushes to `trunk`; Chromium, Firefox, WebKit and
mobile Chrome on pull requests), uploading `playwright-report-<browser>` on
failure.

`.github/workflows/e2e.yml` is `workflow_dispatch`-only for standalone manual
runs (a single selected project or the full browser matrix).

## Notes

- `serve-example.mjs` uses the static bundle, so the tests do not depend on
  the dev server or its websocket connection.
- OS notifications need a hidden tab and a granted permission; the mode filter
  around them is covered by Rust unit tests, not by the headless suite.
- The example data uses random keys and names each load. Do not hardcode board
  keys or member names in tests; select boards by their stable titles.
- `test-results/` and `playwright-report/` are generated and gitignored.
