# Remote Deploy via GitHub Actions + Oracle Freenet Node

`.github/workflows/deploy.yml` lets maintainers build, sign, and publish Fora's Freenet web-container from GitHub Actions (`ubuntu-latest`) directly to the Oracle Freenet node (`127.0.0.1:7509`) over a short-lived SSH tunnel — without running a self-hosted runner or copying signing keys onto the Oracle VM.

## Security Model

- **Manual trigger only (`workflow_dispatch`)** — never runs on pushes or pull requests, so external forks cannot access deploy credentials.
- **No contract/delegate WASM rebuilds** — uses the committed reproducible WASMs under `ui/public/contracts/` and verifies delegate registries via `wasm-tool check`.
- **Signing key never stored on Oracle** — `web-container-keys.toml` lives only in GitHub's encrypted `production` Environment secrets and is shredded in an `always()` cleanup step.
- **Strict SSH host verification** — uses `StrictHostKeyChecking=yes` with `FORA_ORACLE_HOST_KEY`.
- **Version safety** — queries live `/version.txt` through the tunnel and auto-increments (`live + 1`), rejecting any explicit version `<= live`.

---

## One-Time Setup

### 1. Create the `production` GitHub Environment

In GitHub → **Settings → Environments → New environment**, create an environment named `production`.

Recommended deployment protection rules:
- **Required reviewers:** add yourself so every deploy needs explicit confirmation.
- **Deployment branches:** restrict to `trunk` (or selected branches) once tested.

### 2. Provide the public `web.contract.wasm`

`web.contract.wasm` is public open-source contract bytecode (not a secret), and it is larger than GitHub's 48 KB secret limit. Its exact bytes must match the live container so `fdev get-contract-id` produces the same Contract ID.

Choose **one** of these two ways:

- **Option A — Store once on Oracle (easiest, default):**
  Copy your local `%APPDATA%\fora\web.contract.wasm` once to `~/.config/fora/web.contract.wasm` on the Oracle VM:
  ```powershell
  ssh -i "$env:USERPROFILE\.oci\freenet-node" ubuntu@<ORACLE_HOST> "mkdir -p ~/.config/fora"
  scp -i "$env:USERPROFILE\.oci\freenet-node" "$env:APPDATA\fora\web.contract.wasm" "ubuntu@<ORACLE_HOST>:~/.config/fora/web.contract.wasm"
  ```
- **Option B — Host at an HTTPS URL (allows port-forwarding-only SSH key on Oracle):**
  Upload `web.contract.wasm` to a GitHub Release asset (or stable HTTPS URL) and set the environment variables `FORA_WEB_CONTRACT_WASM_URL` and `FORA_WEB_CONTRACT_WASM_SHA256`.
  With Option B, you can lock down a dedicated deploy SSH key in Oracle's `~/.ssh/authorized_keys` to port-forwarding only:
  ```text
  restrict,port-forwarding,permitopen="127.0.0.1:7509" ssh-ed25519 AAAA... fora-github-deploy
  ```

### 3. Add Environment Secrets (`production`)

Add these secrets under **Settings → Environments → `production` → Environment secrets**:

| Secret | Required | How to get it on Windows (PowerShell) |
|---|---|---|
| `FORA_ORACLE_HOST` | Yes | Public IP or hostname of your Oracle Freenet VM |
| `FORA_ORACLE_USER` | Yes | SSH user (typically `ubuntu`) |
| `FORA_ORACLE_SSH_KEY` | Yes | Dedicated SSH private key (e.g. `Get-Content -Raw "$env:USERPROFILE\.oci\freenet-node"` or a dedicated `ssh-keygen -t ed25519` deploy key) |
| `FORA_ORACLE_HOST_KEY` | Yes | `ssh-keyscan -H <ORACLE_HOST>` |
| `FORA_WEB_CONTAINER_KEYS_TOML` | Yes | `Get-Content -Raw "$env:APPDATA\fora\web-container-keys.toml"` |
| `FORA_WEBAPP_PARAMETERS_B64` | Only if `webapp.parameters` is >32 bytes (vanity nonce) | `[Convert]::ToBase64String([IO.File]::ReadAllBytes("$env:APPDATA\fora\webapp.parameters"))` |
| `CLOUDFLARE_API_TOKEN` | Only if using `deploy_site` | Cloudflare API token with Workers/Assets deploy permission |
| `CLOUDFLARE_ACCOUNT_ID` | Only if using `deploy_site` | Your Cloudflare Account ID |

### 4. Add Environment Variables (`production`)

Add these non-secret variables under **Settings → Environments → `production` → Environment variables**:

| Variable | Required | Description |
|---|---|---|
| `FORA_EXPECTED_CONTRACT_ID` | Recommended | Live Fora web-container Contract ID. If set, the workflow aborts immediately if the derived ID does not match. |
| `FORA_ORACLE_REMOTE_PORT` | Optional | Remote Freenet API port on Oracle (default `7509`). |
| `FORA_ORACLE_CONTRACT_WASM_PATH` | Optional | Path to `web.contract.wasm` on Oracle (default `.config/fora/web.contract.wasm`). |
| `FORA_WEB_CONTRACT_WASM_URL` | Optional | HTTPS URL for `web.contract.wasm` (skips `scp` from Oracle when set). |
| `FORA_WEB_CONTRACT_WASM_SHA256` | Optional | Expected SHA-256 hex digest of `FORA_WEB_CONTRACT_WASM_URL`. |

---

## Running a Deploy

1. Open **Actions → Deploy (Oracle Freenet Node) → Run workflow** on `trunk`.
2. For your very first run, check **`dry_run: true`** (and optionally `profile: release-fast`) to verify SSH connectivity, Contract ID matching, live `/version.txt` detection, Dioxus build, signing, and `webapp.state` packing without publishing.
3. Once the dry run succeeds, run again with **`dry_run: false`** and **`profile: release`**.
4. Check the workflow's **Summary** tab to confirm the deployed Contract ID, version, bundle sizes, and live `/version.txt` verification.
5. Check **`deploy_site: true`** whenever `site/` changes should also be pushed to Cloudflare Workers (`wrangler.jsonc`).
