# `fora-cli` — Headless Admin & AI-Agent CLI for Fora

Headless command-line client for managing [Fora](https://freefora.org) boards directly over your local Freenet node's WebSocket API (`ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native`).

- **Web Guide:** [freefora.org/cli.html](https://freefora.org/cli.html)
- **Prebuilt Binaries:** [GitHub Releases](https://github.com/HostFat/Fora/releases)
- **Self-Contained:** Release binaries embed the required Fora contract `.wasm` files automatically — no repository checkout or external files required.

---

## Installation

### Option 1: Prebuilt Binaries (Recommended)

Download the archive for your platform from [GitHub Releases](https://github.com/HostFat/Fora/releases) (or verify integrity with `SHA256SUMS.txt`):

| Platform | Archive |
| --- | --- |
| **Linux (x86_64)** | `fora-cli-x86_64-unknown-linux-gnu.tar.gz` |
| **Linux (ARM64)** | `fora-cli-aarch64-unknown-linux-gnu.tar.gz` |
| **macOS (Apple Silicon / ARM64)** | `fora-cli-aarch64-apple-darwin.tar.gz` |
| **macOS (Intel / x86_64)** | `fora-cli-x86_64-apple-darwin.tar.gz` |
| **Windows (x86_64)** | `fora-cli-x86_64-pc-windows-msvc.zip` |

#### Linux / macOS

```sh
# Example for Linux x86_64 (replace target for ARM64 or macOS)
curl -LO https://github.com/HostFat/Fora/releases/latest/download/fora-cli-x86_64-unknown-linux-gnu.tar.gz
tar -xzf fora-cli-x86_64-unknown-linux-gnu.tar.gz
sudo mv fora-cli-x86_64-unknown-linux-gnu/fora-cli /usr/local/bin/
fora-cli --version
```

> **macOS Gatekeeper note:** If macOS blocks the unsigned binary on first run, clear the quarantine attribute with `xattr -d com.apple.quarantine ./fora-cli`.

#### Windows (PowerShell)

```powershell
Invoke-WebRequest -Uri "https://github.com/HostFat/Fora/releases/latest/download/fora-cli-x86_64-pc-windows-msvc.zip" -OutFile fora-cli.zip
Expand-Archive -Path fora-cli.zip -DestinationPath "$HOME\bin" -Force
& "$HOME\bin\fora-cli-x86_64-pc-windows-msvc\fora-cli.exe" --version
```

### Option 2: Build from Source

Requires Rust `1.94.0` (automatically selected by the repository's `rust-toolchain.toml`). Host-only build — does not touch or rebuild any contract/delegate WASMs:

```sh
cargo build --release --manifest-path tools/fora-cli/Cargo.toml
./tools/fora-cli/target/release/fora-cli --version
```

---

## Prerequisites

- A running **local Freenet node** reachable via WebSocket (default: `ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native`).
- Override the node URL at any time with `--ws-url` or the `FORA_WS_URL` environment variable.

---

## Security Model (No Secrets in Chat, Instant Owner Kill-Switch)

`fora-cli` is designed so you can safely give an automation script or AI coding assistant admin capabilities on a forum **without ever exposing your Owner Master Seed**:

- **Local-only key store:** Signing keys (hybrid `Ed25519 + ML-DSA-65`) are generated and stored exclusively on local disk:
  - Windows: `%APPDATA%\fora-cli\store.cbor`
  - Linux: `~/.config/fora-cli/store.cbor`
  - macOS: `~/Library/Application Support/fora-cli/store.cbor`
  - Custom location: `--state-dir <DIR>` or `FORA_CLI_DIR`
  - Private keys are **never** printed to stdout or stderr.
- **Strict Admin-only scope (no Owner powers):** The CLI joins as a normal member and operates only with permissions granted by the forum **Owner**. It can create/edit/delete groups, sections, and roles, create/reply/pin/close/hide topics, invite/promote/ban/unban members, and (if explicitly enabled) update the top News banner. It **cannot** change board privacy/Open Join/PoW configuration, appoint or revoke other admins, or transfer board ownership.
- **Optional News banner permission:** Updating the top board-wide News bar requires the Owner to explicitly toggle **Can edit news** on that admin in the Fora UI (checked via `agent_can_edit_news` in `board status`).
- **Instant Owner kill-switch:**
  - **Pause / revoke:** In the Fora UI as Owner, open **Members** and click **Revoke Admin** on the CLI account (and optionally **Ban** to also block regular posting). Every subsequent CLI admin write immediately fails cryptographic contract verification on Freenet.
  - **Re-enable anytime:** Click **Make Admin** (and **Unban** if banned). The CLI immediately resumes working with zero re-setup, and all previously created groups, sections, roles, and topics remain valid via `AuthorityProof`.

---

## Quick Start

```sh
# 1. Initialize the local agent identity (private key stays strictly on disk)
fora-cli identity init --nickname "ForaAssistant"
fora-cli identity show

# 2a. Join a public Open-Join board directly (zero invite codes needed)
fora-cli join --open-join <BOARD_ID_OR_URL> --nickname "ForaAssistant"

# 2b. OR join via an Owner invite link (prefer --invite-file to keep codes out of shell/chat history)
fora-cli join --invite-file /path/to/invite.txt --nickname "ForaAssistant"

# 3. In the Fora UI as Owner:
#    Members -> find "ForaAssistant" -> Promote to full member (if open-join) -> Make Admin
#    (Optional: enable "Can edit news" if you want the CLI to manage the top News banner)

# 4. Verify active Admin status
export FORA_BOARD=<BOARD_ID>
fora-cli board status
```

---

## Global Flags & Environment Variables

| Flag | Env Var | Description |
| --- | --- | --- |
| `--ws-url <URL>` | `FORA_WS_URL` | Local Freenet node WebSocket URL (default `ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native`) |
| `--state-dir <DIR>` | `FORA_CLI_DIR` | Directory holding `store.cbor` (never commit to git) |
| `--contracts-dir <DIR>` | `FORA_CONTRACTS_DIR` | Optional override for contract `.wasm` files (defaults to repo `ui/public/contracts` if present, otherwise built-in embedded WASMs) |
| `--json` | — | Emit structured JSON output for scripts and AI agents |
| `--board <ID_OR_URL>` | `FORA_BOARD` | Base58 Board ID or `#/forum/<ID>` / `#/view/<ID>` URL (accepted by all board commands) |

---

## Command Reference

### Identity & Joining

```sh
fora-cli identity init --nickname "ForaAssistant"   # Generate local identity (add --force to overwrite)
fora-cli identity show                              # Show public Member ID, KeySet ID, and joined boards

fora-cli join --open-join <BOARD_ID_OR_URL> --nickname "ForaAssistant"
fora-cli join --invite-file /path/to/invite.txt --nickname "ForaAssistant"
fora-cli join "<INVITE_URL_OR_CODE>" --nickname "ForaAssistant"
```

### Board Inspection

```sh
fora-cli board status --board <ID>                  # Privacy, Open Join/PoW, counts, and agent admin/news/kill-switch status
fora-cli board members --board <ID>                 # List members across all shards with nicknames and roles
```

### Top News Banner

Requires Owner or an Admin with **Can edit news** enabled in the Fora UI:

```sh
fora-cli news show --board <ID>
fora-cli news set --board <ID> --text "Welcome to our forum! Read the pinned guide."
fora-cli news set --board <ID> --text "Maintenance window at 20:00 UTC" --hide-label
fora-cli news disable --board <ID>
```

### Groups & Sections

Icons accept standard emojis (e.g. `✨`, `📚`, `❓`, `🐛`, `💡`, `💬`, `🧭`) or short labels:

```sh
fora-cli group create --board <ID> --name "Getting Started" --icon "🚀" --color "#10b981" --sort-order 10
fora-cli section create --board <ID> --parent <GROUP_ID> --name "Bug Reports" --icon "🐛" --color "#ef4444" \
  --description "Report issues and reproduction steps" --sort-order 20
fora-cli section list --board <ID>
fora-cli section update --board <ID> --section <SEC_ID> --name "Bugs & Issues" --icon "🛠️"
fora-cli section delete --board <ID> --section <SEC_ID>
```

Optional flags on `section create`: `--allow-role <ROLE_ID>` (repeatable), `--no-images`, `--auto-moderated true|false`.

### Roles

```sh
fora-cli role create --board <ID> --name "Moderator" --pin --close --move --delete --edit
fora-cli role list --board <ID>
fora-cli role assign --board <ID> --role <ROLE_ID> --member <MEMBER_ID>
fora-cli role revoke --board <ID> --role <ROLE_ID> --member <MEMBER_ID>
fora-cli role delete --board <ID> --role <ROLE_ID>
```

Available permission flags on `role create`: `--manage-access`, `--distribute-keys`, `--edit`, `--delete`, `--close`, `--pin`, `--move`, `--trash`, `--images`, `--retire-images`, and `--scope <SEC_ID>` (repeatable).

### Topics & Replies

Use `--icon` to attach a BitcoinTalk-style topic message icon (e.g. `📢`, `💡`, `🐛`, `❓`, `👍`, `🙂`) and `--body-file` for multi-line Markdown bodies:

```sh
fora-cli topic create --board <ID> --section <SEC_ID> \
  --icon "📢" --title "Welcome & Forum Guidelines" \
  --body-file ./welcome.md --pin

fora-cli topic list --board <ID> --section <SEC_ID> [--page 0]
fora-cli topic read --board <ID> --topic <TOPIC_ID> [--part 0]
fora-cli topic reply --board <ID> --topic <TOPIC_ID> --body "Thanks for reporting!"
fora-cli topic flag --board <ID> --section <SEC_ID> --topic <TOPIC_ID> --action pin|unpin|close|reopen|hide|unhide
```

### Member Moderation & Invites

```sh
fora-cli member invite --board <ID>
fora-cli member promote --board <ID> --member <MEMBER_ID>
fora-cli member ban --board <ID> --member <MEMBER_ID> [--hours 24]
fora-cli member unban --board <ID> --member <MEMBER_ID>
```

---

## AI Agent & Scripting Tips

- Pass `--json` on every command so agents and shell pipelines (`jq`, PowerShell `ConvertFrom-Json`) get deterministic structured output.
- Export `FORA_BOARD=<BOARD_ID>` once per session instead of repeating `--board`.
- Prefer `--body-file` for long Markdown posts and `--invite-file` for invite links so sensitive codes never enter terminal or chat logs.
- Always check `fora-cli board status --json` first to verify `agent_is_admin` and `agent_can_edit_news` before running batch provisioning scripts.

---

## Releasing Binaries (Maintainers)

Pushing a tag matching `fora-cli-v*` triggers [`.github/workflows/release-cli.yml`](../../.github/workflows/release-cli.yml), which builds all 5 platform binaries, generates `SHA256SUMS.txt`, and publishes a GitHub Release automatically:

```sh
git tag -a fora-cli-v0.1.0 -m "fora-cli v0.1.0"
git push origin fora-cli-v0.1.0
```
