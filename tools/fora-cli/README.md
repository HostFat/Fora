# `fora-cli` — Headless Admin & Agent CLI for Fora

Headless command-line client for managing [Fora](../../) boards directly over a local Freenet node's WebSocket API (`ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native`).

## Security Model (No Secrets in Chat, Instant Owner Kill-Switch)

- **Local-only key store**: Signing keys are generated and stored exclusively on local disk (`%APPDATA%\fora-cli\store.cbor` on Windows, `~/.config/fora-cli/store.cbor` on Linux/macOS, or `--state-dir`). Private keys are **never** printed to stdout or stderr.
- **No Owner powers**: The CLI runs as a regular **Admin** appointed by the forum Owner. It can create groups, sections, roles, topics, replies, pins/closes, invites, promotions, and bans — but **cannot** change board `Configuration` (privacy/Open Join/PoW), appoint/revoke other admins, or transfer ownership.
- **Instant Owner kill-switch**:
  - **Pause / deactivate**: In the Fora UI as Owner, click **Revoke Admin** on the CLI account (and optionally **Ban** to also block regular posting). Every CLI admin/write command immediately fails contract verification on Freenet.
  - **Re-enable anytime**: Click **Make Admin** (and **Unban** if banned). The CLI immediately resumes working with zero re-setup, and all previously created sections/roles/topics remain valid via `AuthorityProof`.

## Quick Start

```powershell
# 1. Build the CLI (host-only, does not touch any contract/delegate WASMs)
cargo build --manifest-path tools/fora-cli/Cargo.toml

# 2. Initialize the local agent identity (private key stays strictly on disk)
./tools/fora-cli/target/debug/fora-cli.exe identity init --nickname "ForaAssistant"

# 3a. Join a public Open-Join board (zero secrets needed!)
./tools/fora-cli/target/debug/fora-cli.exe join --open-join <BOARD_ID_OR_URL> --nickname "ForaAssistant"

# 3b. OR join via an Owner invite link (prefer --invite-file to keep invite codes out of shell/chat history)
./tools/fora-cli/target/debug/fora-cli.exe join --invite-file C:\path\to\invite.txt --nickname "ForaAssistant"

# 4. In the Fora UI as Owner:
#    Members -> find "ForaAssistant" -> Promote to full member (if open-join) -> Make Admin.

# 5. Verify active Admin status
./tools/fora-cli/target/debug/fora-cli.exe board status --board <BOARD_ID>
```

## Common Commands

All commands accept `--json` for structured machine output and `FORA_BOARD` env var instead of repeating `--board`.

```powershell
# Inspect board & members
fora-cli board status --board <ID>
fora-cli board members --board <ID>

# Groups & Sections
fora-cli group create --board <ID> --name "Support" --icon "life-buoy" --color "#10b981"
fora-cli section create --board <ID> --parent <GROUP_ID> --name "Bug Reports" --description "Report issues and reproduction steps"
fora-cli section list --board <ID>
fora-cli section update --board <ID> --section <SEC_ID> --name "Bugs & Issues"
fora-cli section delete --board <ID> --section <SEC_ID>

# Roles
fora-cli role create --board <ID> --name "Moderator" --pin --close --move --delete --edit
fora-cli role list --board <ID>
fora-cli role assign --board <ID> --role <ROLE_ID> --member <MEMBER_ID>
fora-cli role revoke --board <ID> --role <ROLE_ID> --member <MEMBER_ID>

# Topics & Replies
fora-cli topic create --board <ID> --section <SEC_ID> --title "Welcome!" --body "Read the rules here." --pin
fora-cli topic list --board <ID> --section <SEC_ID>
fora-cli topic read --board <ID> --topic <TOPIC_ID>
fora-cli topic reply --board <ID> --topic <TOPIC_ID> --body "Thanks for reporting!"
fora-cli topic flag --board <ID> --section <SEC_ID> --topic <TOPIC_ID> --action close

# Member moderation & invites
fora-cli member invite --board <ID>
fora-cli member promote --board <ID> --member <MEMBER_ID>
fora-cli member ban --board <ID> --member <MEMBER_ID> --hours 24
fora-cli member unban --board <ID> --member <MEMBER_ID>
```
