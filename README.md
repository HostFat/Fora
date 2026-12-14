# Fora

Decentralized forums and end-to-end encrypted direct messages on **Freenet** — public and private forums, categories, sectioned topics, portable identities (local PoW, GhostKey, Viso), and 1:1 private chats stored in Freenet contracts with no central server.

Fora *(formerly FreeTalk Plaza)* is a fork of [River](https://github.com/freenet/river) that replaces chat rooms with a full forum and private messaging stack on top of `freenet-stdlib 0.12`, Dioxus `0.7`, and Tailwind CSS `v4`.

- **Website:** [freefora.org](https://freefora.org) · [`fora-cli` Guide](https://freefora.org/cli) · [Mirrors & Verification](https://freefora.org/mirror)
- **Live Freenet Web Container:** `BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW`
  (`https://freenet.org/open/#BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW/`)
- **Source, Releases & Issues:** [github.com/HostFat/Fora](https://github.com/HostFat/Fora) · [Releases & Attestations](https://github.com/HostFat/Fora/releases)
- **Official Community:** [Fora Official Forum](https://freenet.org/open/#BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW/?route=/view/FBoNXa93Gus8utvZ4Fu15XFZNe9oF5A12LdLJuSeLP5U) · [River Chat](https://freenet.org/open/#racfArw26q5x46x353277525725517213355525555/?room=4gL974232255377525725517213355525555)
- **Security Policy:** [SECURITY.md](SECURITY.md)

> **v1.0 Launch Baseline:** Fora runs on a clean post-quantum baseline (`freenet-stdlib 0.12.3`, `freenet-crypto 0.1.1`, hybrid `Ed25519 + ML-DSA-65` signatures, `SLH-DSA-SHA2-128s` governance, and strict `X25519 + ML-KEM-1024` encryption). Keep your 24-word Master Seed and owner-signed `.fora-archive` forum backups safe.

---

## Key Features

- **Public & Private Forums:** Invite-only or **open public join** (no invite needed, protected by configurable BLAKE3 Proof-of-Work / Viso / GhostKey anti-spam with explicit moderation confirmation), custom roles, restricted categories, ownership handover, public preview links, hybrid **Ed25519 + ML-DSA-65** signatures (**SLH-DSA-SHA2-128s** for irreversible governance), and strict post-quantum hybrid encryption (**X25519 + ML-KEM-1024**, zero X25519-only fallback).
- **Anti-Pre-Mining Bitcoin Beacon (`freenet-bitcoin`):** Community PoW Signal votes (`Deboosted / Contested`) and Imageboard Raid Mode automatically anchor to recent verified Bitcoin mainnet block hashes read directly from [`freenet/freenet-bitcoin`](https://github.com/freenet/freenet-bitcoin) on Freenet (discovered via its frozen `freenet-migrate` pointer, with a strict fail-open fallback to standard PoW if the bridge is offline or stale). Anyone can help keep the beacon resilient by running a redundant bridge.
- **Scalable Forum Architecture:** Topics, sections, activity feeds, member lists, profiles, moderation queues, public directory, and image blobs live in dedicated sharded/paginated Freenet contracts with incremental delta sync, retention horizons, and deterministic CRDT merges.
- **Moderation & Content Removal:** Warnings, suspensions, bans, reports, physical image retirement (`fora-blob`), and physical text erasure (tombstones) on moderator/admin `Purge` (`fora-topic-contract`).
- **End-to-End Encrypted Direct Messages:**
  - Dedicated 1:1 `fora-dm-contract` conversations (zero bytes added to the forum contract, incremental deltas, newest-500 retention window, strict hybrid **X25519 + ML-KEM-1024** key sealing, reply quotes, reactions, and 5-second undo on delete).
  - Personal `fora-dm-inbox-contract` protected by lightweight 15-bit `blake3` Proof-of-Work and an optional **Private forums only** mode using unlinkable zero-knowledge blind Ed25519 commitments.
- **Sovereign Identities, Vault & Portable Forum Backups:**
  - 24-word BIP-39 HD Master Seed with an encrypted cross-device **Personal Vault** (`fora-vault-contract`), plus standalone per-forum identities isolated from your master seed.
  - Private signing keys are isolated in `signing_keys_vault_v1` inside `fora-delegate` (scrubbed from compacted `boards` state) and DM keys live inside `fora-dm-delegate`, with automatic multi-generation delegate migration (`ExportAll`).
  - **Owner-signed `.fora-archive` Export / Faithful Restore / Migration:** Forum owners can export cryptographically signed forum snapshots (mandatory Argon2id + ChaCha20Poly1305 encryption for private portable snapshots), restore faithfully onto the exact same `#/forum/<owner_key>` URL, or migrate cleanly onto a new forum while preserving member public-key enrollment (users keep writing with their 24-word identities).
  - **Contract Carry-Forward & Golden CBOR Guard:** Multi-generation automatic carry-forward across all 12 migratable contracts (`legacy_contracts.toml`), active full-forum deep migration UI, and 28 frozen Golden CBOR fixtures (`ui/tests/golden_cbor/v1_0/`).
- **Slim Lazy-Loading & Chunked UI:** All 15 contract and delegate WASMs are fetched lazily on demand (with the 13 non-delegate contracts hosted in a dedicated contracts web-container) and verified against build-time `BLAKE3` hashes; `fora-ui_bg.wasm` is split into 3 sub-MiB immutable chunks for fast Freenet propagation.

---

## Architecture

| Component | Crate(s) | Purpose |
| --- | --- | --- |
| Forum contract | `fora-contract` | Forum config, ownership, roles, bans, invites, categories, PQ/ECIES key sets |
| Section contract | `section-contract` | Sectioned & paginated topic indices |
| Topic contract | `topic-contract`, `topic-core` | Topic headers, replies, polls, reactions, edits, physical `Purge` tombstones |
| Activity feed | `activity-contract` | Recent topic activity & reply counters |
| Moderation feed | `moderation-contract` | Member reports & resolutions |
| Members & profiles | `member-contract`, `profile-contract` | Sharded member rosters and profiles |
| Secret shards | `secret-contract` | Sharded encrypted forum and category key distribution |
| Public directory | `directory-contract`, `directory-core` | Permissionless Explore directory of public forums with PoW anti-spam |
| HD vault | `vault-contract`, `vault-core` | Encrypted cross-device HD master-seed backup & sync vault |
| Image blobs | `fora-blob`, `fora-blob-core` | Encrypted/public raster images with signed permanent retirement |
| Direct messages | `dm-contract`, `dm-core` | 1:1 E2EE conversations with incremental deltas |
| Personal DM inbox | `dm-inbox-contract` | Per-identity ECIES invite inbox with 15-bit PoW & blind forum commitments |
| Forum delegate | `fora-delegate` | Origin-attested local secret store, signing vault, and `ExportAll` migration |
| DM delegate | `dm-delegate` | Origin-attested DM identity, device keys, hybrid key sealing, and `ExportAll` |
| Web UI | `ui` (`fora-ui`) | Dioxus 0.7 + Tailwind CSS v4 frontend |
| Headless CLI | `tools/fora-cli` | Standalone admin & AI-agent CLI with embedded contract WASMs |

---

## Headless Admin & AI-Agent CLI (`fora-cli`)

`fora-cli` is a self-contained command-line client for provisioning, moderating, and automating Fora boards directly over your local Freenet node's WebSocket API — without touching browser storage or sharing your Owner Master Seed.

- **Prebuilt binaries (Linux, macOS, Windows):** [GitHub Releases](https://github.com/HostFat/Fora/releases)
- **Documentation:** [freefora.org/cli.html](https://freefora.org/cli.html) · [`tools/fora-cli/README.md`](tools/fora-cli/README.md)
- **Instant Owner kill-switch:** Runs strictly as an Owner-appointed Admin (never Owner). Revoke Admin or Ban the CLI account in the Fora UI at any time to immediately halt writes, and re-enable whenever needed.

```sh
fora-cli identity init --nickname "ForaAssistant"
fora-cli join --open-join <BOARD_ID> --nickname "ForaAssistant"
# Promote & Make Admin in the Fora UI, then:
fora-cli board status --board <BOARD_ID> --json
fora-cli section create --board <BOARD_ID> --name "General" --icon "💬"
```

---

## Building & Reproducibility

Every contract and delegate key on Freenet is derived directly from its WASM bytes (`BLAKE3(BLAKE3(wasm) || params)`). To keep builds byte-reproducible across machines and prevent UI updates from ever rotating contract keys:

- The Rust toolchain is pinned in [`rust-toolchain.toml`](rust-toolchain.toml) (`1.94.0`) and Binaryen `wasm-opt` is pinned to major version **125** (matching [`flake.nix`](flake.nix)).
- **Per-contract lockfile isolation:** All 15 contract and delegate crates are excluded from the root workspace and carry their own committed `Cargo.lock` files. Updating UI dependencies in the root `Cargo.lock` cannot affect contract or delegate WASMs.
- **Canonical WASM builder (`tools/wasm-tool`):** Builds every contract/delegate `--locked` into an isolated target directory with `CARGO_ENCODED_RUSTFLAGS` path remapping (`CARGO_HOME`, `RUSTUP_HOME`, sysroot, repo root), runs `wasm-opt -Oz --strip-debug --strip-producers`, and refuses any artifact containing local machine paths.

```sh
# Optional: enable git hooks protecting committed WASMs
cargo make setup

# Build all 15 contract/delegate WASMs reproducibly into ui/public/contracts/
cargo make sync-wasm
# Equivalent without cargo-make:
cargo run --locked --manifest-path tools/wasm-tool/Cargo.toml -- sync

# Build CSS & run the UI dev server
npm --prefix ui install
npm --prefix ui run watch:css
dx serve --package fora-ui

# Run workspace + all 15 isolated contract/delegate test suites
cargo make test
```

---

## Delegate Generations & Migration

Both delegates track every previous generation in TOML registries compiled into the UI by [`ui/build.rs`](ui/build.rs) and enforced in CI:

- Board delegate (`ui/public/contracts/fora_delegate.wasm`) → [`legacy_delegates.toml`](legacy_delegates.toml)
- DM delegate (`ui/public/contracts/fora_dm_delegate.wasm`) → [`legacy_dm_delegates.toml`](legacy_dm_delegates.toml)

Whenever a delegate WASM is intentionally rebuilt:

```sh
# 1. Record the outgoing committed hash BEFORE rebuilding
cargo make add-migration V5 "what changed"       # board delegate
cargo make add-dm-migration V5 "what changed"    # DM delegate

# 2. Rebuild reproducibly
cargo make sync-wasm

# 3. Verify every changed delegate hash is registered (also checked in CI)
cargo make check-migration
```

See [`.claude/rules/wasm-safety.md`](.claude/rules/wasm-safety.md) for staging and WASM safety rules.

---

## Deploying

### Fast deploy (recommended for day-to-day releases)

`deploy-fast.ps1` keeps a persistent Cargo target dir (`target/dx-fast`), builds Tailwind CSS, builds `fora-ui`, signs the web container, and publishes via `fdev`:

```powershell
# UI-only release (keeps committed contract/delegate WASMs untouched)
pwsh ./deploy-fast.ps1 -SkipContractBuild

# Republish the separate contracts web-container after an intentional `wasm-tool sync`
pwsh ./deploy-fast.ps1 -SkipContractBuild -PublishContractsContainer

# Full release profile + publish to a second node through an SSH tunnel
pwsh ./deploy-fast.ps1 -SkipContractBuild -Production -ExtraApiPorts 7511

# Frozen immutable snapshot with reproducible UI WASM + inlined contracts (ephemeral burn-key destroyed immediately after publish)
pwsh ./deploy-fast.ps1 -SkipContractBuild -Production -ImmutableRelease -InlineAllContracts
```

Options: `-Version N`, `-SkipCss`, `-SkipContractBuild`, `-PublishContractsContainer`, `-Production`, `-DevBuild`, `-RebuildDelegates`, `-AcceptBlobRekey`, `-UiWasmChunkCount N`, `-ExtraApiPorts <ports>`, `-ImmutableRelease`, `-Reproducible`, `-InlineAllContracts`, `-WebContractWasm <path>`.

See **[freefora.org/mirror](https://freefora.org/mirror)** for the full multilingual guide to local builds, community mirrors, immutable releases, and live container verification.

### Publish only

Re-publish an already signed bundle from `%APPDATA%\fora` without rebuilding:

```powershell
pwsh ./publish-only.ps1
pwsh ./publish-only.ps1 -ApiPort 7511
```

---

## Mirrors, Immutable Releases & Source Verification

### What a Mirror Is & Why It Matters

Fora's web container (`BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW`) only hosts the frontend UI. Every forum, topic, member list, direct message, Personal Vault, and the public **Explore** directory lives in independent Freenet contracts derived from the committed WASM hashes in `ui/public/contracts/`.

Because of this architecture:
- **Zero lock-in if the original site is lost:** If the official rolling container is ever lost, abandoned, or compromised, anyone can open a community mirror, a frozen immutable release, or a local build from source and immediately access the exact same forums, public Explore directory, invite links (`?route=/view/<FORUM_ID>`), and 24-word Personal Vault recovery.
- **No central database to migrate:** Replacing `<CONTAINER_ID>` in any Fora link with a mirror's container ID resolves the exact same on-network forum contracts.
- **Browser origin isolation:** Each container ID has its own browser origin and delegate storage, so switching to a mirror requires restoring your 24-word Master Seed (or importing a key) — which brings an important security requirement below.

### 1-Click Independent Site & Mirror (Inside the Browser — No CLI Required)

Any forum owner or regular user can publish a completely independent Freenet web container directly from Fora's UI in seconds — with **zero** Git, Rust, or CLI tools:

- **Dedicated Forum Site:** Open **Forum Settings → Independent forum site** to publish a standalone URL (`https://freenet.org/open/#<YOUR_ID>/`) with a custom title that lands visitors directly on that forum (`site-config.json`).
- **Personal / Community Mirror:** Open **This Device → Independent Fora mirror** to publish a standalone copy of Fora under your own control.
- **Two custody modes:**
  - **Updatable (your key only):** Signing key derived deterministically from your 24-word recovery phrase (plus optional `web-container-keys.toml` download for `web-container-tool` CLI compatibility), with a 1-click **"Update my site"** button. Because mirrors never auto-pull code from the official site, to upgrade your mirror to a newer Fora release simply open the newer release (or a verified immutable snapshot / local build) with the same 24-word recovery phrase and click **"Update my site"**. Share updatable mirrors only with people who trust you with the signing key.
  - **Immutable forever (burn-key):** Signed once (`version = 1`) with an ephemeral key wiped from memory immediately after signing. Recommended whenever sharing a mirror link publicly with strangers.
- **Zero dependency on maintainer keys:** All underlying runtime dependencies (the UI WASM chunks, the 13-contracts container, `web.contract.wasm`, and the pre-compressed base shell) live in **immutable burn-key containers** and are verified by SHA-256 inside the browser before assembly. Once published, even a total loss or compromise of the official maintainer's keys or computer cannot alter or take down your mirror.

### ⚠️ Mirror Trust & Security Risks

> **WARNING:** Never enter your 24-word Master Seed, import signing keys, or sign administrative actions on an unverified mirror.

A web container controls all HTML, JavaScript, and WASM executed inside your browser tab. Always evaluate the trustworthiness of the mirror operator **and** cryptographically verify the live container before entering any secrets. A malicious or compromised mirror could:
- Silently exfiltrate your **24-word Master Seed**, private signing keys, or decrypted direct messages as soon as you enter or unlock them.
- Forge or silently sign destructive actions with your identity (e.g., deleting posts, banning members, changing forum settings, or transferring forum ownership).
- Hide, censor, or inject fake posts, invites, or phishing links in the rendered UI.

If you do not want to trust any third-party mirror operator, either **verify the mirror's live bytes** against GitHub source (below), use a **verified immutable burn-key release**, or **build and serve Fora locally** from source (`dx serve --package fora-ui`).

### Immutable Burn-Key Releases

Unlike the rolling official container (which receives regular UI updates), an **Immutable Release** is published with a freshly generated ephemeral signing key that is destroyed immediately after publishing:

```powershell
pwsh ./deploy-fast.ps1 -SkipContractBuild -Production -ImmutableRelease -InlineAllContracts
```

- Once the ephemeral key is discarded, **nobody — not even the original publisher — can ever overwrite or backdoor that container ID**.
- Adding `-InlineAllContracts` bundles all 15 contracts inside the immutable container itself so it does not even depend on an external contracts container, and ensures its `fora-ui_bg.wasm` hash matches the GitHub Actions release attestation byte-for-byte.
- Official immutable release IDs and manifests are announced on **[GitHub Releases](https://github.com/HostFat/Fora/releases)**, the **[Fora Official Forum](https://freenet.org/open/#BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW/?route=/view/FBoNXa93Gus8utvZ4Fu15XFZNe9oF5A12LdLJuSeLP5U)**, and the **[Official River Chat](https://freenet.org/open/#racfArw26q5x46x353277525725517213355525555/?room=4gL974232255377525725517213355525555)**.

### Verify Any Live Container, Mirror, or Immutable Release Against GitHub Source

Anyone with a local Freenet node and Python 3 (zero external dependencies) can verify that **any** live Fora container — the official site, an immutable release, or a third-party community mirror — serves unmodified code matching this repository:

#### 1. Verify a live Freenet container (official, immutable release, or mirror)

```sh
# Clone the repo (or checkout a specific release tag, e.g. git checkout v1.0.0)
git clone https://github.com/HostFat/Fora.git && cd Fora

# Verify ANY live container or mirror served by your local Freenet node (http://127.0.0.1:7509)
python3 scripts/verify-fora-container.py <CONTRACT_OR_MIRROR_ID>

# Example — verify the official container:
python3 scripts/verify-fora-container.py BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW

# Optional — also cross-check fora-ui_bg.wasm & every file against a GitHub Release CI manifest:
python3 scripts/verify-fora-container.py <CONTRACT_OR_MIRROR_ID> --manifest fora-release-manifest.json
```

`scripts/verify-fora-container.py` automatically fetches the live container directly from your local Freenet node (`?__sandbox=1`), checks `index.html` for unexpected external scripts, reassembles and hashes all `fora-ui_bg.wasm` chunks, detects whether the container serves contracts inline or via a hybrid contracts container, and verifies **all 15/15 contract & delegate WASMs byte-for-byte** against `ui/public/contracts/` (and against `fora-release-manifest.json` when supplied).

#### 2. Verify that all 15 committed contract/delegate WASMs come from the public Rust source

To confirm that the `.wasm` binaries in `ui/public/contracts/` themselves were compiled from the exact Rust source published on GitHub (not tampered with before commit):

```sh
# Rebuilds all 15 contract & delegate WASMs reproducibly from Rust source and compares byte-for-byte
cargo run --locked --manifest-path tools/wasm-tool/Cargo.toml -- verify-committed
```

#### 3. Independent GitHub Actions Release Attestation

On every release tag (`v*`), [`.github/workflows/release-attestation.yml`](.github/workflows/release-attestation.yml) runs on a clean GitHub-hosted runner:
1. Runs `wasm-tool verify-committed` to prove all 15 contracts/delegates compile byte-identically from the tagged Rust source.
2. Builds `fora-ui_bg.wasm` reproducibly (`REPRODUCIBLE_BUILD=1`, `SOURCE_DATE_EPOCH`, path remapping, inline contracts).
3. Publishes `fora-release-manifest.json` and `SHA256SUMS-release.txt` to the GitHub Release so anyone can verify any official container, immutable snapshot, or mirror against the clean CI build hashes.

---

## Post-Quantum Hybrid Cryptography

Fora protects both **authenticity** and **confidentiality** against quantum adversaries using `freenet-crypto 0.1.1`:

- **Signatures:** Every ordinary action is signed with hybrid **Ed25519 + ML-DSA-65** (`HYBRID_DEFAULT`); irreversible governance actions (ownership transfer, key deactivation, algorithm upgrades) additionally require hash-based **SLH-DSA-SHA2-128s**.
- **Encryption (strict PQ-only):** Private forums, restricted categories, moderator trash, and 1:1 DM conversation keys use hybrid **X25519 + ML-KEM-1024** (NIST Level 5) + **XChaCha20-Poly1305** with **zero X25519-only fallback**.
- **Deterministic key recovery:** Clients derive their hybrid signing and ML-KEM-1024 keys deterministically from their 32-byte identity seed (recoverable via 24-word BIP-39 mnemonic). Contracts validate canonical FIPS 203 public keys and algorithm-tagged ciphertexts (`freenet-crypto`), with hot PQ/hash crates compiled at `opt-level = 3` in release builds.

---

## License

Fora is a fork of [River](https://github.com/freenet/river) and is distributed under the **GNU Lesser General Public License v3.0 (LGPL-3.0)**. See [LICENSE](LICENSE). The original River copyright and license notices are retained.
