# Fora

Decentralized forums and end-to-end encrypted direct messages on **Freenet** — public and private forums, categories, sectioned topics, portable identities (local PoW, GhostKey, Viso), and 1:1 private chats stored in Freenet contracts with no central server.

Fora *(formerly FreeTalk Plaza)* is a fork of [River](https://github.com/freenet/river) that replaces chat rooms with a full forum and private messaging stack on top of `freenet-stdlib 0.12`, Dioxus `0.7`, and Tailwind CSS `v4`.

- **Website:** [freefora.org](https://freefora.org) ([`fora-cli` Guide](https://freefora.org/cli.html))
- **Live Freenet Web Container:** `BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW`
  (`https://freenet.org/open/#BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW/`)
- **Source, Releases & Issues:** [github.com/HostFat/Fora](https://github.com/HostFat/Fora) · [CLI Releases](https://github.com/HostFat/Fora/releases)
- **Security Policy:** [SECURITY.md](SECURITY.md)

> **v1.0 Launch Baseline:** Fora runs on a clean post-quantum baseline (`freenet-stdlib 0.12.3`, `freenet-crypto 0.1.1`, hybrid `Ed25519 + ML-DSA-65` signatures, `SLH-DSA-SHA2-128s` governance, and strict `X25519 + ML-KEM-1024` encryption). Keep your 24-word Master Seed and owner-signed `.fora-archive` forum backups safe.

---

## Key Features

- **Public & Private Forums:** Invite-only or **open public join** (no invite needed, protected by configurable BLAKE3 Proof-of-Work / Viso / GhostKey anti-spam with explicit moderation confirmation), custom roles, restricted categories, ownership handover, public preview links, hybrid **Ed25519 + ML-DSA-65** signatures (**SLH-DSA-SHA2-128s** for irreversible governance), and strict post-quantum hybrid encryption (**X25519 + ML-KEM-1024**, zero X25519-only fallback).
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

# Frozen immutable snapshot (ephemeral burn-key destroyed immediately after publish; leaves rolling keys untouched)
pwsh ./deploy-fast.ps1 -SkipContractBuild -Production -ImmutableRelease
```

Options: `-Version N`, `-SkipCss`, `-SkipContractBuild`, `-PublishContractsContainer`, `-Production`, `-DevBuild`, `-RebuildDelegates`, `-AcceptBlobRekey`, `-UiWasmChunkCount N`, `-ExtraApiPorts <ports>`, `-ImmutableRelease`, `-WebContractWasm <path>`.

See **[freefora.org/mirror](https://freefora.org/mirror)** for running a local build from source, hosting a community mirror, or publishing immutable burn-key snapshots.

### Publish only

Re-publish an already signed bundle from `%APPDATA%\fora` without rebuilding:

```powershell
pwsh ./publish-only.ps1
pwsh ./publish-only.ps1 -ApiPort 7511
```

---

## Post-Quantum Hybrid Cryptography

Fora protects both **authenticity** and **confidentiality** against quantum adversaries using `freenet-crypto 0.1.1`:

- **Signatures:** Every ordinary action is signed with hybrid **Ed25519 + ML-DSA-65** (`HYBRID_DEFAULT`); irreversible governance actions (ownership transfer, key deactivation, algorithm upgrades) additionally require hash-based **SLH-DSA-SHA2-128s**.
- **Encryption (strict PQ-only):** Private forums, restricted categories, moderator trash, and 1:1 DM conversation keys use hybrid **X25519 + ML-KEM-1024** (NIST Level 5) + **XChaCha20-Poly1305** with **zero X25519-only fallback**.
- **Deterministic key recovery:** Clients derive their hybrid signing and ML-KEM-1024 keys deterministically from their 32-byte identity seed (recoverable via 24-word BIP-39 mnemonic). Contracts validate canonical FIPS 203 public keys and algorithm-tagged ciphertexts (`freenet-crypto`), with hot PQ/hash crates compiled at `opt-level = 3` in release builds.

---

## License

Fora is a fork of [River](https://github.com/freenet/river) and is distributed under the **GNU Lesser General Public License v3.0 (LGPL-3.0)**. See [LICENSE](LICENSE). The original River copyright and license notices are retained.
