# Fora

Decentralized forums and end-to-end encrypted direct messages on **Freenet** — public and private forums, categories, sectioned topics, portable identities (local PoW, GhostKey, Viso), and 1:1 private chats stored in Freenet contracts with no central server.

Fora *(formerly FreeTalk Plaza)* is a fork of [River](https://github.com/freenet/river) that replaces chat rooms with a full forum and private messaging stack on top of `freenet-stdlib 0.12`, Dioxus `0.7`, and Tailwind CSS `v4`.

- **Live Freenet Web Container:** `BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW`
  (`https://freenet.org/open/#BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW/`)
- **Source & Issues:** [github.com/HostFat/Fora](https://github.com/HostFat/Fora)

> **Work in progress:** Fora is under active development. Contract schema updates can re-key contracts; keep an encrypted backup of your identities and forums before major upgrades.

---

## Key Features

- **Public & Private Forums:** Invite-only or public forums, custom roles, restricted categories, ownership handover, GhostKey / Viso / PoW anti-spam entry policies, public preview links, and post-quantum hybrid encryption (**X25519 + ML-KEM-768**).
- **Scalable Forum Architecture:** Topics, sections, activity feeds, member lists, profiles, moderation queues, public directory, and image blobs live in dedicated sharded/paginated Freenet contracts with incremental delta sync, retention horizons, and deterministic CRDT merges.
- **Moderation & Content Removal:** Warnings, suspensions, bans, reports, physical image retirement (`fora-blob`), and physical text erasure (tombstones) on moderator/admin `Purge` (`fora-topic-contract`).
- **End-to-End Encrypted Direct Messages:**
  - Dedicated 1:1 `fora-dm-contract` conversations (zero bytes added to the forum contract, incremental deltas, newest-500 retention window, hybrid X25519 + ML-KEM-768 key sealing, reply quotes, reactions, and 5-second undo on delete).
  - Personal `fora-dm-inbox-contract` protected by lightweight 15-bit `blake3` Proof-of-Work and an optional **Private forums only** mode using unlinkable zero-knowledge blind Ed25519 commitments.
- **Local Key Custody & Portable Backups:**
  - Private signing keys are isolated in a dedicated `signing_keys_vault_v1` secret inside `fora-delegate` (scrubbed from the compacted `boards` state) and DM keys live inside `fora-dm-delegate`.
  - Passphrase-encrypted local backup export/import and multi-generation automatic delegate migration (`ExportAll` + legacy fallback).
- **Slim Lazy-Loading UI:** All 15 contract and delegate WASMs are fetched lazily on demand from `contracts/*.wasm` and verified against build-time `BLAKE3` hashes instead of being embedded in `fora-ui_bg.wasm`.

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

# Full release profile + publish to a second node through an SSH tunnel
pwsh ./deploy-fast.ps1 -SkipContractBuild -Production -ExtraApiPorts 7511
```

Options: `-Version N`, `-SkipCss`, `-SkipContractBuild`, `-Production`, `-DevBuild`, `-RebuildDelegates`, `-AcceptBlobRekey`, `-ExtraApiPorts <ports>`.

### Publish only

Re-publish an already signed bundle from `%APPDATA%\fora` without rebuilding:

```powershell
pwsh ./publish-only.ps1
pwsh ./publish-only.ps1 -ApiPort 7511
```

---

## Post-Quantum Hybrid Encryption

Private forums, restricted categories, and DM conversations use hybrid **X25519 + ML-KEM-768** key sealing:

- Clients derive deterministic ML-KEM-768 keys from their local identity, publish the 1184-byte encapsulation key, and combine X25519 + ML-KEM shared secrets before AEAD sealing.
- Contracts store and validate the opaque fixed-length PQ records and signatures without needing an ML-KEM implementation inside the contract WASM.
- X25519 ECIES blobs remain as fallback for backward compatibility.

---

## License

Fora is a fork of [River](https://github.com/freenet/river) and is distributed under the **GNU Lesser General Public License v3.0 (LGPL-3.0)**. See [LICENSE](LICENSE). The original River copyright and license notices are retained.
