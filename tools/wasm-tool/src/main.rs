//! Host-only helper for the delegate registry.
//!
//! The delegate key is `BLAKE3(BLAKE3(wasm) || params)`. `params` is empty for
//! FreeTalk, so the key is `BLAKE3(code_hash_bytes)`. Changing the delegate WASM
//! therefore changes the address the node uses for the user's boards.
//!
//! Subcommands:
//!   hash <file>                        print code_hash and delegate_key
//!   add [--dm] <version> <description> append the committed delegate WASM to its registry
//!   check [--staged | --ci <base> <head>] fail when a committed delegate WASM changed without a registry entry
//!   verify-committed                   verify every committed WASM exists, is valid WASM, and leaks no machine paths
//!   sync [--changed] [--dry-run] [--only <pkg>...] build WASMs reproducibly (copying to committed paths unless --dry-run)
//!
//! Exits non-zero on any error so `cargo make` tasks and CI stop.

mod mirror_base;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const COMMITTED_WASM: &str = "ui/public/contracts/fora_delegate.wasm";
const REGISTRY: &str = "legacy_delegates.toml";
const COMMITTED_DM_WASM: &str = "ui/public/contracts/fora_dm_delegate.wasm";
const DM_REGISTRY: &str = "legacy_dm_delegates.toml";
const CONTRACTS_REGISTRY: &str = "legacy_contracts.toml";

/// Contracts tracked in `legacy_contracts.toml` for lazy backward-probe
/// carry-forward across compatible WASM upgrades (8 forum-family contracts +
/// 4 standalone contracts: vault, dm, dm_inbox, directory).
const TRACKED_CONTRACTS: &[(&str, &str)] = &[
    ("board", "ui/public/contracts/fora_contract.wasm"),
    ("section", "ui/public/contracts/fora_section_contract.wasm"),
    ("topic", "ui/public/contracts/fora_topic_contract.wasm"),
    ("member", "ui/public/contracts/fora_member_contract.wasm"),
    ("profile", "ui/public/contracts/fora_profile_contract.wasm"),
    ("secret", "ui/public/contracts/fora_secret_contract.wasm"),
    ("moderation", "ui/public/contracts/fora_moderation_contract.wasm"),
    ("activity", "ui/public/contracts/fora_activity_contract.wasm"),
    ("vault", "ui/public/contracts/fora_vault_contract.wasm"),
    ("dm", "ui/public/contracts/fora_dm_contract.wasm"),
    ("dm_inbox", "ui/public/contracts/fora_dm_inbox_contract.wasm"),
    ("directory", "ui/public/contracts/fora_directory_contract.wasm"),
    ("fork", "ui/public/contracts/fora_fork_contract.wasm"),
    ("topic_meta", "ui/public/contracts/fora_topic_meta_contract.wasm"),
    ("file", "ui/public/contracts/fora_file_contract.wasm"),
    ("attestation", "ui/public/contracts/fora_attestation_contract.wasm"),
    ("ephemeral", "ui/public/contracts/fora_ephemeral_contract.wasm"),
    ("canary", "ui/public/contracts/fora_canary_contract.wasm"),
    ("mod_overlay", "ui/public/contracts/fora_mod_overlay_contract.wasm"),
    ("media_v2", "ui/public/contracts/fora_media_v2_contract.wasm"),
    ("imageboard", "ui/public/contracts/fora_imageboard_contract.wasm"),
    ("pow_signal", "ui/public/contracts/fora_pow_signal_contract.wasm"),
    ("pow_signal_argon2", "ui/public/contracts/fora_pow_signal_argon2_contract.wasm"),
];

/// Binaryen `wasm-opt` major version pinned to match `flake.lock`.
/// A different binaryen version changes output bytes and re-keys every WASM.
const EXPECTED_WASM_OPT_VERSION: &str = "125";

/// Each delegate whose key must survive a rebuild has its own registry.
/// The board delegate and the DM delegate are checked the same way.
const TRACKED_DELEGATES: &[(&str, &str)] = &[
    (COMMITTED_WASM, REGISTRY),
    (COMMITTED_DM_WASM, DM_REGISTRY),
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("hash") => cmd_hash(args.get(1)),
        Some("add") => cmd_add(&args[1..]),
        Some("add-contracts") => cmd_add_contracts(&args[1..]),
        Some("check") => cmd_check(&args[1..]),
        Some("verify-committed") => cmd_verify_committed(&args[1..]),
        Some("sync") => cmd_sync(&args[1..]),
        Some("build-mirror-base") => mirror_base::cmd_build_mirror_base(&args[1..]),
        _ => usage(),
    };
    if let Err(e) = code {
        eprintln!("ERROR: {e}");
        std::process::exit(1);
    }
}

fn usage() -> Result<(), String> {
    eprintln!(
        "usage:\n  wasm-tool hash <file>\n  wasm-tool add [--dm] <version> <description>\n  wasm-tool add-contracts [--only <kind>...] <version> <description>\n  wasm-tool check [--staged | --ci <base> <head>]\n  wasm-tool verify-committed\n  wasm-tool sync [--changed] [--dry-run] [--only <package>...]\n  wasm-tool build-mirror-base --source-dir <dir> --out-block <file> --out-meta <file> [--level 1..9]"
    );
    Err("no subcommand".into())
}

fn repo_root() -> PathBuf {
    // Resolve at runtime from the working directory, so moving or cloning the
    // checkout does not leave a compiled-in path behind.
    if let Ok(cwd) = std::env::current_dir() {
        for dir in cwd.ancestors() {
            if dir.join(REGISTRY).exists() && dir.join("Cargo.toml").exists() {
                return dir.to_path_buf();
            }
        }
    }
    // Fallback: tools/wasm-tool/ -> repo root
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("repo root")
        .to_path_buf()
}

fn hashes(bytes: &[u8]) -> (String, String) {
    let code_hash = blake3::hash(bytes);
    let delegate_key = blake3::hash(code_hash.as_bytes());
    (code_hash.to_hex().to_string(), delegate_key.to_hex().to_string())
}

fn cmd_hash(path: Option<&String>) -> Result<(), String> {
    let path = path.ok_or("hash needs a file path")?;
    let bytes = fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let (code_hash, delegate_key) = hashes(&bytes);
    println!("code_hash:    {code_hash}");
    println!("delegate_key: {delegate_key}");
    Ok(())
}

fn escape_toml_string(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn strip_toml_inline_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn unquote_toml_string(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

fn registry_contains_code_hash(registry: &str, hash: &str) -> bool {
    registry.lines().any(|line| {
        let trimmed = strip_toml_inline_comment(line).trim();
        trimmed
            .strip_prefix("code_hash")
            .and_then(|rest| rest.trim_start().strip_prefix('='))
            .map(|val| unquote_toml_string(val) == hash)
            .unwrap_or(false)
    })
}

fn parse_add_args(args: &[String]) -> Result<(bool, &str, &str), String> {
    let (is_dm, rest) = match args.first().map(String::as_str) {
        Some("--dm") => (true, &args[1..]),
        _ => (false, args),
    };
    let version = rest.first().map(String::as_str).ok_or("add needs a version, e.g. V2")?;
    let description = rest.get(1).map(String::as_str).ok_or("add needs a description")?;
    Ok((is_dm, version, description))
}

fn cmd_add(args: &[String]) -> Result<(), String> {
    let (is_dm, version, description) = parse_add_args(args)?;
    let (wasm_rel, registry_rel) = if is_dm {
        (COMMITTED_DM_WASM, DM_REGISTRY)
    } else {
        (COMMITTED_WASM, REGISTRY)
    };
    let root = repo_root();
    let wasm = root.join(wasm_rel);
    let bytes = fs::read(&wasm).map_err(|e| {
        format!(
            "cannot read {}: {e}. Restore the outgoing committed WASM from git before recording a migration (do not overwrite it with `sync-wasm` first).",
            wasm.display()
        )
    })?;
    let (code_hash, delegate_key) = hashes(&bytes);
    let registry = root.join(registry_rel);
    let mut text = fs::read_to_string(&registry).map_err(|e| format!("cannot read {}: {e}", registry.display()))?;

    if registry_contains_code_hash(&text, &code_hash) {
        println!("code_hash {code_hash} is already in {registry_rel} - nothing to do");
        return Ok(());
    }

    let date = today();
    let escaped_version = escape_toml_string(version);
    let escaped_description = escape_toml_string(description);
    text.push_str(&format!(
        "\n[[entry]]\nversion = \"{escaped_version}\"\ndescription = \"{escaped_description}\"\ndate = \"{date}\"\ndelegate_key = \"{delegate_key}\"\ncode_hash = \"{code_hash}\"\n"
    ));
    fs::write(&registry, text).map_err(|e| format!("cannot write {}: {e}", registry.display()))?;
    println!("Added {version} to {registry_rel}");
    println!("  code_hash:    {code_hash}");
    println!("  delegate_key: {delegate_key}");
    println!("\nNext: rebuild the WASMs, then commit {registry_rel} with them.");
    Ok(())
}

fn registry_contains_kind_and_hash(registry: &str, kind: &str, hash: &str) -> bool {
    let mut cur_kind: Option<&str> = None;
    let mut cur_hash: Option<&str> = None;
    let flush = |k: Option<&str>, h: Option<&str>| k == Some(kind) && h == Some(hash);

    for line in registry.lines() {
        let trimmed = strip_toml_inline_comment(line).trim();
        if trimmed == "[[entry]]" {
            if flush(cur_kind, cur_hash) {
                return true;
            }
            cur_kind = None;
            cur_hash = None;
            continue;
        }
        if let Some(val) = trimmed
            .strip_prefix("kind")
            .and_then(|rest| rest.trim_start().strip_prefix('='))
        {
            cur_kind = Some(unquote_toml_string(val));
        } else if let Some(val) = trimmed
            .strip_prefix("code_hash")
            .and_then(|rest| rest.trim_start().strip_prefix('='))
        {
            cur_hash = Some(unquote_toml_string(val));
        }
    }
    flush(cur_kind, cur_hash)
}

fn cmd_add_contracts(args: &[String]) -> Result<(), String> {
    let mut only_kinds: Vec<&str> = Vec::new();
    let mut positional: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--only" {
            i += 1;
            let k = args
                .get(i)
                .map(String::as_str)
                .ok_or("--only requires a contract kind")?;
            if !TRACKED_CONTRACTS.iter().any(|(known, _)| *known == k) {
                return Err(format!("unknown contract kind '{k}'"));
            }
            only_kinds.push(k);
        } else {
            positional.push(args[i].as_str());
        }
        i += 1;
    }

    let version = *positional
        .first()
        .ok_or("add-contracts needs a version, e.g. V1")?;
    let description = *positional
        .get(1)
        .ok_or("add-contracts needs a description")?;

    let root = repo_root();
    let registry = root.join(CONTRACTS_REGISTRY);
    let mut text = fs::read_to_string(&registry)
        .map_err(|e| format!("cannot read {}: {e}", registry.display()))?;

    let date = today();
    let escaped_version = escape_toml_string(version);
    let escaped_description = escape_toml_string(description);

    let mut added = 0usize;
    for (kind, wasm_rel) in TRACKED_CONTRACTS {
        if !only_kinds.is_empty() && !only_kinds.contains(kind) {
            continue;
        }
        let wasm = root.join(wasm_rel);
        let bytes = fs::read(&wasm).map_err(|e| {
            format!(
                "cannot read {}: {e}. Run `wasm-tool sync` first.",
                wasm.display()
            )
        })?;
        let (code_hash, _) = hashes(&bytes);
        if registry_contains_kind_and_hash(&text, kind, &code_hash) {
            println!("  {kind}: already recorded ({code_hash})");
            continue;
        }
        text.push_str(&format!(
            "\n[[entry]]\nkind = \"{kind}\"\nversion = \"{escaped_version}\"\ndescription = \"{escaped_description}\"\ndate = \"{date}\"\ncode_hash = \"{code_hash}\"\n"
        ));
        println!("  {kind}: added {version} ({code_hash})");
        added += 1;
    }

    if added > 0 {
        fs::write(&registry, text)
            .map_err(|e| format!("cannot write {}: {e}", registry.display()))?;
        println!("\nRecorded {added} contract hash(es) in {CONTRACTS_REGISTRY}.");
    } else {
        println!("\nAll selected contract hashes are already in {CONTRACTS_REGISTRY}.");
    }
    Ok(())
}

struct WasmTarget {
    package: &'static str,
    manifest_dir: &'static str,
    wasm_file: &'static str,
    destinations: &'static [&'static str],
    watch_paths: &'static [&'static str],
}

const WASM_TARGETS: &[WasmTarget] = &[
    WasmTarget {
        package: "fora-contract",
        manifest_dir: "fora-contract",
        wasm_file: "fora_contract.wasm",
        destinations: &["ui/public/contracts/fora_contract.wasm"],
        watch_paths: &["fora-contract", "common"],
    },
    WasmTarget {
        package: "fora-delegate",
        manifest_dir: "fora-delegate",
        wasm_file: "fora_delegate.wasm",
        destinations: &["ui/public/contracts/fora_delegate.wasm"],
        watch_paths: &[
            "fora-delegate",
            "common/Cargo.toml",
            "common/src/lib.rs",
            "common/src/util.rs",
            "common/src/chat_delegate.rs",
            "common/src/crypto.rs",
            "common/src/board_state/member.rs",
        ],
    },
    WasmTarget {
        package: "fora-dm-delegate",
        manifest_dir: "dm-delegate",
        wasm_file: "fora_dm_delegate.wasm",
        destinations: &["ui/public/contracts/fora_dm_delegate.wasm"],
        watch_paths: &["dm-delegate", "dm-core"],
    },
    WasmTarget {
        package: "fora-dm-contract",
        manifest_dir: "dm-contract",
        wasm_file: "fora_dm_contract.wasm",
        destinations: &["ui/public/contracts/fora_dm_contract.wasm"],
        watch_paths: &["dm-contract", "dm-core"],
    },
    WasmTarget {
        package: "fora-dm-inbox-contract",
        manifest_dir: "dm-inbox-contract",
        wasm_file: "fora_dm_inbox_contract.wasm",
        destinations: &["ui/public/contracts/fora_dm_inbox_contract.wasm"],
        watch_paths: &[
            "dm-inbox-contract",
            "common/Cargo.toml",
            "common/src/lib.rs",
            "common/src/util.rs",
            "common/src/dm_inbox.rs",
            "common/src/crypto.rs",
            "common/src/board_state/member.rs",
            "common/src/board_state/member_shards.rs",
            "common/src/board_state/configuration.rs",
            "common/src/board_state/invites.rs",
            "common/src/board_state/ownership.rs",
            "common/src/board_state/rate_limit.rs",
            "common/src/board_state/roles.rs",
        ],
    },
    WasmTarget {
        package: "fora-topic-contract",
        manifest_dir: "topic-contract",
        wasm_file: "fora_topic_contract.wasm",
        destinations: &["ui/public/contracts/fora_topic_contract.wasm"],
        watch_paths: &["topic-contract", "topic-core", "common"],
    },
    WasmTarget {
        package: "fora-section-contract",
        manifest_dir: "section-contract",
        wasm_file: "fora_section_contract.wasm",
        destinations: &["ui/public/contracts/fora_section_contract.wasm"],
        watch_paths: &["section-contract", "common"],
    },
    WasmTarget {
        package: "fora-activity-contract",
        manifest_dir: "activity-contract",
        wasm_file: "fora_activity_contract.wasm",
        destinations: &["ui/public/contracts/fora_activity_contract.wasm"],
        watch_paths: &["activity-contract", "common"],
    },
    WasmTarget {
        package: "fora-moderation-contract",
        manifest_dir: "moderation-contract",
        wasm_file: "fora_moderation_contract.wasm",
        destinations: &["ui/public/contracts/fora_moderation_contract.wasm"],
        watch_paths: &["moderation-contract", "common"],
    },
    WasmTarget {
        package: "fora-profile-contract",
        manifest_dir: "profile-contract",
        wasm_file: "fora_profile_contract.wasm",
        destinations: &["ui/public/contracts/fora_profile_contract.wasm"],
        watch_paths: &["profile-contract", "common"],
    },
    WasmTarget {
        package: "fora-member-contract",
        manifest_dir: "member-contract",
        wasm_file: "fora_member_contract.wasm",
        destinations: &["ui/public/contracts/fora_member_contract.wasm"],
        watch_paths: &["member-contract", "common"],
    },
    WasmTarget {
        package: "fora-secret-contract",
        manifest_dir: "secret-contract",
        wasm_file: "fora_secret_contract.wasm",
        destinations: &["ui/public/contracts/fora_secret_contract.wasm"],
        watch_paths: &["secret-contract", "common"],
    },
    WasmTarget {
        package: "fora-blob",
        manifest_dir: "fora-blob",
        wasm_file: "fora_blob.wasm",
        destinations: &["ui/public/contracts/fora_blob.wasm"],
        watch_paths: &["fora-blob", "fora-blob-core"],
    },
    WasmTarget {
        package: "fora-directory-contract",
        manifest_dir: "directory-contract",
        wasm_file: "fora_directory_contract.wasm",
        destinations: &["ui/public/contracts/fora_directory_contract.wasm"],
        watch_paths: &["directory-contract", "directory-core"],
    },
    WasmTarget {
        package: "fora-vault-contract",
        manifest_dir: "vault-contract",
        wasm_file: "fora_vault_contract.wasm",
        destinations: &["ui/public/contracts/fora_vault_contract.wasm"],
        watch_paths: &["vault-contract", "vault-core"],
    },
    WasmTarget {
        package: "fora-fork-contract",
        manifest_dir: "fork-contract",
        wasm_file: "fora_fork_contract.wasm",
        destinations: &["ui/public/contracts/fora_fork_contract.wasm"],
        watch_paths: &["fork-contract", "fork-core"],
    },
    WasmTarget {
        package: "fora-topic-meta-contract",
        manifest_dir: "topic-meta-contract",
        wasm_file: "fora_topic_meta_contract.wasm",
        destinations: &["ui/public/contracts/fora_topic_meta_contract.wasm"],
        watch_paths: &["topic-meta-contract", "topic-meta-core"],
    },
    WasmTarget {
        package: "fora-file-contract",
        manifest_dir: "file-contract",
        wasm_file: "fora_file_contract.wasm",
        destinations: &["ui/public/contracts/fora_file_contract.wasm"],
        watch_paths: &["file-contract", "file-core"],
    },
    WasmTarget {
        package: "fora-attestation-contract",
        manifest_dir: "attestation-contract",
        wasm_file: "fora_attestation_contract.wasm",
        destinations: &["ui/public/contracts/fora_attestation_contract.wasm"],
        watch_paths: &["attestation-contract", "attestation-core"],
    },
    WasmTarget {
        package: "fora-ephemeral-contract",
        manifest_dir: "ephemeral-contract",
        wasm_file: "fora_ephemeral_contract.wasm",
        destinations: &["ui/public/contracts/fora_ephemeral_contract.wasm"],
        watch_paths: &["ephemeral-contract", "ephemeral-core"],
    },
    WasmTarget {
        package: "fora-canary-contract",
        manifest_dir: "canary-contract",
        wasm_file: "fora_canary_contract.wasm",
        destinations: &["ui/public/contracts/fora_canary_contract.wasm"],
        watch_paths: &["canary-contract", "canary-core"],
    },
    WasmTarget {
        package: "fora-mod-overlay-contract",
        manifest_dir: "mod-overlay-contract",
        wasm_file: "fora_mod_overlay_contract.wasm",
        destinations: &["ui/public/contracts/fora_mod_overlay_contract.wasm"],
        watch_paths: &["mod-overlay-contract", "mod-overlay-core"],
    },
    WasmTarget {
        package: "fora-media-v2-contract",
        manifest_dir: "media-v2-contract",
        wasm_file: "fora_media_v2_contract.wasm",
        destinations: &["ui/public/contracts/fora_media_v2_contract.wasm"],
        watch_paths: &["media-v2-contract", "media-v2-core"],
    },
    WasmTarget {
        package: "fora-imageboard-contract",
        manifest_dir: "imageboard-contract",
        wasm_file: "fora_imageboard_contract.wasm",
        destinations: &["ui/public/contracts/fora_imageboard_contract.wasm"],
        watch_paths: &["imageboard-contract", "imageboard-core", "media-v2-core"],
    },
    WasmTarget {
        package: "fora-pow-signal-contract",
        manifest_dir: "pow-signal-contract",
        wasm_file: "fora_pow_signal_contract.wasm",
        destinations: &["ui/public/contracts/fora_pow_signal_contract.wasm"],
        watch_paths: &["pow-signal-contract", "pow-signal-core"],
    },
    WasmTarget {
        package: "fora-pow-signal-argon2-contract",
        manifest_dir: "pow-signal-argon2-contract",
        wasm_file: "fora_pow_signal_argon2_contract.wasm",
        destinations: &["ui/public/contracts/fora_pow_signal_argon2_contract.wasm"],
        watch_paths: &["pow-signal-argon2-contract", "pow-signal-argon2-core"],
    },
    WasmTarget {
        package: "fora-media-page-contract",
        manifest_dir: "media-page-contract",
        wasm_file: "fora_media_page_contract.wasm",
        destinations: &["ui/public/contracts/fora_media_page_contract.wasm"],
        watch_paths: &["media-page-contract", "media-page-core"],
    },
];

fn newest_mtime(path: &Path) -> Option<std::time::SystemTime> {
    let meta = fs::metadata(path).ok()?;
    if meta.is_file() {
        return meta.modified().ok();
    }
    if !meta.is_dir() {
        return None;
    }
    // Include the directory's own mtime so file deletions inside watched dirs
    // trigger a rebuild under `wasm-tool sync --changed`.
    let mut newest: Option<std::time::SystemTime> = meta.modified().ok();
    let Ok(entries) = fs::read_dir(path) else {
        return None;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
            if name == "target" {
                continue;
            }
        }
        let mtime = newest_mtime(&p);
        if let Some(t) = mtime {
            if newest.is_none_or(|cur| t > cur) {
                newest = Some(t);
            }
        }
    }
    newest
}

fn target_needs_rebuild(root: &Path, target: &WasmTarget) -> bool {
    let mut oldest_dst: Option<std::time::SystemTime> = None;
    for dst in target.destinations {
        let path = root.join(dst);
        let Ok(meta) = fs::metadata(&path) else {
            return true;
        };
        let Ok(mtime) = meta.modified() else {
            return true;
        };
        if oldest_dst.is_none_or(|cur| mtime < cur) {
            oldest_dst = Some(mtime);
        }
    }
    let Some(oldest_dst) = oldest_dst else {
        return true;
    };
    let manifest_dir = root.join(target.manifest_dir);
    for extra in [
        root.join("Cargo.toml"),
        manifest_dir.join("Cargo.toml"),
        manifest_dir.join("Cargo.lock"),
    ] {
        if let Some(t) = newest_mtime(&extra) {
            if t > oldest_dst {
                return true;
            }
        }
    }
    for rel in target.watch_paths {
        if let Some(t) = newest_mtime(&root.join(rel)) {
            if t > oldest_dst {
                return true;
            }
        }
    }
    false
}

fn matches_only_filter(target: &WasmTarget, filter: &str) -> bool {
    let normalized = filter.trim().to_ascii_lowercase();
    let pkg = target.package.to_ascii_lowercase();
    let short = pkg.strip_prefix("fora-").unwrap_or(&pkg);
    normalized == pkg
        || normalized == short
        || normalized == target.manifest_dir.to_ascii_lowercase()
}

fn cmd_sync(args: &[String]) -> Result<(), String> {
    let root = repo_root();
    let mut changed_only = false;
    let mut dry_run = false;
    let mut only_filters: Vec<String> = Vec::new();
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--changed" => {
                changed_only = true;
                idx += 1;
            }
            "--dry-run" => {
                dry_run = true;
                idx += 1;
            }
            "--only" => {
                idx += 1;
                let before = only_filters.len();
                while idx < args.len() && !args[idx].starts_with("--") {
                    for part in args[idx].split(',') {
                        if !part.trim().is_empty() {
                            only_filters.push(part.trim().to_string());
                        }
                    }
                    idx += 1;
                }
                if only_filters.len() == before {
                    let valid: Vec<&str> = WASM_TARGETS.iter().map(|t| t.package).collect();
                    return Err(format!(
                        "--only requires at least one package name. Valid packages: {}",
                        valid.join(", ")
                    ));
                }
            }
            other => {
                return Err(format!("unknown sync option: {other}"));
            }
        }
    }

    let mut selected: Vec<&WasmTarget> = if only_filters.is_empty() {
        WASM_TARGETS.iter().collect()
    } else {
        for filter in &only_filters {
            if !WASM_TARGETS.iter().any(|t| matches_only_filter(t, filter)) {
                let valid: Vec<&str> = WASM_TARGETS.iter().map(|t| t.package).collect();
                return Err(format!(
                    "unknown package '{filter}' for --only. Valid packages: {}",
                    valid.join(", ")
                ));
            }
        }
        WASM_TARGETS
            .iter()
            .filter(|t| only_filters.iter().any(|f| matches_only_filter(t, f)))
            .collect()
    };

    if changed_only {
        selected.retain(|target| {
            let dirty = target_needs_rebuild(&root, target);
            if !dirty {
                println!("up to date: {} (skipped)", target.package);
            }
            dirty
        });
    }

    if selected.is_empty() {
        println!("All selected contract/delegate WASMs are up to date.");
        return Ok(());
    }

    verify_wasm_opt_version()?;

    // Each contract and delegate has its own isolated Cargo.toml + Cargo.lock
    // and builds into its own target dir under `target/wasm-isolated/<dir>`
    // with `--locked`. Path remapping via CARGO_ENCODED_RUSTFLAGS (which
    // handles paths with spaces cleanly) keeps two machines on the same bytes.
    let encoded_rustflags = encoded_remap_rustflags(&root);
    println!(
        "CARGO_ENCODED_RUSTFLAGS: {}",
        encoded_rustflags.replace('\x1f', " ")
    );

    let probes = path_probes(&root);
    for target in &selected {
        let manifest_path = root.join(target.manifest_dir).join("Cargo.toml");
        let target_dir = root.join("target/wasm-isolated").join(target.manifest_dir);
        println!("building {} ({})...", target.package, target.manifest_dir);
        let status = Command::new("cargo")
            .arg("build")
            .arg("--manifest-path")
            .arg(&manifest_path)
            .args([
                "--locked",
                "--profile",
                "release",
                "--target",
                "wasm32-unknown-unknown",
            ])
            .arg("--target-dir")
            .arg(&target_dir)
            .current_dir(&root)
            .env_remove("RUSTFLAGS")
            .env("CARGO_ENCODED_RUSTFLAGS", &encoded_rustflags)
            .status()
            .map_err(|e| format!("cannot run cargo for {}: {e}", target.package))?;
        if !status.success() {
            return Err(format!("cargo build failed for {}", target.package));
        }

        let src = target_dir
            .join("wasm32-unknown-unknown/release")
            .join(target.wasm_file);
        let opt = optimize_wasm(&src)?;
        let verify_and_copy = (|| -> Result<(), String> {
            let opt_bytes =
                fs::read(&opt).map_err(|e| format!("cannot read {}: {e}", opt.display()))?;
            verify_wasm_magic(&opt, &opt_bytes)?;
            refuse_machine_paths_bytes(&opt, &opt_bytes, &probes)?;
            if dry_run {
                println!(
                    "verified {} ({} bytes, dry-run)",
                    target.package,
                    opt_bytes.len()
                );
            } else {
                for dst in target.destinations {
                    let dst = root.join(dst);
                    if let Some(parent) = dst.parent() {
                        fs::create_dir_all(parent)
                            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
                    }
                    fs::copy(&opt, &dst).map_err(|e| {
                        format!("cannot copy {} to {}: {e}", opt.display(), dst.display())
                    })?;
                    println!("copied {} -> {}", opt.display(), dst.display());
                }
            }
            Ok(())
        })();
        let _ = fs::remove_file(&opt);
        verify_and_copy?;
    }
    if dry_run {
        println!("\nDry-run complete: all selected WASMs built, optimized, and passed path checks.");
    } else {
        println!("\nVerify with: cargo make check-migration");
    }
    Ok(())
}

fn cmd_verify_committed(args: &[String]) -> Result<(), String> {
    if let Some(extra) = args.first() {
        return Err(format!("unexpected argument for verify-committed: {extra}"));
    }
    let root = repo_root();
    let mut count = 0usize;
    for target in WASM_TARGETS {
        for dst in target.destinations {
            let path = root.join(dst);
            let bytes = fs::read(&path).map_err(|e| {
                format!(
                    "committed WASM missing or unreadable at {}: {e}",
                    path.display()
                )
            })?;
            verify_wasm_magic(&path, &bytes)?;
            refuse_machine_paths_bytes(&path, &bytes, &[])?;
            count += 1;
        }
    }
    println!("Verified {count} committed WASM file(s): valid headers, no leaked machine paths.");
    Ok(())
}

enum CheckMode<'a> {
    WorkingTree,
    Staged,
    Ci { base: &'a str, head: &'a str },
}

fn parse_check_mode(args: &[String]) -> Result<CheckMode<'_>, String> {
    match args.first().map(String::as_str) {
        None => Ok(CheckMode::WorkingTree),
        Some("--staged") => {
            if args.len() > 1 {
                return Err(format!(
                    "unexpected extra argument for check --staged: {}",
                    args[1]
                ));
            }
            Ok(CheckMode::Staged)
        }
        Some("--ci") => {
            let base = args
                .get(1)
                .map(String::as_str)
                .ok_or("check --ci needs BASE_SHA")?;
            let head = args
                .get(2)
                .map(String::as_str)
                .ok_or("check --ci needs HEAD_SHA")?;
            if args.len() > 3 {
                return Err(format!(
                    "unexpected extra argument for check --ci: {}",
                    args[3]
                ));
            }
            Ok(CheckMode::Ci { base, head })
        }
        Some(other) => Err(format!("unknown check option: {other}")),
    }
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    let mode = parse_check_mode(args)?;
    let root = repo_root();
    for (wasm, registry) in TRACKED_DELEGATES {
        check_one(&root, wasm, registry, &mode)?;
    }
    Ok(())
}

fn check_one(root: &Path, wasm: &str, registry_rel: &str, mode: &CheckMode<'_>) -> Result<(), String> {
    match mode {
        CheckMode::Ci { base, head } => {
            let base_hash = hash_at_ref(root, base, wasm)?;
            let head_hash = hash_at_ref(root, head, wasm)?;
            let Some(base_hash) = base_hash else {
                println!("{wasm} did not exist at base {base} - no migration needed");
                return Ok(());
            };
            let head_hash = head_hash.ok_or_else(|| format!("{wasm} was deleted at head {head}"))?;
            if base_hash == head_hash {
                println!("{wasm} unchanged - no migration needed");
                return Ok(());
            }
            let head_registry = file_at_ref(root, head, registry_rel)?;
            if registry_contains_code_hash(&head_registry, &base_hash) {
                println!("{wasm} changed and the old hash is registered - OK");
                return Ok(());
            }
            Err(format!(
                "{wasm} changed ({base_hash} -> {head_hash}) but {base_hash} is not in \
                 {registry_rel} on HEAD. Record the outgoing code_hash before replacing the WASM."
            ))
        }
        CheckMode::Staged => {
            let Some(head_hash) = hash_at_ref(root, "HEAD", wasm)? else {
                println!("{wasm} is not tracked at HEAD - treating as a new baseline");
                return Ok(());
            };
            let staged_wasm = staged_bytes(root, wasm)?.ok_or_else(|| {
                format!("{wasm} is not present in the git index (deleted or unstaged)")
            })?;
            let (staged_hash, _) = hashes(&staged_wasm);
            if staged_hash == head_hash {
                println!("{wasm} staged matches HEAD - no migration needed");
                return Ok(());
            }
            let staged_registry = staged_bytes(root, registry_rel)?.ok_or_else(|| {
                format!(
                    "{wasm} changed in the git index ({head_hash} -> {staged_hash}) and \
                     {registry_rel} is not present in the git index. Record the outgoing \
                     code_hash and stage {registry_rel} first."
                )
            })?;
            let staged_registry = String::from_utf8_lossy(&staged_registry);
            if registry_contains_code_hash(&staged_registry, &head_hash) {
                println!("{wasm} changed in index and the old hash is registered - OK");
                return Ok(());
            }
            Err(format!(
                "{wasm} changed in the git index ({head_hash} -> {staged_hash}) and \
                 {head_hash} is not in staged {registry_rel}. Record the outgoing code_hash \
                 and stage {registry_rel} first."
            ))
        }
        CheckMode::WorkingTree => {
            let wasm_path = root.join(wasm);
            let registry_path = root.join(registry_rel);
            let registry = fs::read_to_string(&registry_path)
                .map_err(|e| format!("cannot read {}: {e}", registry_path.display()))?;
            let working = fs::read(&wasm_path)
                .map_err(|e| format!("cannot read {}: {e}", wasm_path.display()))?;
            let (working_hash, _) = hashes(&working);
            let Some(head_hash) = hash_at_ref(root, "HEAD", wasm)? else {
                println!("{wasm} is not tracked at HEAD - treating as a new baseline");
                return Ok(());
            };
            if working_hash == head_hash {
                println!("{wasm} matches HEAD - no migration needed");
                return Ok(());
            }
            if registry_contains_code_hash(&registry, &head_hash) {
                println!("{wasm} changed and the old hash is registered - OK");
                return Ok(());
            }
            Err(format!(
                "{wasm} changed in the working tree ({head_hash} -> {working_hash}) and \
                 {head_hash} is not in {registry_rel}. Record the outgoing code_hash first."
            ))
        }
    }
}

fn staged_bytes(root: &Path, path: &str) -> Result<Option<Vec<u8>>, String> {
    let spec = format!(":{path}");
    let exists = Command::new("git")
        .args(["cat-file", "-e", &spec])
        .current_dir(root)
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if !exists.success() {
        return Ok(None);
    }
    let out = Command::new("git")
        .args(["show", &spec])
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run git show: {e}"))?;
    if !out.status.success() {
        return Err(format!("git show failed for {spec}"));
    }
    Ok(Some(out.stdout))
}

fn hash_at_ref(root: &Path, git_ref: &str, wasm: &str) -> Result<Option<String>, String> {
    let commit_exists = Command::new("git")
        .args(["cat-file", "-e", &format!("{git_ref}^{{commit}}")])
        .current_dir(root)
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if !commit_exists.success() {
        return Err(format!(
            "git commit '{git_ref}' is not available locally (ensure checkout has fetch-depth: 0)"
        ));
    }
    let exists = Command::new("git")
        .args(["cat-file", "-e", &format!("{git_ref}:{wasm}")])
        .current_dir(root)
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if !exists.success() {
        return Ok(None);
    }
    let out = Command::new("git")
        .args(["show", &format!("{git_ref}:{wasm}")])
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run git show: {e}"))?;
    if !out.status.success() {
        return Err(format!("git show failed for {git_ref}:{wasm}"));
    }
    Ok(Some(hashes(&out.stdout).0))
}

fn file_at_ref(root: &Path, git_ref: &str, path: &str) -> Result<String, String> {
    let out = Command::new("git")
        .args(["show", &format!("{git_ref}:{path}")])
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run git show: {e}"))?;
    if !out.status.success() {
        return Err(format!("git show failed for {git_ref}:{path}"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// `--remap-path-prefix` for the roots that otherwise land in panic locations
/// and make the WASM depend on the machine that built it. Uses Cargo's
/// `\x1f`-delimited `CARGO_ENCODED_RUSTFLAGS` so paths with spaces work.
/// Deliberately does NOT inherit ambient `RUSTFLAGS` / `CARGO_ENCODED_RUSTFLAGS`
/// so builds remain reproducible across machines with custom environment flags.
fn encoded_remap_rustflags(root: &Path) -> String {
    let mut flags: Vec<String> = Vec::new();

    let home = non_empty_env("USERPROFILE").or_else(|| non_empty_env("HOME"));
    let cargo = non_empty_env("CARGO_HOME")
        .or_else(|| home.as_deref().map(|h| format!("{h}/.cargo")))
        .unwrap_or_default();
    let rustup = non_empty_env("RUSTUP_HOME")
        .or_else(|| home.as_deref().map(|h| format!("{h}/.rustup")))
        .unwrap_or_default();
    let sysroot = rustc_sysroot().unwrap_or_default();
    let repo = root.display().to_string();

    for (prefix, name) in [
        (cargo, "/cargo"),
        (rustup, "/rustup"),
        (sysroot, "/rustup"),
        (repo, "/build"),
    ] {
        push_remap(&mut flags, &prefix, name);
    }
    flags.join("\x1f")
}

fn rustc_sysroot() -> Option<String> {
    let out = Command::new("rustc").args(["--print", "sysroot"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn push_remap(flags: &mut Vec<String>, prefix: &str, name: &str) {
    if prefix.is_empty() {
        return;
    }
    let flag = format!("--remap-path-prefix={prefix}={name}");
    if !flags.contains(&flag) {
        flags.push(flag);
    }
    let forward = prefix.replace('\\', "/");
    if forward != prefix {
        let forward_flag = format!("--remap-path-prefix={forward}={name}");
        if !flags.contains(&forward_flag) {
            flags.push(forward_flag);
        }
    }
    let back = prefix.replace('/', "\\");
    if back != prefix && back != forward {
        let back_flag = format!("--remap-path-prefix={back}={name}");
        if !flags.contains(&back_flag) {
            flags.push(back_flag);
        }
    }
}

fn path_probes(root: &Path) -> Vec<String> {
    let home = non_empty_env("USERPROFILE").or_else(|| non_empty_env("HOME"));
    let cargo = non_empty_env("CARGO_HOME")
        .or_else(|| home.as_deref().map(|h| format!("{h}/.cargo")));
    let rustup = non_empty_env("RUSTUP_HOME")
        .or_else(|| home.as_deref().map(|h| format!("{h}/.rustup")));
    let mut probes = vec![root.display().to_string()];
    for candidate in [cargo, rustup, home, rustc_sysroot()].into_iter().flatten() {
        probes.push(candidate);
    }
    let forward: Vec<String> = probes.iter().map(|probe| probe.replace('\\', "/")).collect();
    let back: Vec<String> = probes.iter().map(|probe| probe.replace('/', "\\")).collect();
    probes.extend(forward);
    probes.extend(back);
    probes.retain(|probe| probe.len() >= 4);
    probes.sort();
    probes.dedup();
    probes
}

fn verify_wasm_magic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if bytes.len() < 8 || &bytes[..4] != b"\0asm" {
        return Err(format!(
            "REFUSING: {} is not a valid WebAssembly binary (missing \\0asm magic header)",
            path.display()
        ));
    }
    Ok(())
}

fn refuse_machine_paths_bytes(path: &Path, bytes: &[u8], probes: &[String]) -> Result<(), String> {
    for probe in probes {
        if contains_bytes(bytes, probe.as_bytes()) {
            return Err(format!(
                "REFUSING: {} contains the build-machine path '{probe}'",
                path.display()
            ));
        }
    }
    for pattern in [
        b"/home/" as &[u8],
        b"/Users/",
        b"C:\\Users\\",
        b"C:/Users/",
        b"/nix/store/",
    ] {
        if contains_bytes(bytes, pattern) {
            return Err(format!(
                "REFUSING: {} contains a build-machine path ({})",
                path.display(),
                String::from_utf8_lossy(pattern)
            ));
        }
    }
    Ok(())
}

fn wasm_opt_version_matches(version: &str, expected: &str) -> bool {
    version == expected
        || version
            .strip_prefix(expected)
            .is_some_and(|rest| rest.starts_with(' '))
}

fn verify_wasm_opt_version() -> Result<(), String> {
    let out = Command::new("wasm-opt")
        .arg("--version")
        .output()
        .map_err(|e| {
            format!(
                "cannot run `wasm-opt --version`: {e}. Install binaryen version \
                 {EXPECTED_WASM_OPT_VERSION} (matching flake.lock) so WASM bytes stay reproducible."
            )
        })?;
    if !out.status.success() {
        return Err("`wasm-opt --version` failed".into());
    }
    let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let expected = format!("wasm-opt version {EXPECTED_WASM_OPT_VERSION}");
    if !wasm_opt_version_matches(&version, &expected) {
        return Err(format!(
            "REFUSING: expected `{expected}` (matching flake.lock), found `{version}`. \
             A different binaryen version re-keys every WASM."
        ));
    }
    println!("{version}");
    Ok(())
}

/// Optimize `path` into a separate sibling `.wasm.opt` file without mutating
/// Cargo's raw `.wasm` output in place so repeated `sync` runs always start
/// from the exact same unoptimized input.
fn optimize_wasm(path: &Path) -> Result<PathBuf, String> {
    let tmp = path.with_extension("wasm.opt");
    let status = Command::new("wasm-opt")
        .args([
            "-Oz",
            "--strip-debug",
            "--strip-producers",
            "--enable-bulk-memory",
            "--enable-sign-ext",
            "--enable-mutable-globals",
            "--enable-nontrapping-float-to-int",
            "--enable-multivalue",
            "--enable-reference-types",
        ])
        .arg(path)
        .arg("-o")
        .arg(&tmp)
        .status()
        .map_err(|e| format!("cannot run wasm-opt on {}: {e}", path.display()))?;
    if !status.success() {
        let _ = fs::remove_file(&tmp);
        return Err(format!("wasm-opt failed on {}", path.display()));
    }
    Ok(tmp)
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|window| window == needle)
}

/// UTC date as YYYY-MM-DD, without pulling in chrono.
fn today() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_toml_inline_comment_preserves_hashes_inside_quotes() {
        assert_eq!(
            strip_toml_inline_comment(r#"code_hash = "abc#123" # trailing comment"#).trim(),
            r#"code_hash = "abc#123""#
        );
        assert_eq!(
            strip_toml_inline_comment("code_hash = 'abc#123' # comment").trim(),
            "code_hash = 'abc#123'"
        );
        assert_eq!(
            strip_toml_inline_comment(r#"description = "escaped \" # still string" # end"#).trim(),
            r#"description = "escaped \" # still string""#
        );
    }

    #[test]
    fn registry_hash_lookup_handles_inline_comments() {
        let toml = r#"
[[entry]]
version = "V1"
code_hash = "deadbeef" # previous release
"#;
        assert!(registry_contains_code_hash(toml, "deadbeef"));
        assert!(!registry_contains_code_hash(toml, "cafebabe"));
    }

    #[test]
    fn registry_kind_and_hash_matches_only_same_entry() {
        let toml = r#"
[[entry]]
kind = "board" # primary
code_hash = "hash-a"

[[entry]]
kind = "topic"
code_hash = "hash-b" # note
"#;
        assert!(registry_contains_kind_and_hash(toml, "board", "hash-a"));
        assert!(registry_contains_kind_and_hash(toml, "topic", "hash-b"));
        assert!(!registry_contains_kind_and_hash(toml, "board", "hash-b"));
    }

    #[test]
    fn wasm_opt_version_requires_token_boundary() {
        assert!(wasm_opt_version_matches("wasm-opt version 125", "wasm-opt version 125"));
        assert!(wasm_opt_version_matches(
            "wasm-opt version 125 (version_125)",
            "wasm-opt version 125"
        ));
        assert!(!wasm_opt_version_matches("wasm-opt version 1250", "wasm-opt version 125"));
        assert!(!wasm_opt_version_matches("wasm-opt version 125.1", "wasm-opt version 125"));
    }

    #[test]
    fn wasm_magic_and_machine_path_checks_enforce_invariants() {
        let p = Path::new("test.wasm");
        assert!(verify_wasm_magic(p, b"\0asm\x01\0\0\0").is_ok());
        assert!(verify_wasm_magic(p, b"not-wasm").is_err());
        assert!(verify_wasm_magic(p, b"\0asm").is_err());

        assert!(refuse_machine_paths_bytes(p, b"/build/common/src/lib.rs", &[]).is_ok());
        assert!(refuse_machine_paths_bytes(p, b"/home/runner/work/Fora", &[]).is_err());
        assert!(refuse_machine_paths_bytes(p, b"/nix/store/abc-rust", &[]).is_err());
        assert!(refuse_machine_paths_bytes(p, b"C:\\Users\\dev\\Fora", &[]).is_err());
    }
}
