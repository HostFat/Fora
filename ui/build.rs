use chrono::{DateTime, Utc};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    // Deterministic timestamp when SOURCE_DATE_EPOCH or REPRODUCIBLE_BUILD=1 is
    // set so `fora-ui_bg.wasm` can be reproduced byte-for-byte from git source.
    let build_timestamp_iso = if let Ok(epoch_str) = std::env::var("SOURCE_DATE_EPOCH") {
        if let Ok(secs) = epoch_str.trim().parse::<i64>() {
            DateTime::<Utc>::from_timestamp(secs, 0)
                .unwrap_or_else(Utc::now)
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        } else {
            Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        }
    } else if std::env::var("REPRODUCIBLE_BUILD")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        Command::new("git")
            .args(["log", "-1", "--format=%ct"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.trim().parse::<i64>().ok())
            .and_then(|secs| DateTime::<Utc>::from_timestamp(secs, 0))
            .unwrap_or_else(Utc::now)
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    } else {
        Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    };

    // Set the BUILD_TIMESTAMP_ISO environment variable for the main crate compilation
    println!(
        "cargo:rustc-env=BUILD_TIMESTAMP_ISO={}",
        build_timestamp_iso
    );

    // Get git commit hash (short)
    let git_hash = Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    println!("cargo:rustc-env=GIT_COMMIT_HASH={}", git_hash);

    // Commit count and date, so the About panel can show something monotonic to
    // compare against the repository.
    let git_count = Command::new("git")
        .args(["rev-list", "--count", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "0".to_string());
    let git_date = Command::new("git")
        .args(["log", "-1", "--format=%cs"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    println!("cargo:rustc-env=GIT_COMMIT_COUNT={}", git_count);
    println!("cargo:rustc-env=GIT_COMMIT_DATE={}", git_date);

    let deploy_version = std::env::var("WEB_CONTAINER_VERSION")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    println!("cargo:rustc-env=WEB_CONTAINER_VERSION={}", deploy_version);

    let contracts_web_container_id = std::env::var("CONTRACTS_WEB_CONTAINER_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    println!(
        "cargo:rustc-env=CONTRACTS_WEB_CONTAINER_ID={}",
        contracts_web_container_id
    );

    let contracts_ext_web_container_id = std::env::var("CONTRACTS_EXT_WEB_CONTAINER_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    println!(
        "cargo:rustc-env=CONTRACTS_EXT_WEB_CONTAINER_ID={}",
        contracts_ext_web_container_id
    );

    generate_legacy_delegates();
    generate_legacy_contracts();
    generate_wasm_hashes();

    // Explicit rerun directives so incremental builds pick up delegate registry,
    // contract registry, contract WASM, git HEAD, and deploy version updates.
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../legacy_delegates.toml");
    println!("cargo:rerun-if-changed=../legacy_dm_delegates.toml");
    println!("cargo:rerun-if-changed=../legacy_contracts.toml");
    println!("cargo:rerun-if-changed=public/contracts");
    println!("cargo:rerun-if-changed=../.git/HEAD");
    if let Ok(head) = fs::read_to_string("../.git/HEAD") {
        if let Some(ref_path) = head.trim().strip_prefix("ref: ") {
            if PathBuf::from("../.git").join(ref_path).exists() {
                println!("cargo:rerun-if-changed=../.git/{ref_path}");
            }
        }
    }
    println!("cargo:rerun-if-env-changed=WEB_CONTAINER_VERSION");
    println!("cargo:rerun-if-env-changed=CONTRACTS_WEB_CONTAINER_ID");
    println!("cargo:rerun-if-env-changed=CONTRACTS_EXT_WEB_CONTAINER_ID");
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    println!("cargo:rerun-if-env-changed=REPRODUCIBLE_BUILD");
}

/// Turn `legacy_delegates.toml` into the `LEGACY_DELEGATES` const the UI uses.
///
/// Keeping the registry in one text file means a new delegate generation is a
/// one-line change that both CI (`wasm-tool check --ci`) and the Wasm
/// build see, instead of hand-copied byte arrays that drift apart.
fn generate_legacy_delegates() {
    generate_one(
        "legacy_delegates.toml",
        "legacy_delegates.rs",
        "LEGACY_DELEGATES",
    );
    generate_one(
        "legacy_dm_delegates.toml",
        "legacy_dm_delegates.rs",
        "LEGACY_DM_DELEGATES",
    );
}

fn generate_one(registry_name: &str, out_name: &str, const_name: &str) {
    let manifest_dir =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let registry = manifest_dir
        .parent()
        .expect("ui/ must live under the repository root")
        .join(registry_name);

    let text = fs::read_to_string(&registry).unwrap_or_else(|e| {
        panic!(
            "cannot read {}: {e}. The delegate registry is required to avoid \
             orphaning boards written by a previous delegate generation.",
            registry.display()
        )
    });

    let mut entries: Vec<([u8; 32], [u8; 32])> = Vec::new();
    let mut version = String::new();
    let mut delegate_key: Option<[u8; 32]> = None;
    let mut code_hash: Option<[u8; 32]> = None;
    let mut line_no = 0usize;

    for line in text.lines() {
        line_no += 1;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[entry]]" {
            flush_entry(
                registry_name,
                &mut entries,
                &mut version,
                &mut delegate_key,
                &mut code_hash,
            );
            continue;
        }
        if let Some(value) = line.strip_prefix("version = ") {
            version = value.trim().trim_matches('"').to_string();
        } else if let Some(value) = line.strip_prefix("delegate_key = ") {
            delegate_key = Some(parse_hex32(
                registry_name,
                value.trim(),
                "delegate_key",
                line_no,
            ));
        } else if let Some(value) = line.strip_prefix("code_hash = ") {
            code_hash = Some(parse_hex32(
                registry_name,
                value.trim(),
                "code_hash",
                line_no,
            ));
        }
    }
    flush_entry(
        registry_name,
        &mut entries,
        &mut version,
        &mut delegate_key,
        &mut code_hash,
    );

    let mut out = format!(
        "// Generated from {registry_name} by ui/build.rs. Do not edit.\n\
         pub const {const_name}: &[([u8; 32], [u8; 32])] = &[\n",
    );
    for (key, hash) in &entries {
        out.push_str("    (");
        out.push_str(&format_bytes(key));
        out.push_str(", ");
        out.push_str(&format_bytes(hash));
        out.push_str("),\n");
    }
    out.push_str("];\n");

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    fs::write(out_dir.join(out_name), out).unwrap_or_else(|e| panic!("write {out_name}: {e}"));
}

fn flush_entry(
    registry_name: &str,
    entries: &mut Vec<([u8; 32], [u8; 32])>,
    version: &mut String,
    delegate_key: &mut Option<[u8; 32]>,
    code_hash: &mut Option<[u8; 32]>,
) {
    let key = delegate_key.take();
    let hash = code_hash.take();
    match (key, hash) {
        (None, None) => {}
        (Some(key), Some(hash)) => entries.push((key, hash)),
        _ => panic!("{registry_name} entry {version} is missing delegate_key or code_hash"),
    }
    version.clear();
}

fn parse_hex32(registry_name: &str, value: &str, field: &str, line_no: usize) -> [u8; 32] {
    let hex = value.trim_matches('"');
    assert!(
        hex.is_ascii() && hex.len() == 64,
        "{registry_name} line {line_no}: {field} must be 64 ASCII hex chars, got {hex:?}"
    );
    let mut bytes = [0u8; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or_else(|_| {
            panic!("{registry_name} line {line_no}: {field} is not valid hex")
        });
    }
    bytes
}

fn format_bytes(bytes: &[u8; 32]) -> String {
    let mut s = String::from("[");
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        s.push_str(&format!("{b}"));
    }
    s.push(']');
    s
}

/// Precompute BLAKE3 code hashes of all 15 contract and delegate WASM files in
/// `ui/public/contracts/` at build time so the UI can derive `ContractKey`,
/// `CodeHash`, and `DelegateKey` synchronously without embedding ~7.7 MiB of
/// WASM bytecode inside `fora-ui_bg.wasm`.
fn generate_wasm_hashes() {
    let manifest_dir =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let contracts_dir = manifest_dir.join("public").join("contracts");

    let assets: &[(&str, &str)] = &[
        ("BOARD_CONTRACT_CODE_HASH", "fora_contract.wasm"),
        ("BLOB_CONTRACT_CODE_HASH", "fora_blob.wasm"),
        ("DM_CONTRACT_CODE_HASH", "fora_dm_contract.wasm"),
        ("DM_INBOX_CONTRACT_CODE_HASH", "fora_dm_inbox_contract.wasm"),
        ("TOPIC_CONTRACT_CODE_HASH", "fora_topic_contract.wasm"),
        ("SECTION_CONTRACT_CODE_HASH", "fora_section_contract.wasm"),
        ("ACTIVITY_CONTRACT_CODE_HASH", "fora_activity_contract.wasm"),
        ("MODERATION_CONTRACT_CODE_HASH", "fora_moderation_contract.wasm"),
        ("PROFILE_CONTRACT_CODE_HASH", "fora_profile_contract.wasm"),
        ("MEMBER_CONTRACT_CODE_HASH", "fora_member_contract.wasm"),
        ("SECRET_CONTRACT_CODE_HASH", "fora_secret_contract.wasm"),
        ("DIRECTORY_CONTRACT_CODE_HASH", "fora_directory_contract.wasm"),
        ("VAULT_CONTRACT_CODE_HASH", "fora_vault_contract.wasm"),
        ("FORK_CONTRACT_CODE_HASH", "fora_fork_contract.wasm"),
        ("TOPIC_META_CONTRACT_CODE_HASH", "fora_topic_meta_contract.wasm"),
        ("FILE_CONTRACT_CODE_HASH", "fora_file_contract.wasm"),
        ("ATTESTATION_CONTRACT_CODE_HASH", "fora_attestation_contract.wasm"),
        ("EPHEMERAL_CONTRACT_CODE_HASH", "fora_ephemeral_contract.wasm"),
        ("CANARY_CONTRACT_CODE_HASH", "fora_canary_contract.wasm"),
        ("MOD_OVERLAY_CONTRACT_CODE_HASH", "fora_mod_overlay_contract.wasm"),
        ("MEDIA_V2_CONTRACT_CODE_HASH", "fora_media_v2_contract.wasm"),
        ("IMAGEBOARD_CONTRACT_CODE_HASH", "fora_imageboard_contract.wasm"),
        ("POW_SIGNAL_CONTRACT_CODE_HASH", "fora_pow_signal_contract.wasm"),
        ("POW_SIGNAL_ARGON2_CONTRACT_CODE_HASH", "fora_pow_signal_argon2_contract.wasm"),
        ("MEDIA_PAGE_CONTRACT_CODE_HASH", "fora_media_page_contract.wasm"),
        ("CHAT_DELEGATE_CODE_HASH", "fora_delegate.wasm"),
        ("DM_DELEGATE_CODE_HASH", "fora_dm_delegate.wasm"),
    ];

    let mut out = String::from(
        "// Generated from ui/public/contracts/*.wasm by ui/build.rs. Do not edit.\n",
    );

    let mut chat_delegate_hash: Option<[u8; 32]> = None;
    let mut dm_delegate_hash: Option<[u8; 32]> = None;

    for (const_name, filename) in assets {
        println!("cargo:rerun-if-changed=public/contracts/{filename}");
        let path = contracts_dir.join(filename);
        let bytes = fs::read(&path).unwrap_or_else(|e| {
            panic!(
                "cannot read contract/delegate wasm {}: {e}",
                path.display()
            )
        });
        let hash: [u8; 32] = *blake3::hash(&bytes).as_bytes();
        if *const_name == "CHAT_DELEGATE_CODE_HASH" {
            chat_delegate_hash = Some(hash);
        } else if *const_name == "DM_DELEGATE_CODE_HASH" {
            dm_delegate_hash = Some(hash);
        }
        out.push_str(&format!(
            "pub const {const_name}: [u8; 32] = {};\n",
            format_bytes(&hash)
        ));
    }

    // For empty parameters (`Parameters::from(vec![])`), `DelegateKey::key` is
    // `blake3(code_hash || b"") == blake3(code_hash)`.
    let chat_delegate_key: [u8; 32] = *blake3::hash(&chat_delegate_hash.unwrap()).as_bytes();
    let dm_delegate_key: [u8; 32] = *blake3::hash(&dm_delegate_hash.unwrap()).as_bytes();

    out.push_str(&format!(
        "pub const CHAT_DELEGATE_KEY_BYTES: [u8; 32] = {};\n",
        format_bytes(&chat_delegate_key)
    ));
    out.push_str(&format!(
        "pub const DM_DELEGATE_KEY_BYTES: [u8; 32] = {};\n",
        format_bytes(&dm_delegate_key)
    ));

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    fs::write(out_dir.join("wasm_hashes.rs"), out)
        .unwrap_or_else(|e| panic!("write wasm_hashes.rs: {e}"));
}

/// Turn `legacy_contracts.toml` into per-contract historical hash slices so the
/// UI can lazily probe and carry forward existing forums across compatible WASM
/// upgrades. When `legacy_contracts.toml` has no entries, every slice is empty
/// and backward probing stays completely dormant.
fn generate_legacy_contracts() {
    let manifest_dir =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let registry = manifest_dir
        .parent()
        .expect("ui/ must live under the repository root")
        .join("legacy_contracts.toml");

    let text = fs::read_to_string(&registry).unwrap_or_default();

    let kinds: &[(&str, &str)] = &[
        ("board", "LEGACY_BOARD_CONTRACTS"),
        ("section", "LEGACY_SECTION_CONTRACTS"),
        ("topic", "LEGACY_TOPIC_CONTRACTS"),
        ("member", "LEGACY_MEMBER_CONTRACTS"),
        ("profile", "LEGACY_PROFILE_CONTRACTS"),
        ("secret", "LEGACY_SECRET_CONTRACTS"),
        ("moderation", "LEGACY_MODERATION_CONTRACTS"),
        ("activity", "LEGACY_ACTIVITY_CONTRACTS"),
        ("vault", "LEGACY_VAULT_CONTRACTS"),
        ("dm", "LEGACY_DM_CONTRACTS"),
        ("dm_inbox", "LEGACY_DM_INBOX_CONTRACTS"),
        ("directory", "LEGACY_DIRECTORY_CONTRACTS"),
        ("fork", "LEGACY_FORK_CONTRACTS"),
        ("topic_meta", "LEGACY_TOPIC_META_CONTRACTS"),
        ("file", "LEGACY_FILE_CONTRACTS"),
        ("attestation", "LEGACY_ATTESTATION_CONTRACTS"),
        ("ephemeral", "LEGACY_EPHEMERAL_CONTRACTS"),
        ("canary", "LEGACY_CANARY_CONTRACTS"),
        ("mod_overlay", "LEGACY_MOD_OVERLAY_CONTRACTS"),
        ("media_v2", "LEGACY_MEDIA_V2_CONTRACTS"),
        ("imageboard", "LEGACY_IMAGEBOARD_CONTRACTS"),
        ("pow_signal", "LEGACY_POW_SIGNAL_CONTRACTS"),
        ("pow_signal_argon2", "LEGACY_POW_SIGNAL_ARGON2_CONTRACTS"),
    ];

    let mut by_kind: std::collections::BTreeMap<String, Vec<(String, [u8; 32])>> =
        std::collections::BTreeMap::new();

    let mut cur_kind = String::new();
    let mut cur_version = String::new();
    let mut cur_hash: Option<[u8; 32]> = None;
    let mut line_no = 0usize;

    let flush = |by_kind: &mut std::collections::BTreeMap<String, Vec<(String, [u8; 32])>>,
                 kind: &mut String,
                 version: &mut String,
                 hash: &mut Option<[u8; 32]>| {
        if kind.is_empty() && version.is_empty() && hash.is_none() {
            return;
        }
        assert!(
            !kind.is_empty(),
            "legacy_contracts.toml entry (version {version:?}) is missing kind"
        );
        assert!(
            kinds.iter().any(|(k, _)| *k == kind.as_str()),
            "legacy_contracts.toml has unknown contract kind {kind:?}"
        );
        let h = hash.unwrap_or_else(|| {
            panic!("legacy_contracts.toml entry ({kind} {version}) is missing code_hash")
        });
        let list = by_kind.entry(std::mem::take(kind)).or_default();
        if !list.iter().any(|(_, existing)| *existing == h) {
            list.push((std::mem::take(version), h));
        } else {
            version.clear();
        }
        *hash = None;
    };

    for line in text.lines() {
        line_no += 1;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[entry]]" {
            flush(&mut by_kind, &mut cur_kind, &mut cur_version, &mut cur_hash);
            continue;
        }
        if let Some(value) = line.strip_prefix("kind = ") {
            cur_kind = value.trim().trim_matches('"').to_string();
        } else if let Some(value) = line.strip_prefix("version = ") {
            cur_version = value.trim().trim_matches('"').to_string();
        } else if let Some(value) = line.strip_prefix("code_hash = ") {
            cur_hash = Some(parse_hex32(
                "legacy_contracts.toml",
                value.trim(),
                "code_hash",
                line_no,
            ));
        }
    }
    flush(&mut by_kind, &mut cur_kind, &mut cur_version, &mut cur_hash);

    let mut out = String::from(
        "// Generated from legacy_contracts.toml by ui/build.rs. Do not edit.\n\
         #[derive(Clone, Copy, Debug, PartialEq, Eq)]\n\
         pub struct LegacyContractGen {\n\
             pub version: &'static str,\n\
             pub code_hash: [u8; 32],\n\
         }\n",
    );

    for (kind, const_name) in kinds {
        out.push_str(&format!(
            "#[allow(dead_code)]\npub const {const_name}: &[LegacyContractGen] = &[\n"
        ));
        if let Some(entries) = by_kind.get(*kind) {
            for (ver, hash) in entries {
                let escaped = ver.replace('\\', "\\\\").replace('"', "\\\"");
                out.push_str(&format!(
                    "    LegacyContractGen {{ version: \"{escaped}\", code_hash: {} }},\n",
                    format_bytes(hash)
                ));
            }
        }
        out.push_str("];\n");
    }

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    fs::write(out_dir.join("legacy_contracts.rs"), out)
        .unwrap_or_else(|e| panic!("write legacy_contracts.rs: {e}"));
}
