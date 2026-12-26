//! "This device" drawer: the identities stored by this browser and the local
//! backup. About stays informational; these are actions on device data.

use crate::components::app::{BOARDS, CURRENT_BOARD};
use crate::i18n::{t, tf};
use crate::util::mail::{self, MailVisibility};
use crate::util::message_actions::ActionContext;
use dioxus::logger::tracing::warn;
use dioxus::prelude::*;
use fora_core::board_state::member::MemberId;
use fora_core::crypto::KeySetId;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DeviceTab {
    Identities,
    Backup,
}

/// Smallest preset strictly above `cur_bits` (from `IDENTITY_POW_PRESETS` plus 26b).
/// Returns `None` once the identity already has `>= 26` bits.
fn next_raise_pow_target(cur_bits: u8) -> Option<u8> {
    crate::util::pow_miner::IDENTITY_POW_PRESETS
        .iter()
        .map(|p| p.bits)
        .chain(std::iter::once(26u8))
        .find(|&bits| bits > 0 && bits > cur_bits)
}

pub static DEVICE_DRAWER: GlobalSignal<Option<DeviceTab>> = Global::new(|| None);

pub fn open(tab: DeviceTab) {
    *DEVICE_DRAWER.write() = Some(tab);
}

pub fn close() {
    *DEVICE_DRAWER.write() = None;
}

/// Profile edits are local state; write them before a reload can drop them.
fn persist_profiles() {
    crate::util::safe_spawn_local(async {
        if let Err(error) = crate::components::app::chat_delegate::save_boards_and_wait().await {
            crate::components::app::toasts::show_error(tf(
                "Could not save the profile: {error}",
                &[("error", &error.to_string())],
            ));
        }
    });
    crate::components::app::vault_contract::schedule_vault_publish();
}

/// Boards where this profile is the posting identity on this device: name,
/// whether the board is private, and whether a derived key signs there.
fn profile_boards(profile: &crate::board_data::IdentityProfile) -> Vec<(String, bool, bool)> {
    let boards = BOARDS.read();
    let linkability = boards.profile_linkability(profile);
    let mut rows = Vec::new();
    for key in &linkability.public_boards {
        if let Some(board) = boards.map.get(key) {
            rows.push((board.display_name(), false, false));
        }
    }
    for key in &linkability.private_boards {
        if let Some(board) = boards.map.get(key) {
            rows.push((board.display_name(), true, false));
        }
    }
    for key in &linkability.derived_boards {
        if let Some(board) = boards.map.get(key) {
            rows.push((board.display_name(), true, true));
        }
    }
    rows
}

/// Boards using `profile` as their active non-spectator posting identity where
/// the forum owner has enabled custom per-forum avatars.
fn profile_avatar_boards(
    profile: &crate::board_data::IdentityProfile,
) -> Vec<(
    fora_core::crypto::KeySetId,
    String,
    fora_core::board_state::member::MemberId,
    String,
)> {
    let boards = BOARDS.read();
    let linkability = boards.profile_linkability(profile);
    let mut rows = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for key in linkability
        .public_boards
        .iter()
        .chain(linkability.private_boards.iter())
        .chain(linkability.derived_boards.iter())
    {
        if !seen.insert(*key) {
            continue;
        }
        if let Some(board) = boards.map.get(key) {
            if board.spectator || !board.board_state.configuration.configuration.avatars_enabled {
                continue;
            }
            let is_active_profile = boards
                .profile_for_board(board)
                .is_some_and(|p| p.id == profile.id)
                || board.self_sk.key_set_id() == profile.signing_key.key_set_id();
            if !is_active_profile {
                continue;
            }
            let self_id =
                fora_core::board_state::member::MemberId::from(&board.self_sk.verifying_key());
            let avatar_url = crate::util::avatar::member_avatar_url(board, self_id);
            rows.push((*key, board.display_name(), self_id, avatar_url));
        }
    }
    rows
}

#[component]
fn IdentityForumAvatarRow(
    profile_id: String,
    owner: fora_core::crypto::KeySetId,
    board_name: String,
    member_id: fora_core::board_state::member::MemberId,
    avatar_url: String,
) -> Element {
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);

    use_effect(move || {
        crate::util::safe_spawn_local(async move {
            crate::components::app::profile_contract::load_profile_shards_for(
                owner,
                std::iter::once(member_id),
            )
            .await;
        });
    });

    let has_custom_avatar =
        crate::components::app::profile_contract::avatar_ref_for(owner, member_id).is_some();
    let owner_short: String = owner.to_string().chars().take(12).collect();
    let input_id = format!("device-id-avatar-{profile_id}-{owner_short}");
    let input_id_change = input_id.clone();

    rsx! {
        div { class: "rounded-lg border border-border/70 bg-surface/60 px-2.5 py-2 space-y-1",
            div { class: "flex items-center justify-between gap-2 flex-wrap",
                div { class: "flex items-center gap-2 min-w-0 flex-1",
                    img {
                        src: "{avatar_url}",
                        alt: "",
                        class: "w-7 h-7 rounded-full object-cover flex-shrink-0 border border-border",
                    }
                    span {
                        class: "text-xs text-text font-medium truncate min-w-0",
                        title: "{board_name}",
                        "{board_name}"
                    }
                }
                div { class: "flex items-center gap-1.5 flex-shrink-0",
                    label {
                        r#for: "{input_id}",
                        class: if *busy.read() {
                            "inline-flex items-center px-2.5 py-1 rounded-md bg-accent/60 text-white text-[11px] font-medium cursor-not-allowed"
                        } else {
                            "inline-flex items-center px-2.5 py-1 rounded-md bg-accent hover:bg-accent-hover text-white text-[11px] font-medium cursor-pointer transition-colors"
                        },
                        {if *busy.read() {
                            t("Uploading…")
                        } else if has_custom_avatar {
                            t("Change avatar")
                        } else {
                            t("Upload avatar")
                        }}
                    }
                    input {
                        id: "{input_id}",
                        r#type: "file",
                        accept: "image/png,image/jpeg,image/webp,image/gif,image/heic,image/heif,image/avif,image/jxl,image/bmp,image/x-icon,.jxl,.bmp,.ico",
                        disabled: *busy.read(),
                        class: "hidden",
                        onchange: move |_| {
                            if let Some(files) =
                                crate::components::conversation::image_composer::selected_files_from(
                                    &input_id_change,
                                )
                            {
                                if let Some(file) = files.into_iter().next() {
                                    busy.set(true);
                                    error.set(None);
                                    spawn(async move {
                                        match crate::components::app::profile_contract::upload_and_set_own_avatar(
                                            owner,
                                            &file,
                                        )
                                        .await
                                        {
                                            Ok(()) => {
                                                crate::components::app::toasts::show(t(
                                                    "Avatar updated.",
                                                ));
                                            }
                                            Err(msg) => error.set(Some(msg)),
                                        }
                                        busy.set(false);
                                    });
                                }
                            }
                        },
                    }
                    if has_custom_avatar {
                        button {
                            r#type: "button",
                            disabled: *busy.read(),
                            class: "px-2 py-1 rounded-md border border-border bg-panel hover:bg-surface-hover text-[11px] text-text-muted hover:text-text cursor-pointer disabled:opacity-50 transition-colors",
                            onclick: move |_| {
                                busy.set(true);
                                error.set(None);
                                spawn(async move {
                                    match crate::components::app::profile_contract::clear_own_avatar(
                                        owner,
                                    )
                                    .await
                                    {
                                        Ok(()) => {
                                            crate::components::app::toasts::show(t(
                                                "Avatar removed.",
                                            ));
                                        }
                                        Err(msg) => error.set(Some(msg)),
                                    }
                                    busy.set(false);
                                });
                            },
                            {t("Remove avatar")}
                        }
                    }
                }
            }
            if let Some(msg) = error.read().as_ref() {
                p { class: "text-[11px] text-icon-danger", "{msg}" }
            }
        }
    }
}

/// Whether forgetting this profile would remove the root key that a board
/// relies on for future derivations.
fn profile_is_a_board_root(id: &str) -> bool {
    let boards = BOARDS.read();
    boards.map.values().any(|board| {
        boards
            .profile_for_board(board)
            .is_some_and(|profile| profile.id == id)
    })
}

/// Whether the profile can be selected on the board that is open now.
fn switch_state(profile: &crate::board_data::IdentityProfile) -> (bool, bool) {
    let Some(current) = CURRENT_BOARD.read().owner_key else {
        return (false, false);
    };
    let boards = BOARDS.read();
    let Some(board) = boards.map.get(&current) else {
        return (false, false);
    };
    let member_id = profile.signing_key.member_id();
    let is_current = board.self_sk.member_id() == member_id;
    let is_owner = board.current_owner_key() == profile.signing_key.key_set_id();
    let not_deactivated = !board.board_state.ownership.is_deactivated_now(&member_id);
    let is_member = not_deactivated
        && (board
            .board_state
            .members
            .members
            .iter()
            .any(|member| member.member.id() == member_id)
            || crate::components::app::member_contract::find_member_entry(current, member_id)
                .is_some());
    ((is_owner || is_member) && !is_current, is_current)
}

struct ImportProgressGuard(bool);

impl ImportProgressGuard {
    fn enter() -> Self {
        crate::components::app::chat_delegate::IMPORT_IN_PROGRESS
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Self(true)
    }

    fn disarm(&mut self) {
        self.0 = false;
    }
}

impl Drop for ImportProgressGuard {
    fn drop(&mut self) {
        if self.0 {
            crate::components::app::chat_delegate::IMPORT_IN_PROGRESS
                .store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

async fn finish_restore_and_reload(count: usize, mut guard: ImportProgressGuard) {
    crate::components::app::toasts::show(tf(
        "Restored {count} forum(s). Reloading…",
        &[("count", &count.to_string())],
    ));
    crate::util::sleep(std::time::Duration::from_millis(800)).await;
    guard.disarm();
    crate::util::reload_app(None);
}

/// Import already-read sealed (`FORABK01`) backup bytes into the local store and reload.
async fn restore_sealed_bytes(
    bytes: Vec<u8>,
    passphrase: String,
    clear_input_id: Option<String>,
) -> Result<(), String> {
    let guard = ImportProgressGuard::enter();
    match crate::util::backup::import_bytes(&bytes, &passphrase).await {
        Ok(count) => {
            if let Some(ref input_id) = clear_input_id {
                crate::util::backup::clear_selected_file(input_id);
            }
            finish_restore_and_reload(count, guard).await;
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// Read the raw bytes of a selected backup file without modifying local state.
async fn read_selected_backup_file(file: web_sys::File) -> Result<Vec<u8>, String> {
    let Ok(buffer) = wasm_bindgen_futures::JsFuture::from(file.array_buffer()).await else {
        return Err(t("Could not read the backup file."));
    };
    Ok(js_sys::Uint8Array::new(&buffer).to_vec())
}

fn persist_and_reload() {
    crate::util::safe_spawn_local(async {
        if let Err(error) = crate::components::app::chat_delegate::save_boards_and_wait().await {
            crate::components::app::toasts::show_error(tf(
                "Could not save the new identity: {error}",
                &[("error", &error.to_string())],
            ));
            return;
        }
        // Stay on the board. Reloading here raced the delegate load and left
        // the board on "Loading board…"; the in-memory signals already carry
        // the new identity.
        // The DM identity follows the active profile; initialize it before the
        // switch completes so a join link opened right after uses this profile.
        if let Err(error) =
            crate::components::app::dm_delegate::ensure_identity_after_profile_switch().await
        {
            warn!("Could not initialize the DM identity for the new profile: {error}");
        }
        crate::components::app::toasts::show(t("Identity switched."));
        close();
    });
}

fn tab_class(active: bool) -> &'static str {
    if active {
        "flex-1 px-3 py-2 rounded-lg bg-accent text-white text-sm font-medium transition-colors"
    } else {
        "flex-1 px-3 py-2 rounded-lg bg-surface hover:bg-surface-hover text-text-muted text-sm font-medium transition-colors"
    }
}

/// Single responsive "This device" shell: full-screen sheet on `< md`,
/// slide-over drawer on `md+`.
#[component]
pub fn DeviceDrawer() -> Element {
    // Load member shards for every local profile on the active forum whenever
    // the drawer opens so "Use on this forum" appears for sharded members even
    // if their bucket has not been fetched yet on this page load.
    use_effect(move || {
        if DEVICE_DRAWER.read().is_none() {
            return;
        }
        let Some(current) = CURRENT_BOARD.read().owner_key else {
            return;
        };
        let ids: Vec<_> = BOARDS
            .read()
            .profiles
            .iter()
            .map(|p| p.signing_key.member_id())
            .collect();
        if !ids.is_empty() {
            crate::util::safe_spawn_local(async move {
                crate::components::app::member_contract::load_member_shards_for(current, ids)
                    .await;
            });
        }
    });

    let Some(active) = *DEVICE_DRAWER.read() else {
        return rsx! {};
    };
    let dismiss = move || close();
    rsx! {
        div {
            class: "hidden md:block fixed inset-0 z-50 bg-black/50",
            onclick: move |_| dismiss(),
        }
        div {
            class: "device-drawer fixed inset-0 md:inset-y-0 md:left-auto md:right-0 z-50 w-full md:max-w-xl bg-bg md:shadow-2xl md:border-s md:border-border flex flex-col",
            role: "dialog",
            aria_modal: "true",
            aria_label: t("This device"),
            tabindex: "0",
            onmounted: move |evt| {
                spawn(async move {
                    let _ = evt.set_focus(true).await;
                });
            },
            onkeydown: move |evt: KeyboardEvent| {
                if evt.key() == Key::Escape {
                    evt.prevent_default();
                    dismiss();
                }
            },
            onclick: move |event| event.stop_propagation(),

            div { class: "flex items-center md:items-start justify-between gap-3 px-4 md:px-5 py-3 md:py-4 border-b border-border flex-shrink-0",
                div { class: "flex items-center gap-2.5 min-w-0",
                    button {
                        r#type: "button",
                        class: "md:hidden inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-surface hover:bg-surface-hover border border-border text-accent text-xs font-medium transition-colors flex-shrink-0",
                        title: t("Back to forum"),
                        aria_label: t("Back to forum"),
                        onclick: move |_| dismiss(),
                        crate::components::icons::BackHomeIcons { size: 14 }
                    }
                    div { class: "min-w-0",
                        h2 { class: "text-lg font-semibold text-text", {t("This device")} }
                        p { class: "hidden md:block text-xs text-text-muted mt-0.5",
                            {t("Identities, preferences and backups stored by this browser.")}
                        }
                    }
                }
                button {
                    r#type: "button",
                    class: "hidden md:inline-flex px-3 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs rounded-lg transition-colors flex-shrink-0",
                    aria_label: t("Close"),
                    onclick: move |_| dismiss(),
                    {t("Close")}
                }
            }
            DeviceDrawerBody { active }
        }
    }
}

#[component]
fn DeviceDrawerBody(active: DeviceTab) -> Element {
    let id_prefix: &'static str = "device";
    let mut renaming = use_signal(|| None::<String>);
    let mut rename_text = use_signal(String::new);
    let mut identities_info_open = use_signal(|| false);
    let mut dir_share_info_open = use_signal(|| false);
    let mut dir_pow_info_open = use_signal(|| false);
    let mut mirror_info_open = use_signal(|| false);
    let mut hd_seed_info_open = use_signal(|| false);
    let mut vault_info_open = use_signal(|| false);
    let mut restore24_info_open = use_signal(|| false);
    let mut new_id_name = use_signal(String::new);
    let mut new_id_pow_bits = use_signal(|| 0u8);
    let mut raising_pow_profile = use_signal(|| None::<String>);
    let mut raise_target_bits = use_signal(|| 18u8);
    let mut pow_mining = use_signal(|| false);
    let mut pow_progress = use_signal(crate::util::pow_miner::PowProgress::default);
    let mut pow_cancel = use_signal(|| std::rc::Rc::new(std::cell::Cell::new(false)));
    let mut identity_action_busy = use_signal(|| None::<String>);
    let mut identity_action_error = use_signal(|| None::<String>);
    let mut viso_fallback_url = use_signal(|| None::<String>);
    let mut viso_id_draft = use_signal(|| crate::components::app::VISO_SITE_CONTRACT_ID.peek().clone());
    let mut backup_name = use_signal(|| None::<String>);
    let mut backup_error = use_signal(|| None::<String>);
    let mut backup_passphrase = use_signal(String::new);
    let mut backup_confirm = use_signal(String::new);
    let mut backup_text_preview = use_signal(|| None::<String>);
    let mut restore_passphrase = use_signal(String::new);
    let mut restore_text = use_signal(String::new);
    let mut ghostkey_usable = use_signal(|| None::<usize>);
    let mut new_id_standalone = use_signal(|| false);
    let mut hd_phrase_revealed = use_signal(|| false);
    let mut hd_phrase_copied = use_signal(|| false);
    let mut restore_24_input = use_signal(String::new);
    let mut restore_24_busy = use_signal(|| false);
    let mut restore_24_error = use_signal(|| None::<String>);
    let mut vault_sync_busy = use_signal(|| false);
    let mut import_single_name = use_signal(String::new);
    let mut import_single_words = use_signal(String::new);
    let mut import_single_error = use_signal(|| None::<String>);
    let mut custom_width_input = use_signal(|| match *crate::components::app::READING_WIDTH.peek() {
        crate::components::app::ReadingWidth::Custom(px) => px.to_string(),
        _ => "1200".to_string(),
    });

    use_drop(move || {
        if let Ok(flag) = pow_cancel.try_peek() {
            flag.set(true);
        }
    });

    use_effect(move || {
        if ghostkey_usable.peek().is_some() {
            return;
        }
        spawn(async move {
            let count = match crate::components::app::ghostkey::has_ghostkey_identity().await {
                Ok((usable, _)) => usable,
                Err(_) => 0,
            };
            ghostkey_usable.set(Some(count));
        });
    });

    // Ensure the HD Master Seed exists outside of render (never mutate GlobalSignals during render).
    use_effect(move || {
        let loaded = *crate::util::hd_wallet::HD_STORE_LOADED.read();
        let has_store = crate::util::hd_wallet::HD_STORE.read().is_some();
        if has_store {
            return;
        }
        if loaded || cfg!(feature = "no-sync") {
            crate::util::defer(|| {
                let _ = crate::util::hd_wallet::ensure_master_seed();
            });
        } else {
            // Fallback in case the delegate load hasn't completed yet
            crate::util::safe_spawn_local(async {
                crate::util::sleep(std::time::Duration::from_millis(1500)).await;
                crate::util::defer(|| {
                    if crate::util::hd_wallet::HD_STORE.peek().is_none() {
                        let _ = crate::util::hd_wallet::ensure_master_seed();
                    }
                });
            });
        }
    });

    let hd_store_opt = crate::util::hd_wallet::HD_STORE.read().clone();
    let vault_sync_status = crate::util::hd_wallet::VAULT_SYNC_STATUS.read().clone();

    let mail_profile_id = {
        let boards = BOARDS.read();
        let current = CURRENT_BOARD.read().owner_key;
        current
            .and_then(|key| boards.map.get(&key))
            .and_then(|board| boards.profile_for_board(board))
            .map(|profile| profile.id.clone())
    };
    let on_identities = active != DeviceTab::Backup;

    rsx! {
            div { class: "flex gap-2 px-4 sm:px-5 py-3 border-b border-border flex-shrink-0", role: "tablist",
                button {
                    r#type: "button",
                    role: "tab",
                    aria_selected: if on_identities { "true" } else { "false" },
                    class: tab_class(on_identities),
                    onclick: move |_| open(DeviceTab::Identities),
                    {t("Identities")}
                }
                button {
                    r#type: "button",
                    role: "tab",
                    aria_selected: if !on_identities { "true" } else { "false" },
                    class: tab_class(!on_identities),
                    onclick: move |_| open(DeviceTab::Backup),
                    {t("Backup")}
                }
            }

            div { class: "flex-1 min-h-0 overflow-y-auto flex flex-col",
                div { class: "flex-1 px-4 sm:px-5 py-4",
                    if on_identities {
                        section { class: "space-y-4",
                            div { class: "flex items-center justify-between gap-2",
                                div { class: "flex items-center gap-1.5",
                                    h3 { class: "text-sm font-semibold text-text", {t("Your identities")} }
                                    button {
                                        r#type: "button",
                                        class: "p-1 rounded-md text-accent hover:bg-surface transition-colors inline-flex items-center justify-center",
                                        title: t("How identities work"),
                                        aria_label: t("How identities work"),
                                        onclick: move |_| {
                                            let next = !*identities_info_open.peek();
                                            identities_info_open.set(next);
                                        },
                                        crate::components::icons::Ld {
                                            icon: dioxus_free_icons::icons::ld_icons::LdInfo,
                                            size: 15,
                                            class: "text-accent",
                                        }
                                    }
                                }
                                button {
                                    r#type: "button",
                                    class: "text-xs text-accent hover:underline flex-shrink-0",
                                    onclick: move |_| {
                                        crate::components::identity_guide_modal::open();
                                    },
                                    {t("How PoW & GhostKey work?")}
                                }
                            }
                            if *identities_info_open.read() {
                                div { class: "rounded-xl border border-border bg-panel p-3.5 text-xs text-text-muted space-y-2",
                                    p {
                                        {t("A profile is a local key. Reusing it on several forums shows the same member on each; a separate profile keeps the forums unlinked.")}
                                    }
                                    p {
                                        {t("Two different profiles cannot be merged. Keys and nicknames are separate: using the same nickname on two forums can still link you even when keys differ. On a private forum a derived key keeps the key link hidden.")}
                                    }
                                    p {
                                        {t("By default, avatars are identicons derived from each identity's public ID. On forums where custom avatars are enabled, you can upload one below.")}
                                    }
                                }
                            }

                            for profile in BOARDS.read().profiles.clone() {
                                div {
                                    key: "{profile.id}",
                                    class: "profile-row rounded-xl border border-border bg-panel p-4 space-y-3",
                                    div { class: "flex items-start justify-between gap-3",
                                        div { class: "min-w-0 flex-1",
                                            div { class: "flex items-center gap-2 flex-wrap",
                                                span { class: "text-sm font-medium text-text", "{profile.name}" }
                                                span { class: "text-text-muted text-[10px] font-mono",
                                                    "{profile.id.chars().take(8).collect::<String>()}"
                                                }
                                                if profile.hd_index.is_some() {
                                                    span {
                                                        class: "px-1.5 py-0.5 rounded bg-accent/15 border border-accent/30 text-[10px] text-accent font-medium",
                                                        title: t("Derived from your 24-word HD Master Seed and synced in your encrypted Personal Vault."),
                                                        "HD"
                                                    }
                                                } else {
                                                    span {
                                                        class: "px-1.5 py-0.5 rounded bg-surface border border-border text-[10px] text-text-muted",
                                                        title: t("Independent key — not derived from your Master Seed or synced in Personal Vault."),
                                                        {t("Standalone")}
                                                    }
                                                }
                                                if switch_state(&profile).1 {
                                                    span { class: "text-[10px] text-accent", {t("current here")} }
                                                }
                                                if profile.native_pow_bits() > 0 {
                                                    span { class: "px-1.5 py-0.5 rounded bg-surface border border-border text-[10px] text-text-muted font-mono",
                                                        "PoW {profile.native_pow_bits()}b"
                                                    }
                                                }
                                                if let Some(usd) = profile.ghostkey_amount_usd {
                                                    span {
                                                        class: "px-1.5 py-0.5 rounded bg-accent/15 border border-accent/30 text-[10px] text-accent font-medium",
                                                        title: tf("GhostKey fingerprint: {fp}", &[("fp", profile.ghostkey_fingerprint.as_deref().unwrap_or(""))]),
                                                        "GhostKey ${usd}"
                                                    }
                                                }
                                                if profile.viso_pk.is_some() {
                                                    span { class: "px-1.5 py-0.5 rounded bg-surface border border-accent/40 text-[10px] text-accent font-medium",
                                                        if let Some(ab) = profile.viso_ante_bits {
                                                            if profile.viso_proof.is_some() {
                                                                "Viso · ante {ab}b ✓"
                                                            } else {
                                                                "Viso · ante {ab}b"
                                                            }
                                                        } else if profile.viso_proof.is_some() {
                                                            "Viso ✓"
                                                        } else {
                                                            "Viso"
                                                        }
                                                    }
                                                }
                                                if profile.viso_poh_github {
                                                    span { class: "px-1.5 py-0.5 rounded bg-surface border border-border text-[10px] text-text-muted",
                                                        "GitHub PoH"
                                                    }
                                                }
                                            }
                                            div { class: "text-[11px] text-text-muted mt-1",
                                                {
                                                    let rows = profile_boards(&profile);
                                                    if rows.is_empty() {
                                                        t("Not used by any forum on this device.")
                                                    } else {
                                                        let boards = rows
                                                            .iter()
                                                            .map(|(name, private, derived)| {
                                                                let kind = if *private {
                                                                    t("private")
                                                                } else {
                                                                    t("public")
                                                                };
                                                                let mode = if *derived {
                                                                    t("derived here")
                                                                } else {
                                                                    t("same identity here")
                                                                };
                                                                format!("{name} ({kind}, {mode})")
                                                            })
                                                            .collect::<Vec<_>>()
                                                            .join(", ");
                                                        tf("Used by: {boards}", &[("boards", &boards)])
                                                    }
                                                }
                                            }
                                            {
                                                let avatar_boards = profile_avatar_boards(&profile);
                                                if avatar_boards.is_empty() {
                                                    rsx! {}
                                                } else {
                                                    rsx! {
                                                        div { class: "mt-2 space-y-1.5",
                                                            for (avatar_owner, board_name, member_id, avatar_url) in avatar_boards {
                                                                IdentityForumAvatarRow {
                                                                    key: "{profile.id}-{avatar_owner}",
                                                                    profile_id: profile.id.clone(),
                                                                    owner: avatar_owner,
                                                                    board_name,
                                                                    member_id,
                                                                    avatar_url,
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }

                                    if BOARDS.read().profile_linkability(&profile).linked_across {
                                        p { class: "text-[11px] text-amber-300",
                                            {t("This profile links public and private forums.")}
                                        }
                                    }

                                    if renaming.read().as_deref() == Some(profile.id.as_str()) {
                                        div { class: "flex items-center gap-2",
                                            input {
                                                id: "{id_prefix}-rename-profile-{profile.id}",
                                                name: "rename-profile-{profile.id}",
                                                aria_label: t("Identity name"),
                                                class: "flex-1 min-w-24 px-2 py-1.5 bg-surface border border-border rounded-lg text-text text-xs",
                                                dir: "auto",
                                                value: "{rename_text}",
                                                oninput: move |evt| rename_text.set(evt.value()),
                                            }
                                            button {
                                                r#type: "button",
                                                class: "px-3 py-1.5 bg-accent text-white text-xs rounded-lg",
                                                onclick: {
                                                    let id = profile.id.clone();
                                                    move |_| {
                                                        let name = rename_text.read().trim().to_string();
                                                        if !name.is_empty() {
                                                            BOARDS.with_mut(|boards| {
                                                                boards.rename_profile(&id, name)
                                                            });
                                                            persist_profiles();
                                                        }
                                                        renaming.set(None);
                                                    }
                                                },
                                                {t("Save")}
                                            }
                                            button {
                                                r#type: "button",
                                                class: "px-3 py-1.5 bg-surface text-text text-xs rounded-lg",
                                                onclick: move |_| renaming.set(None),
                                                {t("Cancel")}
                                            }
                                        }
                                    } else {
                                        div { class: "flex flex-wrap items-center gap-2",
                                            if switch_state(&profile).0 {
                                                button {
                                                    r#type: "button",
                                                    class: "px-3 py-1.5 bg-accent/20 hover:bg-accent/30 text-accent text-xs rounded-lg",
                                                    onclick: {
                                                        let key = profile.signing_key.clone();
                                                        let profile_id = profile.id.clone();
                                                        move |_| {
                                                            let current = CURRENT_BOARD.read().owner_key;
                                                            let shard_entry = current.and_then(|c| {
                                                                crate::components::app::member_contract::cached_member_entry(
                                                                    c,
                                                                    key.member_id(),
                                                                )
                                                            });
                                                            let switched = current.is_some_and(|current| {
                                                                BOARDS.with_mut(|boards| {
                                                                    let profile_id = profile_id.clone();
                                                                    boards
                                                                        .map
                                                                        .get_mut(&current)
                                                                        .is_some_and(|board| {
                                                                            if board
                                                                                .switch_profile_with_shard(
                                                                                    &key,
                                                                                    shard_entry.as_ref(),
                                                                                )
                                                                                .is_err()
                                                                            {
                                                                                return false;
                                                                            }
                                                                            board.profile_id =
                                                                                Some(profile_id);
                                                                            board.backfill_owner_profile();
                                                                            true
                                                                        })
                                                                })
                                                            });
                                                            if switched {
                                                                // The delegate signs every message
                                                                // for this board. Without this update
                                                                // it keeps the previous profile's key
                                                                // and produces signatures the
                                                                // contract rejects.
                                                                if let Some(board_key) = current {
                                                                    let delegate_key = key.clone();
                                                                    let switched_member_id = key.member_id();
                                                                    wasm_bindgen_futures::spawn_local(
                                                                        async move {
                                                                            let _ = crate::signing::migrate_signing_key(
                                                                                board_key.to_bytes(),
                                                                                &delegate_key,
                                                                            )
                                                                            .await;
                                                                            let _ = crate::components::app::secret_contract::load_own_secret_shard(
                                                                                board_key,
                                                                                switched_member_id,
                                                                            )
                                                                            .await;
                                                                        },
                                                                    );
                                                                }
                                                                persist_and_reload();
                                                            } else {
                                                                crate::components::app::toasts::show_error(
                                                                    t("Could not switch to that profile on this forum."),
                                                                );
                                                            }
                                                        }
                                                    },
                                                    {t("Use on this forum")}
                                                }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "px-3 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs rounded-lg",
                                                onclick: {
                                                    let id = profile.id.clone();
                                                    let name = profile.name.clone();
                                                    move |_| {
                                                        rename_text.set(name.clone());
                                                        renaming.set(Some(id.clone()));
                                                    }
                                                },
                                                {t("Rename")}
                                            }
                                        }
                                        {
                                            let cur_bits = profile.native_pow_bits();
                                            let next_pow_opt = next_raise_pow_target(cur_bits);
                                            let is_raising = raising_pow_profile.read().as_deref()
                                                == Some(profile.id.as_str());
                                            rsx! {
                                                details {
                                                    class: "pt-1 border-t border-border/50",
                                                    open: is_raising,
                                                    summary { class: "text-xs text-text-muted hover:text-text cursor-pointer select-none",
                                                        {t("Manage")}
                                                    }
                                                    div { class: "mt-2 flex flex-wrap items-center gap-2",
                                                        if let Some(next_target) = next_pow_opt {
                                                            button {
                                                                r#type: "button",
                                                                class: "px-2.5 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs rounded-lg border border-border/60",
                                                                disabled: *pow_mining.read() || identity_action_busy.read().is_some(),
                                                                onclick: {
                                                                    let id = profile.id.clone();
                                                                    move |_| {
                                                                        if raising_pow_profile.read().as_deref() == Some(id.as_str()) {
                                                                            raising_pow_profile.set(None);
                                                                        } else {
                                                                            raise_target_bits.set(next_target);
                                                                            raising_pow_profile.set(Some(id.clone()));
                                                                            identity_action_error.set(None);
                                                                        }
                                                                    }
                                                                },
                                                                {if cur_bits > 0 { t("Raise PoW") } else { t("Add PoW") }}
                                                            }
                                                        } else {
                                                            span {
                                                                class: "px-2.5 py-1.5 bg-surface text-text-muted text-xs rounded-lg border border-border/60 opacity-75",
                                                                title: t("This identity already has maximum supported PoW (26+ bits)"),
                                                                {t("Max PoW")}
                                                            }
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "px-2.5 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs rounded-lg border border-border/60",
                                                            disabled: *pow_mining.read() || identity_action_busy.read().is_some(),
                                                            onclick: {
                                                                let id = profile.id.clone();
                                                                let member_id = profile.signing_key.member_id();
                                                                move |_| {
                                                                    let id = id.clone();
                                                                    identity_action_error.set(None);
                                                                    identity_action_busy.set(Some(t("Waiting for GhostKey delegate approval…")));
                                                                    crate::util::safe_spawn_local(async move {
                                                                        match crate::components::app::ghostkey::bind_ghostkey_with_picker(&member_id).await {
                                                                            Ok((proof, verified, _label)) => {
                                                                                BOARDS.with_mut(|b| {
                                                                                    if let Some(p) = b.profiles.iter_mut().find(|p| p.id == id) {
                                                                                        p.ghostkey_proof = Some(proof);
                                                                                        p.ghostkey_fingerprint = Some(verified.fingerprint_b58.clone());
                                                                                        p.ghostkey_amount_usd = Some(verified.amount_usd);
                                                                                    }
                                                                                });
                                                                                persist_profiles();
                                                                                crate::components::app::vault_contract::schedule_vault_publish();
                                                                                crate::util::open_join::refresh_open_join_memberships_for_profile(&id).await;
                                                                                crate::components::app::toasts::show(tf(
                                                                                    "GhostKey linked (${amount}, fp {fp}).",
                                                                                    &[
                                                                                        ("amount", &verified.amount_usd.to_string()),
                                                                                        ("fp", &verified.fingerprint_b58),
                                                                                    ],
                                                                                ));
                                                                            }
                                                                            Err(e) => {
                                                                                if let Ok(mut err) = identity_action_error.try_write() {
                                                                                    *err = Some(e);
                                                                                }
                                                                            }
                                                                        }
                                                                        if let Ok(mut busy) = identity_action_busy.try_write() {
                                                                            *busy = None;
                                                                        }
                                                                    });
                                                                }
                                                            },
                                                            {if profile.ghostkey_proof.is_some() { t("Re-link GhostKey") } else { t("Link GhostKey") }}
                                                        }
                                                        if profile.hd_index.is_none() {
                                                            button {
                                                                r#type: "button",
                                                                class: "px-2.5 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs rounded-lg border border-border/60",
                                                                onclick: {
                                                                    let label = profile.name.clone();
                                                                    let seed = profile.signing_key.to_bytes();
                                                                    move |_| {
                                                                        crate::components::backup_nudge::show_standalone_phrase(
                                                                            label.clone(),
                                                                            seed,
                                                                        );
                                                                    }
                                                                },
                                                                {t("24-word key")}
                                                            }
                                                        }
                                                        if let Some(vpk) = profile.viso_pk {
                                                            if profile.viso_proof.is_none() {
                                                                button {
                                                                    r#type: "button",
                                                                    class: "px-2.5 py-1.5 bg-accent/15 hover:bg-accent/25 text-accent text-xs rounded-lg border border-accent/30",
                                                                    disabled: *pow_mining.read() || identity_action_busy.read().is_some(),
                                                                    onclick: {
                                                                        let id = profile.id.clone();
                                                                        let member_id = profile.signing_key.member_id();
                                                                        move |_| {
                                                                            let id = id.clone();
                                                                            identity_action_error.set(None);
                                                                            viso_fallback_url.set(None);
                                                                            identity_action_busy.set(Some(t("Opening Viso…")));
                                                                            crate::util::safe_spawn_local(async move {
                                                                                match crate::components::app::viso_client::start_viso_delegation_connect(id, member_id).await {
                                                                                    Ok(url) => {
                                                                                        crate::util::sleep(std::time::Duration::from_millis(1500)).await;
                                                                                        if let Ok(mut busy) = identity_action_busy.try_write() {
                                                                                            *busy = None;
                                                                                        }
                                                                                        if let Ok(mut fb) = viso_fallback_url.try_write() {
                                                                                            *fb = Some(url);
                                                                                        }
                                                                                    }
                                                                                    Err(e) => {
                                                                                        if let Ok(mut busy) = identity_action_busy.try_write() {
                                                                                            *busy = None;
                                                                                        }
                                                                                        crate::components::app::toasts::show_error(e.clone());
                                                                                        if let Ok(mut err) = identity_action_error.try_write() {
                                                                                            *err = Some(e);
                                                                                        }
                                                                                    }
                                                                                }
                                                                            });
                                                                        }
                                                                    },
                                                                    {t("Bind Viso cert")}
                                                                }
                                                            } else {
                                                                button {
                                                                    r#type: "button",
                                                                    class: "px-2.5 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs rounded-lg border border-border/60",
                                                                    disabled: *pow_mining.read() || identity_action_busy.read().is_some(),
                                                                    onclick: {
                                                                        let id = profile.id.clone();
                                                                        move |_| {
                                                                            let id = id.clone();
                                                                            identity_action_error.set(None);
                                                                            identity_action_busy.set(Some(t("Refreshing Viso persona…")));
                                                                            crate::util::safe_spawn_local(async move {
                                                                                match crate::components::app::viso_client::refresh_viso_persona_for_profile(&id, vpk).await {
                                                                                    Ok(pers) => {
                                                                                        if let Some(b) = pers.ante_bits {
                                                                                            crate::components::app::toasts::show(tf(
                                                                                                "Viso persona refreshed (ante {bits}b).",
                                                                                                &[("bits", &b.to_string())],
                                                                                            ));
                                                                                        } else {
                                                                                            crate::components::app::toasts::show(t("Viso persona refreshed."));
                                                                                        }
                                                                                    }
                                                                                    Err(e) => {
                                                                                        if let Ok(mut err) = identity_action_error.try_write() {
                                                                                            *err = Some(e);
                                                                                        }
                                                                                    }
                                                                                }
                                                                                if let Ok(mut busy) = identity_action_busy.try_write() {
                                                                                    *busy = None;
                                                                                }
                                                                            });
                                                                        }
                                                                    },
                                                                    {t("Refresh Viso")}
                                                                }
                                                            }
                                                        }
                                                        if profile.hd_index.is_some() {
                                                            button {
                                                                r#type: "button",
                                                                class: "px-3 py-1.5 bg-surface hover:bg-surface-hover text-text-muted hover:text-text text-xs rounded-lg border border-border/60 transition-colors",
                                                                onclick: {
                                                                    let id = profile.id.clone();
                                                                    let name = profile.name.clone();
                                                                    move |_| {
                                                                        let is_root = profile_is_a_board_root(&id);
                                                                        let title = tf(
                                                                            "Archive HD identity \"{name}\"?",
                                                                            &[("name", &name)],
                                                                        );
                                                                        let message = if is_root {
                                                                            t("Forums that used this identity keep working. Archiving hides it from your active list and forum selectors across your synced devices, while its key stays derivable from your 24-word Master Seed and can be restored anytime under Archived HD identities.")
                                                                        } else {
                                                                            t("Hides this HD identity from your active list and forum selectors across your synced devices. Its key remains derivable from your 24-word Master Seed and can be restored anytime under Archived HD identities.")
                                                                        };
                                                                        let id_confirm = id.clone();
                                                                        crate::components::confirm_modal::ask_confirm(
                                                                            title,
                                                                            message,
                                                                            t("Archive"),
                                                                            move || {
                                                                                BOARDS.with_mut(|boards| boards.forget_profile(&id_confirm));
                                                                                persist_profiles();
                                                                                crate::components::app::toasts::show(t("HD identity archived."));
                                                                            },
                                                                        );
                                                                    }
                                                                },
                                                                {t("Archive")}
                                                            }
                                                        } else {
                                                            button {
                                                                r#type: "button",
                                                                class: "px-3 py-1.5 bg-surface hover:bg-red-500/10 text-icon-danger text-xs rounded-lg border border-border/60 transition-colors",
                                                                onclick: {
                                                                    let id = profile.id.clone();
                                                                    let name = profile.name.clone();
                                                                    move |_| {
                                                                        let is_root = profile_is_a_board_root(&id);
                                                                        let title = tf(
                                                                            "Forget standalone identity \"{name}\"?",
                                                                            &[("name", &name)],
                                                                        );
                                                                        let message = if is_root {
                                                                            t("This standalone identity is NOT linked to your Master Seed. Forums that already use it keep working, but you will permanently lose the ability to reuse it or derive new keys from it unless you have a manual backup.")
                                                                        } else {
                                                                            t("This standalone identity is NOT linked to your Master Seed. Forgetting it permanently deletes its key from this device unless you have a manual backup.")
                                                                        };
                                                                        let id_confirm = id.clone();
                                                                        crate::components::confirm_modal::ask_confirm(
                                                                            title,
                                                                            message,
                                                                            t("Forget"),
                                                                            move || {
                                                                                BOARDS.with_mut(|boards| boards.forget_profile(&id_confirm));
                                                                                persist_profiles();
                                                                                crate::components::app::toasts::show(t("Standalone identity forgotten."));
                                                                            },
                                                                        );
                                                                    }
                                                                },
                                                                {t("Forget")}
                                                            }
                                                        }
                                                    }
                                                    if profile.ghostkey_proof.is_some()
                                                        && profile.ghostkey_fingerprint.is_some()
                                                    {
                                                        div { class: "mt-2 pt-2 border-t border-border/50",
                                                            label {
                                                                r#for: "{id_prefix}-profile-dir-ping-ghostkey-{profile.id}",
                                                                class: "flex items-start gap-2 cursor-pointer",
                                                                input {
                                                                    id: "{id_prefix}-profile-dir-ping-ghostkey-{profile.id}",
                                                                    name: "directory-ping-ghostkey-{profile.id}",
                                                                    r#type: "checkbox",
                                                                    class: "w-3.5 h-3.5 mt-0.5 rounded border-border accent-accent flex-shrink-0",
                                                                    checked: profile.directory_ping_ghostkey,
                                                                    onchange: {
                                                                        let id = profile.id.clone();
                                                                        move |evt| {
                                                                            BOARDS.with_mut(|boards| {
                                                                                boards.set_profile_directory_ping_ghostkey(
                                                                                    &id,
                                                                                    evt.checked(),
                                                                                );
                                                                            });
                                                                            persist_profiles();
                                                                        }
                                                                    },
                                                                }
                                                                div { class: "min-w-0",
                                                                    p { class: "text-[11px] font-medium text-text",
                                                                        {t("Attach this GhostKey to Public Directory activity pings")}
                                                                    }
                                                                    p { class: "text-[10px] text-amber-300/90 mt-0.5",
                                                                        {t("Privacy note: only applies when posting as this identity (other aliases stay anonymous). Makes this GhostKey fingerprint publicly visible in daily activity pings.")}
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                    if is_raising {
                                                        if let Some(default_target) = next_pow_opt {
                                                            div { class: "mt-2 pt-2 border-t border-border/60 flex flex-wrap items-center gap-2",
                                                                select {
                                                                    id: "{id_prefix}-raise-pow-target-{profile.id}",
                                                                    name: "raise-pow-target-{profile.id}",
                                                                    aria_label: if cur_bits > 0 { t("Raise PoW") } else { t("Add PoW") },
                                                                    class: "px-2 py-1 bg-surface border border-border rounded-lg text-xs text-text",
                                                                    disabled: *pow_mining.read(),
                                                                    value: "{(*raise_target_bits.read()).max(default_target)}",
                                                                    onchange: move |evt| {
                                                                        if let Ok(b) = evt.value().parse::<u8>() {
                                                                            raise_target_bits.set(b);
                                                                        }
                                                                    },
                                                                    for preset in crate::util::pow_miner::IDENTITY_POW_PRESETS.iter().filter(|p| p.bits > cur_bits) {
                                                                        option { value: "{preset.bits}", "{preset.label} · {preset.estimate}" }
                                                                    }
                                                                    if cur_bits < 26 {
                                                                        option { value: "26", {t("Extreme (26 bits) · ~2–5m")} }
                                                                    }
                                                                }
                                                                button {
                                                                    r#type: "button",
                                                                    class: "px-3 py-1 bg-accent hover:bg-accent-hover text-white text-xs font-medium rounded-lg disabled:opacity-50",
                                                                    disabled: *pow_mining.read(),
                                                                    onclick: {
                                                                        let id = profile.id.clone();
                                                                        let member_id = profile.signing_key.member_id();
                                                                        move |_| {
                                                                            let id = id.clone();
                                                                            let target = (*raise_target_bits.peek()).max(default_target);
                                                                            let flag = std::rc::Rc::new(std::cell::Cell::new(false));
                                                                            pow_cancel.set(flag.clone());
                                                                            pow_mining.set(true);
                                                                            identity_action_error.set(None);
                                                                            spawn(async move {
                                                                                match crate::util::pow_miner::mine_identity_pow(member_id, target, flag, move |prog| {
                                                                                    pow_progress.set(prog);
                                                                                }).await {
                                                                                    Ok((pow, bits)) => {
                                                                                        let mut upgraded = false;
                                                                                        BOARDS.with_mut(|b| {
                                                                                            if let Some(p) = b.profiles.iter_mut().find(|p| p.id == id) {
                                                                                                if bits > p.native_pow_bits() {
                                                                                                    p.identity_pow = Some(pow);
                                                                                                    upgraded = true;
                                                                                                }
                                                                                            }
                                                                                        });
                                                                                        raising_pow_profile.set(None);
                                                                                        if upgraded {
                                                                                            persist_profiles();
                                                                                            crate::util::open_join::refresh_open_join_memberships_for_profile(&id).await;
                                                                                            crate::components::app::toasts::show(tf(
                                                                                                "Identity PoW raised to {bits} bits.",
                                                                                                &[("bits", &bits.to_string())],
                                                                                            ));
                                                                                        } else {
                                                                                            crate::components::app::toasts::show(tf(
                                                                                                "Identity already has {bits}-bit or higher PoW.",
                                                                                                &[("bits", &bits.to_string())],
                                                                                            ));
                                                                                        }
                                                                                    }
                                                                                    Err(e) => identity_action_error.set(Some(e)),
                                                                                }
                                                                                pow_mining.set(false);
                                                                            });
                                                                        }
                                                                    },
                                                                    {t("Mine PoW")}
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // Active mining / delegate feedback banner
                            if *pow_mining.read() {
                                {
                                    let prog = *pow_progress.read();
                                    let pct = prog.approx_percent();
                                    rsx! {
                                        div { class: "rounded-xl border border-accent/40 bg-panel p-3 space-y-2",
                                            div { class: "flex items-center justify-between text-xs",
                                                span { class: "text-text font-medium",
                                                    {tf("Mining {bits}-bit identity PoW… ({hashes} hashes)", &[("bits", &prog.target_bits.to_string()), ("hashes", &prog.hashes_done.to_string())])}
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "text-text-muted hover:text-text underline",
                                                    onclick: move |_| pow_cancel.read().set(true),
                                                    {t("Cancel")}
                                                }
                                            }
                                            div { class: "w-full h-1.5 rounded-full bg-surface overflow-hidden",
                                                div { class: "h-full bg-accent transition-all duration-150", style: "width: {pct}%" }
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(busy_msg) = identity_action_busy.read().as_ref() {
                                p { class: "text-xs text-text-muted", "{busy_msg}" }
                            }
                            if let Some(ref viso_url) = *viso_fallback_url.read() {
                                div { class: "rounded-xl border border-border bg-surface p-3 text-xs text-text-muted flex items-center justify-between gap-2 flex-wrap",
                                    span { {t("Viso did not open automatically.")} }
                                    a {
                                        href: "{viso_url}",
                                        target: "_blank",
                                        rel: "noopener noreferrer",
                                        class: "text-accent hover:underline font-medium",
                                        {t("Open Viso ↗")}
                                    }
                                }
                            }
                            if let Some(err_msg) = identity_action_error.read().as_ref() {
                                div { class: "rounded-xl border border-red-500/30 bg-red-500/10 p-3 text-xs text-icon-danger space-y-1.5",
                                    p { "{err_msg}" }
                                    if err_msg.contains("No usable GhostKey") {
                                        a {
                                            href: "{crate::components::app::ghostkey::ghostkey_create_url(\"/#/\")}",
                                            target: "_blank",
                                            rel: "noopener noreferrer",
                                            class: "inline-block text-accent underline",
                                            {t("Get a Freenet GhostKey →")}
                                        }
                                    }
                                }
                            }

                            // Create new identity (Local + optional PoW, or Viso deterministic key=v1)
                            div { class: "rounded-xl border border-border bg-panel p-4 space-y-3",
                                h4 { class: "text-xs font-semibold uppercase tracking-wide text-text-muted",
                                    {t("Generate or connect identity")}
                                }
                                div { class: "flex flex-col sm:flex-row gap-2",
                                    input {
                                        id: "{id_prefix}-new-identity-name",
                                        name: "new-identity-name",
                                        aria_label: t("New identity name"),
                                        r#type: "text",
                                        class: "flex-1 min-w-0 px-3 py-1.5 bg-surface border border-border rounded-lg text-xs text-text placeholder:text-text-muted focus:outline-none focus:border-accent",
                                        placeholder: t("New identity name"),
                                        disabled: *pow_mining.read(),
                                        value: "{new_id_name}",
                                        oninput: move |evt| new_id_name.set(evt.value()),
                                    }
                                    button {
                                        r#type: "button",
                                        class: "px-3 py-1.5 bg-accent hover:bg-accent-hover text-white text-xs font-medium rounded-lg disabled:opacity-50 flex-shrink-0",
                                        disabled: *pow_mining.read() || new_id_name.read().trim().is_empty(),
                                        onclick: move |_| {
                                            let name = new_id_name.read().trim().to_string();
                                            if name.is_empty() {
                                                return;
                                            }
                                            let target = *new_id_pow_bits.peek();
                                            let is_standalone = *new_id_standalone.peek();
                                            let (sk, hd_idx) = if is_standalone {
                                                (crate::util::hd_wallet::generate_standalone_signing_key(), None)
                                            } else {
                                                let (sk, idx) = crate::util::hd_wallet::derive_next_hd_profile();
                                                (sk, Some(idx))
                                            };
                                            let seed_for_standalone = sk.to_bytes();
                                            let member_id = sk.member_id();
                                            identity_action_error.set(None);
                                            if target == 0 {
                                                let profile = match hd_idx {
                                                    Some(idx) => crate::board_data::IdentityProfile::new_hd(name.clone(), sk, idx),
                                                    None => crate::board_data::IdentityProfile::new(name.clone(), sk),
                                                };
                                                BOARDS.with_mut(|b| b.remember_profile(profile));
                                                persist_profiles();
                                                new_id_name.set(String::new());
                                                new_id_standalone.set(false);
                                                crate::components::app::toasts::show(tf(
                                                    "Identity \"{name}\" generated.",
                                                    &[("name", &name)],
                                                ));
                                                if is_standalone {
                                                    crate::components::backup_nudge::show_standalone_phrase(
                                                        name,
                                                        seed_for_standalone,
                                                    );
                                                } else {
                                                    crate::components::app::vault_contract::schedule_vault_publish();
                                                    crate::components::backup_nudge::trigger_hd_nudge(tf(
                                                        "Identity \"{name}\" was created with your HD Master Seed.",
                                                        &[("name", &name)],
                                                    ));
                                                }
                                            } else {
                                                let flag = std::rc::Rc::new(std::cell::Cell::new(false));
                                                pow_cancel.set(flag.clone());
                                                pow_mining.set(true);
                                                spawn(async move {
                                                    match crate::util::pow_miner::mine_identity_pow(member_id, target, flag, move |prog| {
                                                        pow_progress.set(prog);
                                                    }).await {
                                                        Ok((pow, bits)) => {
                                                            let mut profile = match hd_idx {
                                                                Some(idx) => crate::board_data::IdentityProfile::new_hd(name.clone(), sk, idx),
                                                                None => crate::board_data::IdentityProfile::new(name.clone(), sk),
                                                            };
                                                            profile.identity_pow = Some(pow);
                                                            BOARDS.with_mut(|b| b.remember_profile(profile));
                                                            persist_profiles();
                                                            new_id_name.set(String::new());
                                                            new_id_standalone.set(false);
                                                            crate::components::app::toasts::show(tf(
                                                                "Identity \"{name}\" generated with {bits}-bit PoW.",
                                                                &[("name", &name), ("bits", &bits.to_string())],
                                                            ));
                                                            if is_standalone {
                                                                crate::components::backup_nudge::show_standalone_phrase(
                                                                    name,
                                                                    seed_for_standalone,
                                                                );
                                                            } else {
                                                                crate::components::app::vault_contract::schedule_vault_publish();
                                                                crate::components::backup_nudge::trigger_hd_nudge(tf(
                                                                    "Identity \"{name}\" was created with your HD Master Seed.",
                                                                    &[("name", &name)],
                                                                ));
                                                            }
                                                        }
                                                        Err(e) => identity_action_error.set(Some(e)),
                                                    }
                                                    pow_mining.set(false);
                                                });
                                            }
                                        },
                                        {t("Generate")}
                                    }
                                }
                                details { class: "pt-1.5 border-t border-border/60",
                                    summary { class: "text-xs text-text-muted hover:text-text cursor-pointer select-none",
                                        {t("Advanced options (PoW · GhostKey · Viso)")}
                                    }
                                    div { class: "mt-2.5 space-y-2.5",
                                        div { class: "flex items-center justify-between gap-2 flex-wrap",
                                            label {
                                                r#for: "{id_prefix}-new-identity-pow",
                                                class: "text-xs text-text-muted",
                                                {t("Add PoW")}
                                            }
                                            select {
                                                id: "{id_prefix}-new-identity-pow",
                                                name: "new-identity-pow",
                                                aria_label: t("Add PoW"),
                                                class: "px-2.5 py-1.5 bg-surface border border-border rounded-lg text-xs text-text",
                                                disabled: *pow_mining.read(),
                                                value: "{new_id_pow_bits}",
                                                onchange: move |evt| {
                                                    if let Ok(b) = evt.value().parse::<u8>() {
                                                        new_id_pow_bits.set(b);
                                                    }
                                                },
                                                for preset in crate::util::pow_miner::IDENTITY_POW_PRESETS.iter() {
                                                    option { value: "{preset.bits}", {tf("PoW: {label}", &[("label", preset.label)])} }
                                                }
                                            }
                                        }
                                        div { class: "flex flex-wrap items-center gap-2",
                                    {
                                        let gk_ready = ghostkey_usable.read().unwrap_or(0);
                                        let gk_btn_class = if gk_ready > 0 {
                                            "px-3 py-1.5 bg-accent/15 hover:bg-accent/25 border border-accent/40 text-accent text-xs font-medium rounded-lg transition-colors disabled:opacity-50 inline-flex items-center gap-1.5"
                                        } else {
                                            "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border text-text text-xs font-medium rounded-lg transition-colors disabled:opacity-50 inline-flex items-center gap-1.5"
                                        };
                                        rsx! {
                                            button {
                                                r#type: "button",
                                                class: "{gk_btn_class}",
                                                disabled: *pow_mining.read() || identity_action_busy.read().is_some(),
                                                onclick: move |_| {
                                                    let typed_name = new_id_name.read().trim().to_string();
                                                    let is_standalone = *new_id_standalone.peek();
                                                    identity_action_error.set(None);
                                                    identity_action_busy.set(Some(t("Waiting for GhostKey delegate approval…")));
                                                    crate::util::safe_spawn_local(async move {
                                                        let (sk, hd_idx) = if is_standalone {
                                                            (crate::util::hd_wallet::generate_standalone_signing_key(), None)
                                                        } else {
                                                            let (sk, idx) = crate::util::hd_wallet::derive_next_hd_profile();
                                                            (sk, Some(idx))
                                                        };
                                                        let seed_for_standalone = sk.to_bytes();
                                                        let member_id = sk.member_id();
                                                        match crate::components::app::ghostkey::bind_ghostkey_with_picker(&member_id).await {
                                                            Ok((proof, verified, vault_label)) => {
                                                                let name = if !typed_name.is_empty() {
                                                                    typed_name
                                                                } else if let Some(lbl) = vault_label {
                                                                    lbl
                                                                } else {
                                                                    let short_fp: String = verified.fingerprint_b58.chars().take(6).collect();
                                                                    format!("GhostKey-{short_fp}")
                                                                };
                                                                let mut profile = match hd_idx {
                                                                    Some(idx) => crate::board_data::IdentityProfile::new_hd(name.clone(), sk, idx),
                                                                    None => crate::board_data::IdentityProfile::new(name.clone(), sk),
                                                                };
                                                                profile.ghostkey_proof = Some(proof);
                                                                profile.ghostkey_fingerprint = Some(verified.fingerprint_b58.clone());
                                                                profile.ghostkey_amount_usd = Some(verified.amount_usd);
                                                                BOARDS.with_mut(|b| b.remember_profile(profile));
                                                                persist_profiles();
                                                                if let Ok(mut n) = new_id_name.try_write() {
                                                                    *n = String::new();
                                                                }
                                                                if let Ok(mut s) = new_id_standalone.try_write() {
                                                                    *s = false;
                                                                }
                                                                if let Ok(mut g) = ghostkey_usable.try_write() {
                                                                    *g = Some(gk_ready.max(1));
                                                                }
                                                                crate::components::app::toasts::show(tf(
                                                                    "Identity \"{name}\" generated & linked to GhostKey (${amount}).",
                                                                    &[
                                                                        ("name", &name),
                                                                        ("amount", &verified.amount_usd.to_string()),
                                                                    ],
                                                                ));
                                                                if is_standalone {
                                                                    crate::components::backup_nudge::show_standalone_phrase(
                                                                        name,
                                                                        seed_for_standalone,
                                                                    );
                                                                } else {
                                                                    crate::components::app::vault_contract::schedule_vault_publish();
                                                                    crate::components::backup_nudge::trigger_hd_nudge(tf(
                                                                        "Identity \"{name}\" was created with your HD Master Seed.",
                                                                        &[("name", &name)],
                                                                    ));
                                                                }
                                                            }
                                                            Err(e) => {
                                                                if let Ok(mut err) = identity_action_error.try_write() {
                                                                    *err = Some(e);
                                                                }
                                                            }
                                                        }
                                                        if let Ok(mut busy) = identity_action_busy.try_write() {
                                                            *busy = None;
                                                        }
                                                    });
                                                },
                                                if gk_ready > 0 {
                                                    span { class: "w-1.5 h-1.5 rounded-full bg-accent flex-shrink-0" }
                                                }
                                                span { {t("Generate with GhostKey")} }
                                            }
                                        }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border text-text text-xs font-medium rounded-lg transition-colors",
                                        disabled: *pow_mining.read() || identity_action_busy.read().is_some(),
                                        onclick: move |_| {
                                            identity_action_error.set(None);
                                            viso_fallback_url.set(None);
                                            identity_action_busy.set(Some(t("Opening Viso…")));
                                            crate::util::safe_spawn_local(async move {
                                                match crate::components::app::viso_client::start_viso_identity_connect().await {
                                                    Ok(url) => {
                                                        crate::util::sleep(std::time::Duration::from_millis(1500)).await;
                                                        if let Ok(mut busy) = identity_action_busy.try_write() {
                                                            *busy = None;
                                                        }
                                                        if let Ok(mut fb) = viso_fallback_url.try_write() {
                                                            *fb = Some(url);
                                                        }
                                                    }
                                                    Err(e) => {
                                                        if let Ok(mut busy) = identity_action_busy.try_write() {
                                                            *busy = None;
                                                        }
                                                        crate::components::app::toasts::show_error(e.clone());
                                                        if let Ok(mut err) = identity_action_error.try_write() {
                                                            *err = Some(e);
                                                        }
                                                    }
                                                }
                                            });
                                        },
                                        {t("Sign in / Generate with Viso")}
                                    }
                                    a {
                                        href: "{crate::components::app::ghostkey::ghostkey_create_url(\"/#/\")}",
                                        target: "_blank",
                                        rel: "noopener noreferrer",
                                        class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text text-xs rounded-lg transition-colors",
                                        {t("Get a GhostKey ↗")}
                                    }
                                }
                                label {
                                    r#for: "{id_prefix}-new-identity-standalone",
                                    class: "flex items-start gap-2.5 cursor-pointer pt-1",
                                    input {
                                        id: "{id_prefix}-new-identity-standalone",
                                        name: "new-identity-standalone",
                                        r#type: "checkbox",
                                        class: "mt-0.5 w-3.5 h-3.5 rounded border-border accent-accent",
                                        checked: *new_id_standalone.read(),
                                        disabled: *pow_mining.read() || identity_action_busy.read().is_some(),
                                        onchange: move |evt| new_id_standalone.set(evt.checked()),
                                    }
                                    div { class: "flex flex-col",
                                        span { class: "text-xs text-text",
                                            {t("Independent key (not linked to Master Seed)")}
                                        }
                                        span { class: "text-[11px] text-text-muted",
                                            {t("Off by default: new identities derive from your 24-word Master Seed and sync via your encrypted Personal Vault.")}
                                        }
                                    }
                                }
                                    }
                                }
                                details { class: "pt-1 border-t border-border/60",
                                    summary { class: "text-[11px] text-text-muted cursor-pointer hover:text-text",
                                        {t("Import single identity from 24 words")}
                                    }
                                    div { class: "mt-2 space-y-2",
                                        input {
                                            id: "{id_prefix}-import-single-name",
                                            name: "import-single-name",
                                            aria_label: t("Identity name"),
                                            r#type: "text",
                                            class: "w-full px-2.5 py-1.5 bg-surface border border-border rounded-lg text-xs text-text placeholder:text-text-muted",
                                            placeholder: t("Identity name"),
                                            value: "{import_single_name}",
                                            oninput: move |evt| import_single_name.set(evt.value()),
                                        }
                                        textarea {
                                            id: "{id_prefix}-import-single-words",
                                            name: "import-single-words",
                                            aria_label: t("Import single identity from 24 words"),
                                            class: "w-full h-16 px-2.5 py-1.5 bg-surface border border-border rounded-lg text-xs font-mono text-text placeholder:text-text-muted resize-none",
                                            placeholder: t("Paste 24 BIP-39 words for this standalone key…"),
                                            value: "{import_single_words}",
                                            oninput: move |evt| {
                                                import_single_words.set(evt.value());
                                                import_single_error.set(None);
                                            },
                                        }
                                        if let Some(err) = import_single_error.read().as_ref() {
                                            p { class: "text-[11px] text-red-400", "{err}" }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border text-text text-xs font-medium rounded-lg",
                                            onclick: move |_| {
                                                let words = import_single_words.read().clone();
                                                match crate::util::hd_wallet::decode_seed_24_words(&words) {
                                                    Ok(seed) => {
                                                        let sk = fora_core::crypto::ForaSigningKey::from_bytes(&seed);
                                                        let name = {
                                                            let trimmed = import_single_name.read().trim().to_string();
                                                            if trimmed.is_empty() {
                                                                t("Imported Identity")
                                                            } else {
                                                                trimmed
                                                            }
                                                        };
                                                        let profile = crate::board_data::IdentityProfile::new(name.clone(), sk);
                                                        BOARDS.with_mut(|b| b.remember_profile(profile));
                                                        persist_profiles();
                                                        import_single_name.set(String::new());
                                                        import_single_words.set(String::new());
                                                        import_single_error.set(None);
                                                        crate::components::app::toasts::show(tf(
                                                            "Standalone identity \"{name}\" imported.",
                                                            &[("name", &name)],
                                                        ));
                                                    }
                                                    Err(err) => import_single_error.set(Some(err)),
                                                }
                                            },
                                            {t("Import identity")}
                                        }
                                    }
                                }
                                details { class: "pt-1",
                                    summary { class: "text-[11px] text-text-muted cursor-pointer hover:text-text",
                                        {t("Viso site contract ID")}
                                    }
                                    div { class: "mt-2 flex items-center gap-2",
                                        input {
                                            id: "{id_prefix}-viso-site-contract-id",
                                            name: "viso-site-contract-id",
                                            aria_label: t("Viso site contract ID"),
                                            r#type: "text",
                                            class: "flex-1 min-w-0 px-2.5 py-1 bg-surface border border-border rounded-lg text-[11px] font-mono text-text",
                                            value: "{viso_id_draft}",
                                            oninput: move |evt| viso_id_draft.set(evt.value()),
                                        }
                                        button {
                                            r#type: "button",
                                            class: "px-2.5 py-1 bg-surface hover:bg-surface-hover border border-border rounded-lg text-[11px] text-accent",
                                            onclick: move |_| {
                                                crate::components::app::set_viso_site_contract_id(viso_id_draft.read().clone());
                                                crate::components::app::toasts::show(t("Viso site contract ID saved."));
                                            },
                                            {t("Save")}
                                        }
                                    }
                                }
                            }

                            if BOARDS.read().profiles.is_empty() {
                                p { class: "text-xs text-text-muted",
                                    {t("No profiles yet. Create one with a forum or an invite.")}
                                }
                            }

                            {
                                let master_seed_opt = crate::util::hd_wallet::HD_STORE
                                    .read()
                                    .as_ref()
                                    .map(|s| s.master_seed);
                                let archived_hd_list: Vec<(u32, String, String)> = if let Some(seed) = master_seed_opt {
                                    let boards = BOARDS.read();
                                    let active_indices: std::collections::HashSet<u32> = boards
                                        .profiles
                                        .iter()
                                        .filter_map(|p| p.hd_index)
                                        .collect();
                                    boards
                                        .forgotten_hd_profiles
                                        .keys()
                                        .copied()
                                        .filter(|idx| !active_indices.contains(idx))
                                        .map(|idx| {
                                            let label = boards
                                                .archived_hd_profile_names
                                                .get(&idx)
                                                .filter(|n| !n.trim().is_empty())
                                                .cloned()
                                                .unwrap_or_else(|| {
                                                    tf("Identity #{n}", &[("n", &(idx + 1).to_string())])
                                                });
                                            let full_id = crate::util::hd_wallet::derive_hd_profile_id(&seed, idx);
                                            let short_id = if full_id.len() > 14 {
                                                format!("{}…{}", &full_id[..6], &full_id[full_id.len() - 4..])
                                            } else {
                                                full_id
                                            };
                                            (idx, label, short_id)
                                        })
                                        .collect()
                                } else {
                                    Vec::new()
                                };
                                if archived_hd_list.is_empty() {
                                    rsx! {}
                                } else {
                                    rsx! {
                                        details { class: "rounded-xl border border-border/80 bg-panel/70 p-4 space-y-2.5",
                                            summary { class: "text-xs sm:text-sm font-medium text-text-muted hover:text-text cursor-pointer select-none flex items-center justify-between gap-2",
                                                span {
                                                    {tf(
                                                        "Archived HD identities ({count})",
                                                        &[("count", &archived_hd_list.len().to_string())],
                                                    )}
                                                }
                                            }
                                            p { class: "text-[11px] text-text-muted pt-1",
                                                {t("Hidden from active lists and synced across your Personal Vault. Because these keys derive from your Master Seed, you can restore any of them anytime.")}
                                            }
                                            div { class: "space-y-2 pt-1",
                                                for (hd_idx, label, short_id) in archived_hd_list.into_iter() {
                                                    div {
                                                        key: "archived-hd-{hd_idx}",
                                                        class: "flex items-center justify-between gap-2 px-3 py-2 rounded-lg bg-surface border border-border/70",
                                                        div { class: "min-w-0",
                                                            div { class: "flex items-center gap-1.5 flex-wrap",
                                                                span { class: "text-xs sm:text-sm font-medium text-text truncate", "{label}" }
                                                                span { class: "px-1.5 py-0.5 rounded-full bg-panel border border-border text-[10px] font-mono text-text-muted",
                                                                    "HD #{hd_idx}"
                                                                }
                                                            }
                                                            p { class: "text-[11px] font-mono text-text-muted truncate", "{short_id}" }
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "px-2.5 py-1 rounded-lg bg-panel hover:bg-surface-hover border border-border text-xs font-medium text-accent transition-colors flex-shrink-0",
                                                            onclick: move |_| {
                                                                match crate::util::hd_wallet::restore_archived_hd_profile(hd_idx) {
                                                                    Ok(restored_name) => {
                                                                        persist_profiles();
                                                                        crate::components::app::toasts::show(tf(
                                                                            "HD identity \"{name}\" restored.",
                                                                            &[("name", &restored_name)],
                                                                        ));
                                                                    }
                                                                    Err(err) => {
                                                                        crate::components::app::toasts::show_error(err);
                                                                    }
                                                                }
                                                            },
                                                            {t("Restore")}
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            if let Some(profile_id) = mail_profile_id.clone() {
                                details {
                                    class: "rounded-xl border border-border bg-panel p-4",
                                    summary { class: "text-sm font-medium text-text cursor-pointer inline-flex items-center gap-2",
                                        crate::components::icons::Ld {
                                            icon: dioxus_free_icons::icons::ld_icons::LdMail,
                                            size: 15,
                                            class: "text-accent",
                                        }
                                        span { {t("Freenet Mail (active profile)")} }
                                    }
                                    div { class: "mt-3",
                                        for mail_key in [format!("{id_prefix}-{profile_id}")] {
                                            div {
                                                key: "{mail_key}",
                                                class: "contents",
                                                MailTab { profile_id: profile_id.clone(), id_prefix }
                                            }
                                        }
                                    }
                                }
                            }

                            // Global display preferences (reading width & pagination across all forums on this device)
                            div { class: "rounded-xl border border-border bg-panel p-4 space-y-3",
                                h3 { class: "text-sm font-semibold text-text", {t("Display preferences")} }
                                {
                                    let current_width = *crate::components::app::READING_WIDTH.read();
                                    rsx! {
                                        div { class: "space-y-2",
                                            div { class: "flex items-center justify-between gap-2",
                                                span { class: "text-xs font-medium text-text-muted",
                                                    {t("Reading width")}
                                                }
                                                span { class: "text-[11px] font-mono text-text-muted",
                                                    "{current_width.short_label()}"
                                                }
                                            }
                                            div { class: "flex flex-wrap gap-1.5",
                                                for preset in crate::components::app::ReadingWidth::PRESETS {
                                                    {
                                                        let selected = preset == current_width;
                                                        rsx! {
                                                            button {
                                                                key: "{preset.storage_value()}",
                                                                r#type: "button",
                                                                class: if selected {
                                                                    "px-2.5 py-1 rounded-lg bg-accent-soft border border-accent text-text text-xs font-semibold transition-colors"
                                                                } else {
                                                                    "px-2.5 py-1 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-xs transition-colors"
                                                                },
                                                                onclick: move |_| {
                                                                    crate::components::app::set_reading_width(preset);
                                                                },
                                                                "{preset.short_label()}"
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            div { class: "flex items-center gap-2",
                                                label {
                                                    class: "text-xs text-text-muted flex-shrink-0",
                                                    r#for: "device-custom-width-px",
                                                    {t("Custom width (px)")}
                                                }
                                                input {
                                                    id: "device-custom-width-px",
                                                    name: "device-custom-width-px",
                                                    r#type: "number",
                                                    min: "{crate::components::app::ReadingWidth::MIN_CUSTOM_PX}",
                                                    max: "{crate::components::app::ReadingWidth::MAX_CUSTOM_PX}",
                                                    step: "20",
                                                    class: "w-24 px-2 py-1 bg-surface border border-border rounded-lg text-xs text-text focus:outline-none focus:border-accent",
                                                    placeholder: "1200",
                                                    value: "{custom_width_input}",
                                                    oninput: move |evt| custom_width_input.set(evt.value()),
                                                    onkeydown: move |evt| {
                                                        if evt.key() == Key::Enter {
                                                            let raw = custom_width_input.peek().clone();
                                                            if let Some(px) = crate::components::app::ReadingWidth::parse_custom_px(&raw) {
                                                                custom_width_input.set(px.to_string());
                                                                crate::components::app::set_reading_width(
                                                                    crate::components::app::ReadingWidth::custom(px),
                                                                );
                                                            }
                                                        }
                                                    },
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "px-2.5 py-1 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-medium transition-colors flex-shrink-0",
                                                    onclick: move |_| {
                                                        let raw = custom_width_input.peek().clone();
                                                        if let Some(px) = crate::components::app::ReadingWidth::parse_custom_px(&raw) {
                                                            custom_width_input.set(px.to_string());
                                                            crate::components::app::set_reading_width(
                                                                crate::components::app::ReadingWidth::custom(px),
                                                            );
                                                        }
                                                    },
                                                    {t("Apply")}
                                                }
                                            }
                                        }
                                    }
                                }
                                div { class: "grid grid-cols-2 gap-3 pt-1 border-t border-border/60",
                                    div {
                                        label {
                                            class: "block text-xs font-medium text-text-muted mb-1",
                                            r#for: "device-topics-per-page",
                                            {t("Topics per page")}
                                        }
                                        select {
                                            id: "device-topics-per-page",
                                            name: "topics-per-page",
                                            class: "w-full px-2.5 py-1.5 bg-surface border border-border rounded-lg text-sm text-text",
                                            value: "{*crate::components::app::TOPICS_PER_PAGE.read()}",
                                            onchange: move |evt| {
                                                if let Ok(n) = evt.value().parse::<usize>() {
                                                    crate::components::app::set_topics_per_page(n);
                                                }
                                            },
                                            for opt in [10usize, 20, 30, 50] {
                                                option { value: "{opt}", "{opt}" }
                                            }
                                        }
                                    }
                                    div {
                                        label {
                                            class: "block text-xs font-medium text-text-muted mb-1",
                                            r#for: "device-replies-per-page",
                                            {t("Replies per page")}
                                        }
                                        select {
                                            id: "device-replies-per-page",
                                            name: "replies-per-page",
                                            class: "w-full px-2.5 py-1.5 bg-surface border border-border rounded-lg text-sm text-text",
                                            value: "{*crate::components::app::REPLIES_PER_PAGE.read()}",
                                            onchange: move |evt| {
                                                if let Ok(n) = evt.value().parse::<usize>() {
                                                    crate::components::app::set_replies_per_page(n);
                                                }
                                            },
                                            for opt in [10usize, 20, 30, 50] {
                                                option { value: "{opt}", "{opt}" }
                                            }
                                        }
                                    }
                                }
                                {
                                    use crate::components::app::imageboard_contract::{
                                        set_ib_media_open_mode, IbMediaOpenMode, IB_PREFS,
                                    };
                                    let ib_open_mode = IB_PREFS.read().media_open_mode;
                                    rsx! {
                                        div { class: "pt-2 border-t border-border/60 space-y-1.5",
                                            span { class: "block text-xs font-medium text-text-muted",
                                                {t("Imageboard image click")}
                                            }
                                            div { class: "flex flex-wrap gap-1.5",
                                                button {
                                                    r#type: "button",
                                                    class: if ib_open_mode == IbMediaOpenMode::InlineFirst {
                                                        "px-2.5 py-1 rounded-lg bg-accent-soft border border-accent text-text text-xs font-semibold transition-colors"
                                                    } else {
                                                        "px-2.5 py-1 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-xs transition-colors"
                                                    },
                                                    onclick: move |_| set_ib_media_open_mode(IbMediaOpenMode::InlineFirst),
                                                    {t("Inline then lightbox")}
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: if ib_open_mode == IbMediaOpenMode::DirectLightbox {
                                                        "px-2.5 py-1 rounded-lg bg-accent-soft border border-accent text-text text-xs font-semibold transition-colors"
                                                    } else {
                                                        "px-2.5 py-1 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-xs transition-colors"
                                                    },
                                                    onclick: move |_| set_ib_media_open_mode(IbMediaOpenMode::DirectLightbox),
                                                    {t("Direct lightbox")}
                                                }
                                            }
                                            p { class: "text-[11px] text-text-muted",
                                                {t("Choose whether clicking an imageboard thumbnail expands inline first or opens the full-screen lightbox immediately.")}
                                            }
                                        }
                                    }
                                }
                                {
                                    let show_section_colors = *crate::components::app::SHOW_SECTION_COLORS.read();
                                    rsx! {
                                        div { class: "pt-2 border-t border-border/60",
                                            label {
                                                r#for: "device-show-section-colors",
                                                class: "flex items-start gap-2.5 cursor-pointer select-none",
                                                input {
                                                    id: "device-show-section-colors",
                                                    name: "show-section-colors",
                                                    r#type: "checkbox",
                                                    class: "mt-0.5 rounded border-border accent-accent",
                                                    checked: show_section_colors,
                                                    onchange: move |evt| {
                                                        crate::components::app::set_show_section_colors(evt.checked());
                                                    },
                                                }
                                                div { class: "min-w-0",
                                                    span { class: "block text-xs font-medium text-text",
                                                        {t("Forum section color lines")}
                                                    }
                                                    span { class: "block text-[11px] text-text-muted",
                                                        {t("Show colored top lines on forum section cards on this device.")}
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // Advanced settings (Public Directory activity + Independent Fora mirror), collapsed by default
                            details { class: "rounded-xl border border-border bg-panel p-4",
                                summary { class: "text-xs font-medium text-text-muted hover:text-text cursor-pointer select-none",
                                    {t("Advanced (Directory · Mirror)")}
                                }
                                div { class: "mt-3 space-y-3",
                                    // Global Public Directory activity sharing defaults (per-forum overrides in Forum Settings)
                                    {
                                        let share_dir_default = *crate::components::app::SHARE_DIRECTORY_ACTIVITY.read();
                                        let dir_prefs = crate::components::app::DIRECTORY_FILTER_PREFS.read().clone();
                                        rsx! {
                                            div { class: "rounded-xl border border-border/70 bg-surface/40 p-3.5 space-y-2.5",
                                                div { class: "flex items-center gap-1.5",
                                                    h3 { class: "text-sm font-semibold text-text",
                                                        {t("Public Directory activity")}
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        class: "p-0.5 rounded text-accent hover:bg-surface transition-colors inline-flex items-center justify-center",
                                                        title: t("About Public Directory activity"),
                                                        aria_label: t("About Public Directory activity"),
                                                        onclick: move |_| {
                                                            let cur = *dir_share_info_open.peek();
                                                            dir_share_info_open.set(!cur);
                                                        },
                                                        crate::components::icons::Ld {
                                                            icon: dioxus_free_icons::icons::ld_icons::LdInfo,
                                                            size: 14,
                                                            class: "text-accent",
                                                        }
                                                    }
                                                }
                                                if *dir_share_info_open.read() {
                                                    p { class: "text-xs text-text-muted leading-snug",
                                                        {t("Applies unless overridden per forum in Forum Settings or the post composer. Sends at most one anonymous daily PoW ping; message text and your identity are never shared.")}
                                                    }
                                                }
                                                label {
                                                    r#for: "{id_prefix}-share-directory-activity",
                                                    class: "flex items-center gap-2.5 cursor-pointer",
                                                    input {
                                                        id: "{id_prefix}-share-directory-activity",
                                                        name: "share-directory-activity",
                                                        r#type: "checkbox",
                                                        class: "w-4 h-4 rounded border-border accent-accent flex-shrink-0",
                                                        checked: share_dir_default,
                                                        onchange: move |evt| {
                                                            crate::components::app::set_share_directory_activity(
                                                                evt.checked(),
                                                            );
                                                        },
                                                    }
                                                    span { class: "text-xs sm:text-sm font-medium text-text",
                                                        {t("Share activity on public forums by default")}
                                                    }
                                                }
                                                div { class: "pt-2 border-t border-border/50 flex items-center justify-between gap-2 flex-wrap",
                                                    div { class: "flex items-center gap-1",
                                                        label {
                                                            r#for: "{id_prefix}-directory-ping-pow-bits",
                                                            class: "text-xs font-medium text-text",
                                                            {t("Outgoing ping Proof-of-Work")}
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "p-0.5 rounded text-accent hover:bg-surface transition-colors inline-flex items-center justify-center",
                                                            title: t("About outgoing ping Proof-of-Work"),
                                                            aria_label: t("About outgoing ping Proof-of-Work"),
                                                            onclick: move |_| {
                                                                let cur = *dir_pow_info_open.peek();
                                                                dir_pow_info_open.set(!cur);
                                                            },
                                                            crate::components::icons::Ld {
                                                                icon: dioxus_free_icons::icons::ld_icons::LdInfo,
                                                                size: 13,
                                                                class: "text-accent",
                                                            }
                                                        }
                                                    }
                                                    select {
                                                        id: "{id_prefix}-directory-ping-pow-bits",
                                                        name: "directory-ping-pow-bits",
                                                        class: "px-2.5 py-1 bg-surface border border-border rounded-lg text-xs text-text focus:outline-none focus:border-accent",
                                                        value: "{dir_prefs.send_ping_pow_bits}",
                                                        onchange: move |evt| {
                                                            if let Ok(v) = evt.value().parse::<u8>() {
                                                                let mut next = crate::components::app::DIRECTORY_FILTER_PREFS
                                                                    .peek()
                                                                    .clone();
                                                                next.send_ping_pow_bits = v;
                                                                crate::components::app::set_directory_filter_prefs(next);
                                                            }
                                                        },
                                                        option { value: "16", {t("16 bits (default)")} }
                                                        option { value: "18", {t("18 bits (~0.1s)")} }
                                                        option { value: "20", {t("20 bits (~0.3s)")} }
                                                        option { value: "22", {t("22 bits (~1.5s)")} }
                                                    }
                                                }
                                                if *dir_pow_info_open.read() {
                                                    p { class: "text-[11px] text-text-muted leading-snug",
                                                        {t("You can override these settings per forum under Forum Settings. To attach a GhostKey to pings, enable it on that specific identity above.")}
                                                    }
                                                }
                                            }
                                        }
                                    }

                                    // Independent Fora mirror (1-click generic personal/community mirror)
                                    {
                                        let (saved_up, saved_imm) =
                                            crate::components::app::published_sites_for_scope(
                                                &crate::util::site_mirror::MirrorScope::Generic,
                                            );
                                        let has_any_mirror = saved_up.is_some() || saved_imm.is_some();
                                        rsx! {
                                            div { class: "rounded-xl border border-border/70 bg-surface/40 p-3.5 space-y-2.5",
                                                div { class: "flex items-center justify-between gap-2 flex-wrap",
                                                    div { class: "flex items-center gap-1.5",
                                                        h3 { class: "text-sm font-semibold text-text",
                                                            {t("Independent Fora mirror")}
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "p-0.5 rounded text-accent hover:bg-surface transition-colors inline-flex items-center justify-center",
                                                            title: t("About Independent Fora mirror"),
                                                            aria_label: t("About Independent Fora mirror"),
                                                            onclick: move |_| {
                                                                let cur = *mirror_info_open.peek();
                                                                mirror_info_open.set(!cur);
                                                            },
                                                            crate::components::icons::Ld {
                                                                icon: dioxus_free_icons::icons::ld_icons::LdInfo,
                                                                size: 14,
                                                                class: "text-accent",
                                                            }
                                                        }
                                                    }
                                                    span { class: "text-[11px] text-accent",
                                                        {t("1-click · No CLI")}
                                                    }
                                                }
                                                if *mirror_info_open.read() {
                                                    p { class: "text-xs text-text-muted leading-relaxed",
                                                        {t("Publish your own Freenet copy of Fora controlled only by your key (updatable) or frozen immutable forever — independent of the official Fora URL and maintainer keys.")}
                                                    }
                                                }
                                                if let Some(ref site) = saved_up {
                                                    div { class: "flex items-center justify-between gap-2 flex-wrap rounded-lg bg-surface border border-border px-2.5 py-1.5 text-[11px]",
                                                        span { class: "font-mono text-text truncate min-w-0 flex-1",
                                                            "https://freenet.org/open/#{site.contract_id}/"
                                                        }
                                                        span { class: "text-accent flex-shrink-0",
                                                            {tf("Updatable · rev {rev}", &[("rev", &site.container_version.to_string())])}
                                                        }
                                                    }
                                                }
                                                if let Some(ref site) = saved_imm {
                                                    div { class: "flex items-center justify-between gap-2 flex-wrap rounded-lg bg-surface border border-border px-2.5 py-1.5 text-[11px]",
                                                        span { class: "font-mono text-text truncate min-w-0 flex-1",
                                                            "https://freenet.org/open/#{site.contract_id}/"
                                                        }
                                                        span { class: "text-emerald-400 flex-shrink-0",
                                                            {t("Immutable")}
                                                        }
                                                    }
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border text-text text-xs font-medium rounded-lg transition-colors",
                                                    onclick: move |_| {
                                                        close();
                                                        *crate::components::app::INDEPENDENT_SITE_MODAL.write() = Some(
                                                            crate::components::app::IndependentSiteModalContext {
                                                                scope: crate::util::site_mirror::MirrorScope::Generic,
                                                                initial_title: "Fora".to_string(),
                                                            },
                                                        );
                                                    },
                                                    {if has_any_mirror {
                                                        t("Manage / update mirror…")
                                                    } else {
                                                        t("Publish personal mirror…")
                                                    }}
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            details { class: "rounded-xl border border-border bg-panel p-4",
                                summary { class: "text-xs text-text-muted cursor-pointer hover:text-text", {t("Developer")} }
                                div { class: "mt-3 space-y-3",
                                    div { class: "flex flex-wrap gap-2",
                                        button {
                                            r#type: "button",
                                            class: "px-3 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs rounded-lg transition-colors",
                                            onclick: move |_| {
                                                *crate::components::app::TEST_VIEW_MEMBER.write() = true;
                                                close();
                                                crate::components::app::toasts::show(
                                                    t("Member preview enabled. Use Exit preview in the banner to return."),
                                                );
                                            },
                                            {t("Preview member view")}
                                        }
                                        button {
                                            r#type: "button",
                                            class: "px-3 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs rounded-lg transition-colors",
                                            onclick: move |_| {
                                                crate::components::confirm_modal::ask_confirm(
                                                    t("Reset DM delegate?"),
                                                    t("Reset the DM delegate identity, devices and conversation keys on this device?"),
                                                    t("Reset DM delegate"),
                                                    || {
                                                        wasm_bindgen_futures::spawn_local(async {
                                                            match crate::components::app::dm_delegate::reset().await {
                                                                Ok(()) => crate::components::app::toasts::show(
                                                                    t("DM delegate reset. Select a forum to initialize the active profile."),
                                                                ),
                                                                Err(error) => crate::components::app::toasts::show_error(
                                                                    tf("Could not reset the DM delegate: {error}", &[("error", &error.to_string())]),
                                                                ),
                                                            }
                                                        });
                                                    },
                                                );
                                            },
                                            {t("Reset DM delegate")}
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        section { class: "space-y-4",
                            // 24-Word HD Master Seed & Encrypted Personal Vault card
                            if let Some(store) = hd_store_opt.clone() {
                                {
                                    let hd_words = crate::util::hd_wallet::encode_seed_24_word_list(&store.master_seed);
                                    let hd_phrase_copy = hd_words.join(" ");
                                    let is_confirmed = store.backup_confirmed_at.is_some();
                                    let vault_sync_on = store.vault_sync_enabled;
                                    let is_syncing = matches!(
                                        vault_sync_status,
                                        crate::util::hd_wallet::VaultSyncStatus::Syncing
                                    );
                                    let sync_label = match vault_sync_status {
                                        crate::util::hd_wallet::VaultSyncStatus::Idle => t("Ready"),
                                        crate::util::hd_wallet::VaultSyncStatus::Syncing => t("Syncing…"),
                                        crate::util::hd_wallet::VaultSyncStatus::Synced { revision, .. } => {
                                            tf("Synced (rev {rev})", &[("rev", &revision.to_string())])
                                        }
                                        crate::util::hd_wallet::VaultSyncStatus::Disabled => t("Local-only (disabled)"),
                                        crate::util::hd_wallet::VaultSyncStatus::Error(ref e) => {
                                            tf("Sync error: {error}", &[("error", e)])
                                        }
                                    };
                                    rsx! {
                                        div { class: "rounded-xl border border-accent/35 bg-panel p-4 space-y-3",
                                            div { class: "flex items-center justify-between gap-2 flex-wrap",
                                                div { class: "flex items-center gap-1.5",
                                                    h3 { class: "text-sm font-semibold text-text",
                                                        {t("24-Word Recovery Phrase (Master Seed HD)")}
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        class: "p-0.5 rounded text-accent hover:bg-surface transition-colors inline-flex items-center justify-center",
                                                        title: t("About 24-word recovery phrase"),
                                                        aria_label: t("About 24-word recovery phrase"),
                                                        onclick: move |_| {
                                                            let cur = *hd_seed_info_open.peek();
                                                            hd_seed_info_open.set(!cur);
                                                        },
                                                        crate::components::icons::Ld {
                                                            icon: dioxus_free_icons::icons::ld_icons::LdInfo,
                                                            size: 14,
                                                            class: "text-accent",
                                                        }
                                                    }
                                                }
                                                if is_confirmed {
                                                    span { class: "px-2 py-0.5 rounded-full bg-accent/15 border border-accent/30 text-[11px] text-accent font-medium",
                                                        {t("Backed up ✓")}
                                                    }
                                                } else {
                                                    span { class: "px-2 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/30 text-[11px] text-amber-300 font-medium",
                                                        {t("Not backed up yet")}
                                                    }
                                                }
                                            }
                                            if *hd_seed_info_open.read() {
                                                p { class: "text-xs text-text-muted",
                                                    {t("One 24-word BIP-39 phrase (256-bit post-quantum) recovers all HD identities, owned forums, and your E2E-encrypted Personal Vault across devices. Independent (Standalone) keys are excluded for compartmentalization.")}
                                                }
                                            }
                                            div { class: "flex flex-wrap items-center gap-2",
                                                button {
                                                    r#type: "button",
                                                    class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text font-medium",
                                                    onclick: move |_| {
                                                        let next = !*hd_phrase_revealed.peek();
                                                        hd_phrase_revealed.set(next);
                                                    },
                                                    {if *hd_phrase_revealed.read() { t("Hide words") } else { t("Reveal words") }}
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-medium",
                                                    onclick: move |_| {
                                                        crate::util::copy_to_clipboard(&hd_phrase_copy);
                                                        hd_phrase_copied.set(true);
                                                        crate::components::app::toasts::show(t("24-word recovery phrase copied."));
                                                    },
                                                    {if *hd_phrase_copied.read() { t("Copied!") } else { t("Copy 24 words") }}
                                                }
                                                if !is_confirmed {
                                                    button {
                                                        r#type: "button",
                                                        class: "px-3 py-1.5 rounded-lg bg-accent/15 hover:bg-accent/25 border border-accent/40 text-accent text-xs font-medium",
                                                        onclick: move |_| {
                                                            crate::util::defer(|| {
                                                                crate::util::hd_wallet::mark_backup_confirmed();
                                                                crate::components::app::toasts::show(t("Recovery phrase backup confirmed."));
                                                            });
                                                        },
                                                        {t("I've saved my 24 words")}
                                                    }
                                                }
                                            }
                                            if *hd_phrase_revealed.read() {
                                                div { class: "grid grid-cols-2 sm:grid-cols-3 gap-1.5 font-mono text-xs pt-1",
                                                    for (i, word) in hd_words.iter().enumerate() {
                                                        div {
                                                            key: "{i}",
                                                            class: "flex items-center gap-1.5 px-2 py-1 rounded bg-surface border border-border/60",
                                                            span { class: "text-[10px] text-text-muted w-5 text-right select-none", "{i + 1}." }
                                                            span { class: "text-text select-all", "{word}" }
                                                        }
                                                    }
                                                }
                                            }
                                            div { class: "pt-2.5 border-t border-border/60 space-y-2",
                                                div { class: "flex items-start justify-between gap-3 flex-wrap",
                                                    label {
                                                        r#for: "{id_prefix}-vault-sync-enabled",
                                                        class: "flex items-start gap-2.5 cursor-pointer flex-1 min-w-0",
                                                        input {
                                                            id: "{id_prefix}-vault-sync-enabled",
                                                            name: "vault-sync-enabled",
                                                            r#type: "checkbox",
                                                            class: "mt-0.5 w-4 h-4 rounded border-border accent-accent",
                                                            checked: vault_sync_on,
                                                            onchange: move |evt| {
                                                                let checked = evt.checked();
                                                                crate::util::defer(move || {
                                                                    crate::util::hd_wallet::set_vault_sync_enabled(checked);
                                                                });
                                                            },
                                                        }
                                                        div { class: "flex items-center gap-1 flex-wrap",
                                                            span { class: "text-xs font-medium text-text",
                                                                {t("Sync encrypted Personal Vault on Freenet")}
                                                            }
                                                            button {
                                                                r#type: "button",
                                                                class: "p-0.5 rounded text-accent hover:bg-surface transition-colors inline-flex items-center justify-center",
                                                                title: t("About Personal Vault sync"),
                                                                aria_label: t("About Personal Vault sync"),
                                                                onclick: move |evt| {
                                                                    evt.prevent_default();
                                                                    let cur = *vault_info_open.peek();
                                                                    vault_info_open.set(!cur);
                                                                },
                                                                crate::components::icons::Ld {
                                                                    icon: dioxus_free_icons::icons::ld_icons::LdInfo,
                                                                    size: 13,
                                                                    class: "text-accent",
                                                                }
                                                            }
                                                        }
                                                    }
                                                    if vault_sync_on {
                                                        button {
                                                            r#type: "button",
                                                            class: "px-2.5 py-1 rounded-md bg-surface hover:bg-surface-hover border border-border text-xs text-text flex-shrink-0 disabled:opacity-50",
                                                            disabled: *vault_sync_busy.read() || is_syncing,
                                                            onclick: move |_| {
                                                                vault_sync_busy.set(true);
                                                                crate::util::safe_spawn_local(async move {
                                                                    match crate::components::app::vault_contract::sync_vault_now().await {
                                                                        Ok(rev) => crate::components::app::toasts::show(tf(
                                                                            "Encrypted Personal Vault synced (rev {rev}).",
                                                                            &[("rev", &rev.to_string())],
                                                                        )),
                                                                        Err(err) => crate::components::app::toasts::show_error(err),
                                                                    }
                                                                    if let Ok(mut busy) = vault_sync_busy.try_write() {
                                                                        *busy = false;
                                                                    }
                                                                });
                                                            },
                                                            {t("Sync now")}
                                                        }
                                                    }
                                                }
                                                if *vault_info_open.read() {
                                                    p { class: "text-[11px] text-text-muted",
                                                        {t("Stores an E2E-encrypted, 4 KiB-padded index of your HD forums, GhostKey proofs, and DMs so 24 words restore everything.")}
                                                    }
                                                }
                                                p { class: "text-[11px] text-text-muted",
                                                    {tf("Vault status: {status}", &[("status", &sync_label)])}
                                                }
                                            }
                                        }

                                        div { class: "rounded-xl border border-border bg-panel p-4 space-y-3",
                                            div { class: "flex items-center gap-1.5",
                                                h3 { class: "text-sm font-semibold text-text",
                                                    {t("Restore from 24 words")}
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "p-0.5 rounded text-accent hover:bg-surface transition-colors inline-flex items-center justify-center",
                                                    title: t("About restoring from 24 words"),
                                                    aria_label: t("About restoring from 24 words"),
                                                    onclick: move |_| {
                                                        let cur = *restore24_info_open.peek();
                                                        restore24_info_open.set(!cur);
                                                    },
                                                    crate::components::icons::Ld {
                                                        icon: dioxus_free_icons::icons::ld_icons::LdInfo,
                                                        size: 14,
                                                        class: "text-accent",
                                                    }
                                                }
                                            }
                                            if *restore24_info_open.read() {
                                                p { class: "text-xs text-text-muted",
                                                    {t("Enter your 24-word BIP-39 recovery phrase to restore your HD identities, encrypted Personal Vault, and HD-owned forums onto this device.")}
                                                }
                                            }
                                            textarea {
                                                id: "{id_prefix}-restore-24-words",
                                                name: "restore-24-words",
                                                aria_label: t("Restore from 24 words"),
                                                class: "w-full h-20 rounded-lg border border-border bg-surface px-3 py-2 text-xs font-mono text-text placeholder:text-text-muted resize-none",
                                                placeholder: t("word1 word2 word3 … (24 English BIP-39 words)"),
                                                disabled: *restore_24_busy.read(),
                                                value: "{restore_24_input}",
                                                oninput: move |evt| {
                                                    restore_24_input.set(evt.value());
                                                    restore_24_error.set(None);
                                                },
                                            }
                                            if let Some(err) = restore_24_error.read().as_ref() {
                                                p { class: "text-xs text-red-400", "{err}" }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "px-4 py-2 bg-accent hover:bg-accent-hover text-white text-sm rounded-lg transition-colors disabled:opacity-50",
                                                disabled: *restore_24_busy.read() || restore_24_input.read().trim().is_empty(),
                                                onclick: move |_| {
                                                    let phrase = restore_24_input.read().clone();
                                                    restore_24_error.set(None);
                                                    let incoming_seed = match crate::util::hd_wallet::decode_seed_24_words(&phrase) {
                                                        Ok(seed) => seed,
                                                        Err(err) => {
                                                            restore_24_error.set(Some(err));
                                                            return;
                                                        }
                                                    };
                                                    let replaces_seed = crate::util::hd_wallet::HD_STORE
                                                        .read()
                                                        .as_ref()
                                                        .is_some_and(|existing| existing.master_seed != incoming_seed);
                                                    let run_restore = move || {
                                                        if let Ok(mut busy) = restore_24_busy.try_write() {
                                                            *busy = true;
                                                        }
                                                        if let Ok(mut e) = restore_24_error.try_write() {
                                                            *e = None;
                                                        }
                                                        crate::util::safe_spawn_local(async move {
                                                            match crate::components::app::vault_contract::restore_from_24_words(&phrase).await {
                                                                Ok(stats) => {
                                                                    if let Ok(mut input) = restore_24_input.try_write() {
                                                                        *input = String::new();
                                                                    }
                                                                    crate::components::app::toasts::show(tf(
                                                                        "Restored {profiles} identity/identities and {boards} forum(s) from 24-word phrase.",
                                                                        &[
                                                                            ("profiles", &stats.profiles_restored.to_string()),
                                                                            ("boards", &stats.boards_restored.to_string()),
                                                                        ],
                                                                    ));
                                                                }
                                                                Err(err) => {
                                                                    if let Ok(mut e) = restore_24_error.try_write() {
                                                                        *e = Some(err);
                                                                    }
                                                                }
                                                            }
                                                            if let Ok(mut busy) = restore_24_busy.try_write() {
                                                                *busy = false;
                                                            }
                                                        });
                                                    };
                                                    if replaces_seed {
                                                        crate::components::confirm_modal::ask_confirm(
                                                            t("Replace current HD Master Seed?"),
                                                            t("This device already has a different 24-word HD Master Seed. Restoring these 24 words will replace the current Master Seed — back up your current 24 words first or you will not be able to recover it later. Your existing local identities and forums will be kept on this device as standalone items and merged with the restored ones."),
                                                            t("Replace Master Seed"),
                                                            run_restore,
                                                        );
                                                    } else {
                                                        run_restore();
                                                    }
                                                },
                                                {if *restore_24_busy.read() { t("Restoring…") } else { t("Restore from 24 words") }}
                                            }
                                        }
                                    }
                                }
                            } else {
                                div { class: "rounded-xl border border-border bg-panel p-4 text-xs text-text-muted",
                                    {t("Syncing…")}
                                }
                            }

                            details { class: "rounded-xl border border-border bg-panel p-4",
                                summary { class: "text-xs font-medium text-text-muted hover:text-text cursor-pointer select-none",
                                    {t("Manual file backup & restore")}
                                }
                                div { class: "mt-3 space-y-3",
                            div { class: "rounded-xl border border-border/70 bg-surface/40 p-3.5 space-y-3",
                                h3 { class: "text-sm font-semibold text-text", {t("Save a copy")} }
                                p { class: "text-xs text-text-muted",
                                    {t("Downloads an encrypted file containing identities, private-forum keys, DM keys, drafts and local settings. Forum content stays on Freenet; uploaded images and composer queues are not included. Without the passphrase below, the keys inside cannot be read.")}
                                }
                                label {
                                    r#for: "{id_prefix}-backup-passphrase",
                                    class: "flex flex-col gap-1 text-xs text-text-muted",
                                    span { {t("Backup passphrase")} }
                                    input {
                                        id: "{id_prefix}-backup-passphrase",
                                        name: "backup-passphrase",
                                        r#type: "password",
                                        autocomplete: "new-password",
                                        value: "{backup_passphrase}",
                                        class: "rounded-lg border border-border bg-surface px-3 py-2 text-sm text-text",
                                        oninput: move |event| backup_passphrase.set(event.value()),
                                    }
                                }
                                label {
                                    r#for: "{id_prefix}-backup-confirm-passphrase",
                                    class: "flex flex-col gap-1 text-xs text-text-muted",
                                    span { {t("Confirm passphrase")} }
                                    input {
                                        id: "{id_prefix}-backup-confirm-passphrase",
                                        name: "backup-confirm-passphrase",
                                        r#type: "password",
                                        autocomplete: "new-password",
                                        value: "{backup_confirm}",
                                        class: "rounded-lg border border-border bg-surface px-3 py-2 text-sm text-text",
                                        oninput: move |event| backup_confirm.set(event.value()),
                                    }
                                }
                                div { class: "flex flex-wrap items-center gap-2",
                                    button {
                                        r#type: "button",
                                        class: "px-4 py-2 bg-accent hover:bg-accent-hover text-white text-sm rounded-lg transition-colors",
                                        onclick: move |_| {
                                            let passphrase = backup_passphrase.read().clone();
                                            let confirm = backup_confirm.read().clone();
                                            crate::util::safe_spawn_local(async move {
                                                if passphrase != confirm {
                                                    crate::components::app::toasts::show_error(
                                                        t("The two passphrases do not match."),
                                                    );
                                                    return;
                                                }
                                                match crate::util::backup::download(&passphrase).await {
                                                    Ok(()) => {
                                                        if let Ok(mut v) = backup_passphrase.try_write() {
                                                            *v = String::new();
                                                        }
                                                        if let Ok(mut v) = backup_confirm.try_write() {
                                                            *v = String::new();
                                                        }
                                                        if let Ok(mut v) = backup_text_preview.try_write() {
                                                            *v = None;
                                                        }
                                                        crate::components::app::toasts::show(
                                                            t("Backup downloaded."),
                                                        );
                                                    }
                                                    Err(error) => crate::components::app::toasts::show_error(tf(
                                                        "Could not create the backup: {error}",
                                                        &[("error", &error.to_string())],
                                                    )),
                                                }
                                            });
                                        },
                                        {t("Download backup")}
                                    }
                                    button {
                                        r#type: "button",
                                        class: "px-3.5 py-2 bg-surface hover:bg-surface-hover border border-border text-text text-sm rounded-lg transition-colors",
                                        onclick: move |_| {
                                            let passphrase = backup_passphrase.read().clone();
                                            let confirm = backup_confirm.read().clone();
                                            crate::util::safe_spawn_local(async move {
                                                if passphrase != confirm {
                                                    crate::components::app::toasts::show_error(
                                                        t("The two passphrases do not match."),
                                                    );
                                                    return;
                                                }
                                                match crate::util::backup::export_encrypted_text(&passphrase).await {
                                                    Ok(text) => {
                                                        crate::util::copy_to_clipboard(&text);
                                                        if let Ok(mut v) = backup_text_preview.try_write() {
                                                            *v = Some(text);
                                                        }
                                                        if let Ok(mut v) = backup_passphrase.try_write() {
                                                            *v = String::new();
                                                        }
                                                        if let Ok(mut v) = backup_confirm.try_write() {
                                                            *v = String::new();
                                                        }
                                                        crate::components::app::toasts::show(
                                                            t("Encrypted backup copied to clipboard."),
                                                        );
                                                    }
                                                    Err(error) => crate::components::app::toasts::show_error(tf(
                                                        "Could not create the backup: {error}",
                                                        &[("error", &error.to_string())],
                                                    )),
                                                }
                                            });
                                        },
                                        {t("Copy encrypted backup")}
                                    }
                                }
                                if let Some(text) = backup_text_preview.read().as_ref() {
                                    div { class: "space-y-1.5 pt-1",
                                        div { class: "flex items-center justify-between gap-2",
                                            span { class: "text-[11px] text-text-muted",
                                                {t("Paste this string in Restore on your local Freenet node or another browser:")}
                                            }
                                            button {
                                                r#type: "button",
                                                class: "text-[11px] text-text-muted hover:text-text underline",
                                                onclick: move |_| backup_text_preview.set(None),
                                                {t("Hide")}
                                            }
                                        }
                                        textarea {
                                            id: "{id_prefix}-backup-text-preview",
                                            name: "backup-text-preview",
                                            aria_label: t("Paste this string in Restore on your local Freenet node or another browser:"),
                                            class: "w-full h-24 bg-surface border border-border rounded-lg p-2.5 text-[11px] font-mono text-text resize-none",
                                            readonly: true,
                                            value: "{text}",
                                        }
                                    }
                                }
                            }

                            div { class: "rounded-xl border border-border bg-panel p-4 space-y-3",
                                h3 { class: "text-sm font-semibold text-text", {t("Restore from a file")} }
                                p { class: "text-xs text-text-muted",
                                    {t("Forums and DM identities in the file are merged into this device. Existing forums with the same key are replaced by the copy in the backup.")}
                                }
                                label {
                                    r#for: "{id_prefix}-fora-backup-file",
                                    class: "flex flex-col gap-1 text-xs text-text-muted",
                                    span { {t("Backup file")} }
                                    input {
                                        id: "{id_prefix}-fora-backup-file",
                                        name: "fora-backup-file",
                                        r#type: "file",
                                        accept: ".cbor",
                                        class: "block w-full text-xs text-text-muted",
                                        onchange: move |_| {
                                            backup_error.set(None);
                                            let input_id = format!("{id_prefix}-fora-backup-file");
                                            let name = crate::util::backup::peek_selected_file(&input_id)
                                                .map(|file| file.name());
                                            backup_name.set(name);
                                        },
                                    }
                                }
                                if let Some(name) = backup_name.read().as_ref() {
                                    p { class: "text-xs text-text", {tf("Selected: {name}", &[("name", name)])} }
                                }
                                label {
                                    r#for: "{id_prefix}-restore-backup-text",
                                    class: "flex flex-col gap-1 text-xs text-text-muted",
                                    span { {t("Or paste encrypted backup text")} }
                                    textarea {
                                        id: "{id_prefix}-restore-backup-text",
                                        name: "restore-backup-text",
                                        class: "w-full h-20 rounded-lg border border-border bg-surface px-3 py-2 text-xs font-mono text-text placeholder:text-text-muted resize-none",
                                        placeholder: "FORABK01:...",
                                        value: "{restore_text}",
                                        oninput: move |event| {
                                            backup_error.set(None);
                                            restore_text.set(event.value());
                                        },
                                    }
                                }
                                if let Some(error) = backup_error.read().as_ref() {
                                    p { class: "text-xs text-red-400", "{error}" }
                                }
                                label {
                                    r#for: "{id_prefix}-restore-passphrase",
                                    class: "flex flex-col gap-1 text-xs text-text-muted",
                                    span { {t("Restore passphrase")} }
                                    input {
                                        id: "{id_prefix}-restore-passphrase",
                                        name: "restore-passphrase",
                                        r#type: "password",
                                        autocomplete: "current-password",
                                        value: "{restore_passphrase}",
                                        class: "rounded-lg border border-border bg-surface px-3 py-2 text-sm text-text",
                                        oninput: move |event| restore_passphrase.set(event.value()),
                                    }
                                }
                                p { class: "text-xs text-text-muted",
                                    {t("Enter the passphrase used when this backup was created.")}
                                }
                                button {
                                    r#type: "button",
                                    class: "px-4 py-2 bg-surface hover:bg-surface-hover text-text text-sm rounded-lg transition-colors disabled:opacity-50 disabled:cursor-not-allowed",
                                    disabled: backup_name.read().is_none() && restore_text.read().trim().is_empty(),
                                    onclick: move |_| {
                                        backup_error.set(None);
                                        let passphrase = restore_passphrase.read().clone();
                                        let pasted = restore_text.read().trim().to_string();
                                        let input_id = format!("{id_prefix}-fora-backup-file");
                                        crate::util::safe_spawn_local(async move {
                                            let (bytes, clear_input_id, from_text) = if !pasted.is_empty() {
                                                match crate::util::backup::decode_backup_text(&pasted) {
                                                    Ok(bytes) => (bytes, None, true),
                                                    Err(error) => {
                                                        if let Ok(mut v) = backup_error.try_write() {
                                                            *v = Some(error.clone());
                                                        }
                                                        crate::components::app::toasts::show_error(
                                                            tf("Could not restore: {error}", &[("error", &error)]),
                                                        );
                                                        return;
                                                    }
                                                }
                                            } else {
                                                let Some(file) = crate::util::backup::peek_selected_file(&input_id) else {
                                                    if let Ok(mut v) = backup_error.try_write() {
                                                        *v = Some(t("Choose a backup file first."));
                                                    }
                                                    return;
                                                };
                                                match read_selected_backup_file(file).await {
                                                    Ok(bytes) => (bytes, Some(input_id), false),
                                                    Err(error) => {
                                                        if let Ok(mut v) = backup_error.try_write() {
                                                            *v = Some(error.clone());
                                                        }
                                                        crate::components::app::toasts::show_error(
                                                            tf("Could not restore: {error}", &[("error", &error)]),
                                                        );
                                                        return;
                                                    }
                                                }
                                            };

                                            let impact = match crate::util::backup::inspect_bytes_impact(&bytes, &passphrase) {
                                                Ok(impact) => impact,
                                                Err(error) => {
                                                    if let Ok(mut v) = backup_error.try_write() {
                                                        *v = Some(error.clone());
                                                    }
                                                    crate::components::app::toasts::show_error(
                                                        tf("Could not restore: {error}", &[("error", &error)]),
                                                    );
                                                    return;
                                                }
                                            };

                                            let run_restore = move || {
                                                crate::util::safe_spawn_local(async move {
                                                    match restore_sealed_bytes(bytes, passphrase, clear_input_id).await {
                                                        Ok(()) => {
                                                            if let Ok(mut v) = restore_passphrase.try_write() {
                                                                *v = String::new();
                                                            }
                                                            if from_text {
                                                                if let Ok(mut v) = restore_text.try_write() {
                                                                    *v = String::new();
                                                                }
                                                            } else if let Ok(mut v) = backup_name.try_write() {
                                                                *v = None;
                                                            }
                                                        }
                                                        Err(error) => {
                                                            if let Ok(mut v) = backup_error.try_write() {
                                                                *v = Some(error.clone());
                                                            }
                                                            crate::components::app::toasts::show_error(
                                                                tf("Could not restore: {error}", &[("error", &error)]),
                                                            );
                                                        }
                                                    }
                                                });
                                            };

                                            if impact.replaces_master_seed || impact.replaced_forums > 0 {
                                                let title = if impact.replaces_master_seed {
                                                    t("Replace current HD Master Seed?")
                                                } else {
                                                    t("Restore backup?")
                                                };
                                                let message = match (impact.replaces_master_seed, impact.replaced_forums) {
                                                    (true, n) if n > 0 => tf(
                                                        "This backup contains a different HD Master Seed and will replace {count} existing forum(s) on this device. Your current 24-word Master Seed will be replaced (back it up first if you still need it). Other local identities and forums will be kept and merged.",
                                                        &[("count", &n.to_string())],
                                                    ),
                                                    (true, _) => t(
                                                        "This backup contains a different HD Master Seed. Restoring it will replace the current 24-word Master Seed on this device (back it up first if you still need it). Your existing local identities and forums will be kept on this device as standalone items and merged with the backup.",
                                                    ),
                                                    (false, n) => tf(
                                                        "This backup will replace {count} existing forum(s) on this device with the copy in the backup. Other local forums and identities will be kept and merged.",
                                                        &[("count", &n.to_string())],
                                                    ),
                                                };
                                                crate::components::confirm_modal::ask_confirm(
                                                    title,
                                                    message,
                                                    t("Restore now"),
                                                    run_restore,
                                                );
                                            } else {
                                                run_restore();
                                            }
                                        });
                                    },
                                    {t("Restore now")}
                                }
                            }

                            div { class: "rounded-xl border border-border bg-panel p-4 space-y-3",
                                h3 { class: "text-sm font-semibold text-text",
                                    {t("Single-forum identity token")}
                                }
                                p { class: "text-xs text-text-muted",
                                    {t("Copy a portable identity token for only the currently open forum to import it on another device.")}
                                }
                                div { class: "flex flex-wrap items-center gap-2",
                                    if CURRENT_BOARD.read().owner_key.is_some() {
                                        button {
                                            r#type: "button",
                                            class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border text-text text-xs font-medium rounded-lg transition-colors",
                                            onclick: move |_| {
                                                close();
                                                *crate::components::app::EXPORT_ID_MODAL.write() = true;
                                            },
                                            {t("Export ID")}
                                        }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border text-text text-xs font-medium rounded-lg transition-colors",
                                        onclick: move |_| {
                                            close();
                                            *crate::components::app::IMPORT_IDENTITY_MODAL.write() = true;
                                        },
                                        {t("Import ID")}
                                    }
                                }
                            }
                                }
                            }

                            crate::components::audit_view::LocalDeviceMediaSection {}

                            details { class: "rounded-xl border border-red-500/30 bg-panel p-4",
                                summary { class: "text-xs font-medium text-red-400 cursor-pointer",
                                    {t("Danger zone")}
                                }
                                div { class: "mt-3 space-y-2",
                                    p { class: "text-xs text-text-muted",
                                        {t("Clear every forum, identity and cached image stored on this device. Forums stay online on Freenet.")}
                                    }
                                    button {
                                        r#type: "button",
                                        class: "px-3.5 py-1.5 border border-red-500/50 text-red-400 hover:bg-red-500/10 rounded-lg transition-colors text-xs font-medium",
                                        onclick: move |_| crate::util::reset::confirm_and_reset(true),
                                        {t("Reset all local data")}
                                    }
                                }
                            }
                        }
                    }
                }
                div { class: "md:hidden",
                    crate::components::app::AppFooter {}
                }
            }
    }
}

/// Publish or clear the address on the current board. The action is signed by
/// the active profile and sealed with the board key on private boards.
fn publish_mail_address(value: Option<String>) {
    let Some(ctx) = ActionContext::from_current_board() else {
        crate::components::app::toasts::show_error(
            t("Could not publish the mail address on this forum."),
        );
        return;
    };
    wasm_bindgen_futures::spawn_local(async move {
        crate::util::message_actions::set_mail_address(ctx, value).await;
    });
}

fn change_mail_visibility(
    profile_id: String,
    board_key: KeySetId,
    next: MailVisibility,
    is_private: bool,
    raw: String,
) {
    let next = if is_private && next == MailVisibility::Public {
        MailVisibility::Board
    } else {
        next
    };
    let value = if next == MailVisibility::Hidden {
        None
    } else {
        match mail::normalize_address(&raw) {
            Ok(value) => Some(value),
            Err(error) => {
                crate::components::app::toasts::show_error(error);
                return;
            }
        }
    };
    BOARDS.with_mut(|boards| {
        if let Some(ref addr) = value {
            boards.set_profile_mail_address(&profile_id, Some(addr.clone()));
        }
        if let Some(board) = boards.map.get_mut(&board_key) {
            board.mail_visibility = next;
        }
    });
    persist_profiles();
    publish_mail_address(value);
}

#[component]
fn MailTab(profile_id: ReadSignal<String>, id_prefix: &'static str) -> Element {
    let profile_id_val = profile_id.read().clone();
    let (local_address, board_key, board_name, is_private, visibility, published) = {
        let boards = BOARDS.read();
        let profile = boards
            .profiles
            .iter()
            .find(|profile| profile.id == profile_id_val)
            .cloned();
        let current = CURRENT_BOARD.read().owner_key;
        let board = current.and_then(|key| boards.map.get(&key));
        let member = board.map(|board| MemberId::from(&board.self_sk.verifying_key()));
        let published = board
            .zip(member)
            .and_then(|(board, member)| board.mail_address_for(member));
        (
            profile.and_then(|profile| profile.mail_address),
            current,
            board.map(|b| b.display_name()).unwrap_or_default(),
            board.map(|board| board.is_private()).unwrap_or(false),
            board.map(|board| board.mail_visibility).unwrap_or_default(),
            published,
        )
    };
    let mut address = use_signal(|| local_address.clone().unwrap_or_default());
    let mut error = use_signal(|| None::<String>);
    let mut tracked_profile = use_signal(move || profile_id.peek().clone());
    use_effect(move || {
        let next_profile = profile_id.read().clone();
        if *tracked_profile.peek() != next_profile {
            tracked_profile.set(next_profile.clone());
            let next_address = BOARDS
                .peek()
                .profiles
                .iter()
                .find(|profile| profile.id == next_profile)
                .and_then(|profile| profile.mail_address.clone())
                .unwrap_or_default();
            address.set(next_address);
            error.set(None);
        }
    });

    let save = {
        let profile_id = profile_id_val.clone();
        move |_| {
            let raw = address.read().clone();
            match mail::normalize_address(&raw) {
                Ok(value) => {
                    address.set(value.clone());
                    error.set(None);
                    BOARDS.with_mut(|boards| {
                        boards.set_profile_mail_address(&profile_id, Some(value.clone()));
                    });
                    persist_profiles();
                    if board_key.is_some() && visibility != MailVisibility::Hidden {
                        publish_mail_address(Some(value));
                    } else {
                        crate::components::app::toasts::show(t("Mail address saved."));
                    }
                }
                Err(message) => error.set(Some(message.to_string())),
            }
        }
    };

    let open = crate::util::mail::app_url();

    rsx! {
        section { class: "space-y-4",
            div { class: "rounded-xl border border-border bg-panel p-4 space-y-2",
                h3 { class: "text-sm font-semibold text-text", "Freenet Mail" }
                p { class: "text-xs text-text-muted",
                    {t("Freenet Mail is a separate app on Freenet. It has its own identity, recovery key and inbox. Fora stores only the address; messages stay in Mail.")}
                }
                a {
                    href: "{open}",
                    target: "_blank",
                    rel: "noopener noreferrer",
                    class: "inline-flex items-center gap-1 text-xs text-accent hover:underline",
                    {t("Open Freenet Mail →")}
                }
            }

            div { class: "rounded-xl border border-border bg-panel p-4 space-y-3",
                label {
                    r#for: "{id_prefix}-mail-address",
                    class: "block text-sm font-medium text-text",
                    {t("Address on this profile")}
                }
                p { class: "text-xs text-text-muted",
                    {t("Paste the address Mail shows in its share dialog: name@address, or the bare inbox address.")}
                }
                input {
                    id: "{id_prefix}-mail-address",
                    name: "mail-address",
                    class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text font-mono text-sm",
                    dir: "auto",
                    placeholder: t("name@address"),
                    value: "{address}",
                    oninput: move |event| address.set(event.value()),
                }
                if let Some(message) = error.read().as_ref() {
                    p { class: "text-xs text-red-400", "{message}" }
                }
                div { class: "flex flex-wrap items-center gap-2",
                    button {
                        r#type: "button",
                        class: "px-3 py-1.5 bg-accent hover:bg-accent-hover text-white text-xs rounded-lg transition-colors",
                        onclick: save,
                        {t("Save address")}
                    }
                    button {
                        r#type: "button",
                        class: "px-3 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs rounded-lg transition-colors",
                        onclick: move |_| {
                            let value = address.read().clone();
                            if !value.trim().is_empty() {
                                crate::util::copy_to_clipboard(&value);
                                crate::components::app::toasts::show(t("Mail address copied."));
                            }
                        },
                        {t("Copy address")}
                    }
                }
            }

            div { class: "rounded-xl border border-border bg-panel p-4 space-y-3",
                h3 { class: "text-sm font-semibold text-text", {t("Show on this forum")} }
                if let Some(board_key) = board_key {
                    p { class: "text-xs text-text-muted",
                        {tf("Forum: {name}", &[("name", &board_name)])}
                    }
                    div { class: "flex flex-wrap gap-2",
                        button {
                            r#type: "button",
                            class: if visibility == MailVisibility::Hidden {
                                "px-3 py-1.5 bg-accent text-white text-xs rounded-lg"
                            } else {
                                "px-3 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs rounded-lg"
                            },
                            onclick: {
                                let profile_id = profile_id_val.clone();
                                move |_| change_mail_visibility(
                                    profile_id.clone(),
                                    board_key,
                                    MailVisibility::Hidden,
                                    is_private,
                                    address.read().clone(),
                                )
                            },
                            {t("Hidden")}
                        }
                        button {
                            r#type: "button",
                            class: if visibility != MailVisibility::Hidden {
                                "px-3 py-1.5 bg-accent text-white text-xs rounded-lg"
                            } else {
                                "px-3 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs rounded-lg"
                            },
                            onclick: {
                                let profile_id = profile_id_val.clone();
                                let next = if is_private { MailVisibility::Board } else { MailVisibility::Public };
                                move |_| change_mail_visibility(
                                    profile_id.clone(),
                                    board_key,
                                    next,
                                    is_private,
                                    address.read().clone(),
                                )
                            },
                            {if is_private { t("Forum members") } else { t("Public") }}
                        }
                    }
                    p { class: "text-xs text-text-muted",
                        {if is_private {
                            t("Sealed with the forum key: only members of this forum can read it.")
                        } else {
                            t("Visible to anyone who can read this forum. Forum members only cannot be enforced on a public forum.")
                        }}
                    }
                    if let Some(published) = published {
                        p { class: "text-xs text-text",
                            {tf("Published on this forum: {published}", &[("published", &published)])}
                        }
                    }
                } else {
                    p { class: "text-xs text-text-muted",
                        {t("Open a forum to publish the address. It stays on this device until you choose a visibility.")}
                    }
                }
            }

            div { class: "rounded-xl border border-border bg-panel p-4 space-y-2",
                h3 { class: "text-sm font-semibold text-text", {t("What Fora keeps")} }
                p { class: "text-xs text-text-muted",
                    {t("Only the address and the visibility choice. Fora never asks for the Mail recovery key and does not read the inbox.")}
                }
            }
        }
    }
}
