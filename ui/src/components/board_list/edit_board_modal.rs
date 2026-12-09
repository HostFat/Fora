use super::board_features_field::{
    entry_policy_summary, BoardEntryPolicyField, BoardFeatureSwitchesField,
};
use super::board_name_field::BoardNameField;
use crate::components::app::{mark_needs_sync, BOARDS, EDIT_BOARD_MODAL};
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use crate::util::ecies::unseal_bytes_with_secrets;
use dioxus::logger::tracing::{error, info};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{LdRefreshCw, LdX};
use freenet_scaffold::ComposableState;
use fora_core::board_state::privacy::PrivacyMode;
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1Delta};
use fora_core::crypto::KeySetId;
use std::ops::Deref;

/// Per-forum Public Directory activity controls shared by owners and members:
/// - Enable/disable sharing on this forum (with override vs Identities default)
/// - Per-forum outgoing ping Proof-of-Work override
/// - Per-forum GhostKey ping override (only shown when the posting identity on
///   this forum has a linked GhostKey)
#[component]
fn BoardDirectoryActivityControls(
    board_vk: KeySetId,
    #[props(default = false)] is_modal: bool,
) -> Element {
    let id_prefix = if is_modal {
        "edit-board-modal"
    } else {
        "board-settings"
    };
    let share_dir_activity = crate::components::app::share_directory_activity_for_board(&board_vk);
    let has_dir_override =
        crate::components::app::share_directory_activity_override(&board_vk).is_some();
    let global_ping_pow = crate::components::app::DIRECTORY_FILTER_PREFS
        .read()
        .send_ping_pow_bits;
    let pow_override = crate::components::app::board_ping_pow_override(&board_vk);
    let pow_select_val = pow_override.map(|v| v.to_string()).unwrap_or_default();
    let gk_override = crate::components::app::board_ping_ghostkey_override(&board_vk);
    let gk_select_val = match gk_override {
        None => "default",
        Some(true) => "on",
        Some(false) => "off",
    };

    // Only expose per-forum GhostKey ping control if the posting identity here
    // actually has a linked GhostKey.
    let identity_gk_default: Option<(String, Option<u32>, bool)> = {
        let boards = BOARDS.read();
        boards.map.get(&board_vk).and_then(|bd| {
            let p = boards.profile_for_board(bd)?;
            if p.ghostkey_proof.is_some() && p.ghostkey_fingerprint.is_some() {
                Some((p.name.clone(), p.ghostkey_amount_usd, p.directory_ping_ghostkey))
            } else {
                None
            }
        })
    };

    rsx! {
        div { class: "space-y-3",
            div { class: "flex items-start justify-between gap-2",
                label {
                    r#for: "{id_prefix}-dir-share-activity",
                    class: "flex items-start gap-3 cursor-pointer flex-1",
                    input {
                        id: "{id_prefix}-dir-share-activity",
                        name: "board-dir-share-activity",
                        r#type: "checkbox",
                        class: "mt-0.5 w-4 h-4 rounded border-border accent-accent",
                        checked: share_dir_activity,
                        onchange: move |evt| {
                            crate::components::app::set_share_directory_activity_for_board(
                                board_vk,
                                evt.checked(),
                            );
                        },
                    }
                    div { class: "flex flex-col min-w-0",
                        div { class: "flex items-center gap-1.5 flex-wrap",
                            span { class: "text-xs sm:text-sm font-medium text-text",
                                {t("Share my activity on this forum with Public Directory")}
                            }
                            if has_dir_override {
                                span { class: "px-1.5 py-0.5 rounded-full bg-surface border border-border text-[10px] text-text-muted",
                                    {t("Custom")}
                                }
                            }
                        }
                        span { class: "text-xs text-text-muted",
                            {t("Overrides your global Identities default for this forum only. Sends at most one anonymous daily PoW ping when you post if this forum is listed.")}
                        }
                    }
                }
                if has_dir_override {
                    button {
                        r#type: "button",
                        class: "text-[11px] text-accent hover:underline flex-shrink-0 mt-0.5",
                        onclick: move |_| {
                            crate::components::app::clear_share_directory_activity_override(
                                board_vk,
                            );
                        },
                        {t("Use default")}
                    }
                }
            }

            if share_dir_activity {
                div { class: "pl-7 space-y-2.5",
                    div { class: "flex items-center justify-between gap-2 flex-wrap",
                        label {
                            r#for: "{id_prefix}-dir-ping-pow",
                            class: "text-xs text-text-muted",
                            {t("Outgoing ping Proof-of-Work")}
                        }
                        select {
                            id: "{id_prefix}-dir-ping-pow",
                            name: "board-dir-ping-pow",
                            class: "px-2.5 py-1 bg-surface border border-border rounded-lg text-xs text-text focus:outline-none focus:border-accent",
                            value: "{pow_select_val}",
                            onchange: move |evt| {
                                let v = evt.value();
                                let parsed = if v.is_empty() {
                                    None
                                } else {
                                    v.parse::<u8>().ok()
                                };
                                crate::components::app::set_board_ping_pow_override(
                                    board_vk,
                                    parsed,
                                );
                            },
                            option { value: "",
                                {tf("Use default ({bits} bits)", &[("bits", &global_ping_pow.to_string())])}
                            }
                            option { value: "16", {t("16 bits (default)")} }
                            option { value: "18", {t("18 bits (~0.1s)")} }
                            option { value: "20", {t("20 bits (~0.3s)")} }
                            option { value: "22", {t("22 bits (~1.5s)")} }
                        }
                    }

                    if let Some((_id_name, gk_usd, id_default_on)) = identity_gk_default {
                        div { class: "flex items-center justify-between gap-2 flex-wrap",
                            label {
                                r#for: "{id_prefix}-dir-ping-ghostkey",
                                class: "text-xs text-text-muted",
                                {if let Some(usd) = gk_usd {
                                    tf("GhostKey on pings here (🛡 ${usd})", &[("usd", &usd.to_string())])
                                } else {
                                    t("GhostKey on pings here")
                                }}
                            }
                            select {
                                id: "{id_prefix}-dir-ping-ghostkey",
                                name: "board-dir-ping-ghostkey",
                                class: "px-2.5 py-1 bg-surface border border-border rounded-lg text-xs text-text focus:outline-none focus:border-accent",
                                value: "{gk_select_val}",
                                onchange: move |evt| {
                                    let override_val = match evt.value().as_str() {
                                        "on" => Some(true),
                                        "off" => Some(false),
                                        _ => None,
                                    };
                                    crate::components::app::set_board_ping_ghostkey_override(
                                        board_vk,
                                        override_val,
                                    );
                                },
                                option { value: "default",
                                    {if id_default_on {
                                        t("Use identity default (On)")
                                    } else {
                                        t("Use identity default (Off)")
                                    }}
                                }
                                option { value: "on", {t("Attach on this forum")} }
                                option { value: "off", {t("Do not attach here")} }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Board settings view, reusable both as an inline page under `Manage` and
/// inside the sidebar `EditBoardModal`. Call sites MUST key this component on
/// `board_key_str` so switching forums resets every signal cleanly.
#[component]
pub fn BoardSettingsContent(
    board_vk: KeySetId,
    #[props(default = false)] is_modal: bool,
) -> Element {
    let editing_board = use_memo(move || BOARDS.read().map.get(&board_vk).cloned());

    let board_config = use_memo(move || {
        editing_board
            .read()
            .as_ref()
            .map(|board_data| board_data.board_state.configuration.configuration.clone())
    });

    let user_is_owner = use_memo(move || {
        editing_board.read().as_ref().is_some_and(|board_data| {
            board_data.is_active_owner() && !crate::components::app::view_as_member()
        })
    });

    let user_can_edit_news = use_memo(move || {
        editing_board.read().as_ref().is_some_and(|board_data| {
            board_data.can_edit_news() && !crate::components::app::view_as_member()
        })
    });

    let dir_params = crate::components::app::directory_contract::directory_params();
    let existing_listing = crate::components::app::directory_contract::listing_for_board(&board_vk);
    let existing_pow_bits = existing_listing.as_ref().map(|l| l.pow_bits(&dir_params));
    let existing_gk = existing_listing
        .as_ref()
        .and_then(|l| l.verified_ghostkey(&dir_params));
    let mut dir_desc = use_signal(|| {
        existing_listing
            .as_ref()
            .map(|l| l.description.clone())
            .unwrap_or_default()
    });
    let mut dir_tag = use_signal(|| {
        existing_listing
            .as_ref()
            .map(|l| l.tag.clone())
            .unwrap_or_default()
    });
    let mut dir_pow_bits = use_signal(|| {
        existing_pow_bits
            .map(|bits| {
                if bits >= 26 {
                    26
                } else if bits >= 24 {
                    24
                } else if bits >= 22 {
                    22
                } else if bits >= 20 {
                    20
                } else {
                    18
                }
            })
            .unwrap_or(18u32)
    });
    let mut dir_attach_gk = use_signal(|| existing_gk.is_some());
    let mut dir_replace_gk = use_signal(|| false);
    let mut dir_busy = use_signal(|| false);
    let mut dir_mining_hashes = use_signal(|| 0u64);
    let mut dir_status_msg = use_signal(|| None::<String>);
    let mut dir_loaded_prefill = use_signal(|| existing_listing.is_some());
    let mut deep_full_shards = use_signal(|| false);
    let mut arch_export_pass = use_signal(String::new);
    let mut arch_include_portable = use_signal(|| true);
    let mut arch_full_shards = use_signal(|| false);
    let mut arch_restore_raw = use_signal(|| None::<Vec<u8>>);
    let mut arch_restore_filename = use_signal(String::new);
    let mut arch_restore_pass = use_signal(String::new);
    let mut arch_restore_error = use_signal(|| None::<String>);
    let mut arch_restore_verified = use_signal(|| {
        None::<crate::util::forum_archive::SignedForumArchiveV1>
    });

    use_effect(move || {
        let is_pub = board_config
            .read()
            .as_ref()
            .is_some_and(|c| c.privacy_mode == PrivacyMode::Public);
        if is_pub {
            spawn(async {
                let _ = crate::components::app::directory_contract::load_directory(false).await;
            });
        }
    });

    use_effect(move || {
        let listing = crate::components::app::directory_contract::listing_for_board(&board_vk);
        if !*dir_loaded_prefill.peek() {
            if let Some(listing) = listing {
                let params = crate::components::app::directory_contract::directory_params();
                let bits = listing.pow_bits(&params);
                let has_gk = listing.verified_ghostkey(&params).is_some();
                let snapped = if bits >= 26 {
                    26
                } else if bits >= 24 {
                    24
                } else if bits >= 22 {
                    22
                } else if bits >= 20 {
                    20
                } else {
                    18
                };
                dir_desc.set(listing.description);
                dir_tag.set(listing.tag);
                dir_pow_bits.set(snapped);
                dir_attach_gk.set(has_gk);
                dir_loaded_prefill.set(true);
            }
        }
    });

    let Some(config) = board_config.clone().read().deref().clone() else {
        return rsx! {};
    };

    let wrapper_class = if is_modal {
        "p-6"
    } else {
        "w-full bg-panel border border-border/70 rounded-xl p-5 sm:p-6"
    };
    let id_prefix = if is_modal {
        "edit-board-modal"
    } else {
        "board-settings"
    };
    let contact_mail_id = if is_modal {
        "edit-board-modal-contact-mail"
    } else {
        "board-contact-mail"
    };

    let is_owner = *user_is_owner.read();
    let can_edit_news = *user_can_edit_news.read();
    let is_current_board = crate::components::app::CURRENT_BOARD.read().owner_key == Some(board_vk);
    let is_public_board = config.privacy_mode == PrivacyMode::Public;

    let (display_name, contact_mail_text, chat_url_opt, website_url_opt) = editing_board
        .read()
        .as_ref()
        .map(|board_data| {
            let name = unseal_bytes_with_secrets(&config.display.name, &board_data.secrets)
                .ok()
                .map(|bytes| String::from_utf8_lossy(&bytes).to_string())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| config.display.name.to_string_lossy());
            let mail = config
                .contact_mail
                .as_ref()
                .and_then(|c| {
                    unseal_bytes_with_secrets(c, &board_data.secrets)
                        .ok()
                        .map(|bytes| String::from_utf8_lossy(&bytes).to_string())
                })
                .unwrap_or_default();
            let chat = board_data.board_chat_url();
            let site = board_data.board_website_url();
            (name, mail, chat, site)
        })
        .unwrap_or_else(|| (t("Forum"), String::new(), None, None));

    rsx! {
        div { class: "{wrapper_class} space-y-3",
            h1 { class: "text-xl font-semibold text-text", {t("Forum Settings")} }

            if is_owner {
                // 1. General
                section { class: "rounded-xl border border-border/70 bg-bg/40 p-4",
                    h3 { class: "text-sm font-semibold text-text",
                        {t("General")}
                    }
                    div { class: "mt-3",
                        BoardNameField {
                            board_vk,
                            config: config.clone(),
                            is_owner: true,
                            is_modal,
                        }
                        super::board_links_field::ForumPublicKeyField {
                            board_vk,
                            is_modal,
                        }
                        super::board_links_field::BoardLinksField {
                            board_vk,
                            config: config.clone(),
                            is_owner: true,
                            is_modal,
                        }
                        super::contact_mail_field::ContactMailField {
                            board_vk,
                            config: config.clone(),
                            is_owner: true,
                            is_modal,
                        }
                        super::read_only_field::ReadOnlyField {
                            board_vk,
                            config: config.clone(),
                            is_owner: true,
                            is_modal,
                        }
                    }
                }

                // 1b. News Banner
                section { class: "rounded-xl border border-border/70 bg-bg/40 p-4",
                    h3 { class: "text-sm font-semibold text-text",
                        {t("News banner")}
                    }
                    div { class: "mt-3",
                        crate::components::board_news::BoardNewsField {
                            board_vk,
                            is_modal,
                        }
                    }
                }

                // 2. Entry & Anti-Spam
                section { class: "rounded-xl border border-border/70 bg-bg/40 p-4",
                    h3 { class: "text-sm font-semibold text-text",
                        {t("Entry & Anti-Spam")}
                    }
                    div { class: "mt-3",
                        BoardEntryPolicyField {
                            board_vk,
                            config: config.clone(),
                            is_owner: true,
                            is_modal,
                        }
                    }
                }

                // 3. Features & Images
                section { class: "rounded-xl border border-border/70 bg-bg/40 p-4",
                    h3 { class: "text-sm font-semibold text-text",
                        {t("Features & Images")}
                    }
                    div { class: "mt-3",
                        BoardFeatureSwitchesField {
                            board_vk,
                            config: config.clone(),
                            is_owner: true,
                            is_modal,
                        }
                        super::image_limits_field::ImageLimitsField {
                            board_vk,
                            config: config.clone(),
                            is_owner: true,
                            is_modal,
                        }
                    }
                }

                // 4. Public Directory (public forums only)
                if is_public_board {
                    section { class: "rounded-xl border border-border/70 bg-bg/40 p-4",
                        div { class: "flex items-center justify-between gap-2 flex-wrap",
                            h3 { class: "text-sm font-semibold text-text",
                                {t("Public Directory")}
                            }
                            div { class: "flex items-center gap-1.5 flex-wrap",
                                if let Some(bits) = existing_pow_bits {
                                    span {
                                        class: "px-2 py-0.5 rounded-full bg-surface border border-border text-text-muted text-[11px] font-medium flex-shrink-0",
                                        title: t("Verified listing Proof-of-Work"),
                                        "⚡ {bits}b"
                                    }
                                }
                                if let Some(gk) = existing_gk.as_ref() {
                                    span {
                                        class: "px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-[11px] font-medium flex-shrink-0",
                                        title: t("Verified GhostKey attestation"),
                                        "🛡 ${gk.amount_usd}"
                                    }
                                }
                                if existing_listing.is_some() {
                                    span { class: "px-2 py-0.5 rounded-full bg-accent/15 text-accent text-[11px] font-medium flex-shrink-0",
                                        {t("Listed")}
                                    }
                                } else {
                                    span { class: "px-2 py-0.5 rounded-full bg-surface border border-border text-text-muted text-[11px] font-medium flex-shrink-0",
                                        {t("Not listed")}
                                    }
                                }
                            }
                        }
                        div { class: "mt-3 space-y-3",
                            p { class: "text-xs text-text-muted",
                                {t("Opt-in to display this public forum's metadata in Explore. Publishing requires Proof-of-Work and optionally a GhostKey attestation so readers can filter out spam.")}
                            }
                            div { class: "space-y-2.5",
                                div {
                                    div { class: "flex items-center justify-between mb-1",
                                        label {
                                            r#for: "{id_prefix}-dir-description",
                                            class: "block text-xs font-medium text-text-muted",
                                            {t("Short description (optional)")}
                                        }
                                        span {
                                            class: if dir_desc.read().len() > fora_directory_core::MAX_DESCRIPTION_BYTES {
                                                "text-[11px] text-red-400"
                                            } else {
                                                "text-[11px] text-text-muted"
                                            },
                                            "{dir_desc.read().len()}/{fora_directory_core::MAX_DESCRIPTION_BYTES}"
                                        }
                                    }
                                    input {
                                        id: "{id_prefix}-dir-description",
                                        name: "board-dir-description",
                                        class: "w-full px-2.5 py-1.5 bg-surface border border-border rounded-lg text-sm text-text placeholder:text-text-muted",
                                        dir: "auto",
                                        value: "{dir_desc}",
                                        placeholder: t("Brief summary shown on Explore"),
                                        oninput: move |evt| dir_desc.set(evt.value()),
                                    }
                                }
                                div {
                                    div { class: "flex items-center justify-between mb-1",
                                        label {
                                            r#for: "{id_prefix}-dir-tag",
                                            class: "block text-xs font-medium text-text-muted",
                                            {t("Language or topic tag (optional)")}
                                        }
                                        span {
                                            class: if dir_tag.read().len() > fora_directory_core::MAX_TAG_BYTES {
                                                "text-[11px] text-red-400"
                                            } else {
                                                "text-[11px] text-text-muted"
                                            },
                                            "{dir_tag.read().len()}/{fora_directory_core::MAX_TAG_BYTES}"
                                        }
                                    }
                                    input {
                                        id: "{id_prefix}-dir-tag",
                                        name: "board-dir-tag",
                                        class: "w-full px-2.5 py-1.5 bg-surface border border-border rounded-lg text-sm text-text placeholder:text-text-muted",
                                        value: "{dir_tag}",
                                        placeholder: t("e.g. en, it, tech, privacy"),
                                        oninput: move |evt| dir_tag.set(evt.value()),
                                    }
                                }

                                // Anti-spam Proof-of-Work difficulty + optional GhostKey
                                div { class: "rounded-lg border border-border/60 bg-surface/40 p-3 space-y-2.5",
                                    div { class: "flex items-center justify-between gap-2 flex-wrap",
                                        label {
                                            r#for: "{id_prefix}-dir-pow-bits",
                                            class: "text-xs font-medium text-text",
                                            {t("Proof-of-Work difficulty")}
                                        }
                                        select {
                                            id: "{id_prefix}-dir-pow-bits",
                                            name: "board-dir-pow-bits",
                                            class: "px-2.5 py-1 bg-surface border border-border rounded-lg text-xs text-text focus:outline-none focus:border-accent",
                                            disabled: *dir_busy.read(),
                                            value: "{dir_pow_bits}",
                                            onchange: move |evt| {
                                                if let Ok(v) = evt.value().parse::<u32>() {
                                                    dir_pow_bits.set(v);
                                                }
                                            },
                                            option { value: "18", {t("18 bits — standard (~0.1s)")} }
                                            option { value: "20", {t("20 bits — medium (~0.3s)")} }
                                            option { value: "22", {t("22 bits — high (~1.5s)")} }
                                            option { value: "24", {t("24 bits — very high (~6s)")} }
                                            option { value: "26", {t("26 bits — extreme (~25s)")} }
                                        }
                                    }
                                    p { class: "text-[11px] text-text-muted",
                                        {t("Higher Proof-of-Work helps your forum pass strict anti-spam filters in Explore even without a GhostKey.")}
                                    }

                                    div { class: "pt-2 border-t border-border/40 space-y-1.5",
                                        label {
                                            r#for: "{id_prefix}-dir-attach-ghostkey",
                                            class: "flex items-start gap-2.5 cursor-pointer",
                                            input {
                                                id: "{id_prefix}-dir-attach-ghostkey",
                                                name: "board-dir-attach-ghostkey",
                                                r#type: "checkbox",
                                                class: "mt-0.5 w-4 h-4 rounded border-border accent-accent",
                                                disabled: *dir_busy.read(),
                                                checked: *dir_attach_gk.read(),
                                                onchange: move |evt| {
                                                    let checked = evt.checked();
                                                    dir_attach_gk.set(checked);
                                                    if !checked {
                                                        dir_replace_gk.set(false);
                                                    }
                                                },
                                            }
                                            div { class: "flex flex-col min-w-0",
                                                span { class: "text-xs font-medium text-text",
                                                    {t("Attach GhostKey attestation (optional)")}
                                                }
                                                span { class: "text-[11px] text-text-muted",
                                                    {t("Adds a verifiable GhostKey badge and value to this listing. Anyone can still list with Proof-of-Work alone.")}
                                                }
                                            }
                                        }
                                        if *dir_attach_gk.read() && existing_gk.is_some() {
                                            label {
                                                r#for: "{id_prefix}-dir-replace-ghostkey",
                                                class: "flex items-center gap-2 pl-6 cursor-pointer",
                                                input {
                                                    id: "{id_prefix}-dir-replace-ghostkey",
                                                    name: "board-dir-replace-ghostkey",
                                                    r#type: "checkbox",
                                                    class: "w-3.5 h-3.5 rounded border-border accent-accent",
                                                    disabled: *dir_busy.read(),
                                                    checked: *dir_replace_gk.read(),
                                                    onchange: move |evt| dir_replace_gk.set(evt.checked()),
                                                }
                                                span { class: "text-[11px] text-text-muted",
                                                    {t("Choose a different GhostKey on publish")}
                                                }
                                            }
                                        }
                                    }
                                }

                                if *dir_busy.read() {
                                    div { class: "flex items-center gap-2 px-3 py-2 rounded-lg bg-accent/10 border border-accent/25 text-xs text-accent",
                                        span { class: "inline-block w-3.5 h-3.5 border-2 border-accent border-t-transparent rounded-full animate-spin flex-shrink-0" }
                                        span { class: "min-w-0 break-words",
                                            if let Some(msg) = dir_status_msg.read().as_ref() {
                                                "{msg}"
                                            } else {
                                                {tf(
                                                    "Mining {bits}-bit Proof-of-Work… ({hashes} hashes)",
                                                    &[
                                                        ("bits", &dir_pow_bits.read().to_string()),
                                                        ("hashes", &dir_mining_hashes.read().to_string()),
                                                    ],
                                                )}
                                            }
                                        }
                                    }
                                }

                                if editing_board
                                    .read()
                                    .as_ref()
                                    .is_none_or(|b| b.founding_owner_key().is_none())
                                {
                                    p { class: "text-[11px] text-amber-400",
                                        {t("Public Directory listings must be signed with the forum's founding owner key. This device does not hold the founding key after ownership transfer.")}
                                    }
                                }

                                div { class: "flex items-center gap-2 flex-wrap pt-1",
                                    button {
                                        r#type: "button",
                                        disabled: *dir_busy.read()
                                            || editing_board
                                                .read()
                                                .as_ref()
                                                .is_none_or(|b| b.founding_owner_key().is_none()),
                                        class: "px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-50 text-white text-xs font-medium transition-colors",
                                        onclick: move |_| {
                                            let desc = dir_desc.read().trim().to_string();
                                            let tag = dir_tag.read().trim().to_string();
                                            if desc.len() > fora_directory_core::MAX_DESCRIPTION_BYTES {
                                                crate::components::app::toasts::show_error(tf(
                                                    "Description must be at most {max} bytes.",
                                                    &[("max", &fora_directory_core::MAX_DESCRIPTION_BYTES.to_string())],
                                                ));
                                                return;
                                            }
                                            if tag.len() > fora_directory_core::MAX_TAG_BYTES {
                                                crate::components::app::toasts::show_error(tf(
                                                    "Tag must be at most {max} bytes.",
                                                    &[("max", &fora_directory_core::MAX_TAG_BYTES.to_string())],
                                                ));
                                                return;
                                            }
                                            let board_info = BOARDS.peek().map.get(&board_vk).and_then(|b| {
                                                let founding_sk = b.founding_owner_key()?.clone();
                                                let name = b
                                                    .board_state
                                                    .configuration
                                                    .configuration
                                                    .display
                                                    .name
                                                    .as_public_bytes()
                                                    .and_then(|raw| String::from_utf8(raw.to_vec()).ok())
                                                    .unwrap_or_else(|| t("Public Forum"));
                                                Some((founding_sk, name))
                                            });
                                            let Some((owner_sk, board_name)) = board_info else {
                                                crate::components::app::toasts::show_error(t(
                                                    "Only the forum's founding owner key can publish to the Public Directory.",
                                                ));
                                                return;
                                            };
                                            let chosen_pow = *dir_pow_bits.read();
                                            let want_gk = *dir_attach_gk.read();
                                            let force_new_gk = *dir_replace_gk.read();
                                            let reusable_gk = crate::components::app::directory_contract::listing_for_board_peek(&board_vk)
                                                .and_then(|l| {
                                                    let params = crate::components::app::directory_contract::directory_params();
                                                    if l.verified_ghostkey(&params).is_some() {
                                                        l.ghostkey_proof
                                                    } else {
                                                        None
                                                    }
                                                });
                                            dir_busy.set(true);
                                            dir_mining_hashes.set(0);
                                            dir_status_msg.set(None);
                                            crate::util::safe_spawn_local(async move {
                                                let gk_proof = if want_gk {
                                                    if !force_new_gk && reusable_gk.is_some() {
                                                        reusable_gk
                                                    } else {
                                                        crate::util::with_runtime(|| {
                                                            if let Ok(mut w) = dir_status_msg.try_write() {
                                                                *w = Some(t("Waiting for GhostKey selection…"));
                                                            }
                                                        });
                                                        let params = crate::components::app::directory_contract::directory_params();
                                                        let owner_bytes = board_vk.to_bytes();
                                                        match crate::components::app::ghostkey::sign_directory_listing_ghostkey_with_picker(
                                                            &params.namespace,
                                                            &owner_bytes,
                                                        )
                                                        .await
                                                        {
                                                            Ok((proof, _verified)) => Some(proof),
                                                            Err(err) => {
                                                                crate::components::app::toasts::show_error(tf(
                                                                    "GhostKey signing failed: {error}",
                                                                    &[("error", &err)],
                                                                ));
                                                                crate::util::with_runtime(|| {
                                                                    if let Ok(mut w) = dir_status_msg.try_write() {
                                                                        *w = None;
                                                                    }
                                                                    if let Ok(mut w) = dir_busy.try_write() {
                                                                        *w = false;
                                                                    }
                                                                });
                                                                return;
                                                            }
                                                        }
                                                    }
                                                } else {
                                                    None
                                                };

                                                crate::util::with_runtime(|| {
                                                    if let Ok(mut w) = dir_status_msg.try_write() {
                                                        *w = None;
                                                    }
                                                });
                                                crate::util::sleep(std::time::Duration::from_millis(20)).await;
                                                match crate::components::app::directory_contract::publish_board_listing_with_options(
                                                    owner_sk,
                                                    board_name,
                                                    desc,
                                                    tag,
                                                    chosen_pow,
                                                    gk_proof,
                                                    move |hashes| {
                                                        crate::util::with_runtime(|| {
                                                            if let Ok(mut w) = dir_mining_hashes.try_write() {
                                                                *w = hashes;
                                                            }
                                                        });
                                                    },
                                                )
                                                .await
                                                {
                                                    Ok(achieved_bits) => {
                                                        crate::util::with_runtime(|| {
                                                            if let Ok(mut w) = dir_replace_gk.try_write() {
                                                                *w = false;
                                                            }
                                                        });
                                                        crate::components::app::toasts::show(tf(
                                                            "Public Directory listing published ({bits}-bit PoW).",
                                                            &[("bits", &achieved_bits.to_string())],
                                                        ));
                                                    }
                                                    Err(err) => {
                                                        crate::components::app::toasts::show_error(tf(
                                                            "Could not publish listing: {error}",
                                                            &[("error", &err.to_string())],
                                                        ));
                                                    }
                                                }
                                                crate::util::with_runtime(|| {
                                                    if let Ok(mut w) = dir_status_msg.try_write() {
                                                        *w = None;
                                                    }
                                                    if let Ok(mut w) = dir_busy.try_write() {
                                                        *w = false;
                                                    }
                                                });
                                            });
                                        },
                                        {if *dir_busy.read() {
                                            t("Publishing (PoW)…")
                                        } else if existing_listing.is_some() {
                                            t("Update Listing")
                                        } else {
                                            t("Publish to Directory")
                                        }}
                                    }
                                    if existing_listing.is_some() {
                                        button {
                                            r#type: "button",
                                            disabled: *dir_busy.read()
                                                || editing_board
                                                    .read()
                                                    .as_ref()
                                                    .is_none_or(|b| b.founding_owner_key().is_none()),
                                            class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-red-500/10 border border-border text-icon-danger text-xs font-medium transition-colors disabled:opacity-50",
                                            onclick: move |_| {
                                                crate::components::confirm_modal::ask_confirm(
                                                    t("Remove from Public Directory?"),
                                                    t("This forum will no longer appear in Explore Public Forums. You can re-list it anytime."),
                                                    t("Remove"),
                                                    move || {
                                                        let owner_sk = BOARDS
                                                            .peek()
                                                            .map
                                                            .get(&board_vk)
                                                            .and_then(|b| b.founding_owner_key().cloned());
                                                        let Some(owner_sk) = owner_sk else {
                                                            crate::components::app::toasts::show_error(t(
                                                                "Only the forum's founding owner key can remove a Public Directory listing.",
                                                            ));
                                                            return;
                                                        };
                                                        if let Ok(mut w) = dir_busy.try_write() {
                                                            *w = true;
                                                        }
                                                        crate::util::safe_spawn_local(async move {
                                                            match crate::components::app::directory_contract::delist_board(owner_sk).await {
                                                                Ok(()) => {
                                                                    crate::components::app::toasts::show(t(
                                                                        "Forum removed from Public Directory.",
                                                                    ));
                                                                }
                                                                Err(err) => {
                                                                    crate::components::app::toasts::show_error(tf(
                                                                        "Could not remove listing: {error}",
                                                                        &[("error", &err.to_string())],
                                                                    ));
                                                                }
                                                            }
                                                            crate::util::with_runtime(|| {
                                                                if let Ok(mut w) = dir_busy.try_write() {
                                                                    *w = false;
                                                                }
                                                            });
                                                        });
                                                    },
                                                );
                                            },
                                            {t("Remove from Directory")}
                                        }
                                    }
                                }
                            }

                            div { class: "pt-3 border-t border-border/50",
                                BoardDirectoryActivityControls { board_vk, is_modal }
                            }
                        }
                    }
                }
            } else {
                if can_edit_news {
                    section { class: "rounded-xl border border-border/70 bg-bg/40 p-4",
                        h3 { class: "text-sm font-semibold text-text",
                            {t("News banner")}
                        }
                        div { class: "mt-3",
                            crate::components::board_news::BoardNewsField {
                                board_vk,
                                is_modal,
                            }
                        }
                    }
                }
                // Non-owner General read-only summary (Forum, Public Key, Privacy, Entry policy, Links, Contact mail)
                section { class: "rounded-xl border border-border/70 bg-bg/40 p-4 space-y-2.5 text-xs sm:text-sm",
                    h3 { class: "text-sm font-semibold text-text",
                        {t("General")}
                    }
                    div { class: "flex items-center justify-between gap-2",
                        span { class: "text-text-muted", {t("Forum")} }
                        span { class: "font-medium text-text truncate", dir: "auto", "{display_name}" }
                    }
                    div { class: "flex items-center justify-between gap-2",
                        span { class: "text-text-muted", {t("Privacy")} }
                        span { class: "text-text",
                            {if is_public_board {
                                if config.read_only { t("Public · Read-only demo") } else { t("Public") }
                            } else if config.read_only {
                                t("Private (encrypted) · Read-only demo")
                            } else {
                                t("Private (encrypted)")
                            }}
                        }
                    }
                    div { class: "flex items-start justify-between gap-2",
                        span { class: "text-text-muted flex-shrink-0", {t("Entry policy")} }
                        span { class: "text-text text-right", "{entry_policy_summary(&config)}" }
                    }
                    if let Some(ref chat_stored) = chat_url_opt {
                        if let Some(chat_href) = crate::util::links::resolve_board_link_href(chat_stored) {
                            div { class: "flex items-center justify-between gap-2",
                                span { class: "text-text-muted flex-shrink-0", {t("Official Chat")} }
                                a {
                                    href: "{chat_href}",
                                    target: "_blank",
                                    rel: "noopener noreferrer",
                                    class: "text-accent hover:underline truncate font-mono text-xs",
                                    title: "{chat_stored}",
                                    "{chat_stored}"
                                }
                            }
                        }
                    }
                    if let Some(ref site_stored) = website_url_opt {
                        if let Some(site_href) = crate::util::links::resolve_board_link_href(site_stored) {
                            div { class: "flex items-center justify-between gap-2",
                                span { class: "text-text-muted flex-shrink-0", {t("Official Website")} }
                                a {
                                    href: "{site_href}",
                                    target: "_blank",
                                    rel: "noopener noreferrer",
                                    class: "text-accent hover:underline truncate text-xs sm:text-sm",
                                    title: "{site_stored}",
                                    "{crate::util::links::format_website_label(site_stored)}"
                                }
                            }
                        }
                    }
                    div { class: "pt-2 border-t border-border/50",
                        super::board_links_field::ForumPublicKeyField {
                            board_vk,
                            is_modal,
                        }
                    }
                    div { class: "pt-2 border-t border-border/50 space-y-1",
                        label {
                            class: "block text-xs font-medium text-text-muted",
                            r#for: "{contact_mail_id}",
                            {t("Freenet Mail contact")}
                        }
                        input {
                            id: "{contact_mail_id}",
                            name: "board-contact-mail",
                            class: "w-full px-2.5 py-1.5 bg-surface border border-border rounded-lg text-text font-mono text-xs disabled:opacity-75",
                            dir: "auto",
                            placeholder: t("Not set by owner"),
                            value: "{contact_mail_text}",
                            readonly: true,
                            disabled: true,
                        }
                    }
                }

                if is_public_board {
                    crate::components::board_list::board_features_field::PublicForumLinkCard {
                        board_vk,
                        open_join_enabled: config.open_join_enabled,
                        is_modal,
                    }
                    div { class: "rounded-xl border border-border/70 bg-bg/40 p-4",
                        BoardDirectoryActivityControls { board_vk, is_modal }
                    }
                }
            }

            // 4b. Independent Forum Site (1-click Freenet web-container mirror — top-level, not in Danger Zone)
            {
                let board_id_b58 = bs58::encode(board_vk.as_bytes()).into_string();
                let scope = crate::util::site_mirror::MirrorScope::Forum {
                    owner_vk_b58: board_id_b58.clone(),
                };
                let (saved_up, saved_imm) = crate::components::app::published_sites_for_scope(&scope);
                let has_any_site = saved_up.is_some() || saved_imm.is_some();
                let forum_title_for_site = display_name.clone();
                let board_id_for_btn = board_id_b58.clone();
                rsx! {
                    div { class: "rounded-xl border border-border/70 bg-bg/40 p-4 space-y-2.5",
                        div { class: "flex items-center justify-between gap-2 flex-wrap",
                            span { class: "text-sm font-semibold text-text",
                                {t("Independent forum site (Freenet mirror)")}
                            }
                            span { class: "text-[11px] text-accent",
                                {t("1-click · No CLI")}
                            }
                        }
                        p { class: "text-xs text-text-muted leading-relaxed",
                            {t("Publish a standalone Freenet URL that opens directly on this forum and is controlled only by your key (or frozen immutable forever), completely independent of the official Fora URL.")}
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
                            class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border text-text rounded-lg transition-colors text-xs font-medium inline-flex items-center gap-1.5",
                            onclick: move |_| {
                                if is_modal {
                                    EDIT_BOARD_MODAL.write().board = None;
                                }
                                *crate::components::app::INDEPENDENT_SITE_MODAL.write() = Some(
                                    crate::components::app::IndependentSiteModalContext {
                                        scope: crate::util::site_mirror::MirrorScope::Forum {
                                            owner_vk_b58: board_id_for_btn.clone(),
                                        },
                                        initial_title: forum_title_for_site.clone(),
                                    },
                                );
                            },
                            {if has_any_site {
                                t("Manage / update independent site…")
                            } else {
                                t("Publish independent forum site…")
                            }}
                        }
                    }
                }
            }

            // 4c. Community Fork (public forums only — accessible to members & owners)
            if config.privacy_mode == fora_core::board_state::privacy::PrivacyMode::Public {
                div { class: "rounded-xl border border-border/70 bg-bg/40 p-4 space-y-2.5",
                    div { class: "flex items-center justify-between gap-2 flex-wrap",
                        span { class: "text-sm font-semibold text-text",
                            {t("Community Fork")}
                        }
                        span { class: "text-[11px] text-accent",
                            {t("1-click · Censorship-resistant")}
                        }
                    }
                    p { class: "text-xs text-text-muted leading-relaxed",
                        {t("Create an independent copy of this public forum with a frozen pre-fork archive of its topics and members. The original forum is never modified, and existing members can reclaim their identity and pre-fork posts in 1 click.")}
                    }
                    button {
                        r#type: "button",
                        class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border text-text rounded-lg transition-colors text-xs font-medium inline-flex items-center gap-1.5",
                        onclick: move |_| {
                            if is_modal {
                                EDIT_BOARD_MODAL.write().board = None;
                            }
                            crate::components::app::fork_contract::open_fork_modal(board_vk);
                        },
                        {t("Fork this forum…")}
                    }
                }
            }

            if is_owner {
                crate::components::ephemeral_topic_view::EphemeralPolicySettingsPanel {
                    board_vk,
                }
                crate::components::canary_panel::OwnerCanarySettingsPanel {
                    board_vk,
                }
            } else if let Some(bd_view) = BOARDS.read().map.get(&board_vk).cloned() {
                div { class: "rounded-xl border border-border/70 bg-bg/40 p-3 flex items-center justify-between gap-2 flex-wrap",
                    crate::components::canary_panel::PassiveOwnerActivityBadge {
                        board_data: bd_view,
                    }
                }
            }

            // Device-local media preferences (accessible to every user including spectators)
            {
                let imgs_auto_enabled =
                    crate::components::app::auto_load_images_enabled_for_board(board_vk);
                let nsfw_auto_enabled =
                    crate::components::app::auto_load_nsfw_enabled_for_board(board_vk);
                let video_auto_mb =
                    crate::components::app::auto_load_video_max_mb_for_board(board_vk);
                rsx! {
                    div { class: "rounded-xl border border-border/70 bg-bg/40 p-4 space-y-3",
                        div { class: "flex items-center justify-between gap-2 flex-wrap",
                            span { class: "text-sm font-semibold text-text",
                                {t("Media & Images (this device)")}
                            }
                            span { class: "text-[11px] text-text-muted",
                                {t("Local preference")}
                            }
                        }
                        label { class: "flex items-start gap-2.5 cursor-pointer select-none",
                            input {
                                r#type: "checkbox",
                                class: "mt-0.5 rounded border-border accent-accent",
                                checked: imgs_auto_enabled,
                                onchange: move |evt| {
                                    crate::components::app::set_auto_load_images_for_board(
                                        board_vk,
                                        evt.checked(),
                                    );
                                },
                            }
                            div { class: "space-y-0.5 min-w-0",
                                span { class: "block text-xs font-medium text-text",
                                    {t("Auto-load images in this forum")}
                                }
                                span { class: "block text-[11px] text-text-muted leading-relaxed",
                                    {t("Off by default. Automatically loads non-NSFW images across every topic in this forum without clicking.")}
                                }
                            }
                        }
                        label { class: "flex items-start gap-2.5 cursor-pointer select-none",
                            input {
                                r#type: "checkbox",
                                class: "mt-0.5 rounded border-border accent-accent",
                                checked: nsfw_auto_enabled,
                                onchange: move |evt| {
                                    crate::components::app::set_auto_load_nsfw_for_board(
                                        board_vk,
                                        evt.checked(),
                                    );
                                },
                            }
                            div { class: "space-y-0.5 min-w-0",
                                span { class: "block text-xs font-medium text-text",
                                    {t("Auto-load NSFW images in this forum")}
                                }
                                span { class: "block text-[11px] text-text-muted leading-relaxed",
                                    {t("Off by default. When enabled, NSFW images in this forum also load automatically whenever image auto-load is active (for this forum, a topic, or globally). Retired or blocked images never auto-load.")}
                                }
                            }
                        }
                        div { class: "pt-1 border-t border-border/50 space-y-1.5",
                            label {
                                r#for: "forum-video-autoload-select",
                                class: "block text-xs font-medium text-text",
                                {t("Auto-load videos in this forum (WebM / MP4)")}
                            }
                            select {
                                id: "forum-video-autoload-select",
                                class: "w-full sm:w-auto px-2.5 py-1.5 rounded-lg bg-surface border border-border text-xs text-text focus:outline-none focus:border-accent",
                                value: "{video_auto_mb}",
                                onchange: move |evt| {
                                    let parsed = evt.value().parse::<u16>().unwrap_or(0);
                                    crate::components::app::set_auto_load_video_max_mb_for_board(
                                        board_vk,
                                        parsed,
                                    );
                                },
                                option { value: "0", {t("Off (click to load)")} }
                                option { value: "2", {t("Up to 2 MiB")} }
                                option { value: "5", {t("Up to 5 MiB")} }
                                option { value: "10", {t("Up to 10 MiB")} }
                                option { value: "20", {t("All videos (up to 20 MiB)")} }
                            }
                            p { class: "text-[11px] text-text-muted leading-relaxed",
                                {t("Videos always stay click-to-load by default. Choose a size threshold here to auto-load smaller inline videos in this forum (NSFW videos only auto-load if NSFW auto-load above is also enabled).")}
                            }
                        }
                    }
                }
            }

            crate::components::time_machine_panel::TimeMachineSettingsPanel {
                board_vk,
            }

            // 5. Danger Zone & Technical details (collapsed by default)
            details { class: "rounded-xl border border-border/70 bg-bg/40 p-4",
                summary { class: "text-sm font-semibold text-text-muted cursor-pointer hover:text-text select-none",
                    {t("Danger Zone & Technical")}
                }
                div { class: "mt-3 space-y-4",
                    if is_owner && is_current_board {
                        details { class: "rounded-lg border border-border/60 bg-panel/60 p-3",
                            summary { class: "text-xs font-medium text-text cursor-pointer select-none",
                                {t("Transfer ownership")}
                            }
                            div { class: "mt-3",
                                crate::components::admin_view::OwnershipView {}
                            }
                        }
                    }

                    if let Some(board_data) = editing_board.read().as_ref() {
                        if is_owner {
                            div {
                                if let Some(ref owner_sk) = board_data.owner_sk {
                                    div { class: "flex items-center justify-between gap-2 flex-wrap",
                                        span { class: "text-[11px] text-text-muted",
                                            {if board_data.owner_hd_index.is_some() && !board_data.standalone {
                                                t("Owner key is backed up by your 24-word HD Master Seed.")
                                            } else {
                                                t("Owner key is Standalone (not linked to your Master Seed).")
                                            }}
                                        }
                                        button {
                                            r#type: "button",
                                            class: "px-2.5 py-1 rounded-md bg-surface hover:bg-surface-hover border border-border text-xs text-text",
                                            onclick: {
                                                let label = display_name.clone();
                                                let seed = owner_sk.to_bytes();
                                                move |_| {
                                                    crate::components::backup_nudge::show_standalone_phrase(
                                                        label.clone(),
                                                        seed,
                                                    );
                                                }
                                            },
                                            {t("24-word owner key")}
                                        }
                                    }
                                }
                            }
                        }
                        div {
                            label {
                                r#for: "{id_prefix}-contract-id",
                                class: "block text-xs font-medium text-text-muted mb-1",
                                {t("Contract ID")}
                            }
                            input {
                                id: "{id_prefix}-contract-id",
                                name: "board-contract-id",
                                r#type: "text",
                                readonly: true,
                                class: "w-full px-3 py-1.5 bg-surface border border-border rounded-lg text-text-muted text-xs font-mono cursor-text select-all",
                                value: "{board_data.contract_key.id()}"
                            }
                        }
                        if board_data.board_state.configuration.configuration.privacy_mode == PrivacyMode::Public {
                            {
                                let preview_link = crate::util::freenet_open_url(&format!(
                                    "/view/{}",
                                    bs58::encode(board_data.owner_vk.as_bytes()).into_string()
                                ));
                                rsx! {
                                    div {
                                        label {
                                            r#for: "{id_prefix}-public-preview-link",
                                            class: "block text-xs font-medium text-text-muted mb-1",
                                            {t("Public preview link (read-only)")}
                                        }
                                        div { class: "flex gap-2",
                                            input {
                                                id: "{id_prefix}-public-preview-link",
                                                name: "board-public-preview-link",
                                                r#type: "text",
                                                readonly: true,
                                                class: "flex-1 min-w-0 px-3 py-1.5 bg-surface border border-border rounded-lg text-text-muted text-xs font-mono cursor-text select-all",
                                                value: "{preview_link}"
                                            }
                                            button {
                                                r#type: "button",
                                                class: "px-3 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs rounded-lg border border-border transition-colors flex-shrink-0",
                                                onclick: move |_| {
                                                    crate::util::copy_to_clipboard(&preview_link);
                                                    crate::components::app::toasts::show(t("Public preview link copied."));
                                                },
                                                {t("Copy")}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        {
                            let is_private = board_data.board_state.configuration.configuration.privacy_mode == PrivacyMode::Private;
                            let secret_version = board_data.board_state.secrets.current_version;

                            if is_private {
                                Some(rsx! {
                                    div {
                                        label {
                                            r#for: "{id_prefix}-secret-version",
                                            class: "block text-xs font-medium text-text-muted mb-1",
                                            {t("Secret Version")}
                                        }
                                        div { class: "flex items-center gap-2",
                                            input {
                                                id: "{id_prefix}-secret-version",
                                                name: "board-secret-version",
                                                r#type: "text",
                                                readonly: true,
                                                class: "flex-1 min-w-0 px-3 py-1.5 bg-surface border border-border rounded-lg text-text-muted text-xs font-mono cursor-text select-all",
                                                value: "{secret_version}"
                                            }
                                            if is_owner {
                                                button {
                                                    r#type: "button",
                                                    class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border rounded-lg text-text-muted hover:text-text text-xs transition-colors flex items-center gap-1.5 flex-shrink-0",
                                                    title: t("Rotate forum secret - generates a new encryption key for future messages"),
                                                    onclick: move |_| {
                                                        crate::components::confirm_modal::ask_confirm(
                                                            t("Rotate forum encryption key?"),
                                                            t("Generate a new encryption key for future messages in this forum? Older messages remain readable with previous keys, and the new key will sync to forum members."),
                                                            t("Rotate key"),
                                                            move || {
                                                                info!("Rotating secret for board");
                                                                BOARDS.with_mut(|boards| {
                                                                    if let Some(board_data) = boards.map.get_mut(&board_vk) {
                                                                        match board_data.rotate_secret() {
                                                                            Ok(secrets_delta) => {
                                                                                info!("Secret rotated successfully");
                                                                                let current_state = board_data.board_state.clone();
                                                                                let delta = ChatBoardStateV1Delta {
                                                                                    secrets: Some(secrets_delta),
                                                                                    ..Default::default()
                                                                                };
                                                                                if let Err(e) = board_data.board_state.apply_delta(
                                                                                    &current_state,
                                                                                    &ChatBoardParametersV1 { owner: board_vk },
                                                                                    &Some(delta),
                                                                                ) {
                                                                                    error!("Failed to apply rotation delta: {}", e);
                                                                                    crate::components::app::toasts::show_error(tf(
                                                                                        "Could not rotate the secret: {error}",
                                                                                        &[("error", &e.to_string())],
                                                                                    ));
                                                                                } else {
                                                                                    board_data.generate_missing_pq_secrets();
                                                                                    mark_needs_sync(board_vk);
                                                                                    crate::components::app::toasts::show(t(
                                                                                        "Secret rotated. Syncing with the network…",
                                                                                    ));
                                                                                }
                                                                            }
                                                                            Err(e) => {
                                                                                error!("Failed to rotate secret: {}", e);
                                                                                crate::components::app::toasts::show_error(tf(
                                                                                    "Could not rotate the secret: {error}",
                                                                                    &[("error", &e.to_string())],
                                                                                ));
                                                                            }
                                                                        }
                                                                    }
                                                                });
                                                            },
                                                        );
                                                    },
                                                    Ld { icon: LdRefreshCw, size: 13, class: "text-accent" }
                                                    span { {t("Rotate")} }
                                                }
                                            }
                                        }
                                    }
                                })
                            } else {
                                None
                            }
                        }
                    }

                    // Contract migration & active Deep Recovery (carries forward all sections,
                    // topics, feeds, and shards across every legacy generation in legacy_contracts.toml)
                    {
                        let legacy_gens =
                            crate::components::app::contract_migration::total_legacy_forum_generations();
                        let mig_state =
                            crate::components::app::contract_migration::DEEP_MIGRATION_STATE
                                .read()
                                .clone();
                        let is_running_here = mig_state.is_running_for(board_vk);
                        let is_any_running = mig_state.is_any_running();
                        let show_report = mig_state.owner == Some(board_vk)
                            && mig_state.phase
                                != crate::components::app::contract_migration::DeepMigrationPhase::Idle;
                        let full_shards_val = *deep_full_shards.read();
                        rsx! {
                            div { class: "pt-3 border-t border-border/60 space-y-2.5",
                                div { class: "flex items-center justify-between gap-2 flex-wrap",
                                    span { class: "text-xs font-medium text-text",
                                        {t("Contract Migration & Recovery")}
                                    }
                                    span { class: "text-[11px] text-text-muted",
                                        {tf("{count} historical generation(s)", &[("count", &legacy_gens.to_string())])}
                                    }
                                }
                                p { class: "text-[11px] text-text-muted leading-relaxed",
                                    {t("Actively checks and carries forward this forum's board, sections, topics, feeds, and shards across all historical contract versions before older contracts expire on Freenet.")}
                                }
                                label { class: "flex items-start gap-2 text-xs text-text-muted cursor-pointer select-none",
                                    input {
                                        r#type: "checkbox",
                                        class: "mt-0.5 rounded border-border",
                                        checked: full_shards_val,
                                        disabled: is_any_running,
                                        onchange: move |evt| {
                                            deep_full_shards.set(evt.checked());
                                        }
                                    }
                                    span {
                                        {t("Deep scan all 64 storage shards (members, profiles, secrets) — slower, finds uncached legacy members")}
                                    }
                                }
                                div { class: "flex items-center gap-2 flex-wrap",
                                    if is_running_here {
                                        button {
                                            r#type: "button",
                                            class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border rounded-lg text-xs font-medium text-text transition-colors inline-flex items-center gap-1.5",
                                            onclick: move |_| {
                                                crate::components::app::contract_migration::cancel_deep_migration();
                                            },
                                            {t("Cancel")}
                                        }
                                    } else {
                                        button {
                                            r#type: "button",
                                            disabled: is_any_running,
                                            class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border rounded-lg text-xs font-medium text-text transition-colors inline-flex items-center gap-1.5 disabled:opacity-50",
                                            onclick: move |_| {
                                                let scan_all = *deep_full_shards.peek();
                                                crate::components::app::contract_migration::start_forum_deep_migration(
                                                    board_vk,
                                                    scan_all,
                                                );
                                            },
                                            Ld { icon: LdRefreshCw, size: 13, class: "text-accent" }
                                            span { {t("Migrate & verify forum now")} }
                                        }
                                    }
                                    if is_running_here && !mig_state.current_step.is_empty() {
                                        span { class: "text-[11px] text-accent",
                                            {tf("Scanning: {step}…", &[("step", &mig_state.current_step)])}
                                        }
                                    }
                                }
                                if show_report {
                                    div { class: "p-2.5 rounded-lg bg-surface border border-border/60 text-[11px] space-y-1.5 min-w-0",
                                        div { class: "flex items-center justify-between gap-2 flex-wrap",
                                            span { class: "font-medium text-text",
                                                {match mig_state.phase {
                                                    crate::components::app::contract_migration::DeepMigrationPhase::Running => t("Migration in progress"),
                                                    crate::components::app::contract_migration::DeepMigrationPhase::Completed => t("Migration check complete"),
                                                    crate::components::app::contract_migration::DeepMigrationPhase::Cancelled => t("Migration cancelled"),
                                                    crate::components::app::contract_migration::DeepMigrationPhase::Idle => String::new(),
                                                }}
                                            }
                                            span { class: "text-text-muted",
                                                {tf("{sections} sections · {topics} topics", &[
                                                    ("sections", &mig_state.discovered_sections.to_string()),
                                                    ("topics", &mig_state.discovered_topics.to_string()),
                                                ])}
                                            }
                                        }
                                        div { class: "flex items-center gap-3 flex-wrap text-text-muted",
                                            span {
                                                {tf("Checked: {count}", &[("count", &mig_state.checked.to_string())])}
                                            }
                                            span { class: "text-emerald-400",
                                                {tf("Current: {count}", &[("count", &mig_state.already_current.to_string())])}
                                            }
                                            span { class: "text-accent font-medium",
                                                {tf("Migrated: {count}", &[("count", &mig_state.migrated.to_string())])}
                                            }
                                            span {
                                                {tf("Empty/not found: {count}", &[("count", &mig_state.not_found.to_string())])}
                                            }
                                            if mig_state.failed > 0 {
                                                span { class: "text-icon-danger font-medium",
                                                    {tf("Failed: {count}", &[("count", &mig_state.failed.to_string())])}
                                                }
                                            }
                                        }
                                        if !mig_state.migrated_by_kind.is_empty() {
                                            {
                                                let breakdown = mig_state
                                                    .migrated_by_kind
                                                    .iter()
                                                    .map(|(k, v)| format!("{k}: {v}"))
                                                    .collect::<Vec<_>>()
                                                    .join(" · ");
                                                rsx! {
                                                    div { class: "text-accent break-words",
                                                        "{breakdown}"
                                                    }
                                                }
                                            }
                                        }
                                        if let Some(ref err) = mig_state.last_error {
                                            div { class: "text-icon-danger break-words",
                                                "{err}"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Owner-only signed Forum Archive (.fora-archive): Export & Faithful Restore
                    if *user_is_owner.read() {
                        {
                            let arch_prog =
                                crate::util::forum_archive::FORUM_ARCHIVE_PROGRESS
                                    .read()
                                    .clone();
                            let arch_running = arch_prog.is_running();
                            let arch_running_here =
                                arch_running && arch_prog.owner == Some(board_vk);
                            let show_arch_progress = arch_prog.owner == Some(board_vk)
                                && arch_prog.phase
                                    != crate::util::forum_archive::ForumArchiveOpPhase::Idle;
                            let is_priv_board = board_config
                                .read()
                                .as_ref()
                                .is_some_and(|c| c.privacy_mode == PrivacyMode::Private);
                            let restore_needs_pass = arch_restore_raw
                                .read()
                                .as_deref()
                                .is_some_and(crate::util::forum_archive::is_encrypted_archive);
                            let verified_summary = arch_restore_verified
                                .read()
                                .as_ref()
                                .map(crate::util::forum_archive::summarize_archive);
                            rsx! {
                                div { class: "pt-3 border-t border-border/60 space-y-2.5",
                                    div { class: "flex items-center justify-between gap-2 flex-wrap",
                                        span { class: "text-xs font-medium text-text",
                                            {t("Forum Archive (Export & Restore)")}
                                        }
                                        span { class: "text-[11px] text-accent",
                                            {t("Owner-signed")}
                                        }
                                    }
                                    p { class: "text-[11px] text-text-muted leading-relaxed",
                                        {t("Exports an owner-signed .fora-archive snapshot containing this forum's verified contracts (never any private keys). Faithful Restore republishes the exact original contracts and signatures onto this same forum URL.")}
                                    }

                                    // Export controls
                                    div { class: "space-y-2",
                                        input {
                                            r#type: "password",
                                            class: "w-full px-3 py-1.5 bg-surface border border-border rounded-lg text-xs text-text placeholder:text-text-muted focus:outline-none focus:ring-1 focus:ring-accent",
                                            placeholder: if is_priv_board {
                                                t("Archive passphrase (required for private portable snapshot, min 8 chars)")
                                            } else {
                                                t("Optional archive passphrase (min 8 chars to encrypt)")
                                            },
                                            value: "{arch_export_pass}",
                                            disabled: arch_running,
                                            oninput: move |evt| arch_export_pass.set(evt.value()),
                                        }
                                        label { class: "flex items-start gap-2 text-xs text-text-muted cursor-pointer select-none",
                                            input {
                                                r#type: "checkbox",
                                                class: "mt-0.5 rounded border-border",
                                                checked: *arch_include_portable.read(),
                                                disabled: arch_running,
                                                onchange: move |evt| arch_include_portable.set(evt.checked()),
                                            }
                                            span {
                                                {t("Include portable snapshot (needed for New Copy / future v2 migration)")}
                                            }
                                        }
                                        label { class: "flex items-start gap-2 text-xs text-text-muted cursor-pointer select-none",
                                            input {
                                                r#type: "checkbox",
                                                class: "mt-0.5 rounded border-border",
                                                checked: *arch_full_shards.read(),
                                                disabled: arch_running,
                                                onchange: move |evt| arch_full_shards.set(evt.checked()),
                                            }
                                            span {
                                                {t("Deep scan all 64 storage shards (members, profiles, secrets) during export")}
                                            }
                                        }
                                        div { class: "flex items-center gap-2 flex-wrap",
                                            if arch_running_here {
                                                button {
                                                    r#type: "button",
                                                    class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border rounded-lg text-xs font-medium text-text transition-colors",
                                                    onclick: move |_| {
                                                        crate::util::forum_archive::cancel_archive_op();
                                                    },
                                                    {t("Cancel")}
                                                }
                                            } else {
                                                button {
                                                    r#type: "button",
                                                    disabled: arch_running,
                                                    class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border rounded-lg text-xs font-medium text-text transition-colors inline-flex items-center gap-1.5 disabled:opacity-50",
                                                    onclick: move |_| {
                                                        let pass = arch_export_pass.peek().clone();
                                                        let inc_port = *arch_include_portable.peek();
                                                        let full_s = *arch_full_shards.peek();
                                                        crate::util::forum_archive::start_export_forum_archive(
                                                            board_vk,
                                                            pass,
                                                            inc_port,
                                                            full_s,
                                                        );
                                                    },
                                                    {t("Export signed archive (.fora-archive)")}
                                                }
                                            }
                                        }
                                    }

                                    // Faithful Restore controls (Owner-only, same forum URL)
                                    div { class: "pt-2 border-t border-border/40 space-y-2",
                                        span { class: "text-xs font-medium text-text",
                                            {t("Faithful Restore (same forum URL & original signatures)")}
                                        }
                                        div { class: "flex items-center gap-2 flex-wrap",
                                            input {
                                                id: "faithful-restore-archive-input",
                                                r#type: "file",
                                                accept: ".fora-archive",
                                                disabled: arch_running,
                                                class: "text-xs text-text-muted file:mr-2 file:py-1 file:px-2.5 file:rounded-md file:border file:border-border file:bg-surface file:text-xs file:text-text hover:file:bg-surface-hover max-w-full",
                                                onchange: move |_| {
                                                    arch_restore_error.set(None);
                                                    arch_restore_verified.set(None);
                                                    if let Some(file) = crate::util::backup::peek_selected_file(
                                                        "faithful-restore-archive-input",
                                                    ) {
                                                        let fname = file.name();
                                                        arch_restore_filename.set(fname);
                                                        spawn(async move {
                                                            match crate::util::image_processing::read_file_bytes(&file).await {
                                                                Ok(bytes) => {
                                                                    let encrypted = crate::util::forum_archive::is_encrypted_archive(&bytes);
                                                                    arch_restore_raw.set(Some(bytes.clone()));
                                                                    if !encrypted {
                                                                        match crate::util::forum_archive::decode_archive(&bytes, None) {
                                                                            Ok(signed) if signed.payload.source_owner == board_vk => {
                                                                                arch_restore_verified.set(Some(signed));
                                                                            }
                                                                            Ok(_) => {
                                                                                arch_restore_error.set(Some(t("This archive belongs to a different forum. Use Create Forum -> Import archive to create a new copy.")));
                                                                            }
                                                                            Err(e) => arch_restore_error.set(Some(e)),
                                                                        }
                                                                    }
                                                                }
                                                                Err(e) => arch_restore_error.set(Some(e)),
                                                            }
                                                        });
                                                    }
                                                }
                                            }
                                        }
                                        if restore_needs_pass && verified_summary.is_none() {
                                            div { class: "flex items-center gap-2 flex-wrap",
                                                input {
                                                    r#type: "password",
                                                    class: "flex-1 min-w-0 px-3 py-1.5 bg-surface border border-border rounded-lg text-xs text-text placeholder:text-text-muted focus:outline-none focus:ring-1 focus:ring-accent",
                                                    placeholder: t("Enter archive passphrase"),
                                                    value: "{arch_restore_pass}",
                                                    oninput: move |evt| arch_restore_pass.set(evt.value()),
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border rounded-lg text-xs font-medium text-text transition-colors",
                                                    onclick: move |_| {
                                                        arch_restore_error.set(None);
                                                        let Some(raw) = arch_restore_raw.peek().clone() else {
                                                            return;
                                                        };
                                                        let pass = arch_restore_pass.peek().clone();
                                                        match crate::util::forum_archive::decode_archive(&raw, Some(&pass)) {
                                                            Ok(signed) if signed.payload.source_owner == board_vk => {
                                                                arch_restore_verified.set(Some(signed));
                                                            }
                                                            Ok(_) => {
                                                                arch_restore_error.set(Some(t("This archive belongs to a different forum. Use Create Forum -> Import archive to create a new copy.")));
                                                            }
                                                            Err(e) => arch_restore_error.set(Some(e)),
                                                        }
                                                    },
                                                    {t("Unlock & verify")}
                                                }
                                            }
                                        }
                                        if let Some(ref err) = *arch_restore_error.read() {
                                            div { class: "text-[11px] text-icon-danger break-words",
                                                "{err}"
                                            }
                                        }
                                        if let Some(summary) = verified_summary {
                                            div { class: "p-2.5 rounded-lg bg-surface border border-border/60 text-[11px] space-y-1.5 min-w-0",
                                                div { class: "flex items-center justify-between gap-2 flex-wrap",
                                                    span { class: "font-medium text-emerald-400",
                                                        {t("Owner signature verified ✓")}
                                                    }
                                                    span { class: "text-text-muted truncate",
                                                        "{arch_restore_filename}"
                                                    }
                                                }
                                                div { class: "text-text-muted",
                                                    {tf("{contracts} verified contracts ready to republish", &[("contracts", &summary.contract_count.to_string())])}
                                                }
                                                button {
                                                    r#type: "button",
                                                    disabled: arch_running,
                                                    class: "px-3 py-1.5 bg-accent hover:bg-accent-hover text-white rounded-lg text-xs font-medium transition-colors disabled:opacity-50",
                                                    onclick: move |_| {
                                                        if let Some(signed) = arch_restore_verified.peek().clone() {
                                                            crate::util::forum_archive::start_faithful_restore(board_vk, signed);
                                                        }
                                                    },
                                                    {t("Restore forum from archive")}
                                                }
                                            }
                                        }
                                    }

                                    if show_arch_progress {
                                        div { class: "p-2.5 rounded-lg bg-surface border border-border/60 text-[11px] space-y-1 min-w-0",
                                            div { class: "flex items-center justify-between gap-2 flex-wrap",
                                                span { class: "font-medium text-text",
                                                    {match arch_prog.phase {
                                                        crate::util::forum_archive::ForumArchiveOpPhase::Running => {
                                                            if !arch_prog.step.is_empty() {
                                                                tf("Working: {step}…", &[("step", &arch_prog.step)])
                                                            } else {
                                                                t("Working…")
                                                            }
                                                        }
                                                        crate::util::forum_archive::ForumArchiveOpPhase::Completed => t("Archive operation complete"),
                                                        crate::util::forum_archive::ForumArchiveOpPhase::Cancelled => t("Archive operation cancelled"),
                                                        crate::util::forum_archive::ForumArchiveOpPhase::Error => t("Archive operation failed"),
                                                        crate::util::forum_archive::ForumArchiveOpPhase::Idle => String::new(),
                                                    }}
                                                }
                                                span { class: "text-text-muted",
                                                    {tf("Processed: {count}", &[("count", &arch_prog.processed.to_string())])}
                                                }
                                            }
                                            if let Some(ref msg) = arch_prog.message {
                                                div {
                                                    class: if arch_prog.phase == crate::util::forum_archive::ForumArchiveOpPhase::Error {
                                                        "text-icon-danger break-words"
                                                    } else {
                                                        "text-emerald-400 break-words"
                                                    },
                                                    "{msg}"
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Danger zone actions (per-forum only; global reset lives in This device -> Backup)
                    div { class: "pt-3 border-t border-border/60 space-y-3",
                        button {
                            r#type: "button",
                            class: "px-3.5 py-1.5 border border-red-500 text-red-500 hover:bg-red-500/10 rounded-lg transition-colors text-xs font-medium",
                            onclick: move |_| {
                                let name = display_name.clone();
                                if is_modal {
                                    EDIT_BOARD_MODAL.write().board = None;
                                }
                                *crate::components::app::REMOVE_BOARD_MODAL.write() =
                                    Some((board_vk, name));
                            },
                            {t("Remove forum from this device")}
                        }
                        if cfg!(debug_assertions) {
                            div { class: "pt-2 border-t border-border/60",
                                button {
                                    r#type: "button",
                                    class: "px-3 py-1.5 bg-surface border border-border rounded-lg text-xs text-icon-warn hover:bg-surface-hover transition-colors",
                                    onclick: move |_| {
                                        crate::components::app::sync_info::simulate_board_error(board_vk);
                                    },
                                    {t("Simulate sync error (dev)")}
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn EditBoardModal() -> Element {
    let Some(board_vk) = EDIT_BOARD_MODAL.read().board else {
        return rsx! {};
    };
    if !BOARDS.read().map.contains_key(&board_vk) {
        return rsx! {};
    }
    let board_key_str = bs58::encode(board_vk.as_bytes()).into_string();

    rsx! {
        // Modal backdrop
        div {
            class: "fixed inset-0 z-50 flex items-center justify-center",
            role: "dialog",
            aria_modal: "true",
            tabindex: "-1",
            onmounted: move |evt| {
                spawn(async move {
                    let _ = evt.set_focus(true).await;
                });
            },
            onkeydown: move |evt| {
                if evt.key() == Key::Escape {
                    evt.prevent_default();
                    EDIT_BOARD_MODAL.write().board = None;
                }
            },
            // Overlay
            div {
                class: "absolute inset-0 bg-black/50",
                onclick: move |_| {
                    EDIT_BOARD_MODAL.write().board = None;
                }
            }
            // Modal content
            div {
                class: "relative z-10 w-full max-w-md mx-4 bg-panel rounded-xl shadow-xl border border-border max-h-[90vh] overflow-y-auto",
                for bk in [board_key_str.clone()] {
                    div {
                        key: "{bk}",
                        class: "contents",
                        BoardSettingsContent {
                            board_vk,
                            is_modal: true,
                        }
                    }
                }
                // Close button
                button {
                    r#type: "button",
                    aria_label: t("Close"),
                    title: t("Close"),
                    class: "absolute top-3 right-3 p-1 text-text-muted hover:text-text transition-colors",
                    onclick: move |_| {
                        EDIT_BOARD_MODAL.write().board = None;
                    },
                    Ld { icon: LdX, size: 16 }
                }
            }
        }
    }
}
