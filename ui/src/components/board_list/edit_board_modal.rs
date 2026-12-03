use super::board_name_field::BoardNameField;
use crate::components::app::{mark_needs_sync, BOARDS, EDIT_BOARD_MODAL};
use crate::components::icons::Ld;
use dioxus::logger::tracing::{error, info};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{LdRefreshCw, LdX};
use ed25519_dalek::VerifyingKey;
use freenet_scaffold::ComposableState;
use plaza_core::board_state::privacy::PrivacyMode;
use plaza_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1Delta};
use std::ops::Deref;

/// Board settings view, reusable both as an inline page under `Manage` and
/// inside the sidebar `EditBoardModal`.
#[component]
pub fn BoardSettingsContent(
    board_vk: VerifyingKey,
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

    let existing_listing = crate::components::app::directory_contract::listing_for_board(&board_vk);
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
    let mut dir_busy = use_signal(|| false);
    let mut dir_loaded_prefill = use_signal(|| existing_listing.is_some());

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

    let Some(config) = board_config.clone().read().deref().clone() else {
        return rsx! {};
    };

    let wrapper_class = if is_modal {
        "p-6"
    } else {
        "max-w-2xl bg-panel border border-border/70 rounded-xl p-5 sm:p-6"
    };

    let board_key_str = bs58::encode(board_vk.as_bytes()).into_string();
    let is_current_board = crate::components::app::CURRENT_BOARD.read().owner_key == Some(board_vk);
    let is_public_board = config.privacy_mode == PrivacyMode::Public;
    let share_dir_activity = crate::components::app::share_directory_activity_for_board(&board_vk);
    let has_dir_override =
        crate::components::app::share_directory_activity_override(&board_vk).is_some();

    if !*dir_loaded_prefill.peek() {
        if let Some(ref listing) = existing_listing {
            dir_desc.set(listing.description.clone());
            dir_tag.set(listing.tag.clone());
            dir_loaded_prefill.set(true);
        }
    }

    rsx! {
        for key in [board_key_str] {
        div { key: "{key}", class: "{wrapper_class}",
            h1 { class: "text-xl font-semibold text-text mb-4", "Board Settings" }

            BoardNameField {
                board_vk,
                config: config.clone(),
                is_owner: *user_is_owner.read()
            }

            super::contact_mail_field::ContactMailField {
                board_vk,
                config: config.clone(),
                is_owner: *user_is_owner.read()
            }

            super::read_only_field::ReadOnlyField {
                board_vk,
                config: config.clone(),
                is_owner: *user_is_owner.read()
            }

            super::board_features_field::BoardFeaturesField {
                board_vk,
                config: config.clone(),
                is_owner: *user_is_owner.read()
            }

            super::image_limits_field::ImageLimitsField {
                board_vk,
                config: config.clone(),
                is_owner: *user_is_owner.read()
            }

            // Public Directory (Explore) opt-in for public board owners
            if *user_is_owner.read() && is_public_board {
                div { class: "mt-4 pt-4 border-t border-border/70 space-y-3",
                    div { class: "flex items-center justify-between gap-2",
                        div {
                            h2 { class: "text-sm font-semibold text-text", "Public Directory (Explore)" }
                            p { class: "text-xs text-text-muted",
                                "Opt-in to display this public board's metadata in Explore. Only the board name, description, and tag are published."
                            }
                        }
                        if existing_listing.is_some() {
                            span { class: "px-2 py-0.5 rounded-full bg-accent/15 text-accent text-[11px] font-medium flex-shrink-0",
                                "Listed"
                            }
                        } else {
                            span { class: "px-2 py-0.5 rounded-full bg-surface border border-border text-text-muted text-[11px] flex-shrink-0",
                                "Not listed"
                            }
                        }
                    }
                    div { class: "space-y-2.5",
                        div {
                            div { class: "flex items-center justify-between mb-1",
                                label { class: "block text-xs font-medium text-text-muted", "Short description (optional)" }
                                span {
                                    class: if dir_desc.read().len() > plaza_directory_core::MAX_DESCRIPTION_BYTES {
                                        "text-[11px] text-red-400"
                                    } else {
                                        "text-[11px] text-text-muted"
                                    },
                                    "{dir_desc.read().len()}/{plaza_directory_core::MAX_DESCRIPTION_BYTES}"
                                }
                            }
                            input {
                                class: "w-full px-2.5 py-1.5 bg-surface border border-border rounded-lg text-sm text-text placeholder:text-text-muted",
                                dir: "auto",
                                value: "{dir_desc}",
                                placeholder: "Brief summary shown on Explore",
                                oninput: move |evt| dir_desc.set(evt.value()),
                            }
                        }
                        div {
                            div { class: "flex items-center justify-between mb-1",
                                label { class: "block text-xs font-medium text-text-muted", "Language or topic tag (optional)" }
                                span {
                                    class: if dir_tag.read().len() > plaza_directory_core::MAX_TAG_BYTES {
                                        "text-[11px] text-red-400"
                                    } else {
                                        "text-[11px] text-text-muted"
                                    },
                                    "{dir_tag.read().len()}/{plaza_directory_core::MAX_TAG_BYTES}"
                                }
                            }
                            input {
                                class: "w-full px-2.5 py-1.5 bg-surface border border-border rounded-lg text-sm text-text placeholder:text-text-muted",
                                value: "{dir_tag}",
                                placeholder: "e.g. en, it, tech, privacy",
                                oninput: move |evt| dir_tag.set(evt.value()),
                            }
                        }
                        div { class: "flex items-center gap-2 flex-wrap pt-1",
                            button {
                                r#type: "button",
                                disabled: *dir_busy.read(),
                                class: "px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-50 text-white text-xs font-medium transition-colors",
                                onclick: move |_| {
                                    let desc = dir_desc.read().trim().to_string();
                                    let tag = dir_tag.read().trim().to_string();
                                    if desc.len() > plaza_directory_core::MAX_DESCRIPTION_BYTES {
                                        crate::components::app::toasts::show_error(format!(
                                            "Description must be at most {} bytes.",
                                            plaza_directory_core::MAX_DESCRIPTION_BYTES
                                        ));
                                        return;
                                    }
                                    if tag.len() > plaza_directory_core::MAX_TAG_BYTES {
                                        crate::components::app::toasts::show_error(format!(
                                            "Tag must be at most {} bytes.",
                                            plaza_directory_core::MAX_TAG_BYTES
                                        ));
                                        return;
                                    }
                                    let board_info = BOARDS.peek().map.get(&board_vk).map(|b| {
                                        let name = b
                                            .board_state
                                            .configuration
                                            .configuration
                                            .display
                                            .name
                                            .as_public_bytes()
                                            .and_then(|raw| String::from_utf8(raw.to_vec()).ok())
                                            .unwrap_or_else(|| "Public Board".to_string());
                                        (b.owner_key().clone(), name)
                                    });
                                    let Some((owner_sk, board_name)) = board_info else {
                                        return;
                                    };
                                    dir_busy.set(true);
                                    spawn(async move {
                                        crate::util::sleep(std::time::Duration::from_millis(20)).await;
                                        match crate::components::app::directory_contract::publish_board_listing(
                                            owner_sk,
                                            board_name,
                                            desc,
                                            tag,
                                        )
                                        .await
                                        {
                                            Ok(()) => {
                                                crate::components::app::toasts::show(
                                                    "Public Directory listing published.",
                                                );
                                            }
                                            Err(err) => {
                                                crate::components::app::toasts::show_error(format!(
                                                    "Could not publish listing: {err}"
                                                ));
                                            }
                                        }
                                        dir_busy.set(false);
                                    });
                                },
                                if *dir_busy.read() {
                                    "Publishing (PoW)…"
                                } else if existing_listing.is_some() {
                                    "Update Listing"
                                } else {
                                    "Publish to Directory"
                                }
                            }
                            if existing_listing.is_some() {
                                button {
                                    r#type: "button",
                                    disabled: *dir_busy.read(),
                                    class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-red-500/10 border border-border text-icon-danger text-xs font-medium transition-colors disabled:opacity-50",
                                    onclick: move |_| {
                                        crate::components::confirm_modal::ask_confirm(
                                            "Remove from Public Directory?",
                                            "This board will no longer appear in Explore Public Boards. You can re-list it anytime.",
                                            "Remove",
                                            move || {
                                                let owner_sk = BOARDS
                                                    .peek()
                                                    .map
                                                    .get(&board_vk)
                                                    .map(|b| b.owner_key().clone());
                                                let Some(owner_sk) = owner_sk else {
                                                    return;
                                                };
                                                dir_busy.set(true);
                                                spawn(async move {
                                                    match crate::components::app::directory_contract::delist_board(owner_sk).await {
                                                        Ok(()) => {
                                                            crate::components::app::toasts::show(
                                                                "Board removed from Public Directory.",
                                                            );
                                                        }
                                                        Err(err) => {
                                                            crate::components::app::toasts::show_error(format!(
                                                                "Could not remove listing: {err}"
                                                            ));
                                                        }
                                                    }
                                                    dir_busy.set(false);
                                                });
                                            },
                                        );
                                    },
                                    "Remove from Directory"
                                }
                            }
                        }
                    }
                }
            }

            // Local display & privacy preferences (editable by any user on this device)
            div { class: "mt-4 pt-4 border-t border-border/70 space-y-3",
                div {
                    h2 { class: "text-sm font-semibold text-text", "Display & privacy preferences (this device)" }
                    p { class: "text-xs text-text-muted",
                        "Choose how many topics and replies to show per page and whether your activity is shared with Explore."
                    }
                }
                div { class: "grid grid-cols-2 gap-3",
                    div {
                        label {
                            class: "block text-xs font-medium text-text-muted mb-1",
                            r#for: "topics-per-page-select",
                            "Topics per page"
                        }
                        select {
                            id: "topics-per-page-select",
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
                            r#for: "replies-per-page-select",
                            "Replies per page"
                        }
                        select {
                            id: "replies-per-page-select",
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
                if is_public_board {
                    div { class: "pt-2 border-t border-border/50 space-y-1.5",
                        div { class: "flex items-start justify-between gap-2",
                            label { class: "flex items-start gap-3 cursor-pointer flex-1",
                                input {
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
                                div { class: "flex flex-col",
                                    div { class: "flex items-center gap-1.5 flex-wrap",
                                        span { class: "text-xs sm:text-sm font-medium text-text",
                                            "Share my activity on this board with Public Directory"
                                        }
                                        if has_dir_override {
                                            span { class: "px-1.5 py-0.2 rounded-full bg-surface border border-border text-[10px] text-text-muted",
                                                "Custom"
                                            }
                                        }
                                    }
                                    span { class: "text-xs text-text-muted",
                                        "Overrides the global Explore default for this board only. Sends at most one anonymous daily PoW ping when you post if this board is listed; message text and your identity are never shared."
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
                                    "Use default"
                                }
                            }
                        }
                    }
                }
            }

            // Ownership transfer (owner only on active board, collapsed by default)
            if *user_is_owner.read() && is_current_board {
                details { class: "mt-4 pt-4 border-t border-border/70",
                    summary { class: "text-sm font-medium text-text cursor-pointer",
                        "Transfer ownership"
                    }
                    div { class: "mt-3",
                        crate::components::admin_view::OwnershipView {}
                    }
                }
            }

            // Technical & Danger zone (collapsed by default)
            details { class: "mt-4 pt-4 border-t border-border/70",
                summary { class: "text-sm font-medium text-text-muted cursor-pointer hover:text-text",
                    "Technical & Danger zone"
                }
                div { class: "mt-3 space-y-4",
                    if let Some(board_data) = editing_board.read().as_ref() {
                        div {
                            label {
                                class: "block text-xs font-medium text-text-muted mb-1",
                                title: "Ed25519 public key (Curve25519 elliptic curve)",
                                "Board Public Key"
                            }
                            input {
                                r#type: "text",
                                readonly: true,
                                class: "w-full px-3 py-1.5 bg-surface border border-border rounded-lg text-text-muted text-xs font-mono cursor-text select-all",
                                value: "{bs58::encode(board_data.owner_vk.as_bytes()).into_string()}"
                            }
                        }
                        div {
                            label {
                                class: "block text-xs font-medium text-text-muted mb-1",
                                "Contract ID"
                            }
                            input {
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
                                            class: "block text-xs font-medium text-text-muted mb-1",
                                            "Public preview link (read-only)"
                                        }
                                        div { class: "flex gap-2",
                                            input {
                                                r#type: "text",
                                                readonly: true,
                                                class: "flex-1 px-3 py-1.5 bg-surface border border-border rounded-lg text-text-muted text-xs font-mono cursor-text select-all",
                                                value: "{preview_link}"
                                            }
                                            button {
                                                r#type: "button",
                                                class: "px-3 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs rounded-lg border border-border transition-colors",
                                                onclick: move |_| {
                                                    let _ = crate::util::copy_to_clipboard(&preview_link);
                                                    crate::components::app::toasts::show("Public preview link copied.");
                                                },
                                                "Copy"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        {
                            let is_private = board_data.board_state.configuration.configuration.privacy_mode == PrivacyMode::Private;
                            let is_owner = *user_is_owner.read();
                            let secret_version = board_data.board_state.secrets.current_version;

                            if is_private {
                                Some(rsx! {
                                    div {
                                        label {
                                            class: "block text-xs font-medium text-text-muted mb-1",
                                            "Secret Version"
                                        }
                                        div { class: "flex items-center gap-2",
                                            input {
                                                r#type: "text",
                                                readonly: true,
                                                class: "flex-1 px-3 py-1.5 bg-surface border border-border rounded-lg text-text-muted text-xs font-mono cursor-text select-all",
                                                value: "{secret_version}"
                                            }
                                            if is_owner {
                                                button {
                                                    class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border rounded-lg text-text-muted hover:text-text text-xs transition-colors flex items-center gap-1.5",
                                                    title: "Rotate board secret - generates a new encryption key for future messages",
                                                    onclick: move |_| {
                                                        crate::components::confirm_modal::ask_confirm(
                                                            "Rotate board encryption key?",
                                                            "Generate a new encryption key for future messages in this board? Older messages remain readable with previous keys, and the new key will sync to board members.",
                                                            "Rotate key",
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
                                                                                    crate::components::app::toasts::show_error(format!(
                                                                                        "Could not rotate the secret: {e}"
                                                                                    ));
                                                                                } else {
                                                                                    board_data.generate_missing_pq_secrets();
                                                                                    mark_needs_sync(board_vk);
                                                                                    crate::components::app::toasts::show(
                                                                                        "Secret rotated. Syncing with the network…",
                                                                                    );
                                                                                }
                                                                            }
                                                                            Err(e) => {
                                                                                error!("Failed to rotate secret: {}", e);
                                                                                crate::components::app::toasts::show_error(format!(
                                                                                    "Could not rotate the secret: {e}"
                                                                                ));
                                                                            }
                                                                        }
                                                                    }
                                                                });
                                                            },
                                                        );
                                                    },
                                                    Ld { icon: LdRefreshCw, size: 13, class: "text-accent" }
                                                    span { "Rotate" }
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

                    // Danger zone buttons
                    div { class: "pt-3 border-t border-border/60 space-y-3",
                        button {
                            r#type: "button",
                            class: "px-3.5 py-1.5 border border-red-500 text-red-500 hover:bg-red-500/10 rounded-lg transition-colors text-xs font-medium",
                            onclick: move |_| {
                                let name = editing_board
                                    .read()
                                    .as_ref()
                                    .map(|b| {
                                        crate::util::ecies::unseal_bytes_with_secrets(
                                            &b.board_state.configuration.configuration.display.name,
                                            &b.secrets,
                                        )
                                        .ok()
                                        .map(|bytes| String::from_utf8_lossy(&bytes).to_string())
                                        .filter(|s| !s.trim().is_empty())
                                        .unwrap_or_else(|| {
                                            b.board_state
                                                .configuration
                                                .configuration
                                                .display
                                                .name
                                                .to_string_lossy()
                                        })
                                    })
                                    .unwrap_or_else(|| "Board".to_string());
                                if is_modal {
                                    EDIT_BOARD_MODAL.write().board = None;
                                }
                                *crate::components::app::REMOVE_BOARD_MODAL.write() =
                                    Some((board_vk, name));
                            },
                            "Remove board from this device"
                        }
                        div {
                            p { class: "text-xs text-text-muted mb-1.5",
                                "Clear every board and image stored on this device. Boards stay online."
                            }
                            button {
                                class: "px-3.5 py-1.5 border border-red-500/50 text-red-400 hover:bg-red-500/10 rounded-lg transition-colors text-xs",
                                onclick: move |_| crate::util::reset::confirm_and_reset(false),
                                "Reset all local data"
                            }
                        }
                        if cfg!(debug_assertions) {
                            div { class: "pt-2 border-t border-border/60",
                                button {
                                    r#type: "button",
                                    class: "px-3 py-1.5 bg-surface border border-border rounded-lg text-xs text-icon-warn hover:bg-surface-hover transition-colors",
                                    onclick: move |_| {
                                        crate::components::app::sync_info::simulate_board_error(board_vk);
                                    },
                                    "Simulate sync error (dev)"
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

#[component]
pub fn EditBoardModal() -> Element {
    let Some(board_vk) = EDIT_BOARD_MODAL.read().board else {
        return rsx! {};
    };
    if !BOARDS.read().map.contains_key(&board_vk) {
        return rsx! {};
    }

    rsx! {
        // Modal backdrop
        div {
            class: "fixed inset-0 z-50 flex items-center justify-center",
            tabindex: "-1",
            onkeydown: move |evt| {
                if evt.key() == Key::Escape {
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
                BoardSettingsContent { board_vk, is_modal: true }
                // Close button
                button {
                    r#type: "button",
                    aria_label: "Close",
                    title: "Close",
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
