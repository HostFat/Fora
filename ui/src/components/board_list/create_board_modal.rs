use crate::components::app::{mark_needs_sync, BOARDS, CREATE_BOARD_MODAL};
use crate::i18n::{t, tf};
use dioxus::prelude::*;
use web_sys::window;

#[component]
pub fn CreateBoardModal() -> Element {
    let mut board_name = use_signal(String::new);
    let mut nickname = use_signal(String::new);
    let mut error_msg = use_signal(|| None::<String>);
    let mut is_private = use_signal(|| false);
    let mut list_in_directory = use_signal(|| true);
    let mut directory_description = use_signal(String::new);
    let mut directory_tag = use_signal(String::new);
    let mut selected_profile = use_signal(|| 0usize);
    // Only matters for a private board with an existing profile. The default
    // derives a board key; opting in reuses the root key and links the boards.
    let mut same_identity = use_signal(|| false);
    // Optional opt-out from the HD Master Seed & encrypted Personal Vault.
    let mut standalone_board = use_signal(|| false);

    let create_board = move |_| {
        use dioxus::logger::tracing::info;
        info!("🔵 Create board button clicked");

        let name = board_name.read().clone();
        if name.trim().is_empty() {
            error_msg.set(Some(t("Forum name cannot be empty")));
            return;
        }
        if name.len() > 100 {
            error_msg.set(Some(t(
                "The forum name must be at most 100 bytes; non-Latin text uses more bytes per character.",
            )));
            return;
        }

        let nick = nickname.read().clone();
        if nick.trim().is_empty() {
            error_msg.set(Some(t("Nickname cannot be empty")));
            return;
        }
        if nick.len() > 50 {
            error_msg.set(Some(t(
                "The nickname must be at most 50 bytes; non-Latin text uses more bytes per character.",
            )));
            return;
        }

        error_msg.set(None);
        info!("🔵 Board name: {}", name);

        // The owner key stays unique per board; by default it derives from the
        // HD Master Seed unless the user explicitly opted into a standalone key.
        let is_standalone = *standalone_board.read();
        info!("🔵 Generating owner key (standalone={is_standalone})...");
        let (owner_sk, owner_hd_index) = if is_standalone {
            (crate::util::hd_wallet::generate_standalone_signing_key(), None)
        } else {
            let (sk, idx) = crate::util::hd_wallet::derive_next_hd_board_owner();
            (sk, Some(idx))
        };
        let owner_seed_for_standalone = owner_sk.to_bytes();
        let index = *selected_profile.read();
        let existing_profile = index > 0;
        let profile = {
            let existing = BOARDS
                .read()
                .profiles
                .get(index.saturating_sub(1))
                .cloned();
            match existing {
                Some(profile) if existing_profile => profile,
                _ if is_standalone => crate::board_data::IdentityProfile::new(
                    nick.clone(),
                    crate::util::hd_wallet::generate_standalone_signing_key(),
                ),
                _ => {
                    let (sk, p_idx) = crate::util::hd_wallet::derive_next_hd_profile();
                    crate::board_data::IdentityProfile::new_hd(nick.clone(), sk, p_idx)
                }
            }
        };
        let private = *is_private.read();
        let should_list = !private && *list_in_directory.read();
        let dir_desc = directory_description.read().trim().to_string();
        let dir_tag = directory_tag.read().trim().to_string();
        if should_list && dir_desc.len() > fora_directory_core::MAX_DESCRIPTION_BYTES {
            error_msg.set(Some(tf(
                "Directory description must be at most {max} bytes.",
                &[("max", &fora_directory_core::MAX_DESCRIPTION_BYTES.to_string())],
            )));
            return;
        }
        if should_list && dir_tag.len() > fora_directory_core::MAX_TAG_BYTES {
            error_msg.set(Some(tf(
                "Directory tag must be at most {max} bytes.",
                &[("max", &fora_directory_core::MAX_TAG_BYTES.to_string())],
            )));
            return;
        }
        let owner_sk_for_dir = owner_sk.clone();
        let board_name_for_dir = name.clone();
        // A fresh identity is already unlinkable; a public board cannot hide
        // the posting key either. Only a private board with an existing
        // profile can derive, and that is the default.
        let identity_mode = if private && existing_profile && !*same_identity.read() {
            crate::board_data::BoardIdentityMode::Derived
        } else {
            crate::board_data::BoardIdentityMode::Same
        };
        info!(
            "🔵 Creating {} forum with nickname: {}",
            if private { "private" } else { "public" },
            nick
        );

        // Create board and get the key
        info!("🔵 About to call create_new_board_with_identity...");
        let board_label_for_nudge = name.clone();
        let new_board_key = BOARDS.with_mut(|boards| {
            let vk = boards.create_new_board_with_identity(
                owner_sk,
                profile,
                identity_mode,
                name,
                nick,
                private,
            );
            if let Some(bd) = boards.map.get_mut(&vk) {
                bd.owner_hd_index = owner_hd_index;
                bd.standalone = is_standalone;
            }
            vk
        });
        info!("🔵 Board created with key: {:?}", new_board_key);

        // Navigate to board URL using hash (modal is outside Router context)
        info!("🔵 Navigating to new board...");
        let board_id = bs58::encode(new_board_key.as_bytes()).into_string();
        if let Some(win) = window() {
            let _ = win.location().set_hash(&format!("/forum/{}", board_id));
        }
        info!("🔵 Navigation triggered");

        // Mark board as needing sync (this will trigger use_effect in app.rs)
        info!("🔵 Marking board for synchronization...");
        mark_needs_sync(new_board_key);
        info!("🔵 Board marked for sync");
        if should_list {
            crate::components::app::toasts::show(t(
                "Forum created. Publishing forum & public directory listing…",
            ));
            crate::util::safe_spawn_local(async move {
                match crate::components::app::directory_contract::publish_board_listing(
                    owner_sk_for_dir,
                    board_name_for_dir,
                    dir_desc,
                    dir_tag,
                )
                .await
                {
                    Ok(()) => {
                        crate::components::app::toasts::show(t(
                            "Forum listed in Public Directory (Explore).",
                        ));
                    }
                    Err(err) => {
                        crate::components::app::toasts::show_error(tf(
                            "Could not list forum in Public Directory: {error}",
                            &[("error", &err.to_string())],
                        ));
                    }
                }
            });
        } else {
            crate::components::app::toasts::show(t("Forum created. Publishing it now…"));
        }

        // Reset and close modal
        info!("🔵 Resetting form fields...");
        board_name.set(String::new());
        nickname.set(String::new());
        is_private.set(false);
        list_in_directory.set(true);
        directory_description.set(String::new());
        directory_tag.set(String::new());
        selected_profile.set(0);
        same_identity.set(false);
        standalone_board.set(false);
        info!("🔵 Closing modal...");
        CREATE_BOARD_MODAL.with_mut(|modal| {
            modal.show = false;
        });
        if is_standalone {
            crate::components::backup_nudge::show_standalone_phrase(
                board_label_for_nudge,
                owner_seed_for_standalone,
            );
        } else {
            crate::components::app::vault_contract::schedule_vault_publish();
            crate::components::backup_nudge::trigger_hd_nudge(tf(
                "Forum \"{name}\" was created with your HD Master Seed.",
                &[("name", &board_label_for_nudge)],
            ));
        }
        info!("🔵 Modal closed");
        info!("🔵 Create board handler completed successfully");
    };

    let is_open = CREATE_BOARD_MODAL.read().show;
    let profiles = BOARDS.read().profiles.clone();

    if !is_open {
        return rsx! {};
    }

    rsx! {
        // Backdrop + Modal wrapper (clicking outside the card or pressing Escape closes the modal)
        div {
            class: "fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4",
            role: "dialog",
            aria_modal: "true",
            tabindex: "0",
            onkeydown: move |evt: KeyboardEvent| {
                if evt.key() == Key::Escape {
                    evt.prevent_default();
                    CREATE_BOARD_MODAL.with_mut(|modal| {
                        modal.show = false;
                    });
                }
            },
            onclick: move |_| {
                CREATE_BOARD_MODAL.with_mut(|modal| {
                    modal.show = false;
                });
            },
            div {
                class: "bg-panel border border-border rounded-xl shadow-xl max-w-md w-full max-h-[90vh] flex flex-col overflow-hidden",
                onclick: move |e| e.stop_propagation(),

                // Header
                div { class: "px-6 py-4 border-b border-border flex-shrink-0",
                    h2 { class: "text-lg font-semibold text-text", {t("Create New Forum")} }
                }

                // Body
                div { class: "px-6 py-4 space-y-4 overflow-y-auto",
                    // Error message
                    if let Some(err) = error_msg.read().as_ref() {
                        div { class: "p-3 bg-error-bg border border-red-500/30 rounded-lg text-sm text-icon-danger",
                            "{err}"
                        }
                    }

                    div {
                        div { class: "flex items-center justify-between mb-1",
                            label { class: "block text-sm font-medium text-text", {t("Forum Name")} }
                            span {
                                class: if board_name.read().len() > 100 { "text-xs text-red-400" } else { "text-xs text-text-muted" },
                                {tf("{used}/100 bytes", &[("used", &board_name.read().len().to_string())])}
                            }
                        }
                        input {
                            class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50 focus:border-accent",
                            dir: "auto",
                            value: "{board_name}",
                            placeholder: t("Enter forum name"),
                            oninput: move |evt| board_name.set(evt.value().to_string())
                        }
                    }

                    if !profiles.is_empty() {
                        div {
                            label { class: "block text-sm font-medium text-text mb-1", {t("Identity")} }
                            select {
                                class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text text-sm focus:outline-none focus:ring-2 focus:ring-accent/50",
                                value: "{selected_profile}",
                                onchange: move |evt| {
                                    let index = evt.value().parse::<usize>().unwrap_or(0);
                                    selected_profile.set(index);
                                    if index > 0 {
                                        if let Some(profile) = BOARDS.read().profiles.get(index - 1) {
                                            nickname.set(profile.name.clone());
                                        }
                                    }
                                },
                                option { value: "0", {t("New identity (unlinkable)")} }
                                for (index, profile) in profiles.iter().enumerate() {
                                    option { value: "{index + 1}", "{profile.name}" }
                                }
                            }
                            if *is_private.read() && *selected_profile.read() > 0 {
                                div { class: "mt-2 space-y-2 rounded-lg border border-border p-3",
                                    label { class: "flex items-start gap-2 cursor-pointer",
                                        input {
                                            r#type: "radio",
                                            name: "create-identity-mode",
                                            class: "mt-0.5",
                                            checked: !*same_identity.read(),
                                            onchange: move |_| same_identity.set(false),
                                        }
                                        div { class: "flex flex-col",
                                            span { class: "text-sm text-text", {t("Unlinkable identity here")} }
                                            span { class: "text-xs text-text-muted",
                                                {t("A key derived from the profile signs on this forum. The key link to your other forums is hidden.")}
                                            }
                                        }
                                    }
                                    label { class: "flex items-start gap-2 cursor-pointer",
                                        input {
                                            r#type: "radio",
                                            name: "create-identity-mode",
                                            class: "mt-0.5",
                                            checked: *same_identity.read(),
                                            onchange: move |_| same_identity.set(true),
                                        }
                                        div { class: "flex flex-col",
                                            span { class: "text-sm text-text", {t("Same identity here (linkable)")} }
                                            span { class: "text-xs text-amber-300",
                                                {t("The profile's root key signs here, so anyone who sees it on a public forum can link this private forum to you.")}
                                            }
                                        }
                                    }
                                }
                                p { class: "text-xs text-text-muted mt-1",
                                    {t("A derived identity hides the key link, but the same nickname on a public forum can still link you. Your node, IP address, timing and device can also correlate activity.")}
                                }
                            }
                        }
                    }

                    div {
                        div { class: "flex items-center justify-between mb-1",
                            label { class: "block text-sm font-medium text-text", {t("Your Nickname")} }
                            span {
                                class: if nickname.read().len() > 50 { "text-xs text-red-400" } else { "text-xs text-text-muted" },
                                {tf("{used}/50 bytes", &[("used", &nickname.read().len().to_string())])}
                            }
                        }
                        input {
                            class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50 focus:border-accent",
                            dir: "auto",
                            value: "{nickname}",
                            placeholder: t("Enter your nickname"),
                            oninput: move |evt| nickname.set(evt.value().to_string())
                        }
                    }

                    label { class: "flex items-start gap-3 cursor-pointer",
                        input {
                            r#type: "checkbox",
                            class: "mt-0.5 w-4 h-4 rounded border-border text-accent focus:ring-accent/50",
                            checked: *is_private.read(),
                            onchange: move |evt| {
                                let priv_val = evt.checked();
                                is_private.set(priv_val);
                                if priv_val {
                                    list_in_directory.set(false);
                                } else {
                                    list_in_directory.set(true);
                                }
                            },
                        }
                        div { class: "flex flex-col",
                            span { class: "text-sm text-text", {t("Private forum")} }
                            span { class: "text-xs text-text-muted",
                                {t("The forum name and posts are encrypted: only invited members can read them.")}
                            }
                        }
                    }

                    if !*is_private.read() {
                        div { class: "space-y-3 pt-1 border-t border-border/60",
                            label { class: "flex items-start gap-3 cursor-pointer",
                                input {
                                    r#type: "checkbox",
                                    class: "mt-0.5 w-4 h-4 rounded border-border text-accent focus:ring-accent/50",
                                    checked: *list_in_directory.read(),
                                    onchange: move |evt| list_in_directory.set(evt.checked()),
                                }
                                div { class: "flex flex-col",
                                    span { class: "text-sm text-text", {t("List in Public Directory (Explore)")} }
                                    span { class: "text-xs text-text-muted",
                                        {t("Optional. Publishes only the forum name, description, and tag so others can discover it. You can remove it anytime in Forum Settings.")}
                                    }
                                }
                            }
                            if *list_in_directory.read() {
                                div { class: "space-y-2.5 pl-7",
                                    div {
                                        div { class: "flex items-center justify-between mb-1",
                                            label { class: "block text-xs font-medium text-text-muted", {t("Short description (optional)")} }
                                            span {
                                                class: if directory_description.read().len() > fora_directory_core::MAX_DESCRIPTION_BYTES {
                                                    "text-[11px] text-red-400"
                                                } else {
                                                    "text-[11px] text-text-muted"
                                                },
                                                "{directory_description.read().len()}/{fora_directory_core::MAX_DESCRIPTION_BYTES}"
                                            }
                                        }
                                        input {
                                            class: "w-full px-3 py-1.5 bg-surface border border-border rounded-lg text-xs text-text placeholder-text-muted focus:outline-none focus:border-accent",
                                            dir: "auto",
                                            value: "{directory_description}",
                                            placeholder: t("What is this forum about?"),
                                            oninput: move |evt| directory_description.set(evt.value()),
                                        }
                                    }
                                    div {
                                        div { class: "flex items-center justify-between mb-1",
                                            label { class: "block text-xs font-medium text-text-muted", {t("Language or topic tag (optional)")} }
                                            span {
                                                class: if directory_tag.read().len() > fora_directory_core::MAX_TAG_BYTES {
                                                    "text-[11px] text-red-400"
                                                } else {
                                                    "text-[11px] text-text-muted"
                                                },
                                                "{directory_tag.read().len()}/{fora_directory_core::MAX_TAG_BYTES}"
                                            }
                                        }
                                        input {
                                            class: "w-full px-3 py-1.5 bg-surface border border-border rounded-lg text-xs text-text placeholder-text-muted focus:outline-none focus:border-accent",
                                            value: "{directory_tag}",
                                            placeholder: t("e.g. en, it, tech, privacy"),
                                            oninput: move |evt| directory_tag.set(evt.value()),
                                        }
                                    }
                                }
                            }
                        }
                    }

                    details { class: "pt-1 border-t border-border/60",
                        summary { class: "text-xs text-text-muted hover:text-text cursor-pointer select-none",
                            {t("Advanced key isolation")}
                        }
                        label { class: "flex items-start gap-3 cursor-pointer mt-2.5",
                            input {
                                r#type: "checkbox",
                                class: "mt-0.5 w-4 h-4 rounded border-border text-accent focus:ring-accent/50",
                                checked: *standalone_board.read(),
                                onchange: move |evt| standalone_board.set(evt.checked()),
                            }
                            div { class: "flex flex-col",
                                span { class: "text-xs sm:text-sm text-text",
                                    {t("Independent key (not linked to Master Seed)")}
                                }
                                span { class: "text-xs text-text-muted",
                                    {t("Off by default. Enable to keep this forum's owner key completely isolated from your 24-word Master Seed and Personal Vault.")}
                                }
                            }
                        }
                    }
                }

                // Footer
                div { class: "px-6 py-4 border-t border-border flex justify-end gap-3",
                    button {
                        class: "px-4 py-2 text-sm text-text-muted hover:text-text hover:bg-surface rounded-lg transition-colors",
                        onclick: move |_| {
                            CREATE_BOARD_MODAL.with_mut(|modal| {
                                modal.show = false;
                            });
                        },
                        {t("Cancel")}
                    }
                    button {
                        class: "px-4 py-2 bg-accent hover:bg-accent-hover text-white text-sm font-medium rounded-lg transition-colors",
                        onclick: create_board,
                        {t("Create Forum")}
                    }
                }
            }
        }
    }
}
