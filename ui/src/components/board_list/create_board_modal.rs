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
    let mut selected_profile = use_signal(|| 0usize);
    // Only matters for a private board with an existing profile. The default
    // derives a board key; opting in reuses the root key and links the boards.
    let mut same_identity = use_signal(|| false);
    // Optional opt-out from the HD Master Seed & encrypted Personal Vault.
    let mut standalone_board = use_signal(|| false);
    let mut was_open = use_signal(|| false);
    let mut opened_hash = use_signal(String::new);
    // Import signed .fora-archive as New Copy / Migration tab
    let mut import_mode = use_signal(|| false);
    let mut import_raw = use_signal(|| None::<Vec<u8>>);
    let mut import_pass = use_signal(String::new);
    let mut import_verified = use_signal(|| {
        None::<crate::util::forum_archive::SignedForumArchiveV1>
    });
    let mut import_include_members = use_signal(|| true);
    let mut import_include_topics = use_signal(|| true);
    let mut public_note_info = use_signal(|| false);
    let mut origin_topic = use_signal(|| None::<String>);

    use_effect(move || {
        let modal_snap = CREATE_BOARD_MODAL.read();
        let open_now = modal_snap.show;
        let prefill = modal_snap.prefill_name.clone();
        let origin = modal_snap.suggested_origin.clone();
        drop(modal_snap);
        let current_hash = crate::components::app::CURRENT_HASH
            .read()
            .clone();
        if open_now && !*was_open.peek() {
            error_msg.set(None);
            import_mode.set(false);
            import_raw.set(None);
            import_pass.set(String::new());
            import_verified.set(None);
            opened_hash.set(current_hash);
            if let Some(name) = prefill {
                board_name.set(name);
            } else if origin_topic.peek().is_some() {
                board_name.set(String::new());
            }
            origin_topic.set(origin);
        } else if open_now && *was_open.peek() && *opened_hash.peek() != current_hash {
            // Close the modal automatically if the user navigates to another route.
            error_msg.set(None);
            CREATE_BOARD_MODAL.with_mut(|modal| {
                modal.show = false;
                modal.prefill_name = None;
                modal.suggested_origin = None;
            });
            was_open.set(false);
            return;
        }
        if !open_now && *was_open.peek() {
            CREATE_BOARD_MODAL.with_mut(|modal| {
                modal.prefill_name = None;
                modal.suggested_origin = None;
            });
        }
        if *was_open.peek() != open_now {
            was_open.set(open_now);
        }
    });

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
        crate::components::app::contract_migration::mark_board_fresh(new_board_key);
        mark_needs_sync(new_board_key);
        // Publish the creator's initial nickname (and split-profile member entry,
        // if any) into the sharded profile/member contracts so other users see
        // the owner's nickname right away instead of a raw member ID.
        let initial_profile_publish = BOARDS.peek().map.get(&new_board_key).and_then(|bd| {
            let self_vk = bd.self_sk.verifying_key();
            let self_id = fora_core::board_state::member::MemberId::from(&self_vk);
            let info = bd
                .board_state
                .member_info
                .member_info
                .iter()
                .find(|mi| mi.member_info.member_id == self_id)
                .cloned()?;
            let split_member = bd
                .board_state
                .members
                .members
                .iter()
                .find(|m| m.member.id() == self_id)
                .cloned()
                .map(|m| {
                    crate::components::app::member_contract::build_member_shard_entry(bd, m)
                });
            Some((info, self_vk, split_member))
        });
        if let Some((info, self_vk, split_member)) = initial_profile_publish {
            crate::util::safe_spawn_local(async move {
                if let Some(member) = split_member {
                    if let Err(err) =
                        crate::components::app::member_contract::record_member(new_board_key, member)
                            .await
                    {
                        warn!("Initial split-owner member shard publish failed: {err}");
                    }
                }
                if let Err(err) = crate::components::app::profile_contract::record_member_info(
                    new_board_key,
                    info,
                    self_vk,
                )
                .await
                {
                    warn!("Initial owner profile shard publish failed: {err}");
                }
            });
        }
        info!("🔵 Board marked for sync");
        crate::components::app::toasts::show(t("Forum created. Publishing it now…"));

        // Reset and close modal
        info!("🔵 Resetting form fields...");
        board_name.set(String::new());
        nickname.set(String::new());
        is_private.set(false);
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

    let import_archive_board = move |_| {
        error_msg.set(None);
        let Some(signed) = import_verified.peek().clone() else {
            error_msg.set(Some(t("Select and verify a signed .fora-archive file first.")));
            return;
        };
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
        let custom_name = board_name.read().clone();
        if custom_name.len() > 100 {
            error_msg.set(Some(t(
                "The forum name must be at most 100 bytes; non-Latin text uses more bytes per character.",
            )));
            return;
        }

        let is_standalone = *standalone_board.read();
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
        let private = signed.payload.is_private;
        let identity_mode = if private && existing_profile && !*same_identity.read() {
            crate::board_data::BoardIdentityMode::Derived
        } else {
            crate::board_data::BoardIdentityMode::Same
        };

        let custom_opt = if custom_name.trim().is_empty() {
            None
        } else {
            Some(custom_name)
        };
        let inc_members = *import_include_members.peek();
        let inc_topics = *import_include_topics.peek();

        match crate::util::forum_archive::start_import_as_new_copy(
            signed,
            custom_opt,
            nick,
            profile,
            identity_mode,
            is_standalone,
            inc_members,
            inc_topics,
        ) {
            Ok(new_vk) => {
                let board_id = bs58::encode(new_vk.as_bytes()).into_string();
                if let Some(win) = window() {
                    let _ = win.location().set_hash(&format!("/forum/{board_id}"));
                }
                if !is_standalone {
                    crate::components::app::vault_contract::schedule_vault_publish();
                }
                crate::components::app::toasts::show(t(
                    "Forum imported from archive. Publishing contracts…",
                ));
                board_name.set(String::new());
                nickname.set(String::new());
                import_raw.set(None);
                import_pass.set(String::new());
                import_verified.set(None);
                import_mode.set(false);
                CREATE_BOARD_MODAL.with_mut(|modal| {
                    modal.show = false;
                });
            }
            Err(err) => {
                error_msg.set(Some(err));
            }
        }
    };

    let is_open = CREATE_BOARD_MODAL.read().show;

    if !is_open {
        return rsx! {};
    }

    let profiles = BOARDS.read().profiles.clone();

    rsx! {
        // Backdrop + Modal wrapper (clicking outside the card or pressing Escape closes the modal)
        div {
            class: "fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4",
            role: "dialog",
            aria_modal: "true",
            tabindex: "0",
            onmounted: move |evt| {
                spawn(async move {
                    let _ = evt.set_focus(true).await;
                });
            },
            onkeydown: move |evt: KeyboardEvent| {
                if evt.key() == Key::Escape {
                    evt.prevent_default();
                    error_msg.set(None);
                    CREATE_BOARD_MODAL.with_mut(|modal| {
                        modal.show = false;
                    });
                }
            },
            onclick: move |_| {
                error_msg.set(None);
                CREATE_BOARD_MODAL.with_mut(|modal| {
                    modal.show = false;
                });
            },
            div {
                class: "bg-panel border border-border rounded-xl shadow-xl max-w-md w-full max-h-[90vh] flex flex-col overflow-hidden",
                onclick: move |e| e.stop_propagation(),

                // Header
                div { class: "px-6 py-4 border-b border-border flex-shrink-0 space-y-2.5",
                    h2 { class: "text-lg font-semibold text-text",
                        if *import_mode.read() {
                            {t("Import Forum Archive")}
                        } else {
                            {t("Create New Forum")}
                        }
                    }
                    div { class: "flex gap-1 p-1 bg-surface rounded-lg border border-border/60",
                        button {
                            r#type: "button",
                            class: if !*import_mode.read() {
                                "flex-1 px-2.5 py-1 rounded-md text-xs font-medium bg-accent text-white transition-colors"
                            } else {
                                "flex-1 px-2.5 py-1 rounded-md text-xs text-text-muted hover:text-text transition-colors"
                            },
                            onclick: move |_| {
                                error_msg.set(None);
                                import_mode.set(false);
                            },
                            {t("Create new")}
                        }
                        button {
                            r#type: "button",
                            class: if *import_mode.read() {
                                "flex-1 px-2.5 py-1 rounded-md text-xs font-medium bg-accent text-white transition-colors"
                            } else {
                                "flex-1 px-2.5 py-1 rounded-md text-xs text-text-muted hover:text-text transition-colors"
                            },
                            onclick: move |_| {
                                error_msg.set(None);
                                import_mode.set(true);
                            },
                            {t("Import archive")}
                        }
                    }
                }

                // Body
                div { class: "px-6 py-4 space-y-4 overflow-y-auto",
                    // Error message
                    if let Some(err) = error_msg.read().as_ref() {
                        div { class: "p-3 bg-error-bg border border-red-500/30 rounded-lg text-sm text-icon-danger",
                            "{err}"
                        }
                    }

                    if *import_mode.read() {
                        {
                            let needs_pass = import_raw
                                .read()
                                .as_deref()
                                .is_some_and(crate::util::forum_archive::is_encrypted_archive);
                            let verified_summary = import_verified
                                .read()
                                .as_ref()
                                .map(crate::util::forum_archive::summarize_archive);
                            rsx! {
                                p { class: "text-xs text-text-muted leading-relaxed",
                                    {t("Import a verified, owner-signed .fora-archive as a new forum under your own key. Historical posts are clearly attributed to their original authors and dates.")}
                                }
                                div { class: "space-y-2",
                                    input {
                                        id: "import-forum-archive-input",
                                        r#type: "file",
                                        accept: ".fora-archive",
                                        class: "w-full text-xs text-text-muted file:mr-2 file:py-1.5 file:px-3 file:rounded-lg file:border file:border-border file:bg-surface file:text-xs file:text-text hover:file:bg-surface-hover",
                                        onchange: move |_| {
                                            error_msg.set(None);
                                            import_verified.set(None);
                                            if let Some(file) = crate::util::backup::peek_selected_file(
                                                "import-forum-archive-input",
                                            ) {
                                                spawn(async move {
                                                    match crate::util::image_processing::read_file_bytes(&file).await {
                                                        Ok(bytes) => {
                                                            let enc = crate::util::forum_archive::is_encrypted_archive(&bytes);
                                                            import_raw.set(Some(bytes.clone()));
                                                            if !enc {
                                                                match crate::util::forum_archive::decode_archive(&bytes, None) {
                                                                    Ok(signed) => {
                                                                        if board_name.peek().trim().is_empty() {
                                                                            board_name.set(signed.payload.source_name.clone());
                                                                        }
                                                                        import_verified.set(Some(signed));
                                                                    }
                                                                    Err(e) => error_msg.set(Some(e)),
                                                                }
                                                            }
                                                        }
                                                        Err(e) => error_msg.set(Some(e)),
                                                    }
                                                });
                                            }
                                        }
                                    }
                                    if needs_pass && verified_summary.is_none() {
                                        div { class: "flex items-center gap-2",
                                            input {
                                                r#type: "password",
                                                class: "flex-1 min-w-0 px-3 py-2 bg-surface border border-border rounded-lg text-xs text-text placeholder:text-text-muted focus:outline-none focus:ring-1 focus:ring-accent",
                                                placeholder: t("Enter archive passphrase"),
                                                value: "{import_pass}",
                                                oninput: move |evt| import_pass.set(evt.value()),
                                            }
                                            button {
                                                r#type: "button",
                                                class: "px-3 py-2 bg-surface hover:bg-surface-hover border border-border rounded-lg text-xs font-medium text-text transition-colors",
                                                onclick: move |_| {
                                                    error_msg.set(None);
                                                    let Some(raw) = import_raw.peek().clone() else {
                                                        return;
                                                    };
                                                    let pass = import_pass.peek().clone();
                                                    match crate::util::forum_archive::decode_archive(&raw, Some(&pass)) {
                                                        Ok(signed) => {
                                                            if board_name.peek().trim().is_empty() {
                                                                board_name.set(signed.payload.source_name.clone());
                                                            }
                                                            import_verified.set(Some(signed));
                                                        }
                                                        Err(e) => error_msg.set(Some(e)),
                                                    }
                                                },
                                                {t("Unlock & verify")}
                                            }
                                        }
                                    }
                                }
                                if let Some(summary) = verified_summary {
                                    div { class: "p-3 rounded-lg bg-surface border border-border/60 text-xs space-y-1.5 min-w-0",
                                        div { class: "flex items-center justify-between gap-2 flex-wrap",
                                            span { class: "font-medium text-text truncate", "{summary.source_name}" }
                                            span { class: "text-[11px] text-emerald-400 font-medium",
                                                {t("Owner signature verified ✓")}
                                            }
                                        }
                                        if summary.has_portable {
                                            div { class: "text-[11px] text-text-muted",
                                                {tf("{sections} sections · {topics} topics · {members} members", &[
                                                    ("sections", &summary.section_count.to_string()),
                                                    ("topics", &summary.topic_count.to_string()),
                                                    ("members", &summary.member_count.to_string()),
                                                ])}
                                            }
                                        } else {
                                            div { class: "text-[11px] text-icon-warn",
                                                {t("This archive has no portable snapshot. Use Forum Settings -> Faithful Restore instead.")}
                                            }
                                        }
                                    }
                                    div {
                                        label { class: "block text-xs font-medium text-text-muted mb-1",
                                            {t("New Forum Name")}
                                        }
                                        input {
                                            r#type: "text",
                                            class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-sm text-text focus:outline-none focus:ring-2 focus:ring-accent",
                                            value: "{board_name}",
                                            oninput: move |evt| board_name.set(evt.value()),
                                        }
                                    }
                                    div {
                                        label { class: "block text-xs font-medium text-text-muted mb-1",
                                            {t("Your Nickname")}
                                        }
                                        input {
                                            r#type: "text",
                                            class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-sm text-text focus:outline-none focus:ring-2 focus:ring-accent",
                                            placeholder: t("How others will see you"),
                                            value: "{nickname}",
                                            oninput: move |evt| nickname.set(evt.value()),
                                        }
                                    }
                                    label { class: "flex items-start gap-2.5 text-xs text-text cursor-pointer select-none",
                                        input {
                                            r#type: "checkbox",
                                            class: "mt-0.5 rounded border-border",
                                            checked: *import_include_members.read(),
                                            onchange: move |evt| import_include_members.set(evt.checked()),
                                        }
                                        span {
                                            {t("Pre-enroll existing members & roles (public keys only; lets existing users post immediately with their account)")}
                                        }
                                    }
                                    label { class: "flex items-start gap-2.5 text-xs text-text cursor-pointer select-none",
                                        input {
                                            r#type: "checkbox",
                                            class: "mt-0.5 rounded border-border",
                                            checked: *import_include_topics.read(),
                                            onchange: move |evt| import_include_topics.set(evt.checked()),
                                        }
                                        span {
                                            {t("Import topic & reply history (uncheck for template-only clone)")}
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        div { class: "space-y-4",

                    div { class: "rounded-xl border border-accent/35 bg-accent/10 p-3 space-y-1.5 text-xs",
                        if let Some(ref topic_name) = *origin_topic.read() {
                            p { class: "font-semibold text-text",
                                {tf(
                                    "No \"{topic}\" forum is listed yet — you are creating a new one and will become its owner.",
                                    &[("topic", topic_name)],
                                )}
                            }
                        }
                        p { class: "font-semibold text-accent",
                            {t("Your role as forum owner")}
                        }
                        ul { class: "list-disc pl-4 space-y-1 text-[11px] text-text-muted leading-relaxed",
                            li {
                                {t("Structure & moderation: you manage sections, rules, and moderators, and can transfer ownership at any time.")}
                            }
                            li {
                                {t("Visibility: create a public forum (optionally listed in Explore under Forum Settings → Public Directory) or a private invite-only E2E forum.")}
                            }
                            li {
                                {t("Keys on this device: back up your 24-word recovery phrase — nobody can recover or manage your forum key for you.")}
                            }
                        }
                    }

                    div {
                        div { class: "flex items-center justify-between mb-1",
                            label {
                                r#for: "create-board-name",
                                class: "block text-sm font-medium text-text",
                                {t("Forum Name")}
                            }
                            span {
                                class: if board_name.read().len() > 100 { "text-xs text-red-400" } else { "text-xs text-text-muted" },
                                {tf("{used}/100 bytes", &[("used", &board_name.read().len().to_string())])}
                            }
                        }
                        input {
                            id: "create-board-name",
                            name: "board_name",
                            class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50 focus:border-accent",
                            dir: "auto",
                            value: "{board_name}",
                            placeholder: t("Enter forum name"),
                            oninput: move |evt| board_name.set(evt.value().to_string())
                        }
                    }

                    if !profiles.is_empty() {
                        div {
                            label {
                                r#for: "create-board-identity",
                                class: "block text-sm font-medium text-text mb-1",
                                {t("Identity")}
                            }
                            select {
                                id: "create-board-identity",
                                name: "board_identity",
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
                            label {
                                r#for: "create-board-nickname",
                                class: "block text-sm font-medium text-text",
                                {t("Your Nickname")}
                            }
                            span {
                                class: if nickname.read().len() > 50 { "text-xs text-red-400" } else { "text-xs text-text-muted" },
                                {tf("{used}/50 bytes", &[("used", &nickname.read().len().to_string())])}
                            }
                        }
                        input {
                            id: "create-board-nickname",
                            name: "nickname",
                            class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50 focus:border-accent",
                            dir: "auto",
                            value: "{nickname}",
                            placeholder: t("Enter your nickname"),
                            oninput: move |evt| nickname.set(evt.value().to_string())
                        }
                        if crate::components::open_join_modal::looks_like_pasted_id_or_url(&nickname.read(), None) {
                            p { class: "mt-1.5 text-[11px] text-amber-400 bg-amber-500/10 border border-amber-500/30 rounded-lg px-2.5 py-1.5",
                                {t("Looks like you pasted an ID or link instead of a nickname.")}
                            }
                        }
                    }

                    div { class: "space-y-1.5",
                        div { class: "flex items-center justify-between gap-2",
                            label { class: "flex items-start gap-3 cursor-pointer flex-1 min-w-0",
                                input {
                                    id: "create-board-private",
                                    name: "is_private",
                                    r#type: "checkbox",
                                    class: "mt-0.5 w-4 h-4 rounded border-border text-accent focus:ring-accent/50",
                                    checked: *is_private.read(),
                                    onchange: move |evt| {
                                        is_private.set(evt.checked());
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
                                button {
                                    r#type: "button",
                                    class: "p-1 rounded-md text-accent hover:bg-surface transition-colors inline-flex items-center justify-center flex-shrink-0",
                                    title: t("About public forum listing"),
                                    aria_label: t("About public forum listing"),
                                    onclick: move |_| {
                                        let cur = *public_note_info.peek();
                                        public_note_info.set(!cur);
                                    },
                                    crate::components::icons::Ld {
                                        icon: dioxus_free_icons::icons::ld_icons::LdInfo,
                                        size: 15,
                                        class: "text-accent",
                                    }
                                }
                            }
                        }
                        if !*is_private.read() && *public_note_info.read() {
                            p { class: "text-xs text-text-muted pt-1 border-t border-border/60",
                                {t("New public forums are not listed automatically. Once ready, you can publish this forum to Explore in Forum Settings with Proof-of-Work and an optional GhostKey.")}
                            }
                        }
                    }

                    details { class: "pt-1 border-t border-border/60",
                        summary { class: "text-xs text-text-muted hover:text-text cursor-pointer select-none",
                            {t("Advanced key isolation")}
                        }
                        label { class: "flex items-start gap-3 cursor-pointer mt-2.5",
                            input {
                                id: "create-board-standalone",
                                name: "standalone_board",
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
                    }
                }

                // Footer
                div { class: "px-6 py-4 border-t border-border flex justify-end gap-3",
                    button {
                        class: "px-4 py-2 text-sm text-text-muted hover:text-text hover:bg-surface rounded-lg transition-colors",
                        onclick: move |_| {
                            error_msg.set(None);
                            CREATE_BOARD_MODAL.with_mut(|modal| {
                                modal.show = false;
                            });
                        },
                        {t("Cancel")}
                    }
                    if *import_mode.read() {
                        button {
                            class: "px-4 py-2 bg-accent hover:bg-accent-hover text-white text-sm font-medium rounded-lg transition-colors disabled:opacity-50",
                            disabled: import_verified.read().as_ref().is_none_or(|s| s.payload.portable.is_none()),
                            onclick: import_archive_board,
                            {t("Import Forum")}
                        }
                    } else {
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
}
