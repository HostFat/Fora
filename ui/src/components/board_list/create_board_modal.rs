use crate::components::app::{mark_needs_sync, BOARDS, CREATE_BOARD_MODAL};
use dioxus::prelude::*;
use ed25519_dalek::SigningKey;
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

    let create_board = move |_| {
        use dioxus::logger::tracing::info;
        info!("🔵 Create board button clicked");

        let name = board_name.read().clone();
        if name.trim().is_empty() {
            error_msg.set(Some("Board name cannot be empty".to_string()));
            return;
        }
        if name.len() > 100 {
            error_msg.set(Some(
                "The board name must be at most 100 bytes; non-Latin text uses more bytes per character."
                    .to_string(),
            ));
            return;
        }

        let nick = nickname.read().clone();
        if nick.trim().is_empty() {
            error_msg.set(Some("Nickname cannot be empty".to_string()));
            return;
        }
        if nick.len() > 50 {
            error_msg.set(Some(
                "The nickname must be at most 50 bytes; non-Latin text uses more bytes per character."
                    .to_string(),
            ));
            return;
        }

        error_msg.set(None);
        info!("🔵 Board name: {}", name);

        // The owner key stays unique per board; the profile key may be reused.
        info!("🔵 Generating owner key...");
        let owner_sk = SigningKey::generate(&mut rand::thread_rng());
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
                _ => crate::board_data::IdentityProfile::new(
                    nick.clone(),
                    SigningKey::generate(&mut rand::thread_rng()),
                ),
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
            "🔵 Creating {} board with nickname: {}",
            if private { "private" } else { "public" },
            nick
        );

        // Create board and get the key
        info!("🔵 About to call create_new_board_with_identity...");
        let new_board_key = BOARDS.with_mut(|boards| {
            boards.create_new_board_with_identity(
                owner_sk,
                profile,
                identity_mode,
                name,
                nick,
                private,
            )
        });
        info!("🔵 Board created with key: {:?}", new_board_key);

        // Navigate to board URL using hash (modal is outside Router context)
        info!("🔵 Navigating to new board...");
        let board_id = bs58::encode(new_board_key.as_bytes()).into_string();
        if let Some(win) = window() {
            let _ = win.location().set_hash(&format!("/board/{}", board_id));
        }
        info!("🔵 Navigation triggered");

        // Mark board as needing sync (this will trigger use_effect in app.rs)
        info!("🔵 Marking board for synchronization...");
        mark_needs_sync(new_board_key);
        info!("🔵 Board marked for sync");
        crate::components::app::toasts::show("Board created. Publishing it now…");

        // Reset and close modal
        info!("🔵 Resetting form fields...");
        board_name.set(String::new());
        nickname.set(String::new());
        is_private.set(false);
        selected_profile.set(0);
        same_identity.set(false);
        info!("🔵 Closing modal...");
        CREATE_BOARD_MODAL.with_mut(|modal| {
            modal.show = false;
        });
        info!("🔵 Modal closed");
        info!("🔵 Create board handler completed successfully");
    };

    let is_open = CREATE_BOARD_MODAL.read().show;
    let profiles = BOARDS.read().profiles.clone();

    if !is_open {
        return rsx! {};
    }

    rsx! {
        // Backdrop + Modal wrapper (clicking outside the card closes the modal)
        div {
            class: "fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4",
            onclick: move |_| {
                CREATE_BOARD_MODAL.with_mut(|modal| {
                    modal.show = false;
                });
            },
            div {
                class: "bg-panel border border-border rounded-xl shadow-xl max-w-md w-full",
                onclick: move |e| e.stop_propagation(),

                // Header
                div { class: "px-6 py-4 border-b border-border",
                    h2 { class: "text-lg font-semibold text-text", "Create New Board" }
                }

                // Body
                div { class: "px-6 py-4 space-y-4",
                    // Error message
                    if let Some(err) = error_msg.read().as_ref() {
                        div { class: "p-3 bg-error-bg border border-red-200 dark:border-red-800 rounded-lg text-sm text-red-700 dark:text-red-400",
                            "{err}"
                        }
                    }

                    div {
                        div { class: "flex items-center justify-between mb-1",
                            label { class: "block text-sm font-medium text-text", "Board Name" }
                            span {
                                class: if board_name.read().len() > 100 { "text-xs text-red-400" } else { "text-xs text-text-muted" },
                                "{board_name.read().len()}/100 bytes"
                            }
                        }
                        input {
                            class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50 focus:border-accent",
                            dir: "auto",
                            value: "{board_name}",
                            placeholder: "Enter board name",
                            oninput: move |evt| board_name.set(evt.value().to_string())
                        }
                    }

                    div {
                        label { class: "block text-sm font-medium text-text mb-1", "Identity" }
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
                            option { value: "0", "New identity (unlinkable)" }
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
                                        span { class: "text-sm text-text", "Unlinkable identity here" }
                                        span { class: "text-xs text-text-muted",
                                            "A key derived from the profile signs on this board. The key link to your other boards is hidden."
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
                                        span { class: "text-sm text-text", "Same identity here (linkable)" }
                                        span { class: "text-xs text-amber-300",
                                            "The profile's root key signs here, so anyone who sees it on a public board can link this private board to you."
                                        }
                                    }
                                }
                            }
                        }
                        p { class: "text-xs text-text-muted mt-1",
                            "A derived identity hides the key link, but the same nickname on a public board can still link you. Your node, IP address, timing and device can also correlate activity."
                        }
                    }

                    div {
                        div { class: "flex items-center justify-between mb-1",
                            label { class: "block text-sm font-medium text-text", "Your Nickname" }
                            span {
                                class: if nickname.read().len() > 50 { "text-xs text-red-400" } else { "text-xs text-text-muted" },
                                "{nickname.read().len()}/50 bytes"
                            }
                        }
                        input {
                            class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50 focus:border-accent",
                            dir: "auto",
                            value: "{nickname}",
                            placeholder: "Enter your nickname",
                            oninput: move |evt| nickname.set(evt.value().to_string())
                        }
                    }

                    label { class: "flex items-start gap-3 cursor-pointer",
                        input {
                            r#type: "checkbox",
                            class: "mt-0.5 w-4 h-4 rounded border-border text-accent focus:ring-accent/50",
                            checked: *is_private.read(),
                            onchange: move |evt| is_private.set(evt.checked()),
                        }
                        div { class: "flex flex-col",
                            span { class: "text-sm text-text", "Private board" }
                            span { class: "text-xs text-text-muted",
                                "The board name and posts are encrypted: only invited members can read them."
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
                        "Cancel"
                    }
                    button {
                        class: "px-4 py-2 bg-accent hover:bg-accent-hover text-white text-sm font-medium rounded-lg transition-colors",
                        onclick: create_board,
                        "Create Board"
                    }
                }
            }
        }
    }
}
