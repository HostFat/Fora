use crate::components::app::{mark_needs_sync, BOARDS};
use crate::i18n::{t, tf};
use crate::util::pow_miner::{IDENTITY_POW_PRESETS, POST_POW_PRESETS};
use dioxus::logger::tracing::*;
use dioxus::prelude::*;
use freenet_scaffold::ComposableState;
use fora_core::board_state::configuration::{
    AuthorizedConfigurationV1, Configuration, EditHistoryPolicy,
};
use fora_core::board_state::identity_proof::{MAX_IDENTITY_POW_BITS, MAX_POST_POW_BITS};
use fora_core::board_state::privacy::PrivacyMode;
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1Delta};
use fora_core::crypto::KeySetId;

/// Concise human-readable entry policy summary for non-owner read-only settings.
pub fn entry_policy_summary(config: &Configuration) -> String {
    let is_public = config.privacy_mode == PrivacyMode::Public;
    let usd = config.ghostkey_bypass_min_usd.unwrap_or(1).max(1);
    let usd_str = usd.to_string();
    let base = if !is_public {
        if config.ghostkey_only_join {
            tf("Invite-only + GhostKey ≥ ${usd}", &[("usd", &usd_str)])
        } else {
            t("Invite-only")
        }
    } else if config.open_join_enabled && config.ghostkey_only_join {
        tf("Open public join (GhostKey ≥ ${usd})", &[("usd", &usd_str)])
    } else if config.open_join_enabled {
        if config.min_identity_pow_bits == 0 {
            t("Open public join (no PoW required)")
        } else if let Some(bypass) = config.ghostkey_bypass_min_usd {
            tf(
                "Open public join ({bits}-bit PoW or GhostKey ≥ ${usd})",
                &[
                    ("bits", &config.min_identity_pow_bits.to_string()),
                    ("usd", &bypass.to_string()),
                ],
            )
        } else {
            tf(
                "Open public join ({bits}-bit identity PoW)",
                &[("bits", &config.min_identity_pow_bits.to_string())],
            )
        }
    } else if config.ghostkey_only_join {
        tf("Invite-only + GhostKey ≥ ${usd}", &[("usd", &usd_str)])
    } else {
        t("Invite-only")
    };
    if config.min_post_pow_bits > 0 {
        tf(
            "{base} · {bits}-bit posting PoW",
            &[
                ("base", &base),
                ("bits", &config.min_post_pow_bits.to_string()),
            ],
        )
    } else {
        base
    }
}

fn apply_config_change(
    board_vk: KeySetId,
    config: Configuration,
    is_owner: bool,
    change: impl FnOnce(&mut Configuration),
) {
    if !is_owner {
        return;
    }
    let owner_key = board_vk;
    let signing_data = BOARDS.with(|boards| {
        boards
            .map
            .get(&owner_key)
            .map(|board| (board.owner_key().clone(), board.board_state.clone()))
    });
    let Some((self_sk, parent_state)) = signing_data else {
        error!("Board state not found for current board");
        return;
    };

    let mut new_config = config;
    change(&mut new_config);
    new_config.configuration_version += 1;
    new_config.updated_at = crate::util::get_current_system_time();

    // Sign locally with the owner key. The delegate may hold the
    // profile key after a reload, which fails verification.
    let authorized = AuthorizedConfigurationV1::new(new_config, &self_sk);
    let delta = ChatBoardStateV1Delta {
        configuration: Some(authorized),
        ..Default::default()
    };
    let result = BOARDS.with_mut(|boards| {
        let Some(board_data) = boards.map.get_mut(&owner_key) else {
            return Err(t("Forum state not found for current forum"));
        };
        ComposableState::apply_delta(
            &mut board_data.board_state,
            &parent_state,
            &ChatBoardParametersV1 { owner: owner_key },
            &Some(delta),
        )
    });
    match result {
        Ok(()) => {
            crate::components::app::toasts::show(t(
                "Forum settings saved. Syncing with the network…",
            ));
            mark_needs_sync(owner_key);
        }
        Err(error) => {
            error!("Failed to change board features: {error}");
            crate::components::app::toasts::show_error(tf(
                "Forum settings: {error}",
                &[("error", &error)],
            ));
        }
    }
}

/// Shared GhostKey minimum USD threshold preset buttons + custom input.
#[component]
fn GhostKeyMinUsdSelector(
    board_vk: KeySetId,
    config: Configuration,
    is_owner: bool,
    mut custom_usd: Signal<String>,
    current_usd: u32,
    key_prefix: &'static str,
    id_prefix: &'static str,
    container_class: &'static str,
    label_class: &'static str,
) -> Element {
    rsx! {
        div { class: "{container_class}",
            span { class: "{label_class}", {t("Minimum GhostKey value:")} }
            for preset_usd in [1u32, 5, 10, 20] {
                {
                    let cfg_preset = config.clone();
                    let active = current_usd == preset_usd;
                    rsx! {
                        button {
                            key: "{key_prefix}-{preset_usd}",
                            r#type: "button",
                            disabled: !is_owner,
                            class: if active {
                                "px-2 py-0.5 rounded bg-accent text-white text-[11px] font-medium"
                            } else {
                                "px-2 py-0.5 rounded bg-surface border border-border text-text hover:bg-surface-hover text-[11px]"
                            },
                            onclick: move |_| {
                                custom_usd.set(preset_usd.to_string());
                                apply_config_change(
                                    board_vk,
                                    cfg_preset.clone(),
                                    is_owner,
                                    move |c| {
                                        c.ghostkey_bypass_min_usd = Some(preset_usd);
                                    },
                                );
                            },
                            "${preset_usd}+"
                        }
                    }
                }
            }
            div { class: "inline-flex items-center gap-1",
                span { class: "text-xs text-text-muted", "$" }
                input {
                    id: "{id_prefix}{key_prefix}-custom-usd",
                    name: "ghostkey_custom_usd",
                    aria_label: t("Minimum GhostKey value:"),
                    r#type: "number",
                    min: "1",
                    max: "10000",
                    disabled: !is_owner,
                    class: "w-16 px-2 py-0.5 rounded bg-surface border border-border text-xs text-text",
                    value: "{custom_usd}",
                    oninput: move |evt| custom_usd.set(evt.value()),
                }
                button {
                    r#type: "button",
                    disabled: !is_owner,
                    class: "px-2 py-0.5 rounded bg-surface hover:bg-surface-hover border border-border text-[11px] text-accent font-medium",
                    onclick: move |_| {
                        let parsed = custom_usd
                            .peek()
                            .trim()
                            .parse::<u32>()
                            .unwrap_or(1)
                            .max(1);
                        custom_usd.set(parsed.to_string());
                        apply_config_change(
                            board_vk,
                            config.clone(),
                            is_owner,
                            move |c| {
                                c.ghostkey_bypass_min_usd = Some(parsed);
                            },
                        );
                    },
                    {t("Apply")}
                }
            }
        }
    }
}

/// Owner switches for reactions, auto-moderated topics, and personal 1-to-1 invites.
#[component]
pub fn BoardFeatureSwitchesField(
    board_vk: KeySetId,
    config: Configuration,
    is_owner: bool,
    #[props(default = false)] is_modal: bool,
) -> Element {
    let id_prefix = if is_modal { "modal-" } else { "" };
    let reactions_enabled = config.reactions_enabled;
    let auto_moderated_topics = config.auto_moderated_topics;
    let personal_invites_enabled = config.personal_invites_enabled;
    let avatars_enabled = config.avatars_enabled;
    let edit_history_policy = config.edit_history_policy;

    let split_owner_info = BOARDS.read().map.get(&board_vk).and_then(|board| {
        if board.spectator || !board.is_active_owner() {
            return None;
        }
        let self_id = fora_core::board_state::member::MemberId::from(&board.self_sk.verifying_key());
        let is_split = self_id != board.current_owner_id();
        let effective = board.board_state.effective_owner_display_badge();
        if !is_split
            && effective == fora_core::board_state::configuration::OwnerDisplayBadge::Unset
        {
            return None;
        }
        let shown = !matches!(
            effective,
            fora_core::board_state::configuration::OwnerDisplayBadge::Hidden
        );
        Some((self_id, shown))
    });

    let cfg_reactions = config.clone();
    let cfg_auto = config.clone();
    let cfg_invites = config.clone();
    let cfg_avatars = config.clone();
    let cfg_owner_badge = config.clone();
    let cfg_edit_visible = config.clone();
    let cfg_edit_hidden = config.clone();
    let cfg_edit_purged = config;

    rsx! {
        div { class: "space-y-3",
            label { class: "flex items-start gap-3 cursor-pointer",
                input {
                    id: "{id_prefix}board-feature-reactions",
                    name: "reactions_enabled",
                    r#type: "checkbox",
                    checked: reactions_enabled,
                    disabled: !is_owner,
                    class: "mt-1",
                    onchange: move |_| {
                        apply_config_change(board_vk, cfg_reactions.clone(), is_owner, |c| {
                            c.reactions_enabled = !c.reactions_enabled;
                        });
                    },
                }
                div {
                    span { class: "block text-sm font-medium text-text", {t("Reactions")} }
                    span { class: "block text-xs text-text-muted",
                        {t("Posts and replies accept emoji reactions. Turning it off hides the picker and every existing reaction; the actions stay in the forum and come back when it is turned on again.")}
                    }
                }
            }
            label { class: "flex items-start gap-3 cursor-pointer",
                input {
                    id: "{id_prefix}board-feature-auto-moderated",
                    name: "auto_moderated_topics",
                    r#type: "checkbox",
                    checked: auto_moderated_topics,
                    disabled: !is_owner,
                    class: "mt-1",
                    onchange: move |_| {
                        apply_config_change(board_vk, cfg_auto.clone(), is_owner, |c| {
                            c.auto_moderated_topics = !c.auto_moderated_topics;
                        });
                    },
                }
                div {
                    span { class: "block text-sm font-medium text-text", {t("Auto-moderated topics by default")} }
                    span { class: "block text-xs text-text-muted",
                        {t("Sections allow topic authors to delete replies and set a higher per-topic posting PoW unless overridden. The composer option stays unchecked by default, and the contract rejects a flagged topic where the setting is off.")}
                    }
                }
            }
            label { class: "flex items-start gap-3 cursor-pointer",
                input {
                    id: "{id_prefix}board-feature-personal-invites",
                    name: "personal_invites_enabled",
                    r#type: "checkbox",
                    checked: personal_invites_enabled,
                    disabled: !is_owner,
                    class: "mt-1",
                    onchange: move |_| {
                        apply_config_change(board_vk, cfg_invites.clone(), is_owner, |c| {
                            c.personal_invites_enabled = !c.personal_invites_enabled;
                        });
                    },
                }
                div {
                    span { class: "block text-sm font-medium text-text", {t("Personal 1-to-1 invites")} }
                    span { class: "block text-xs text-text-muted",
                        {t("Allow any member to generate personal 1-to-1 invite links from the Members page.")}
                    }
                }
            }
            label { class: "flex items-start gap-3 cursor-pointer",
                input {
                    id: "{id_prefix}board-feature-avatars",
                    name: "avatars_enabled",
                    r#type: "checkbox",
                    checked: avatars_enabled,
                    disabled: !is_owner,
                    class: "mt-1",
                    onchange: move |_| {
                        apply_config_change(board_vk, cfg_avatars.clone(), is_owner, |c| {
                            c.avatars_enabled = !c.avatars_enabled;
                        });
                    },
                }
                div {
                    span { class: "block text-sm font-medium text-text", {t("Custom user avatars")} }
                    span { class: "block text-xs text-text-muted",
                        {t("Off by default. Lets members upload a small per-forum avatar (auto-cropped to 128×128 WebP, max 32 KiB) stored on Freenet. Turning this off immediately falls back to identicons for everyone.")}
                    }
                }
            }
            if let Some((owner_self_id, owner_badge_shown)) = split_owner_info {
                label { class: "flex items-start gap-3 cursor-pointer",
                    input {
                        id: "{id_prefix}board-feature-owner-badge",
                        name: "owner_display_badge",
                        r#type: "checkbox",
                        checked: owner_badge_shown,
                        disabled: !is_owner,
                        class: "mt-1",
                        onchange: move |_| {
                            apply_config_change(board_vk, cfg_owner_badge.clone(), is_owner, |c| {
                                c.owner_display_badge = if owner_badge_shown {
                                    fora_core::board_state::configuration::OwnerDisplayBadge::Hidden
                                } else {
                                    fora_core::board_state::configuration::OwnerDisplayBadge::Member(
                                        owner_self_id,
                                    )
                                };
                            });
                        },
                    }
                    div {
                        span { class: "block text-sm font-medium text-text",
                            {t("Show Owner badge on my profile")}
                        }
                        span { class: "block text-xs text-text-muted",
                            {t("On by default. Displays the Owner badge under your nickname in topics and the Members list. Turn off to appear only as an Admin to other users while keeping full owner permissions.")}
                        }
                    }
                }
            }

            // Owner-only Edit History policy (3 modes: Visible, Hidden in UI, Purged on Freenet)
            div { class: "pt-2 border-t border-border/50 space-y-2",
                div {
                    span { class: "block text-sm font-medium text-text", {t("Edit history")} }
                    span { class: "block text-xs text-text-muted",
                        {t("Choose how previous versions of edited topics and replies are handled. Edited posts always keep the \"edited\" indicator.")}
                    }
                }
                div { class: "space-y-1.5",
                    button {
                        r#type: "button",
                        disabled: !is_owner,
                        class: if edit_history_policy == EditHistoryPolicy::Visible {
                            "w-full text-start rounded-lg border border-accent bg-accent-soft px-3 py-2 transition-colors disabled:opacity-60"
                        } else {
                            "w-full text-start rounded-lg border border-border bg-surface hover:bg-surface-hover px-3 py-2 transition-colors disabled:opacity-60"
                        },
                        onclick: move |_| {
                            if edit_history_policy == EditHistoryPolicy::Visible {
                                return;
                            }
                            apply_config_change(board_vk, cfg_edit_visible.clone(), is_owner, |c| {
                                c.edit_history_policy = EditHistoryPolicy::Visible;
                            });
                        },
                        span { class: "block text-xs font-semibold text-text",
                            {t("Visible to everyone (default)")}
                        }
                        span { class: "block text-[11px] text-text-muted mt-0.5",
                            {t("Previous edit versions remain stored on Freenet and anyone can inspect them.")}
                        }
                    }
                    button {
                        r#type: "button",
                        disabled: !is_owner,
                        class: if edit_history_policy == EditHistoryPolicy::HiddenInUi {
                            "w-full text-start rounded-lg border border-accent bg-accent-soft px-3 py-2 transition-colors disabled:opacity-60"
                        } else {
                            "w-full text-start rounded-lg border border-border bg-surface hover:bg-surface-hover px-3 py-2 transition-colors disabled:opacity-60"
                        },
                        onclick: move |_| {
                            if edit_history_policy == EditHistoryPolicy::HiddenInUi {
                                return;
                            }
                            apply_config_change(board_vk, cfg_edit_hidden.clone(), is_owner, |c| {
                                c.edit_history_policy = EditHistoryPolicy::HiddenInUi;
                            });
                        },
                        span { class: "block text-xs font-semibold text-text",
                            {t("Hidden in UI (reversible · visible to owner & admins)")}
                        }
                        span { class: "block text-[11px] text-text-muted mt-0.5",
                            {t("Previous versions stay on Freenet and can be restored anytime. Regular members and spectators see only the \"edited\" badge; owner and admins can still inspect edit history.")}
                        }
                    }
                    button {
                        r#type: "button",
                        disabled: !is_owner,
                        class: if edit_history_policy == EditHistoryPolicy::PurgedOnNetwork {
                            "w-full text-start rounded-lg border border-red-500/60 bg-error-bg px-3 py-2 transition-colors disabled:opacity-60"
                        } else {
                            "w-full text-start rounded-lg border border-border bg-surface hover:bg-surface-hover px-3 py-2 transition-colors disabled:opacity-60"
                        },
                        onclick: move |_| {
                            if edit_history_policy == EditHistoryPolicy::PurgedOnNetwork {
                                return;
                            }
                            let cfg_confirm = cfg_edit_purged.clone();
                            crate::components::confirm_modal::ask_confirm(
                                t("Permanently delete edit history from Freenet?"),
                                t("Previous edit versions will be permanently and irreversibly deleted from Freenet state. Once deleted, they will no longer be visible to anyone — not even the forum owner or admins — and cannot be recovered even if you switch back to Visible later. Edited posts will still show the \"edited\" indicator. Older topics are purged progressively as they are edited or updated (or via the manual purge button on a topic)."),
                                t("Delete edit history"),
                                move || {
                                    apply_config_change(board_vk, cfg_confirm.clone(), is_owner, |c| {
                                        c.edit_history_policy = EditHistoryPolicy::PurgedOnNetwork;
                                    });
                                },
                            );
                        },
                        span { class: if edit_history_policy == EditHistoryPolicy::PurgedOnNetwork {
                            "block text-xs font-semibold text-danger-fg"
                        } else {
                            "block text-xs font-semibold text-text"
                        },
                            {t("Deleted from Freenet (irreversible)")}
                        }
                        span { class: "block text-[11px] text-text-muted mt-0.5",
                            {t("Permanently removes superseded edit versions and overwritten text/images from Freenet for everyone, including owner and admins. The \"edited\" indicator always remains visible.")}
                        }
                    }
                }
            }
        }
    }
}

/// Shareable public link card for public forums (read-only preview and optional open join).
#[component]
pub fn PublicForumLinkCard(
    board_vk: KeySetId,
    open_join_enabled: bool,
    #[props(default = false)] is_modal: bool,
) -> Element {
    let id_prefix = if is_modal { "modal-" } else { "" };
    let mut copied = use_signal(|| false);
    let preview_link = crate::util::freenet_open_url(&format!(
        "/view/{}",
        bs58::encode(board_vk.as_bytes()).into_string()
    ));
    let copy_link = preview_link.clone();
    let heading = if open_join_enabled {
        t("Public forum link (read & join)")
    } else {
        t("Public preview link (read-only)")
    };
    let description = if open_join_enabled {
        t("Share this link so anyone can read the forum and click Join Forum to enter — no invite link required.")
    } else {
        t("Share this link for read-only preview. New members still need an invite link to join.")
    };

    let link_input_id = format!(
        "{id_prefix}public-forum-link-{}",
        bs58::encode(board_vk.as_bytes()).into_string()
    );

    rsx! {
        div { class: "rounded-lg border border-accent/30 bg-accent/5 p-3 space-y-2",
            div { class: "space-y-0.5",
                label {
                    r#for: "{link_input_id}",
                    class: "block text-xs font-semibold text-text",
                    "{heading}"
                }
                p { class: "text-[11px] text-text-muted",
                    "{description}"
                }
            }
            div { class: "flex items-center gap-2",
                input {
                    id: "{link_input_id}",
                    name: "public_forum_link",
                    r#type: "text",
                    readonly: true,
                    class: "flex-1 min-w-0 px-2.5 py-1.5 bg-surface border border-border rounded-lg text-text text-xs font-mono cursor-text select-all",
                    value: "{preview_link}",
                }
                button {
                    r#type: "button",
                    class: "px-3 py-1.5 bg-accent hover:bg-accent/85 text-white text-xs font-medium rounded-lg transition-colors flex-shrink-0",
                    onclick: move |_| {
                        crate::util::copy_to_clipboard(&copy_link);
                        copied.set(true);
                        crate::components::app::toasts::show(t("Public forum link copied."));
                    },
                    {if *copied.read() { t("Copied!") } else { t("Copy") }}
                }
            }
        }
    }
}

/// Owner settings for Entry Policy, Identity PoW / GhostKey bypass, and Posting PoW.
#[component]
pub fn BoardEntryPolicyField(
    board_vk: KeySetId,
    config: Configuration,
    is_owner: bool,
    #[props(default = false)] is_modal: bool,
) -> Element {
    let id_prefix = if is_modal { "modal-" } else { "" };
    let custom_usd = use_signal(|| {
        config
            .ghostkey_bypass_min_usd
            .unwrap_or(1)
            .max(1)
            .to_string()
    });
    let mut pending_open_mode = use_signal(|| Option::<String>::None);
    let mut pending_close_mode = use_signal(|| Option::<String>::None);
    let mut oj_action_busy = use_signal(|| false);
    let is_public = config.privacy_mode == PrivacyMode::Public;
    let open_join_enabled = config.open_join_enabled;
    let open_join_epoch = config.open_join_epoch;
    let grandfathered_bucket_count = config.open_join_grandfathered_roots.len();
    let min_identity_pow_bits = config.min_identity_pow_bits;
    let require_pow_for_invites = config.require_pow_for_invites;
    let ghostkey_bypass_min_usd = config.ghostkey_bypass_min_usd;
    let ghostkey_only_join = config.ghostkey_only_join;
    let allow_invites_without_ghostkey = config.allow_invites_without_ghostkey;
    let min_post_pow_bits = config.min_post_pow_bits;
    let ghostkey_bypasses_post_pow = config.ghostkey_bypasses_post_pow;

    let entry_mode = if !is_public {
        if ghostkey_only_join {
            "invite_ghostkey"
        } else {
            "invite_only"
        }
    } else if open_join_enabled && ghostkey_only_join {
        "open_ghostkey"
    } else if open_join_enabled {
        "open_pow"
    } else if ghostkey_only_join {
        "invite_ghostkey"
    } else {
        "invite_only"
    };

    let cfg_entry_mode = config.clone();
    let cfg_entry_confirm = config.clone();
    let cfg_id_pow = config.clone();
    let cfg_req_inv = config.clone();
    let cfg_allow_inv_no_gk = config.clone();
    let cfg_gk_toggle = config.clone();
    let cfg_gk_usd = config.clone();
    let cfg_post_pow = config.clone();
    let cfg_gk_post = config;

    let pending_open_val = if open_join_enabled || !is_public {
        None
    } else {
        pending_open_mode.read().clone()
    };
    let pending_close_val = if !open_join_enabled || !is_public {
        None
    } else {
        pending_close_mode.read().clone()
    };
    let close_is_gk = pending_close_val.as_deref() == Some("invite_ghostkey");
    let displayed_entry_mode = pending_open_val
        .as_deref()
        .or(pending_close_val.as_deref())
        .unwrap_or(entry_mode);

    rsx! {
        div { class: "space-y-3",
            p { class: "text-xs text-text-muted",
                {t("Choose who can join this forum (invites, Identity PoW / Viso, or GhostKey-only) and whether posting requires BLAKE3 Proof-of-Work.")}
            }

            // Unified entry policy dropdown
            div { class: "space-y-1.5",
                label {
                    r#for: "{id_prefix}board-entry-policy-select",
                    class: "block text-xs font-medium text-text",
                    {t("Forum entry policy")}
                }
                select {
                    id: "{id_prefix}board-entry-policy-select",
                    name: "entry_policy",
                    class: "w-full sm:max-w-md px-2.5 py-1.5 rounded-lg bg-surface border border-border text-xs text-text",
                    value: "{displayed_entry_mode}",
                    disabled: !is_owner,
                    onchange: move |evt| {
                        let mode = evt.value();
                        if !open_join_enabled && (mode == "open_pow" || mode == "open_ghostkey") {
                            pending_close_mode.set(None);
                            pending_open_mode.set(Some(mode));
                            return;
                        }
                        if open_join_enabled && is_public && (mode == "invite_only" || mode == "invite_ghostkey") {
                            pending_open_mode.set(None);
                            pending_close_mode.set(Some(mode));
                            return;
                        }
                        pending_open_mode.set(None);
                        pending_close_mode.set(None);
                        let usd_val = custom_usd
                            .peek()
                            .trim()
                            .parse::<u32>()
                            .unwrap_or(1)
                            .max(1);
                        apply_config_change(
                            board_vk,
                            cfg_entry_mode.clone(),
                            is_owner,
                            move |c| match mode.as_str() {
                                "open_pow" => {
                                    c.open_join_enabled = true;
                                    c.ghostkey_only_join = false;
                                    c.allow_invites_without_ghostkey = false;
                                    if c.min_identity_pow_bits == 0 {
                                        c.min_identity_pow_bits = 16;
                                    }
                                    if c.ghostkey_bypass_min_usd.is_none() {
                                        c.ghostkey_bypass_min_usd = Some(usd_val);
                                    }
                                }
                                "open_ghostkey" => {
                                    c.open_join_enabled = true;
                                    c.ghostkey_only_join = true;
                                    if c.ghostkey_bypass_min_usd.is_none() {
                                        c.ghostkey_bypass_min_usd = Some(usd_val);
                                    }
                                }
                                "invite_ghostkey" => {
                                    c.open_join_enabled = false;
                                    c.ghostkey_only_join = true;
                                    c.allow_invites_without_ghostkey = false;
                                    if c.ghostkey_bypass_min_usd.is_none() {
                                        c.ghostkey_bypass_min_usd = Some(usd_val);
                                    }
                                }
                                _ => {
                                    c.open_join_enabled = false;
                                    c.ghostkey_only_join = false;
                                    c.allow_invites_without_ghostkey = false;
                                }
                            },
                        );
                    },
                    option {
                        value: "invite_only",
                        selected: displayed_entry_mode == "invite_only",
                        {t("Invite-only (no open join)")}
                    }
                    if is_public {
                        option {
                            value: "open_pow",
                            selected: displayed_entry_mode == "open_pow",
                            {t("Open public join — Identity PoW / Viso (optional GhostKey bypass)")}
                        }
                        option {
                            value: "open_ghostkey",
                            selected: displayed_entry_mode == "open_ghostkey",
                            {t("Open public join — GhostKey only (≥ $X required)")}
                        }
                    }
                    option {
                        value: "invite_ghostkey",
                        selected: displayed_entry_mode == "invite_ghostkey",
                        {t("Invite-only + GhostKey required (≥ $X)")}
                    }
                }
                if let Some(pending_mode) = pending_open_val.clone() {
                    div {
                        class: "rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 space-y-2.5 sm:max-w-md",
                        p { class: "text-xs font-semibold text-text",
                            {t("Open join needs active moderation")}
                        }
                        p { class: "text-xs text-text-muted leading-relaxed",
                            {if pending_mode == "open_ghostkey" {
                                t("Anyone with a verified GhostKey certificate meeting the minimum value will be able to join this forum without an invite. You moderate this forum yourself (ban abusive members or appoint moderators) — no moderator is set up for you.")
                            } else {
                                t("Anyone will be able to join this forum by solving a small proof-of-work puzzle (or with a GhostKey certificate). If nobody moderates the forum, spammers can flood topics or member slots until you turn open join off. You moderate this forum yourself (ban abusive members or appoint moderators) — no moderator is set up for you.")
                            }}
                        }
                        div { class: "flex items-center gap-2 flex-wrap",
                            button {
                                r#type: "button",
                                class: "px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-700 text-white text-xs font-medium transition-colors",
                                onclick: move |_| {
                                    let mode = pending_mode.clone();
                                    let usd_val = custom_usd
                                        .peek()
                                        .trim()
                                        .parse::<u32>()
                                        .unwrap_or(1)
                                        .max(1);
                                    pending_open_mode.set(None);
                                    apply_config_change(
                                        board_vk,
                                        cfg_entry_confirm.clone(),
                                        is_owner,
                                        move |c| match mode.as_str() {
                                            "open_ghostkey" => {
                                                c.open_join_enabled = true;
                                                c.ghostkey_only_join = true;
                                                if c.ghostkey_bypass_min_usd.is_none() {
                                                    c.ghostkey_bypass_min_usd = Some(usd_val);
                                                }
                                            }
                                            _ => {
                                                c.open_join_enabled = true;
                                                c.ghostkey_only_join = false;
                                                c.allow_invites_without_ghostkey = false;
                                                if c.min_identity_pow_bits == 0 {
                                                    c.min_identity_pow_bits = 16;
                                                }
                                                if c.ghostkey_bypass_min_usd.is_none() {
                                                    c.ghostkey_bypass_min_usd = Some(usd_val);
                                                }
                                            }
                                        },
                                    );
                                },
                                {t("Let anyone join")}
                            }
                            button {
                                r#type: "button",
                                class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs font-medium text-text transition-colors",
                                onclick: move |_| {
                                    pending_open_mode.set(None);
                                },
                                {t("Cancel")}
                            }
                        }
                    }
                }
                if pending_close_val.is_some() {
                    div {
                        class: "rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 space-y-2.5 sm:max-w-md",
                        p { class: "text-xs font-semibold text-text",
                            {t("What should happen to existing open-join members?")}
                        }
                        p { class: "text-xs text-text-muted leading-relaxed",
                            {t("Existing topics, replies, bans, and invited or promoted full members are always preserved. Choose whether unpromoted open-join members currently in this forum may continue posting:")}
                        }
                        div { class: "flex flex-col gap-2",
                            button {
                                r#type: "button",
                                disabled: *oj_action_busy.read(),
                                class: "w-full text-left px-3 py-2 rounded-lg bg-accent/15 hover:bg-accent/25 border border-accent/40 text-xs font-medium text-text transition-colors disabled:opacity-50",
                                onclick: move |_| {
                                    let is_gk = close_is_gk;
                                    let usd_val = custom_usd
                                        .peek()
                                        .trim()
                                        .parse::<u32>()
                                        .unwrap_or(1)
                                        .max(1);
                                    pending_close_mode.set(None);
                                    oj_action_busy.set(true);
                                    crate::util::safe_spawn_local(async move {
                                        let res = crate::util::open_join::apply_open_join_governance_action(
                                            board_vk,
                                            crate::util::open_join::OpenJoinGovernanceAction::CloseKeepExisting {
                                                ghostkey_only: is_gk,
                                                ghostkey_min_usd: is_gk.then_some(usd_val),
                                            },
                                        )
                                        .await;
                                        oj_action_busy.set(false);
                                        match res {
                                            Ok((kept, _)) => {
                                                crate::components::app::toasts::show(tf(
                                                    "Open join closed. {count} existing open-join member(s) grandfathered to keep posting.",
                                                    &[("count", &kept.to_string())],
                                                ));
                                            }
                                            Err(err) => crate::components::app::toasts::show_error(err),
                                        }
                                    });
                                },
                                {t("Close new joins — keep existing members active (recommended)")}
                            }
                            button {
                                r#type: "button",
                                disabled: *oj_action_busy.read(),
                                class: "w-full text-left px-3 py-2 rounded-lg bg-red-600/15 hover:bg-red-600/25 border border-red-500/40 text-xs font-medium text-red-400 transition-colors disabled:opacity-50",
                                onclick: move |_| {
                                    let is_gk = close_is_gk;
                                    let usd_val = custom_usd
                                        .peek()
                                        .trim()
                                        .parse::<u32>()
                                        .unwrap_or(1)
                                        .max(1);
                                    pending_close_mode.set(None);
                                    oj_action_busy.set(true);
                                    crate::util::safe_spawn_local(async move {
                                        let res = crate::util::open_join::apply_open_join_governance_action(
                                            board_vk,
                                            crate::util::open_join::OpenJoinGovernanceAction::CloseBlockUnpromoted {
                                                ghostkey_only: is_gk,
                                                ghostkey_min_usd: is_gk.then_some(usd_val),
                                            },
                                        )
                                        .await;
                                        oj_action_busy.set(false);
                                        match res {
                                            Ok(_) => {
                                                crate::components::app::toasts::show(t(
                                                    "Open join closed and unpromoted open-join accounts deactivated.",
                                                ));
                                            }
                                            Err(err) => crate::components::app::toasts::show_error(err),
                                        }
                                    });
                                },
                                {t("Close new joins — disable unpromoted open-join members")}
                            }
                            button {
                                r#type: "button",
                                class: "self-start px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs font-medium text-text transition-colors",
                                onclick: move |_| {
                                    pending_close_mode.set(None);
                                },
                                {t("Cancel")}
                            }
                        }
                    }
                }
                p { class: "text-[11px] text-text-muted",
                    {if ghostkey_only_join {
                        t("Only identities backed by a verified Freenet GhostKey certificate meeting the minimum USD value below can join.")
                    } else if open_join_enabled {
                        t("Visitors opening this public forum from Explore or a preview link can click Join Forum directly if their identity meets the PoW or GhostKey bypass below.")
                    } else {
                        t("New members need an invite link from the owner or an authorized member.")
                    }}
                }
                if is_public && is_owner && (open_join_enabled || open_join_epoch > 0 || grandfathered_bucket_count > 0) {
                    details { class: "rounded-lg border border-border bg-surface/50 px-3 py-2 sm:max-w-md",
                        summary { class: "cursor-pointer text-xs font-medium text-text flex items-center justify-between gap-2",
                            span { {t("Anti-spam open-join cleanup")} }
                            span { class: "text-[11px] text-text-muted font-normal",
                                {tf(
                                    "Wave #{epoch}",
                                    &[("epoch", &open_join_epoch.to_string())],
                                )}
                            }
                        }
                        div { class: "mt-2.5 space-y-2",
                            p { class: "text-[11px] text-text-muted leading-relaxed",
                                {t("If a PoW spam wave floods open-join slots, rotate the open-join wave (new cryptographic epoch nonce) and purge unapproved bots across all 64 shards. Invited and promoted full members are never affected.")}
                            }
                            if grandfathered_bucket_count > 0 {
                                p { class: "text-[11px] text-accent",
                                    {tf(
                                        "Merkle snapshot active across {count} shard bucket(s).",
                                        &[("count", &grandfathered_bucket_count.to_string())],
                                    )}
                                }
                            }
                            div { class: "flex flex-wrap items-center gap-2",
                                button {
                                    r#type: "button",
                                    disabled: *oj_action_busy.read(),
                                    class: "px-2.5 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs font-medium text-text transition-colors disabled:opacity-50",
                                    onclick: move |_| {
                                        oj_action_busy.set(true);
                                        crate::util::safe_spawn_local(async move {
                                            let res = crate::util::open_join::apply_open_join_governance_action(
                                                board_vk,
                                                crate::util::open_join::OpenJoinGovernanceAction::GrandfatherAndSetPow {
                                                    min_identity_pow_bits: None,
                                                },
                                            )
                                            .await;
                                            oj_action_busy.set(false);
                                            match res {
                                                Ok((kept, shards)) => {
                                                    crate::components::app::toasts::show(tf(
                                                        "Grandfathered {kept} existing open-join member(s) across {shards} shard(s).",
                                                        &[
                                                            ("kept", &kept.to_string()),
                                                            ("shards", &shards.to_string()),
                                                        ],
                                                    ));
                                                }
                                                Err(err) => crate::components::app::toasts::show_error(err),
                                            }
                                        });
                                    },
                                    {t("Grandfather existing members")}
                                }
                                button {
                                    r#type: "button",
                                    disabled: *oj_action_busy.read(),
                                    class: "px-2.5 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs font-medium text-text transition-colors disabled:opacity-50",
                                    onclick: move |_| {
                                        oj_action_busy.set(true);
                                        crate::util::safe_spawn_local(async move {
                                            let res = crate::util::open_join::apply_open_join_governance_action(
                                                board_vk,
                                                crate::util::open_join::OpenJoinGovernanceAction::RotateAndClean {
                                                    keep_contributors: true,
                                                    keep_open_join_enabled: open_join_enabled,
                                                },
                                            )
                                            .await;
                                            oj_action_busy.set(false);
                                            match res {
                                                Ok((kept, shards)) => {
                                                    crate::components::app::toasts::show(tf(
                                                        "Open-join wave rotated: kept {kept} active contributor(s)/GhostKey member(s), purged bots across {shards} shard(s).",
                                                        &[
                                                            ("kept", &kept.to_string()),
                                                            ("shards", &shards.to_string()),
                                                        ],
                                                    ));
                                                }
                                                Err(err) => crate::components::app::toasts::show_error(err),
                                            }
                                        });
                                    },
                                    {t("Rotate wave & keep contributors")}
                                }
                                button {
                                    r#type: "button",
                                    disabled: *oj_action_busy.read(),
                                    class: "px-2.5 py-1.5 rounded-lg bg-red-600/15 hover:bg-red-600/25 border border-red-500/40 text-xs font-medium text-red-400 transition-colors disabled:opacity-50",
                                    onclick: move |_| {
                                        oj_action_busy.set(true);
                                        crate::util::safe_spawn_local(async move {
                                            let res = crate::util::open_join::apply_open_join_governance_action(
                                                board_vk,
                                                crate::util::open_join::OpenJoinGovernanceAction::RotateAndClean {
                                                    keep_contributors: false,
                                                    keep_open_join_enabled: open_join_enabled,
                                                },
                                            )
                                            .await;
                                            oj_action_busy.set(false);
                                            match res {
                                                Ok((_, shards)) => {
                                                    crate::components::app::toasts::show(tf(
                                                        "Open-join wave rotated and all unpromoted open-join accounts purged across {shards} shard(s).",
                                                        &[("shards", &shards.to_string())],
                                                    ));
                                                }
                                                Err(err) => crate::components::app::toasts::show_error(err),
                                            }
                                        });
                                    },
                                    {t("Rotate wave & purge all unpromoted")}
                                }
                            }
                        }
                    }
                }
            }

            // GhostKey-only specific controls
            if ghostkey_only_join {
                div { class: "pl-4 border-l-2 border-accent/40 space-y-2.5",
                    if let Some(current_usd) = ghostkey_bypass_min_usd {
                        GhostKeyMinUsdSelector {
                            board_vk,
                            config: cfg_gk_usd.clone(),
                            is_owner,
                            custom_usd,
                            current_usd,
                            key_prefix: "gk-only-usd",
                            id_prefix,
                            container_class: "flex items-center gap-2 flex-wrap",
                            label_class: "text-xs font-medium text-text",
                        }
                    }

                    if open_join_enabled {
                        label { class: "flex items-start gap-2.5 cursor-pointer",
                            input {
                                id: "{id_prefix}board-allow-invites-without-ghostkey",
                                name: "allow_invites_without_ghostkey",
                                r#type: "checkbox",
                                checked: allow_invites_without_ghostkey,
                                disabled: !is_owner,
                                class: "mt-0.5",
                                onchange: move |_| {
                                    apply_config_change(
                                        board_vk,
                                        cfg_allow_inv_no_gk.clone(),
                                        is_owner,
                                        |c| {
                                            c.allow_invites_without_ghostkey =
                                                !c.allow_invites_without_ghostkey;
                                        },
                                    );
                                },
                            }
                            div {
                                span { class: "block text-xs font-medium text-text", {t("Allow invite links to bypass GhostKey requirement")} }
                                span { class: "block text-[11px] text-text-muted",
                                    {t("Off by default: even invited members must present a GhostKey meeting the minimum USD value above.")}
                                }
                            }
                        }
                    }
                }
            } else if is_public {
                // Identity PoW + optional GhostKey bypass controls
                div { class: "space-y-1.5 pl-4 border-l-2 border-border/60",
                    label {
                        r#for: "{id_prefix}board-min-identity-pow",
                        class: "block text-xs font-medium text-text",
                        {t("Minimum Identity PoW to join")}
                    }
                    select {
                        id: "{id_prefix}board-min-identity-pow",
                        name: "min_identity_pow_bits",
                        class: "w-full sm:max-w-xs px-2.5 py-1.5 rounded-lg bg-surface border border-border text-xs text-text",
                        value: "{min_identity_pow_bits}",
                        disabled: !is_owner,
                        onchange: move |evt| {
                            if let Ok(bits) = evt.value().parse::<u8>() {
                                let clamped = bits.min(MAX_IDENTITY_POW_BITS);
                                if is_owner && open_join_enabled && clamped > min_identity_pow_bits {
                                    oj_action_busy.set(true);
                                    crate::util::safe_spawn_local(async move {
                                        let res = crate::util::open_join::apply_open_join_governance_action(
                                            board_vk,
                                            crate::util::open_join::OpenJoinGovernanceAction::GrandfatherAndSetPow {
                                                min_identity_pow_bits: Some(clamped),
                                            },
                                        )
                                        .await;
                                        oj_action_busy.set(false);
                                        match res {
                                            Ok((kept, _shards)) => {
                                                crate::components::app::toasts::show(tf(
                                                    "Minimum PoW raised to {bits} bits; {kept} existing member(s) grandfathered.",
                                                    &[
                                                        ("bits", &clamped.to_string()),
                                                        ("kept", &kept.to_string()),
                                                    ],
                                                ));
                                            }
                                            Err(err) => crate::components::app::toasts::show_error(err),
                                        }
                                    });
                                } else {
                                    apply_config_change(
                                        board_vk,
                                        cfg_id_pow.clone(),
                                        is_owner,
                                        move |c| {
                                            c.min_identity_pow_bits = clamped;
                                        },
                                    );
                                }
                            }
                        },
                        for preset in IDENTITY_POW_PRESETS.iter() {
                            option {
                                key: "{preset.bits}",
                                value: "{preset.bits}",
                                selected: preset.bits == min_identity_pow_bits,
                                "{preset.label} ({preset.estimate})"
                            }
                        }
                        option {
                            value: "26",
                            selected: min_identity_pow_bits == 26,
                            {t("Extreme (26 bits · ~1–3 min)")}
                        }
                        option {
                            value: "28",
                            selected: min_identity_pow_bits == 28,
                            {t("Max (28 bits · several min)")}
                        }
                    }
                    p { class: "text-[11px] text-text-muted",
                        {t("Users can raise PoW on an existing identity without changing keys, or use a Viso persona with equal/higher ante PoW.")}
                    }

                    if min_identity_pow_bits > 0 {
                        label { class: "flex items-start gap-2.5 pt-1 cursor-pointer",
                            input {
                                id: "{id_prefix}board-require-pow-for-invites",
                                name: "require_pow_for_invites",
                                r#type: "checkbox",
                                checked: require_pow_for_invites,
                                disabled: !is_owner,
                                class: "mt-0.5",
                                onchange: move |_| {
                                    apply_config_change(
                                        board_vk,
                                        cfg_req_inv.clone(),
                                        is_owner,
                                        |c| {
                                            c.require_pow_for_invites = !c.require_pow_for_invites;
                                        },
                                    );
                                },
                            }
                            div {
                                span { class: "block text-xs font-medium text-text", {t("Also require Identity PoW for invite links")} }
                                span { class: "block text-[11px] text-text-muted",
                                    {t("Off by default so invited members can join immediately without extra PoW.")}
                                }
                            }
                        }
                    }

                    div { class: "pt-1 space-y-2",
                        label { class: "flex items-start gap-2.5 cursor-pointer",
                            input {
                                id: "{id_prefix}board-ghostkey-bypass-join",
                                name: "ghostkey_bypass_join",
                                r#type: "checkbox",
                                checked: ghostkey_bypass_min_usd.is_some(),
                                disabled: !is_owner,
                                class: "mt-0.5",
                                onchange: move |evt| {
                                    let enabled = evt.checked();
                                    let usd_val = custom_usd
                                        .peek()
                                        .trim()
                                        .parse::<u32>()
                                        .unwrap_or(1)
                                        .max(1);
                                    apply_config_change(
                                        board_vk,
                                        cfg_gk_toggle.clone(),
                                        is_owner,
                                        move |c| {
                                            c.ghostkey_bypass_min_usd =
                                                if enabled { Some(usd_val) } else { None };
                                        },
                                    );
                                },
                            }
                            div {
                                span { class: "block text-xs font-medium text-text", {t("Allow GhostKey bypass for joining")} }
                                span { class: "block text-[11px] text-text-muted",
                                    {t("Members with a valid Freenet GhostKey certificate of at least the chosen USD value bypass Identity PoW.")}
                                }
                            }
                        }
                        if let Some(current_usd) = ghostkey_bypass_min_usd {
                            GhostKeyMinUsdSelector {
                                board_vk,
                                config: cfg_gk_usd.clone(),
                                is_owner,
                                custom_usd,
                                current_usd,
                                key_prefix: "gk-usd",
                                id_prefix,
                                container_class: "flex items-center gap-2 flex-wrap pl-5",
                                label_class: "text-[11px] text-text-muted",
                            }
                        }
                    }
                }
            }

            // Board-wide posting PoW (applies to both public and private boards)
            div { class: "space-y-1.5 pt-1",
                label {
                    r#for: "{id_prefix}board-min-post-pow",
                    class: "block text-xs font-medium text-text",
                    {t("Minimum Posting PoW (topics & replies)")}
                }
                select {
                    id: "{id_prefix}board-min-post-pow",
                    name: "min_post_pow_bits",
                    class: "w-full sm:max-w-xs px-2.5 py-1.5 rounded-lg bg-surface border border-border text-xs text-text",
                    value: "{min_post_pow_bits}",
                    disabled: !is_owner,
                    onchange: move |evt| {
                        if let Ok(bits) = evt.value().parse::<u8>() {
                            let clamped = bits.min(MAX_POST_POW_BITS);
                            apply_config_change(
                                board_vk,
                                cfg_post_pow.clone(),
                                is_owner,
                                move |c| {
                                    c.min_post_pow_bits = clamped;
                                },
                            );
                        }
                    },
                    for preset in POST_POW_PRESETS.iter() {
                        option {
                            key: "{preset.bits}",
                            value: "{preset.bits}",
                            selected: preset.bits == min_post_pow_bits,
                            "{preset.label} ({preset.estimate})"
                        }
                    }
                    option {
                        value: "24",
                        selected: min_post_pow_bits == 24,
                        {t("Very High (24 bits · ~20–60s)")}
                    }
                }
                p { class: "text-[11px] text-text-muted",
                    {t("0 = off by default. Owners, admins, and moderators are exempt. Authors of auto-moderated topics can raise or lower PoW for their own discussion above this floor.")}
                }
            }

            if min_post_pow_bits > 0 {
                label { class: "flex items-start gap-2.5 cursor-pointer",
                    input {
                        id: "{id_prefix}board-ghostkey-bypasses-post-pow",
                        name: "ghostkey_bypasses_post_pow",
                        r#type: "checkbox",
                        checked: ghostkey_bypasses_post_pow,
                        disabled: !is_owner,
                        class: "mt-0.5",
                        onchange: move |_| {
                            apply_config_change(
                                board_vk,
                                cfg_gk_post.clone(),
                                is_owner,
                                |c| {
                                    c.ghostkey_bypasses_post_pow =
                                        !c.ghostkey_bypasses_post_pow;
                                },
                            );
                        },
                    }
                    div {
                        span { class: "block text-xs font-medium text-text", {t("Exempt GhostKey members from posting PoW")} }
                        span { class: "block text-[11px] text-text-muted",
                            {t("Members who joined with a valid GhostKey certificate skip the per-post PoW wait.")}
                        }
                    }
                }
            }

            if is_public {
                div { class: "pt-2 border-t border-border/50",
                    PublicForumLinkCard {
                        board_vk,
                        open_join_enabled,
                        is_modal,
                    }
                }
            }
        }
    }
}
