use crate::components::app::{mark_needs_sync, BOARDS};
use crate::util::pow_miner::{IDENTITY_POW_PRESETS, POST_POW_PRESETS};
use dioxus::logger::tracing::*;
use dioxus::prelude::*;
use ed25519_dalek::VerifyingKey;
use freenet_scaffold::ComposableState;
use plaza_core::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
use plaza_core::board_state::identity_proof::{MAX_IDENTITY_POW_BITS, MAX_POST_POW_BITS};
use plaza_core::board_state::privacy::PrivacyMode;
use plaza_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1Delta};
use wasm_bindgen_futures::spawn_local;

fn apply_config_change(
    board_vk: VerifyingKey,
    config: Configuration,
    is_owner: bool,
    mut busy: Signal<bool>,
    change: impl FnOnce(&mut Configuration),
) {
    if !is_owner || *busy.read() {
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
    busy.set(true);

    spawn_local(async move {
        // Sign locally with the owner key. The delegate may hold the
        // profile key after a reload, which fails verification.
        let authorized = AuthorizedConfigurationV1::new(new_config, &self_sk);
        let delta = ChatBoardStateV1Delta {
            configuration: Some(authorized),
            ..Default::default()
        };
        let result = BOARDS.with_mut(|boards| {
            let Some(board_data) = boards.map.get_mut(&owner_key) else {
                return Err("Board state not found for current board".to_string());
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
                crate::components::app::toasts::show(
                    "Board settings saved. Syncing with the network…",
                );
                mark_needs_sync(owner_key);
            }
            Err(error) => {
                error!("Failed to change board features: {error}");
                crate::components::app::toasts::show_error(format!(
                    "Board settings: {error}"
                ));
            }
        }
        busy.set(false);
    });
}

/// Owner switches for reactions, auto-moderated topics, open public join,
/// identity PoW / GhostKey bypass, and posting PoW.
#[component]
pub fn BoardFeaturesField(
    board_vk: VerifyingKey,
    config: Configuration,
    is_owner: bool,
) -> Element {
    let busy = use_signal(|| false);
    let mut custom_usd = use_signal(|| {
        config
            .ghostkey_bypass_min_usd
            .unwrap_or(1)
            .max(1)
            .to_string()
    });
    let reactions_enabled = config.reactions_enabled;
    let auto_moderated_topics = config.auto_moderated_topics;
    let personal_invites_enabled = config.personal_invites_enabled;
    let is_public = config.privacy_mode == PrivacyMode::Public;
    let open_join_enabled = config.open_join_enabled;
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

    let cfg_reactions = config.clone();
    let cfg_auto = config.clone();
    let cfg_invites = config.clone();
    let cfg_entry_mode = config.clone();
    let cfg_id_pow = config.clone();
    let cfg_req_inv = config.clone();
    let cfg_allow_inv_no_gk = config.clone();
    let cfg_gk_toggle = config.clone();
    let cfg_gk_usd = config.clone();
    let cfg_post_pow = config.clone();
    let cfg_gk_post = config;

    rsx! {
        div { class: "mt-4 space-y-3",
            label { class: "flex items-start gap-3 cursor-pointer",
                input {
                    r#type: "checkbox",
                    checked: reactions_enabled,
                    disabled: !is_owner || busy(),
                    class: "mt-1",
                    onchange: move |_| {
                        apply_config_change(board_vk, cfg_reactions.clone(), is_owner, busy, |c| {
                            c.reactions_enabled = !c.reactions_enabled;
                        });
                    },
                }
                div {
                    span { class: "block text-sm font-medium text-text", "Reactions" }
                    span { class: "block text-xs text-text-muted",
                        "Posts and replies accept emoji reactions. Turning it off hides the picker and every existing reaction; the actions stay in the board and come back when it is turned on again."
                    }
                }
            }
            label { class: "flex items-start gap-3 cursor-pointer",
                input {
                    r#type: "checkbox",
                    checked: auto_moderated_topics,
                    disabled: !is_owner || busy(),
                    class: "mt-1",
                    onchange: move |_| {
                        apply_config_change(board_vk, cfg_auto.clone(), is_owner, busy, |c| {
                            c.auto_moderated_topics = !c.auto_moderated_topics;
                        });
                    },
                }
                div {
                    span { class: "block text-sm font-medium text-text", "Auto-moderated topics by default" }
                    span { class: "block text-xs text-text-muted",
                        "Sections allow topic authors to delete replies and set a higher per-topic posting PoW unless overridden. The composer option stays unchecked by default, and the contract rejects a flagged topic where the setting is off."
                    }
                }
            }
            label { class: "flex items-start gap-3 cursor-pointer",
                input {
                    r#type: "checkbox",
                    checked: personal_invites_enabled,
                    disabled: !is_owner || busy(),
                    class: "mt-1",
                    onchange: move |_| {
                        apply_config_change(board_vk, cfg_invites.clone(), is_owner, busy, |c| {
                            c.personal_invites_enabled = !c.personal_invites_enabled;
                        });
                    },
                }
                div {
                    span { class: "block text-sm font-medium text-text", "Personal 1-to-1 invites" }
                    span { class: "block text-xs text-text-muted",
                        "Allow any member to generate personal 1-to-1 invite links from the Members page."
                    }
                }
            }

            // Entry Policy & Anti-Spam PoW settings
            div { class: "mt-4 pt-4 border-t border-border/70 space-y-3",
                div {
                    h4 { class: "text-sm font-semibold text-text", "Entry Policy & Anti-Spam Proof-of-Work" }
                    p { class: "text-xs text-text-muted mt-0.5",
                        "Choose who can join this board (invites, Identity PoW / Viso, or GhostKey-only) and whether posting requires BLAKE3 Proof-of-Work."
                    }
                }

                // Unified entry policy dropdown
                div { class: "space-y-1.5",
                    label { class: "block text-xs font-medium text-text",
                        "Board entry policy"
                    }
                    select {
                        class: "w-full sm:max-w-md px-2.5 py-1.5 rounded-lg bg-surface border border-border text-xs text-text",
                        value: "{entry_mode}",
                        disabled: !is_owner || busy(),
                        onchange: move |evt| {
                            let mode = evt.value();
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
                                busy,
                                move |c| match mode.as_str() {
                                    "open_pow" => {
                                        c.open_join_enabled = true;
                                        c.ghostkey_only_join = false;
                                        c.allow_invites_without_ghostkey = false;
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
                            selected: entry_mode == "invite_only",
                            "Invite-only (no open join)"
                        }
                        if is_public {
                            option {
                                value: "open_pow",
                                selected: entry_mode == "open_pow",
                                "Open public join — Identity PoW / Viso (optional GhostKey bypass)"
                            }
                            option {
                                value: "open_ghostkey",
                                selected: entry_mode == "open_ghostkey",
                                "Open public join — GhostKey only (≥ $X required)"
                            }
                        }
                        option {
                            value: "invite_ghostkey",
                            selected: entry_mode == "invite_ghostkey",
                            "Invite-only + GhostKey required (≥ $X)"
                        }
                    }
                    p { class: "text-[11px] text-text-muted",
                        if ghostkey_only_join {
                            "Only identities backed by a verified Freenet GhostKey certificate meeting the minimum USD value below can join."
                        } else if open_join_enabled {
                            "Visitors opening this public board from Explore or a preview link can click Join Board directly if their identity meets the PoW or GhostKey bypass below."
                        } else {
                            "New members need an invite link from the owner or an authorized member."
                        }
                    }
                }

                // GhostKey-only specific controls
                if ghostkey_only_join {
                    div { class: "pl-4 border-l-2 border-accent/40 space-y-2.5",
                        if let Some(current_usd) = ghostkey_bypass_min_usd {
                            div { class: "flex items-center gap-2 flex-wrap",
                                span { class: "text-xs font-medium text-text", "Minimum GhostKey value:" }
                                for preset_usd in [1u32, 5, 10, 20] {
                                    {
                                        let cfg_preset = cfg_gk_usd.clone();
                                        let active = current_usd == preset_usd;
                                        rsx! {
                                            button {
                                                key: "gk-only-usd-{preset_usd}",
                                                r#type: "button",
                                                disabled: !is_owner || busy(),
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
                                                        busy,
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
                                        r#type: "number",
                                        min: "1",
                                        max: "10000",
                                        disabled: !is_owner || busy(),
                                        class: "w-16 px-2 py-0.5 rounded bg-surface border border-border text-xs text-text",
                                        value: "{custom_usd}",
                                        oninput: move |evt| custom_usd.set(evt.value()),
                                    }
                                    button {
                                        r#type: "button",
                                        disabled: !is_owner || busy(),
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
                                                cfg_gk_usd.clone(),
                                                is_owner,
                                                busy,
                                                move |c| {
                                                    c.ghostkey_bypass_min_usd = Some(parsed);
                                                },
                                            );
                                        },
                                        "Apply"
                                    }
                                }
                            }
                        }

                        if open_join_enabled {
                            label { class: "flex items-start gap-2.5 cursor-pointer",
                                input {
                                    r#type: "checkbox",
                                    checked: allow_invites_without_ghostkey,
                                    disabled: !is_owner || busy(),
                                    class: "mt-0.5",
                                    onchange: move |_| {
                                        apply_config_change(
                                            board_vk,
                                            cfg_allow_inv_no_gk.clone(),
                                            is_owner,
                                            busy,
                                            |c| {
                                                c.allow_invites_without_ghostkey =
                                                    !c.allow_invites_without_ghostkey;
                                            },
                                        );
                                    },
                                }
                                div {
                                    span { class: "block text-xs font-medium text-text", "Allow invite links to bypass GhostKey requirement" }
                                    span { class: "block text-[11px] text-text-muted",
                                        "Off by default: even invited members must present a GhostKey meeting the minimum USD value above."
                                    }
                                }
                            }
                        }
                    }
                } else if is_public {
                    // Identity PoW + optional GhostKey bypass controls
                    div { class: "space-y-1.5 pl-4 border-l-2 border-border/60",
                        label { class: "block text-xs font-medium text-text",
                            "Minimum Identity PoW to join"
                        }
                        select {
                            class: "w-full sm:max-w-xs px-2.5 py-1.5 rounded-lg bg-surface border border-border text-xs text-text",
                            value: "{min_identity_pow_bits}",
                            disabled: !is_owner || busy(),
                            onchange: move |evt| {
                                if let Ok(bits) = evt.value().parse::<u8>() {
                                    let clamped = bits.min(MAX_IDENTITY_POW_BITS);
                                    apply_config_change(
                                        board_vk,
                                        cfg_id_pow.clone(),
                                        is_owner,
                                        busy,
                                        move |c| {
                                            c.min_identity_pow_bits = clamped;
                                        },
                                    );
                                }
                            },
                            for preset in IDENTITY_POW_PRESETS.iter() {
                                option {
                                    value: "{preset.bits}",
                                    selected: preset.bits == min_identity_pow_bits,
                                    "{preset.label} ({preset.estimate})"
                                }
                            }
                            option {
                                value: "26",
                                selected: min_identity_pow_bits == 26,
                                "Extreme (26 bits · ~1–3 min)"
                            }
                            option {
                                value: "28",
                                selected: min_identity_pow_bits == 28,
                                "Max (28 bits · several min)"
                            }
                        }
                        p { class: "text-[11px] text-text-muted",
                            "Users can raise PoW on an existing identity without changing keys, or use a Viso persona with equal/higher ante PoW."
                        }

                        if min_identity_pow_bits > 0 {
                            label { class: "flex items-start gap-2.5 pt-1 cursor-pointer",
                                input {
                                    r#type: "checkbox",
                                    checked: require_pow_for_invites,
                                    disabled: !is_owner || busy(),
                                    class: "mt-0.5",
                                    onchange: move |_| {
                                        apply_config_change(
                                            board_vk,
                                            cfg_req_inv.clone(),
                                            is_owner,
                                            busy,
                                            |c| {
                                                c.require_pow_for_invites = !c.require_pow_for_invites;
                                            },
                                        );
                                    },
                                }
                                div {
                                    span { class: "block text-xs font-medium text-text", "Also require Identity PoW for invite links" }
                                    span { class: "block text-[11px] text-text-muted",
                                        "Off by default so invited members can join immediately without extra PoW."
                                    }
                                }
                            }
                        }

                        div { class: "pt-1 space-y-2",
                            label { class: "flex items-start gap-2.5 cursor-pointer",
                                input {
                                    r#type: "checkbox",
                                    checked: ghostkey_bypass_min_usd.is_some(),
                                    disabled: !is_owner || busy(),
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
                                            busy,
                                            move |c| {
                                                c.ghostkey_bypass_min_usd =
                                                    if enabled { Some(usd_val) } else { None };
                                            },
                                        );
                                    },
                                }
                                div {
                                    span { class: "block text-xs font-medium text-text", "Allow GhostKey bypass for joining" }
                                    span { class: "block text-[11px] text-text-muted",
                                        "Members with a valid Freenet GhostKey certificate of at least the chosen USD value bypass Identity PoW."
                                    }
                                }
                            }
                            if let Some(current_usd) = ghostkey_bypass_min_usd {
                                div { class: "flex items-center gap-2 flex-wrap pl-5",
                                    span { class: "text-[11px] text-text-muted", "Minimum GhostKey value:" }
                                    for preset_usd in [1u32, 5, 10, 20] {
                                        {
                                            let cfg_preset = cfg_gk_usd.clone();
                                            let active = current_usd == preset_usd;
                                            rsx! {
                                                button {
                                                    key: "gk-usd-{preset_usd}",
                                                    r#type: "button",
                                                    disabled: !is_owner || busy(),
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
                                                            busy,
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
                                            r#type: "number",
                                            min: "1",
                                            max: "10000",
                                            disabled: !is_owner || busy(),
                                            class: "w-16 px-2 py-0.5 rounded bg-surface border border-border text-xs text-text",
                                            value: "{custom_usd}",
                                            oninput: move |evt| custom_usd.set(evt.value()),
                                        }
                                        button {
                                            r#type: "button",
                                            disabled: !is_owner || busy(),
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
                                                    cfg_gk_usd.clone(),
                                                    is_owner,
                                                    busy,
                                                    move |c| {
                                                        c.ghostkey_bypass_min_usd = Some(parsed);
                                                    },
                                                );
                                            },
                                            "Apply"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // Board-wide posting PoW (applies to both public and private boards)
                div { class: "space-y-1.5 pt-1",
                    label { class: "block text-xs font-medium text-text",
                        "Minimum Posting PoW (topics & replies)"
                    }
                    select {
                        class: "w-full sm:max-w-xs px-2.5 py-1.5 rounded-lg bg-surface border border-border text-xs text-text",
                        value: "{min_post_pow_bits}",
                        disabled: !is_owner || busy(),
                        onchange: move |evt| {
                            if let Ok(bits) = evt.value().parse::<u8>() {
                                let clamped = bits.min(MAX_POST_POW_BITS);
                                apply_config_change(
                                    board_vk,
                                    cfg_post_pow.clone(),
                                    is_owner,
                                    busy,
                                    move |c| {
                                        c.min_post_pow_bits = clamped;
                                    },
                                );
                            }
                        },
                        for preset in POST_POW_PRESETS.iter() {
                            option {
                                value: "{preset.bits}",
                                selected: preset.bits == min_post_pow_bits,
                                "{preset.label} ({preset.estimate})"
                            }
                        }
                        option {
                            value: "24",
                            selected: min_post_pow_bits == 24,
                            "Very High (24 bits · ~20–60s)"
                        }
                    }
                    p { class: "text-[11px] text-text-muted",
                        "0 = off by default. Owners, admins, and moderators are exempt. Authors of auto-moderated topics can raise or lower PoW for their own discussion above this floor."
                    }
                }

                if min_post_pow_bits > 0 {
                    label { class: "flex items-start gap-2.5 cursor-pointer",
                        input {
                            r#type: "checkbox",
                            checked: ghostkey_bypasses_post_pow,
                            disabled: !is_owner || busy(),
                            class: "mt-0.5",
                            onchange: move |_| {
                                apply_config_change(
                                    board_vk,
                                    cfg_gk_post.clone(),
                                    is_owner,
                                    busy,
                                    |c| {
                                        c.ghostkey_bypasses_post_pow =
                                            !c.ghostkey_bypasses_post_pow;
                                    },
                                );
                            },
                        }
                        div {
                            span { class: "block text-xs font-medium text-text", "Exempt GhostKey members from posting PoW" }
                            span { class: "block text-[11px] text-text-muted",
                                "Members who joined with a valid GhostKey certificate skip the per-post PoW wait."
                            }
                        }
                    }
                }
            }
        }
    }
}
