//! UI modals for:
//! 1. Community Soft Moderation Overlays ("Moderators & Teams"):
//!    - Strict Solo vs Team naming:
//!      - 1 active moderator  -> "Moderator (1 person)"
//!      - 2+ active moderators -> "Moderation Team ({count} moderators)"
//!    - Browse directory (respects owner visibility toggle) + subscribe by ID
//!    - Create/edit own Moderator profile or Team, add/remove co-mods, self-leave
//!    - Transparency log of recent signed moderation/endorsement actions
//! 2. Official Partial Redaction & Moderator Notes + Soft Post Moderation (`PostRedactionModal`).

use crate::board_data::BoardData;
use crate::components::app::mod_overlay_contract::{
    decode_overlay_text, decode_plain_overlay_text, ensure_directory_loaded, ensure_overlay_loaded,
    ensure_subscribed_overlays_loaded, is_official_moderator, is_public_directory_enabled,
    leave_overlay_team, leave_public_overlay_team_with_seed, member_vk_for_id,
    my_writable_overlays, overlay_vk_and_id_from_seed, post_content_hash,
    publish_official_action, publish_overlay_action, recommended_founder_ids,
    resolve_public_overlay_vk, save_my_overlay_profile, save_public_overlay_profile_with_seed,
    self_overlay_vk_and_id, set_directory_settings, MOD_DIRECTORIES, MOD_OVERLAYS,
};
use crate::components::app::imageboard_contract::ensure_device_mod_identity;
use crate::components::app::{
    set_mod_overlay_hide_stubs, set_mod_overlay_quorum, subscribe_mod_overlay,
    toggle_subscribe_mod_overlay, BoardModOverlayPrefsV1, BOARDS, MOD_OVERLAY_PREFS,
};
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdCheck, LdCopy, LdEyeOff, LdInfo, LdLogOut, LdPlus, LdScissors, LdShield, LdShieldCheck,
    LdSparkles, LdStar, LdUsers, LdVolumeX, LdX,
};
use fora_core::board_state::member::MemberId;
use fora_core::board_state::message::MessageId;
use fora_core::crypto::KeySetId;
use fora_mod_overlay_core::{
    OverlayActionKindV1, OverlayTextV1, RedactionRuleV1, VerifyingKeySet as OverlayVk,
};

pub static MOD_OVERLAY_MODAL: GlobalSignal<Option<KeySetId>> = Global::new(|| None);
pub static IB_MOD_OVERLAY_MODAL: GlobalSignal<Option<[u8; 32]>> = Global::new(|| None);

pub fn open_mod_overlay_modal(owner: KeySetId) {
    ensure_directory_loaded(owner);
    *MOD_OVERLAY_MODAL.write() = Some(owner);
}

pub fn close_mod_overlay_modal() {
    *MOD_OVERLAY_MODAL.write() = None;
}

pub fn open_ib_mod_overlay_modal(board_instance: [u8; 32]) {
    let scope = KeySetId::from_bytes(board_instance);
    ensure_subscribed_overlays_loaded(scope);
    *IB_MOD_OVERLAY_MODAL.write() = Some(board_instance);
}

pub fn close_ib_mod_overlay_modal() {
    *IB_MOD_OVERLAY_MODAL.write() = None;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PostRedactionTarget {
    pub owner: KeySetId,
    pub topic_id: MessageId,
    pub message_id: MessageId,
    pub author_id: Option<MemberId>,
    pub author_name: String,
    pub scope_chain: Vec<MessageId>,
    pub post_body: String,
    pub is_topic_op: bool,
}

pub static POST_REDACTION_MODAL: GlobalSignal<Option<PostRedactionTarget>> = Global::new(|| None);

pub fn open_post_redaction_modal(target: PostRedactionTarget) {
    ensure_directory_loaded(target.owner);
    *POST_REDACTION_MODAL.write() = Some(target);
}

pub fn close_post_redaction_modal() {
    *POST_REDACTION_MODAL.write() = None;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OverlayTab {
    Browse,
    MyOverlay,
    Log,
}

fn role_badge_label(active_mod_count: usize) -> String {
    if active_mod_count >= 2 {
        tf(
            "Moderation Team ({count} moderators)",
            &[("count", &active_mod_count.to_string())],
        )
    } else {
        t("Moderator (1 person)")
    }
}

fn action_kind_label(kind: &OverlayActionKindV1) -> String {
    match kind {
        OverlayActionKindV1::HideTopic { .. } => t("Hide topic"),
        OverlayActionKindV1::HideMessage { .. } => t("Hide post"),
        OverlayActionKindV1::MuteMember { .. } => t("Mute author"),
        OverlayActionKindV1::RedactMessage { .. } => t("Redact words"),
        OverlayActionKindV1::ModNote { .. } => t("Moderator note"),
        OverlayActionKindV1::EndorseTopic { .. } => t("Recommend topic"),
        OverlayActionKindV1::EndorseMessage { .. } => t("Recommend post"),
    }
}

fn find_listing_or_loaded_vk(
    owner: KeySetId,
    fid: [u8; 32],
    bd: &BoardData,
) -> Option<OverlayVk> {
    if let Some(ov) = MOD_OVERLAYS.peek().get(&(owner, fid)) {
        if let Some(p) = &ov.profile {
            return Some(p.founder_vk.clone());
        }
    }
    if let Some(dir) = MOD_DIRECTORIES.peek().get(&owner) {
        if let Some(l) = dir.registered_overlays.get(&fid) {
            return Some(l.founder_vk.clone());
        }
    }
    member_vk_for_id(bd, MemberId::from_bytes(fid))
}

#[component]
pub fn ModOverlayModal() -> Element {
    let mut tab = use_signal(|| OverlayTab::Browse);
    let mut custom_id_input = use_signal(String::new);
    let mut my_name = use_signal(String::new);
    let mut my_manifesto = use_signal(String::new);
    let mut my_list_in_dir = use_signal(|| true);
    let mut selected_co_mod = use_signal(String::new);
    let mut pending_co_mods = use_signal(Vec::<[u8; 32]>::new);
    let mut loaded_for = use_signal(|| None::<KeySetId>);
    let mut busy = use_signal(|| false);

    let open_owner = *MOD_OVERLAY_MODAL.read();

    use_effect(move || {
        let Some(owner) = *MOD_OVERLAY_MODAL.read() else {
            return;
        };
        if *loaded_for.peek() == Some(owner) {
            return;
        }
        loaded_for.set(Some(owner));
        ensure_directory_loaded(owner);
        if let Some(bd) = BOARDS.peek().map.get(&owner).cloned() {
            if let Ok((my_vk, my_id)) = self_overlay_vk_and_id(&bd) {
                ensure_overlay_loaded(owner, my_vk);
                if let Some(ov) = MOD_OVERLAYS.peek().get(&(owner, my_id)) {
                    if let Some(prof) = &ov.profile {
                        my_name.set(decode_overlay_text(&bd, &prof.payload.display_name));
                        my_manifesto.set(decode_overlay_text(&bd, &prof.payload.manifesto));
                        pending_co_mods.set(ov.active_co_moderators(my_id));
                    } else {
                        let fallback_name = bd
                            .display_nickname(MemberId::from(&bd.self_sk.verifying_key()))
                            .unwrap_or_else(|| t("Moderator"));
                        my_name.set(fallback_name);
                        my_manifesto.set(String::new());
                        pending_co_mods.set(Vec::new());
                    }
                } else {
                    let fallback_name = bd
                        .display_nickname(MemberId::from(&bd.self_sk.verifying_key()))
                        .unwrap_or_else(|| t("Moderator"));
                    my_name.set(fallback_name);
                    my_manifesto.set(String::new());
                    pending_co_mods.set(Vec::new());
                }
            }
        }
    });

    let Some(owner) = open_owner else {
        return rsx! {};
    };
    let Some(bd) = BOARDS.read().map.get(&owner).cloned() else {
        return rsx! {};
    };

    let board_id_b58 = owner.to_base58();
    let is_owner = !bd.spectator
        && !crate::components::app::view_as_member()
        && bd.is_active_owner();
    let is_spectator = bd.spectator;
    let public_dir_enabled = is_public_directory_enabled(&bd);
    let dir = MOD_DIRECTORIES.read().get(&owner).cloned().unwrap_or_default();
    let ovs = MOD_OVERLAYS.read();
    let rec_ids = recommended_founder_ids(owner);
    let prefs: BoardModOverlayPrefsV1 = MOD_OVERLAY_PREFS
        .read()
        .get(&board_id_b58)
        .cloned()
        .unwrap_or_default();

    let my_identity = self_overlay_vk_and_id(&bd).ok();
    let my_fid = my_identity.as_ref().map(|(_, id)| *id);

    // Collect teams where the user was added as a co-moderator (not founder).
    let mut co_mod_teams: Vec<([u8; 32], OverlayVk, String, usize)> = Vec::new();
    if let Some(me) = my_fid {
        for ((o_owner, fid), ov) in ovs.iter() {
            if *o_owner != owner || *fid == me {
                continue;
            }
            if ov.active_co_moderators(*fid).contains(&me) {
                let fvk = ov
                    .profile
                    .as_ref()
                    .map(|p| p.founder_vk.clone())
                    .or_else(|| dir.registered_overlays.get(fid).map(|l| l.founder_vk.clone()));
                if let Some(vk) = fvk {
                    let count = ov.active_member_count(*fid);
                    let name = ov
                        .profile
                        .as_ref()
                        .map(|p| decode_overlay_text(&bd, &p.payload.display_name))
                        .unwrap_or_else(|| bs58::encode(fid).into_string());
                    co_mod_teams.push((*fid, vk, name, count));
                }
            }
        }
    }

    // Forum members eligible to be added as co-moderators
    let mut member_choices: Vec<(String, String)> = bd
        .board_state
        .members
        .members
        .iter()
        .filter_map(|m| {
            let mid = MemberId::from(&m.member.member_vk);
            let bytes = *mid.as_bytes();
            if Some(bytes) == my_fid || pending_co_mods.read().contains(&bytes) {
                return None;
            }
            let b58 = bs58::encode(bytes).into_string();
            let nick = bd
                .display_nickname(mid)
                .unwrap_or_else(|| b58.chars().take(8).collect());
            Some((b58, nick))
        })
        .collect();
    member_choices.sort_by(|a, b| a.1.to_lowercase().cmp(&b.1.to_lowercase()));

    let active_tab = *tab.read();
    let tab_btn = |active: bool| {
        if active {
            "px-3 py-1.5 rounded-lg bg-accent text-white text-xs font-semibold transition-colors"
        } else {
            "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text-muted hover:text-text transition-colors"
        }
    };

    let current_co_count = pending_co_mods.read().len();
    let my_total_count = 1 + current_co_count;
    let my_section_heading = if my_total_count >= 2 {
        tf(
            "Your Moderation Team ({count} moderators)",
            &[("count", &my_total_count.to_string())],
        )
    } else {
        t("Your Moderator Profile (1 person)")
    };

    // Build directory listing cards (active listings only, or also already-subscribed)
    let mut listings: Vec<_> = dir
        .registered_overlays
        .values()
        .filter(|l| l.payload.active || prefs.subscribed_founders.contains(&bs58::encode(l.founder_id()).into_string()))
        .cloned()
        .collect();
    listings.sort_by(|a, b| {
        let a_rec = rec_ids.contains(&a.founder_id());
        let b_rec = rec_ids.contains(&b.founder_id());
        b_rec
            .cmp(&a_rec)
            .then_with(|| b.payload.updated_at.cmp(&a.payload.updated_at))
    });

    rsx! {
        div {
            class: "fixed inset-0 z-[75] flex items-center justify-center bg-black/60 backdrop-blur-xs p-3 sm:p-4",
            role: "dialog",
            aria_modal: "true",
            onclick: move |_| close_mod_overlay_modal(),
            div {
                class: "w-full max-w-3xl max-h-[88vh] flex flex-col rounded-2xl border border-border bg-panel text-text shadow-2xl overflow-hidden",
                onclick: move |evt| evt.stop_propagation(),

                // Header
                div { class: "flex items-center justify-between gap-3 px-4 py-3 border-b border-border bg-surface/60",
                    div { class: "flex items-center gap-2 min-w-0",
                        Ld { icon: LdShield, size: 18, class: "text-accent flex-shrink-0" }
                        div { class: "min-w-0",
                            h2 { class: "text-sm sm:text-base font-bold text-text truncate",
                                {t("Mod Filters — Moderators & Teams")}
                            }
                            p { class: "text-[11px] text-text-muted",
                                {t("These are optional, user-chosen moderators & teams — separate from the forum's official Owner and Admins.")}
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "p-1 rounded-lg text-text-muted hover:text-text hover:bg-surface",
                        aria_label: t("Close"),
                        onclick: move |_| close_mod_overlay_modal(),
                        Ld { icon: LdX, size: 18 }
                    }
                }

                // Body
                div { class: "flex-1 overflow-y-auto p-4 space-y-4",
                    div { class: "flex items-center gap-1.5 flex-wrap",
                        button {
                            r#type: "button",
                            class: tab_btn(active_tab == OverlayTab::Browse),
                            onclick: move |_| tab.set(OverlayTab::Browse),
                            {t("Browse & Subscriptions")}
                        }
                        if !is_spectator {
                            button {
                                r#type: "button",
                                class: tab_btn(active_tab == OverlayTab::MyOverlay),
                                onclick: move |_| tab.set(OverlayTab::MyOverlay),
                                if my_total_count >= 2 {
                                    {t("My Moderation Team")}
                                } else {
                                    {t("My Moderator Profile")}
                                }
                            }
                        }
                        button {
                            r#type: "button",
                            class: tab_btn(active_tab == OverlayTab::Log),
                            onclick: move |_| tab.set(OverlayTab::Log),
                            {t("Transparency Log")}
                        }
                    }

                    if active_tab == OverlayTab::Browse {
                        // Quorum + stub hiding + subscribe by ID
                        div { class: "rounded-xl border border-border bg-surface/50 p-3 space-y-2.5",
                            div { class: "flex flex-col gap-2.5",
                                label { class: "flex flex-col gap-1.5 w-full min-w-0 text-xs text-text",
                                    span { class: "font-medium", {t("Hide posts when:")} }
                                    select {
                                        class: "w-full max-w-full min-w-0 px-2.5 py-1.5 rounded-lg bg-panel border border-border text-xs text-text",
                                        value: "{prefs.quorum}",
                                        onchange: {
                                            let bid = board_id_b58.clone();
                                            move |e| {
                                                if let Ok(v) = e.value().parse::<u8>() {
                                                    set_mod_overlay_quorum(&bid, v);
                                                }
                                            }
                                        },
                                        option { value: "1", {t("Any 1 subscribed moderator/team flags it")} }
                                        option { value: "2", {t("At least 2 subscribed moderators/teams agree")} }
                                        option { value: "3", {t("At least 3 subscribed moderators/teams agree")} }
                                    }
                                }
                                label { class: "inline-flex items-center gap-1.5 text-xs text-text cursor-pointer select-none",
                                    input {
                                        r#type: "checkbox",
                                        checked: prefs.hide_stubs,
                                        onchange: {
                                            let bid = board_id_b58.clone();
                                            move |e| set_mod_overlay_hide_stubs(&bid, e.checked())
                                        },
                                    }
                                    {t("Completely hide flagged posts (no collapsed notice)")}
                                }
                            }

                            // Subscribe directly by ID (always works even when owner hides directory)
                            div { class: "flex items-center gap-2 flex-wrap pt-1 border-t border-border/60",
                                input {
                                    class: "flex-1 min-w-0 px-2.5 py-1.5 rounded-lg bg-panel border border-border text-xs text-text placeholder:text-text-muted font-mono",
                                    value: "{custom_id_input}",
                                    placeholder: t("Subscribe directly by Moderator/Team ID (base58)…"),
                                    oninput: move |e| custom_id_input.set(e.value()),
                                }
                                button {
                                    r#type: "button",
                                    class: "inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold",
                                    onclick: {
                                        let bid = board_id_b58.clone();
                                        let bd_c = bd.clone();
                                        move |_| {
                                            let raw = custom_id_input.peek().trim().to_string();
                                            let Ok(bytes) = bs58::decode(&raw).into_vec() else {
                                                crate::components::app::toasts::show_error(t(
                                                    "Invalid base58 Moderator/Team ID.",
                                                ));
                                                return;
                                            };
                                            let Ok(fid) = <[u8; 32]>::try_from(bytes) else {
                                                crate::components::app::toasts::show_error(t(
                                                    "Invalid Moderator/Team ID length.",
                                                ));
                                                return;
                                            };
                                            subscribe_mod_overlay(&bid, raw);
                                            if let Some(fvk) = find_listing_or_loaded_vk(owner, fid, &bd_c) {
                                                ensure_overlay_loaded(owner, fvk);
                                            }
                                            custom_id_input.set(String::new());
                                            crate::components::app::toasts::show(t(
                                                "Subscribed to moderation overlay.",
                                            ));
                                        }
                                    },
                                    Ld { icon: LdPlus, size: 12 }
                                    span { {t("Subscribe")} }
                                }
                            }
                        }

                        if !public_dir_enabled {
                            div { class: "rounded-xl border border-border bg-surface/40 p-3 text-xs text-text-muted",
                                {t("The forum owner has hidden the public Moderators & Teams directory on this forum, but you can still subscribe above using a Moderator/Team ID or create your own.")}
                            }
                        } else if listings.is_empty() {
                            div { class: "rounded-xl border border-dashed border-border p-6 text-center text-xs text-text-muted space-y-1.5",
                                p { {t("No public moderators or moderation teams listed on this forum yet.")} }
                                if !is_spectator {
                                    p { {t("Create your own Moderator Profile in the next tab to filter spam or recommend great posts.")} }
                                }
                            }
                        } else {
                            div { class: "space-y-2.5",
                                for listing in listings.iter() {
                                    {
                                        let fid = listing.founder_id();
                                        let fid_b58 = bs58::encode(fid).into_string();
                                        let name = decode_overlay_text(&bd, &listing.payload.display_name);
                                        let manifesto = decode_overlay_text(&bd, &listing.payload.manifesto);
                                        let live_count = ovs
                                            .get(&(owner, fid))
                                            .map(|ov| ov.active_member_count(fid))
                                            .unwrap_or_else(|| listing.payload.active_mod_count.max(1) as usize);
                                        let badge = role_badge_label(live_count);
                                        let is_team = live_count >= 2;
                                        let is_sub = prefs.subscribed_founders.contains(&fid_b58);
                                        let is_owner_rec = rec_ids.contains(&fid);
                                        let st = ovs
                                            .get(&(owner, fid))
                                            .map(|ov| ov.stats_last_30d(
                                                fora_core::board_state::rate_limit::system_time_ms(
                                                    crate::util::get_current_system_time(),
                                                ),
                                            ))
                                            .unwrap_or_else(|| listing.payload.stats_30d.clone());
                                        let bid_sub = board_id_b58.clone();
                                        let fvk_load = listing.founder_vk.clone();
                                        let fid_sub = fid_b58.clone();
                                        let fid_copy = fid_b58.clone();
                                        rsx! {
                                            div {
                                                key: "mod-dir-{fid_b58}",
                                                class: if is_sub {
                                                    "rounded-xl border border-accent/50 bg-accent/5 p-3.5 space-y-2"
                                                } else {
                                                    "rounded-xl border border-border bg-surface/50 p-3.5 space-y-2"
                                                },
                                                div { class: "flex items-start justify-between gap-2 flex-wrap",
                                                    div { class: "space-y-1 min-w-0",
                                                        div { class: "flex items-center gap-2 flex-wrap",
                                                            span { class: "text-sm font-semibold text-text", "{name}" }
                                                            span {
                                                                class: if is_team {
                                                                    "inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-medium bg-accent/15 border border-accent/35 text-accent"
                                                                } else {
                                                                    "inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-medium bg-surface border border-border text-text-muted"
                                                                },
                                                                if is_team {
                                                                    Ld { icon: LdUsers, size: 11 }
                                                                }
                                                                span { "{badge}" }
                                                            }
                                                            if is_owner_rec {
                                                                span { class: "inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-semibold bg-amber-500/15 border border-amber-500/35 text-amber-500",
                                                                    Ld { icon: LdStar, size: 10 }
                                                                    span { {t("Recommended by owner")} }
                                                                }
                                                            }
                                                        }
                                                        if !manifesto.trim().is_empty() {
                                                            p { class: "text-xs text-text-muted break-words", "{manifesto}" }
                                                        }
                                                    }
                                                    div { class: "flex items-center gap-1.5 flex-shrink-0",
                                                        button {
                                                            r#type: "button",
                                                            class: "p-1.5 rounded-lg border border-border bg-panel hover:bg-surface text-text-muted hover:text-text",
                                                            title: t("Copy ID"),
                                                            onclick: move |_| {
                                                                crate::util::copy_to_clipboard(&fid_copy);
                                                                crate::components::app::toasts::show(t("Moderator/Team ID copied."));
                                                            },
                                                            Ld { icon: LdCopy, size: 13 }
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: if is_sub {
                                                                "inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-border bg-panel hover:bg-surface text-xs text-text font-medium"
                                                            } else {
                                                                "inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold"
                                                            },
                                                            onclick: move |_| {
                                                                let now_sub = toggle_subscribe_mod_overlay(&bid_sub, fid_sub.clone());
                                                                if now_sub {
                                                                    ensure_overlay_loaded(owner, fvk_load.clone());
                                                                }
                                                            },
                                                            if is_sub {
                                                                Ld { icon: LdCheck, size: 12 }
                                                                span { {t("Subscribed")} }
                                                            } else {
                                                                span { {t("Subscribe")} }
                                                            }
                                                        }
                                                    }
                                                }
                                                div { class: "flex items-center justify-between gap-2 flex-wrap text-[11px] text-text-muted pt-1 border-t border-border/50",
                                                    span {
                                                        {tf(
                                                            "30d transparency: {hidden} hidden · {muted} muted · {redacted} redacted · {endorsed} recommended",
                                                            &[
                                                                ("hidden", &st.hidden_count.to_string()),
                                                                ("muted", &st.muted_count.to_string()),
                                                                ("redacted", &st.redacted_count.to_string()),
                                                                ("endorsed", &st.endorsed_count.to_string()),
                                                            ],
                                                        )}
                                                    }
                                                    if is_owner {
                                                        {
                                                            let mut next_recs = rec_ids.clone();
                                                            let pub_dir_opt = dir.owner_settings.as_ref().and_then(|s| s.payload.public_directory_enabled);
                                                            if is_owner_rec {
                                                                next_recs.retain(|x| *x != fid);
                                                            } else {
                                                                next_recs.push(fid);
                                                            }
                                                            rsx! {
                                                                button {
                                                                    r#type: "button",
                                                                    class: "text-[11px] text-accent hover:underline font-medium",
                                                                    onclick: move |_| {
                                                                        let recs = next_recs.clone();
                                                                        spawn(async move {
                                                                            if let Err(err) = set_directory_settings(owner, pub_dir_opt, recs).await {
                                                                                crate::components::app::toasts::show_error(err);
                                                                            }
                                                                        });
                                                                    },
                                                                    if is_owner_rec {
                                                                        {t("Unrecommend")}
                                                                    } else {
                                                                        {t("Owner: Recommend")}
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
                            }
                        }

                        if is_owner {
                            div { class: "rounded-xl border border-border bg-surface/40 p-3 flex items-center justify-between gap-2 flex-wrap",
                                div { class: "min-w-0",
                                    p { class: "text-xs font-semibold text-text",
                                        {t("Owner directory visibility")}
                                    }
                                    p { class: "text-[11px] text-text-muted",
                                        {t("Controls whether the public Moderators & Teams directory is shown on this forum. Users can always subscribe directly by ID.")}
                                    }
                                }
                                label { class: "inline-flex items-center gap-2 text-xs text-text cursor-pointer select-none",
                                    input {
                                        r#type: "checkbox",
                                        checked: public_dir_enabled,
                                        onchange: move |e| {
                                            let next_val = Some(e.checked());
                                            let cur_recs = recommended_founder_ids(owner);
                                            spawn(async move {
                                                match set_directory_settings(owner, next_val, cur_recs).await {
                                                    Ok(()) => crate::components::app::toasts::show(t("Directory setting saved.")),
                                                    Err(err) => crate::components::app::toasts::show_error(err),
                                                }
                                            });
                                        },
                                    }
                                    {t("Show public directory")}
                                }
                            }
                        }
                    } else if active_tab == OverlayTab::MyOverlay && !is_spectator {
                        div { class: "space-y-4",
                            div { class: "rounded-xl border border-border bg-surface/50 p-4 space-y-3",
                                div { class: "flex items-center justify-between gap-2 flex-wrap",
                                    h3 { class: "text-sm font-bold text-text", "{my_section_heading}" }
                                    span { class: "px-2 py-0.5 rounded-full border border-border bg-panel text-[11px] text-text-muted",
                                        {role_badge_label(my_total_count)}
                                    }
                                }
                                if my_total_count == 1 {
                                    p { class: "text-xs text-text-muted",
                                        {t("You are operating as a solo moderator (1 person). Add co-moderators below only if you want to share moderation as a Team.")}
                                    }
                                } else {
                                    p { class: "text-xs text-text-muted",
                                        {t("This overlay has 2 or more active moderators and is displayed to the community as a Moderation Team.")}
                                    }
                                }

                                div { class: "space-y-1",
                                    label { class: "block text-xs font-medium text-text-muted",
                                        if my_total_count >= 2 {
                                            {t("Team name")}
                                        } else {
                                            {t("Moderator display name")}
                                        }
                                    }
                                    input {
                                        class: "w-full px-3 py-1.5 rounded-lg bg-panel border border-border text-sm text-text",
                                        value: "{my_name}",
                                        oninput: move |e| my_name.set(e.value()),
                                    }
                                }
                                div { class: "space-y-1",
                                    label { class: "block text-xs font-medium text-text-muted",
                                        {t("Manifesto (rules & scope)")}
                                    }
                                    textarea {
                                        class: "w-full min-h-20 px-3 py-1.5 rounded-lg bg-panel border border-border text-xs text-text resize-y",
                                        value: "{my_manifesto}",
                                        placeholder: t("e.g. I only hide obvious scam links and endorse well-sourced technical guides."),
                                        oninput: move |e| my_manifesto.set(e.value()),
                                    }
                                }

                                // Co-moderators management
                                div { class: "space-y-2 pt-2 border-t border-border/60",
                                    p { class: "text-xs font-semibold text-text",
                                        {t("Co-moderators (optional — turns your profile into a Team)")}
                                    }
                                    div { class: "flex items-center gap-2 flex-wrap",
                                        select {
                                            class: "flex-1 min-w-[180px] px-2.5 py-1.5 rounded-lg bg-panel border border-border text-xs text-text",
                                            value: "{selected_co_mod}",
                                            onchange: move |e| selected_co_mod.set(e.value()),
                                            option { value: "", {t("Select forum member to add…")} }
                                            for (b58, nick) in member_choices.iter() {
                                                option { key: "add-comod-{b58}", value: "{b58}", "{nick}" }
                                            }
                                        }
                                        button {
                                            r#type: "button",
                                            disabled: selected_co_mod.read().is_empty(),
                                            class: "inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-border bg-panel hover:bg-surface disabled:opacity-50 text-xs text-text font-medium",
                                            onclick: move |_| {
                                                let val = selected_co_mod.peek().clone();
                                                if let Ok(bytes) = bs58::decode(&val).into_vec() {
                                                    if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
                                                        pending_co_mods.with_mut(|list| {
                                                            if !list.contains(&arr) {
                                                                list.push(arr);
                                                            }
                                                        });
                                                    }
                                                }
                                                selected_co_mod.set(String::new());
                                            },
                                            Ld { icon: LdPlus, size: 12 }
                                            span { {t("Add co-moderator")} }
                                        }
                                    }
                                    if !pending_co_mods.read().is_empty() {
                                        div { class: "flex flex-wrap gap-1.5",
                                            for mid in pending_co_mods.read().iter() {
                                                {
                                                    let b58 = bs58::encode(mid).into_string();
                                                    let nick = bd
                                                        .display_nickname(MemberId::from_bytes(*mid))
                                                        .unwrap_or_else(|| b58.chars().take(8).collect());
                                                    let m_copy = *mid;
                                                    rsx! {
                                                        span {
                                                            key: "comod-chip-{b58}",
                                                            class: "inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-panel border border-border text-xs text-text",
                                                            span { "{nick}" }
                                                            button {
                                                                r#type: "button",
                                                                class: "text-text-muted hover:text-red-400",
                                                                aria_label: tf("Remove {name}", &[("name", &nick)]),
                                                                onclick: move |_| {
                                                                    pending_co_mods.with_mut(|l| l.retain(|x| *x != m_copy));
                                                                },
                                                                Ld { icon: LdX, size: 12 }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }

                                label { class: "inline-flex items-center gap-2 text-xs text-text cursor-pointer select-none",
                                    input {
                                        r#type: "checkbox",
                                        checked: *my_list_in_dir.read(),
                                        onchange: move |e| my_list_in_dir.set(e.checked()),
                                    }
                                    {t("Publish in the forum's Moderators & Teams directory")}
                                }

                                div { class: "flex items-center gap-2 flex-wrap pt-1",
                                    button {
                                        r#type: "button",
                                        disabled: *busy.read() || my_name.read().trim().is_empty(),
                                        class: "px-3.5 py-1.5 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-50 text-white text-xs font-semibold",
                                        onclick: {
                                            let bd_save = bd.clone();
                                            let bid_save = board_id_b58.clone();
                                            move |_| {
                                                let name_val = my_name.peek().clone();
                                                let man_val = my_manifesto.peek().clone();
                                                let list_dir = *my_list_in_dir.peek();
                                                let mut vks = Vec::new();
                                                for mid in pending_co_mods.peek().iter() {
                                                    if let Some(vk) = member_vk_for_id(&bd_save, MemberId::from_bytes(*mid)) {
                                                        vks.push(vk);
                                                    }
                                                }
                                                busy.set(true);
                                                let bid_s = bid_save.clone();
                                                spawn(async move {
                                                    match save_my_overlay_profile(owner, name_val, man_val, vks, list_dir).await {
                                                        Ok(fid) => {
                                                            subscribe_mod_overlay(&bid_s, bs58::encode(fid).into_string());
                                                            crate::components::app::toasts::show(t("Moderation overlay saved."));
                                                        }
                                                        Err(err) => crate::components::app::toasts::show_error(err),
                                                    }
                                                    busy.set(false);
                                                });
                                            }
                                        },
                                        if my_total_count >= 2 {
                                            {t("Save moderation team")}
                                        } else {
                                            {t("Save moderator profile")}
                                        }
                                    }
                                }
                            }

                            if !co_mod_teams.is_empty() {
                                div { class: "rounded-xl border border-border bg-surface/40 p-3.5 space-y-2",
                                    h4 { class: "text-xs font-semibold text-text",
                                        {t("Teams you are a co-moderator of")}
                                    }
                                    for (fid, fvk, tname, cnt) in co_mod_teams.iter() {
                                        {
                                            let fb58 = bs58::encode(fid).into_string();
                                            let fvk_leave = fvk.clone();
                                            let badge = role_badge_label(*cnt);
                                            rsx! {
                                                div {
                                                    key: "comoding-{fb58}",
                                                    class: "flex items-center justify-between gap-2 rounded-lg border border-border bg-panel px-3 py-2",
                                                    div { class: "min-w-0",
                                                        p { class: "text-xs font-semibold text-text truncate", "{tname}" }
                                                        p { class: "text-[11px] text-text-muted", "{badge}" }
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        disabled: *busy.read(),
                                                        class: "inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-red-500/35 bg-red-500/10 hover:bg-red-500/20 text-xs text-red-400 font-medium",
                                                        onclick: move |_| {
                                                            let vk = fvk_leave.clone();
                                                            busy.set(true);
                                                            spawn(async move {
                                                                match leave_overlay_team(owner, vk).await {
                                                                    Ok(()) => crate::components::app::toasts::show(t("Left moderation team.")),
                                                                    Err(err) => crate::components::app::toasts::show_error(err),
                                                                }
                                                                busy.set(false);
                                                            });
                                                        },
                                                        Ld { icon: LdLogOut, size: 12 }
                                                        span { {t("Leave team")} }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        // Transparency log of subscribed overlays
                        {
                            let mut log_rows: Vec<(i64, String, bool, String, String, String, bool)> = Vec::new();
                            for fid_b58 in &prefs.subscribed_founders {
                                if let Ok(bytes) = bs58::decode(fid_b58).into_vec() {
                                    if let Ok(fid) = <[u8; 32]>::try_from(bytes) {
                                        if let Some(ov) = ovs.get(&(owner, fid)) {
                                            let count = ov.active_member_count(fid);
                                            let is_team = count >= 2;
                                            let ov_name = ov
                                                .profile
                                                .as_ref()
                                                .map(|p| decode_overlay_text(&bd, &p.payload.display_name))
                                                .unwrap_or_else(|| fid_b58.chars().take(8).collect());
                                            for entry in ov.actions.values() {
                                                let actor_mid = MemberId::from_bytes(entry.actor_id());
                                                let actor = bd
                                                    .display_nickname(actor_mid)
                                                    .unwrap_or_else(|| bs58::encode(&entry.actor_id()[..6]).into_string());
                                                let kind_s = action_kind_label(&entry.payload.kind);
                                                let reason_s = entry
                                                    .payload
                                                    .reason
                                                    .as_ref()
                                                    .map(|r| decode_overlay_text(&bd, r))
                                                    .unwrap_or_default();
                                                log_rows.push((
                                                    entry.payload.updated_at,
                                                    ov_name.clone(),
                                                    is_team,
                                                    actor,
                                                    kind_s,
                                                    reason_s,
                                                    entry.payload.active,
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                            log_rows.sort_by(|a, b| b.0.cmp(&a.0));
                            rsx! {
                                if log_rows.is_empty() {
                                    div { class: "rounded-xl border border-dashed border-border p-6 text-center text-xs text-text-muted",
                                        {t("No recorded actions from your subscribed moderators/teams yet.")}
                                    }
                                } else {
                                    div { class: "space-y-1.5",
                                        for (idx, (_ts, ov_name, is_team, actor, kind_s, reason_s, is_active)) in log_rows.iter().take(60).enumerate() {
                                            div {
                                                key: "mod-log-{idx}",
                                                class: "rounded-lg border border-border bg-surface/40 px-3 py-2 text-xs flex items-center justify-between gap-2 flex-wrap",
                                                div { class: "min-w-0",
                                                    span { class: "font-semibold text-text",
                                                        if *is_team {
                                                            "{ov_name} ({actor})"
                                                        } else {
                                                            "{ov_name}"
                                                        }
                                                    }
                                                    span { class: "text-text-muted", " · {kind_s}" }
                                                    if !*is_active {
                                                        span { class: "text-text-muted italic", " ({t(\"reverted\")})" }
                                                    }
                                                    if !reason_s.is_empty() {
                                                        span { class: "text-text-muted", " — {reason_s}" }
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
            }
        }
    }
}

/// Modal opened from a post/OP to apply Official Partial Redaction / Official Mod Note
/// (Owner/Admin/Official Section Mod) OR Soft Moderation / Endorsement via user's own
/// Moderator/Team overlay.
#[component]
pub fn PostRedactionModal() -> Element {
    let mut phrases_input = use_signal(String::new);
    let mut note_input = use_signal(String::new);
    let mut reason_input = use_signal(String::new);
    let mut endorse_label = use_signal(String::new);
    let mut target_overlay_fid = use_signal(String::new);
    let mut busy = use_signal(|| false);

    let target_opt = POST_REDACTION_MODAL.read().clone();
    let Some(target) = target_opt else {
        return rsx! {};
    };
    let Some(bd) = BOARDS.read().map.get(&target.owner).cloned() else {
        return rsx! {};
    };

    let self_id = MemberId::from(&bd.self_sk.verifying_key());
    let can_official = is_official_moderator(&bd, self_id, &target.scope_chain);
    let writable_overlays = my_writable_overlays(&bd);

    let tid_bytes = *target.topic_id.as_bytes();
    let mid_bytes = *target.message_id.as_bytes();
    let body_hash = post_content_hash(&target.post_body);

    let selected_fid_str = {
        let cur = target_overlay_fid.read().clone();
        if !cur.is_empty() {
            cur
        } else {
            writable_overlays
                .first()
                .map(|(_, fid, _, _, _)| bs58::encode(fid).into_string())
                .unwrap_or_default()
        }
    };
    let selected_overlay = writable_overlays
        .iter()
        .find(|(_, fid, _, _, _)| bs58::encode(fid).into_string() == selected_fid_str)
        .cloned();

    let parse_phrases = |raw: &str| -> Vec<OverlayTextV1> {
        raw.split([',', '\n'])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .take(16)
            .map(OverlayTextV1::Plain)
            .collect()
    };

    rsx! {
        div {
            class: "fixed inset-0 z-[80] flex items-center justify-center bg-black/60 backdrop-blur-xs p-3 sm:p-4",
            role: "dialog",
            aria_modal: "true",
            onclick: move |_| close_post_redaction_modal(),
            div {
                class: "w-full max-w-xl max-h-[88vh] flex flex-col rounded-2xl border border-border bg-panel text-text shadow-2xl overflow-hidden",
                onclick: move |evt| evt.stop_propagation(),

                // Header
                div { class: "flex items-center justify-between gap-3 px-4 py-3 border-b border-border bg-surface/60",
                    div { class: "flex items-center gap-2 min-w-0",
                        Ld { icon: LdScissors, size: 17, class: "text-accent flex-shrink-0" }
                        div { class: "min-w-0",
                            h2 { class: "text-sm sm:text-base font-bold text-text truncate",
                                {t("Moderate or Redact Post")}
                            }
                            p { class: "text-[11px] text-text-muted truncate",
                                "{target.author_name}"
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "p-1 rounded-lg text-text-muted hover:text-text hover:bg-surface",
                        aria_label: t("Close"),
                        onclick: move |_| close_post_redaction_modal(),
                        Ld { icon: LdX, size: 18 }
                    }
                }

                // Body
                div { class: "flex-1 overflow-y-auto p-4 space-y-4",
                    div { class: "rounded-lg border border-border bg-surface/40 p-2.5 text-xs text-text-muted max-h-24 overflow-y-auto whitespace-pre-wrap break-words",
                        "{target.post_body}"
                    }

                    // Shared inputs for Redact / Note / Reason
                    div { class: "space-y-2.5",
                        div { class: "space-y-1",
                            label { class: "block text-xs font-medium text-text-muted",
                                {t("Word(s) or phrase(s) to mask as [redacted] (comma or line separated)")}
                            }
                            input {
                                class: "w-full px-3 py-1.5 rounded-lg bg-surface border border-border text-xs text-text placeholder:text-text-muted",
                                value: "{phrases_input}",
                                placeholder: t("e.g. badword, spoiler phrase"),
                                oninput: move |e| phrases_input.set(e.value()),
                            }
                        }
                        div { class: "space-y-1",
                            label { class: "block text-xs font-medium text-text-muted",
                                {t("Moderator note (optional — shown in a separate signed box below the post)")}
                            }
                            textarea {
                                class: "w-full min-h-16 px-3 py-1.5 rounded-lg bg-surface border border-border text-xs text-text resize-y",
                                value: "{note_input}",
                                placeholder: t("e.g. Masked offensive term; reminder to keep it respectful."),
                                oninput: move |e| note_input.set(e.value()),
                            }
                        }
                        div { class: "space-y-1",
                            label { class: "block text-xs font-medium text-text-muted",
                                {t("Reason (optional)")}
                            }
                            input {
                                class: "w-full px-3 py-1.5 rounded-lg bg-surface border border-border text-xs text-text",
                                value: "{reason_input}",
                                placeholder: t("Brief reason for transparency log"),
                                oninput: move |e| reason_input.set(e.value()),
                            }
                        }
                    }

                    if can_official {
                        div { class: "rounded-xl border border-amber-500/35 bg-amber-500/5 p-3.5 space-y-2.5",
                            div { class: "flex items-center justify-between gap-2",
                                span { class: "text-xs font-bold text-amber-500",
                                    {t("Official Forum Moderation (Owner / Admin / Section Mod)")}
                                }
                            }
                            p { class: "text-[11px] text-text-muted",
                                {t("Official redactions replace matching words with [redacted] for all visitors without altering the author's cryptographic signature.")}
                            }
                            div { class: "flex items-center gap-2 flex-wrap",
                                button {
                                    r#type: "button",
                                    disabled: *busy.read() || phrases_input.read().trim().is_empty(),
                                    class: "inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 disabled:opacity-50 text-white text-xs font-semibold",
                                    onclick: {
                                        let owner = target.owner;
                                        move |_| {
                                            let phrases = parse_phrases(&phrases_input.peek());
                                            if phrases.is_empty() {
                                                return;
                                            }
                                            let reason = reason_input.peek().clone();
                                            busy.set(true);
                                            spawn(async move {
                                                let kind = OverlayActionKindV1::RedactMessage {
                                                    topic_id: tid_bytes,
                                                    message_id: mid_bytes,
                                                    rule: RedactionRuleV1 {
                                                        spans: Vec::new(),
                                                        phrases,
                                                        content_hash: Some(body_hash),
                                                    },
                                                };
                                                match publish_official_action(owner, kind, true, Some(reason)).await {
                                                    Ok(()) => {
                                                        crate::components::app::toasts::show(t("Official partial redaction applied."));
                                                        close_post_redaction_modal();
                                                    }
                                                    Err(err) => crate::components::app::toasts::show_error(err),
                                                }
                                                busy.set(false);
                                            });
                                        }
                                    },
                                    Ld { icon: LdScissors, size: 12 }
                                    span { {t("Apply official redaction")} }
                                }
                                button {
                                    r#type: "button",
                                    disabled: *busy.read(),
                                    class: "inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-border bg-panel hover:bg-surface text-xs text-text",
                                    onclick: {
                                        let owner = target.owner;
                                        move |_| {
                                            busy.set(true);
                                            spawn(async move {
                                                let kind = OverlayActionKindV1::RedactMessage {
                                                    topic_id: tid_bytes,
                                                    message_id: mid_bytes,
                                                    rule: RedactionRuleV1 {
                                                        spans: Vec::new(),
                                                        phrases: vec![OverlayTextV1::Plain("undo".to_string())],
                                                        content_hash: None,
                                                    },
                                                };
                                                match publish_official_action(owner, kind, false, None).await {
                                                    Ok(()) => crate::components::app::toasts::show(t("Official redaction removed.")),
                                                    Err(err) => crate::components::app::toasts::show_error(err),
                                                }
                                                busy.set(false);
                                            });
                                        }
                                    },
                                    {t("Undo official redaction")}
                                }
                                button {
                                    r#type: "button",
                                    disabled: *busy.read() || note_input.read().trim().is_empty(),
                                    class: "inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-amber-500/40 bg-panel hover:bg-surface disabled:opacity-50 text-xs text-amber-500 font-semibold",
                                    onclick: {
                                        let owner = target.owner;
                                        move |_| {
                                            let note_val = note_input.peek().trim().to_string();
                                            if note_val.is_empty() {
                                                return;
                                            }
                                            busy.set(true);
                                            spawn(async move {
                                                let kind = OverlayActionKindV1::ModNote {
                                                    topic_id: tid_bytes,
                                                    message_id: mid_bytes,
                                                    note: OverlayTextV1::Plain(note_val),
                                                };
                                                match publish_official_action(owner, kind, true, None).await {
                                                    Ok(()) => {
                                                        crate::components::app::toasts::show(t("Official moderator note published."));
                                                        close_post_redaction_modal();
                                                    }
                                                    Err(err) => crate::components::app::toasts::show_error(err),
                                                }
                                                busy.set(false);
                                            });
                                        }
                                    },
                                    {t("Publish official note")}
                                }
                            }
                        }
                    }

                    // Community Soft Moderator / Team actions
                    div { class: "rounded-xl border border-border bg-surface/50 p-3.5 space-y-3",
                        div { class: "flex items-center justify-between gap-2 flex-wrap",
                            span { class: "text-xs font-bold text-text",
                                {t("Soft Moderation / Recommendation Overlay")}
                            }
                            if !writable_overlays.is_empty() {
                                select {
                                    class: "px-2 py-1 rounded-lg bg-panel border border-border text-xs text-text",
                                    value: "{selected_fid_str}",
                                    onchange: move |e| target_overlay_fid.set(e.value()),
                                    for (_fvk, fid, name, _is_team, cnt) in writable_overlays.iter() {
                                        {
                                            let fb58 = bs58::encode(fid).into_string();
                                            let role = role_badge_label(*cnt);
                                            let lbl = format!("{name} ({role})");
                                            rsx! {
                                                option { key: "wov-{fb58}", value: "{fb58}", "{lbl}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if let Some((fvk, _fid, _ov_name, _is_team, _cnt)) = selected_overlay {
                            div { class: "flex items-center gap-2 flex-wrap",
                                input {
                                    class: "flex-1 min-w-[160px] px-2.5 py-1.5 rounded-lg bg-panel border border-border text-xs text-text placeholder:text-text-muted",
                                    value: "{endorse_label}",
                                    placeholder: t("Optional recommendation label (e.g. Clear technical guide)"),
                                    oninput: move |e| endorse_label.set(e.value()),
                                }
                                button {
                                    r#type: "button",
                                    disabled: *busy.read(),
                                    class: "inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold",
                                    onclick: {
                                        let owner = target.owner;
                                        let vk = fvk.clone();
                                        let is_op = target.is_topic_op;
                                        move |_| {
                                            let lbl = endorse_label.peek().trim().to_string();
                                            let label_opt = if lbl.is_empty() { None } else { Some(OverlayTextV1::Plain(lbl)) };
                                            let reason = reason_input.peek().clone();
                                            let vk_c = vk.clone();
                                            busy.set(true);
                                            spawn(async move {
                                                let kind = if is_op {
                                                    OverlayActionKindV1::EndorseTopic { topic_id: tid_bytes, label: label_opt }
                                                } else {
                                                    OverlayActionKindV1::EndorseMessage { topic_id: tid_bytes, message_id: mid_bytes, label: label_opt }
                                                };
                                                match publish_overlay_action(owner, vk_c, kind, true, Some(reason)).await {
                                                    Ok(()) => {
                                                        crate::components::app::toasts::show(t("Post recommended on your overlay."));
                                                        close_post_redaction_modal();
                                                    }
                                                    Err(err) => crate::components::app::toasts::show_error(err),
                                                }
                                                busy.set(false);
                                            });
                                        }
                                    },
                                    Ld { icon: LdSparkles, size: 12 }
                                    span { {t("Recommend / Highlight")} }
                                }
                            }

                            div { class: "flex items-center gap-2 flex-wrap",
                                button {
                                    r#type: "button",
                                    disabled: *busy.read(),
                                    class: "inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-border bg-panel hover:bg-surface text-xs text-text",
                                    onclick: {
                                        let owner = target.owner;
                                        let vk = fvk.clone();
                                        let is_op = target.is_topic_op;
                                        move |_| {
                                            let reason = reason_input.peek().clone();
                                            let vk_c = vk.clone();
                                            busy.set(true);
                                            spawn(async move {
                                                let kind = if is_op {
                                                    OverlayActionKindV1::HideTopic { topic_id: tid_bytes }
                                                } else {
                                                    OverlayActionKindV1::HideMessage { topic_id: tid_bytes, message_id: mid_bytes }
                                                };
                                                match publish_overlay_action(owner, vk_c, kind, true, Some(reason)).await {
                                                    Ok(()) => {
                                                        crate::components::app::toasts::show(t("Hidden on your moderation overlay."));
                                                        close_post_redaction_modal();
                                                    }
                                                    Err(err) => crate::components::app::toasts::show_error(err),
                                                }
                                                busy.set(false);
                                            });
                                        }
                                    },
                                    Ld { icon: LdEyeOff, size: 12 }
                                    span { if target.is_topic_op { {t("Hide topic")} } else { {t("Hide post")} } }
                                }

                                if let Some(auth_id) = target.author_id {
                                    button {
                                        r#type: "button",
                                        disabled: *busy.read(),
                                        class: "inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-border bg-panel hover:bg-surface text-xs text-text",
                                        onclick: {
                                            let owner = target.owner;
                                            let vk = fvk.clone();
                                            move |_| {
                                                let reason = reason_input.peek().clone();
                                                let vk_c = vk.clone();
                                                busy.set(true);
                                                spawn(async move {
                                                    let kind = OverlayActionKindV1::MuteMember { member_id: *auth_id.as_bytes() };
                                                    match publish_overlay_action(owner, vk_c, kind, true, Some(reason)).await {
                                                        Ok(()) => {
                                                            crate::components::app::toasts::show(t("Author muted on your moderation overlay."));
                                                            close_post_redaction_modal();
                                                        }
                                                        Err(err) => crate::components::app::toasts::show_error(err),
                                                    }
                                                    busy.set(false);
                                                });
                                            }
                                        },
                                        Ld { icon: LdVolumeX, size: 12 }
                                        span { {t("Mute author")} }
                                    }
                                }

                                button {
                                    r#type: "button",
                                    disabled: *busy.read() || phrases_input.read().trim().is_empty(),
                                    class: "inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-border bg-panel hover:bg-surface disabled:opacity-50 text-xs text-text",
                                    onclick: {
                                        let owner = target.owner;
                                        let vk = fvk.clone();
                                        move |_| {
                                            let phrases = parse_phrases(&phrases_input.peek());
                                            if phrases.is_empty() {
                                                return;
                                            }
                                            let reason = reason_input.peek().clone();
                                            let vk_c = vk.clone();
                                            busy.set(true);
                                            spawn(async move {
                                                let kind = OverlayActionKindV1::RedactMessage {
                                                    topic_id: tid_bytes,
                                                    message_id: mid_bytes,
                                                    rule: RedactionRuleV1 {
                                                        spans: Vec::new(),
                                                        phrases,
                                                        content_hash: Some(body_hash),
                                                    },
                                                };
                                                match publish_overlay_action(owner, vk_c, kind, true, Some(reason)).await {
                                                    Ok(()) => {
                                                        crate::components::app::toasts::show(t("Soft redaction applied on your overlay."));
                                                        close_post_redaction_modal();
                                                    }
                                                    Err(err) => crate::components::app::toasts::show_error(err),
                                                }
                                                busy.set(false);
                                            });
                                        }
                                    },
                                    Ld { icon: LdScissors, size: 12 }
                                    span { {t("Soft-redact words")} }
                                }

                                button {
                                    r#type: "button",
                                    disabled: *busy.read() || note_input.read().trim().is_empty(),
                                    class: "inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-border bg-panel hover:bg-surface disabled:opacity-50 text-xs text-text",
                                    onclick: {
                                        let owner = target.owner;
                                        let vk = fvk.clone();
                                        move |_| {
                                            let note_val = note_input.peek().trim().to_string();
                                            if note_val.is_empty() {
                                                return;
                                            }
                                            let vk_c = vk.clone();
                                            busy.set(true);
                                            spawn(async move {
                                                let kind = OverlayActionKindV1::ModNote {
                                                    topic_id: tid_bytes,
                                                    message_id: mid_bytes,
                                                    note: OverlayTextV1::Plain(note_val),
                                                };
                                                match publish_overlay_action(owner, vk_c, kind, true, None).await {
                                                    Ok(()) => {
                                                        crate::components::app::toasts::show(t("Soft moderator note published."));
                                                        close_post_redaction_modal();
                                                    }
                                                    Err(err) => crate::components::app::toasts::show_error(err),
                                                }
                                                busy.set(false);
                                            });
                                        }
                                    },
                                    span { {t("Add soft note")} }
                                }
                            }
                        } else {
                            div { class: "flex items-center justify-between gap-2 flex-wrap",
                                p { class: "text-xs text-text-muted",
                                    {t("Create a personal Moderator Profile first to apply soft filters or recommendations.")}
                                }
                                button {
                                    r#type: "button",
                                    class: "px-3 py-1 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold",
                                    onclick: {
                                        let owner = target.owner;
                                        move |_| {
                                            close_post_redaction_modal();
                                            open_mod_overlay_modal(owner);
                                        }
                                    },
                                    {t("Open Moderators & Teams")}
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Community Soft Moderation ("Mod Filters — Moderators & Teams") modal for
/// Imageboards, reusing `fora-mod-overlay-contract` with `KeySetId::from_bytes(board_instance)`
/// as scope and the device's persistent `device_mod_seed` (completely separate from
/// anonymous per-thread posting keys). Also houses the relocated `Copy My Safety Mod ID`
/// button for Owner Presidio delegation.
#[component]
pub fn IbModOverlayModal() -> Element {
    let mut tab = use_signal(|| OverlayTab::Browse);
    let mut custom_id_input = use_signal(String::new);
    let mut my_name = use_signal(String::new);
    let mut my_manifesto = use_signal(String::new);
    let mut my_list_in_dir = use_signal(|| true);
    let mut selected_co_mod = use_signal(String::new);
    let mut pending_co_mods = use_signal(Vec::<[u8; 32]>::new);
    let mut loaded_for = use_signal(|| None::<[u8; 32]>);
    let mut show_safety_info = use_signal(|| false);
    let mut busy = use_signal(|| false);

    let open_board = *IB_MOD_OVERLAY_MODAL.read();

    use_effect(move || {
        let Some(board_inst) = *IB_MOD_OVERLAY_MODAL.read() else {
            return;
        };
        if *loaded_for.peek() == Some(board_inst) {
            return;
        }
        loaded_for.set(Some(board_inst));
        let scope = KeySetId::from_bytes(board_inst);
        ensure_subscribed_overlays_loaded(scope);
        if let Ok((seed, _)) = ensure_device_mod_identity() {
            if let Ok((my_vk, my_id)) = overlay_vk_and_id_from_seed(&seed) {
                ensure_overlay_loaded(scope, my_vk);
                if let Some(ov) = MOD_OVERLAYS.peek().get(&(scope, my_id)) {
                    if let Some(prof) = &ov.profile {
                        my_name.set(decode_plain_overlay_text(&prof.payload.display_name));
                        my_manifesto.set(decode_plain_overlay_text(&prof.payload.manifesto));
                        pending_co_mods.set(ov.active_co_moderators(my_id));
                        return;
                    }
                }
            }
        }
        my_name.set(String::new());
        my_manifesto.set(String::new());
        pending_co_mods.set(Vec::new());
    });

    let Some(board_inst) = open_board else {
        return rsx! {};
    };

    let scope = KeySetId::from_bytes(board_inst);
    let scope_b58 = scope.to_base58();
    let dir = MOD_DIRECTORIES.read().get(&scope).cloned().unwrap_or_default();
    let ovs = MOD_OVERLAYS.read();
    let prefs: BoardModOverlayPrefsV1 = MOD_OVERLAY_PREFS
        .read()
        .get(&scope_b58)
        .cloned()
        .unwrap_or_default();

    let mod_seed_and_safety = ensure_device_mod_identity().ok();
    let my_seed = mod_seed_and_safety.as_ref().map(|(s, _)| *s);
    let my_safety_id_b58 = mod_seed_and_safety
        .as_ref()
        .map(|(_, id)| id.clone())
        .unwrap_or_default();
    let my_overlay_id = my_seed
        .as_ref()
        .and_then(|s| overlay_vk_and_id_from_seed(s).ok())
        .map(|(_, id)| id);
    let my_overlay_id_b58 = my_overlay_id
        .map(|id| bs58::encode(id).into_string())
        .unwrap_or_default();

    // Teams where this device's moderation identity was added as a co-moderator.
    let mut co_mod_teams: Vec<([u8; 32], OverlayVk, String, usize)> = Vec::new();
    if let Some(me) = my_overlay_id {
        for ((o_scope, fid), ov) in ovs.iter() {
            if *o_scope != scope || *fid == me {
                continue;
            }
            if ov.active_co_moderators(*fid).contains(&me) {
                let fvk = ov
                    .profile
                    .as_ref()
                    .map(|p| p.founder_vk.clone())
                    .or_else(|| dir.registered_overlays.get(fid).map(|l| l.founder_vk.clone()));
                if let Some(vk) = fvk {
                    let count = ov.active_member_count(*fid);
                    let name = ov
                        .profile
                        .as_ref()
                        .map(|p| decode_plain_overlay_text(&p.payload.display_name))
                        .unwrap_or_else(|| bs58::encode(&fid[..6]).into_string());
                    co_mod_teams.push((*fid, vk, name, count));
                }
            }
        }
    }

    // Other listed moderators on this imageboard eligible to be invited as co-moderators.
    let mut listed_co_mod_choices: Vec<(String, String)> = dir
        .registered_overlays
        .iter()
        .filter_map(|(fid, listing)| {
            if Some(*fid) == my_overlay_id || pending_co_mods.read().contains(fid) {
                return None;
            }
            let b58 = bs58::encode(fid).into_string();
            let name = decode_plain_overlay_text(&listing.payload.display_name);
            Some((b58, name))
        })
        .collect();
    listed_co_mod_choices.sort_by(|a, b| a.1.to_lowercase().cmp(&b.1.to_lowercase()));

    let active_tab = *tab.read();
    let tab_btn = |active: bool| {
        if active {
            "px-3 py-1.5 rounded-lg bg-accent text-white text-xs font-semibold transition-colors"
        } else {
            "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text-muted hover:text-text transition-colors"
        }
    };

    let my_total_count = 1 + pending_co_mods.read().len();
    let my_section_heading = if my_total_count >= 2 {
        tf(
            "Your Moderation Team ({count} moderators)",
            &[("count", &my_total_count.to_string())],
        )
    } else {
        t("Your Moderator Profile (1 person)")
    };

    // Listed active moderators & teams on this imageboard.
    let mut listed: Vec<_> = dir
        .registered_overlays
        .iter()
        .filter(|(_, l)| l.payload.active)
        .collect();
    listed.sort_by(|a, b| b.1.payload.updated_at.cmp(&a.1.payload.updated_at));

    rsx! {
        div {
            class: "fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-xs p-3 sm:p-4",
            onclick: move |_| close_ib_mod_overlay_modal(),
            div {
                class: "bg-panel border border-border rounded-2xl shadow-2xl w-full max-w-2xl max-h-[88vh] flex flex-col overflow-hidden",
                onclick: move |ev| ev.stop_propagation(),

                // Header
                div { class: "flex items-center justify-between gap-2 px-4 sm:px-5 py-3.5 border-b border-border",
                    div { class: "flex items-center gap-2.5 min-w-0",
                        Ld { icon: LdShield, size: 18, class: "text-accent flex-shrink-0" }
                        div { class: "min-w-0",
                            h2 { class: "text-sm sm:text-base font-semibold text-text truncate",
                                {t("Mod Filters — Moderators & Teams")}
                            }
                            p { class: "text-[11px] text-text-muted leading-snug",
                                {t("Optional user-chosen moderators & teams — separate from the board Owner. Posting stays 100% anonymous.")}
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "p-1.5 rounded-lg text-text-muted hover:text-text hover:bg-surface transition-colors flex-shrink-0",
                        title: t("Close"),
                        aria_label: t("Close"),
                        onclick: move |_| close_ib_mod_overlay_modal(),
                        Ld { icon: LdX, size: 16 }
                    }
                }

                // Tabs
                div { class: "flex items-center gap-1.5 px-4 sm:px-5 py-2.5 border-b border-border bg-surface/30 flex-wrap",
                    button {
                        r#type: "button",
                        class: tab_btn(active_tab == OverlayTab::Browse),
                        onclick: move |_| tab.set(OverlayTab::Browse),
                        {t("Browse & Subscriptions")}
                    }
                    button {
                        r#type: "button",
                        class: tab_btn(active_tab == OverlayTab::MyOverlay),
                        onclick: move |_| tab.set(OverlayTab::MyOverlay),
                        {t("My Moderator Profile")}
                    }
                    button {
                        r#type: "button",
                        class: tab_btn(active_tab == OverlayTab::Log),
                        onclick: move |_| tab.set(OverlayTab::Log),
                        {t("Transparency Log")}
                    }
                }

                // Body
                div { class: "flex-1 min-h-0 overflow-y-auto p-4 sm:p-5 space-y-4",
                    if active_tab == OverlayTab::Browse {
                        // Subscription rules (label stacked above select for mobile safety)
                        div { class: "p-3.5 rounded-xl bg-surface/60 border border-border space-y-2.5",
                            div { class: "space-y-1",
                                label { class: "block text-xs font-medium text-text",
                                    {t("Hide posts when:")}
                                }
                                select {
                                    class: "w-full px-2.5 py-1.5 rounded-lg bg-panel border border-border text-xs text-text",
                                    value: "{prefs.quorum}",
                                    onchange: {
                                        let bid = scope_b58.clone();
                                        move |ev| {
                                            if let Ok(q) = ev.value().parse::<u8>() {
                                                set_mod_overlay_quorum(&bid, q);
                                            }
                                        }
                                    },
                                    option { value: "1", {t("Any 1 subscribed moderator/team flags it")} }
                                    option { value: "2", {t("At least 2 subscribed moderators/teams agree")} }
                                    option { value: "3", {t("At least 3 subscribed moderators/teams agree")} }
                                }
                            }
                            label { class: "flex items-center gap-2 text-xs text-text-muted cursor-pointer select-none",
                                input {
                                    r#type: "checkbox",
                                    class: "rounded border-border accent-accent",
                                    checked: prefs.hide_stubs,
                                    onchange: {
                                        let bid = scope_b58.clone();
                                        move |ev| set_mod_overlay_hide_stubs(&bid, ev.checked())
                                    },
                                }
                                span { {t("Completely hide flagged posts (no collapsed notice)")} }
                            }
                            div { class: "flex items-center gap-2",
                                input {
                                    r#type: "text",
                                    class: "flex-1 min-w-0 px-2.5 py-1.5 rounded-lg bg-panel border border-border text-xs text-text placeholder:text-text-muted font-mono",
                                    placeholder: t("Subscribe directly by Moderator/Team ID…"),
                                    value: "{custom_id_input}",
                                    oninput: move |ev| custom_id_input.set(ev.value()),
                                }
                                button {
                                    r#type: "button",
                                    class: "px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold flex-shrink-0",
                                    onclick: {
                                        let bid = scope_b58.clone();
                                        move |_| {
                                            let raw = custom_id_input.peek().trim().to_string();
                                            if raw.is_empty() {
                                                return;
                                            }
                                            match bs58::decode(&raw).into_vec().ok().and_then(|v| <[u8; 32]>::try_from(v).ok()) {
                                                Some(fid) => {
                                                    subscribe_mod_overlay(&bid, raw);
                                                    if let Some(vk) = resolve_public_overlay_vk(scope, fid) {
                                                        ensure_overlay_loaded(scope, vk);
                                                    }
                                                    custom_id_input.set(String::new());
                                                    crate::components::app::toasts::show(t("Subscribed to moderation overlay."));
                                                }
                                                None => crate::components::app::toasts::show_error(t("Invalid base58 Moderator/Team ID.")),
                                            }
                                        }
                                    },
                                    {t("+ Subscribe")}
                                }
                            }
                        }

                        // Public list of volunteer Moderators & Teams on this imageboard
                        if listed.is_empty() {
                            div { class: "p-5 rounded-xl bg-surface/40 border border-border text-center space-y-2",
                                p { class: "text-xs text-text-muted",
                                    {t("No public moderators or moderation teams listed on this imageboard yet.")}
                                }
                                button {
                                    r#type: "button",
                                    class: "px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold",
                                    onclick: move |_| tab.set(OverlayTab::MyOverlay),
                                    {t("Volunteer as Moderator")}
                                }
                            }
                        } else {
                            div { class: "space-y-2",
                                for (fid, listing) in listed {
                                    {
                                        let fid_arr = *fid;
                                        let fid_b58 = bs58::encode(fid_arr).into_string();
                                        let is_sub = prefs.subscribed_founders.contains(&fid_b58);
                                        let name = decode_plain_overlay_text(&listing.payload.display_name);
                                        let manifesto = decode_plain_overlay_text(&listing.payload.manifesto);
                                        let count = ovs
                                            .get(&(scope, fid_arr))
                                            .map(|o| o.active_member_count(fid_arr))
                                            .unwrap_or_else(|| listing.payload.active_mod_count.max(1) as usize);
                                        let role_lbl = role_badge_label(count);
                                        let hides = listing.payload.stats_30d.hidden_count;
                                        let endorsements = listing.payload.stats_30d.endorsed_count;
                                        let fvk = listing.founder_vk.clone();
                                        let bid = scope_b58.clone();
                                        let fid_toggle = fid_b58.clone();
                                        let fid_copy = fid_b58.clone();
                                        rsx! {
                                            div {
                                                key: "ib-ov-{fid_b58}",
                                                class: "p-3.5 rounded-xl bg-surface/60 border border-border space-y-1.5",
                                                div { class: "flex items-start justify-between gap-2",
                                                    div { class: "min-w-0 space-y-0.5",
                                                        div { class: "flex items-center gap-1.5 flex-wrap",
                                                            span { class: "text-sm font-semibold text-text break-words", "{name}" }
                                                            span { class: "inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-medium bg-panel border border-border text-text-muted",
                                                                if count >= 2 {
                                                                    Ld { icon: LdUsers, size: 11, class: "text-accent" }
                                                                }
                                                                "{role_lbl}"
                                                            }
                                                        }
                                                        if !manifesto.trim().is_empty() {
                                                            p { class: "text-xs text-text-muted break-words", "{manifesto}" }
                                                        }
                                                        p { class: "text-[11px] text-text-muted",
                                                            {tf("30d: {hides} hidden · {endorse} recommended", &[
                                                                ("hides", &hides.to_string()),
                                                                ("endorse", &endorsements.to_string()),
                                                            ])}
                                                        }
                                                    }
                                                    div { class: "flex items-center gap-1.5 flex-shrink-0",
                                                        button {
                                                            r#type: "button",
                                                            class: "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-panel hover:bg-surface-hover border border-border text-text-muted hover:text-text",
                                                            title: t("Copy Moderator/Team ID"),
                                                            aria_label: t("Copy Moderator/Team ID"),
                                                            onclick: move |_| {
                                                                crate::util::copy_to_clipboard(&fid_copy);
                                                                crate::components::app::toasts::show(t("Moderator/Team ID copied."));
                                                            },
                                                            Ld { icon: LdCopy, size: 12 }
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: if is_sub {
                                                                "h-7 inline-flex items-center gap-1 px-2.5 rounded-lg bg-accent text-white text-xs font-semibold"
                                                            } else {
                                                                "h-7 inline-flex items-center gap-1 px-2.5 rounded-lg bg-panel hover:bg-surface-hover border border-border text-xs text-text"
                                                            },
                                                            onclick: move |_| {
                                                                let now_sub = toggle_subscribe_mod_overlay(&bid, fid_toggle.clone());
                                                                if now_sub {
                                                                    ensure_overlay_loaded(scope, fvk.clone());
                                                                }
                                                            },
                                                            if is_sub {
                                                                Ld { icon: LdCheck, size: 12 }
                                                                span { {t("Subscribed")} }
                                                            } else {
                                                                span { {t("Subscribe")} }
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

                        // Relocated Safety Mod ID box (for Owner Presidio delegation)
                        div { class: "p-3.5 rounded-xl bg-surface/40 border border-border/80 space-y-2",
                            div { class: "flex items-center justify-between gap-2 flex-wrap",
                                div { class: "flex items-center gap-1.5 min-w-0",
                                    Ld { icon: LdShieldCheck, size: 14, class: "text-accent flex-shrink-0" }
                                    span { class: "text-xs font-semibold text-text",
                                        {t("Safety Mod ID (Owner delegation)")}
                                    }
                                    button {
                                        r#type: "button",
                                        class: "p-0.5 rounded text-text-muted hover:text-accent transition-colors",
                                        title: t("What is a Safety Mod?"),
                                        aria_label: t("What is a Safety Mod?"),
                                        onclick: move |_| {
                                            let cur = *show_safety_info.peek();
                                            show_safety_info.set(!cur);
                                        },
                                        Ld { icon: LdInfo, size: 13 }
                                    }
                                }
                                button {
                                    r#type: "button",
                                    class: "h-8 inline-flex items-center gap-1.5 px-3 rounded-lg bg-panel hover:bg-surface-hover border border-border text-xs font-medium text-text transition-colors flex-shrink-0",
                                    onclick: {
                                        let id_to_copy = my_safety_id_b58.clone();
                                        move |_| {
                                            if !id_to_copy.is_empty() {
                                                crate::util::copy_to_clipboard(&id_to_copy);
                                                crate::components::app::toasts::show(t("Your Safety Mod ID has been copied."));
                                            }
                                        }
                                    },
                                    Ld { icon: LdCopy, size: 13, class: "text-accent" }
                                    span { {t("Copy My Safety Mod ID")} }
                                }
                            }
                            if *show_safety_info.read() {
                                p { class: "text-[11px] text-text-muted leading-relaxed",
                                    {t("Share this ID with a board Owner if they want to delegate Presidio & illegal-media removal powers to you. It is completely separate from your anonymous posting keys.")}
                                }
                            }
                        }
                    } else if active_tab == OverlayTab::MyOverlay {
                        div { class: "space-y-4",
                            div { class: "p-3.5 rounded-xl bg-surface/60 border border-border space-y-3",
                                div { class: "flex items-center justify-between gap-2 flex-wrap",
                                    h3 { class: "text-sm font-semibold text-text", "{my_section_heading}" }
                                    if !my_overlay_id_b58.is_empty() {
                                        button {
                                            r#type: "button",
                                            class: "inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-panel hover:bg-surface-hover border border-border text-[11px] text-text-muted hover:text-text",
                                            onclick: {
                                                let cid = my_overlay_id_b58.clone();
                                                move |_| {
                                                    crate::util::copy_to_clipboard(&cid);
                                                    crate::components::app::toasts::show(t("Your Moderator/Team ID has been copied."));
                                                }
                                            },
                                            Ld { icon: LdCopy, size: 11 }
                                            span { {t("Copy my ID")} }
                                        }
                                    }
                                }
                                p { class: "text-[11px] text-text-muted leading-relaxed",
                                    {t("Users can choose to subscribe to your filters on this imageboard. Your moderator identity is unlinkable to your anonymous posts.")}
                                }
                                div { class: "space-y-1",
                                    label { class: "text-xs font-medium text-text", {t("Display name")} }
                                    input {
                                        r#type: "text",
                                        class: "w-full h-9 px-2.5 rounded-lg bg-panel border border-border text-xs text-text",
                                        placeholder: t("e.g. Spam Patrol, Off-Topic Filter…"),
                                        value: "{my_name}",
                                        oninput: move |ev| my_name.set(ev.value()),
                                    }
                                }
                                div { class: "space-y-1",
                                    label { class: "text-xs font-medium text-text", {t("Moderation criteria / manifesto (optional)")} }
                                    textarea {
                                        rows: 2,
                                        class: "w-full p-2.5 rounded-lg bg-panel border border-border text-xs text-text",
                                        placeholder: t("Describe what you hide or recommend so users can decide whether to subscribe…"),
                                        value: "{my_manifesto}",
                                        oninput: move |ev| my_manifesto.set(ev.value()),
                                    }
                                }
                                label { class: "flex items-center gap-2 text-xs text-text cursor-pointer select-none",
                                    input {
                                        r#type: "checkbox",
                                        class: "rounded border-border accent-accent",
                                        checked: *my_list_in_dir.read(),
                                        onchange: move |ev| my_list_in_dir.set(ev.checked()),
                                    }
                                    span { {t("List publicly on this imageboard")} }
                                }

                                // Co-moderators section (1 person = Moderator; 2+ = Moderation Team)
                                div { class: "pt-2 border-t border-border/60 space-y-2",
                                    div { class: "text-xs font-medium text-text",
                                        {t("Co-moderators (optional — turns your profile into a Moderation Team)")}
                                    }
                                    if !pending_co_mods.read().is_empty() {
                                        div { class: "flex flex-wrap gap-1.5",
                                            for cid in pending_co_mods.read().iter().copied() {
                                                {
                                                    let cid_b58 = bs58::encode(cid).into_string();
                                                    let label = dir
                                                        .registered_overlays
                                                        .get(&cid)
                                                        .map(|l| decode_plain_overlay_text(&l.payload.display_name))
                                                        .unwrap_or_else(|| format!("{}…", &cid_b58[..8.min(cid_b58.len())]));
                                                    rsx! {
                                                        span {
                                                            key: "ib-co-{cid_b58}",
                                                            class: "inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-panel border border-border text-[11px] text-text",
                                                            "{label}"
                                                            button {
                                                                r#type: "button",
                                                                class: "text-text-muted hover:text-red-400",
                                                                onclick: move |_| {
                                                                    pending_co_mods.write().retain(|x| *x != cid);
                                                                },
                                                                Ld { icon: LdX, size: 11 }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if !listed_co_mod_choices.is_empty() {
                                        div { class: "flex items-center gap-2",
                                            select {
                                                class: "flex-1 min-w-0 h-8 px-2 rounded-lg bg-panel border border-border text-xs text-text",
                                                value: "{selected_co_mod}",
                                                onchange: move |ev| selected_co_mod.set(ev.value()),
                                                option { value: "", {t("Select a listed moderator to add…")} }
                                                for (b58, name) in listed_co_mod_choices {
                                                    option { value: "{b58}", "{name}" }
                                                }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "h-8 px-2.5 rounded-lg bg-panel hover:bg-surface-hover border border-border text-xs text-text flex-shrink-0",
                                                onclick: move |_| {
                                                    let raw = selected_co_mod.peek().trim().to_string();
                                                    if let Ok(bytes) = bs58::decode(&raw).into_vec() {
                                                        if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
                                                            if !pending_co_mods.peek().contains(&arr) {
                                                                pending_co_mods.write().push(arr);
                                                            }
                                                            selected_co_mod.set(String::new());
                                                        }
                                                    }
                                                },
                                                Ld { icon: LdPlus, size: 13 }
                                            }
                                        }
                                    }
                                }

                                div { class: "flex items-center justify-end gap-2 pt-2 border-t border-border/60",
                                    button {
                                        r#type: "button",
                                        disabled: *busy.read() || my_name.read().trim().is_empty(),
                                        class: "px-4 py-1.5 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-50 text-white text-xs font-semibold",
                                        onclick: move |_| {
                                            let Some(seed) = my_seed else {
                                                crate::components::app::toasts::show_error(t("Moderation identity unavailable."));
                                                return;
                                            };
                                            let name_v = my_name.peek().trim().to_string();
                                            let man_v = my_manifesto.peek().trim().to_string();
                                            let list_pub = *my_list_in_dir.peek();
                                            let co_vks: Vec<OverlayVk> = pending_co_mods
                                                .peek()
                                                .iter()
                                                .filter_map(|id| resolve_public_overlay_vk(scope, *id))
                                                .collect();
                                            let bid = scope_b58.clone();
                                            busy.set(true);
                                            spawn(async move {
                                                match save_public_overlay_profile_with_seed(
                                                    scope, &seed, name_v, man_v, co_vks, list_pub,
                                                )
                                                .await
                                                {
                                                    Ok(fid) => {
                                                        let fid_b58 = bs58::encode(fid).into_string();
                                                        subscribe_mod_overlay(&bid, fid_b58);
                                                        crate::components::app::toasts::show(t("Moderator profile saved."));
                                                    }
                                                    Err(err) => crate::components::app::toasts::show_error(err),
                                                }
                                                busy.set(false);
                                            });
                                        },
                                        {if *busy.read() { t("Saving…") } else { t("Save Moderator Profile") }}
                                    }
                                }
                            }

                            // Teams where user is a co-moderator
                            if !co_mod_teams.is_empty() {
                                div { class: "p-3.5 rounded-xl bg-surface/60 border border-border space-y-2",
                                    h3 { class: "text-xs font-semibold text-text",
                                        {t("Moderation Teams you belong to")}
                                    }
                                    for (fid, fvk, name, count) in co_mod_teams {
                                        {
                                            let fid_b58 = bs58::encode(fid).into_string();
                                            let role_lbl = role_badge_label(count);
                                            rsx! {
                                                div {
                                                    key: "ib-coteam-{fid_b58}",
                                                    class: "flex items-center justify-between gap-2 p-2 rounded-lg bg-panel border border-border",
                                                    div { class: "min-w-0",
                                                        div { class: "text-xs font-semibold text-text truncate", "{name}" }
                                                        div { class: "text-[11px] text-text-muted", "{role_lbl}" }
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        disabled: *busy.read(),
                                                        class: "inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-red-500/15 hover:bg-red-500/25 border border-red-500/30 text-red-400 text-[11px] font-medium",
                                                        onclick: move |_| {
                                                            let Some(seed) = my_seed else { return; };
                                                            let vk = fvk.clone();
                                                            busy.set(true);
                                                            spawn(async move {
                                                                match leave_public_overlay_team_with_seed(scope, &seed, vk).await {
                                                                    Ok(()) => crate::components::app::toasts::show(t("You left the moderation team.")),
                                                                    Err(e) => crate::components::app::toasts::show_error(e),
                                                                }
                                                                busy.set(false);
                                                            });
                                                        },
                                                        Ld { icon: LdLogOut, size: 11 }
                                                        span { {t("Leave team")} }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        // Transparency Log tab
                        {
                            let mut log_entries: Vec<(i64, String, String, Option<String>)> = Vec::new();
                            for fid_b58 in &prefs.subscribed_founders {
                                if let Ok(bytes) = bs58::decode(fid_b58).into_vec() {
                                    if let Ok(fid) = <[u8; 32]>::try_from(bytes) {
                                        if let Some(ov) = ovs.get(&(scope, fid)) {
                                            let ov_name = ov
                                                .profile
                                                .as_ref()
                                                .map(|p| decode_plain_overlay_text(&p.payload.display_name))
                                                .unwrap_or_else(|| bs58::encode(&fid[..6]).into_string());
                                            for act in ov.actions.values() {
                                                if !act.payload.active {
                                                    continue;
                                                }
                                                let kind_lbl = action_kind_label(&act.payload.kind);
                                                let reason = act.payload.reason.as_ref().map(decode_plain_overlay_text);
                                                log_entries.push((act.payload.updated_at, ov_name.clone(), kind_lbl, reason));
                                            }
                                        }
                                    }
                                }
                            }
                            log_entries.sort_by(|a, b| b.0.cmp(&a.0));
                            if log_entries.is_empty() {
                                rsx! {
                                    div { class: "p-6 rounded-xl bg-surface/40 border border-border text-center text-xs text-text-muted",
                                        {t("No moderation actions logged by your subscribed moderators/teams yet.")}
                                    }
                                }
                            } else {
                                rsx! {
                                    div { class: "space-y-2",
                                        for (idx, (ts, ov_name, kind_lbl, reason)) in log_entries.into_iter().take(100).enumerate() {
                                            div {
                                                key: "ib-log-{idx}-{ts}",
                                                class: "p-3 rounded-xl bg-surface/60 border border-border text-xs space-y-0.5",
                                                div { class: "flex items-center justify-between gap-2",
                                                    span { class: "font-semibold text-text", "{ov_name}" }
                                                    span { class: "px-2 py-0.5 rounded-full bg-panel border border-border text-[10px] text-accent", "{kind_lbl}" }
                                                }
                                                if let Some(r) = reason {
                                                    p { class: "text-text-muted break-words", "{r}" }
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
        }
    }
}
