//! Modal for joining a public board via Open Join (Identity PoW, Viso `ante`,
//! or GhostKey donation bypass).

use crate::board_data::IdentityProfile;
use crate::components::app::{ghostkey, viso_client, BOARDS};
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use crate::util::open_join::join_public_board_open;
use crate::util::pow_miner::{mine_identity_pow, PowProgress};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{LdCpu, LdKeyRound, LdShieldCheck, LdSparkles, LdX};
use fora_core::crypto::KeySetId;
use std::cell::Cell;
use std::rc::Rc;

/// Currently open board key for the Open Join modal.
pub static OPEN_JOIN_MODAL: GlobalSignal<Option<KeySetId>> = Global::new(|| None);

pub fn open(owner_vk: KeySetId) {
    *OPEN_JOIN_MODAL.write() = Some(owner_vk);
}

pub fn close() {
    *OPEN_JOIN_MODAL.write() = None;
}

/// Detect when a user accidentally pastes a Freenet Forum ID, Member ID, or URL
/// into a Nickname input (used for a non-blocking warning).
pub(crate) fn looks_like_pasted_id_or_url(raw: &str, forum_id_b58: Option<&str>) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if forum_id_b58.is_some_and(|fid| !fid.is_empty() && trimmed == fid) {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("freenet:")
        || lower.contains("/forum/")
        || lower.contains("#/forum/")
    {
        return true;
    }
    // Single unbroken base58/base32-like token of 36+ ASCII alphanumerics (e.g. a 43-char Forum ID).
    trimmed.len() >= 36
        && trimmed.bytes().all(|b| b.is_ascii_alphanumeric())
        && trimmed.bytes().any(|b| b.is_ascii_digit())
        && trimmed.bytes().any(|b| b.is_ascii_alphabetic())
}

#[component]
pub fn OpenJoinModal() -> Element {
    // All hooks MUST stay unconditionally above any early return!
    let mut selected_profile_id = use_signal(String::new);
    let mut nickname = use_signal(String::new);
    let mut nickname_customized = use_signal(|| false);
    let mut include_ghostkey = use_signal(|| false);
    let mut include_viso = use_signal(|| false);
    let mut mining = use_signal(|| false);
    let mut mine_progress = use_signal(PowProgress::default);
    let mut cancel_flag = use_signal(|| Rc::new(Cell::new(false)));
    let mut busy_label = use_signal(|| None::<String>);
    let mut error = use_signal(|| None::<String>);
    let mut viso_fallback_url = use_signal(|| None::<String>);
    let mut last_board = use_signal(|| None::<KeySetId>);
    let mut standalone_id = use_signal(|| false);

    use_drop(move || {
        if let Ok(flag) = cancel_flag.try_peek() {
            flag.set(true);
        }
    });

    // Reset modal inputs when opened for a different board or closed externally.
    use_effect(move || {
        let target = *OPEN_JOIN_MODAL.read();
        if *last_board.peek() != target {
            cancel_flag.peek().set(true);
            last_board.set(target);
            error.set(None);
            viso_fallback_url.set(None);
            busy_label.set(None);
            mining.set(false);
            nickname_customized.set(false);
            standalone_id.set(false);
            include_ghostkey.set(false);
            include_viso.set(false);
            let first = BOARDS.peek().profiles.first().cloned();
            if let Some(first) = first {
                selected_profile_id.set(first.id);
                nickname.set(first.name);
            } else {
                selected_profile_id.set(String::new());
                nickname.set(String::new());
            }
        }
    });

    let target_board = *OPEN_JOIN_MODAL.read();

    let Some(owner_vk) = target_board else {
        return rsx! {};
    };

    let profiles = BOARDS.read().profiles.clone();

    let board_info = {
        let boards = BOARDS.read();
        boards.map.get(&owner_vk).map(|b| {
            let cfg = &b.board_state.configuration.configuration;
            let name = cfg
                .display
                .name
                .as_public_bytes()
                .map(|b| String::from_utf8_lossy(b).to_string())
                .unwrap_or_else(|| t("Public forum"));
            (
                name,
                cfg.min_identity_pow_bits,
                cfg.ghostkey_bypass_min_usd,
                cfg.ghostkey_only_join,
                cfg.min_post_pow_bits,
            )
        })
    };
    let Some((board_name, min_pow, gk_min_usd, ghostkey_only, min_post_pow)) = board_info else {
        return rsx! {};
    };
    let required_gk_usd = gk_min_usd.unwrap_or(1).max(1);

    let cur_id = selected_profile_id.read().clone();
    let active_profile: Option<IdentityProfile> = if cur_id.is_empty() {
        None
    } else {
        profiles.iter().find(|p| p.id == cur_id).cloned()
    };

    let use_gk = if ghostkey_only {
        true
    } else {
        *include_ghostkey.read()
    };
    let use_viso = *include_viso.read();

    let (native_bits, available_viso_bits, available_gk_usd, satisfies_policy) =
        match &active_profile {
            Some(p) => {
                let n = p.native_pow_bits();
                let avail_v = p.verified_viso_ante_bits();
                let avail_g = p.ghostkey_amount_usd;
                let attached_v = if use_viso { avail_v } else { 0 };
                let attached_g = if use_gk { avail_g } else { None };
                let pow_ok = n.max(attached_v) >= min_pow;
                let gk_ok = match (gk_min_usd, attached_g) {
                    (Some(req), Some(have)) if req >= 1 => have >= req,
                    (None, Some(have)) if ghostkey_only => have >= required_gk_usd,
                    _ => false,
                };
                let ok = if ghostkey_only {
                    gk_ok
                } else {
                    pow_ok || gk_ok
                };
                (n, avail_v, avail_g, ok)
            }
            None => (0, 0, None, !ghostkey_only && min_pow == 0),
        };

    let is_busy = *mining.read() || busy_label.read().is_some();

    rsx! {
        div {
            class: "fixed inset-0 z-50 flex items-center justify-center p-4",
            role: "dialog",
            aria_modal: "true",
            tabindex: "0",
            onmounted: move |evt| {
                spawn(async move {
                    let _ = evt.set_focus(true).await;
                });
            },
            onkeydown: move |evt: KeyboardEvent| {
                if evt.key() == Key::Escape && !(*mining.read() || busy_label.read().is_some()) {
                    evt.prevent_default();
                    close();
                }
            },
            div {
                class: "absolute inset-0 bg-black/55",
                onclick: move |_| {
                    if !(*mining.read() || busy_label.read().is_some()) {
                        close();
                    }
                },
            }
            div {
                class: "relative z-10 w-full max-w-md bg-panel border border-border rounded-xl shadow-xl overflow-hidden flex flex-col max-h-[90vh]",
                onclick: move |evt| evt.stop_propagation(),
                div { class: "px-5 py-4 border-b border-border flex items-center justify-between gap-2",
                    div { class: "min-w-0",
                        h3 { class: "text-base font-semibold text-text truncate", {tf("Join {name}", &[("name", &board_name)])} }
                        p { class: "text-xs text-text-muted mt-0.5",
                            {if ghostkey_only {
                                tf(
                                    "GhostKey-only forum — requires a valid GhostKey certificate ≥ ${usd}.",
                                    &[("usd", &required_gk_usd.to_string())],
                                )
                            } else if min_pow == 0 {
                                t("Open public forum — free to join, no anti-spam PoW required.")
                            } else if let Some(usd) = gk_min_usd {
                                tf(
                                    "Free anti-spam check ({bits}-bit PoW or Viso ante), or skip with GhostKey ≥ ${usd}.",
                                    &[("bits", &min_pow.to_string()), ("usd", &usd.to_string())],
                                )
                            } else {
                                tf(
                                    "Free anti-spam check ({bits}-bit identity PoW or Viso ante).",
                                    &[("bits", &min_pow.to_string())],
                                )
                            }}
                        }
                        button {
                            r#type: "button",
                            class: "mt-1 text-[11px] text-accent hover:underline",
                            onclick: move |_| {
                                crate::components::identity_guide_modal::open();
                            },
                            {t("How do Identities, PoW & GhostKey work?")}
                        }
                    }
                    button {
                        r#type: "button",
                        class: "p-1 text-text-muted hover:text-text transition-colors flex-shrink-0",
                        aria_label: t("Close"),
                        disabled: is_busy,
                        onclick: move |_| {
                            if !(*mining.read() || busy_label.read().is_some()) {
                                close();
                            }
                        },
                        Ld { icon: LdX, size: 16 }
                    }
                }

                div { class: "px-5 py-4 space-y-4 overflow-y-auto",
                    if min_post_pow > 0 {
                        div { class: "rounded-lg bg-surface border border-border/80 px-3 py-2 text-xs text-text-muted",
                            {tf("Note: this forum also requires a {bits}-bit PoW per topic/reply.", &[("bits", &min_post_pow.to_string())])}
                        }
                    }

                    if let Some(err) = error.read().as_ref() {
                        div { class: "rounded-lg bg-red-500/10 border border-red-500/30 px-3 py-2 text-xs text-icon-danger",
                            "{err}"
                        }
                    }

                    // Identity selector or quick generate
                    div { class: "space-y-2",
                        label { class: "block text-xs font-medium text-text-muted", {t("Identity")} }
                        if !profiles.is_empty() {
                            select {
                                class: "w-full px-3 py-2 rounded-lg bg-surface border border-border text-sm text-text",
                                disabled: is_busy,
                                value: "{cur_id}",
                                onchange: move |evt| {
                                    let val = evt.value();
                                    selected_profile_id.set(val.clone());
                                    if !*nickname_customized.peek() {
                                        if val.is_empty() {
                                            nickname.set(String::new());
                                        } else if let Some(p) = BOARDS.read().profiles.iter().find(|p| p.id == val) {
                                            nickname.set(p.name.clone());
                                        }
                                    }
                                    error.set(None);
                                },
                                for p in profiles.iter() {
                                    option {
                                        key: "{p.id}",
                                        value: "{p.id}",
                                        {
                                            let mut tags = Vec::new();
                                            let eb = p.effective_pow_bits();
                                            if eb > 0 {
                                                tags.push(tf("{bits}b PoW", &[("bits", &eb.to_string())]));
                                            }
                                            if let Some(usd) = p.ghostkey_amount_usd {
                                                tags.push(tf("GK ${usd}", &[("usd", &usd.to_string())]));
                                            }
                                            if p.viso_pk.is_some() {
                                                tags.push("Viso".to_string());
                                            }
                                            if tags.is_empty() {
                                                p.name.clone()
                                            } else {
                                                format!("{} ({})", p.name, tags.join(", "))
                                            }
                                        }
                                    }
                                }
                                option {
                                    key: "__new__",
                                    value: "",
                                    {t("New identity (unlinkable)")}
                                }
                            }
                        } else {
                            p { class: "text-xs text-text-muted",
                                {t("No saved identity yet. Joining will generate a fresh local identity, or you can sign in with Viso.")}
                            }
                        }

                        // Nickname
                        label { class: "block text-xs font-medium text-text-muted pt-1", {t("Display nickname")} }
                        input {
                            r#type: "text",
                            class: "w-full px-3 py-2 rounded-lg bg-surface border border-border text-sm text-text focus:outline-none focus:border-accent",
                            placeholder: t("Choose a nickname"),
                            disabled: is_busy,
                            value: "{nickname}",
                            oninput: move |evt| {
                                let val = evt.value();
                                nickname_customized.set(!val.trim().is_empty());
                                nickname.set(val);
                                error.set(None);
                            },
                        }
                        {
                            let owner_b58 = bs58::encode(owner_vk.as_bytes()).into_string();
                            if looks_like_pasted_id_or_url(&nickname.read(), Some(&owner_b58)) {
                                rsx! {
                                    p { class: "text-[11px] text-amber-400 bg-amber-500/10 border border-amber-500/30 rounded-lg px-2.5 py-1.5",
                                        {t("Looks like you pasted a Forum ID or link instead of a nickname. Normal members need owner or admin approval to rename later.")}
                                    }
                                }
                            } else {
                                rsx! {}
                            }
                        }
                    }

                    // Credential status card
                    if let Some(prof) = active_profile.clone() {
                        div { class: "rounded-lg bg-surface border border-border p-3 space-y-2.5",
                            div { class: "flex items-center justify-between gap-2",
                                span { class: "text-xs font-medium text-text", {t("Identity eligibility")} }
                                if satisfies_policy {
                                    span { class: "inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-accent/15 text-accent text-[11px] font-medium",
                                        Ld { icon: LdShieldCheck, size: 12 }
                                        {t("Ready to join")}
                                    }
                                } else if ghostkey_only {
                                    span { class: "px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-400 text-[11px] font-medium",
                                        {tf("Needs GhostKey ≥ ${usd}", &[("usd", &required_gk_usd.to_string())])}
                                    }
                                } else {
                                    span { class: "px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-400 text-[11px] font-medium",
                                        {tf("Needs {bits}-bit PoW", &[("bits", &min_pow.to_string())])}
                                    }
                                }
                            }
                            div { class: "flex flex-wrap gap-1.5 text-[11px]",
                                span { class: "px-2 py-0.5 rounded bg-panel border border-border text-text-muted",
                                    {tf("Native PoW: {bits}b", &[("bits", &native_bits.to_string())])}
                                }
                                if prof.viso_pk.is_some() {
                                    span {
                                        class: if prof.viso_proof.is_some() && use_viso {
                                            "px-2 py-0.5 rounded bg-panel border border-accent/40 text-accent"
                                        } else {
                                            "px-2 py-0.5 rounded bg-panel border border-border text-text-muted"
                                        },
                                        {if prof.viso_proof.is_some() {
                                            tf("Viso ante: {bits}b", &[("bits", &available_viso_bits.to_string())])
                                        } else {
                                            t("Viso: not yet bound on-chain")
                                        }}
                                    }
                                }
                                if let Some(usd) = available_gk_usd {
                                    span {
                                        class: if use_gk {
                                            "px-2 py-0.5 rounded bg-panel border border-accent/40 text-accent"
                                        } else {
                                            "px-2 py-0.5 rounded bg-panel border border-border text-text-muted"
                                        },
                                        {tf("GhostKey: ${usd}", &[("usd", &usd.to_string())])}
                                    }
                                }
                            }

                            if prof.ghostkey_proof.is_some() && !ghostkey_only {
                                label { class: "flex items-center gap-2 text-xs text-text-muted cursor-pointer",
                                    input {
                                        r#type: "checkbox",
                                        checked: use_gk,
                                        disabled: is_busy,
                                        onchange: move |evt| include_ghostkey.set(evt.checked()),
                                    }
                                    span { {t("Attach GhostKey attestation (links this forum to your GhostKey fingerprint)")} }
                                }
                            }
                            if prof.viso_proof.is_some() {
                                label { class: "flex items-center gap-2 text-xs text-text-muted cursor-pointer",
                                    input {
                                        r#type: "checkbox",
                                        checked: use_viso,
                                        disabled: is_busy,
                                        onchange: move |evt| include_viso.set(evt.checked()),
                                    }
                                    span { {t("Attach Viso persona & ante proof")} }
                                }
                            }

                            // Action helpers when user needs higher PoW or external credential
                            if !satisfies_policy && !*mining.read() {
                                div { class: "flex flex-wrap items-center gap-2 pt-1",
                                    if !ghostkey_only {
                                        button {
                                            r#type: "button",
                                            class: "inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-medium transition-colors",
                                            disabled: is_busy,
                                            onclick: {
                                                let p_id = prof.id.clone();
                                                let member_id = prof.signing_key.member_id();
                                                move |_| {
                                                    let flag = Rc::new(Cell::new(false));
                                                    cancel_flag.set(flag.clone());
                                                    mining.set(true);
                                                    error.set(None);
                                                    let p_id = p_id.clone();
                                                    spawn(async move {
                                                        match mine_identity_pow(member_id, min_pow, flag, move |prog| {
                                                            mine_progress.set(prog);
                                                        }).await {
                                                            Ok((pow, bits)) => {
                                                                BOARDS.with_mut(|b| {
                                                                    if let Some(p) = b.profiles.iter_mut().find(|p| p.id == p_id) {
                                                                        p.identity_pow = Some(pow);
                                                                    }
                                                                });
                                                                let _ = crate::components::app::chat_delegate::save_boards_and_wait().await;
                                                                crate::components::app::toasts::show(tf(
                                                                    "Identity upgraded to {bits}-bit PoW.",
                                                                    &[("bits", &bits.to_string())],
                                                                ));
                                                            }
                                                            Err(e) => error.set(Some(e)),
                                                        }
                                                        mining.set(false);
                                                    });
                                                }
                                            },
                                            Ld { icon: LdCpu, size: 13 }
                                            span { {tf("Raise PoW to {bits}b", &[("bits", &min_pow.to_string())])} }
                                        }
                                    }
                                    if ghostkey_only
                                        || gk_min_usd.is_some_and(|req| {
                                            available_gk_usd.is_none_or(|have| have < req)
                                        })
                                    {
                                        button {
                                            r#type: "button",
                                            class: if ghostkey_only {
                                                "inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-medium transition-colors"
                                            } else {
                                                "inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-panel hover:bg-surface-hover border border-border text-xs text-text transition-colors"
                                            },
                                            disabled: is_busy,
                                            onclick: {
                                                let p_id = prof.id.clone();
                                                let member_id = prof.signing_key.member_id();
                                                move |_| {
                                                    busy_label.set(Some(t("Waiting for GhostKey approval…")));
                                                    error.set(None);
                                                    let p_id = p_id.clone();
                                                    spawn(async move {
                                                        match ghostkey::bind_ghostkey_with_picker(&member_id).await {
                                                            Ok((proof, verified, _label)) => {
                                                                BOARDS.with_mut(|b| {
                                                                    if let Some(p) = b.profiles.iter_mut().find(|p| p.id == p_id) {
                                                                        p.ghostkey_proof = Some(proof);
                                                                        p.ghostkey_fingerprint = Some(verified.fingerprint_b58.clone());
                                                                        p.ghostkey_amount_usd = Some(verified.amount_usd);
                                                                    }
                                                                });
                                                                let _ = crate::components::app::chat_delegate::save_boards_and_wait().await;
                                                                crate::components::app::toasts::show(tf(
                                                                    "GhostKey linked (${usd}).",
                                                                    &[("usd", &verified.amount_usd.to_string())],
                                                                ));
                                                            }
                                                            Err(e) => error.set(Some(e)),
                                                        }
                                                        busy_label.set(None);
                                                    });
                                                }
                                            },
                                            Ld { icon: LdKeyRound, size: 13 }
                                            span {
                                                {if prof.ghostkey_proof.is_some() {
                                                    t("Re-link GhostKey")
                                                } else {
                                                    t("Link GhostKey")
                                                }}
                                            }
                                        }
                                        a {
                                            href: ghostkey::ghostkey_create_url(&format!(
                                                "/view/{}",
                                                bs58::encode(owner_vk.as_bytes()).into_string()
                                            )),
                                            target: "_blank",
                                            rel: "noopener noreferrer",
                                            class: "text-xs text-accent hover:underline",
                                            {t("Get a GhostKey ↗")}
                                        }
                                    }
                                    if !ghostkey_only && prof.viso_pk.is_some() && prof.viso_proof.is_none() {
                                        button {
                                            r#type: "button",
                                            class: "inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-panel hover:bg-surface-hover border border-border text-xs text-text transition-colors",
                                            disabled: is_busy,
                                            onclick: {
                                                let p_id = prof.id.clone();
                                                let member_id = prof.signing_key.member_id();
                                                move |_| {
                                                    let p_id = p_id.clone();
                                                    error.set(None);
                                                    viso_fallback_url.set(None);
                                                    busy_label.set(Some(t("Opening Viso…")));
                                                    spawn(async move {
                                                        match viso_client::start_viso_delegation_connect(p_id, member_id).await {
                                                            Ok(url) => {
                                                                crate::util::sleep(std::time::Duration::from_millis(1500)).await;
                                                                busy_label.set(None);
                                                                viso_fallback_url.set(Some(url));
                                                            }
                                                            Err(e) => {
                                                                busy_label.set(None);
                                                                crate::components::app::toasts::show_error(e.clone());
                                                                error.set(Some(e));
                                                            }
                                                        }
                                                    });
                                                }
                                            },
                                            Ld { icon: LdSparkles, size: 13 }
                                            span { {t("Bind Viso cert")} }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Active mining progress bar
                    if *mining.read() {
                        {
                            let prog = *mine_progress.read();
                            let pct = prog.approx_percent();
                            rsx! {
                                div { class: "rounded-lg bg-surface border border-accent/40 p-3 space-y-2",
                                    div { class: "flex items-center justify-between text-xs",
                                        span { class: "text-text font-medium",
                                            {tf(
                                                "Mining {bits}-bit identity PoW… ({hashes} hashes)",
                                                &[
                                                    ("bits", &prog.target_bits.to_string()),
                                                    ("hashes", &prog.hashes_done.to_string()),
                                                ],
                                            )}
                                        }
                                        button {
                                            r#type: "button",
                                            class: "text-text-muted hover:text-text underline",
                                            onclick: move |_| cancel_flag.read().set(true),
                                            {t("Cancel")}
                                        }
                                    }
                                    div { class: "w-full h-1.5 rounded-full bg-panel overflow-hidden",
                                        div {
                                            class: "h-full bg-accent transition-all duration-150",
                                            style: "width: {pct}%",
                                        }
                                    }
                                }
                            }
                        }
                    } else if let Some(lbl) = busy_label.read().as_ref() {
                        p { class: "text-xs text-text-muted", "{lbl}" }
                    }
                    if let Some(ref viso_url) = *viso_fallback_url.read() {
                        div { class: "rounded-lg bg-surface border border-border px-3 py-2 text-xs text-text-muted flex items-center justify-between gap-2 flex-wrap",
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

                    if active_profile.is_none() {
                        label { class: "flex items-start gap-2.5 cursor-pointer pt-1 border-t border-border/50",
                            input {
                                r#type: "checkbox",
                                class: "mt-0.5 w-3.5 h-3.5 rounded border-border accent-accent",
                                checked: *standalone_id.read(),
                                disabled: is_busy,
                                onchange: move |evt| standalone_id.set(evt.checked()),
                            }
                            div { class: "flex flex-col",
                                span { class: "text-xs text-text",
                                    {t("Independent key (not linked to Master Seed)")}
                                }
                                span { class: "text-[11px] text-text-muted",
                                    {t("Off by default: your new identity is covered by your 24-word Master Seed and encrypted Personal Vault.")}
                                }
                            }
                        }
                    }
                }

                div { class: "px-5 py-3 border-t border-border flex flex-wrap items-center justify-between gap-2",
                    div { class: "flex items-center gap-2",
                        button {
                            r#type: "button",
                            class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text transition-colors",
                            disabled: is_busy,
                            onclick: move |_| {
                                error.set(None);
                                viso_fallback_url.set(None);
                                busy_label.set(Some(t("Opening Viso…")));
                                spawn(async move {
                                    match viso_client::start_viso_identity_connect().await {
                                        Ok(url) => {
                                            crate::util::sleep(std::time::Duration::from_millis(1500)).await;
                                            busy_label.set(None);
                                            viso_fallback_url.set(Some(url));
                                        }
                                        Err(e) => {
                                            busy_label.set(None);
                                            crate::components::app::toasts::show_error(e.clone());
                                            error.set(Some(e));
                                        }
                                    }
                                });
                            },
                            {t("Sign in with Viso")}
                        }
                        button {
                            r#type: "button",
                            class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text-muted hover:text-text transition-colors",
                            disabled: is_busy,
                            onclick: move |_| {
                                close();
                                *crate::components::app::IMPORT_IDENTITY_MODAL.write() = true;
                            },
                            {t("Import ID")}
                        }
                    }
                    div { class: "flex items-center gap-2",
                        button {
                            r#type: "button",
                            class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs sm:text-sm text-text transition-colors",
                            disabled: is_busy,
                            onclick: move |_| {
                                if !(*mining.read() || busy_label.read().is_some()) {
                                    close();
                                }
                            },
                            {t("Cancel")}
                        }
                        button {
                            r#type: "button",
                            class: "px-4 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs sm:text-sm font-medium transition-colors disabled:opacity-50",
                            disabled: is_busy || nickname.read().trim().is_empty() || (active_profile.is_some() && !satisfies_policy),
                            onclick: {
                                let prof_opt = active_profile.clone();
                                move |_| {
                                    let nick = nickname.read().trim().to_string();
                                    if nick.is_empty() {
                                        error.set(Some(t("Please enter a nickname.")));
                                        return;
                                    }
                                    let use_gk_now = ghostkey_only || *include_ghostkey.peek();
                                    let use_viso_now = *include_viso.peek();
                                    let is_standalone = *standalone_id.peek();
                                    let prof_opt = prof_opt.clone();
                                    error.set(None);
                                    spawn(async move {
                                        let created_new = prof_opt.is_none();
                                        let profile = match prof_opt {
                                            Some(p) => p,
                                            None => {
                                                let mut p = if is_standalone {
                                                    let sk = crate::util::hd_wallet::generate_standalone_signing_key();
                                                    IdentityProfile::new(nick.clone(), sk)
                                                } else {
                                                    let (sk, hd_idx) = crate::util::hd_wallet::derive_next_hd_profile();
                                                    IdentityProfile::new_hd(nick.clone(), sk, hd_idx)
                                                };
                                                let member_id = p.signing_key.member_id();
                                                if ghostkey_only {
                                                    busy_label.set(Some(t("Waiting for GhostKey approval…")));
                                                    match ghostkey::bind_ghostkey_with_picker(&member_id).await {
                                                        Ok((proof, verified, _label)) => {
                                                            if verified.amount_usd < required_gk_usd {
                                                                busy_label.set(None);
                                                                error.set(Some(tf(
                                                                    "This forum requires a GhostKey certificate of at least ${required} (selected: ${have}).",
                                                                    &[
                                                                        ("required", &required_gk_usd.to_string()),
                                                                        ("have", &verified.amount_usd.to_string()),
                                                                    ],
                                                                )));
                                                                return;
                                                            }
                                                            p.ghostkey_proof = Some(proof);
                                                            p.ghostkey_fingerprint = Some(verified.fingerprint_b58);
                                                            p.ghostkey_amount_usd = Some(verified.amount_usd);
                                                        }
                                                        Err(e) => {
                                                            busy_label.set(None);
                                                            error.set(Some(e));
                                                            return;
                                                        }
                                                    }
                                                } else if min_pow > 0 {
                                                    let flag = Rc::new(Cell::new(false));
                                                    cancel_flag.set(flag.clone());
                                                    mining.set(true);
                                                    let res = mine_identity_pow(
                                                        member_id,
                                                        min_pow,
                                                        flag,
                                                        move |prog| mine_progress.set(prog),
                                                    )
                                                    .await;
                                                    mining.set(false);
                                                    match res {
                                                        Ok((pow, _)) => p.identity_pow = Some(pow),
                                                        Err(e) => {
                                                            error.set(Some(e));
                                                            return;
                                                        }
                                                    }
                                                }
                                                p
                                            }
                                        };
                                        let profile_is_hd = profile.hd_index.is_some();
                                        let standalone_seed = profile.signing_key.to_bytes();
                                        let nick_for_nudge = nick.clone();
                                        busy_label.set(Some(t("Joining forum…")));
                                        match join_public_board_open(
                                            owner_vk,
                                            profile,
                                            nick,
                                            use_gk_now,
                                            use_viso_now,
                                        )
                                        .await
                                        {
                                            Ok(()) => {
                                                if created_new && is_standalone {
                                                    BOARDS.with_mut(|b| {
                                                        if let Some(bd) = b.map.get_mut(&owner_vk) {
                                                            bd.standalone = true;
                                                        }
                                                    });
                                                    let _ = crate::components::app::chat_delegate::save_boards_and_wait().await;
                                                }
                                                crate::components::app::toasts::show(t("Joined forum! You can now post."));
                                                close();
                                                if created_new && is_standalone {
                                                    crate::components::backup_nudge::show_standalone_phrase(
                                                        nick_for_nudge,
                                                        standalone_seed,
                                                    );
                                                } else if profile_is_hd {
                                                    crate::components::app::vault_contract::schedule_vault_publish();
                                                    if created_new {
                                                        crate::components::backup_nudge::trigger_hd_nudge(tf(
                                                            "Identity \"{name}\" was created with your HD Master Seed.",
                                                            &[("name", &nick_for_nudge)],
                                                        ));
                                                    }
                                                }
                                            }
                                            Err(e) => error.set(Some(e)),
                                        }
                                        busy_label.set(None);
                                    });
                                }
                            },
                            {if active_profile.is_none() && ghostkey_only {
                                t("Link GhostKey & Join")
                            } else if active_profile.is_none() && min_pow > 0 {
                                tf("Mine {bits}b & Join", &[("bits", &min_pow.to_string())])
                            } else {
                                t("Join Forum")
                            }}
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::looks_like_pasted_id_or_url;

    #[test]
    fn looks_like_pasted_id_or_url_detects_ids_and_urls_without_false_positives() {
        let fid = "meESoYTpLdd9KmbsMJd6zanQ2SgpKJSthgc6tGfh9SL";
        assert!(looks_like_pasted_id_or_url(fid, Some(fid)));
        assert!(looks_like_pasted_id_or_url(fid, None));
        assert!(looks_like_pasted_id_or_url(
            "https://freenet.org/open/#/forum/abc",
            None
        ));
        assert!(looks_like_pasted_id_or_url("freenet:BvbQPohf6mico", None));
        assert!(!looks_like_pasted_id_or_url("404", Some(fid)));
        assert!(!looks_like_pasted_id_or_url("HostFat", Some(fid)));
        assert!(!looks_like_pasted_id_or_url("Alice in Wonderland", Some(fid)));
        assert!(!looks_like_pasted_id_or_url("", Some(fid)));
    }
}
