//! Owner Canary banner, passive signed-activity indicator, and Owner settings panel.

use crate::board_data::BoardData;
use crate::components::app::canary_contract::{
    decode_canary_text, evaluate_canary_status, format_days_or_hours, maybe_auto_heartbeat,
    passive_last_owner_activity_ms, renew_canary_now, save_canary_config, CanaryUiStatus,
    CANARY_STATES,
};
use crate::components::app::fork_contract::open_fork_modal;
use crate::components::app::BOARDS;
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{LdActivity, LdGitFork, LdRefreshCw, LdShieldAlert};
use fora_canary_core::CanaryModeV1;
use fora_core::board_state::privacy::PrivacyMode;
use fora_core::crypto::KeySetId;

fn format_date_utc(ms: i64) -> String {
    if ms <= 0 {
        return String::new();
    }
    let dt = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .unwrap_or(chrono::DateTime::<chrono::Utc>::UNIX_EPOCH);
    dt.format("%Y-%m-%d").to_string()
}

/// Top banner shown when an opt-in Owner Canary is expired (to all forum users)
/// or expiring within 7 days (to the forum owner only). Also triggers throttled
/// `AutoOnOpen` heartbeats cleanly in a `use_effect`.
#[component]
pub fn OwnerCanaryBanner(owner: KeySetId) -> Element {
    let mut busy = use_signal(|| false);

    use_effect(move || {
        let _states = CANARY_STATES.read();
        maybe_auto_heartbeat(owner);
    });

    let Some(board_data) = BOARDS.read().map.get(&owner).cloned() else {
        return rsx! {};
    };
    let now = fora_core::board_state::rate_limit::system_time_ms(
        crate::util::get_current_system_time(),
    );
    let status = evaluate_canary_status(&board_data, now);
    let is_owner = !board_data.spectator
        && !crate::components::app::view_as_member()
        && board_data.is_active_owner();
    let is_public = board_data.board_state.configuration.configuration.privacy_mode == PrivacyMode::Public;

    match status {
        CanaryUiStatus::Expired {
            overdue_ms,
            heartbeat_ms,
            statement,
            ..
        } => {
            let ago = format_days_or_hours(now.saturating_sub(heartbeat_ms));
            let overdue = format_days_or_hours(overdue_ms);
            let date_str = format_date_utc(heartbeat_ms);
            rsx! {
                div {
                    class: "rounded-xl border border-amber-500/50 bg-amber-500/12 p-3.5 sm:p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3",
                    role: "alert",
                    div { class: "flex items-start gap-2.5 min-w-0",
                        Ld { icon: LdShieldAlert, size: 18, class: "text-amber-500 flex-shrink-0 mt-0.5" }
                        div { class: "space-y-1 min-w-0",
                            p { class: "text-xs sm:text-sm font-semibold text-amber-500",
                                {tf(
                                    "Owner canary expired ({overdue} overdue)",
                                    &[("overdue", &overdue)],
                                )}
                            }
                            p { class: "text-xs text-text leading-relaxed",
                                {tf(
                                    "The forum owner has not renewed their signed canary for {ago} (last signed check-in: {date}). If the owner is gone or keys are compromised, the community may evaluate a fork.",
                                    &[("ago", &ago), ("date", &date_str)],
                                )}
                            }
                            if let Some(stmt) = statement {
                                p { class: "text-[11px] text-text-muted italic break-words",
                                    "“{stmt}”"
                                }
                            }
                        }
                    }
                    div { class: "flex items-center gap-2 flex-wrap flex-shrink-0",
                        if is_owner {
                            button {
                                r#type: "button",
                                disabled: *busy.read(),
                                class: "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-50 text-white text-xs font-semibold transition-colors",
                                onclick: move |_| {
                                    busy.set(true);
                                    spawn(async move {
                                        match renew_canary_now(owner).await {
                                            Ok(()) => crate::components::app::toasts::show(t(
                                                "Owner canary renewed.",
                                            )),
                                            Err(err) => crate::components::app::toasts::show_error(err),
                                        }
                                        busy.set(false);
                                    });
                                },
                                Ld { icon: LdRefreshCw, size: 13 }
                                span { {t("Renew canary now")} }
                            }
                        }
                        if is_public {
                            button {
                                r#type: "button",
                                class: "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-amber-500/40 bg-panel hover:bg-surface text-text text-xs font-semibold transition-colors",
                                onclick: move |_| open_fork_modal(owner),
                                Ld { icon: LdGitFork, size: 13, class: "text-amber-500" }
                                span { {t("Fork this forum…")} }
                            }
                        }
                    }
                }
            }
        }
        CanaryUiStatus::ExpiringSoon {
            remaining_ms,
            statement,
            ..
        } if is_owner => {
            let rem = format_days_or_hours(remaining_ms);
            rsx! {
                div {
                    class: "rounded-xl border border-amber-500/35 bg-amber-500/8 p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5",
                    div { class: "flex items-start gap-2 min-w-0",
                        Ld { icon: LdShieldAlert, size: 16, class: "text-amber-500 flex-shrink-0 mt-0.5" }
                        div { class: "min-w-0",
                            p { class: "text-xs font-semibold text-amber-500",
                                {tf(
                                    "Your owner canary expires in {remaining}",
                                    &[("remaining", &rem)],
                                )}
                            }
                            if let Some(stmt) = statement {
                                p { class: "text-[11px] text-text-muted truncate",
                                    "“{stmt}”"
                                }
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        disabled: *busy.read(),
                        class: "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-50 text-white text-xs font-semibold transition-colors flex-shrink-0",
                        onclick: move |_| {
                            busy.set(true);
                            spawn(async move {
                                match renew_canary_now(owner).await {
                                    Ok(()) => crate::components::app::toasts::show(t(
                                        "Owner canary renewed.",
                                    )),
                                    Err(err) => crate::components::app::toasts::show_error(err),
                                }
                                busy.set(false);
                            });
                        },
                        Ld { icon: LdRefreshCw, size: 13 }
                        span { {t("Renew canary now")} }
                    }
                }
            }
        }
        _ => rsx! {},
    }
}

/// Passive, neutral indicator showing the owner's latest signed activity
/// on the forum (configuration, sections, admin updates, posts, or canary),
/// plus active canary status when enabled.
#[component]
pub fn PassiveOwnerActivityBadge(board_data: BoardData) -> Element {
    let now = fora_core::board_state::rate_limit::system_time_ms(
        crate::util::get_current_system_time(),
    );
    let _states = CANARY_STATES.read();
    let last_ms = passive_last_owner_activity_ms(&board_data);
    let label = match last_ms {
        Some(ms) => {
            let age = format_days_or_hours(now.saturating_sub(ms));
            tf(
                "Last signed owner action: {age} ago ({date})",
                &[("age", &age), ("date", &format_date_utc(ms))],
            )
        }
        None => t("Last signed owner action: none recorded"),
    };
    let canary_badge = match evaluate_canary_status(&board_data, now) {
        CanaryUiStatus::Healthy { remaining_ms, .. } => Some((
            "text-emerald-500 border-emerald-500/30 bg-emerald-500/10",
            tf(
                "Canary active ({remaining})",
                &[("remaining", &format_days_or_hours(remaining_ms))],
            ),
        )),
        CanaryUiStatus::ExpiringSoon { remaining_ms, .. } => Some((
            "text-amber-500 border-amber-500/35 bg-amber-500/10",
            tf(
                "Canary expiring ({remaining})",
                &[("remaining", &format_days_or_hours(remaining_ms))],
            ),
        )),
        CanaryUiStatus::Expired { .. } => Some((
            "text-red-400 border-red-500/35 bg-red-500/10",
            t("Canary expired"),
        )),
        CanaryUiStatus::Disabled => None,
    };

    rsx! {
        div { class: "inline-flex items-center gap-2 flex-wrap text-[11px] text-text-muted",
            span { class: "inline-flex items-center gap-1",
                Ld { icon: LdActivity, size: 12, class: "text-text-muted" }
                span { "{label}" }
            }
            if let Some((cls, txt)) = canary_badge {
                span { class: "px-1.5 py-0.5 rounded-full border text-[10px] font-medium {cls}",
                    "{txt}"
                }
            }
        }
    }
}

/// Owner-only configuration panel inside Forum Settings for the opt-in Owner Canary.
#[component]
pub fn OwnerCanarySettingsPanel(board_vk: KeySetId) -> Element {
    let mut enabled = use_signal(|| false);
    let mut interval_days = use_signal(|| 90u16);
    let mut mode = use_signal(|| CanaryModeV1::AutoOnOpen);
    let mut statement = use_signal(String::new);
    let mut initialized_for = use_signal(|| None::<KeySetId>);
    let mut busy = use_signal(|| false);

    use_effect(move || {
        let cur_rec = CANARY_STATES
            .read()
            .get(&board_vk)
            .and_then(|s| s.record.clone());
        let bd = BOARDS.read().map.get(&board_vk).cloned();
        if *initialized_for.peek() != Some(board_vk) || cur_rec.is_some() {
            if let Some(rec) = cur_rec {
                enabled.set(rec.payload.enabled);
                interval_days.set(rec.payload.interval_days);
                mode.set(rec.payload.mode);
                if let (Some(stmt), Some(b)) = (rec.payload.statement.as_ref(), bd.as_ref()) {
                    statement.set(decode_canary_text(b, stmt));
                } else {
                    statement.set(String::new());
                }
                initialized_for.set(Some(board_vk));
            } else if *initialized_for.peek() != Some(board_vk) {
                enabled.set(false);
                interval_days.set(90);
                mode.set(CanaryModeV1::AutoOnOpen);
                statement.set(String::new());
                initialized_for.set(Some(board_vk));
            }
        }
    });

    let Some(board_data) = BOARDS.read().map.get(&board_vk).cloned() else {
        return rsx! {};
    };
    if board_data.spectator
        || crate::components::app::view_as_member()
        || !board_data.is_active_owner()
    {
        return rsx! {};
    }
    let now = fora_core::board_state::rate_limit::system_time_ms(
        crate::util::get_current_system_time(),
    );
    let cur_status = evaluate_canary_status(&board_data, now);

    rsx! {
        div { class: "rounded-xl border border-border/70 bg-bg/40 p-4 space-y-3",
            div { class: "flex items-center justify-between gap-2 flex-wrap",
                div { class: "flex items-center gap-2",
                    Ld { icon: LdShieldAlert, size: 16, class: "text-amber-500" }
                    span { class: "text-sm font-semibold text-text",
                        {t("Owner Canary (Dead-Man's Switch)")}
                    }
                }
                PassiveOwnerActivityBadge { board_data: board_data.clone() }
            }
            p { class: "text-xs text-text-muted leading-relaxed",
                {t("Optional signed heartbeat. If enabled and not renewed within your chosen interval, all forum members see an alert suggesting they evaluate a Community Fork.")}
            }

            label { class: "inline-flex items-center gap-2 text-xs text-text cursor-pointer select-none",
                input {
                    r#type: "checkbox",
                    checked: *enabled.read(),
                    onchange: move |e| enabled.set(e.checked()),
                }
                {t("Enable signed owner canary")}
            }

            if *enabled.read() {
                div { class: "grid grid-cols-1 sm:grid-cols-2 gap-2.5 pt-1",
                    div { class: "space-y-1",
                        label { class: "block text-[11px] font-medium text-text-muted",
                            {t("Expiration interval")}
                        }
                        select {
                            class: "w-full px-2.5 py-1.5 rounded-lg bg-surface border border-border text-xs text-text",
                            value: "{interval_days}",
                            onchange: move |e| {
                                if let Ok(v) = e.value().parse::<u16>() {
                                    interval_days.set(v);
                                }
                            },
                            option { value: "30", {t("30 days")} }
                            option { value: "60", {t("60 days")} }
                            option { value: "90", {t("90 days")} }
                            option { value: "180", {t("180 days")} }
                        }
                    }
                    div { class: "space-y-1",
                        label { class: "block text-[11px] font-medium text-text-muted",
                            {t("Renewal mode")}
                        }
                        select {
                            class: "w-full px-2.5 py-1.5 rounded-lg bg-surface border border-border text-xs text-text",
                            value: if *mode.read() == CanaryModeV1::ManualOnly { "manual" } else { "auto" },
                            onchange: move |e| {
                                mode.set(if e.value() == "manual" {
                                    CanaryModeV1::ManualOnly
                                } else {
                                    CanaryModeV1::AutoOnOpen
                                });
                            },
                            option { value: "auto", {t("Auto-heartbeat when opening forum")} }
                            option { value: "manual", {t("Manual renewal only (warrant canary)")} }
                        }
                    }
                }
                div { class: "space-y-1",
                    label { class: "block text-[11px] font-medium text-text-muted",
                        {t("Canary statement (optional)")}
                    }
                    input {
                        class: "w-full px-2.5 py-1.5 rounded-lg bg-surface border border-border text-xs text-text placeholder:text-text-muted",
                        value: "{statement}",
                        placeholder: t("e.g. Keys intact, forum actively maintained"),
                        oninput: move |e| statement.set(e.value()),
                    }
                }
            }

            div { class: "flex items-center gap-2 flex-wrap",
                button {
                    r#type: "button",
                    disabled: *busy.read(),
                    class: "px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-50 text-white text-xs font-semibold transition-colors",
                    onclick: move |_| {
                        let en = *enabled.peek();
                        let days = *interval_days.peek();
                        let md = *mode.peek();
                        let st = statement.peek().clone();
                        busy.set(true);
                        spawn(async move {
                            match save_canary_config(board_vk, en, days, md, st).await {
                                Ok(()) => crate::components::app::toasts::show(t(
                                    "Owner canary settings saved.",
                                )),
                                Err(err) => crate::components::app::toasts::show_error(err),
                            }
                            busy.set(false);
                        });
                    },
                    {t("Save canary settings")}
                }
                if !matches!(cur_status, CanaryUiStatus::Disabled) {
                    button {
                        r#type: "button",
                        disabled: *busy.read(),
                        class: "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-border bg-surface hover:bg-surface-hover text-xs text-text font-medium transition-colors",
                        onclick: move |_| {
                            busy.set(true);
                            spawn(async move {
                                match renew_canary_now(board_vk).await {
                                    Ok(()) => crate::components::app::toasts::show(t(
                                        "Owner canary renewed.",
                                    )),
                                    Err(err) => crate::components::app::toasts::show_error(err),
                                }
                                busy.set(false);
                            });
                        },
                        Ld { icon: LdRefreshCw, size: 12 }
                        span { {t("Renew canary now")} }
                    }
                }
            }
        }
    }
}
