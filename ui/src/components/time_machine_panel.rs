//! UI panels for the Local Time Machine:
//! - `MassDeletionAlertBanner`: top-of-forum alert when sudden mass deletion is
//!   detected, keeping the last healthy IndexedDB snapshot frozen with 1-Click
//!   Fork (public boards) and healthy snapshot export (public & private boards).
//! - `TimeMachineSettingsPanel`: Forum Settings panel showing local Time Machine
//!   snapshot status and an on-demand healthy snapshot export button.

use crate::components::app::fork_contract::open_fork_modal_from_snapshot;
use crate::components::app::time_machine::{
    dismiss_mass_deletion_alert, export_healthy_snapshot_download,
    observe_board_for_time_machine, time_machine_record_for,
};
use crate::components::app::{section_contract::SECTION_BOARDS, topic_contract::TOPIC_CACHE, BOARDS};
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{LdDownload, LdGitFork, LdHistory, LdTriangleAlert, LdX};
use fora_core::crypto::KeySetId;

fn format_date_utc(ms: i64) -> String {
    if ms <= 0 {
        return String::new();
    }
    let dt = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .unwrap_or(chrono::DateTime::<chrono::Utc>::UNIX_EPOCH);
    dt.format("%Y-%m-%d %H:%M UTC").to_string()
}

/// Top banner shown when live forum state drops sharply compared to the frozen
/// local Time Machine snapshot, protecting against sudden mass-deletion.
#[component]
pub fn MassDeletionAlertBanner(owner: KeySetId) -> Element {
    // Keep hooks unconditionally at the top before any early return.
    use_effect(move || {
        let _boards = BOARDS.read();
        let _sections = SECTION_BOARDS.read();
        let _topics = TOPIC_CACHE.read();
        observe_board_for_time_machine(owner);
    });

    let Some(rec) = time_machine_record_for(&owner) else {
        return rsx! {};
    };
    let Some(alert) = rec.alert.clone() else {
        return rsx! {};
    };
    let healthy = rec.healthy.clone();
    let snap_date = format_date_utc(alert.snapshot_captured_at_ms);
    let can_fork = !healthy.is_private;
    let healthy_for_fork = healthy.clone();

    rsx! {
        div {
            class: "rounded-xl border border-red-500/50 bg-red-500/10 px-4 py-3 text-xs text-text shadow-sm",
            role: "alert",
            div { class: "flex items-start gap-2.5",
                Ld { icon: LdTriangleAlert, size: 18, class: "text-red-500 flex-shrink-0 mt-0.5" }
                div { class: "flex-1 min-w-0 space-y-2",
                    div { class: "space-y-1",
                        p { class: "font-semibold text-sm text-text",
                            {t("Possible mass deletion detected — healthy local snapshot protected")}
                        }
                        p { class: "text-text-muted leading-relaxed",
                            {tf(
                                "Forum content dropped from {prev_sections} sections / {prev_topics} topics to {cur_sections} sections / {cur_topics} topics. Your healthy snapshot from {date} is frozen locally so it cannot be overwritten.",
                                &[
                                    ("prev_sections", &alert.prev_sections.to_string()),
                                    ("prev_topics", &alert.prev_topics.to_string()),
                                    ("cur_sections", &alert.cur_sections.to_string()),
                                    ("cur_topics", &alert.cur_topics.to_string()),
                                    ("date", &snap_date),
                                ],
                            )}
                        }
                    }
                    div { class: "flex flex-wrap items-center gap-2",
                        if can_fork {
                            button {
                                r#type: "button",
                                class: "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-accent hover:bg-accent/85 text-white text-xs font-medium transition-colors",
                                onclick: move |_| {
                                    open_fork_modal_from_snapshot(owner, healthy_for_fork.clone());
                                },
                                Ld { icon: LdGitFork, size: 13 }
                                span { {t("Fork from healthy snapshot")} }
                            }
                        }
                        button {
                            r#type: "button",
                            class: "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-border bg-panel hover:bg-surface-hover text-xs font-medium text-text transition-colors",
                            onclick: move |_| {
                                match export_healthy_snapshot_download(owner) {
                                    Ok(()) => crate::components::app::toasts::show(t("Healthy local snapshot exported.")),
                                    Err(err) => crate::components::app::toasts::show_error(err),
                                }
                            },
                            Ld { icon: LdDownload, size: 13 }
                            span { {t("Export healthy snapshot")} }
                        }
                        button {
                            r#type: "button",
                            class: "inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-border/70 bg-transparent hover:bg-surface text-xs text-text-muted hover:text-text transition-colors",
                            onclick: move |_| dismiss_mass_deletion_alert(owner),
                            Ld { icon: LdX, size: 13 }
                            span { {t("Dismiss (intentional cleanup)")} }
                        }
                    }
                }
            }
        }
    }
}

/// Forum Settings card showing local Time Machine snapshot status and export action
/// for any member (owner or non-owner).
#[component]
pub fn TimeMachineSettingsPanel(board_vk: KeySetId) -> Element {
    let rec = time_machine_record_for(&board_vk);

    rsx! {
        div { class: "rounded-xl border border-border/70 bg-bg/40 p-4 space-y-2.5",
            div { class: "flex items-center justify-between gap-2 flex-wrap",
                div { class: "flex items-center gap-2",
                    Ld { icon: LdHistory, size: 16, class: "text-accent" }
                    span { class: "text-sm font-semibold text-text",
                        {t("Local Time Machine Snapshot")}
                    }
                }
                if let Some(ref r) = rec {
                    span { class: "text-[11px] font-mono text-text-muted",
                        {format_date_utc(r.healthy.captured_at_ms)}
                    }
                }
            }
            p { class: "text-xs text-text-muted leading-relaxed",
                {t("This device automatically keeps a healthy IndexedDB snapshot of the forum. If sudden mass deletion occurs, the snapshot freezes so the community can export or fork without losing history.")}
            }
            div { class: "flex items-center justify-between gap-2 flex-wrap pt-1",
                if let Some(ref r) = rec {
                    span { class: "text-xs text-text-muted",
                        {tf(
                            "Saved healthy baseline: {sections} sections · {topics} topics",
                            &[
                                ("sections", &r.healthy.active_section_count.to_string()),
                                ("topics", &r.healthy.active_topic_count.to_string()),
                            ],
                        )}
                    }
                } else {
                    span { class: "text-xs text-text-muted",
                        {t("Snapshot will be recorded after viewing the forum home.")}
                    }
                }
                button {
                    r#type: "button",
                    class: "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-border bg-panel hover:bg-surface-hover text-xs font-medium text-text transition-colors",
                    onclick: move |_| {
                        match export_healthy_snapshot_download(board_vk) {
                            Ok(()) => crate::components::app::toasts::show(t("Healthy local snapshot exported.")),
                            Err(err) => crate::components::app::toasts::show_error(err),
                        }
                    },
                    Ld { icon: LdDownload, size: 13 }
                    span { {t("Export healthy snapshot")} }
                }
            }
        }
    }
}
