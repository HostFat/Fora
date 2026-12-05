//! Public moderation history assembled from the state records.

use crate::components::app::{BOARDS, CURRENT_BOARD};
use crate::i18n::{t, tf};
use crate::util::ecies::unseal_bytes_with_secrets;
use crate::util::format_utc_as_local_time;
use dioxus::prelude::*;
use fora_core::board_state::member::MemberId;
use std::collections::HashMap;
use std::time::UNIX_EPOCH;
use wasm_bindgen_futures::spawn_local;

fn millis(time: std::time::SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

#[component]
pub fn AuditView() -> Element {
    let board = use_memo(move || {
        CURRENT_BOARD
            .read()
            .owner_key
            .and_then(|key| {
                BOARDS
                    .read()
                    .map
                    .get(&key)
                    .cloned()
                    .map(|board| board.with_merged_topics())
            })
    });
    let Some(board) = board.read().clone() else {
        return rsx! {};
    };
    let names: HashMap<MemberId, String> = board
        .board_state
        .member_info
        .member_info
        .iter()
        .map(|info| {
            let nickname = match unseal_bytes_with_secrets(
                &info.member_info.preferred_nickname,
                &board.secrets,
            ) {
                Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
                Err(_) => info.member_info.preferred_nickname.to_string_lossy(),
            };
            (info.member_info.member_id, nickname)
        })
        .collect();
    let name = |id: &MemberId| names.get(id).cloned().unwrap_or_else(|| id.to_string());

    let mut entries: Vec<(i64, String)> = Vec::new();
    for ban in &board.board_state.bans.0 {
        entries.push((
            millis(ban.ban.banned_at),
            tf(
                "Banned {user} (by {by})",
                &[
                    ("user", &name(&ban.ban.banned_user)),
                    ("by", &name(&ban.banned_by)),
                ],
            ),
        ));
    }
    for revocation in &board.board_state.ban_revocations.revocations {
        entries.push((
            millis(revocation.revocation.revoked_at),
            tf(
                "Lifted the ban on {user}",
                &[("user", &name(&revocation.revocation.banned_user))],
            ),
        ));
    }
    for warning in &board.board_state.warnings.warnings {
        entries.push((
            warning.warning.created_at,
            tf(
                "Warned {user} for {reason} (by {by})",
                &[
                    ("user", &name(&warning.warning.target)),
                    ("reason", warning.warning.reason.label()),
                    (
                        "by",
                        &name(
                            &warning.signer_id(&fora_core::board_state::ChatBoardParametersV1 {
                                owner: board.owner_vk,
                            }),
                        ),
                    ),
                ],
            ),
        ));
    }
    for suspension in &board.board_state.suspensions.suspensions {
        entries.push((
            suspension.suspension.created_at,
            tf(
                "Suspended {user} until {until} for {reason}",
                &[
                    ("user", &name(&suspension.suspension.target)),
                    (
                        "until",
                        &format_utc_as_local_time(suspension.suspension.until),
                    ),
                    ("reason", suspension.suspension.reason.label()),
                ],
            ),
        ));
    }
    for retirement in &board.board_state.image_retirements.retirements {
        let instance: String = retirement
            .retirement
            .instance
            .iter()
            .take(4)
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let hash: String = retirement
            .retirement
            .sha256
            .iter()
            .take(4)
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let signer = retirement
            .signer
            .map(|id| {
                names
                    .get(&id)
                    .cloned()
                    .unwrap_or_else(|| crate::util::format_short_member_id(&id.to_string()))
            })
            .unwrap_or_else(|| t("the owner"));
        entries.push((
            retirement.retirement.created_at,
            tf(
                "Retired image {instance} (hash {hash}) · {reason} · by {signer}",
                &[
                    ("instance", &instance),
                    ("hash", &hash),
                    ("reason", &retirement.retirement.reason.to_string()),
                    ("signer", &signer),
                ],
            ),
        ));
    }
    for role in board
        .board_state
        .roles
        .roles
        .iter()
        .filter(|role| !role.role.deleted)
    {
        entries.push((
            0,
            tf("Role {role} defined", &[("role", &role.role.name)]),
        ));
    }

    entries.sort_by_key(|(timestamp, _)| std::cmp::Reverse(*timestamp));
    entries.truncate(100);

    rsx! {
        div { class: "bg-surface rounded-lg p-4",
            h2 { class: "text-lg font-semibold text-text mb-3", {t("Moderation history")} }
            p { class: "text-text-muted text-xs mb-3",
                {t("Built from the signed records in forum state. Records without a timestamp appear at the end.")}
            }
            if entries.is_empty() {
                p { class: "text-text-muted text-sm", {t("Nothing yet.")} }
            } else {
                div { class: "space-y-1",
                    for (timestamp, text) in entries.iter() {
                        div { class: "flex gap-3 text-xs border-b border-border/50 py-1 last:border-0",
                            span { class: "text-text-muted w-24 sm:w-32 flex-shrink-0",
                                if *timestamp > 0 {
                                    "{format_utc_as_local_time(*timestamp)}"
                                }
                            }
                            span { class: "text-text break-words min-w-0", "{text}" }
                        }
                    }
                }
            }
        }
    }
}

/// Device-local media controls (blocked image hashes, uploaded image renewal,
/// and local storage estimates). Lives in the "This device" drawer.
#[component]
pub fn LocalDeviceMediaSection() -> Element {
    let blocked_hashes = BOARDS.read().blocked_image_hashes.clone();
    let unblock = move |hash: [u8; 32]| {
        BOARDS.with_mut(|boards| {
            boards.blocked_image_hashes.retain(|blocked| blocked != &hash);
        });
        spawn_local(async {
            let _ = crate::components::app::chat_delegate::save_boards_to_delegate().await;
        });
    };

    rsx! {
        div { class: "rounded-xl border border-border bg-panel p-4 space-y-2",
            h3 { class: "text-sm font-semibold text-text", {t("Blocked images on this device")} }
            p { class: "text-text-muted text-xs mb-3",
                {t("Hashes this device refuses to download or show, independent of any forum.")}
            }
            if blocked_hashes.is_empty() {
                p { class: "text-text-muted text-sm", {t("No blocked images.")} }
            } else {
                div { class: "space-y-1",
                    for hash in blocked_hashes.iter() {
                        div {
                            key: "{hash:?}",
                            class: "flex items-center justify-between gap-3 text-xs border-b border-border/50 py-1 last:border-0",
                            span { class: "font-mono text-text-muted",
                                {
                                    hash.iter()
                                        .take(8)
                                        .map(|byte| format!("{byte:02x}"))
                                        .collect::<String>()
                                }
                            }
                            button {
                                r#type: "button",
                                class: "px-2 py-1 bg-surface hover:bg-surface-hover border border-border rounded text-text",
                                onclick: {
                                    let hash = *hash;
                                    move |_| unblock(hash)
                                },
                                {t("Unblock")}
                            }
                        }
                    }
                }
            }
        }
        div { class: "bg-surface rounded-lg p-4 mt-4",
            h2 { class: "text-lg font-semibold text-text mb-3", {t("Your uploaded images")} }
            div { class: "flex flex-wrap items-center justify-between gap-3 mb-3",
                label { class: "flex items-center gap-2 text-sm text-text",
                    input {
                        r#type: "checkbox",
                        checked: BOARDS.read().auto_renew_images,
                        onchange: move |event| {
                            let enabled = event.checked();
                            BOARDS.with_mut(|boards| {
                                boards.auto_renew_images = enabled;
                                // A fresh opt-in runs now instead of waiting a day.
                                boards.last_auto_renew_at = 0;
                            });
                            spawn_local(async {
                                if let Err(error) =
                                    crate::components::app::chat_delegate::save_boards_to_delegate()
                                        .await
                                {
                                    crate::components::app::toasts::show_error(tf(
                                        "Could not save the renewal setting: {error}",
                                        &[("error", &error.to_string())],
                                    ));
                                }
                            });
                            if enabled {
                                crate::util::owned_images::renew_if_due();
                            }
                            crate::components::app::toasts::show(if enabled {
                                t("Automatic renewal on: up to 10 images a day.")
                            } else {
                                t("Automatic renewal off.")
                            });
                        },
                    }
                    span { {t("Auto-renew old images")} }
                }
                span { class: "text-xs text-text-muted",
                    {t("Off by default; at most 10 images per day.")}
                }
            }
            {
                let unused = crate::util::owned_images::unreferenced(60 * 60 * 1000).len();
                rsx! {
                    p { class: "text-text-muted text-xs mb-3",
                        {t("Images this device uploaded that no forum references anymore.")}
                    }
                    if unused == 0 {
                        p { class: "text-text-muted text-sm", {t("Nothing to clean up.")} }
                    } else {
                        div { class: "flex items-center justify-between gap-3",
                            span { class: "text-sm text-text", {tf("{count} unused", &[("count", &unused.to_string())])} }
                            button {
                                r#type: "button",
                                class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border rounded-lg text-xs text-red-300",
                                onclick: move |_| crate::util::owned_images::retire_unused(true),
                                {t("Retire unused")}
                            }
                        }
                    }
                    details { class: "mt-3",
                        summary { class: "text-xs text-text-muted cursor-pointer", {t("Developer")} }
                        p { class: "text-xs text-text-muted mt-1 mb-2",
                            {t("Test hook: backdates the newest uploaded image by two hours so Retire unused can be exercised.")}
                        }
                        button {
                            r#type: "button",
                            class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border rounded-lg text-xs text-amber-300",
                            onclick: move |_| {
                                if crate::util::owned_images::backdate_newest_image() {
                                    crate::components::app::toasts::show(
                                        t("Newest image backdated by two hours."),
                                    );
                                } else {
                                    crate::components::app::toasts::show_error(
                                        t("No uploaded images to backdate."),
                                    );
                                }
                            },
                            {t("Backdate newest image")}
                        }
                    }
                }
            }
        }
        div { class: "bg-surface rounded-lg p-4 mt-4",
            h2 { class: "text-lg font-semibold text-text mb-1", {t("Storage on this device")} }
            p { class: "text-text-muted text-xs mb-3",
                {t("Estimated from the local copy. The network keeps its own copy of the forums.")}
            }
            {
                let sizes = crate::util::storage::sizes();
                rsx! {
                    dl { class: "grid grid-cols-[1fr_auto] gap-x-4 gap-y-1 text-sm",
                        dt { class: "text-text-muted", {t("Forum map")} }
                        dd { class: "text-text text-right", "{crate::util::storage::format_bytes(sizes.boards)}" }
                        dt { class: "text-text-muted", {t("Image index")} }
                        dd { class: "text-text text-right",
                            {tf(
                                "{size} · {count} image(s)",
                                &[
                                    ("size", &crate::util::storage::format_bytes(sizes.images)),
                                    ("count", &sizes.image_count.to_string()),
                                ],
                            )}
                        }
                        dt { class: "text-text-muted", {t("Composer queues")} }
                        dd { class: "text-text text-right",
                            {tf(
                                "{size} · {count} upload(s)",
                                &[
                                    ("size", &crate::util::storage::format_bytes(sizes.queues)),
                                    ("count", &sizes.queued_count.to_string()),
                                ],
                            )}
                        }
                    }
                }
            }
        }
    }
}
