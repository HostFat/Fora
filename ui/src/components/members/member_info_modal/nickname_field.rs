use crate::board_data::{BoardData, NicknameRequestStatus};
use crate::components::app::chat_delegate::save_boards_to_delegate;
use crate::components::app::{BOARDS, CURRENT_BOARD};
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use crate::util::message_actions::{self, ActionContext};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::LdPencil;
use fora_core::board_state::member::MemberId;
use fora_core::board_state::member_info::AuthorizedMemberInfo;
use std::rc::Rc;
use wasm_bindgen_futures::spawn_local;

fn resolve_nickname(board: Option<&BoardData>, member_info: &AuthorizedMemberInfo) -> String {
    let member_id = member_info.member_info.member_id;
    board
        .and_then(|b| {
            b.display_nickname(member_id).or_else(|| {
                match crate::util::ecies::unseal_bytes_with_secrets(
                    &member_info.member_info.preferred_nickname,
                    &b.secrets,
                ) {
                    Ok(bytes) => {
                        let s = String::from_utf8_lossy(&bytes).trim().to_string();
                        (!s.is_empty()).then_some(s)
                    }
                    Err(_) => {
                        let s = member_info
                            .member_info
                            .preferred_nickname
                            .to_string_lossy()
                            .trim()
                            .to_string();
                        (!s.is_empty()).then_some(s)
                    }
                }
            })
        })
        .unwrap_or_else(|| t("Unknown"))
}

#[component]
pub fn NicknameField(member_info: ReadSignal<AuthorizedMemberInfo>) -> Element {
    let member_info_val = member_info.read().clone();
    let member_id = member_info_val.member_info.member_id;

    let board = CURRENT_BOARD
        .read()
        .owner_key
        .and_then(|key| {
            BOARDS
                .read()
                .map
                .get(&key)
                .cloned()
                .map(|b| b.with_merged_topics())
        });

    let initial_nickname = resolve_nickname(board.as_ref(), &member_info_val);
    let mut temp_nickname = use_signal(|| initial_nickname.clone());
    let mut tracked_member = use_signal(|| (member_id, initial_nickname.clone()));
    let mut input_element = use_signal(|| None as Option<Rc<MountedData>>);
    let mut requesting = use_signal(|| false);
    let mut requested_name = use_signal(String::new);
    let mut skip_next_blur = use_signal(|| false);

    use_effect(move || {
        let info = member_info.read().clone();
        let cur_member_id = info.member_info.member_id;
        let current_board = CURRENT_BOARD.read().owner_key.and_then(|key| {
            BOARDS
                .read()
                .map
                .get(&key)
                .cloned()
                .map(|b| b.with_merged_topics())
        });
        let resolved = resolve_nickname(current_board.as_ref(), &info);
        let (prev_member_id, prev_nick) = tracked_member.peek().clone();
        if prev_member_id != cur_member_id {
            tracked_member.set((cur_member_id, resolved.clone()));
            temp_nickname.set(resolved);
            requesting.set(false);
            requested_name.set(String::new());
            skip_next_blur.set(false);
        } else if prev_nick != resolved {
            tracked_member.set((cur_member_id, resolved.clone()));
            temp_nickname.set(resolved);
        }
    });

    let Some(board) = board else {
        return rsx! {};
    };

    let viewer_id = MemberId::from(&board.self_sk.verifying_key());
    let is_owner = board.is_active_owner();
    let is_admin = board.is_active_admin();
    // Normal members cannot change their own name; the owner and admins can,
    // for any member. The override leaves the member's own record untouched.
    let can_edit =
        !crate::components::app::view_as_member() && (is_owner || is_admin);
    let is_self = viewer_id == member_id;

    let original_nickname = initial_nickname;
    let mut existing_names: Vec<String> = board
        .board_state
        .member_info
        .member_info
        .iter()
        .filter(|info| info.member_info.member_id != member_id)
        .filter_map(|info| board.display_nickname(info.member_info.member_id))
        .collect();
    if let Some(owner) = board.display_nickname(board.current_owner_id()) {
        if !existing_names.contains(&owner) {
            existing_names.push(owner);
        }
    }
    let candidate_name = if can_edit {
        temp_nickname.read().clone()
    } else {
        requested_name.read().clone()
    };
    let similar_to = crate::util::mentions::similar_name(
        &candidate_name,
        existing_names.iter().map(String::as_str),
    );
    let pending_request = board.pending_nickname_request(member_id).cloned();
    let latest_request = board.latest_nickname_request(member_id).cloned();

    let saved_nickname = original_nickname.clone();
    let save_changes = move |new_value: String| {
        let trimmed = new_value.trim().to_string();
        if trimmed.is_empty() || trimmed == saved_nickname {
            return;
        }
        let Some(ctx) = ActionContext::from_current_board() else {
            return;
        };
        spawn_local(async move {
            message_actions::set_nickname(ctx, member_id, trimmed).await;
        });
    };

    let send_request = {
        let current_name = original_nickname.clone();
        move |_| {
            let requested = requested_name.read().trim().to_string();
            if requested.is_empty() {
                return;
            }
            let Some(key) = CURRENT_BOARD.read().owner_key else {
                return;
            };
            BOARDS.with_mut(|boards| {
                if let Some(board) = boards.map.get_mut(&key) {
                    board.add_nickname_request(
                        member_id,
                        current_name.clone(),
                        requested,
                    );
                }
            });
            requesting.set(false);
            requested_name.set(String::new());
            crate::components::app::toasts::show(t(
                "Nickname request sent to the owners and admins.",
            ));
            spawn_local(async {
                let _ = save_boards_to_delegate().await;
            });
        }
    };

    let decide_request = {
        let pending = pending_request.clone();
        move |approve: bool| {
            let Some(request) = pending.clone() else {
                return;
            };
            let Some(key) = CURRENT_BOARD.read().owner_key else {
                return;
            };
            if approve {
                if let Some(ctx) = ActionContext::from_current_board() {
                    let requested = request.requested_name.clone();
                    spawn_local(async move {
                        message_actions::set_nickname(ctx, member_id, requested).await;
                    });
                }
            }
            BOARDS.with_mut(|boards| {
                if let Some(board) = boards.map.get_mut(&key) {
                    board.decide_nickname_request(
                        &request.id,
                        if approve {
                            NicknameRequestStatus::Approved
                        } else {
                            NicknameRequestStatus::Rejected
                        },
                    );
                }
            });
            crate::components::app::toasts::show(if approve {
                t("Nickname request approved.")
            } else {
                t("Nickname request rejected.")
            });
            spawn_local(async {
                let _ = save_boards_to_delegate().await;
            });
        }
    };
    let decide_request = Rc::new(decide_request);

    let on_input = move |evt: dioxus_core::Event<FormData>| {
        skip_next_blur.set(false);
        temp_nickname.set(evt.value().clone());
    };

    let save_on_blur = save_changes.clone();
    let on_blur = move |_| {
        if *skip_next_blur.peek() {
            skip_next_blur.set(false);
            return;
        }
        if can_edit {
            save_on_blur(temp_nickname());
        }
    };

    let on_keydown = move |evt: dioxus_core::Event<KeyboardData>| {
        if evt.key() == Key::Enter {
            evt.prevent_default();
            if can_edit {
                save_changes(temp_nickname());
            }
            if let Some(element) = input_element() {
                skip_next_blur.set(true);
                spawn(async move {
                    let _ = element.set_focus(false).await;
                });
            }
        }
    };

    rsx! {
        div { class: "mb-4",
            label { class: "block text-sm font-medium text-text-muted mb-2", {t("Nickname")} }
            div {
                class: "relative",
                input {
                    class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent",
                    value: "{temp_nickname}",
                    readonly: !can_edit,
                    oninput: on_input,
                    onblur: on_blur,
                    onkeydown: on_keydown,
                    onmounted: move |cx| input_element.set(Some(cx.data())),
                }
                if can_edit {
                    span {
                        class: "absolute right-3 top-1/2 -translate-y-1/2 text-accent",
                        Ld { icon: LdPencil, size: 14 }
                    }
                }
            }
            if let Some(other) = similar_to.clone() {
                p { class: "mt-1 text-xs text-amber-400",
                    {tf(
                        "This name is visually similar to “{other}”. Add a distinguishing character or check that it is intentional.",
                        &[("other", &other)],
                    )}
                }
            }
            if can_edit {
                if let Some(request) = pending_request.clone() {
                    div { class: "mt-2 rounded-lg border border-border bg-surface p-3",
                        p { class: "text-sm text-text",
                            {t("Requested nickname: ")}
                            span { class: "font-semibold", "{request.requested_name}" }
                        }
                        p { class: "text-xs text-text-muted mb-2",
                            {tf("Current: {name}", &[("name", &request.current_name)])}
                        }
                        div { class: "flex gap-2",
                            button {
                                r#type: "button",
                                class: "px-3 py-1.5 text-xs rounded-lg bg-accent text-white hover:bg-accent/80",
                                onclick: {
                                    let decide = decide_request.clone();
                                    move |_| decide(true)
                                },
                                {t("Approve")}
                            }
                            button {
                                r#type: "button",
                                class: "px-3 py-1.5 text-xs rounded-lg bg-surface border border-border text-text",
                                onclick: {
                                    let decide = decide_request.clone();
                                    move |_| decide(false)
                                },
                                {t("Reject")}
                            }
                        }
                    }
                } else {
                    p { class: "mt-1 text-xs text-text-muted",
                        {t("Only owners and admins can change a nickname. The member's own record stays as it is.")}
                    }
                }
            } else if is_self {
                if let Some(request) = pending_request.clone() {
                    p { class: "mt-2 text-xs text-text-muted",
                        {t("Pending request: ")}
                        span { class: "font-medium text-text", "{request.requested_name}" }
                    }
                } else if let Some(request) = latest_request.clone() {
                    p { class: "mt-2 text-xs text-text-muted",
                        {tf("Last request {status}: ", &[("status", &status_label(request.status))])}
                        span { class: "text-text", "{request.requested_name}" }
                    }
                }
                if !requesting() {
                    div { class: "mt-2 flex items-center gap-2",
                        button {
                            r#type: "button",
                            class: "px-3 py-1.5 text-xs rounded-lg bg-surface hover:bg-surface-hover text-text border border-border",
                            title: t("Ask the owners and admins for a nickname"),
                            onclick: move |_| {
                                requested_name.set(String::new());
                                requesting.set(true);
                            },
                            {t("Request change")}
                        }
                        span { class: "text-xs text-text-muted",
                            {t("Nicknames are set by the forum owner and admins.")}
                        }
                    }
                } else {
                    div { class: "mt-2 flex items-center gap-2",
                        input {
                            class: "flex-1 px-3 py-1.5 text-sm bg-surface border border-border rounded-lg text-text",
                            placeholder: t("New nickname"),
                            value: "{requested_name}",
                            oninput: move |event| requested_name.set(event.value()),
                        }
                        button {
                            r#type: "button",
                            class: "px-3 py-1.5 text-xs rounded-lg bg-accent text-white hover:bg-accent/80",
                            onclick: send_request,
                            {t("Send")}
                        }
                        button {
                            r#type: "button",
                            class: "px-3 py-1.5 text-xs rounded-lg bg-surface border border-border text-text",
                            onclick: move |_| requesting.set(false),
                            {t("Cancel")}
                        }
                    }
                }
            }
        }
    }
}

fn status_label(status: NicknameRequestStatus) -> String {
    match status {
        NicknameRequestStatus::Pending => t("pending"),
        NicknameRequestStatus::Approved => t("approved"),
        NicknameRequestStatus::Rejected => t("rejected"),
    }
}
