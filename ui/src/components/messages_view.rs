//! Integrated Messages (DM) page: 2-column layout on desktop (member & message
//! search + archive/blocked tools + conversation list on the left, active 1:1
//! chat with reply quotes & message actions on the right) and single-pane
//! navigation on mobile.

use fora_core::sort::CompactSort;
use crate::components::app::{dm_contract, dm_delegate, dm_inbox_contract, BOARDS, CURRENT_BOARD};
use crate::components::conversation::emoji_picker::EmojiPicker;
use crate::components::icons::{BackHomeIcons, Ld};
use crate::i18n::{t, tf};
use crate::util::avatar::get_avatar;
use crate::util::{format_dm_list_time, format_dm_message_time, format_short_member_id};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdArchive, LdArchiveRestore, LdArrowLeft, LdBan, LdBell, LdCopy, LdEllipsisVertical, LdLock,
    LdMegaphoneOff, LdMessageSquare, LdReply, LdShield, LdShieldCheck, LdSmile, LdSmilePlus,
    LdTrash2, LdX,
};
use freenet_stdlib::prelude::ContractInstanceId;
use fora_core::board_state::member::MemberId;
use fora_core::board_state::ChatBoardParametersV1;
use fora_dm_core::{DmIdentityId, DmMessageId};
use std::collections::{HashMap, HashSet};

const DM_DEFAULT_REACTIONS: [&str; 2] = ["👍", "❤️"];
const MAX_DM_REACTIONS_PER_MESSAGE: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmDraftTarget {
    pub board_owner: fora_core::crypto::KeySetId,
    pub member_id: MemberId,
    pub nickname: String,
}

pub static DM_SELECTED: GlobalSignal<Option<ContractInstanceId>> = Global::new(|| None);
pub static DM_DRAFT_TARGET: GlobalSignal<Option<DmDraftTarget>> = Global::new(|| None);
pub static DM_FOCUS_MESSAGE: GlobalSignal<Option<DmMessageId>> = Global::new(|| None);

#[derive(Clone, PartialEq)]
enum PendingDmDelete {
    Conversation {
        seq: u64,
        contract_id: ContractInstanceId,
        prev_selected: Option<ContractInstanceId>,
        seconds_left: u8,
    },
    Message {
        seq: u64,
        msg_id: DmMessageId,
        seconds_left: u8,
    },
}

impl PendingDmDelete {
    fn seq(&self) -> u64 {
        match self {
            Self::Conversation { seq, .. } | Self::Message { seq, .. } => *seq,
        }
    }
}

static PENDING_DM_DELETE: GlobalSignal<Option<PendingDmDelete>> = Global::new(|| None);
static PENDING_DM_DELETE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn finalize_pending_dm_delete(pending: PendingDmDelete) {
    match pending {
        PendingDmDelete::Conversation { contract_id, .. } => {
            dm_inbox_contract::clear_conversation(contract_id);
        }
        PendingDmDelete::Message { msg_id, .. } => {
            dm_inbox_contract::delete_message_for_me(msg_id);
        }
    }
}

fn start_pending_dm_delete_countdown(seq: u64) {
    crate::util::safe_spawn_local(async move {
        for _ in 0..5 {
            crate::util::sleep(std::time::Duration::from_secs(1)).await;
            let mut to_finalize = None;
            let mut keep_going = false;
            PENDING_DM_DELETE.with_mut(|slot| {
                let Some(item) = slot.as_mut() else {
                    return;
                };
                if item.seq() != seq {
                    return;
                }
                match item {
                    PendingDmDelete::Conversation { seconds_left, .. }
                    | PendingDmDelete::Message { seconds_left, .. } => {
                        if *seconds_left > 1 {
                            *seconds_left -= 1;
                            keep_going = true;
                        } else {
                            to_finalize = slot.take();
                        }
                    }
                }
            });
            if let Some(done) = to_finalize {
                finalize_pending_dm_delete(done);
                return;
            }
            if !keep_going {
                return;
            }
        }
    });
}

fn schedule_delete_conversation(contract_id: ContractInstanceId) {
    let previous = PENDING_DM_DELETE.with_mut(|slot| slot.take());
    if let Some(prev) = previous {
        finalize_pending_dm_delete(prev);
    }
    let prev_selected = *DM_SELECTED.peek();
    if prev_selected == Some(contract_id) {
        *DM_SELECTED.write() = None;
    }
    let seq = PENDING_DM_DELETE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    *PENDING_DM_DELETE.write() = Some(PendingDmDelete::Conversation {
        seq,
        contract_id,
        prev_selected,
        seconds_left: 5,
    });
    start_pending_dm_delete_countdown(seq);
}

fn schedule_delete_message(msg_id: DmMessageId) {
    let previous = PENDING_DM_DELETE.with_mut(|slot| slot.take());
    if let Some(prev) = previous {
        finalize_pending_dm_delete(prev);
    }
    let seq = PENDING_DM_DELETE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    *PENDING_DM_DELETE.write() = Some(PendingDmDelete::Message {
        seq,
        msg_id,
        seconds_left: 5,
    });
    start_pending_dm_delete_countdown(seq);
}

fn cancel_pending_dm_delete() {
    let cancelled = PENDING_DM_DELETE.with_mut(|slot| slot.take());
    if let Some(PendingDmDelete::Conversation {
        contract_id,
        prev_selected,
        ..
    }) = cancelled
    {
        if prev_selected == Some(contract_id) && DM_SELECTED.peek().is_none() {
            *DM_SELECTED.write() = Some(contract_id);
        }
    }
}

#[derive(Clone, PartialEq)]
struct SearchableMember {
    member_id: MemberId,
    nickname: String,
    full_id: String,
    short_id: String,
}

#[derive(Clone, PartialEq)]
struct MessageSearchHit {
    contract_id: ContractInstanceId,
    message_id: DmMessageId,
    peer_label: String,
    peer_avatar: String,
    snippet: String,
    created_at: i64,
}

fn fallback_bytes_from_contract(contract_id: ContractInstanceId) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    let raw = contract_id.as_bytes();
    let len = raw.len().min(32);
    bytes[..len].copy_from_slice(&raw[..len]);
    bytes
}

fn peer_avatar_for_conversation(
    contract_id: ContractInstanceId,
    conv: &dm_contract::DmConversation,
    my_dm_id: Option<DmIdentityId>,
) -> String {
    if let Some(mid_str) = dm_inbox_contract::peer_member_id_for_conversation(contract_id) {
        if let Ok(mid) = mid_str.parse::<MemberId>() {
            return get_avatar(&mid);
        }
    }
    let fallback = conv
        .state
        .members
        .members
        .iter()
        .find(|m| my_dm_id != Some(m.member.identity))
        .map(|m| m.member.identity)
        .unwrap_or_else(|| fallback_bytes_from_contract(contract_id));
    get_avatar(&MemberId::from_bytes(fallback))
}

/// Aggregate active DM reactions per target message id by replaying decrypted
/// `CONTENT_TYPE_SYSTEM` reaction events in chronological `(created_at, id)` order.
///
/// Returns reactions ordered from oldest to newest and capped to the latest
/// `MAX_DM_REACTIONS_PER_MESSAGE` (3) active emojis per message.
fn aggregate_dm_reactions(
    contract_id: ContractInstanceId,
    all_messages: &[fora_dm_core::AuthorizedDmMessage],
    my_dm_id: Option<DmIdentityId>,
) -> HashMap<DmMessageId, Vec<(String, Vec<DmIdentityId>)>> {
    let blocked_at = dm_inbox_contract::blocked_at_for_conversation(contract_id);
    let mut events: Vec<&fora_dm_core::AuthorizedDmMessage> = all_messages
        .iter()
        .filter(|m| {
            if m.message.content_type != fora_dm_core::CONTENT_TYPE_SYSTEM
                || m.message.reply_to.is_none()
            {
                return false;
            }
            if let Some(ba) = blocked_at {
                if my_dm_id != Some(m.message.author) && m.message.created_at >= ba {
                    return false;
                }
            }
            true
        })
        .collect();
    events.compact_sort_by(|a, b| {
        a.message
            .created_at
            .cmp(&b.message.created_at)
            .then_with(|| a.message.id.cmp(&b.message.id))
    });

    let cache = dm_contract::DM_PLAINTEXT_CACHE.read();
    type ReactionKey = (DmMessageId, DmIdentityId, String);
    type ReactionStamp = (i64, DmMessageId);
    type ReactionGroup = (ReactionStamp, Vec<DmIdentityId>);
    let mut latest_state: HashMap<ReactionKey, (bool, ReactionStamp)> = HashMap::new();
    for msg in events {
        let Some(target_id) = msg.message.reply_to else {
            continue;
        };
        let Some(text) = cache.get(&msg.message.id) else {
            continue;
        };
        let Some(payload) = dm_contract::parse_reaction_plaintext(text) else {
            continue;
        };
        latest_state.insert(
            (target_id, msg.message.author, payload.emoji),
            (payload.active, (msg.message.created_at, msg.message.id)),
        );
    }

    let mut by_msg: HashMap<DmMessageId, HashMap<String, ReactionGroup>> = HashMap::new();
    for ((target_id, author, emoji), (active, stamp)) in latest_state {
        if active {
            let entry = by_msg
                .entry(target_id)
                .or_default()
                .entry(emoji)
                .or_insert_with(|| (stamp, Vec::new()));
            if stamp > entry.0 {
                entry.0 = stamp;
            }
            entry.1.push(author);
        }
    }

    let mut aggregated: HashMap<DmMessageId, Vec<(String, Vec<DmIdentityId>)>> = HashMap::new();
    for (target_id, emoji_map) in by_msg {
        let mut ordered: Vec<((i64, DmMessageId), String, Vec<DmIdentityId>)> = emoji_map
            .into_iter()
            .map(|(emoji, (stamp, mut reactors))| {
                reactors.sort();
                reactors.dedup();
                (stamp, emoji, reactors)
            })
            .collect();
        ordered.compact_sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        if ordered.len() > MAX_DM_REACTIONS_PER_MESSAGE {
            let excess = ordered.len() - MAX_DM_REACTIONS_PER_MESSAGE;
            ordered.drain(..excess);
        }
        aggregated.insert(
            target_id,
            ordered
                .into_iter()
                .map(|(_, emoji, reactors)| (emoji, reactors))
                .collect(),
        );
    }
    aggregated
}

/// Toggle a DM reaction while enforcing at most `MAX_DM_REACTIONS_PER_MESSAGE` (3)
/// active reactions on the message: when adding a 4th distinct emoji, the oldest
/// active emoji is deactivated first so it is permanently replaced.
async fn send_dm_reaction_with_limit(
    contract_id: ContractInstanceId,
    msg_id: DmMessageId,
    emoji: String,
    mine: bool,
    my_active_ordered: Vec<String>,
) {
    if !mine && my_active_ordered.len() >= MAX_DM_REACTIONS_PER_MESSAGE {
        let to_remove = my_active_ordered.len() + 1 - MAX_DM_REACTIONS_PER_MESSAGE;
        for old_emoji in my_active_ordered.into_iter().take(to_remove) {
            if let Err(err) = dm_contract::send_reaction(contract_id, msg_id, old_emoji, false).await
            {
                crate::components::app::toasts::show_error(
                    tf("Could not update reaction: {err}", &[("err", &err)]),
                );
                return;
            }
        }
    }
    if let Err(err) = dm_contract::send_reaction(contract_id, msg_id, emoji, !mine).await {
        crate::components::app::toasts::show_error(
            tf("Could not send reaction: {err}", &[("err", &err)]),
        );
    }
}

fn truncate_preview(text: &str, max_chars: usize) -> String {
    let single_line: String = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut chars = single_line.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

fn build_search_snippet(text: &str, query_lower: &str, max_chars: usize) -> String {
    let clean: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let lower = clean.to_lowercase();
    if let Some(byte_idx) = lower.find(query_lower) {
        let chars: Vec<char> = clean.chars().collect();
        let char_pos = lower[..byte_idx].chars().count().min(chars.len());
        let start_char = char_pos.saturating_sub(24).min(chars.len());
        let end_char = (start_char + max_chars).min(chars.len());
        let slice: String = chars[start_char..end_char].iter().collect();
        let prefix = if start_char > 0 { "…" } else { "" };
        let suffix = if end_char < chars.len() { "…" } else { "" };
        format!("{prefix}{slice}{suffix}")
    } else {
        truncate_preview(&clean, max_chars)
    }
}

#[cfg(target_arch = "wasm32")]
fn scroll_dm_message_into_view(msg_id: DmMessageId) {
    let dom_id = format!("dm-msg-{}", bs58::encode(msg_id).into_string());
    if let Some(el) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.get_element_by_id(&dom_id))
    {
        el.scroll_into_view();
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn scroll_dm_message_into_view(_msg_id: DmMessageId) {}

#[cfg(target_arch = "wasm32")]
fn focus_dm_composer_input() {
    use wasm_bindgen::JsCast;
    if let Some(el) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.get_element_by_id("dm-composer-input"))
        .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok())
    {
        let _ = el.focus();
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn focus_dm_composer_input() {}

#[component]
pub fn MessagesView() -> Element {
    let mut search_query = use_signal(String::new);
    let mut starting_with = use_signal(|| None::<MemberId>);
    let mut show_archived = use_signal(|| false);
    let mut blocked_modal_open = use_signal(|| false);
    let mut open_conv_menu = use_signal(|| None::<ContractInstanceId>);
    let mut updating_policy = use_signal(|| false);

    // Ensure our DM identity + persisted conversations + personal DM inbox are
    // loaded, member/profile shards are loaded, and clear selection if switching
    // to a board where the selected DM does not belong.
    use_effect(move || {
        let owner = CURRENT_BOARD.read().owner_key;
        let is_spectator = owner.is_some_and(|key| {
            BOARDS
                .peek()
                .map
                .get(&key)
                .is_some_and(|board| board.spectator)
        });
        let selected = *DM_SELECTED.peek();
        if let Some(sel) = selected {
            if is_spectator || !dm_inbox_contract::conversation_belongs_to_current_board(sel) {
                *DM_SELECTED.write() = None;
            }
        }
        let stale_draft = DM_DRAFT_TARGET
            .peek()
            .as_ref()
            .is_some_and(|d| is_spectator || Some(d.board_owner) != owner);
        if stale_draft {
            *DM_DRAFT_TARGET.write() = None;
        }
        if is_spectator {
            return;
        }
        crate::util::safe_spawn_local(async move {
            let _ = dm_delegate::ensure_identity_and_device().await;
            let _ = dm_contract::load_conversations().await;
            dm_inbox_contract::dedup_empty_peer_conversations().await;
            dm_inbox_contract::ensure_own_inbox_loaded().await;
            if let Some(owner) = owner {
                crate::components::app::member_contract::load_all_member_shards(owner).await;
                crate::components::app::profile_contract::load_all_profile_shards(owner).await;
            }
        });
    });

    // Background RAM-only decryption of current-board DM messages so message
    // content search works immediately across all chats on this board.
    use_effect(move || {
        let _owner = CURRENT_BOARD.read().owner_key;
        let ids: Vec<ContractInstanceId> = dm_contract::DM_CONVERSATIONS
            .read()
            .keys()
            .copied()
            .filter(|id| dm_inbox_contract::conversation_belongs_to_current_board(*id))
            .collect();
        if ids.is_empty() {
            return;
        }
        crate::util::safe_spawn_local(async move {
            for cid in ids {
                dm_contract::decrypt_and_cache_conversation(cid).await;
            }
        });
    });

    // Lightweight fallback refresh while the Messages page is open. Subscriptions
    // deliver live DM updates; this only catches rare dropped pushes (faster when
    // the active conversation is still syncing, otherwise a low-cost 45s safety net).
    // Dioxus `spawn` cancels cleanly when MessagesView unmounts.
    use_effect(move || {
        spawn(async move {
            loop {
                let active_unsynced = DM_SELECTED.peek().is_some_and(|active_id| {
                    dm_contract::DM_CONVERSATIONS
                        .peek()
                        .get(&active_id)
                        .is_some_and(|c| !c.synced)
                });
                let delay_secs = if active_unsynced { 10 } else { 45 };
                crate::util::sleep(std::time::Duration::from_secs(delay_secs)).await;
                let is_spectator = CURRENT_BOARD.peek().owner_key.is_some_and(|key| {
                    BOARDS
                        .peek()
                        .map
                        .get(&key)
                        .is_some_and(|board| board.spectator)
                });
                if is_spectator {
                    continue;
                }
                let _ = dm_contract::load_conversations().await;
                dm_inbox_contract::refresh_own_inbox().await;
                let active_id = *DM_SELECTED.peek();
                if let Some(active_id) = active_id {
                    let _ = dm_contract::fetch_conversation(active_id).await;
                }
            }
        });
    });

    let board_members = use_memo(move || {
        let Some(owner) = CURRENT_BOARD.read().owner_key else {
            return Vec::<SearchableMember>::new();
        };
        let boards = BOARDS.read();
        let Some(board_data) = boards.map.get(&owner).cloned() else {
            return Vec::new();
        };
        let board = board_data.with_merged_topics();
        let self_id = MemberId::from(&board.self_sk.verifying_key());
        let params = ChatBoardParametersV1 { owner };
        let owner_id = board.board_state.ownership.current_owner(&params);

        let mut seen = HashSet::new();
        let mut ids = Vec::new();
        // On boards created with a separate profile key, the founding `owner_id`
        // is an administrative root key rather than a human member profile.
        // Match `members.rs` and skip it when it is absent from both `members`
        // and `member_info` so it never shows up as a phantom "Unknown" user.
        let owner_has_profile = board
            .board_state
            .member_info
            .member_info
            .iter()
            .any(|mi| mi.member_info.member_id == owner_id)
            || board
                .board_state
                .members
                .members
                .iter()
                .any(|m| m.member.id() == owner_id);
        if owner_has_profile && seen.insert(owner_id) {
            ids.push(owner_id);
        }
        for m in board.board_state.members.members.iter() {
            let id = m.member.id();
            if seen.insert(id) {
                ids.push(id);
            }
        }
        let mut out = Vec::new();
        for id in ids {
            if id == self_id {
                continue;
            }
            let nickname = board
                .display_nickname(id)
                .unwrap_or_else(|| t("Unknown"));
            let full_id = id.to_string();
            let short = format_short_member_id(&full_id);
            out.push(SearchableMember {
                member_id: id,
                nickname,
                full_id,
                short_id: short,
            });
        }
        out.compact_sort_by(|a, b| a.nickname.to_lowercase().cmp(&b.nickname.to_lowercase()));
        out
    });

    let back_board_id = CURRENT_BOARD
        .read()
        .owner_key
        .map(|key| bs58::encode(key.as_bytes()).into_string())
        .unwrap_or_default();

    let (is_spectator_board, spectator_owner_key, spectator_can_open_join) = CURRENT_BOARD
        .read()
        .owner_key
        .and_then(|key| {
            BOARDS.read().map.get(&key).map(|board| {
                let cfg = &board.board_state.configuration.configuration;
                let open_join = board.spectator
                    && cfg.privacy_mode == fora_core::board_state::privacy::PrivacyMode::Public
                    && cfg.open_join_enabled
                    && !board.is_awaiting_initial_sync();
                (board.spectator, Some(key), open_join)
            })
        })
        .unwrap_or((false, None, false));

    if is_spectator_board {
        let back_hash = if back_board_id.is_empty() {
            "/".to_string()
        } else {
            format!("/forum/{back_board_id}")
        };
        return rsx! {
            div { class: "flex-1 flex flex-col bg-bg overflow-hidden min-h-0",
                div { class: "flex-1 overflow-y-auto flex items-center justify-center p-4 sm:p-6",
                    div { class: "w-full max-w-md rounded-xl border border-border bg-panel p-6 text-center space-y-4 shadow-sm",
                        div { class: "mx-auto w-11 h-11 rounded-full bg-surface border border-border flex items-center justify-center",
                            Ld { icon: LdLock, size: 20, class: "text-accent" }
                        }
                        div { class: "space-y-1.5",
                            h2 { class: "text-base font-semibold text-text",
                                {t("Private messages require membership")}
                            }
                            p { class: "text-xs sm:text-sm text-text-muted leading-relaxed",
                                {t("You are browsing this forum in read-only preview mode. Join the forum to view and send private messages.")}
                            }
                        }
                        div { class: "flex flex-wrap items-center justify-center gap-2 pt-1",
                            if spectator_can_open_join {
                                if let Some(owner_vk) = spectator_owner_key {
                                    button {
                                        r#type: "button",
                                        class: "px-4 py-2 rounded-lg bg-accent hover:bg-accent-hover text-white text-sm font-medium transition-colors",
                                        onclick: move |_| {
                                            crate::components::open_join_modal::open(owner_vk);
                                        },
                                        {t("Join Forum")}
                                    }
                                }
                            }
                            button {
                                r#type: "button",
                                class: "px-4 py-2 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-sm font-medium transition-colors",
                                onclick: move |_| {
                                    if let Some(win) = web_sys::window() {
                                        let _ = win.location().set_hash(&back_hash);
                                    }
                                },
                                {t("← Back to forum")}
                            }
                        }
                    }
                }
            }
        };
    }

    let selected = *DM_SELECTED.read();
    let draft_target = DM_DRAFT_TARGET.read().clone();
    let has_active_pane = selected.is_some() || draft_target.is_some();
    let in_archive_mode = *show_archived.read();
    let my_dm_id = dm_delegate::active_identity_for_ops();

    let pending_delete = PENDING_DM_DELETE.read().clone();
    let pending_deleted_conv = match pending_delete {
        Some(PendingDmDelete::Conversation { contract_id, .. }) => Some(contract_id),
        _ => None,
    };

    // Filter conversations to the active board and split active vs archived.
    let board_conversations: Vec<(ContractInstanceId, dm_contract::DmConversation)> =
        dm_contract::conversations()
            .into_iter()
            .filter(|(id, conv)| {
                pending_deleted_conv != Some(*id)
                    && dm_inbox_contract::conversation_belongs_to_current_board(*id)
                    && (!dm_inbox_contract::is_conversation_hidden_by_clear(*id, conv)
                        || selected == Some(*id))
            })
            .collect();

    let archived_count = board_conversations
        .iter()
        .filter(|(id, _)| dm_inbox_contract::is_conversation_archived(*id))
        .count();

    let mut visible_conversations: Vec<(ContractInstanceId, dm_contract::DmConversation)> =
        board_conversations
            .iter()
            .filter(|(id, _)| dm_inbox_contract::is_conversation_archived(*id) == in_archive_mode)
            .cloned()
            .collect();
    visible_conversations.compact_sort_by(|(id_a, conv_a), (id_b, conv_b)| {
        let ts_a = dm_inbox_contract::latest_visible_activity_for_conversation(*id_a, conv_a);
        let ts_b = dm_inbox_contract::latest_visible_activity_for_conversation(*id_b, conv_b);
        ts_b.cmp(&ts_a).then_with(|| id_a.cmp(id_b))
    });

    let blocked_members = dm_inbox_contract::list_blocked_members();
    let blocked_count = blocked_members.len();
    let private_boards_only = dm_inbox_contract::is_inbox_private_boards_only();
    let policy_updating = *updating_policy.read();

    let query_raw = search_query.read().clone();
    let query = query_raw.trim().to_lowercase();
    let member_search_results: Vec<SearchableMember> = if query.is_empty() {
        Vec::new()
    } else {
        board_members
            .read()
            .iter()
            .filter(|m| {
                m.nickname.to_lowercase().contains(&query)
                    || m.full_id.to_lowercase().contains(&query)
            })
            .cloned()
            .collect()
    };

    // Search decrypted message contents across current-board visible messages.
    let message_search_results: Vec<MessageSearchHit> = if query.is_empty() {
        Vec::new()
    } else {
        let cache = dm_contract::DM_PLAINTEXT_CACHE.read();
        let mut hits = Vec::new();
        for (cid, conv) in board_conversations.iter() {
            let peer_label = dm_inbox_contract::display_name_for_conversation(*cid)
                .unwrap_or_else(|| {
                    let s = cid.to_string();
                    s[..8.min(s.len())].to_string()
                });
            let peer_avatar = peer_avatar_for_conversation(*cid, conv, my_dm_id);
            for msg in conv.all_messages().iter() {
                if !dm_inbox_contract::is_message_visible(*cid, msg, my_dm_id) {
                    continue;
                }
                if let Some(text) = cache.get(&msg.message.id) {
                    if text.starts_with(dm_contract::DM_REACTION_PREFIX) {
                        continue;
                    }
                    if text.to_lowercase().contains(&query) {
                        hits.push(MessageSearchHit {
                            contract_id: *cid,
                            message_id: msg.message.id,
                            peer_label: peer_label.clone(),
                            peer_avatar: peer_avatar.clone(),
                            snippet: build_search_snippet(text, &query, 68),
                            created_at: msg.message.created_at,
                        });
                    }
                }
            }
        }
        hits.compact_sort_by(|a, b| b.created_at.cmp(&a.created_at));
        hits.truncate(30);
        hits
    };

    rsx! {
        div { class: "flex-1 flex flex-col bg-bg overflow-hidden min-h-0",
            // Full-bleed Telegram-Web style header (edge-to-edge on mobile and desktop)
            div { class: "border-b border-border flex-shrink-0",
                div { class: "w-full px-3 sm:px-4 py-3 flex items-center justify-between gap-2",
                div { class: "flex items-center gap-2.5",
                    button {
                        r#type: "button",
                        class: "inline-flex md:hidden items-center gap-1 px-2.5 py-1 rounded-lg bg-surface hover:bg-surface-hover border border-border text-accent text-xs sm:text-sm font-medium transition-colors",
                        title: t("Back to forum"),
                        aria_label: t("Back to forum"),
                        onclick: move |_| {
                            let target = if back_board_id.is_empty() {
                                "/".to_string()
                            } else {
                                format!("/forum/{back_board_id}")
                            };
                            if let Some(window) = web_sys::window() {
                                let _ = window.location().set_hash(&target);
                            }
                        },
                        BackHomeIcons { size: 14 }
                        span { {t("Forum")} }
                    }
                    h2 { class: "text-lg font-semibold text-text flex items-center gap-2",
                        Ld { icon: LdMessageSquare, size: 18, class: "text-accent" }
                        span {
                            {if in_archive_mode { t("Archived Messages") } else { t("Messages") }}
                        }
                    }
                }
                }
            }

            // Full-bleed 2-column layout on desktop (md:flex-row), edge-to-edge single-pane on mobile
            div { class: "flex-1 flex min-h-0 overflow-hidden",
            div { class: "w-full flex-1 flex flex-col md:flex-row min-h-0 overflow-hidden",
                // Left column: search + archive/blocked icons + conversations list
                div {
                    class: if has_active_pane {
                        "hidden md:flex md:w-80 lg:w-96 flex-col border-r border-border min-h-0 bg-panel/25 flex-shrink-0"
                    } else {
                        "flex flex-1 md:flex-none md:w-80 lg:w-96 flex-col md:border-r border-border min-h-0 bg-panel/25 flex-shrink-0"
                    },

                    // Search bar + Archive icon + Blocked list icon
                    div { class: "p-3 border-b border-border/70 flex-shrink-0",
                        div { class: "flex items-center gap-1.5",
                            input {
                                r#type: "text",
                                class: "flex-1 min-w-0 px-3 py-2 bg-surface border border-border rounded-lg text-sm text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50",
                                placeholder: t("Search members or messages…"),
                                value: "{query_raw}",
                                oninput: move |evt| search_query.set(evt.value()),
                            }
                            // Archive toggle icon button
                            button {
                                r#type: "button",
                                class: if in_archive_mode {
                                    "relative w-9 h-9 rounded-lg bg-accent-soft border border-accent/60 flex items-center justify-center flex-shrink-0 transition-colors"
                                } else {
                                    "relative w-9 h-9 rounded-lg bg-surface hover:bg-surface-hover border border-border flex items-center justify-center flex-shrink-0 transition-colors"
                                },
                                title: if in_archive_mode {
                                    t("Showing archived chats (click to return)")
                                } else if archived_count > 0 {
                                    tf("Archived chats ({count})", &[("count", &archived_count.to_string())])
                                } else {
                                    t("Archived chats")
                                },
                                aria_label: t("Toggle archived chats"),
                                onclick: move |_| {
                                    open_conv_menu.set(None);
                                    let next = !*show_archived.peek();
                                    show_archived.set(next);
                                },
                                Ld {
                                    icon: LdArchive,
                                    size: 16,
                                    class: if in_archive_mode { "text-accent" } else { "text-text-muted" },
                                }
                                if archived_count > 0 && !in_archive_mode {
                                    span { class: "absolute -top-1 -right-1 min-w-4 h-4 px-1 rounded-full bg-surface border border-border text-[10px] leading-4 text-center text-text-muted font-medium",
                                        "{archived_count}"
                                    }
                                }
                            }
                            // Blocked users list icon button
                            button {
                                r#type: "button",
                                class: "relative w-9 h-9 rounded-lg bg-surface hover:bg-surface-hover border border-border flex items-center justify-center flex-shrink-0 transition-colors",
                                title: if blocked_count > 0 {
                                    tf("Blocked users ({count})", &[("count", &blocked_count.to_string())])
                                } else {
                                    t("Blocked users")
                                },
                                aria_label: t("Blocked users"),
                                onclick: move |_| {
                                    open_conv_menu.set(None);
                                    blocked_modal_open.set(true);
                                },
                                Ld {
                                    icon: LdBan,
                                    size: 16,
                                    class: if blocked_count > 0 { "text-icon-danger" } else { "text-text-muted" },
                                }
                                if blocked_count > 0 {
                                    span { class: "absolute -top-1 -right-1 min-w-4 h-4 px-1 rounded-full bg-red-500 text-white text-[10px] leading-4 text-center font-semibold",
                                        "{blocked_count}"
                                    }
                                }
                            }
                            // Private-boards-only DM inbox policy toggle button
                            button {
                                r#type: "button",
                                disabled: policy_updating,
                                class: if private_boards_only {
                                    "relative w-9 h-9 rounded-lg bg-accent-soft border border-accent/60 flex items-center justify-center flex-shrink-0 transition-colors disabled:opacity-60"
                                } else {
                                    "relative w-9 h-9 rounded-lg bg-surface hover:bg-surface-hover border border-border flex items-center justify-center flex-shrink-0 transition-colors disabled:opacity-60"
                                },
                                title: if private_boards_only {
                                    t("Private forums only: ON (click to allow anyone)")
                                } else {
                                    t("Private forums only: OFF (click to restrict DMs to shared private forums)")
                                },
                                aria_label: t("Toggle private forums only DM inbox policy"),
                                onclick: move |_| {
                                    open_conv_menu.set(None);
                                    if *updating_policy.peek() {
                                        return;
                                    }
                                    let next = !private_boards_only;
                                    updating_policy.set(true);
                                    crate::util::safe_spawn_local(async move {
                                        match dm_inbox_contract::set_inbox_private_boards_only(next).await {
                                            Ok(()) => {
                                                if next {
                                                    crate::components::app::toasts::show(
                                                        t("DM inbox locked to private forums only"),
                                                    );
                                                } else {
                                                    crate::components::app::toasts::show(
                                                        t("DM inbox open to anyone"),
                                                    );
                                                }
                                            }
                                            Err(err) => {
                                                crate::components::app::toasts::show_error(
                                                    tf("Could not update DM inbox privacy: {err}", &[("err", &err)]),
                                                );
                                            }
                                        }
                                        crate::util::with_runtime(|| {
                                            if let Ok(mut w) = updating_policy.try_write() {
                                                *w = false;
                                            }
                                        });
                                    });
                                },
                                if private_boards_only {
                                    Ld {
                                        icon: LdShieldCheck,
                                        size: 16,
                                        class: "text-accent",
                                    }
                                } else {
                                    Ld {
                                        icon: LdShield,
                                        size: 16,
                                        class: "text-text-muted",
                                    }
                                }
                            }
                        }

                        // Combined search results: Members + Message matches
                        if !query.is_empty() {
                            div { class: "mt-2 max-h-72 overflow-y-auto rounded-lg border border-border bg-panel divide-y divide-border/50",
                                if member_search_results.is_empty() && message_search_results.is_empty() {
                                    p { class: "px-3 py-2.5 text-xs text-text-muted",
                                        {t("No matching members or messages.")}
                                    }
                                } else {
                                    if !member_search_results.is_empty() {
                                        div { class: "px-3 py-1 bg-surface/50 text-[10px] font-semibold uppercase tracking-wide text-text-muted",
                                            {t("Members")}
                                        }
                                        for member in member_search_results.iter() {
                                            {
                                                let mid = member.member_id;
                                                let mid_str = member.full_id.clone();
                                                let nick = member.nickname.clone();
                                                let short = member.short_id.clone();
                                                let member_avatar = get_avatar(&mid);
                                                let busy = *starting_with.read() == Some(mid);
                                                let blocked = dm_inbox_contract::is_member_blocked(&mid_str);
                                                rsx! {
                                                    button {
                                                        key: "m-{mid}",
                                                        r#type: "button",
                                                        class: "w-full flex items-center justify-between gap-2 px-3 py-2 text-left hover:bg-surface transition-colors disabled:opacity-60",
                                                        disabled: busy,
                                                        onclick: move |_| {
                                                            if blocked {
                                                                crate::components::app::toasts::show_error(
                                                                    t("This user is blocked. Unblock them from the Blocked list first."),
                                                                );
                                                                return;
                                                            }
                                                            if starting_with.peek().is_some() {
                                                                return;
                                                            }
                                                            starting_with.set(Some(mid));
                                                            let nick = nick.clone();
                                                            spawn(async move {
                                                                match dm_inbox_contract::open_dm_with_member_in_place(mid, nick).await {
                                                                    Ok(()) => {
                                                                        show_archived.set(false);
                                                                        search_query.set(String::new());
                                                                    }
                                                                    Err(err) => {
                                                                        crate::components::app::toasts::show_error(
                                                                            tf("Could not start DM: {err}", &[("err", &err)]),
                                                                        );
                                                                    }
                                                                }
                                                                starting_with.set(None);
                                                            });
                                                        },
                                                        div { class: "min-w-0 flex items-center gap-2",
                                                            img {
                                                                src: "{member_avatar}",
                                                                alt: "",
                                                                class: "w-6 h-6 rounded-full flex-shrink-0",
                                                            }
                                                            div { class: "min-w-0 flex items-baseline gap-1.5",
                                                                span { class: "text-sm font-medium text-text truncate", "{member.nickname}" }
                                                                span { class: "text-xs font-mono text-text-muted flex-shrink-0", "· {short}" }
                                                            }
                                                        }
                                                        if blocked {
                                                            span { class: "text-[11px] text-icon-danger flex-shrink-0", {t("Blocked")} }
                                                        } else if busy {
                                                            span { class: "text-[11px] text-accent flex-shrink-0", {t("Opening…")} }
                                                        } else {
                                                            Ld { icon: LdMessageSquare, size: 14, class: "text-accent flex-shrink-0" }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if !message_search_results.is_empty() {
                                        div { class: "px-3 py-1 bg-surface/50 text-[10px] font-semibold uppercase tracking-wide text-text-muted",
                                            {t("Messages")}
                                        }
                                        for hit in message_search_results.iter() {
                                            {
                                                let cid = hit.contract_id;
                                                let msg_id = hit.message_id;
                                                let hit_key = bs58::encode(msg_id).into_string();
                                                let ts = format_dm_message_time(hit.created_at);
                                                rsx! {
                                                    button {
                                                        key: "hit-{hit_key}",
                                                        r#type: "button",
                                                        class: "w-full px-3 py-2 text-left hover:bg-surface transition-colors space-y-0.5",
                                                        onclick: move |_| {
                                                            show_archived.set(dm_inbox_contract::is_conversation_archived(cid));
                                                            *DM_DRAFT_TARGET.write() = None;
                                                            *DM_SELECTED.write() = Some(cid);
                                                            *DM_FOCUS_MESSAGE.write() = Some(msg_id);
                                                            dm_inbox_contract::mark_conversation_read(cid);
                                                            search_query.set(String::new());
                                                        },
                                                        div { class: "flex items-center justify-between gap-2",
                                                            div { class: "flex items-center gap-1.5 min-w-0",
                                                                img {
                                                                    src: "{hit.peer_avatar}",
                                                                    alt: "",
                                                                    class: "w-4 h-4 rounded-full flex-shrink-0",
                                                                }
                                                                span { class: "text-xs font-semibold text-text truncate", "{hit.peer_label}" }
                                                            }
                                                            span { class: "text-[10px] text-text-muted flex-shrink-0", "{ts}" }
                                                        }
                                                        p { class: "text-xs text-text-muted truncate", "{hit.snippet}" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Conversation list ordered by latest visible message timestamp DESC
                    div { class: "flex-1 overflow-y-auto flex flex-col",
                        div { class: "flex-1 p-3 space-y-1.5",
                            if visible_conversations.is_empty() {
                                p { class: "text-sm text-text-muted px-2 py-4",
                                    {if in_archive_mode {
                                        t("No archived conversations.")
                                    } else {
                                        t("No conversations yet. Search for a member above to send a direct message.")
                                    }}
                                }
                            }
                            for (id, conversation) in visible_conversations {
                                {
                                    let peer_label = dm_inbox_contract::display_name_for_conversation(id);
                                    let peer_display = peer_label.clone().unwrap_or_else(|| {
                                        let s = id.to_string();
                                        s[..8.min(s.len())].to_string()
                                    });
                                    let peer_mid_opt = dm_inbox_contract::peer_member_id_for_conversation(id);
                                    let peer_avatar = peer_avatar_for_conversation(id, &conversation, my_dm_id);
                                    let is_active = selected == Some(id);
                                    let is_muted = dm_inbox_contract::is_conversation_muted(id);
                                    let is_blocked = dm_inbox_contract::is_conversation_peer_blocked(id);
                                    let menu_open = *open_conv_menu.read() == Some(id);
                                    let unread = dm_inbox_contract::unread_count_for_conversation(id, &conversation);
                                    let pending_deleted_msg = match *PENDING_DM_DELETE.read() {
                                        Some(PendingDmDelete::Message { msg_id, .. }) => Some(msg_id),
                                        _ => None,
                                    };
                                    let all_messages = conversation.all_messages();
                                    let last_visible_msg = all_messages
                                        .iter()
                                        .filter(|m| {
                                            pending_deleted_msg != Some(m.message.id)
                                                && dm_inbox_contract::is_message_visible(
                                                    id, m, my_dm_id,
                                                )
                                        })
                                        .max_by(|a, b| {
                                            a.message
                                                .created_at
                                                .cmp(&b.message.created_at)
                                                .then_with(|| a.message.id.cmp(&b.message.id))
                                        });
                                    let last_preview = match last_visible_msg {
                                        Some(msg) => {
                                            let mid = msg.message.id;
                                            let cache = dm_contract::DM_PLAINTEXT_CACHE.read();
                                            if let Some(txt) = cache.get(&mid) {
                                                let single_line: String = txt
                                                    .split_whitespace()
                                                    .collect::<Vec<_>>()
                                                    .join(" ");
                                                if single_line.is_empty() {
                                                    t("No messages yet")
                                                } else {
                                                    single_line
                                                }
                                            } else if dm_contract::is_decrypt_failed(&mid) {
                                                t("Unable to decrypt")
                                            } else {
                                                t("Decrypting…")
                                            }
                                        }
                                        None => t("No messages yet"),
                                    };
                                    let last_ts = last_visible_msg
                                        .map(|m| m.message.created_at)
                                        .unwrap_or_else(|| {
                                            dm_inbox_contract::latest_visible_activity_for_conversation(
                                                id,
                                                &conversation,
                                            )
                                        });
                                    let row_cls = if is_active || menu_open {
                                        "dm-conversation-row relative flex items-center gap-1 rounded-xl border border-accent/50 bg-accent/10 transition-colors"
                                    } else {
                                        "dm-conversation-row relative flex items-center gap-1 rounded-xl border border-border bg-surface/40 hover:bg-surface transition-colors"
                                    };
                                    rsx! {
                                        div { key: "{id}", class: "{row_cls}",
                                            button {
                                                r#type: "button",
                                                class: "flex-1 min-w-0 text-left px-3 py-2.5 pr-1 flex items-center gap-3",
                                                onclick: move |_| {
                                                    open_conv_menu.set(None);
                                                    *DM_DRAFT_TARGET.write() = None;
                                                    *DM_SELECTED.write() = Some(id);
                                                    dm_inbox_contract::mark_conversation_read(id);
                                                    crate::util::safe_spawn_local(async move {
                                                        let _ = dm_contract::fetch_conversation(id).await;
                                                    });
                                                },
                                                img {
                                                    src: "{peer_avatar}",
                                                    alt: "",
                                                    class: "w-10 h-10 rounded-full flex-shrink-0 object-cover",
                                                }
                                                div { class: "flex-1 min-w-0",
                                                    div { class: "flex items-center justify-between gap-2",
                                                        div { class: "flex items-center gap-1.5 min-w-0",
                                                            span {
                                                                class: if peer_label.is_some() {
                                                                    "text-sm font-semibold text-text truncate"
                                                                } else {
                                                                    "text-sm font-semibold text-text font-mono truncate"
                                                                },
                                                                "{peer_display}"
                                                            }
                                                            if is_muted {
                                                                span {
                                                                    class: "inline-flex items-center flex-shrink-0",
                                                                    title: t("Notifications muted"),
                                                                    Ld { icon: LdMegaphoneOff, size: 13, class: "text-text-muted" }
                                                                }
                                                            }
                                                            if is_blocked {
                                                                span {
                                                                    class: "inline-flex items-center flex-shrink-0",
                                                                    title: t("Blocked user"),
                                                                    Ld { icon: LdBan, size: 13, class: "text-icon-danger" }
                                                                }
                                                            }
                                                        }
                                                        div { class: "flex items-center gap-1.5 flex-shrink-0",
                                                            if !conversation.synced {
                                                                span { class: "text-[11px] text-amber-300", {t("Syncing…")} }
                                                            } else if last_ts > 0 {
                                                                span { class: "text-[11px] text-text-muted whitespace-nowrap",
                                                                    "{format_dm_list_time(last_ts)}"
                                                                }
                                                            }
                                                        }
                                                    }
                                                    div { class: "flex items-center justify-between gap-2 mt-0.5",
                                                        p {
                                                            class: if last_visible_msg.is_none() {
                                                                "text-xs text-text-muted italic truncate flex-1 min-w-0"
                                                            } else {
                                                                "text-xs text-text-muted truncate flex-1 min-w-0"
                                                            },
                                                            "{last_preview}"
                                                        }
                                                        if unread > 0 {
                                                            span {
                                                                class: "min-w-5 h-5 px-1.5 rounded-full bg-red-500 text-white text-[11px] leading-5 text-center font-semibold flex-shrink-0",
                                                                "{unread}"
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            // Per-conversation ⋮ options menu
                                            div { class: "relative pr-1.5 flex-shrink-0",
                                                button {
                                                    r#type: "button",
                                                    class: "p-1.5 rounded-lg text-text-muted hover:text-text hover:bg-surface-hover transition-colors inline-flex items-center justify-center",
                                                    title: t("Conversation options"),
                                                    aria_label: t("Conversation options"),
                                                    onclick: move |evt| {
                                                        evt.stop_propagation();
                                                        let next = if *open_conv_menu.peek() == Some(id) {
                                                            None
                                                        } else {
                                                            Some(id)
                                                        };
                                                        open_conv_menu.set(next);
                                                    },
                                                    Ld { icon: LdEllipsisVertical, size: 16 }
                                                }
                                                if menu_open {
                                                    div {
                                                        class: "fixed inset-0 z-40",
                                                        onclick: move |_| open_conv_menu.set(None),
                                                    }
                                                    div {
                                                        class: "absolute end-0 top-full mt-1 w-48 max-w-[calc(100vw-1rem)] bg-panel border border-border rounded-xl shadow-xl z-50 overflow-hidden py-1",
                                                        onclick: move |evt| evt.stop_propagation(),
                                                        if in_archive_mode {
                                                            button {
                                                                r#type: "button",
                                                                class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                                                onclick: move |_| {
                                                                    open_conv_menu.set(None);
                                                                    dm_inbox_contract::set_conversation_archived(id, false);
                                                                    crate::components::app::toasts::show(t("Moved back to Messages."));
                                                                },
                                                                Ld { icon: LdArchiveRestore, size: 15, class: "text-accent" }
                                                                span { {t("Unarchive")} }
                                                            }
                                                        } else {
                                                            button {
                                                                r#type: "button",
                                                                class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                                                onclick: move |_| {
                                                                    open_conv_menu.set(None);
                                                                    let now_muted = dm_inbox_contract::toggle_conversation_muted(id);
                                                                    crate::components::app::toasts::show(if now_muted {
                                                                        t("Notifications muted for this chat.")
                                                                    } else {
                                                                        t("Notifications unmuted.")
                                                                    });
                                                                },
                                                                if is_muted {
                                                                    Ld { icon: LdBell, size: 15, class: "text-accent" }
                                                                    span { {t("Unmute notifications")} }
                                                                } else {
                                                                    Ld { icon: LdMegaphoneOff, size: 15, class: "text-text-muted" }
                                                                    span { {t("Mute notifications")} }
                                                                }
                                                            }
                                                            button {
                                                                r#type: "button",
                                                                class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                                                onclick: move |_| {
                                                                    open_conv_menu.set(None);
                                                                    dm_inbox_contract::set_conversation_archived(id, true);
                                                                    crate::components::app::toasts::show(t("Conversation archived."));
                                                                },
                                                                Ld { icon: LdArchive, size: 15, class: "text-accent" }
                                                                span { {t("Archive")} }
                                                            }
                                                            if let Some(peer_mid) = peer_mid_opt.clone() {
                                                                {
                                                                    let peer_nick = peer_display.clone();
                                                                    rsx! {
                                                                        button {
                                                                            r#type: "button",
                                                                            class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                                                            onclick: move |_| {
                                                                                open_conv_menu.set(None);
                                                                                if is_blocked {
                                                                                    dm_inbox_contract::unblock_member(&peer_mid);
                                                                                    crate::components::app::toasts::show(t("User unblocked."));
                                                                                } else {
                                                                                    let peer_mid = peer_mid.clone();
                                                                                    let peer_nick = peer_nick.clone();
                                                                                    crate::components::confirm_modal::ask_confirm(
                                                                                        t("Block user?"),
                                                                                        tf("Block {user}? Their future direct messages and notifications will be hidden until you unblock them.", &[("user", &peer_nick)]),
                                                                                        t("Block user"),
                                                                                        move || {
                                                                                            dm_inbox_contract::block_member(peer_mid, peer_nick);
                                                                                            dm_inbox_contract::mark_conversation_read(id);
                                                                                            crate::components::app::toasts::show(t("User blocked."));
                                                                                        },
                                                                                    );
                                                                                }
                                                                            },
                                                                            Ld { icon: LdBan, size: 15, class: "text-icon-danger" }
                                                                            span {
                                                                                {if is_blocked { t("Unblock user") } else { t("Block user") }}
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                        div { class: "border-t border-border/60 my-1" }
                                                        {
                                                            let delete_peer_name = peer_display.clone();
                                                            rsx! {
                                                                button {
                                                                    r#type: "button",
                                                                    class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-icon-danger hover:bg-red-500/10 transition-colors text-left",
                                                                    onclick: move |_| {
                                                                        open_conv_menu.set(None);
                                                                        let peer_name = delete_peer_name.clone();
                                                                        crate::components::confirm_modal::ask_confirm(
                                                                            t("Delete conversation?"),
                                                                            tf("Delete your conversation with {user} from this device? You will still have 5 seconds to undo.", &[("user", &peer_name)]),
                                                                            t("Delete conversation"),
                                                                            move || {
                                                                                schedule_delete_conversation(id);
                                                                            },
                                                                        );
                                                                    },
                                                                    Ld { icon: LdTrash2, size: 15, class: "text-icon-danger" }
                                                                    span { {t("Delete")} }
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

                // Right column: active conversation chat pane (or lazy draft)
                div {
                    class: if has_active_pane {
                        "flex-1 flex flex-col min-w-0 min-h-0"
                    } else {
                        "hidden md:flex flex-1 flex-col min-w-0 min-h-0"
                    },
                    if let Some(contract_id) = selected {
                        for cid in [contract_id] {
                            div { key: "{cid}", class: "contents",
                                ChatPane { contract_id: cid }
                            }
                        }
                    } else if let Some(target) = draft_target.clone() {
                        div { key: "draft-{target.member_id}", class: "contents",
                            DraftChatPane { target }
                        }
                    } else {
                        div { class: "flex-1 flex items-center justify-center p-6 text-center text-sm text-text-muted",
                            {t("Select a conversation or search for a member to start a direct message.")}
                        }
                    }
                }
            }
            }
            div {
                class: if has_active_pane {
                    "hidden md:block flex-shrink-0"
                } else {
                    "flex-shrink-0"
                },
                crate::components::app::AppFooter {}
            }
        }

        // Blocked users management modal
        if *blocked_modal_open.read() {
            div {
                class: "fixed inset-0 z-50 flex items-center justify-center p-4",
                tabindex: "0",
                onmounted: move |evt| {
                    spawn(async move {
                        let _ = evt.set_focus(true).await;
                    });
                },
                onkeydown: move |evt: KeyboardEvent| {
                    if evt.key() == Key::Escape {
                        evt.prevent_default();
                        blocked_modal_open.set(false);
                    }
                },
                div {
                    class: "absolute inset-0 bg-black/50",
                    onclick: move |_| blocked_modal_open.set(false),
                }
                div {
                    class: "relative z-10 w-full max-w-md bg-panel rounded-xl shadow-xl border border-border overflow-hidden",
                    role: "dialog",
                    aria_modal: "true",
                    aria_label: t("Blocked users"),
                    onclick: move |evt| evt.stop_propagation(),
                    div { class: "px-5 py-4 border-b border-border flex items-center justify-between",
                        h3 { class: "text-base font-semibold text-text inline-flex items-center gap-2",
                            Ld { icon: LdBan, size: 16, class: "text-icon-danger" }
                            span { {t("Blocked users")} }
                        }
                        button {
                            r#type: "button",
                            title: t("Close"),
                            aria_label: t("Close"),
                            class: "p-1 text-text-muted hover:text-text transition-colors",
                            onclick: move |_| blocked_modal_open.set(false),
                            Ld { icon: LdX, size: 16 }
                        }
                    }
                    div { class: "px-5 py-4 max-h-80 overflow-y-auto space-y-2",
                        if blocked_members.is_empty() {
                            p { class: "text-sm text-text-muted", {t("No blocked users.")} }
                        } else {
                            for rec in blocked_members.iter() {
                                {
                                    let mid = rec.member_id.clone();
                                    let short = format_short_member_id(&rec.member_id);
                                    let blk_avatar = mid
                                        .parse::<MemberId>()
                                        .ok()
                                        .map(|m| get_avatar(&m));
                                    rsx! {
                                        div {
                                            key: "blk-{mid}",
                                            class: "flex items-center justify-between gap-3 px-3 py-2 rounded-lg bg-surface border border-border",
                                            div { class: "flex items-center gap-2.5 min-w-0",
                                                if let Some(ref avatar_src) = blk_avatar {
                                                    img {
                                                        src: "{avatar_src}",
                                                        alt: "",
                                                        class: "w-7 h-7 rounded-full flex-shrink-0",
                                                    }
                                                }
                                                div { class: "min-w-0",
                                                    p { class: "text-sm font-medium text-text truncate", "{rec.nickname}" }
                                                    p { class: "text-xs font-mono text-text-muted", "{short}" }
                                                }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "px-2.5 py-1 rounded-lg bg-panel hover:bg-surface-hover border border-border text-xs font-medium text-accent transition-colors flex-shrink-0",
                                                onclick: move |_| {
                                                    dm_inbox_contract::unblock_member(&mid);
                                                    crate::components::app::toasts::show(t("User unblocked."));
                                                },
                                                {t("Unblock")}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    div { class: "px-5 py-3 border-t border-border flex justify-end",
                        button {
                            r#type: "button",
                            class: "px-4 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-sm text-text transition-colors",
                            onclick: move |_| blocked_modal_open.set(false),
                            {t("Close")}
                        }
                    }
                }
            }
        }

        // 5-second Undo snackbar for DM conversation or message deletion
        if let Some(pending) = pending_delete {
            {
                let (label, secs) = match pending {
                    PendingDmDelete::Conversation { seconds_left, .. } => {
                        (t("Conversation deleted"), seconds_left)
                    }
                    PendingDmDelete::Message { seconds_left, .. } => {
                        (t("Message deleted"), seconds_left)
                    }
                };
                rsx! {
                    div { class: "fixed bottom-20 md:bottom-6 left-1/2 -translate-x-1/2 z-[95] flex items-center gap-3 px-4 py-2.5 rounded-xl bg-panel border border-border shadow-2xl text-sm text-text max-w-[calc(100vw-2rem)]",
                        span { class: "whitespace-nowrap", "{label} · {secs}s" }
                        button {
                            r#type: "button",
                            class: "px-3 py-1 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold transition-colors cursor-pointer flex-shrink-0",
                            onclick: move |_| cancel_pending_dm_delete(),
                            {t("Undo")}
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn ChatPane(contract_id: ContractInstanceId) -> Element {
    let mut draft = use_signal(String::new);
    let mut sending = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let mut active_msg_menu = use_signal(|| None::<DmMessageId>);
    let mut msg_menu_style = use_signal(String::new);
    let mut reply_target = use_signal(|| None::<(DmMessageId, String, String)>);
    let mut highlighted_msg = use_signal(|| None::<DmMessageId>);
    let mut open_reaction_picker = use_signal(|| None::<DmMessageId>);
    let mut reaction_picker_style = use_signal(String::new);
    let mut composer_emoji_open = use_signal(|| false);
    let mut header_menu_open = use_signal(|| false);
    let mut did_initial_scroll = use_signal(|| false);
    let mut loading_older = use_signal(|| false);

    // Decrypt messages into the shared RAM cache and mark the open conversation read.
    use_effect(move || {
        let _len = dm_contract::DM_CONVERSATIONS
            .read()
            .get(&contract_id)
            .map(|c| c.total_message_count())
            .unwrap_or(0);
        dm_inbox_contract::mark_conversation_read(contract_id);
        spawn(async move {
            dm_contract::decrypt_and_cache_conversation(contract_id).await;
        });
    });

    // Keep the DM thread focused on the latest message when opened, as messages
    // decrypt/arrive while pinned to bottom, and when the mobile keyboard resizes
    // the viewport.
    use_effect(move || {
        let _msg_count = dm_contract::DM_CONVERSATIONS
            .read()
            .get(&contract_id)
            .map(|c| c.total_message_count())
            .unwrap_or(0);
        let _decrypted_count = dm_contract::DM_PLAINTEXT_CACHE.read().len();

        crate::util::install_conversation_sticky_bottom("dm-message-scroll");

        if DM_FOCUS_MESSAGE.peek().is_some() {
            return;
        }
        if !*did_initial_scroll.peek() {
            did_initial_scroll.set(true);
            crate::util::scroll_conversation_to_bottom_after_paint("dm-message-scroll");
        } else if crate::util::is_conversation_sticky_bottom("dm-message-scroll") {
            crate::util::scroll_conversation_to_bottom_after_paint("dm-message-scroll");
        }
    });

    // Honor focus requests coming from search hits.
    use_effect(move || {
        let focus = *DM_FOCUS_MESSAGE.read();
        if let Some(target_id) = focus {
            *DM_FOCUS_MESSAGE.write() = None;
            did_initial_scroll.set(true);
            crate::util::set_conversation_sticky_bottom("dm-message-scroll", false);
            highlighted_msg.set(Some(target_id));
            spawn(async move {
                crate::util::sleep(std::time::Duration::from_millis(80)).await;
                scroll_dm_message_into_view(target_id);
                crate::util::sleep(std::time::Duration::from_millis(2000)).await;
                if *highlighted_msg.peek() == Some(target_id) {
                    highlighted_msg.set(None);
                }
            });
        }
    });

    let conversation = dm_contract::DM_CONVERSATIONS
        .read()
        .get(&contract_id)
        .cloned();
    let Some(conversation) = conversation else {
        return rsx! {
            div { class: "p-6 text-sm text-text-muted", {t("Conversation not found.")} }
        };
    };

    let all_messages = conversation.all_messages();
    let has_older_parts = conversation.has_unloaded_older_parts();
    let my_dm_id = dm_delegate::active_identity_for_ops();
    let pending_deleted_msg = match *PENDING_DM_DELETE.read() {
        Some(PendingDmDelete::Message { msg_id, .. }) => Some(msg_id),
        _ => None,
    };
    let visible_messages: Vec<_> = all_messages
        .iter()
        .filter(|m| {
            pending_deleted_msg != Some(m.message.id)
                && dm_inbox_contract::is_message_visible(contract_id, m, my_dm_id)
        })
        .cloned()
        .collect();
    let reactions_by_msg = aggregate_dm_reactions(contract_id, &all_messages, my_dm_id);

    let peer_name = dm_inbox_contract::display_name_for_conversation(contract_id)
        .unwrap_or_else(|| {
            let s = contract_id.to_string();
            s[..12.min(s.len())].to_string()
        });
    let peer_avatar = peer_avatar_for_conversation(contract_id, &conversation, my_dm_id);
    let is_archived = dm_inbox_contract::is_conversation_archived(contract_id);
    let is_muted = dm_inbox_contract::is_conversation_muted(contract_id);
    let is_blocked = dm_inbox_contract::is_conversation_peer_blocked(contract_id);
    let peer_mid_for_unblock = dm_inbox_contract::peer_member_id_for_conversation(contract_id);
    let peer_mid_for_menu = peer_mid_for_unblock.clone();
    let peer_name_for_menu = peer_name.clone();

    let mut focus_and_highlight = move |target_id: DmMessageId| {
        crate::util::set_conversation_sticky_bottom("dm-message-scroll", false);
        highlighted_msg.set(Some(target_id));
        scroll_dm_message_into_view(target_id);
        spawn(async move {
            crate::util::sleep(std::time::Duration::from_millis(2000)).await;
            if *highlighted_msg.peek() == Some(target_id) {
                highlighted_msg.set(None);
            }
        });
    };

    let send_action = move || {
        let text = draft.read().trim().to_string();
        if text.is_empty() || *sending.peek() || is_blocked {
            return;
        }
        let reply_id = reply_target.peek().as_ref().map(|(id, _, _)| *id);
        sending.set(true);
        error.set(None);
        crate::util::safe_spawn_local(async move {
            match dm_inbox_contract::send_or_recover_dm_with_reply(contract_id, text, reply_id)
                .await
            {
                Ok(_) => {
                    crate::util::with_runtime(|| {
                        if let Ok(mut w) = draft.try_write() {
                            *w = String::new();
                        }
                        if let Ok(mut w) = reply_target.try_write() {
                            *w = None;
                        }
                        if let Ok(mut w) = sending.try_write() {
                            *w = false;
                        }
                    });
                    crate::util::scroll_conversation_to_bottom_after_paint("dm-message-scroll");
                }
                Err(message) => {
                    crate::util::with_runtime(|| {
                        if let Ok(mut w) = error.try_write() {
                            *w = Some(message);
                        }
                        if let Ok(mut w) = sending.try_write() {
                            *w = false;
                        }
                    });
                }
            }
        });
    };
    let mut send_on_click = send_action;
    let mut send_on_enter = send_action;

    rsx! {
        // Chat header
        div { class: "flex items-center justify-between gap-2 px-4 py-3 border-b border-border bg-surface flex-shrink-0",
            div { class: "flex items-center gap-2 min-w-0",
                button {
                    r#type: "button",
                    class: "md:hidden inline-flex items-center justify-center px-2.5 py-1 bg-panel hover:bg-surface-hover border border-border text-text text-xs rounded-lg flex-shrink-0",
                    onclick: move |_| *DM_SELECTED.write() = None,
                    Ld { icon: LdArrowLeft, size: 14 }
                }
                img {
                    src: "{peer_avatar}",
                    alt: "",
                    class: "w-7 h-7 rounded-full flex-shrink-0",
                }
                h3 { class: "text-base font-semibold text-text truncate",
                    "{peer_name}"
                }
                if is_muted {
                    span { class: "inline-flex items-center flex-shrink-0", title: t("Notifications muted"),
                        Ld { icon: LdMegaphoneOff, size: 14, class: "text-text-muted" }
                    }
                }
            }
            div { class: "flex items-center gap-2 flex-shrink-0",
                if !conversation.synced {
                    span { class: "text-xs text-amber-300 flex-shrink-0", {t("Syncing…")} }
                }
                div { class: "relative flex-shrink-0",
                    button {
                        r#type: "button",
                        class: if *header_menu_open.read() {
                            "p-1.5 rounded-lg bg-accent/15 text-accent transition-colors"
                        } else {
                            "p-1.5 rounded-lg text-text-muted hover:text-text hover:bg-surface-hover transition-colors"
                        },
                        title: t("Conversation options"),
                        aria_label: t("Conversation options"),
                        onclick: move |evt| {
                            evt.stop_propagation();
                            let next = !*header_menu_open.peek();
                            header_menu_open.set(next);
                        },
                        Ld { icon: LdEllipsisVertical, size: 16 }
                    }
                    if *header_menu_open.read() {
                        div {
                            class: "fixed inset-0 z-40",
                            onclick: move |_| header_menu_open.set(false),
                        }
                        div {
                            class: "absolute end-0 top-full mt-1 w-48 max-w-[calc(100vw-1rem)] bg-panel border border-border rounded-xl shadow-xl z-50 overflow-hidden py-1",
                            onclick: move |evt| evt.stop_propagation(),
                            if is_archived {
                                button {
                                    r#type: "button",
                                    class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                    onclick: move |_| {
                                        header_menu_open.set(false);
                                        dm_inbox_contract::set_conversation_archived(contract_id, false);
                                        crate::components::app::toasts::show(t("Moved back to Messages."));
                                    },
                                    Ld { icon: LdArchiveRestore, size: 15, class: "text-accent" }
                                    span { {t("Unarchive")} }
                                }
                            } else {
                                button {
                                    r#type: "button",
                                    class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                    onclick: move |_| {
                                        header_menu_open.set(false);
                                        let now_muted = dm_inbox_contract::toggle_conversation_muted(contract_id);
                                        crate::components::app::toasts::show(if now_muted {
                                            t("Notifications muted for this chat.")
                                        } else {
                                            t("Notifications unmuted.")
                                        });
                                    },
                                    if is_muted {
                                        Ld { icon: LdBell, size: 15, class: "text-accent" }
                                        span { {t("Unmute notifications")} }
                                    } else {
                                        Ld { icon: LdMegaphoneOff, size: 15, class: "text-text-muted" }
                                        span { {t("Mute notifications")} }
                                    }
                                }
                                button {
                                    r#type: "button",
                                    class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                    onclick: move |_| {
                                        header_menu_open.set(false);
                                        dm_inbox_contract::set_conversation_archived(contract_id, true);
                                        crate::components::app::toasts::show(t("Conversation archived."));
                                    },
                                    Ld { icon: LdArchive, size: 15, class: "text-accent" }
                                    span { {t("Archive")} }
                                }
                                if let Some(peer_mid) = peer_mid_for_menu.clone() {
                                    {
                                        let peer_nick = peer_name_for_menu.clone();
                                        rsx! {
                                            button {
                                                r#type: "button",
                                                class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                                onclick: move |_| {
                                                    header_menu_open.set(false);
                                                    if is_blocked {
                                                        dm_inbox_contract::unblock_member(&peer_mid);
                                                        crate::components::app::toasts::show(t("User unblocked."));
                                                    } else {
                                                        let peer_mid = peer_mid.clone();
                                                        let peer_nick = peer_nick.clone();
                                                        crate::components::confirm_modal::ask_confirm(
                                                            t("Block user?"),
                                                            tf("Block {user}? Their future direct messages and notifications will be hidden until you unblock them.", &[("user", &peer_nick)]),
                                                            t("Block user"),
                                                            move || {
                                                                dm_inbox_contract::block_member(peer_mid, peer_nick);
                                                                dm_inbox_contract::mark_conversation_read(contract_id);
                                                                crate::components::app::toasts::show(t("User blocked."));
                                                            },
                                                        );
                                                    }
                                                },
                                                Ld { icon: LdBan, size: 15, class: "text-icon-danger" }
                                                span {
                                                    {if is_blocked { t("Unblock user") } else { t("Block user") }}
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            div { class: "border-t border-border/60 my-1" }
                            {
                                let delete_peer_name = peer_name_for_menu.clone();
                                rsx! {
                                    button {
                                        r#type: "button",
                                        class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-icon-danger hover:bg-red-500/10 transition-colors text-left",
                                        onclick: move |_| {
                                            header_menu_open.set(false);
                                            let peer_name = delete_peer_name.clone();
                                            crate::components::confirm_modal::ask_confirm(
                                                t("Delete conversation?"),
                                                tf("Delete your conversation with {user} from this device? You will still have 5 seconds to undo.", &[("user", &peer_name)]),
                                                t("Delete conversation"),
                                                move || {
                                                    schedule_delete_conversation(contract_id);
                                                },
                                            );
                                        },
                                        Ld { icon: LdTrash2, size: 15, class: "text-icon-danger" }
                                        span { {t("Delete")} }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Scrollable message thread
        div {
            id: "dm-message-scroll",
            class: "flex-1 overflow-y-auto px-4 py-4 flex flex-col",
            onclick: move |_| {
                active_msg_menu.set(None);
                open_reaction_picker.set(None);
                header_menu_open.set(false);
            },
            if has_older_parts {
                div { class: "flex justify-center mb-3",
                    button {
                        r#type: "button",
                        class: "px-3 py-1.5 rounded-full text-xs font-medium bg-surface border border-border text-text-muted hover:text-text hover:bg-panel transition-colors disabled:opacity-50",
                        disabled: *loading_older.read(),
                        onclick: move |_| {
                            if *loading_older.peek() {
                                return;
                            }
                            loading_older.set(true);
                            spawn(async move {
                                let _ = dm_contract::load_older_part(contract_id).await;
                                loading_older.set(false);
                            });
                        },
                        {if *loading_older.read() { t("Loading...") } else { t("Load more") }}
                    }
                }
            }
            if visible_messages.is_empty() {
                p { class: "text-sm text-text-muted", {t("No messages yet. Say hello.")} }
            }
            {
                let messages_by_id: std::collections::HashMap<[u8; 32], &_> = all_messages
                    .iter()
                    .map(|m| (m.message.id, m))
                    .collect();
                let plaintext_cache = dm_contract::DM_PLAINTEXT_CACHE.read();
                rsx! {
            for (idx, message) in visible_messages.iter().enumerate() {
                {
                    let msg_id = message.message.id;
                    let is_mine = my_dm_id == Some(message.message.author);
                    let prev_same_sender = idx > 0
                        && (my_dm_id == Some(visible_messages[idx - 1].message.author)) == is_mine;
                    let is_last_in_group = visible_messages
                        .get(idx + 1)
                        .map(|next| (my_dm_id == Some(next.message.author)) != is_mine)
                        .unwrap_or(true);
                    let row_spacing = if idx == 0 {
                        ""
                    } else if prev_same_sender {
                        "mt-1"
                    } else {
                        "mt-3"
                    };
                    let author_label = if is_mine {
                        t("You")
                    } else {
                        peer_name.clone()
                    };
                    let time_label = format_dm_message_time(message.message.created_at);
                    let msg_key = bs58::encode(msg_id).into_string();
                    let dom_id = format!("dm-msg-{msg_key}");
                    let decrypted = plaintext_cache.get(&msg_id).cloned();
                    let decrypt_failed = decrypted.is_none() && dm_contract::is_decrypt_failed(&msg_id);
                    let is_highlighted = *highlighted_msg.read() == Some(msg_id);
                    let menu_open = *active_msg_menu.read() == Some(msg_id);
                    let picker_open =
                        !is_mine && !is_blocked && *open_reaction_picker.read() == Some(msg_id);
                    let msg_reactions = reactions_by_msg
                        .get(&msg_id)
                        .cloned()
                        .unwrap_or_default();
                    let active_emojis: Vec<String> = msg_reactions
                        .iter()
                        .filter(|(_, reactors)| !reactors.is_empty())
                        .map(|(emoji, _)| emoji.clone())
                        .collect();
                    let my_active_ordered: Vec<String> = msg_reactions
                        .iter()
                        .filter(|(_, reactors)| {
                            my_dm_id.is_some_and(|me| reactors.contains(&me))
                        })
                        .map(|(emoji, _)| emoji.clone())
                        .collect();

                    // Resolve quoted reply preview if `reply_to` is present, honoring
                    // local deletion, `cleared_before`, and `blocked_at`.
                    let reply_quote = message.message.reply_to.map(|target_id| {
                        let target_deleted = dm_inbox_contract::is_message_deleted(&target_id);
                        let target_msg = messages_by_id.get(&target_id).copied();
                        let target_visible = target_msg.is_some_and(|m| {
                            dm_inbox_contract::is_message_visible(contract_id, m, my_dm_id)
                        });
                        let (target_author, target_text, clickable) = if target_deleted {
                            (t("Message"), t("Message deleted"), false)
                        } else if !target_visible {
                            (t("Message"), t("Message unavailable"), false)
                        } else {
                            let author = target_msg
                                .map(|m| {
                                    if my_dm_id == Some(m.message.author) {
                                        t("You")
                                    } else {
                                        peer_name.clone()
                                    }
                                })
                                .unwrap_or_else(|| t("Message"));
                            let text = if let Some(txt) = plaintext_cache.get(&target_id) {
                                truncate_preview(txt, 80)
                            } else if dm_contract::is_decrypt_failed(&target_id) {
                                t("Unable to decrypt")
                            } else {
                                t("Decrypting…")
                            };
                            (author, text, true)
                        };
                        (target_id, target_author, target_text, clickable)
                    });

                    let corners_cls = if is_mine {
                        if is_last_in_group {
                            "rounded-2xl rounded-br-none"
                        } else {
                            "rounded-2xl"
                        }
                    } else if is_last_in_group {
                        "rounded-2xl rounded-bl-none"
                    } else {
                        "rounded-2xl"
                    };
                    let base_cls = if is_mine {
                        format!("relative w-fit max-w-[85%] min-w-[76px] border px-3 py-2 dm-bubble-mine {corners_cls}")
                    } else {
                        format!("relative w-fit max-w-[85%] min-w-[76px] border px-3 py-2 dm-bubble-peer {corners_cls}")
                    };
                    let bubble_cls = if is_highlighted {
                        format!("{base_cls} dm-bubble-highlighted transition-colors cursor-pointer")
                    } else if menu_open {
                        format!("{base_cls} dm-bubble-selected transition-colors cursor-pointer")
                    } else {
                        format!("{base_cls} transition-colors cursor-pointer")
                    };
                    let row_align_cls = if is_mine {
                        format!("relative flex justify-end pr-2 {row_spacing}")
                    } else {
                        format!("relative flex justify-start pl-2 {row_spacing}")
                    };

                    let bubble_dom_id = format!("dm-bubble-{msg_key}");
                    let bubble_dom_id_click = bubble_dom_id.clone();
                    let copy_text = decrypted.clone();
                    let reply_author = author_label.clone();
                    let reply_snippet = decrypted
                        .as_deref()
                        .map(|txt| truncate_preview(txt, 72))
                        .unwrap_or_else(|| t("Message"));

                    rsx! {
                        div {
                            key: "{msg_key}",
                            id: "{dom_id}",
                            class: "{row_align_cls}",
                            div {
                                id: "{bubble_dom_id}",
                                class: "{bubble_cls}",
                                onclick: move |evt| {
                                    evt.stop_propagation();
                                    open_reaction_picker.set(None);
                                    let next = if *active_msg_menu.peek() == Some(msg_id) {
                                        None
                                    } else {
                                        let menu_w = if !is_mine && !is_blocked { 212.0 } else { 104.0 };
                                        msg_menu_style.set(crate::util::anchored_popover_style_ex(
                                            &bubble_dom_id_click,
                                            menu_w,
                                            40.0,
                                            false,
                                            is_mine,
                                            50,
                                        ));
                                        Some(msg_id)
                                    };
                                    active_msg_menu.set(next);
                                },
                                // Telegram-style speech bubble tail aligned to the 1px border centerlines
                                // (`border-right`/`border-left` at x=1.5 / x=8.5, `border-bottom` at y=13.5).
                                if is_last_in_group {
                                    if is_mine {
                                        svg {
                                            class: "dm-tail-mine absolute -right-[9px] -bottom-[1px] w-[10px] h-[14px] overflow-visible pointer-events-none",
                                            view_box: "0 0 10 14",
                                            xmlns: "http://www.w3.org/2000/svg",
                                            path {
                                                d: "M 0 0 L 1.5 0 C 1.5 6.5 5 11.5 9 13.5 L 0 13.5 Z",
                                                stroke: "none",
                                            }
                                            path {
                                                d: "M 1.5 0 C 1.5 6.5 5 11.5 9 13.5 L 0 13.5",
                                                fill: "none",
                                                stroke_width: "1",
                                                stroke_linecap: "butt",
                                                stroke_linejoin: "round",
                                            }
                                        }
                                    } else {
                                        svg {
                                            class: "dm-tail-peer absolute -left-[9px] -bottom-[1px] w-[10px] h-[14px] overflow-visible pointer-events-none",
                                            view_box: "0 0 10 14",
                                            xmlns: "http://www.w3.org/2000/svg",
                                            path {
                                                d: "M 10 0 L 8.5 0 C 8.5 6.5 5 11.5 1 13.5 L 10 13.5 Z",
                                                stroke: "none",
                                            }
                                            path {
                                                d: "M 8.5 0 C 8.5 6.5 5 11.5 1 13.5 L 10 13.5",
                                                fill: "none",
                                                stroke_width: "1",
                                                stroke_linecap: "butt",
                                                stroke_linejoin: "round",
                                            }
                                        }
                                    }
                                }
                                if let Some((target_id, q_author, q_text, clickable)) = reply_quote {
                                    if clickable {
                                        button {
                                            r#type: "button",
                                            class: "mb-1.5 w-full text-left border-l-2 border-accent bg-panel/70 hover:bg-panel rounded-r-md px-2.5 py-1 transition-colors",
                                            title: t("Jump to quoted message"),
                                            onclick: move |evt| {
                                                evt.stop_propagation();
                                                active_msg_menu.set(None);
                                                focus_and_highlight(target_id);
                                            },
                                            p { class: "text-[10px] font-semibold text-accent truncate", "{q_author}" }
                                            p { class: "text-xs text-text-muted truncate", "{q_text}" }
                                        }
                                    } else {
                                        div {
                                            class: "mb-1.5 w-full text-left border-l-2 border-border bg-panel/50 rounded-r-md px-2.5 py-1",
                                            onclick: move |evt| evt.stop_propagation(),
                                            p { class: "text-[10px] font-semibold text-text-muted truncate", "{q_author}" }
                                            p { class: "text-xs italic text-text-muted truncate", "{q_text}" }
                                        }
                                    }
                                }
                                div { class: "flex items-start justify-between gap-2",
                                    p { class: "text-sm leading-5 text-text whitespace-pre-wrap break-words min-w-0 flex-1",
                                        if let Some(ref text) = decrypted {
                                            "{text}"
                                        } else if decrypt_failed {
                                            span { class: "italic text-text-muted", {t("Unable to decrypt message")} }
                                        } else {
                                            span { class: "italic text-text-muted", {t("Decrypting…")} }
                                        }
                                    }
                                    span { class: "text-[11px] leading-5 text-text-muted flex-shrink-0 whitespace-nowrap", "{time_label}" }
                                }
                                // Show only reactions that have already been placed (clean emoji pill, no names/count in 1:1 DM).
                                if !active_emojis.is_empty() {
                                    div {
                                        class: "relative mt-1.5 flex items-center gap-1 flex-wrap",
                                        onclick: move |evt| evt.stop_propagation(),
                                        for emoji in active_emojis {
                                            {
                                                let mine = my_active_ordered.iter().any(|e| e == &emoji);
                                                if is_mine {
                                                    rsx! {
                                                        span {
                                                            key: "rx-{msg_key}-{emoji}",
                                                            class: "inline-flex items-center px-1.5 py-0.5 rounded-full border border-border bg-surface text-xs leading-none select-none",
                                                            "{emoji}"
                                                        }
                                                    }
                                                } else {
                                                    let chip_cls = if is_blocked {
                                                        if mine {
                                                            "inline-flex items-center px-1.5 py-0.5 rounded-full border border-accent/40 bg-accent/10 text-xs leading-none opacity-60 cursor-not-allowed"
                                                        } else {
                                                            "inline-flex items-center px-1.5 py-0.5 rounded-full border border-border bg-surface text-xs leading-none opacity-60 cursor-not-allowed"
                                                        }
                                                    } else if mine {
                                                        "inline-flex items-center px-1.5 py-0.5 rounded-full border border-accent/60 bg-accent/15 text-xs leading-none cursor-pointer"
                                                    } else {
                                                        "inline-flex items-center px-1.5 py-0.5 rounded-full border border-border bg-surface text-xs leading-none hover:border-accent/50 cursor-pointer"
                                                    };
                                                    let emoji_for_send = emoji.clone();
                                                    let active_for_send = my_active_ordered.clone();
                                                    rsx! {
                                                        button {
                                                            key: "rx-{msg_key}-{emoji}",
                                                            r#type: "button",
                                                            disabled: is_blocked,
                                                            class: "{chip_cls}",
                                                            onclick: move |evt| {
                                                                evt.stop_propagation();
                                                                if is_blocked {
                                                                    return;
                                                                }
                                                                open_reaction_picker.set(None);
                                                                let value = emoji_for_send.clone();
                                                                let active_list = active_for_send.clone();
                                                                crate::util::safe_spawn_local(async move {
                                                                    send_dm_reaction_with_limit(
                                                                        contract_id,
                                                                        msg_id,
                                                                        value,
                                                                        mine,
                                                                        active_list,
                                                                    )
                                                                    .await;
                                                                });
                                                            },
                                                            "{emoji}"
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            // Floating unified icon-only action bar (overlaps messages below without shifting layout)
                            if menu_open {
                                div {
                                    class: "fixed inset-0 z-40",
                                    onclick: move |evt| {
                                        evt.stop_propagation();
                                        open_reaction_picker.set(None);
                                        active_msg_menu.set(None);
                                    },
                                }
                                div {
                                    style: "{msg_menu_style}",
                                    onclick: move |evt| evt.stop_propagation(),
                                    div { class: "inline-flex items-center gap-0.5 rounded-lg border border-border bg-panel px-1 py-1 shadow-xl",
                                        if !is_mine && !is_blocked {
                                            {
                                                let rx_btn_id = format!("dm-rx-btn-{msg_key}");
                                                let rx_btn_id_click = rx_btn_id.clone();
                                                rsx! {
                                                    for emoji in DM_DEFAULT_REACTIONS {
                                                        {
                                                            let mine = my_active_ordered.iter().any(|e| e == emoji);
                                                            let value = emoji.to_string();
                                                            let active_for_send = my_active_ordered.clone();
                                                            rsx! {
                                                                button {
                                                                    key: "quick-rx-{msg_key}-{emoji}",
                                                                    r#type: "button",
                                                                    class: if mine {
                                                                        "inline-flex items-center justify-center w-7 h-7 rounded-md bg-accent/15 border border-accent/60 text-sm transition-colors cursor-pointer"
                                                                    } else {
                                                                        "inline-flex items-center justify-center w-7 h-7 rounded-md hover:bg-surface text-sm transition-colors cursor-pointer"
                                                                    },
                                                                    title: if mine { tf("Remove {emoji}", &[("emoji", emoji)]) } else { tf("React with {emoji}", &[("emoji", emoji)]) },
                                                                    onclick: move |evt| {
                                                                        evt.stop_propagation();
                                                                        open_reaction_picker.set(None);
                                                                        active_msg_menu.set(None);
                                                                        let value = value.clone();
                                                                        let active_list = active_for_send.clone();
                                                                        crate::util::safe_spawn_local(async move {
                                                                            send_dm_reaction_with_limit(
                                                                                contract_id,
                                                                                msg_id,
                                                                                value,
                                                                                mine,
                                                                                active_list,
                                                                            )
                                                                            .await;
                                                                        });
                                                                    },
                                                                    "{emoji}"
                                                                }
                                                            }
                                                        }
                                                    }
                                                    button {
                                                        id: "{rx_btn_id}",
                                                        r#type: "button",
                                                        class: "inline-flex items-center justify-center w-7 h-7 rounded-md text-text-muted hover:text-text hover:bg-surface transition-colors cursor-pointer",
                                                        title: t("More reactions"),
                                                        aria_label: t("More reactions"),
                                                        onclick: move |evt| {
                                                            evt.stop_propagation();
                                                            let next = if *open_reaction_picker.peek() == Some(msg_id) {
                                                                None
                                                            } else {
                                                                reaction_picker_style.set(
                                                                    crate::util::anchored_popover_style(
                                                                        &rx_btn_id_click,
                                                                        164.0,
                                                                        168.0,
                                                                        true,
                                                                    ),
                                                                );
                                                                Some(msg_id)
                                                            };
                                                            open_reaction_picker.set(next);
                                                        },
                                                        Ld { icon: LdSmilePlus, size: 15 }
                                                    }
                                                    div { class: "w-px h-4 bg-border/70 mx-0.5" }
                                                }
                                            }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "inline-flex items-center justify-center w-7 h-7 rounded-md text-accent hover:bg-surface transition-colors cursor-pointer",
                                            title: t("Reply"),
                                            aria_label: t("Reply"),
                                            onclick: move |_| {
                                                open_reaction_picker.set(None);
                                                active_msg_menu.set(None);
                                                reply_target.set(Some((
                                                    msg_id,
                                                    reply_author.clone(),
                                                    reply_snippet.clone(),
                                                )));
                                            },
                                            Ld { icon: LdReply, size: 15 }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "inline-flex items-center justify-center w-7 h-7 rounded-md text-text-muted hover:text-text hover:bg-surface transition-colors cursor-pointer",
                                            title: t("Copy"),
                                            aria_label: t("Copy"),
                                            onclick: move |_| {
                                                open_reaction_picker.set(None);
                                                active_msg_menu.set(None);
                                                if let Some(ref text) = copy_text {
                                                    crate::util::copy_to_clipboard(text);
                                                    crate::components::app::toasts::show(t("Message copied."));
                                                }
                                            },
                                            Ld { icon: LdCopy, size: 15 }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "inline-flex items-center justify-center w-7 h-7 rounded-md text-icon-danger hover:bg-red-500/10 transition-colors cursor-pointer",
                                            title: t("Delete"),
                                            aria_label: t("Delete"),
                                            onclick: move |_| {
                                                open_reaction_picker.set(None);
                                                active_msg_menu.set(None);
                                                crate::components::confirm_modal::ask_confirm(
                                                    t("Delete message?"),
                                                    t("Delete this private message from this device? You will still have 5 seconds to undo."),
                                                    t("Delete message"),
                                                    move || {
                                                        let matches = reply_target
                                                            .try_peek()
                                                            .ok()
                                                            .and_then(|r| r.as_ref().map(|(id, _, _)| *id == msg_id))
                                                            .unwrap_or(false);
                                                        if matches {
                                                            if let Ok(mut w) = reply_target.try_write() {
                                                                *w = None;
                                                            }
                                                        }
                                                        schedule_delete_message(msg_id);
                                                    },
                                                );
                                            },
                                            Ld { icon: LdTrash2, size: 15 }
                                        }
                                    }
                                }
                                if picker_open {
                                    div {
                                        class: "fixed inset-0 z-[55]",
                                        onclick: move |evt| {
                                            evt.stop_propagation();
                                            open_reaction_picker.set(None);
                                        },
                                    }
                                    div {
                                        style: "{reaction_picker_style}",
                                        EmojiPicker {
                                            on_select: {
                                                let active_for_picker = my_active_ordered.clone();
                                                move |emoji: String| {
                                                    open_reaction_picker.set(None);
                                                    active_msg_menu.set(None);
                                                    let mine = active_for_picker.iter().any(|e| e == &emoji);
                                                    let active_list = active_for_picker.clone();
                                                    crate::util::safe_spawn_local(async move {
                                                        send_dm_reaction_with_limit(
                                                            contract_id,
                                                            msg_id,
                                                            emoji,
                                                            mine,
                                                            active_list,
                                                        )
                                                        .await;
                                                    });
                                                }
                                            },
                                            on_close: move |_| open_reaction_picker.set(None),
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

        if let Some(message) = error.read().as_ref() {
            p { class: "px-4 pb-2 text-xs text-red-400", "{message}" }
        }

        // Composer area (disabled with notice when user is blocked)
        if is_blocked {
            div { class: "px-4 py-3 border-t border-border bg-panel/40 flex items-center justify-between gap-2 flex-shrink-0",
                div { class: "flex items-center gap-2 text-xs text-text-muted min-w-0",
                    Ld { icon: LdBan, size: 15, class: "text-icon-danger flex-shrink-0" }
                    span { class: "truncate", {t("You blocked this user. Unblock to send or receive messages.")} }
                }
                if let Some(mid) = peer_mid_for_unblock {
                    button {
                        r#type: "button",
                        class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs font-medium text-accent flex-shrink-0 transition-colors",
                        onclick: move |_| {
                            dm_inbox_contract::unblock_member(&mid);
                            crate::components::app::toasts::show(t("User unblocked."));
                        },
                        {t("Unblock")}
                    }
                }
            }
        } else {
            div { class: "border-t border-border bg-panel/30 flex-shrink-0",
                // Compact reply preview bar when replying to a specific message
                if let Some((_, ref r_author, ref r_snippet)) = *reply_target.read() {
                    div { class: "px-4 pt-2.5 pb-1 flex items-center justify-between gap-2",
                        div { class: "min-w-0 flex-1 border-l-2 border-accent pl-2.5 py-0.5 bg-surface/60 rounded-r-md",
                            p { class: "text-[11px] font-semibold text-accent inline-flex items-center gap-1",
                                Ld { icon: LdReply, size: 11, class: "text-accent" }
                                span { {tf("Replying to {user}", &[("user", r_author)])} }
                            }
                            p { class: "text-xs text-text-muted truncate", "{r_snippet}" }
                        }
                        button {
                            r#type: "button",
                            class: "p-1 text-text-muted hover:text-text flex-shrink-0",
                            title: t("Cancel reply"),
                            aria_label: t("Cancel reply"),
                            onclick: move |_| reply_target.set(None),
                            Ld { icon: LdX, size: 14 }
                        }
                    }
                }
                div { class: "px-4 py-3 flex items-center gap-2",
                    div { class: "relative flex-1 min-w-0",
                        button {
                            id: "dm-composer-emoji-btn",
                            r#type: "button",
                            tabindex: "-1",
                            class: if *composer_emoji_open.read() {
                                "absolute left-1.5 top-1/2 -translate-y-1/2 inline-flex items-center justify-center w-7 h-7 rounded-md text-accent bg-accent/15 transition-colors cursor-pointer"
                            } else {
                                "absolute left-1.5 top-1/2 -translate-y-1/2 inline-flex items-center justify-center w-7 h-7 rounded-md text-text-muted hover:text-text hover:bg-surface-hover transition-colors cursor-pointer"
                            },
                            title: t("Insert emoji"),
                            aria_label: t("Insert emoji"),
                            onmousedown: move |evt| evt.prevent_default(),
                            onpointerdown: move |evt| evt.prevent_default(),
                            onclick: move |evt| {
                                evt.stop_propagation();
                                let next = !*composer_emoji_open.peek();
                                composer_emoji_open.set(next);
                                crate::util::keep_conversation_pinned_on_keyboard(
                                    "dm-message-scroll",
                                );
                                focus_dm_composer_input();
                            },
                            Ld { icon: LdSmile, size: 16 }
                        }
                        input {
                            id: "dm-composer-input",
                            class: "w-full pl-9 pr-3 py-2 bg-surface border border-border rounded-lg text-sm text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50",
                            placeholder: t("Write a message…"),
                            value: "{draft}",
                            onfocus: move |_| {
                                crate::util::keep_conversation_pinned_on_keyboard(
                                    "dm-message-scroll",
                                );
                            },
                            oninput: move |event| draft.set(event.value()),
                            onkeydown: move |event: KeyboardEvent| {
                                if event.key() == Key::Enter && !event.modifiers().shift() {
                                    event.prevent_default();
                                    composer_emoji_open.set(false);
                                    send_on_enter();
                                }
                            },
                        }
                        if *composer_emoji_open.read() {
                            div {
                                class: "fixed inset-0 z-50",
                                onmousedown: move |evt| evt.prevent_default(),
                                onpointerdown: move |evt| evt.prevent_default(),
                                onclick: move |evt| {
                                    evt.stop_propagation();
                                    composer_emoji_open.set(false);
                                },
                            }
                            div {
                                class: "absolute start-0 bottom-full mb-2 z-[60] w-max max-w-[calc(100vw-1rem)]",
                                EmojiPicker {
                                    close_on_select: false,
                                    on_select: move |emoji: String| {
                                        let mut next = draft.peek().clone();
                                        next.push_str(&emoji);
                                        draft.set(next);
                                        focus_dm_composer_input();
                                    },
                                    on_close: move |_| composer_emoji_open.set(false),
                                }
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "px-4 py-2 bg-accent hover:bg-accent-hover disabled:opacity-60 text-white text-sm font-medium rounded-lg transition-colors flex-shrink-0",
                        disabled: *sending.read() || draft.read().trim().is_empty(),
                        onclick: move |_| {
                            composer_emoji_open.set(false);
                            send_on_click();
                        },
                        {if *sending.read() { t("Sending…") } else { t("Send") }}
                    }
                }
            }
        }
    }
}

/// Lazy draft pane shown before a brand-new 1:1 DM conversation has been
/// created. No Freenet DM contract or recipient inbox invite is published until
/// the user actually sends their first message.
#[component]
fn DraftChatPane(target: DmDraftTarget) -> Element {
    let mut draft = use_signal(String::new);
    let mut sending = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let mut composer_emoji_open = use_signal(|| false);

    let peer_avatar = get_avatar(&target.member_id);
    let peer_name = target.nickname.clone();
    let target_member_id = target.member_id;
    let target_nickname = target.nickname.clone();

    let send_action = move || {
        let text = draft.read().trim().to_string();
        if text.is_empty() || *sending.peek() {
            return;
        }
        sending.set(true);
        error.set(None);
        let nick = target_nickname.clone();
        crate::util::safe_spawn_local(async move {
            match dm_inbox_contract::send_first_dm_to_member(target_member_id, nick, text).await {
                Ok(_) => {
                    crate::util::with_runtime(|| {
                        if let Ok(mut w) = draft.try_write() {
                            *w = String::new();
                        }
                        if let Ok(mut w) = sending.try_write() {
                            *w = false;
                        }
                    });
                }
                Err(message) => {
                    crate::util::with_runtime(|| {
                        if let Ok(mut w) = error.try_write() {
                            *w = Some(message);
                        }
                        if let Ok(mut w) = sending.try_write() {
                            *w = false;
                        }
                    });
                }
            }
        });
    };
    let mut send_on_click = send_action.clone();
    let mut send_on_enter = send_action;

    rsx! {
        // Chat header
        div { class: "flex items-center justify-between gap-2 px-4 py-3 border-b border-border bg-surface flex-shrink-0",
            div { class: "flex items-center gap-2 min-w-0",
                button {
                    r#type: "button",
                    class: "md:hidden inline-flex items-center justify-center px-2.5 py-1 bg-panel hover:bg-surface-hover border border-border text-text text-xs rounded-lg flex-shrink-0",
                    title: t("Back"),
                    aria_label: t("Back"),
                    onclick: move |_| *DM_DRAFT_TARGET.write() = None,
                    Ld { icon: LdArrowLeft, size: 14 }
                }
                img {
                    src: "{peer_avatar}",
                    alt: "",
                    class: "w-7 h-7 rounded-full flex-shrink-0",
                }
                h3 { class: "text-base font-semibold text-text truncate",
                    "{peer_name}"
                }
            }
        }

        // Empty thread area
        div {
            id: "dm-message-scroll",
            class: "flex-1 overflow-y-auto px-4 py-4 flex flex-col",
            p { class: "text-sm text-text-muted", {t("No messages yet. Say hello.")} }
        }

        if let Some(message) = error.read().as_ref() {
            p { class: "px-4 pb-2 text-xs text-red-400", "{message}" }
        }

        // Composer area
        div { class: "border-t border-border bg-panel/30 flex-shrink-0",
            div { class: "px-4 py-3 flex items-center gap-2",
                div { class: "relative flex-1 min-w-0",
                    button {
                        id: "dm-composer-emoji-btn",
                        r#type: "button",
                        tabindex: "-1",
                        class: if *composer_emoji_open.read() {
                            "absolute left-1.5 top-1/2 -translate-y-1/2 inline-flex items-center justify-center w-7 h-7 rounded-md text-accent bg-accent/15 transition-colors cursor-pointer"
                        } else {
                            "absolute left-1.5 top-1/2 -translate-y-1/2 inline-flex items-center justify-center w-7 h-7 rounded-md text-text-muted hover:text-text hover:bg-surface-hover transition-colors cursor-pointer"
                        },
                        title: t("Insert emoji"),
                        aria_label: t("Insert emoji"),
                        onmousedown: move |evt| evt.prevent_default(),
                        onpointerdown: move |evt| evt.prevent_default(),
                        onclick: move |evt| {
                            evt.stop_propagation();
                            let next = !*composer_emoji_open.peek();
                            composer_emoji_open.set(next);
                            focus_dm_composer_input();
                        },
                        Ld { icon: LdSmile, size: 16 }
                    }
                    input {
                        id: "dm-composer-input",
                        class: "w-full pl-9 pr-3 py-2 bg-surface border border-border rounded-lg text-sm text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50",
                        placeholder: t("Write a message…"),
                        value: "{draft}",
                        oninput: move |event| draft.set(event.value()),
                        onkeydown: move |event: KeyboardEvent| {
                            if event.key() == Key::Enter && !event.modifiers().shift() {
                                event.prevent_default();
                                composer_emoji_open.set(false);
                                send_on_enter();
                            }
                        },
                    }
                    if *composer_emoji_open.read() {
                        div {
                            class: "fixed inset-0 z-50",
                            onmousedown: move |evt| evt.prevent_default(),
                            onpointerdown: move |evt| evt.prevent_default(),
                            onclick: move |evt| {
                                evt.stop_propagation();
                                composer_emoji_open.set(false);
                            },
                        }
                        div {
                            class: "absolute start-0 bottom-full mb-2 z-[60] w-max max-w-[calc(100vw-1rem)]",
                            EmojiPicker {
                                close_on_select: false,
                                on_select: move |emoji: String| {
                                    let mut next = draft.peek().clone();
                                    next.push_str(&emoji);
                                    draft.set(next);
                                    focus_dm_composer_input();
                                },
                                on_close: move |_| composer_emoji_open.set(false),
                            }
                        }
                    }
                }
                button {
                    r#type: "button",
                    class: "px-4 py-2 bg-accent hover:bg-accent-hover disabled:opacity-60 text-white text-sm font-medium rounded-lg transition-colors flex-shrink-0",
                    disabled: *sending.read() || draft.read().trim().is_empty(),
                    onclick: move |_| {
                        composer_emoji_open.set(false);
                        send_on_click();
                    },
                    {if *sending.read() { t("Sending…") } else { t("Send") }}
                }
            }
        }
    }
}
