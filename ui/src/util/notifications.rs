//! Notification mode filtering and helpers for per-board notifications.

use crate::board_data::{BoardData, NotificationMode};
use fora_core::board_state::member::MemberId;
use fora_core::board_state::topics::AuthorizedTopicEntryV1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NoticeKind {
    Reply,
    Mention,
    Section,
}

/// Whether a per-board mode lets this notice reach the OS notification layer.
pub fn mode_allows(mode: NotificationMode, kind: NoticeKind) -> bool {
    match mode {
        NotificationMode::All => true,
        NotificationMode::MentionsAndReplies => kind != NoticeKind::Section,
        NotificationMode::Muted => false,
    }
}

/// The nickname other members see, unsealed when the board is private.
pub fn self_nickname(board: &BoardData, self_id: MemberId) -> String {
    board.display_nickname(self_id).unwrap_or_default()
}

/// Whether a topic entry should appear in unread notifications under the
/// board's `notification_mode`.
/// - `Muted`: never.
/// - `All`: any visible topic with activity newer than `topic_last_read`.
/// - `MentionsAndReplies`: topics where the user is the author, has replied in
///   any loaded part, or is mentioned in the title/preview or any loaded reply.
pub fn topic_matches_notification_mode(board: &BoardData, entry: &AuthorizedTopicEntryV1) -> bool {
    match board.notification_mode {
        NotificationMode::Muted => false,
        NotificationMode::All => true,
        NotificationMode::MentionsAndReplies => {
            if board.spectator {
                return false;
            }
            let self_id = MemberId::from(&board.self_sk.verifying_key());
            if entry.entry.author == self_id {
                return true;
            }
            let self_nick = self_nickname(board, self_id);
            if let Some(title) =
                crate::components::app::topic_contract::read_text(board, &entry.entry.title)
            {
                if crate::util::mentions::mentions_member(&title, self_id, &self_nick) {
                    return true;
                }
            }
            if let Some(preview) =
                crate::components::app::topic_contract::read_text(board, &entry.entry.preview)
            {
                if crate::util::mentions::mentions_member(&preview, self_id, &self_nick) {
                    return true;
                }
            }
            crate::components::app::topic_contract::topic_involves_or_mentions_member(
                board,
                entry.entry.topic_id,
                self_id,
                &self_nick,
            )
        }
    }
}

/// Count unread visible topics in `board` respecting `board.notification_mode`.
pub fn count_unread_topics(board: &BoardData) -> usize {
    if board.notification_mode == NotificationMode::Muted {
        return 0;
    }
    board
        .board_state
        .topics
        .entries
        .iter()
        .filter(|entry| {
            !board.board_state.topics.is_hidden(&entry.entry.topic_id)
                && board
                    .board_state
                    .topics
                    .merged_into(&entry.entry.topic_id)
                    .is_none()
        })
        .filter(|entry| {
            let last_at = board
                .board_state
                .topics
                .activity_for(&entry.entry.topic_id)
                .map(|activity| activity.activity.last_activity)
                .unwrap_or(entry.entry.created_at);
            last_at > board.topic_last_read(&entry.entry.topic_id)
                && topic_matches_notification_mode(board, entry)
        })
        .count()
}

/// Count unread visible topics in `board` incorporating live section pages and
/// activity feeds WITHOUT cloning `BoardData` or merging member/profile/moderation shards.
pub fn count_unread_topics_live(board: &BoardData) -> usize {
    if board.notification_mode == NotificationMode::Muted {
        return 0;
    }
    let merged_owned = if board.board_state.mode
        == fora_core::board_state::BoardModeV1::SectionedTopicIndex
    {
        Some(crate::components::app::section_contract::merged_index(
            board.owner_vk,
            &board.board_state.topics,
        ))
    } else {
        None
    };
    let index = merged_owned.as_ref().unwrap_or(&board.board_state.topics);
    let live_activity =
        crate::components::app::activity_contract::latest_activity_map_for(board.owner_vk);
    index
        .entries
        .iter()
        .filter(|entry| {
            !index.is_hidden(&entry.entry.topic_id)
                && index.merged_into(&entry.entry.topic_id).is_none()
        })
        .filter(|entry| {
            let tid = &entry.entry.topic_id;
            let base_at = index
                .activity_for(tid)
                .map(|activity| activity.activity.last_activity)
                .unwrap_or(entry.entry.created_at);
            let last_at = live_activity
                .get(tid)
                .copied()
                .map_or(base_at, |live| live.max(base_at));
            last_at > board.topic_last_read(tid) && topic_matches_notification_mode(board, entry)
        })
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_notification_modes_keep_sections_out_of_mentions_only() {
        assert!(mode_allows(NotificationMode::All, NoticeKind::Section));
        assert!(!mode_allows(
            NotificationMode::MentionsAndReplies,
            NoticeKind::Section
        ));
        assert!(mode_allows(
            NotificationMode::MentionsAndReplies,
            NoticeKind::Mention
        ));
        assert!(!mode_allows(NotificationMode::Muted, NoticeKind::Reply));
    }
}
