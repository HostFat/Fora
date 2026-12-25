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
            if entry.entry.author == self_id
                || board.has_participated_in_topic(&entry.entry.topic_id)
            {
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

/// Combined unread topic & message counters for a board or across boards.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnreadCounts {
    pub topics: usize,
    pub messages: usize,
}

impl UnreadCounts {
    pub fn add_assign(&mut self, other: UnreadCounts) {
        self.topics = self.topics.saturating_add(other.topics);
        self.messages = self.messages.saturating_add(other.messages);
    }
}

/// Compute unread message count for a single topic using only index metadata
/// (`last_activity` & `reply_count`) plus local read watermarks (`topic_read` &
/// `topic_read_replies`) — zero extra network fetches or subscriptions.
pub fn unread_messages_for_topic(
    last_read: i64,
    last_read_replies: Option<u32>,
    last_at: i64,
    reply_count: u32,
) -> usize {
    if last_at <= last_read {
        return 0;
    }
    if last_read == 0 {
        return 1usize.saturating_add(reply_count as usize);
    }
    match last_read_replies {
        Some(prev) => reply_count.saturating_sub(prev).max(1) as usize,
        None => 1,
    }
}

/// Format a clear summary string such as `"5 unread message(s) in 2 topic(s)"`.
pub fn format_unread_summary(counts: UnreadCounts) -> String {
    crate::i18n::tf(
        "{messages} unread message(s) in {topics} topic(s)",
        &[
            ("messages", &counts.messages.to_string()),
            ("topics", &counts.topics.to_string()),
        ],
    )
}

/// Count unread visible topics & messages in `board` respecting `board.notification_mode`.
pub fn count_unread(board: &BoardData) -> UnreadCounts {
    if board.notification_mode == NotificationMode::Muted {
        return UnreadCounts::default();
    }
    let mut counts = UnreadCounts::default();
    for entry in &board.board_state.topics.entries {
        let tid = &entry.entry.topic_id;
        if board.board_state.topics.is_hidden(tid)
            || board.board_state.topics.merged_into(tid).is_some()
        {
            continue;
        }
        let activity = board.board_state.topics.activity_for(tid);
        let last_at = activity
            .map(|a| a.activity.last_activity)
            .unwrap_or(entry.entry.created_at);
        let reply_count = activity.map(|a| a.activity.reply_count).unwrap_or(0);
        let msgs = unread_messages_for_topic(
            board.topic_last_read(tid),
            board.topic_last_read_replies(tid),
            last_at,
            reply_count,
        );
        if msgs > 0 && topic_matches_notification_mode(board, entry) {
            counts.topics += 1;
            counts.messages = counts.messages.saturating_add(msgs);
        }
    }
    counts
}

/// Count unread visible topics in `board` respecting `board.notification_mode`.
pub fn count_unread_topics(board: &BoardData) -> usize {
    count_unread(board).topics
}

/// Count unread visible topics & messages in `board` incorporating live section pages and
/// activity feeds WITHOUT cloning `BoardData` or merging member/profile/moderation shards.
pub fn count_unread_live(board: &BoardData) -> UnreadCounts {
    if board.notification_mode == NotificationMode::Muted {
        return UnreadCounts::default();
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
        crate::components::app::activity_contract::latest_activity_summary_map_for(board.owner_vk);
    let mut counts = UnreadCounts::default();
    for entry in &index.entries {
        let tid = &entry.entry.topic_id;
        if index.is_hidden(tid) || index.merged_into(tid).is_some() {
            continue;
        }
        let base_activity = index.activity_for(tid);
        let base_at = base_activity
            .map(|a| a.activity.last_activity)
            .unwrap_or(entry.entry.created_at);
        let base_replies = base_activity.map(|a| a.activity.reply_count).unwrap_or(0);
        let (last_at, reply_count) = match live_activity.get(tid).copied() {
            Some((live_at, live_replies)) => (live_at.max(base_at), live_replies.max(base_replies)),
            None => (base_at, base_replies),
        };
        let msgs = unread_messages_for_topic(
            board.topic_last_read(tid),
            board.topic_last_read_replies(tid),
            last_at,
            reply_count,
        );
        if msgs > 0 && topic_matches_notification_mode(board, entry) {
            counts.topics += 1;
            counts.messages = counts.messages.saturating_add(msgs);
        }
    }
    counts
}

/// Count unread visible topics in `board` incorporating live section pages and
/// activity feeds WITHOUT cloning `BoardData` or merging member/profile/moderation shards.
pub fn count_unread_topics_live(board: &BoardData) -> usize {
    count_unread_live(board).topics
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

    #[test]
    fn unread_messages_for_topic_handles_new_delta_and_legacy_read_states() {
        // Read up-to-date => 0
        assert_eq!(unread_messages_for_topic(100, Some(5), 100, 5), 0);
        assert_eq!(unread_messages_for_topic(200, Some(5), 100, 5), 0);
        // Never opened => OP (1) + all replies
        assert_eq!(unread_messages_for_topic(0, None, 100, 0), 1);
        assert_eq!(unread_messages_for_topic(0, None, 100, 4), 5);
        // Opened previously with reply watermark => exact delta (>= 1)
        assert_eq!(unread_messages_for_topic(100, Some(2), 200, 5), 3);
        assert_eq!(unread_messages_for_topic(100, Some(5), 200, 5), 1);
        // Legacy read (timestamp recorded before reply watermark existed) => conservative 1
        assert_eq!(unread_messages_for_topic(100, None, 200, 8), 1);
    }

    #[test]
    fn persisted_participated_topics_match_mentions_and_replies_with_cold_cache() {
        use fora_core::board_state::privacy::SealedBytes;
        use fora_core::board_state::topics::{AuthorizedTopicEntryV1, TopicEntryV1};
        use fora_core::crypto::ForaSigningKey;
        use std::collections::{BTreeMap, HashMap};

        let owner_sk = ForaSigningKey::from_bytes(&[1u8; 32]);
        let other_sk = ForaSigningKey::from_bytes(&[2u8; 32]);
        let mut boards = crate::board_data::Boards {
            map: HashMap::new(),
            current_board_key: None,
            profiles: Vec::new(),
            forgotten_profiles: BTreeMap::new(),
            forgotten_hd_profiles: BTreeMap::new(),
            archived_hd_profile_names: BTreeMap::new(),
            removed: Vec::new(),
            removed_at: HashMap::new(),
            joined_at: HashMap::new(),
            board_order: Vec::new(),
            archived: Vec::new(),
            client_features: crate::board_data::ClientFeatures::default(),
            migrated_boards: Vec::new(),
            blocked_image_hashes: Vec::new(),
            auto_renew_images: false,
            last_auto_renew_at: 0,
            owned_images: Vec::new(),
        };
        let owner_vk = boards.create_new_board_with_name(
            owner_sk,
            "Test".to_string(),
            "Alice".to_string(),
            false,
        );
        let board = boards.map.get_mut(&owner_vk).expect("board");
        board.set_notification_mode(NotificationMode::MentionsAndReplies, 500);

        let tid = fora_core::board_state::message::MessageId::from_bytes([99u8; 32]);
        let entry = AuthorizedTopicEntryV1::new(
            TopicEntryV1 {
                topic_id: tid,
                part: 0,
                protocol_version: 1,
                author: other_sk.member_id(),
                title: SealedBytes::public(b"Other user's thread".to_vec()),
                preview: SealedBytes::public(b"No mention here".to_vec()),
                header_hash: [0u8; 32],
                created_at: 1_000,
                generation: 1,
                section: None,
                section_chain: Vec::new(),
            },
            &other_sk,
        );

        // Before participation (and without TOPIC_CACHE loaded), another user's topic does not match.
        assert!(!topic_matches_notification_mode(board, &entry));

        // After persisting participation, it matches even with cold TOPIC_CACHE.
        assert!(board.mark_topic_participated(tid));
        assert!(topic_matches_notification_mode(board, &entry));

        // Marking all read advances `topic_last_read` floor for older topics too.
        assert!(board.mark_all_read_at(2_000));
        assert_eq!(board.topic_last_read(&tid), 2_000);
        assert_eq!(unread_messages_for_topic(board.topic_last_read(&tid), None, 1_500, 3), 0);
        assert_eq!(unread_messages_for_topic(board.topic_last_read(&tid), None, 2_500, 4), 1);
    }
}
