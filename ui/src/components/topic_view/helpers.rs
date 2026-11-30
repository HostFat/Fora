//! Mention and formatting helpers for `TopicView`.

use super::*;

pub(super) fn refresh_topic_reply_mentions(
    mut mention_autocomplete: Signal<Option<MentionAutocomplete>>,
) {
    #[cfg(target_arch = "wasm32")]
    {
        let next = crate::util::mentions::textarea_context(TOPIC_REPLY_INPUT_ID);
        mention_autocomplete.set(next);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = &mut mention_autocomplete;
    }
}

pub(super) fn reactor_names_map(
    board: &crate::board_data::BoardData,
    reactions: &BTreeMap<String, Vec<MemberId>>,
) -> HashMap<MemberId, String> {
    let mut names = HashMap::new();
    for members in reactions.values() {
        for member in members {
            names.entry(*member).or_insert_with(|| {
                board
                    .display_nickname(*member)
                    .unwrap_or_else(|| short_id(*member))
            });
        }
    }
    names
}

pub(super) fn short_id(id: MemberId) -> String {
    id.to_string().chars().take(8).collect()
}

pub(super) fn short_topic(id: MessageId) -> String {
    id.to_string().chars().take(8).collect()
}

pub(super) fn format_time(ms: i64) -> String {
    if ms <= 0 {
        return String::new();
    }
    crate::util::format_utc_as_local_time(ms)
}

pub(super) fn format_full_time(ms: i64) -> String {
    if ms <= 0 {
        return String::new();
    }
    crate::util::format_utc_as_full_datetime(ms)
}
