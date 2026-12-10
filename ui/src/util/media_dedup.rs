//! Local-only SHA-256 media duplicate finder and safe Freenet contract reuse.
//!
//! Scans ONLY data already loaded/known on this device (`BOARDS`, `TOPIC_CACHE`,
//! `IB_BOARDS`, `IB_THREADS`) — never sends any query to an external index.
//!
//! Safety & privacy boundaries:
//! - Duplicate *notices* (links to existing posts/threads) are shown locally to the
//!   user across all known forums and imageboards (marking private-forum matches as
//!   private so they are clearly local-only).
//! - Automatic Freenet *contract reuse* (0-byte re-upload) is ONLY offered when the
//!   target shares the exact same security/moderation boundary:
//!   - Imageboards: same `owner_founding` (so Owner/Safety Mod retirement authority
//!     is preserved) AND media is not retired/failed/blocked.
//!   - Forums: same forum `owner_vk` AND matching `sealed` E2E flag (never cross-links
//!     encrypted private forum files into public forums or other forums).

use crate::components::app::file_contract::{
    extract_file_tokens_with_flags, FileDownloadStatus, FILE_DOWNLOADS,
};
use crate::components::app::imageboard_contract::{
    is_media_hash_locally_blocked, IB_BOARDS, IB_DIRECTORY, IB_PREFS, IB_THREADS,
};
use crate::components::app::media_v2_contract::{MediaV2DownloadStatus, MEDIA_V2_DOWNLOADS};
use crate::components::app::topic_contract::{
    effective_post_content, effective_post_images, effective_topic_content, effective_topic_images,
    read_post_content, TopicPartState, TOPIC_CACHE,
};
use crate::components::app::BOARDS;
use dioxus::prelude::ReadableExt;
use fora_core::board_state::images::ImageRef;
use fora_core::board_state::privacy::PrivacyMode;
use fora_core::crypto::KeySetId;
use fora_file_core::{file_sha256, FileAttachmentRefV1};
use fora_imageboard_core::MediaRefV2;
use fora_topic_core::TopicPostContentV1;
use std::collections::HashSet;

#[derive(Clone, Debug, PartialEq)]
pub struct MediaDuplicateHit {
    /// Human-readable description of where this media was already posted.
    pub label: String,
    /// In-app hash route (e.g. `#/ib/<bid>/thread/<tid>` or `#/forum/<bid>/topic/<tid>`).
    pub hash_route: String,
    /// True if this match comes from a private forum known locally on this device.
    pub is_private: bool,
    /// Reusable `fora-file` attachment (+ optional thumbnail) when posting in the same forum.
    pub reusable_file: Option<(FileAttachmentRefV1, Option<FileAttachmentRefV1>)>,
    /// Reusable `fora-blob` image reference when posting in the same forum (same privacy scope).
    pub reusable_image_ref: Option<ImageRef>,
    /// Reusable `fora-media-v2` reference when posting on an imageboard with the same `owner_founding`.
    pub reusable_media_v2: Option<MediaRefV2>,
}

impl MediaDuplicateHit {
    pub fn is_reusable(&self) -> bool {
        self.reusable_file.is_some()
            || self.reusable_image_ref.is_some()
            || self.reusable_media_v2.is_some()
    }
}

/// Compute SHA-256 of raw or processed media bytes (matches `FileAttachmentRefV1.sha256`,
/// `ImageRef.sha256`, and `MediaRefV2.sha256`).
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    file_sha256(bytes)
}

fn truncate_snippet(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    let count = trimmed.chars().count();
    if count <= max_chars {
        trimmed.to_string()
    } else {
        let mut out: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// Determine whether a `MediaRefV2` from `source_owner_founding` can safely be reused
/// on a board owned by `target_ib_owner`.
pub fn can_reuse_media_v2(
    source_owner_founding: Option<[u8; 32]>,
    target_ib_owner: Option<[u8; 32]>,
    _media: &MediaRefV2,
    download_status: Option<&MediaV2DownloadStatus>,
    locally_blocked: bool,
) -> bool {
    if locally_blocked {
        return false;
    }
    if matches!(
        download_status,
        Some(MediaV2DownloadStatus::Retired | MediaV2DownloadStatus::Failed { .. })
    ) {
        return false;
    }
    match (source_owner_founding, target_ib_owner) {
        (Some(src), Some(dst)) => src == dst,
        _ => false,
    }
}

/// Determine whether a `FileAttachmentRefV1` from `source_forum` can safely be reused
/// in `target_forum` (requires exact same forum owner AND matching `sealed` privacy flag).
pub fn can_reuse_forum_file(
    source_owner: KeySetId,
    target_forum: Option<(KeySetId, bool)>,
    att: &FileAttachmentRefV1,
    download_status: Option<&FileDownloadStatus>,
) -> bool {
    if matches!(download_status, Some(FileDownloadStatus::Failed(_))) {
        return false;
    }
    matches!(
        target_forum,
        Some((dst_owner, dst_private)) if dst_owner == source_owner && att.sealed == dst_private
    )
}

/// Determine whether an `ImageRef` (`fora-blob`) from `source_forum` can safely be reused
/// in `target_forum`. Only allows reuse on the same public forum (or same unsealed scope),
/// avoiding section-key mismatches on restricted private sections.
pub fn can_reuse_forum_image(
    source_owner: KeySetId,
    target_forum: Option<(KeySetId, bool)>,
    img: &ImageRef,
) -> bool {
    matches!(
        target_forum,
        Some((dst_owner, dst_private)) if dst_owner == source_owner && !dst_private && !img.sealed
    )
}

/// Scan all locally known Forums (`BOARDS` + `TOPIC_CACHE`) and Imageboards
/// (`IB_BOARDS` + `IB_THREADS`) for media matching `sha256`.
///
/// - Pass `target_forum = Some((owner, is_private))` when composing inside a Forum.
/// - Pass `target_ib_owner = Some(owner_founding)` when composing inside an Imageboard.
pub fn find_media_duplicates(
    sha256: [u8; 32],
    target_forum: Option<(KeySetId, bool)>,
    target_ib_owner: Option<[u8; 32]>,
) -> Vec<MediaDuplicateHit> {
    let mut hits: Vec<MediaDuplicateHit> = Vec::new();
    let mut seen_routes: HashSet<String> = HashSet::new();

    // 1. Scan all visited Imageboards (`IB_BOARDS` OPs + `IB_THREADS` replies)
    {
        let ib_boards = IB_BOARDS.peek();
        let ib_threads = IB_THREADS.peek();
        let ib_prefs = IB_PREFS.peek();
        let ib_dir = IB_DIRECTORY.peek();
        let media_dl = MEDIA_V2_DOWNLOADS.peek();
        let locally_blocked = is_media_hash_locally_blocked(&sha256);

        for (board_inst, board) in ib_boards.iter() {
            let bid_b58 = bs58::encode(board_inst).into_string();
            let board_blocked = board.presidio.blocked_media_hashes.contains(&sha256);
            let owner_founding = ib_prefs
                .known_boards
                .get(&bid_b58)
                .map(|r| r.owner_founding)
                .or_else(|| ib_dir.entries.get(board_inst).map(|e| e.owner_founding));
            let display_title = ib_prefs
                .aliases
                .get(&bid_b58)
                .filter(|a| !a.trim().is_empty())
                .cloned()
                .unwrap_or_else(|| board.config.title.clone());
            let board_label = format!("/{}/ · {}", board.config.slug, display_title);

            for (tid, summary) in &board.threads {
                let tid_b58 = bs58::encode(tid).into_string();
                let route = format!("#/ib/{bid_b58}/thread/{tid_b58}");
                if seen_routes.contains(&route) {
                    continue;
                }
                let mut matched_media: Option<MediaRefV2> = None;
                if let Some(ref m) = summary.op.media {
                    if m.sha256 == sha256 {
                        matched_media = Some(m.clone());
                    }
                }
                if matched_media.is_none() {
                    for reply in &summary.last_replies {
                        if let Some(ref m) = reply.media {
                            if m.sha256 == sha256 {
                                matched_media = Some(m.clone());
                                break;
                            }
                        }
                    }
                }
                if matched_media.is_none() {
                    // Check loaded full thread replies as well
                    if let Some(t_state) = ib_threads
                        .values()
                        .find(|ts| ts.op.as_ref().is_some_and(|op| op.thread_id == *tid))
                    {
                        if let Some(ref op) = t_state.op {
                            if let Some(ref m) = op.media {
                                if m.sha256 == sha256 {
                                    matched_media = Some(m.clone());
                                }
                            }
                        }
                        if matched_media.is_none() {
                            for reply in t_state.replies.values() {
                                if let Some(ref m) = reply.media {
                                    if m.sha256 == sha256 {
                                        matched_media = Some(m.clone());
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(media) = matched_media {
                    let dl_status = media_dl.get(&media.instance);
                    let reusable = if !board_blocked
                        && can_reuse_media_v2(
                            owner_founding,
                            target_ib_owner,
                            &media,
                            dl_status,
                            locally_blocked,
                        ) {
                        Some(media)
                    } else {
                        None
                    };
                    let thread_subj = if !summary.op.subject.trim().is_empty() {
                        format!(" — {}", truncate_snippet(&summary.op.subject, 42))
                    } else if !summary.op.body.trim().is_empty() {
                        format!(" — {}", truncate_snippet(&summary.op.body, 42))
                    } else {
                        String::new()
                    };
                    seen_routes.insert(route.clone());
                    hits.push(MediaDuplicateHit {
                        label: format!("{board_label}{thread_subj}"),
                        hash_route: route,
                        is_private: false,
                        reusable_file: None,
                        reusable_image_ref: None,
                        reusable_media_v2: reusable,
                    });
                }
            }
        }
    }

    // 2. Scan all known Forums (`BOARDS` + loaded `TOPIC_CACHE` topics/posts)
    {
        let boards = BOARDS.peek();
        let topic_cache = TOPIC_CACHE.peek();
        let file_dl = FILE_DOWNLOADS.peek();

        for conv in topic_cache.values() {
            let owner = conv.params.board_owner;
            let Some(board) = boards.map.get(&owner) else {
                continue;
            };
            let board_id_b58 = bs58::encode(owner.to_bytes()).into_string();
            let topic_id_b58 = bs58::encode(conv.params.topic_id).into_string();
            let route = format!("#/forum/{board_id_b58}/topic/{topic_id_b58}");
            if seen_routes.contains(&route) {
                continue;
            }
            let is_private =
                board.board_state.configuration.configuration.privacy_mode == PrivacyMode::Private;
            let board_name = board.display_name();

            let mut topic_title = String::new();
            let mut matched_file: Option<(FileAttachmentRefV1, Option<FileAttachmentRefV1>)> = None;
            let mut matched_img: Option<ImageRef> = None;

            if let TopicPartState::Head(ref st) = conv.state {
                if let Some((title_sealed, body_sealed)) = effective_topic_content(board, st) {
                    if let Some(TopicPostContentV1::Text(t)) = read_post_content(board, &title_sealed)
                    {
                        topic_title = t;
                    }
                    if let Some(TopicPostContentV1::Text(body)) =
                        read_post_content(board, &body_sealed)
                    {
                        let (_, files) = extract_file_tokens_with_flags(&body);
                        if let Some(f) = files.into_iter().find(|p| p.att.sha256 == sha256) {
                            matched_file = Some((f.att, f.thumb));
                        }
                    }
                }
                if matched_file.is_none() {
                    for img in effective_topic_images(board, st) {
                        if img.sha256 == sha256 {
                            matched_img = Some(img);
                            break;
                        }
                    }
                }
            }

            if matched_file.is_none() && matched_img.is_none() {
                for (&pid, _) in conv.state.posts() {
                    if conv.state.is_deleted(pid) {
                        continue;
                    }
                    if let Some(body_sealed) = effective_post_content(board, &conv.state, pid) {
                        if let Some(TopicPostContentV1::Text(body)) =
                            read_post_content(board, &body_sealed)
                        {
                            let (_, files) = extract_file_tokens_with_flags(&body);
                            if let Some(f) = files.into_iter().find(|p| p.att.sha256 == sha256) {
                                matched_file = Some((f.att, f.thumb));
                                break;
                            }
                        }
                    }
                    for img in effective_post_images(board, &conv.state, pid) {
                        if img.sha256 == sha256 {
                            matched_img = Some(img);
                            break;
                        }
                    }
                    if matched_img.is_some() {
                        break;
                    }
                }
            }

            if matched_file.is_some() || matched_img.is_some() {
                let reusable_file = matched_file.and_then(|(att, thumb)| {
                    let dl = file_dl.get(&att.instance);
                    if can_reuse_forum_file(owner, target_forum, &att, dl) {
                        Some((att, thumb))
                    } else {
                        None
                    }
                });
                let reusable_image_ref = matched_img.and_then(|img| {
                    if can_reuse_forum_image(owner, target_forum, &img) {
                        Some(img)
                    } else {
                        None
                    }
                });
                let suffix = if !topic_title.trim().is_empty() {
                    format!(" — {}", truncate_snippet(&topic_title, 42))
                } else {
                    String::new()
                };
                seen_routes.insert(route.clone());
                hits.push(MediaDuplicateHit {
                    label: format!("{board_name}{suffix}"),
                    hash_route: route,
                    is_private,
                    reusable_file,
                    reusable_image_ref,
                    reusable_media_v2: None,
                });
            }
        }
    }

    // Prioritize reusable hits (same board/forum) first, then cap to 5 entries.
    hits.sort_by_key(|h| if h.is_reusable() { 0u8 } else { 1u8 });
    hits.truncate(5);
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_media_ref() -> MediaRefV2 {
        MediaRefV2 {
            instance: [1u8; 32],
            sha256: [2u8; 32],
            filename: "clip.mp4".to_string(),
            mime: "video/mp4".to_string(),
            width: 640,
            height: 360,
            total_bytes: 1234,
            sealed: false,
            nsfw: false,
            thumb_webp: None,
        }
    }

    #[test]
    fn imageboard_reuse_requires_same_owner_and_healthy_media() {
        let m = dummy_media_ref();
        let owner_a = [0xAA; 32];
        let owner_b = [0xBB; 32];

        assert!(can_reuse_media_v2(Some(owner_a), Some(owner_a), &m, None, false));
        assert!(!can_reuse_media_v2(Some(owner_a), Some(owner_b), &m, None, false));
        assert!(!can_reuse_media_v2(
            Some(owner_a),
            Some(owner_a),
            &m,
            Some(&MediaV2DownloadStatus::Retired),
            false
        ));
        assert!(!can_reuse_media_v2(
            Some(owner_a),
            Some(owner_a),
            &m,
            Some(&MediaV2DownloadStatus::Failed {
                message: "missing".to_string(),
                not_found: true,
            }),
            false
        ));
        assert!(!can_reuse_media_v2(Some(owner_a), Some(owner_a), &m, None, true));
    }

    #[test]
    fn forum_file_reuse_never_crosses_privacy_or_forum_boundaries() {
        let owner_a = KeySetId::from_bytes([0x11; 32]);
        let owner_b = KeySetId::from_bytes([0x22; 32]);
        let pub_att = FileAttachmentRefV1 {
            instance: [3u8; 32],
            sha256: [4u8; 32],
            filename: "demo.mp4".to_string(),
            mime: "application/octet-stream".to_string(),
            total_bytes: 500,
            sealed: false,
        };
        let priv_att = FileAttachmentRefV1 {
            sealed: true,
            ..pub_att.clone()
        };

        assert!(can_reuse_forum_file(owner_a, Some((owner_a, false)), &pub_att, None));
        assert!(!can_reuse_forum_file(owner_a, Some((owner_b, false)), &pub_att, None));
        assert!(!can_reuse_forum_file(owner_a, Some((owner_a, false)), &priv_att, None));
        assert!(can_reuse_forum_file(owner_a, Some((owner_a, true)), &priv_att, None));
        assert!(!can_reuse_forum_file(
            owner_a,
            Some((owner_a, false)),
            &pub_att,
            Some(&FileDownloadStatus::Failed("err".to_string()))
        ));
    }
}
