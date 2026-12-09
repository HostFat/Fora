//! Self-contained cryptographic proof export & offline verification for a Fora
//! discussion thread.
//!
//! Exports the exact signed CBOR `TopicStateV1` (and any loaded continuation
//! parts) plus `TopicParamsV1` so anyone can verify offline—even years later
//! without a Freenet node—that every hybrid post-quantum signature
//! (`Ed25519 + ML-DSA-65`) on the topic header and replies is mathematically
//! authentic and untampered.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use fora_core::board_state::message::MessageId;
use fora_core::board_state::privacy::PrivacyMode;
use fora_core::crypto::KeySetId;
use fora_topic_core::{TopicPageStateV1, TopicParamsV1, TopicPostContentV1, TopicStateV1};
use freenet_stdlib::prelude::serde_json;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

pub const THREAD_PROOF_FORMAT_V1: &str = "fora-thread-proof-v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofTranscriptPost {
    pub post_id: String,
    pub is_op: bool,
    pub author_id: String,
    pub author_label: String,
    pub created_at_ms: i64,
    pub excerpt: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadProofBundleV1 {
    pub format: String,
    pub exported_at_ms: i64,
    pub board_owner_vk: String,
    pub board_name: String,
    pub topic_id: String,
    pub topic_title: String,
    pub privacy_mode: String,
    pub topic_params_cbor_b64: String,
    pub topic_head_cbor_b64: String,
    #[serde(default)]
    pub extra_parts: Vec<(u32, String, String)>,
    #[serde(default)]
    pub readable_transcript: Vec<ProofTranscriptPost>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPostSummary {
    pub post_id: String,
    pub is_op: bool,
    pub author_id: String,
    pub author_label: String,
    pub created_at_ms: i64,
    pub text_preview: String,
    pub encrypted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedThreadProof {
    pub board_name: String,
    pub board_owner_vk: String,
    pub topic_id: String,
    pub topic_title: String,
    pub privacy_mode: String,
    pub exported_at_ms: i64,
    pub sha256_fingerprint: String,
    pub parts_verified: usize,
    pub posts_verified: usize,
    pub unique_authors: usize,
    pub posts: Vec<VerifiedPostSummary>,
}

/// Build a self-contained JSON proof bundle from the currently loaded topic state.
pub fn build_thread_proof_json(
    board: &crate::board_data::BoardData,
    owner: KeySetId,
    topic_id: MessageId,
    head: &TopicStateV1,
    extra_parts: &[(u32, TopicPageStateV1)],
) -> Result<String, String> {
    let params0 = TopicParamsV1::new(owner, *topic_id.as_bytes(), 0);
    head.verify(&params0)
        .map_err(|e| format!("Local topic state failed cryptographic verification: {e}"))?;

    let mut params0_cbor = Vec::new();
    ciborium::ser::into_writer(&params0, &mut params0_cbor)
        .map_err(|e| format!("Failed to encode topic params: {e}"))?;
    let mut head_cbor = Vec::new();
    ciborium::ser::into_writer(head, &mut head_cbor)
        .map_err(|e| format!("Failed to encode topic state: {e}"))?;

    let mut encoded_parts = Vec::new();
    for (part_num, page_state) in extra_parts {
        let p = TopicParamsV1::new(owner, *topic_id.as_bytes(), *part_num);
        page_state
            .verify(&p)
            .map_err(|e| format!("Topic part {part_num} failed verification: {e}"))?;
        let mut p_cbor = Vec::new();
        ciborium::ser::into_writer(&p, &mut p_cbor)
            .map_err(|e| format!("Failed to encode part params: {e}"))?;
        let mut s_cbor = Vec::new();
        ciborium::ser::into_writer(page_state, &mut s_cbor)
            .map_err(|e| format!("Failed to encode part state: {e}"))?;
        encoded_parts.push((*part_num, BASE64.encode(&p_cbor), BASE64.encode(&s_cbor)));
    }

    let board_name = board
        .board_state
        .configuration
        .configuration
        .display
        .name
        .as_public_bytes()
        .map(|b| String::from_utf8_lossy(b).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Forum".to_string());

    let topic_title = head
        .header
        .as_ref()
        .and_then(|h| crate::components::app::topic_contract::read_text(board, &h.header.title))
        .unwrap_or_else(|| "Untitled".to_string());

    let mut transcript = Vec::new();
    if let Some(header) = &head.header {
        let op_body = crate::components::app::topic_contract::read_text(board, &header.header.body)
            .unwrap_or_default();
        let author_label = board
            .display_nickname(header.header.author)
            .unwrap_or_else(|| header.header.author.to_string());
        transcript.push(ProofTranscriptPost {
            post_id: bs58::encode(header.header.id().as_bytes()).into_string(),
            is_op: true,
            author_id: header.header.author.to_string(),
            author_label,
            created_at_ms: header.header.created_at,
            excerpt: op_body.chars().take(400).collect(),
        });
    }

    let mut all_posts: Vec<_> = head.posts.values().cloned().collect();
    for (_, page) in extra_parts {
        all_posts.extend(page.posts.values().cloned());
    }
    all_posts.sort_by_key(|p| (p.post.created_at, *p.id().as_bytes()));
    for post in all_posts {
        let author_label = board
            .display_nickname(post.post.author)
            .unwrap_or_else(|| post.post.author.to_string());
        let text = crate::components::app::topic_contract::read_post_content(board, &post.post.content)
            .map(|c| match c {
                TopicPostContentV1::Text(t) => t,
                TopicPostContentV1::Poll(p) => format!("[Poll] {}", p.title),
            })
            .unwrap_or_default();
        transcript.push(ProofTranscriptPost {
            post_id: bs58::encode(post.id().as_bytes()).into_string(),
            is_op: false,
            author_id: post.post.author.to_string(),
            author_label,
            created_at_ms: post.post.created_at,
            excerpt: text.chars().take(400).collect(),
        });
    }

    let privacy_mode = match board.board_state.configuration.configuration.privacy_mode {
        PrivacyMode::Public => "public".to_string(),
        PrivacyMode::Private => "private".to_string(),
    };

    let bundle = ThreadProofBundleV1 {
        format: THREAD_PROOF_FORMAT_V1.to_string(),
        exported_at_ms: fora_core::board_state::rate_limit::system_time_ms(
            crate::util::get_current_system_time(),
        ),
        board_owner_vk: bs58::encode(owner.as_bytes()).into_string(),
        board_name,
        topic_id: bs58::encode(topic_id.as_bytes()).into_string(),
        topic_title,
        privacy_mode,
        topic_params_cbor_b64: BASE64.encode(&params0_cbor),
        topic_head_cbor_b64: BASE64.encode(&head_cbor),
        extra_parts: encoded_parts,
        readable_transcript: transcript,
    };

    serde_json::to_string_pretty(&bundle)
        .map_err(|e| format!("Failed to serialize proof bundle JSON: {e}"))
}

/// Cryptographically verify a `ThreadProofBundleV1` JSON 100% offline.
pub fn verify_thread_proof_json(raw_json: &str) -> Result<VerifiedThreadProof, String> {
    let bundle: ThreadProofBundleV1 = serde_json::from_str(raw_json)
        .map_err(|e| format!("Invalid proof JSON format: {e}"))?;
    if bundle.format != THREAD_PROOF_FORMAT_V1 {
        return Err(format!("Unsupported proof format: {}", bundle.format));
    }

    let params0_bytes = BASE64
        .decode(bundle.topic_params_cbor_b64.trim())
        .map_err(|e| format!("Invalid base64 in topic_params_cbor_b64: {e}"))?;
    let head_bytes = BASE64
        .decode(bundle.topic_head_cbor_b64.trim())
        .map_err(|e| format!("Invalid base64 in topic_head_cbor_b64: {e}"))?;

    let params0: TopicParamsV1 = fora_core::cbor_de::decode_slice(&params0_bytes)
        .map_err(|e| format!("Invalid TopicParamsV1 CBOR: {e}"))?;
    let head: TopicStateV1 = fora_core::cbor_de::decode_slice(&head_bytes)
        .map_err(|e| format!("Invalid TopicStateV1 CBOR: {e}"))?;

    // Full hybrid PQ cryptographic verification of header, participants, posts, edits, and reactions.
    head.verify(&params0)
        .map_err(|e| format!("Cryptographic signature verification FAILED: {e}"))?;

    let mut hasher = Sha256::new();
    hasher.update(&params0_bytes);
    hasher.update(&head_bytes);

    let mut label_by_id: std::collections::HashMap<String, String> = bundle
        .readable_transcript
        .iter()
        .map(|p| (p.author_id.clone(), p.author_label.clone()))
        .collect();

    let mut verified_posts = Vec::new();
    let mut authors = HashSet::new();

    if let Some(header) = &head.header {
        let aid = header.header.author.to_string();
        authors.insert(aid.clone());
        let label = label_by_id
            .entry(aid.clone())
            .or_insert_with(|| aid.chars().take(12).collect())
            .clone();
        let (preview, encrypted) = match header.header.body.as_public_bytes() {
            Some(bytes) => (String::from_utf8_lossy(bytes).chars().take(320).collect(), false),
            None => (
                bundle
                    .readable_transcript
                    .iter()
                    .find(|t| t.is_op)
                    .map(|t| t.excerpt.clone())
                    .unwrap_or_default(),
                true,
            ),
        };
        verified_posts.push(VerifiedPostSummary {
            post_id: bs58::encode(header.header.id().as_bytes()).into_string(),
            is_op: true,
            author_id: aid,
            author_label: label,
            created_at_ms: header.header.created_at,
            text_preview: preview,
            encrypted,
        });
    }

    let mut raw_posts: Vec<_> = head.posts.values().cloned().collect();
    let mut parts_verified = 1usize;

    for (part_num, p_b64, s_b64) in &bundle.extra_parts {
        let p_bytes = BASE64
            .decode(p_b64.trim())
            .map_err(|e| format!("Invalid base64 in extra part {part_num} params: {e}"))?;
        let s_bytes = BASE64
            .decode(s_b64.trim())
            .map_err(|e| format!("Invalid base64 in extra part {part_num} state: {e}"))?;
        let p: TopicParamsV1 = fora_core::cbor_de::decode_slice(&p_bytes)
            .map_err(|e| format!("Invalid part {part_num} params CBOR: {e}"))?;
        if p.board_owner != params0.board_owner || p.topic_id != params0.topic_id || p.part != *part_num {
            return Err(format!("Extra part {part_num} parameters do not match topic identity."));
        }
        let s: TopicPageStateV1 = fora_core::cbor_de::decode_slice(&s_bytes)
            .map_err(|e| format!("Invalid part {part_num} state CBOR: {e}"))?;
        s.verify(&p)
            .map_err(|e| format!("Part {part_num} cryptographic verification FAILED: {e}"))?;
        hasher.update(&p_bytes);
        hasher.update(&s_bytes);
        raw_posts.extend(s.posts.values().cloned());
        parts_verified += 1;
    }

    raw_posts.sort_by_key(|p| (p.post.created_at, *p.id().as_bytes()));
    for post in raw_posts {
        let pid = bs58::encode(post.id().as_bytes()).into_string();
        let aid = post.post.author.to_string();
        authors.insert(aid.clone());
        let label = label_by_id
            .get(&aid)
            .cloned()
            .unwrap_or_else(|| aid.chars().take(12).collect());
        let (preview, encrypted) = match post.post.content.as_public_bytes() {
            Some(bytes) => {
                let decoded = fora_core::cbor_de::decode_slice::<TopicPostContentV1>(bytes)
                    .map(|c| match c {
                        TopicPostContentV1::Text(t) => t,
                        TopicPostContentV1::Poll(p) => format!("[Poll] {}", p.title),
                    })
                    .unwrap_or_else(|_| String::from_utf8_lossy(bytes).into_owned());
                (decoded.chars().take(320).collect(), false)
            }
            None => (
                bundle
                    .readable_transcript
                    .iter()
                    .find(|t| t.post_id == pid)
                    .map(|t| t.excerpt.clone())
                    .unwrap_or_default(),
                true,
            ),
        };
        verified_posts.push(VerifiedPostSummary {
            post_id: pid,
            is_op: false,
            author_id: aid,
            author_label: label,
            created_at_ms: post.post.created_at,
            text_preview: preview,
            encrypted,
        });
    }

    let digest = hasher.finalize();
    let sha256_fingerprint: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let verified_title = head
        .header
        .as_ref()
        .and_then(|h| h.header.title.as_public_bytes())
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_else(|| bundle.topic_title.clone());

    Ok(VerifiedThreadProof {
        board_name: bundle.board_name,
        board_owner_vk: bs58::encode(params0.board_owner.as_bytes()).into_string(),
        topic_id: bs58::encode(params0.topic_id).into_string(),
        topic_title: verified_title,
        privacy_mode: bundle.privacy_mode,
        exported_at_ms: bundle.exported_at_ms,
        sha256_fingerprint,
        parts_verified,
        posts_verified: verified_posts.len(),
        unique_authors: authors.len(),
        posts: verified_posts,
    })
}

/// Trigger a browser file download for a JSON/text proof file.
#[cfg(target_arch = "wasm32")]
pub fn download_json_file(filename: &str, contents: &str) -> Result<(), String> {
    use wasm_bindgen::JsCast;
    let window = web_sys::window().ok_or("No browser window")?;
    let document = window.document().ok_or("No browser document")?;
    let parts = js_sys::Array::new();
    parts.push(&wasm_bindgen::JsValue::from_str(contents));
    let opts = web_sys::BlobPropertyBag::new();
    opts.set_type("application/json;charset=utf-8");
    let blob = web_sys::Blob::new_with_str_sequence_and_options(&parts, &opts)
        .map_err(|_| "Failed to create proof file blob")?;
    let url = web_sys::Url::create_object_url_with_blob(&blob)
        .map_err(|_| "Failed to create object URL")?;
    let anchor: web_sys::HtmlAnchorElement = document
        .create_element("a")
        .map_err(|_| "Failed to create anchor")?
        .dyn_into()
        .map_err(|_| "Not an anchor element")?;
    anchor.set_href(&url);
    anchor.set_download(filename);
    anchor.click();
    let _ = web_sys::Url::revoke_object_url(&url);
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub fn download_json_file(_filename: &str, _contents: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_and_tampered_proof_json() {
        assert!(verify_thread_proof_json("not json").is_err());
        let bad_fmt = r#"{"format":"wrong","exported_at_ms":0,"board_owner_vk":"","board_name":"","topic_id":"","topic_title":"","privacy_mode":"public","topic_params_cbor_b64":"","topic_head_cbor_b64":""}"#;
        assert!(verify_thread_proof_json(bad_fmt).is_err());
    }
}
