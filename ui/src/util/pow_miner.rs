//! Non-blocking chunked BLAKE3 Proof-of-Work miner for WASM browsers.
//!
//! Runs chunks of `GRIND_CHUNK` hashes and yields back to the browser event
//! loop (`setTimeout(..., 0)`) between chunks so the UI stays 100% responsive
//! inside Freenet's sandbox CSP without needing `new Worker(Blob)`.

use ed25519_dalek::VerifyingKey;
use plaza_core::board_state::identity_proof::{
    grind_identity_pow_chunk, grind_post_pow_chunk, IdentityPowV1, MAX_IDENTITY_POW_BITS,
    MAX_POST_POW_BITS,
};
use plaza_core::board_state::member::MemberId;
use std::cell::Cell;
use std::rc::Rc;

/// Hashes evaluated per UI yield slice (matches Viso's proven Freenet chunk size).
pub const GRIND_CHUNK: u64 = 20_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowPreset {
    pub bits: u8,
    pub label: &'static str,
    pub estimate: &'static str,
}

pub const IDENTITY_POW_PRESETS: &[PowPreset] = &[
    PowPreset { bits: 0, label: "Off (0 bits)", estimate: "Instant" },
    PowPreset { bits: 14, label: "Light (14 bits)", estimate: "~0.05s" },
    PowPreset { bits: 16, label: "Low (16 bits)", estimate: "~0.1–0.2s" },
    PowPreset { bits: 18, label: "Medium (18 bits)", estimate: "~0.5–1s" },
    PowPreset { bits: 20, label: "Strong (20 bits)", estimate: "~1–3s" },
    PowPreset { bits: 22, label: "High (22 bits)", estimate: "~5–15s" },
    PowPreset { bits: 24, label: "Very High (24 bits)", estimate: "~20–60s" },
];

pub const POST_POW_PRESETS: &[PowPreset] = &[
    PowPreset { bits: 0, label: "Off (0 bits)", estimate: "Instant" },
    PowPreset { bits: 14, label: "Light (14 bits)", estimate: "~0.05s" },
    PowPreset { bits: 16, label: "Low (16 bits)", estimate: "~0.1–0.2s" },
    PowPreset { bits: 18, label: "Medium (18 bits)", estimate: "~0.5–1s" },
    PowPreset { bits: 20, label: "Strong (20 bits)", estimate: "~1–3s" },
    PowPreset { bits: 22, label: "High (22 bits)", estimate: "~5–15s" },
];

pub fn format_pow_label(bits: u8) -> String {
    if bits == 0 {
        return "Off (0 bits)".to_string();
    }
    if let Some(p) = IDENTITY_POW_PRESETS.iter().find(|p| p.bits == bits) {
        return format!("{} ({})", p.label, p.estimate);
    }
    format!("{bits} bits")
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PowProgress {
    pub hashes_done: u64,
    pub target_bits: u8,
}

impl PowProgress {
    /// Expected number of hashes (`2^target_bits`).
    pub fn expected_hashes(&self) -> u64 {
        if self.target_bits == 0 {
            1
        } else {
            1u64.checked_shl(self.target_bits as u32).unwrap_or(u64::MAX)
        }
    }

    /// Rough progress percentage (capped at 99% until found, because PoW is probabilistic).
    pub fn approx_percent(&self) -> u8 {
        let exp = self.expected_hashes() as f64;
        if exp <= 1.0 {
            return 99;
        }
        // Exponential CDF: 1 - e^(-hashes / 2^bits), gives smooth realistic progress bar.
        let p = (1.0 - (-(self.hashes_done as f64) / exp).exp()) * 100.0;
        (p.round() as u8).min(99)
    }
}

async fn yield_to_browser() {
    #[cfg(target_arch = "wasm32")]
    {
        let promise = js_sys::Promise::new(&mut |resolve, _reject| {
            if let Some(win) = web_sys::window() {
                let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, 0);
            } else {
                let _ = resolve.call0(&wasm_bindgen::JsValue::NULL);
            }
        });
        let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
    }
}

/// Asynchronously mine an upgradable global Identity PoW for `member_vk`.
pub async fn mine_identity_pow<F>(
    member_vk: VerifyingKey,
    min_bits: u8,
    cancel: Rc<Cell<bool>>,
    mut on_progress: F,
) -> Result<(IdentityPowV1, u8), String>
where
    F: FnMut(PowProgress),
{
    let target = min_bits.min(MAX_IDENTITY_POW_BITS);
    if target == 0 {
        return Ok((IdentityPowV1 { nonce: 0 }, 0));
    }
    let mut start: u64 = rand::random::<u64>() & 0x00ff_ffff_ffff_ffff;
    let mut done: u64 = 0;

    loop {
        if cancel.get() {
            return Err("PoW mining cancelled.".to_string());
        }
        if let Some((nonce, bits)) = grind_identity_pow_chunk(&member_vk, target, start, GRIND_CHUNK)
        {
            return Ok((IdentityPowV1 { nonce }, bits));
        }
        start = start.wrapping_add(GRIND_CHUNK);
        done = done.saturating_add(GRIND_CHUNK);
        on_progress(PowProgress {
            hashes_done: done,
            target_bits: target,
        });
        yield_to_browser().await;
    }
}

/// Asynchronously mine a posting PoW nonce for a topic header or reply.
pub async fn mine_post_pow<F>(
    board_owner: VerifyingKey,
    topic_id: [u8; 32],
    author: MemberId,
    created_at: i64,
    post_nonce: [u8; 16],
    min_bits: u8,
    cancel: Rc<Cell<bool>>,
    mut on_progress: F,
) -> Result<(u64, u8), String>
where
    F: FnMut(PowProgress),
{
    let target = min_bits.min(MAX_POST_POW_BITS);
    if target == 0 {
        return Ok((0, 0));
    }
    let mut start: u64 = rand::random::<u64>() & 0x00ff_ffff_ffff_ffff;
    let mut done: u64 = 0;

    loop {
        if cancel.get() {
            return Err("Posting PoW cancelled.".to_string());
        }
        if let Some((nonce, bits)) = grind_post_pow_chunk(
            &board_owner,
            &topic_id,
            &author,
            created_at,
            &post_nonce,
            target,
            start,
            GRIND_CHUNK,
        ) {
            return Ok((nonce, bits));
        }
        start = start.wrapping_add(GRIND_CHUNK);
        done = done.saturating_add(GRIND_CHUNK);
        on_progress(PowProgress {
            hashes_done: done,
            target_bits: target,
        });
        yield_to_browser().await;
    }
}
