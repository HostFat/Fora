//! Permissionless Public Board Directory ("Explore") view.
//!
//! Displays two independent buckets from the global `fora-directory-contract`:
//! - `Active Now` (top 50 boards by latest activity)
//! - `Top (30d)` (top 50 boards by unique daily contributors in the last 30 days)
//!
//! Plus client-side search, tag filtering, a "New" boards filter (`first_listed_at`),
//! and the user's global opt-out toggle for background directory activity pings.

use fora_core::sort::CompactSort;
use crate::components::app::{
    directory_contract::{
        self, DIRECTORY_LAST_FETCH_MS, DIRECTORY_LOADING, DIRECTORY_STATE, DIRECTORY_SYNCED,
    },
    freenet_api::freenet_synchronizer::SynchronizerStatus,
    hide_directory_board, parse_board_id_for_blacklist,
    pow_signal_contract::{
        ensure_recent_pow_signal_shards_loaded, evaluate_signal, median_deboost_for_target,
        read_pow_signal_snapshot, submit_pow_signal_vote, PowSignalEngine, POW_SIGNAL_MINING,
    },
    set_directory_filter_prefs, remove_starred_forum, toggle_starred_forum, unhide_directory_board,
    BOARDS, CREATE_BOARD_MODAL, DIRECTORY_FILTER_PREFS, DIRECTORY_HIDDEN_BOARDS,
    DirectoryFilterPrefsV1, EXPLORE_INFO_MODAL, STARRED_FORUMS, SYNC_STATUS, WEB_API,
};
use crate::components::board_list::{
    board_badge_style, board_initials, short_board_id, BoardMonogram,
};
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use crate::util::format_dm_message_time;
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdChevronDown, LdChevronUp, LdClock, LdEyeOff, LdFlag, LdFlame, LdInfo, LdLink, LdPlus,
    LdSearch, LdSettings, LdShieldCheck, LdSparkles, LdStar, LdTriangleAlert, LdUsers, LdX,
};
use fora_core::crypto::KeySetId;
use fora_directory_core::{
    combined_weight, DirectoryBoardEntryV1, DirectoryParametersV1, LISTING_POW_BITS,
    MAX_ACTIVE_BUCKET, MAX_TOP_BUCKET, MS_PER_DAY, PING_POW_BITS,
};
use fora_pow_signal_core::{
    PowSignalDirection, PowSignalEvaluation, PowSignalScope, PowSignalStatus,
};
use std::collections::{BTreeSet, HashMap};
use web_sys::window;

#[derive(Clone, Copy, PartialEq, Eq)]
enum MobileBucketTab {
    ActiveNow,
    Top30d,
}

#[derive(Clone, PartialEq)]
struct EvaluatedEntry {
    entry: DirectoryBoardEntryV1,
    listing_pow_bits: u32,
    listing_gk_usd: Option<u32>,
    listing_gk_fp: Option<[u8; 8]>,
    score_7d: usize,
    score_30d: usize,
    active_days_30d: usize,
    last_activity_at: i64,
    weighted_score_7d: u64,
    weighted_score_30d: u64,
    listing_weight: u64,
    pow_eval: PowSignalEvaluation,
}

fn passes_quality_threshold(
    pow_bits: u32,
    gk_usd: Option<u32>,
    min_pow: u32,
    baseline_pow: u32,
    min_usd: u32,
    require_gk: bool,
) -> bool {
    if require_gk {
        let min_gk = min_usd.max(1);
        pow_bits >= min_pow && gk_usd.is_some_and(|u| u >= min_gk)
    } else if min_usd > 0 {
        if min_pow > baseline_pow {
            pow_bits >= min_pow || gk_usd.is_some_and(|u| u >= min_usd)
        } else {
            gk_usd.is_some_and(|u| u >= min_usd)
        }
    } else {
        pow_bits >= min_pow
    }
}

fn evaluate_entry(
    entry: &DirectoryBoardEntryV1,
    params: &DirectoryParametersV1,
    prefs: &DirectoryFilterPrefsV1,
    ref_day: u32,
    now: i64,
) -> Option<EvaluatedEntry> {
    let listing_pow_bits = entry.listing.pow_bits(params);
    let listing_gk = entry.listing.verified_ghostkey(params);
    let listing_gk_usd = listing_gk.as_ref().map(|g| g.amount_usd);
    let listing_gk_fp = listing_gk.map(|g| g.fingerprint);

    if !passes_quality_threshold(
        listing_pow_bits,
        listing_gk_usd,
        prefs.min_listing_pow_bits as u32,
        LISTING_POW_BITS,
        prefs.min_listing_ghostkey_usd,
        prefs.listing_require_ghostkey,
    ) {
        return None;
    }

    let min_day_30d = ref_day.saturating_sub(29);
    let min_day_7d = ref_day.saturating_sub(6);
    let mut score_7d = 0usize;
    let mut score_30d = 0usize;
    let mut weighted_score_7d = 0u64;
    let mut weighted_score_30d = 0u64;
    let mut days_30d = BTreeSet::new();
    let mut last_activity_at = entry
        .listing
        .updated_at
        .max(entry.listing.first_listed_at);

    for ping in &entry.recent_pings {
        let p_pow = ping.pow_bits(params);
        let p_gk_usd = ping.verified_ghostkey(params).map(|g| g.amount_usd);
        if !passes_quality_threshold(
            p_pow,
            p_gk_usd,
            prefs.min_ping_pow_bits as u32,
            PING_POW_BITS,
            prefs.min_ping_ghostkey_usd,
            prefs.ping_require_ghostkey,
        ) {
            continue;
        }
        last_activity_at = last_activity_at.max(ping.timestamp_ms);
        if ping.day >= min_day_30d && ping.day <= ref_day {
            score_30d += 1;
            days_30d.insert(ping.day);
            let w = combined_weight(p_pow, p_gk_usd);
            weighted_score_30d = weighted_score_30d.saturating_add(w);
            if ping.day >= min_day_7d {
                score_7d += 1;
                weighted_score_7d = weighted_score_7d.saturating_add(w);
            }
        }
    }

    if prefs.min_matching_pings_30d > 0 && score_30d < prefs.min_matching_pings_30d as usize {
        return None;
    }

    if prefs.hide_inactive_30d && now.saturating_sub(last_activity_at) > 30 * MS_PER_DAY {
        return None;
    }

    let listing_weight = combined_weight(listing_pow_bits, listing_gk_usd);
    Some(EvaluatedEntry {
        entry: entry.clone(),
        listing_pow_bits,
        listing_gk_usd,
        listing_gk_fp,
        score_7d,
        score_30d,
        active_days_30d: days_30d.len(),
        last_activity_at,
        weighted_score_7d,
        weighted_score_30d,
        listing_weight,
        pow_eval: PowSignalEvaluation {
            status: PowSignalStatus::Normal,
            deboost_units: 0,
            defend_units: 0,
            threshold_units: fora_pow_signal_core::BASE_CONTEST_FLOOR_UNITS,
            deboost_ballots: 0,
            defend_ballots: 0,
        },
    })
}

fn apply_ghostkey_cap(
    items: Vec<EvaluatedEntry>,
    max_per_gk: u32,
    limit: usize,
) -> Vec<EvaluatedEntry> {
    if max_per_gk == 0 {
        return items.into_iter().take(limit).collect();
    }
    let mut counts: HashMap<[u8; 8], u32> = HashMap::new();
    let mut out = Vec::with_capacity(items.len().min(limit));
    for item in items {
        if out.len() >= limit {
            break;
        }
        if let Some(fp) = item.listing_gk_fp {
            let c = counts.entry(fp).or_insert(0);
            if *c >= max_per_gk {
                continue;
            }
            *c += 1;
        }
        out.push(item);
    }
    out
}

fn rank_active_now(
    entries: &[EvaluatedEntry],
    prefs: &DirectoryFilterPrefsV1,
) -> Vec<EvaluatedEntry> {
    let mut ranked = entries.to_vec();
    if prefs.weighted_ranking {
        ranked.compact_sort_by(|a, b| {
            let a_multi = a.active_days_30d >= 2;
            let b_multi = b.active_days_30d >= 2;
            let a_w = a.weighted_score_7d.saturating_add(a.listing_weight);
            let b_w = b.weighted_score_7d.saturating_add(b.listing_weight);
            b_multi
                .cmp(&a_multi)
                .then_with(|| b_w.cmp(&a_w))
                .then_with(|| b.last_activity_at.cmp(&a.last_activity_at))
                .then_with(|| a.entry.listing.board_owner.cmp(&b.entry.listing.board_owner))
        });
    } else {
        ranked.compact_sort_by(|a, b| {
            b.last_activity_at
                .cmp(&a.last_activity_at)
                .then_with(|| b.score_7d.cmp(&a.score_7d))
                .then_with(|| a.entry.listing.board_owner.cmp(&b.entry.listing.board_owner))
        });
    }
    apply_ghostkey_cap(ranked, prefs.max_per_ghostkey, MAX_ACTIVE_BUCKET)
}

fn rank_top_30d(
    entries: &[EvaluatedEntry],
    prefs: &DirectoryFilterPrefsV1,
) -> Vec<EvaluatedEntry> {
    let mut ranked = entries.to_vec();
    if prefs.weighted_ranking {
        ranked.compact_sort_by(|a, b| {
            let a_w = a.weighted_score_30d.saturating_add(a.listing_weight);
            let b_w = b.weighted_score_30d.saturating_add(b.listing_weight);
            b_w.cmp(&a_w)
                .then_with(|| b.score_30d.cmp(&a.score_30d))
                .then_with(|| b.last_activity_at.cmp(&a.last_activity_at))
                .then_with(|| a.entry.listing.board_owner.cmp(&b.entry.listing.board_owner))
        });
    } else {
        ranked.compact_sort_by(|a, b| {
            b.score_30d
                .cmp(&a.score_30d)
                .then_with(|| b.active_days_30d.cmp(&a.active_days_30d))
                .then_with(|| b.score_7d.cmp(&a.score_7d))
                .then_with(|| b.last_activity_at.cmp(&a.last_activity_at))
                .then_with(|| a.entry.listing.board_owner.cmp(&b.entry.listing.board_owner))
        });
    }
    apply_ghostkey_cap(ranked, prefs.max_per_ghostkey, MAX_TOP_BUCKET)
}

fn rank_newest(
    entries: &[EvaluatedEntry],
    prefs: &DirectoryFilterPrefsV1,
) -> Vec<EvaluatedEntry> {
    let mut ranked = entries.to_vec();
    ranked.compact_sort_by(|a, b| {
        b.entry
            .listing
            .first_listed_at
            .cmp(&a.entry.listing.first_listed_at)
            .then_with(|| b.last_activity_at.cmp(&a.last_activity_at))
            .then_with(|| a.entry.listing.board_owner.cmp(&b.entry.listing.board_owner))
    });
    apply_ghostkey_cap(ranked, prefs.max_per_ghostkey, 200)
}

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

fn format_short_date(ts_ms: i64) -> String {
    crate::util::format_dm_list_time(ts_ms)
}

fn format_short_board_id(id: &str) -> String {
    let chars: Vec<char> = id.chars().collect();
    if chars.len() <= 16 {
        id.to_string()
    } else {
        let prefix: String = chars[..8].iter().collect();
        let suffix: String = chars[chars.len() - 6..].iter().collect();
        format!("{prefix}…{suffix}")
    }
}

fn open_public_board(owner_bytes: [u8; 32]) {
    let b58 = bs58::encode(owner_bytes).into_string();
    let owner_key = KeySetId::from_bytes(owner_bytes);
    let already_joined = BOARDS
        .peek()
        .map
        .get(&owner_key)
        .is_some_and(|b| !b.spectator);
    let target = if already_joined {
        format!("/forum/{b58}")
    } else {
        format!("/view/{b58}")
    };
    if let Some(win) = window() {
        let _ = win.location().set_hash(&target);
    }
}

fn matches_filters(entry: &DirectoryBoardEntryV1, query: &str, selected_tag: &str) -> bool {
    if !selected_tag.is_empty() && !entry.listing.tag.eq_ignore_ascii_case(selected_tag) {
        return false;
    }
    if query.is_empty() {
        return true;
    }
    let q = query.to_lowercase();
    entry.listing.name.to_lowercase().contains(&q)
        || entry.listing.description.to_lowercase().contains(&q)
        || entry.listing.tag.to_lowercase().contains(&q)
}

fn forum_pow_signal_tooltip(eval: &PowSignalEvaluation) -> String {
    match eval.status {
        PowSignalStatus::Contested => tf(
            "Contested (72h review window) · Deboost {d} / Threshold {t} · Defend {f} (2× weight)",
            &[
                ("d", &eval.deboost_units.to_string()),
                ("t", &eval.threshold_units.to_string()),
                ("f", &eval.defend_units.to_string()),
            ],
        ),
        PowSignalStatus::Deboosted => tf(
            "Deboosted by community PoW · Deboost {d} / Threshold {t} · Defend {f} (2× weight)",
            &[
                ("d", &eval.deboost_units.to_string()),
                ("t", &eval.threshold_units.to_string()),
                ("f", &eval.defend_units.to_string()),
            ],
        ),
        PowSignalStatus::Normal => tf(
            "Community PoW Signal · Deboost {d} / Threshold {t} · Defend {f}",
            &[
                ("d", &eval.deboost_units.to_string()),
                ("t", &eval.threshold_units.to_string()),
                ("f", &eval.defend_units.to_string()),
            ],
        ),
    }
}

#[component]
fn ForumPowSignalActions(
    target_id: [u8; 32],
    eval: PowSignalEvaluation,
    #[props(default = false)] always_show_defend: bool,
) -> Element {
    let mining = *POW_SIGNAL_MINING.read();
    let any_mining = mining.is_some();
    let mining_deboost = mining
        == Some((
            PowSignalScope::ForumsDirectory,
            target_id,
            PowSignalDirection::Deboost,
        ));
    let mining_defend = mining
        == Some((
            PowSignalScope::ForumsDirectory,
            target_id,
            PowSignalDirection::Defend,
        ));
    let show_defend = always_show_defend
        || eval.deboost_units > 0
        || eval.status != PowSignalStatus::Normal;

    rsx! {
        div { class: "inline-flex items-center gap-1 flex-shrink-0",
            button {
                r#type: "button",
                disabled: any_mining,
                class: "h-6 inline-flex items-center gap-1 px-1.5 rounded-md bg-surface hover:bg-amber-500/15 border border-border hover:border-amber-500/40 text-[10px] text-text-muted hover:text-amber-500 disabled:opacity-50 transition-colors cursor-pointer",
                title: t("Contest directory prominence with Proof-of-Work"),
                aria_label: t("Contest"),
                onclick: move |evt| {
                    evt.stop_propagation();
                    let engine = DIRECTORY_FILTER_PREFS.peek().pow_signal_engine;
                    spawn(async move {
                        match submit_pow_signal_vote(
                            PowSignalScope::ForumsDirectory,
                            engine,
                            target_id,
                            PowSignalDirection::Deboost,
                            None,
                        )
                        .await
                        {
                            Ok(bits) => crate::components::app::toasts::show(tf(
                                "Contest signal published ({bits}b PoW).",
                                &[("bits", &bits.to_string())],
                            )),
                            Err(e) => crate::components::app::toasts::show_error(e),
                        }
                    });
                },
                if mining_deboost {
                    span { class: "h-2.5 w-2.5 animate-spin rounded-full border border-current border-t-transparent" }
                    span { {t("Mining…")} }
                } else {
                    Ld { icon: LdFlag, size: 10 }
                    span { {t("Contest")} }
                    if eval.deboost_units > 0 {
                        span { class: "font-mono opacity-80", "{eval.deboost_units}" }
                    }
                }
            }
            if show_defend {
                button {
                    r#type: "button",
                    disabled: any_mining,
                    class: "h-6 inline-flex items-center gap-1 px-1.5 rounded-md bg-surface hover:bg-emerald-500/15 border border-border hover:border-emerald-500/40 text-[10px] text-text-muted hover:text-emerald-500 disabled:opacity-50 transition-colors cursor-pointer",
                    title: t("Defend directory prominence with Proof-of-Work (2× weight)"),
                    aria_label: t("Defend"),
                    onclick: move |evt| {
                        evt.stop_propagation();
                        let engine = DIRECTORY_FILTER_PREFS.peek().pow_signal_engine;
                        spawn(async move {
                            match submit_pow_signal_vote(
                                PowSignalScope::ForumsDirectory,
                                engine,
                                target_id,
                                PowSignalDirection::Defend,
                                None,
                            )
                            .await
                            {
                                Ok(bits) => crate::components::app::toasts::show(tf(
                                    "Defense signal published ({bits}b PoW).",
                                    &[("bits", &bits.to_string())],
                                )),
                                Err(e) => crate::components::app::toasts::show_error(e),
                            }
                        });
                    },
                    if mining_defend {
                        span { class: "h-2.5 w-2.5 animate-spin rounded-full border border-current border-t-transparent" }
                        span { {t("Mining…")} }
                    } else {
                        Ld { icon: LdShieldCheck, size: 10 }
                        span { {t("Defend")} }
                        if eval.defend_units > 0 {
                            span { class: "font-mono opacity-80", "{eval.defend_units}" }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn DirectoryBoardCard(
    item: EvaluatedEntry,
    now: i64,
    weighted_ranking: bool,
) -> Element {
    let entry = &item.entry;
    let owner_bytes = entry.listing.board_owner;
    let owner_key = KeySetId::from_bytes(owner_bytes);
    use_effect(move || {
        crate::components::app::fork_contract::ensure_fork_loaded(owner_key);
    });
    let fork_origin_label = crate::components::app::fork_contract::fork_state_for(&owner_key)
        .and_then(|fs| fs.genesis)
        .map(|g| {
            let sid: String = bs58::encode(&g.genesis.origin_board_id)
                .into_string()
                .chars()
                .take(8)
                .collect();
            (g.genesis.origin_board_name, sid)
        });
    let board_id_b58 = bs58::encode(owner_bytes).into_string();
    let short_id = short_board_id(&board_id_b58);
    let initials = board_initials(&entry.listing.name);
    let badge_style = board_badge_style(&owner_key);
    let already_joined = BOARDS
        .read()
        .map
        .get(&owner_key)
        .is_some_and(|b| !b.spectator);
    let score_7d = item.score_7d;
    let score_30d = item.score_30d;
    let last_act = item.last_activity_at;
    let is_new = now.saturating_sub(entry.listing.first_listed_at) <= 7 * MS_PER_DAY;
    let last_act_label = format_dm_message_time(last_act);
    let listed_label = format_short_date(entry.listing.first_listed_at);
    let weighted_total = item.weighted_score_30d.saturating_add(item.listing_weight);

    rsx! {
        div { class: "rounded-xl border border-border bg-panel hover:border-accent/50 transition-colors p-4 flex flex-col gap-2.5",
            div { class: "flex items-start justify-between gap-2.5",
                div { class: "flex items-start gap-2.5 min-w-0 flex-1",
                    div { class: "mt-0.5 flex-shrink-0",
                        BoardMonogram { initials, badge_style, compact: false }
                    }
                    div { class: "min-w-0 flex-1",
                        button {
                            r#type: "button",
                            class: "block w-full text-left text-base sm:text-lg font-bold leading-snug text-text hover:text-accent hover:underline transition-colors",
                            title: "{entry.listing.name}",
                            aria_label: tf("Open forum {name}", &[("name", &entry.listing.name)]),
                            onclick: move |_| open_public_board(owner_bytes),
                            span { class: "line-clamp-2 break-words",
                                "{entry.listing.name}"
                            }
                        }
                        div { class: "flex items-center gap-1.5 flex-wrap mt-1",
                            span {
                                class: "font-mono text-[11px] text-text-muted",
                                title: "{board_id_b58}",
                                "{short_id}"
                            }
                            if !entry.listing.tag.is_empty() {
                                span { class: "px-2 py-0.5 rounded-full bg-surface border border-border text-[11px] text-text-muted font-medium",
                                    "#{entry.listing.tag}"
                                }
                            }
                            span {
                                class: "px-1.5 py-0.5 rounded-full bg-surface border border-border text-[10px] text-text-muted font-medium",
                                title: t("Verified listing Proof-of-Work"),
                                "⚡ {item.listing_pow_bits}b"
                            }
                            if let Some(usd) = item.listing_gk_usd {
                                span {
                                    class: "px-1.5 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-[10px] font-semibold",
                                    title: t("Verified GhostKey attestation"),
                                    "🛡 ${usd}"
                                }
                            }
                            if let Some((ref orig_name, ref orig_sid)) = fork_origin_label {
                                span {
                                    class: "px-2 py-0.5 rounded-full bg-accent-soft border border-accent/30 text-accent text-[10px] font-semibold",
                                    title: tf("Fork of {name} ({id}…)", &[("name", orig_name), ("id", orig_sid)]),
                                    {tf("Fork of {name}", &[("name", orig_name)])}
                                }
                            }
                            if is_new {
                                span { class: "px-1.5 py-0.5 rounded-full bg-accent/15 text-accent text-[10px] font-semibold uppercase tracking-wide",
                                    {t("New")}
                                }
                            }
                            if already_joined {
                                span { class: "px-1.5 py-0.5 rounded-full bg-surface border border-accent/40 text-accent text-[10px] font-medium",
                                    {t("Joined")}
                                }
                            }
                            if item.pow_eval.status == PowSignalStatus::Contested {
                                span {
                                    class: "inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/40 text-amber-500 text-[10px] font-semibold",
                                    title: forum_pow_signal_tooltip(&item.pow_eval),
                                    Ld { icon: LdTriangleAlert, size: 10 }
                                    span { {t("Contested")} }
                                }
                            } else if item.pow_eval.status == PowSignalStatus::Deboosted {
                                span {
                                    class: "inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full bg-red-500/15 border border-red-500/35 text-red-400 text-[10px] font-semibold",
                                    title: forum_pow_signal_tooltip(&item.pow_eval),
                                    Ld { icon: LdTriangleAlert, size: 10 }
                                    span { {t("Deboosted")} }
                                }
                            }
                        }
                        if !entry.listing.description.is_empty() {
                            p { class: "text-xs sm:text-sm text-text-muted mt-1.5 line-clamp-2 break-words",
                                "{entry.listing.description}"
                            }
                        }
                    }
                }
                div { class: "flex items-center gap-1.5 flex-shrink-0",
                    {
                        let board_id_b58_star = bs58::encode(owner_bytes).into_string();
                        let is_starred = STARRED_FORUMS.read().contains_key(&board_id_b58_star);
                        let board_label_star = entry.listing.name.clone();
                        rsx! {
                            button {
                                r#type: "button",
                                class: if is_starred {
                                    "inline-flex items-center justify-center p-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/45 text-amber-400 transition-colors cursor-pointer"
                                } else {
                                    "inline-flex items-center justify-center p-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-amber-400 transition-colors cursor-pointer"
                                },
                                title: if is_starred { t("Remove from saved forums") } else { t("Save forum to favorites") },
                                aria_label: if is_starred { t("Remove from saved forums") } else { t("Save forum to favorites") },
                                onclick: move |_| {
                                    let saved = toggle_starred_forum(
                                        board_id_b58_star.clone(),
                                        board_label_star.clone(),
                                    );
                                    crate::components::app::toasts::show(if saved {
                                        t("Forum saved to favorites.")
                                    } else {
                                        t("Forum removed from favorites.")
                                    });
                                },
                                Ld { icon: LdStar, size: 14 }
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "inline-flex items-center justify-center p-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text transition-colors",
                        title: t("Copy public preview link"),
                        aria_label: t("Copy public preview link"),
                        onclick: {
                            let board_id_b58 = bs58::encode(owner_bytes).into_string();
                            move |_| {
                                let url =
                                    crate::util::freenet_open_url(&format!("/view/{board_id_b58}"));
                                crate::util::copy_to_clipboard(&url);
                                crate::components::app::toasts::show(t(
                                    "Public preview link copied.",
                                ));
                            }
                        },
                        Ld { icon: LdLink, size: 14 }
                    }
                    button {
                        r#type: "button",
                        class: "inline-flex items-center justify-center p-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text transition-colors",
                        title: t("Hide forum from Explore"),
                        aria_label: t("Hide forum from Explore"),
                        onclick: {
                            let board_id_b58 = bs58::encode(owner_bytes).into_string();
                            let board_label = entry.listing.name.clone();
                            move |_| {
                                hide_directory_board(board_id_b58.clone(), board_label.clone());
                                crate::components::app::toasts::show(t("Forum hidden from Explore."));
                            }
                        },
                        Ld { icon: LdEyeOff, size: 14 }
                    }
                    button {
                        r#type: "button",
                        class: "px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-medium transition-colors",
                        onclick: move |_| open_public_board(owner_bytes),
                        {if already_joined { t("Open") } else { t("View") }}
                    }
                }
            }

            div { class: "flex items-center justify-between gap-2 flex-wrap text-[11px] text-text-muted pt-1 border-t border-border/50",
                div { class: "flex items-center gap-3 flex-wrap",
                    span {
                        class: "inline-flex items-center gap-1",
                        title: t("Unique daily contributors in the last 7 / 30 days"),
                        Ld { icon: LdUsers, size: 12, class: "text-accent" }
                        {if score_30d == 0 {
                            t("New listing")
                        } else {
                            tf(
                                "{score_7d} (7d) · {score_30d} (30d)",
                                &[
                                    ("score_7d", &score_7d.to_string()),
                                    ("score_30d", &score_30d.to_string()),
                                ],
                            )
                        }}
                    }
                    if weighted_ranking {
                        span {
                            class: "inline-flex items-center gap-1 text-accent font-medium",
                            title: t("Weighted score (PoW + GhostKey)"),
                            "⚖ {weighted_total}"
                        }
                    }
                    span {
                        class: "inline-flex items-center gap-1",
                        title: t("Latest activity"),
                        Ld { icon: LdClock, size: 12 }
                        "{last_act_label}"
                    }
                }
                div { class: "flex items-center gap-2 flex-wrap",
                    span { title: t("First listed in directory"),
                        {tf("Listed {date}", &[("date", &listed_label)])}
                    }
                    ForumPowSignalActions {
                        target_id: owner_bytes,
                        eval: item.pow_eval,
                        always_show_defend: item.pow_eval.status == PowSignalStatus::Deboosted,
                    }
                }
            }
        }
    }
}

#[component]
pub fn ExploreView() -> Element {
    let mut search_query = use_signal(String::new);
    let mut selected_tag = use_signal(String::new);
    let mut only_new = use_signal(|| false);
    let mut mobile_tab = use_signal(|| MobileBucketTab::ActiveNow);
    let mut blacklist_modal_open = use_signal(|| false);
    let mut blacklist_input = use_signal(String::new);
    let mut blacklist_error = use_signal(|| None::<String>);
    let mut show_deboosted = use_signal(|| false);

    use_effect(move || {
        crate::components::app::sync_current_hash("/explore");
    });

    use_effect(move || {
        let ready = cfg!(feature = "no-sync")
            || (*SYNC_STATUS.read() == SynchronizerStatus::Connected
                && WEB_API.read().is_some());
        if ready {
            spawn(async {
                let _ = directory_contract::load_directory(false).await;
            });
        }
    });

    use_effect(move || {
        let ready = cfg!(feature = "no-sync")
            || (*SYNC_STATUS.read() == SynchronizerStatus::Connected
                && WEB_API.read().is_some());
        let pow_engine = DIRECTORY_FILTER_PREFS.read().pow_signal_engine;
        if ready {
            ensure_recent_pow_signal_shards_loaded(PowSignalScope::ForumsDirectory, pow_engine);
        }
    });

    // Memoize the expensive cryptographic evaluation (BLAKE3 PoW + Ed25519
    // GhostKey verification across all listings and pings) so typing in the
    // search box, picking a tag, or toggling view tabs never re-verifies proofs.
    let evaluated_snapshot = use_memo(move || {
        let state = DIRECTORY_STATE.read();
        let hidden_boards = DIRECTORY_HIDDEN_BOARDS.read();
        let filter_prefs = DIRECTORY_FILTER_PREFS.read();
        let now = now_ms();
        let ref_day = state.max_day();
        let params = directory_contract::directory_params();
        let total_raw = state.entries.len();

        let non_blacklisted: Vec<&DirectoryBoardEntryV1> = state
            .entries
            .iter()
            .filter(|e| {
                let b58 = bs58::encode(e.listing.board_owner).into_string();
                !hidden_boards.contains_key(&b58)
            })
            .collect();
        let total_non_blacklisted = non_blacklisted.len();

        let evaluated_entries: Vec<EvaluatedEntry> = {
            let pow_snapshot = read_pow_signal_snapshot(
                PowSignalScope::ForumsDirectory,
                filter_prefs.pow_signal_engine,
            );
            let all_dir_targets: Vec<[u8; 32]> =
                state.entries.iter().map(|e| e.listing.board_owner).collect();
            non_blacklisted
                .iter()
                .filter_map(|e| {
                    let mut item = evaluate_entry(e, &params, &filter_prefs, ref_day, now)?;
                    let gk_mass = item
                        .listing_gk_usd
                        .map(|u| ((u / 5).max(2)) as u64)
                        .unwrap_or(0);
                    let activity_mass = gk_mass;
                    let median_deboost = median_deboost_for_target(
                        &pow_snapshot,
                        &all_dir_targets,
                        item.entry.listing.board_owner,
                    );
                    item.pow_eval = evaluate_signal(
                        PowSignalScope::ForumsDirectory,
                        &pow_snapshot,
                        item.entry.listing.board_owner,
                        activity_mass,
                        median_deboost,
                    );
                    Some(item)
                })
                .collect()
        };

        let all_tags: Vec<String> = evaluated_entries
            .iter()
            .filter_map(|e| {
                let t = e.entry.listing.tag.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_lowercase())
                }
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let recent_new_count = evaluated_entries
            .iter()
            .filter(|e| now.saturating_sub(e.entry.listing.first_listed_at) <= 14 * MS_PER_DAY)
            .count();

        (
            now,
            total_raw,
            total_non_blacklisted,
            evaluated_entries,
            all_tags,
            recent_new_count,
        )
    });

    let ranked_lists = use_memo(move || {
        let snapshot_guard = evaluated_snapshot.read();
        let evaluated_entries = &snapshot_guard.3;
        let query = search_query.read().trim().to_string();
        let cur_tag = selected_tag.read().clone();
        let prefs = DIRECTORY_FILTER_PREFS.read();
        let boards_guard = BOARDS.read();
        let starred_guard = STARRED_FORUMS.read();

        let mut main_matching: Vec<EvaluatedEntry> = Vec::new();
        let mut deboosted_forums: Vec<EvaluatedEntry> = Vec::new();
        for item in evaluated_entries
            .iter()
            .filter(|e| matches_filters(&e.entry, &query, &cur_tag))
        {
            let owner_key = KeySetId::from_bytes(item.entry.listing.board_owner);
            let already_joined = boards_guard
                .map
                .get(&owner_key)
                .is_some_and(|b| !b.spectator);
            let is_starred = starred_guard.contains_key(&owner_key.to_base58());
            if should_collapse_deboosted_forum(
                prefs.pow_signal_filter,
                item.pow_eval.status,
                already_joined,
                is_starred,
            ) {
                deboosted_forums.push(item.clone());
            } else {
                main_matching.push(item.clone());
            }
        }
        deboosted_forums.compact_sort_by(|a, b| {
            b.pow_eval
                .deboost_units
                .cmp(&a.pow_eval.deboost_units)
                .then_with(|| b.last_activity_at.cmp(&a.last_activity_at))
                .then_with(|| a.entry.listing.board_owner.cmp(&b.entry.listing.board_owner))
        });

        let active_now = rank_active_now(&main_matching, &prefs);
        let top_30d = rank_top_30d(&main_matching, &prefs);
        let newest_boards = rank_newest(&main_matching, &prefs);
        (active_now, top_30d, newest_boards, deboosted_forums)
    });

    let hidden_boards = DIRECTORY_HIDDEN_BOARDS.read().clone();
    let hidden_count = hidden_boards.len();
    let filter_prefs = DIRECTORY_FILTER_PREFS.read().clone();
    let has_active_filters = filter_prefs.has_non_default_view_filters();
    let weighted_ranking = filter_prefs.weighted_ranking;
    let synced = *DIRECTORY_SYNCED.read();
    let loading = *DIRECTORY_LOADING.read();
    let last_fetch_ms = *DIRECTORY_LAST_FETCH_MS.read();
    let api_ready = cfg!(feature = "no-sync")
        || (*SYNC_STATUS.read() == SynchronizerStatus::Connected && WEB_API.read().is_some());

    let snapshot_guard = evaluated_snapshot.read();
    let (
        now,
        total_raw,
        total_non_blacklisted,
        ref evaluated_entries,
        ref all_tags,
        recent_new_count,
    ) = *snapshot_guard;
    let total_listed = evaluated_entries.len();
    let filtered_out_count = total_non_blacklisted.saturating_sub(total_listed);
    let width_class = crate::components::app::READING_WIDTH.read().container_class();

    let cur_tag = selected_tag.read().clone();

    let ranked_guard = ranked_lists.read();
    let (ref active_now, ref top_30d, ref newest_boards, ref deboosted_forums) = *ranked_guard;
    let show_deboosted_open = *show_deboosted.read();

    // Build compact human-readable active filter pills when non-default view filters are set.
    let mut active_filter_pills: Vec<String> = Vec::new();
    if filter_prefs.hide_inactive_30d {
        active_filter_pills.push(t("Hide inactive (>30d)"));
    }
    if !filter_prefs.pow_signal_filter {
        active_filter_pills.push(t("PoW filter off"));
    }
    if filter_prefs.pow_signal_engine == PowSignalEngine::Argon2id {
        active_filter_pills.push(t("PoW: Argon2id"));
    }
    if filter_prefs.weighted_ranking {
        active_filter_pills.push(t("Weighted ranking"));
    }
    if filter_prefs.max_per_ghostkey != DirectoryFilterPrefsV1::default().max_per_ghostkey {
        if filter_prefs.max_per_ghostkey == 0 {
            active_filter_pills.push(t("Max/GhostKey: Unlimited"));
        } else {
            active_filter_pills.push(tf(
                "Max/GhostKey: {n}",
                &[("n", &filter_prefs.max_per_ghostkey.to_string())],
            ));
        }
    }
    if filter_prefs.min_matching_pings_30d > 0 {
        active_filter_pills.push(tf(
            "Activity ≥ {n} (30d)",
            &[("n", &filter_prefs.min_matching_pings_30d.to_string())],
        ));
    }
    if filter_prefs.min_listing_pow_bits as u32 > LISTING_POW_BITS {
        active_filter_pills.push(tf(
            "Forum PoW ≥ {bits}b",
            &[("bits", &filter_prefs.min_listing_pow_bits.to_string())],
        ));
    }
    if filter_prefs.listing_require_ghostkey {
        if filter_prefs.min_listing_ghostkey_usd > 0 {
            active_filter_pills.push(tf(
                "Forum GhostKey ≥ ${usd}",
                &[("usd", &filter_prefs.min_listing_ghostkey_usd.to_string())],
            ));
        } else {
            active_filter_pills.push(t("Forum requires GhostKey"));
        }
    } else if filter_prefs.min_listing_ghostkey_usd > 0 {
        active_filter_pills.push(tf(
            "Forum GhostKey ≥ ${usd}",
            &[("usd", &filter_prefs.min_listing_ghostkey_usd.to_string())],
        ));
    }
    if filter_prefs.min_ping_pow_bits as u32 > PING_POW_BITS {
        active_filter_pills.push(tf(
            "Ping PoW ≥ {bits}b",
            &[("bits", &filter_prefs.min_ping_pow_bits.to_string())],
        ));
    }
    if filter_prefs.ping_require_ghostkey {
        if filter_prefs.min_ping_ghostkey_usd > 0 {
            active_filter_pills.push(tf(
                "Ping GhostKey ≥ ${usd}",
                &[("usd", &filter_prefs.min_ping_ghostkey_usd.to_string())],
            ));
        } else {
            active_filter_pills.push(t("Pings require GhostKey"));
        }
    } else if filter_prefs.min_ping_ghostkey_usd > 0 {
        active_filter_pills.push(tf(
            "Ping GhostKey ≥ ${usd}",
            &[("usd", &filter_prefs.min_ping_ghostkey_usd.to_string())],
        ));
    }

    let mut add_blacklist_entry = move || {
        let raw = blacklist_input.peek().clone();
        match parse_board_id_for_blacklist(&raw) {
            Ok(canonical_id) => {
                let known_name = DIRECTORY_STATE
                    .peek()
                    .entries
                    .iter()
                    .find(|e| bs58::encode(e.listing.board_owner).into_string() == canonical_id)
                    .map(|e| e.listing.name.clone())
                    .unwrap_or_default();
                hide_directory_board(canonical_id, known_name);
                blacklist_input.set(String::new());
                blacklist_error.set(None);
                crate::components::app::toasts::show(t("Forum added to blacklist."));
            }
            Err(err) => {
                blacklist_error.set(Some(err));
            }
        }
    };

    let show_new_only = *only_new.read();
    let current_mobile_tab = *mobile_tab.read();
    let trimmed_search = search_query.read().trim().to_string();
    let existing_forum_terms: Vec<String> = DIRECTORY_STATE
        .read()
        .entries
        .iter()
        .flat_map(|e| {
            [
                e.listing.name.to_lowercase(),
                e.listing.tag.to_lowercase(),
            ]
        })
        .filter(|s| !s.is_empty())
        .collect();
    let search_has_no_results = !trimmed_search.is_empty()
        && ((show_new_only && newest_boards.is_empty())
            || (!show_new_only && active_now.is_empty() && top_30d.is_empty()));
    let open_create_forum = |prefill: Option<String>, origin: Option<String>| {
        CREATE_BOARD_MODAL.with_mut(|m| {
            m.prefill_name = prefill;
            m.suggested_origin = origin;
            m.show = true;
        });
    };
    rsx! {
        div { class: "flex-1 flex flex-col bg-bg overflow-hidden min-h-0",
            // Main scrollable body
            div { class: "flex-1 min-h-0 overflow-y-auto flex flex-col",
                div { class: "{width_class} py-4 space-y-4 flex-1",
                    // New Forum + Search + New filter + Directory settings + Tag chips
                    div { class: "flex flex-col gap-2.5",
                        div { class: "flex items-center gap-2 flex-wrap",
                            div { class: "flex items-center gap-2 flex-1 min-w-[200px]",
                                button {
                                    r#type: "button",
                                    class: "h-8 sm:h-9 inline-flex items-center justify-center gap-1 px-2.5 sm:px-3 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold transition-colors flex-shrink-0 cursor-pointer",
                                    title: t("New Forum"),
                                    aria_label: t("New Forum"),
                                    onclick: move |_| open_create_forum(None, None),
                                    Ld { icon: LdPlus, size: 14 }
                                    span { class: "hidden sm:inline", {t("New Forum")} }
                                }
                                div { class: "relative flex-1 min-w-0",
                                    span { class: "absolute start-3 top-1/2 -translate-y-1/2 text-text-muted pointer-events-none",
                                        Ld { icon: LdSearch, size: 14 }
                                    }
                                    input {
                                        id: "explore-search-input",
                                        name: "explore_search",
                                        aria_label: t("Search public forums by name, description, or tag…"),
                                        r#type: "text",
                                        class: "w-full h-8 sm:h-9 ps-9 pe-8 rounded-lg bg-surface border border-border text-xs sm:text-sm text-text placeholder:text-text-muted focus:outline-none focus:border-accent",
                                        placeholder: t("Search public forums by name, description, or tag…"),
                                        value: "{search_query}",
                                        oninput: move |evt| search_query.set(evt.value()),
                                    }
                                    if !search_query.read().is_empty() {
                                        button {
                                            r#type: "button",
                                            class: "absolute end-2 top-1/2 -translate-y-1/2 p-1 text-text-muted hover:text-text",
                                            aria_label: t("Clear search"),
                                            onclick: move |_| search_query.set(String::new()),
                                            Ld { icon: LdX, size: 14 }
                                        }
                                    }
                                }
                            }
                            button {
                                r#type: "button",
                                class: if show_new_only {
                                    "inline-flex items-center justify-center gap-1.5 h-8 sm:h-9 px-3 rounded-lg bg-accent border border-transparent text-white text-xs sm:text-sm font-medium transition-colors"
                                } else {
                                    "inline-flex items-center justify-center gap-1.5 h-8 sm:h-9 px-3 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-xs sm:text-sm font-medium transition-colors"
                                },
                                onclick: move |_| {
                                    let next = !*only_new.peek();
                                    only_new.set(next);
                                },
                                Ld { icon: LdSparkles, size: 14 }
                                span { {t("New")} }
                                if recent_new_count > 0 {
                                    span { class: if show_new_only {
                                        "px-1.5 py-0.5 rounded-full bg-white/20 text-[11px] leading-none"
                                    } else {
                                        "px-1.5 py-0.5 rounded-full bg-panel text-text-muted text-[11px] leading-none"
                                    },
                                        "{recent_new_count}"
                                    }
                                }
                            }
                            button {
                                r#type: "button",
                                class: if has_active_filters {
                                    "inline-flex items-center justify-center gap-1.5 h-8 sm:h-9 px-2.5 sm:px-3 rounded-lg bg-accent/15 hover:bg-accent/20 border border-accent/50 text-xs sm:text-sm font-medium text-accent transition-colors flex-shrink-0"
                                } else {
                                    "inline-flex items-center justify-center gap-1.5 h-8 sm:h-9 px-2.5 sm:px-3 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs sm:text-sm font-medium text-text transition-colors flex-shrink-0"
                                },
                                title: t("Directory filters, settings & hidden forums"),
                                aria_label: t("Directory settings"),
                                onclick: move |_| {
                                    blacklist_error.set(None);
                                    blacklist_modal_open.set(true);
                                },
                                Ld {
                                    icon: LdSettings,
                                    size: 14,
                                    class: if has_active_filters { "text-accent" } else { "text-text-muted" },
                                }
                                span { class: "hidden sm:inline", {t("Filters & Settings")} }
                                if !active_filter_pills.is_empty() {
                                    span {
                                        class: "px-1.5 py-0.5 rounded-full bg-accent text-white text-[11px] leading-none font-medium",
                                        title: tf("{count} active filter(s)", &[("count", &active_filter_pills.len().to_string())]),
                                        "{active_filter_pills.len()}"
                                    }
                                } else if hidden_count > 0 {
                                    span {
                                        class: "px-1.5 py-0.5 rounded-full bg-panel border border-border text-[11px] leading-none text-text-muted",
                                        title: tf("{count} hidden forum(s)", &[("count", &hidden_count.to_string())]),
                                        "{hidden_count}"
                                    }
                                }
                            }
                        }

                        if !all_tags.is_empty() {
                            div { class: "flex items-center gap-1.5 flex-wrap",
                                button {
                                    r#type: "button",
                                    class: if cur_tag.is_empty() {
                                        "px-2.5 py-1 rounded-full bg-accent/15 border border-accent/50 text-accent text-xs font-medium"
                                    } else {
                                        "px-2.5 py-1 rounded-full bg-surface border border-border text-text-muted hover:text-text text-xs"
                                    },
                                    onclick: move |_| selected_tag.set(String::new()),
                                    {t("All tags")}
                                }
                                for tag in all_tags.iter() {
                                    {
                                        let t = tag.clone();
                                        let is_sel = cur_tag.eq_ignore_ascii_case(&t);
                                        rsx! {
                                            button {
                                                key: "tag-{t}",
                                                r#type: "button",
                                                class: if is_sel {
                                                    "px-2.5 py-1 rounded-full bg-accent/15 border border-accent/50 text-accent text-xs font-medium"
                                                } else {
                                                    "px-2.5 py-1 rounded-full bg-surface border border-border text-text-muted hover:text-text text-xs"
                                                },
                                                onclick: move |_| {
                                                    if is_sel {
                                                        selected_tag.set(String::new());
                                                    } else {
                                                        selected_tag.set(t.clone());
                                                    }
                                                },
                                                "#{tag}"
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if !active_filter_pills.is_empty() || filtered_out_count > 0 || hidden_count > 0 {
                            div { class: "flex items-center gap-1.5 flex-wrap pt-0.5",
                                if hidden_count > 0 {
                                    button {
                                        r#type: "button",
                                        class: "inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-warning-bg border border-amber-500/45 text-warn-fg hover:border-amber-500 text-[11px] font-medium transition-colors cursor-pointer",
                                        title: t("Manage hidden forums"),
                                        onclick: move |_| {
                                            blacklist_error.set(None);
                                            blacklist_modal_open.set(true);
                                        },
                                        Ld { icon: LdEyeOff, size: 11 }
                                        span {
                                            {tf(
                                                "{count} hidden forum(s)",
                                                &[("count", &hidden_count.to_string())],
                                            )}
                                        }
                                    }
                                }
                                if filtered_out_count > 0 {
                                    span {
                                        class: "inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-warning-bg border border-amber-500/45 text-warn-fg text-[11px] font-medium",
                                        {tf(
                                            "{count} forum(s) hidden by active filters",
                                            &[("count", &filtered_out_count.to_string())],
                                        )}
                                    }
                                }
                                for pill in active_filter_pills.iter() {
                                    span {
                                        key: "pill-{pill}",
                                        class: "px-2 py-0.5 rounded-full bg-accent/15 border border-accent/40 text-accent text-[11px] font-medium",
                                        "{pill}"
                                    }
                                }
                                if !active_filter_pills.is_empty() || has_active_filters {
                                    button {
                                        r#type: "button",
                                        class: "px-2 py-0.5 rounded-full bg-surface hover:bg-surface-hover border border-border text-[11px] text-text-muted hover:text-text transition-colors",
                                        onclick: move |_| {
                                            let mut next = DIRECTORY_FILTER_PREFS.peek().clone();
                                            next.reset_view_filters();
                                            set_directory_filter_prefs(next);
                                        },
                                        {t("Reset filters")}
                                    }
                                }
                            }
                        }
                    }

                    // Saved / Starred Forums bar (persisted locally — zero background subscriptions;
                    // remains accessible in read-only preview even if the owner later delists from Explore).
                    {
                        let starred_map = STARRED_FORUMS.read().clone();
                        if starred_map.is_empty() {
                            rsx! {}
                        } else {
                            let boards_snap = BOARDS.read();
                            let dir_snap = DIRECTORY_STATE.read();
                            let mut saved_items: Vec<(String, String, [u8; 32], bool, bool)> = starred_map
                                .into_iter()
                                .filter_map(|(b58, cached_name)| {
                                    let bytes: [u8; 32] =
                                        bs58::decode(&b58).into_vec().ok()?.try_into().ok()?;
                                    let owner_key = KeySetId::from_bytes(bytes);
                                    let joined = boards_snap
                                        .map
                                        .get(&owner_key)
                                        .is_some_and(|b| !b.spectator);
                                    let dir_entry = dir_snap
                                        .entries
                                        .iter()
                                        .find(|e| e.listing.board_owner == bytes);
                                    let in_dir = dir_entry.is_some();
                                    let display_name = boards_snap
                                        .map
                                        .get(&owner_key)
                                        .map(|b| b.display_name())
                                        .filter(|n| !n.trim().is_empty())
                                        .or_else(|| {
                                            dir_entry
                                                .map(|e| e.listing.name.clone())
                                                .filter(|n| !n.trim().is_empty())
                                        })
                                        .unwrap_or(cached_name);
                                    Some((b58, display_name, bytes, joined, in_dir))
                                })
                                .collect();
                            saved_items.sort_by(|a, b| a.1.to_lowercase().cmp(&b.1.to_lowercase()));
                            if saved_items.is_empty() {
                                rsx! {}
                            } else {
                                rsx! {
                                    div { class: "rounded-xl border border-border bg-panel/70 px-3 py-2.5 space-y-2",
                                        div { class: "flex items-center justify-between gap-2",
                                            div { class: "flex items-center gap-1.5 text-xs font-semibold text-text",
                                                Ld { icon: LdStar, size: 13, class: "text-amber-400 flex-shrink-0" }
                                                span { {t("Saved Forums")} }
                                                span { class: "text-[11px] font-normal text-text-muted",
                                                    "({saved_items.len()})"
                                                }
                                            }
                                            span { class: "text-[11px] text-text-muted hidden sm:inline",
                                                {t("Accessible in read-only preview even if unlisted from Explore.")}
                                            }
                                        }
                                        div { class: "flex items-center gap-1.5 flex-wrap",
                                            for (b58, name, owner_bytes, joined, in_dir) in saved_items {
                                                {
                                                    let b58_rm = b58.clone();
                                                    let initials = board_initials(&name);
                                                    let badge_style = board_badge_style(&KeySetId::from_bytes(owner_bytes));
                                                    rsx! {
                                                        div {
                                                            key: "saved-forum-{b58}",
                                                            class: "inline-flex items-center gap-1 pl-1.5 pr-1 py-1 rounded-full bg-surface hover:bg-surface-hover border border-border text-xs text-text max-w-[240px] transition-colors",
                                                            button {
                                                                r#type: "button",
                                                                class: "inline-flex items-center gap-1.5 min-w-0 cursor-pointer",
                                                                title: "{name}",
                                                                onclick: move |_| open_public_board(owner_bytes),
                                                                BoardMonogram {
                                                                    initials,
                                                                    badge_style,
                                                                    compact: true,
                                                                }
                                                                span { class: "truncate font-medium min-w-0", "{name}" }
                                                                if synced && !in_dir && !joined {
                                                                    span {
                                                                        class: "px-1 py-0.5 rounded bg-panel border border-border/80 text-[9px] text-text-muted flex-shrink-0",
                                                                        title: t("Not currently listed in Explore"),
                                                                        {t("Unlisted")}
                                                                    }
                                                                }
                                                            }
                                                            button {
                                                                r#type: "button",
                                                                class: "p-0.5 rounded-full text-text-muted hover:text-text hover:bg-panel transition-colors flex-shrink-0 cursor-pointer",
                                                                title: t("Remove from saved forums"),
                                                                aria_label: t("Remove from saved forums"),
                                                                onclick: move |evt| {
                                                                    evt.stop_propagation();
                                                                    remove_starred_forum(&b58_rm);
                                                                },
                                                                Ld { icon: LdX, size: 11 }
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

                    // Empty / loading / post-upgrade migration states
                    if total_raw == 0
                        && crate::components::app::contract_migration::is_directory_migration_active()
                    {
                        div { class: "rounded-xl border border-sky-500/40 bg-sky-500/10 p-8 text-center space-y-2",
                            div { class: "inline-flex items-center justify-center gap-2 text-sm font-medium text-info-fg",
                                Ld {
                                    icon: dioxus_free_icons::icons::ld_icons::LdRefreshCw,
                                    size: 15,
                                    class: "animate-spin",
                                }
                                span { {t("Updating public forums directory…")} }
                            }
                            p { class: "text-xs sm:text-sm text-text-muted max-w-md mx-auto",
                                {t("Automatically importing public forums from the previous contract version. No need to refresh — they will appear automatically.")}
                            }
                        }
                    } else if !synced && (loading || !api_ready || last_fetch_ms == 0) && total_raw == 0 {
                        div { class: "rounded-xl border border-border bg-panel p-8 text-center",
                            div { class: "inline-flex items-center justify-center gap-2 text-sm text-text-muted",
                                Ld {
                                    icon: dioxus_free_icons::icons::ld_icons::LdRefreshCw,
                                    size: 14,
                                    class: "animate-spin",
                                }
                                span { {t("Loading public forums from Freenet…")} }
                            }
                        }
                    } else if total_raw == 0 {
                        div { class: "rounded-xl border border-dashed border-border bg-panel p-8 text-center space-y-3",
                            p { class: "text-base font-medium text-text", {t("No public forums listed yet")} }
                            p { class: "text-xs sm:text-sm text-text-muted max-w-md mx-auto",
                                {t("Forum owners can publish a public forum anytime under Forum Settings → Public Directory.")}
                            }
                            div { class: "pt-1",
                                button {
                                    r#type: "button",
                                    class: "inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold transition-colors cursor-pointer",
                                    onclick: move |_| open_create_forum(None, None),
                                    Ld { icon: LdPlus, size: 14 }
                                    span { {t("New Forum")} }
                                }
                            }
                        }
                    } else if total_non_blacklisted == 0 {
                        div { class: "rounded-xl border border-border bg-panel p-8 text-center space-y-3",
                            p { class: "text-base font-medium text-text", {t("All listed forums are currently hidden")} }
                            p { class: "text-xs sm:text-sm text-text-muted max-w-md mx-auto",
                                {tf("You have {count} forum(s) in your local blacklist.", &[("count", &hidden_count.to_string())])}
                            }
                            button {
                                r#type: "button",
                                class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs font-medium text-accent transition-colors",
                                onclick: move |_| blacklist_modal_open.set(true),
                                {t("Manage hidden forums")}
                            }
                        }
                    } else if total_listed == 0 {
                        div { class: "rounded-xl border border-border bg-panel p-8 text-center space-y-3",
                            p { class: "text-base font-medium text-text", {t("No forums match your current filters")} }
                            p { class: "text-xs sm:text-sm text-text-muted max-w-md mx-auto",
                                {t("Adjust or reset your Proof-of-Work, GhostKey, or activity filters in Directory Settings.")}
                            }
                            div { class: "flex items-center justify-center gap-2 flex-wrap",
                                button {
                                    r#type: "button",
                                    class: "px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-medium transition-colors",
                                    onclick: move |_| {
                                        let mut next = DIRECTORY_FILTER_PREFS.peek().clone();
                                        next.reset_view_filters();
                                        set_directory_filter_prefs(next);
                                    },
                                    {t("Reset filters")}
                                }
                                button {
                                    r#type: "button",
                                    class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs font-medium text-text transition-colors",
                                    onclick: move |_| blacklist_modal_open.set(true),
                                    {t("Open Directory Settings")}
                                }
                            }
                        }
                    } else if show_new_only {
                        // Dedicated "Newest Boards" view when the New filter is active
                        div { class: "space-y-3",
                            div { class: "flex items-center justify-between gap-2",
                                h3 { class: "text-sm font-semibold text-text flex items-center gap-1.5",
                                    Ld { icon: LdSparkles, size: 15, class: "text-accent" }
                                    span { {t("Newest Listed Forums")} }
                                }
                                span { class: "text-xs text-text-muted",
                                    {tf("{count} forum(s)", &[("count", &newest_boards.len().to_string())])}
                                }
                            }
                            if newest_boards.is_empty() {
                                p { class: "text-sm text-text-muted py-6 text-center",
                                    {t("No forums match your current filter.")}
                                }
                            } else {
                                div { class: "grid grid-cols-1 lg:grid-cols-2 gap-3",
                                    for item in newest_boards.iter() {
                                        {
                                            let key = bs58::encode(item.entry.listing.board_owner).into_string();
                                            rsx! {
                                                DirectoryBoardCard {
                                                    key: "new-{key}",
                                                    item: item.clone(),
                                                    now,
                                                    weighted_ranking,
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        // Mobile bucket switcher (Active Now / Top 30d)
                        div { class: "flex lg:hidden gap-2",
                            button {
                                r#type: "button",
                                class: if current_mobile_tab == MobileBucketTab::ActiveNow {
                                    "flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-accent text-white text-xs font-medium"
                                } else {
                                    "flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-surface border border-border text-text-muted text-xs font-medium"
                                },
                                onclick: move |_| mobile_tab.set(MobileBucketTab::ActiveNow),
                                Ld { icon: LdClock, size: 14 }
                                span { {tf("Active Now ({count})", &[("count", &active_now.len().to_string())])} }
                            }
                            button {
                                r#type: "button",
                                class: if current_mobile_tab == MobileBucketTab::Top30d {
                                    "flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-accent text-white text-xs font-medium"
                                } else {
                                    "flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-surface border border-border text-text-muted text-xs font-medium"
                                },
                                onclick: move |_| mobile_tab.set(MobileBucketTab::Top30d),
                                Ld { icon: LdFlame, size: 14 }
                                span { {tf("Top 30d ({count})", &[("count", &top_30d.len().to_string())])} }
                            }
                        }

                        // Two-column layout on desktop, tabbed on mobile
                        div { class: "grid grid-cols-1 lg:grid-cols-2 gap-5 items-start",
                            // Column 1: Active Now
                            div {
                                class: if current_mobile_tab == MobileBucketTab::ActiveNow {
                                    "space-y-3"
                                } else {
                                    "hidden lg:block space-y-3"
                                },
                                div { class: "flex items-center justify-between gap-2 pb-1 border-b border-border/70",
                                    div {
                                        h3 { class: "text-sm font-semibold text-text flex items-center gap-1.5",
                                            Ld { icon: LdClock, size: 15, class: "text-accent" }
                                            span { {t("Active Now")} }
                                        }
                                        p { class: "text-[11px] text-text-muted",
                                            {if weighted_ranking {
                                                t("Weighted by Proof-of-Work & GhostKey across recent activity (up to 50)")
                                            } else {
                                                t("Latest activity across listed public forums (up to 50)")
                                            }}
                                        }
                                    }
                                    span { class: "text-xs text-text-muted", "{active_now.len()}" }
                                }
                                if active_now.is_empty() {
                                    p { class: "text-xs text-text-muted py-4 text-center",
                                        {t("No forums match your filter.")}
                                    }
                                } else {
                                    div { class: "space-y-2.5",
                                        for item in active_now.iter() {
                                            {
                                                let key = bs58::encode(item.entry.listing.board_owner).into_string();
                                                rsx! {
                                                    DirectoryBoardCard {
                                                        key: "active-{key}",
                                                        item: item.clone(),
                                                        now,
                                                        weighted_ranking,
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // Column 2: Top (30d)
                            div {
                                class: if current_mobile_tab == MobileBucketTab::Top30d {
                                    "space-y-3"
                                } else {
                                    "hidden lg:block space-y-3"
                                },
                                div { class: "flex items-center justify-between gap-2 pb-1 border-b border-border/70",
                                    div {
                                        h3 { class: "text-sm font-semibold text-text flex items-center gap-1.5",
                                            Ld { icon: LdFlame, size: 15, class: "text-accent" }
                                            span { {t("Top (30d)")} }
                                        }
                                        p { class: "text-[11px] text-text-muted",
                                            {if weighted_ranking {
                                                t("Weighted by Proof-of-Work & GhostKey over the last 30 days (up to 50)")
                                            } else {
                                                t("Most active by unique daily contributors in the last 30 days (up to 50)")
                                            }}
                                        }
                                    }
                                    span { class: "text-xs text-text-muted", "{top_30d.len()}" }
                                }
                                if top_30d.is_empty() {
                                    p { class: "text-xs text-text-muted py-4 text-center",
                                        {t("No forums match your filter.")}
                                    }
                                } else {
                                    div { class: "space-y-2.5",
                                        for item in top_30d.iter() {
                                            {
                                                let key = bs58::encode(item.entry.listing.board_owner).into_string();
                                                rsx! {
                                                    DirectoryBoardCard {
                                                        key: "top-{key}",
                                                        item: item.clone(),
                                                        now,
                                                        weighted_ranking,
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Empty search CTA: let users start the forum they were looking for in 1 click
                    if search_has_no_results {
                        {
                            let q_for_btn = trimmed_search.clone();
                            let q_for_click = trimmed_search.clone();
                            rsx! {
                                div { class: "rounded-xl border border-dashed border-accent/45 bg-panel/60 p-4 flex flex-wrap items-center justify-between gap-3",
                                    div { class: "space-y-0.5 min-w-0",
                                        p { class: "text-xs sm:text-sm font-semibold text-text",
                                            {tf("No forum found for \"{query}\".", &[("query", &q_for_btn)])}
                                        }
                                        p { class: "text-[11px] text-text-muted",
                                            {t("Want to start this community yourself and become its owner?")}
                                        }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold transition-colors flex-shrink-0 cursor-pointer",
                                        onclick: move |_| {
                                            open_create_forum(
                                                Some(q_for_click.clone()),
                                                Some(q_for_click.clone()),
                                            );
                                        },
                                        Ld { icon: LdPlus, size: 14 }
                                        span { {tf("Create forum \"{query}\"", &[("query", &q_for_btn)])} }
                                    }
                                }
                            }
                        }
                    }

                    // Suggested missing forum topics (shown while directory has < 10 forums and no active search/tag)
                    if total_raw < 10 && trimmed_search.is_empty() && cur_tag.is_empty() && !show_new_only {
                        {
                            let curated: [(&str, String); 6] = [
                                ("technology", t("Technology")),
                                ("privacy", t("Privacy & P2P")),
                                ("art", t("Art & Design")),
                                ("music", t("Music")),
                                ("gaming", t("Gaming")),
                                ("science", t("Science")),
                            ];
                            let missing: Vec<(&str, String)> = curated
                                .into_iter()
                                .filter(|(kw, label)| {
                                    let lbl_lower = label.to_lowercase();
                                    !existing_forum_terms.iter().any(|term| {
                                        term.contains(kw) || term.contains(&lbl_lower)
                                    })
                                })
                                .collect();
                            if !missing.is_empty() {
                                rsx! {
                                    div { class: "rounded-xl border border-border/80 bg-panel/50 p-3.5 space-y-2.5",
                                        div { class: "flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5",
                                            span { class: "text-xs font-semibold text-text",
                                                {t("Start a missing forum:")}
                                            }
                                            span { class: "text-[11px] text-text-muted",
                                                {t("Click a topic to create it and become its owner.")}
                                            }
                                        }
                                        div { class: "flex flex-wrap items-center gap-2",
                                            for (kw, label) in missing {
                                                {
                                                    let name_val = label.clone();
                                                    rsx! {
                                                        button {
                                                            key: "suggest-forum-{kw}",
                                                            r#type: "button",
                                                            class: "inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-dashed border-border hover:border-accent bg-surface/70 hover:bg-accent/10 text-xs font-medium text-text hover:text-accent transition-colors cursor-pointer",
                                                            onclick: move |_| {
                                                                open_create_forum(
                                                                    Some(name_val.clone()),
                                                                    Some(name_val.clone()),
                                                                );
                                                            },
                                                            Ld { icon: LdPlus, size: 12, class: "text-accent flex-shrink-0" }
                                                            span { "{label}" }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            } else {
                                rsx! {}
                            }
                        }
                    }

                    // Collapsible Deboosted / Contested section (PoW Signal)
                    if !deboosted_forums.is_empty() {
                        div { class: "rounded-xl border border-border bg-panel/60 overflow-hidden",
                            button {
                                r#type: "button",
                                class: "w-full px-3.5 py-2.5 flex items-center justify-between gap-2 hover:bg-surface-hover/60 transition-colors text-left cursor-pointer",
                                aria_expanded: show_deboosted_open,
                                onclick: move |_| {
                                    let cur = *show_deboosted.peek();
                                    show_deboosted.set(!cur);
                                },
                                div { class: "flex items-center gap-2 min-w-0",
                                    Ld { icon: LdTriangleAlert, size: 14, class: "text-amber-500 flex-shrink-0" }
                                    span { class: "text-xs font-semibold text-text truncate",
                                        {tf("Deboosted / Contested ({n})", &[("n", &deboosted_forums.len().to_string())])}
                                    }
                                }
                                if show_deboosted_open {
                                    Ld { icon: LdChevronUp, size: 14, class: "text-text-muted flex-shrink-0" }
                                } else {
                                    Ld { icon: LdChevronDown, size: 14, class: "text-text-muted flex-shrink-0" }
                                }
                            }
                            if show_deboosted_open {
                                div { class: "px-3.5 pb-3.5 pt-1.5 border-t border-border/50 space-y-2.5",
                                    div { class: "flex items-center justify-between gap-2 flex-wrap",
                                        p { class: "text-[11px] text-text-muted",
                                            {t("De-emphasized via community Proof-of-Work signals. Still accessible — open or defend anytime.")}
                                        }
                                        div { class: "flex items-center gap-1.5 flex-shrink-0",
                                            if let crate::components::app::freenet_bitcoin::BtcBeaconStatus::Fresh { tip_height, .. } = crate::components::app::freenet_bitcoin::btc_beacon_status() {
                                                button {
                                                    r#type: "button",
                                                    class: "inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full bg-surface hover:bg-surface-hover border border-border text-[10px] font-mono text-text-muted hover:text-text transition-colors flex-shrink-0 cursor-pointer",
                                                    title: t("PoW votes are anchored to recent Bitcoin blocks via freenet-bitcoin (click for details)"),
                                                    aria_label: t("PoW votes are anchored to recent Bitcoin blocks via freenet-bitcoin (click for details)"),
                                                    onclick: move |_| *crate::components::imageboard_view::POW_SIGNAL_INFO_MODAL.write() = true,
                                                    span { class: "text-amber-500 font-sans font-semibold", "₿" }
                                                    span { "#{tip_height}" }
                                                }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-surface hover:bg-surface-hover border border-border text-[11px] text-text-muted hover:text-text transition-colors flex-shrink-0",
                                                title: t("How the Community PoW filter works"),
                                                aria_label: t("How the Community PoW filter works"),
                                                onclick: move |_| *crate::components::imageboard_view::POW_SIGNAL_INFO_MODAL.write() = true,
                                                Ld { icon: LdInfo, size: 12 }
                                                span { {t("How it works")} }
                                            }
                                        }
                                    }
                                    div { class: "grid grid-cols-1 lg:grid-cols-2 gap-3",
                                        for item in deboosted_forums.iter() {
                                            {
                                                let key = bs58::encode(item.entry.listing.board_owner).into_string();
                                                rsx! {
                                                    DirectoryBoardCard {
                                                        key: "deboost-{key}",
                                                        item: item.clone(),
                                                        now,
                                                        weighted_ranking,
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
                crate::components::app::AppFooter {}
            }
        }

        // Directory Settings modal (filters, ranking, outgoing pings & hidden boards blacklist)
        if *blacklist_modal_open.read() {
            div {
                class: "fixed inset-0 z-50 flex items-center justify-center p-4",
                role: "dialog",
                aria_modal: "true",
                tabindex: "0",
                onmounted: move |evt| {
                    spawn(async move {
                        let _ = evt.set_focus(true).await;
                    });
                },
                onkeydown: move |evt: KeyboardEvent| {
                    if evt.key() == Key::Escape {
                        evt.prevent_default();
                        blacklist_modal_open.set(false);
                    }
                },
                div {
                    class: "absolute inset-0 bg-black/50",
                    onclick: move |_| blacklist_modal_open.set(false),
                }
                div {
                    class: "relative z-10 w-full max-w-lg bg-panel rounded-xl shadow-xl border border-border overflow-hidden flex flex-col max-h-[88vh]",
                    onclick: move |evt| evt.stop_propagation(),
                    div { class: "px-5 py-4 border-b border-border flex items-center justify-between flex-shrink-0",
                        h3 { class: "text-base font-semibold text-text inline-flex items-center gap-2",
                            Ld { icon: LdSettings, size: 16, class: "text-accent" }
                            span { {t("Directory Settings")} }
                        }
                        button {
                            r#type: "button",
                            class: "p-1 text-text-muted hover:text-text transition-colors",
                            aria_label: t("Close"),
                            onclick: move |_| blacklist_modal_open.set(false),
                            Ld { icon: LdX, size: 16 }
                        }
                    }
                    div { class: "px-5 py-4 space-y-5 overflow-y-auto",
                        // 1. Explore Filters & Ranking
                        div { class: "space-y-3",
                            div { class: "flex items-center justify-between gap-2",
                                h4 { class: "text-sm font-semibold text-text",
                                    {t("Explore Filters & Ranking")}
                                }
                                if has_active_filters {
                                    button {
                                        r#type: "button",
                                        class: "text-xs text-accent hover:underline",
                                        onclick: move |_| {
                                            let mut next = DIRECTORY_FILTER_PREFS.peek().clone();
                                            next.reset_view_filters();
                                            set_directory_filter_prefs(next);
                                        },
                                        {t("Reset filters")}
                                    }
                                }
                            }

                            div { class: "rounded-lg bg-surface border border-border p-3 space-y-2.5",
                                label { class: "flex items-start gap-2.5 cursor-pointer",
                                    input {
                                        id: "explore-hide-inactive-30d",
                                        name: "hide_inactive_30d",
                                        r#type: "checkbox",
                                        class: "w-4 h-4 mt-0.5 rounded border-border accent-accent flex-shrink-0",
                                        checked: filter_prefs.hide_inactive_30d,
                                        onchange: move |evt| {
                                            let mut next = DIRECTORY_FILTER_PREFS.peek().clone();
                                            next.hide_inactive_30d = evt.checked();
                                            set_directory_filter_prefs(next);
                                        },
                                    }
                                    div { class: "min-w-0",
                                        p { class: "text-xs sm:text-sm font-medium text-text",
                                            {t("Hide inactive forums (>30 days)")}
                                        }
                                        p { class: "text-[11px] text-text-muted",
                                            {t("Hides forums with no matching activity in the last 30 days.")}
                                        }
                                    }
                                }

                                div { class: "flex items-start justify-between gap-2 pt-2 border-t border-border/50",
                                    label { class: "flex items-start gap-2.5 cursor-pointer flex-1 min-w-0",
                                        input {
                                            id: "explore-pow-signal-filter",
                                            name: "pow_signal_filter",
                                            r#type: "checkbox",
                                            class: "w-4 h-4 mt-0.5 rounded border-border accent-accent flex-shrink-0",
                                            checked: filter_prefs.pow_signal_filter,
                                            onchange: move |evt| {
                                                let mut next = DIRECTORY_FILTER_PREFS.peek().clone();
                                                next.pow_signal_filter = evt.checked();
                                                set_directory_filter_prefs(next);
                                            },
                                        }
                                        div { class: "min-w-0",
                                            p { class: "text-xs sm:text-sm font-medium text-text",
                                                {t("Community PoW filter (Deboosted / Contested)")}
                                            }
                                            p { class: "text-[11px] text-text-muted",
                                                {t("On by default. Moves contested forums to a collapsed section after community PoW review.")}
                                            }
                                        }
                                    }
                                    div { class: "flex items-center gap-1.5 flex-shrink-0",
                                        if let crate::components::app::freenet_bitcoin::BtcBeaconStatus::Fresh { tip_height, .. } = crate::components::app::freenet_bitcoin::btc_beacon_status() {
                                            button {
                                                r#type: "button",
                                                class: "inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md bg-panel hover:bg-surface-hover border border-border text-[10px] font-mono text-text-muted hover:text-text transition-colors flex-shrink-0 cursor-pointer",
                                                title: t("PoW votes are anchored to recent Bitcoin blocks via freenet-bitcoin (click for details)"),
                                                aria_label: t("PoW votes are anchored to recent Bitcoin blocks via freenet-bitcoin (click for details)"),
                                                onclick: move |_| *crate::components::imageboard_view::POW_SIGNAL_INFO_MODAL.write() = true,
                                                span { class: "text-amber-500 font-sans font-semibold", "₿" }
                                                span { "#{tip_height}" }
                                            }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "p-1 rounded-full text-text-muted hover:text-text hover:bg-surface-hover transition-colors flex-shrink-0",
                                            title: t("How the Community PoW filter works"),
                                            aria_label: t("How the Community PoW filter works"),
                                            onclick: move |_| *crate::components::imageboard_view::POW_SIGNAL_INFO_MODAL.write() = true,
                                            Ld { icon: LdInfo, size: 15 }
                                        }
                                    }
                                }

                                if !crate::components::app::freenet_bitcoin::BTC_TIP_STATE.read().blocks.is_empty() {
                                    label { class: "flex items-start gap-2.5 cursor-pointer pt-2 border-t border-border/50",
                                        input {
                                            id: "explore-pow-btc-only",
                                            name: "pow_btc_only",
                                            r#type: "checkbox",
                                            class: "w-4 h-4 mt-0.5 rounded border-border accent-accent flex-shrink-0",
                                            checked: *crate::components::app::freenet_bitcoin::POW_SIGNAL_BTC_ONLY.read(),
                                            onchange: move |evt| {
                                                crate::components::app::freenet_bitcoin::set_pow_signal_btc_only(evt.checked());
                                            },
                                        }
                                        div { class: "min-w-0",
                                            p { class: "text-xs sm:text-sm font-medium text-text",
                                                {t("Count only Bitcoin-anchored PoW votes")}
                                            }
                                            p { class: "text-[11px] text-text-muted",
                                                {t("Off by default (session-only). Ignores unanchored votes during a suspected pre-mining attack; falls back automatically if no Bitcoin blocks are cached.")}
                                            }
                                        }
                                    }
                                }

                                div { class: "pt-2 border-t border-border/50 space-y-1",
                                    label {
                                        r#for: "explore-pow-signal-engine",
                                        class: "block text-[11px] font-medium text-text-muted",
                                        {t("PoW")}
                                    }
                                    select {
                                        id: "explore-pow-signal-engine",
                                        name: "pow_signal_engine",
                                        class: "w-full px-2.5 py-1.5 bg-panel border border-border rounded-lg text-xs text-text focus:outline-none focus:border-accent",
                                        value: "{filter_prefs.pow_signal_engine.as_str()}",
                                        onchange: move |evt| {
                                            let mut next = DIRECTORY_FILTER_PREFS.peek().clone();
                                            next.pow_signal_engine = PowSignalEngine::from_str(&evt.value());
                                            set_directory_filter_prefs(next);
                                        },
                                        option { value: "blake3", {t("BLAKE3 (Standard — fast & mobile-friendly)")} }
                                        option { value: "argon2id", {t("Argon2id (16 MiB — anti-ASIC fallback)")} }
                                    }
                                    p { class: "text-[11px] text-text-muted",
                                        {t("Argon2id stays completely dormant unless selected. Switch only if the community migrates away from BLAKE3.")}
                                    }
                                }

                                label { class: "flex items-start gap-2.5 cursor-pointer pt-2 border-t border-border/50",
                                    input {
                                        id: "explore-weighted-ranking",
                                        name: "weighted_ranking",
                                        r#type: "checkbox",
                                        class: "w-4 h-4 mt-0.5 rounded border-border accent-accent flex-shrink-0",
                                        checked: filter_prefs.weighted_ranking,
                                        onchange: move |evt| {
                                            let mut next = DIRECTORY_FILTER_PREFS.peek().clone();
                                            next.weighted_ranking = evt.checked();
                                            set_directory_filter_prefs(next);
                                        },
                                    }
                                    div { class: "min-w-0",
                                        p { class: "text-xs sm:text-sm font-medium text-text",
                                            {t("Weight ranking by Proof-of-Work & GhostKey")}
                                        }
                                        p { class: "text-[11px] text-text-muted",
                                            {t("Off by default. When enabled, ranks forums by combined PoW difficulty and verified GhostKey value.")}
                                        }
                                    }
                                }

                                div { class: "grid grid-cols-1 sm:grid-cols-2 gap-2.5 pt-2 border-t border-border/50",
                                    div {
                                        label {
                                            r#for: "explore-max-per-ghostkey",
                                            class: "block text-[11px] font-medium text-text-muted mb-1",
                                            {t("Max forums per GhostKey")}
                                        }
                                        select {
                                            id: "explore-max-per-ghostkey",
                                            name: "max_per_ghostkey",
                                            class: "w-full px-2.5 py-1.5 bg-panel border border-border rounded-lg text-xs text-text focus:outline-none focus:border-accent",
                                            value: "{filter_prefs.max_per_ghostkey}",
                                            onchange: move |evt| {
                                                if let Ok(v) = evt.value().parse::<u32>() {
                                                    let mut next = DIRECTORY_FILTER_PREFS.peek().clone();
                                                    next.max_per_ghostkey = v;
                                                    set_directory_filter_prefs(next);
                                                }
                                            },
                                            option { value: "1", {t("1 per GhostKey")} }
                                            option { value: "3", {t("3 per GhostKey (default)")} }
                                            option { value: "5", {t("5 per GhostKey")} }
                                            option { value: "10", {t("10 per GhostKey")} }
                                            option { value: "0", {t("Unlimited")} }
                                        }
                                    }
                                    div {
                                        label {
                                            r#for: "explore-min-activity-30d",
                                            class: "block text-[11px] font-medium text-text-muted mb-1",
                                            {t("Minimum activity (30d)")}
                                        }
                                        select {
                                            id: "explore-min-activity-30d",
                                            name: "min_matching_pings_30d",
                                            class: "w-full px-2.5 py-1.5 bg-panel border border-border rounded-lg text-xs text-text focus:outline-none focus:border-accent",
                                            value: "{filter_prefs.min_matching_pings_30d}",
                                            onchange: move |evt| {
                                                if let Ok(v) = evt.value().parse::<u32>() {
                                                    let mut next = DIRECTORY_FILTER_PREFS.peek().clone();
                                                    next.min_matching_pings_30d = v;
                                                    set_directory_filter_prefs(next);
                                                }
                                            },
                                            option { value: "0", {t("Any (include new forums)")} }
                                            option { value: "1", {t("≥ 1 matching ping")} }
                                            option { value: "3", {t("≥ 3 matching pings")} }
                                            option { value: "5", {t("≥ 5 matching pings")} }
                                        }
                                    }
                                }
                            }

                            // Forum listing quality filter
                            div { class: "rounded-lg bg-surface border border-border p-3 space-y-2.5",
                                p { class: "text-xs font-semibold text-text",
                                    {t("Forum listing quality filter")}
                                }
                                div { class: "grid grid-cols-1 sm:grid-cols-2 gap-2.5",
                                    div {
                                        label {
                                            r#for: "explore-min-listing-pow",
                                            class: "block text-[11px] font-medium text-text-muted mb-1",
                                            {t("Minimum listing PoW")}
                                        }
                                        select {
                                            id: "explore-min-listing-pow",
                                            name: "min_listing_pow_bits",
                                            class: "w-full px-2.5 py-1.5 bg-panel border border-border rounded-lg text-xs text-text focus:outline-none focus:border-accent",
                                            value: "{filter_prefs.min_listing_pow_bits}",
                                            onchange: move |evt| {
                                                if let Ok(v) = evt.value().parse::<u8>() {
                                                    let mut next = DIRECTORY_FILTER_PREFS.peek().clone();
                                                    next.min_listing_pow_bits = v;
                                                    set_directory_filter_prefs(next);
                                                }
                                            },
                                            option { value: "18", {t("Any (≥ 18 bits)")} }
                                            option { value: "20", {t("≥ 20 bits")} }
                                            option { value: "22", {t("≥ 22 bits")} }
                                            option { value: "24", {t("≥ 24 bits")} }
                                            option { value: "26", {t("≥ 26 bits")} }
                                        }
                                    }
                                    div {
                                        label {
                                            r#for: "explore-min-listing-ghostkey",
                                            class: "block text-[11px] font-medium text-text-muted mb-1",
                                            {t("Minimum listing GhostKey")}
                                        }
                                        select {
                                            id: "explore-min-listing-ghostkey",
                                            name: "min_listing_ghostkey_usd",
                                            class: "w-full px-2.5 py-1.5 bg-panel border border-border rounded-lg text-xs text-text focus:outline-none focus:border-accent",
                                            value: "{filter_prefs.min_listing_ghostkey_usd}",
                                            onchange: move |evt| {
                                                if let Ok(v) = evt.value().parse::<u32>() {
                                                    let mut next = DIRECTORY_FILTER_PREFS.peek().clone();
                                                    next.min_listing_ghostkey_usd = v;
                                                    set_directory_filter_prefs(next);
                                                }
                                            },
                                            option { value: "0", {t("Any")} }
                                            option { value: "1", {t("≥ $1")} }
                                            option { value: "5", {t("≥ $5")} }
                                            option { value: "10", {t("≥ $10")} }
                                            option { value: "25", {t("≥ $25")} }
                                            option { value: "50", {t("≥ $50")} }
                                        }
                                    }
                                }
                                label { class: "flex items-center gap-2 cursor-pointer",
                                    input {
                                        id: "explore-listing-require-ghostkey",
                                        name: "listing_require_ghostkey",
                                        r#type: "checkbox",
                                        class: "w-3.5 h-3.5 rounded border-border accent-accent",
                                        checked: filter_prefs.listing_require_ghostkey,
                                        onchange: move |evt| {
                                            let mut next = DIRECTORY_FILTER_PREFS.peek().clone();
                                            next.listing_require_ghostkey = evt.checked();
                                            set_directory_filter_prefs(next);
                                        },
                                    }
                                    span { class: "text-xs text-text-muted",
                                        {t("Require a verified GhostKey on forum listings (hide PoW-only forums)")}
                                    }
                                }
                                if !filter_prefs.listing_require_ghostkey
                                    && filter_prefs.min_listing_pow_bits as u32 > LISTING_POW_BITS
                                    && filter_prefs.min_listing_ghostkey_usd > 0
                                {
                                    p { class: "text-[11px] text-accent",
                                        {tf(
                                            "Matching rule: PoW ≥ {bits}b OR GhostKey ≥ ${usd}",
                                            &[
                                                ("bits", &filter_prefs.min_listing_pow_bits.to_string()),
                                                ("usd", &filter_prefs.min_listing_ghostkey_usd.to_string()),
                                            ],
                                        )}
                                    }
                                }
                            }

                            // Activity ping quality filter
                            div { class: "rounded-lg bg-surface border border-border p-3 space-y-2.5",
                                p { class: "text-xs font-semibold text-text",
                                    {t("Activity ping quality filter")}
                                }
                                p { class: "text-[11px] text-text-muted",
                                    {t("Controls which user activity pings count toward 7d/30d scores and Minimum activity.")}
                                }
                                div { class: "grid grid-cols-1 sm:grid-cols-2 gap-2.5",
                                    div {
                                        label {
                                            r#for: "explore-min-ping-pow",
                                            class: "block text-[11px] font-medium text-text-muted mb-1",
                                            {t("Minimum ping PoW")}
                                        }
                                        select {
                                            id: "explore-min-ping-pow",
                                            name: "min_ping_pow_bits",
                                            class: "w-full px-2.5 py-1.5 bg-panel border border-border rounded-lg text-xs text-text focus:outline-none focus:border-accent",
                                            value: "{filter_prefs.min_ping_pow_bits}",
                                            onchange: move |evt| {
                                                if let Ok(v) = evt.value().parse::<u8>() {
                                                    let mut next = DIRECTORY_FILTER_PREFS.peek().clone();
                                                    next.min_ping_pow_bits = v;
                                                    set_directory_filter_prefs(next);
                                                }
                                            },
                                            option { value: "16", {t("Any (≥ 16 bits)")} }
                                            option { value: "18", {t("≥ 18 bits")} }
                                            option { value: "20", {t("≥ 20 bits")} }
                                            option { value: "22", {t("≥ 22 bits")} }
                                        }
                                    }
                                    div {
                                        label {
                                            r#for: "explore-min-ping-ghostkey",
                                            class: "block text-[11px] font-medium text-text-muted mb-1",
                                            {t("Minimum ping GhostKey")}
                                        }
                                        select {
                                            id: "explore-min-ping-ghostkey",
                                            name: "min_ping_ghostkey_usd",
                                            class: "w-full px-2.5 py-1.5 bg-panel border border-border rounded-lg text-xs text-text focus:outline-none focus:border-accent",
                                            value: "{filter_prefs.min_ping_ghostkey_usd}",
                                            onchange: move |evt| {
                                                if let Ok(v) = evt.value().parse::<u32>() {
                                                    let mut next = DIRECTORY_FILTER_PREFS.peek().clone();
                                                    next.min_ping_ghostkey_usd = v;
                                                    set_directory_filter_prefs(next);
                                                }
                                            },
                                            option { value: "0", {t("Any")} }
                                            option { value: "1", {t("≥ $1")} }
                                            option { value: "5", {t("≥ $5")} }
                                            option { value: "10", {t("≥ $10")} }
                                            option { value: "25", {t("≥ $25")} }
                                        }
                                    }
                                }
                                label { class: "flex items-center gap-2 cursor-pointer",
                                    input {
                                        id: "explore-ping-require-ghostkey",
                                        name: "ping_require_ghostkey",
                                        r#type: "checkbox",
                                        class: "w-3.5 h-3.5 rounded border-border accent-accent",
                                        checked: filter_prefs.ping_require_ghostkey,
                                        onchange: move |evt| {
                                            let mut next = DIRECTORY_FILTER_PREFS.peek().clone();
                                            next.ping_require_ghostkey = evt.checked();
                                            set_directory_filter_prefs(next);
                                        },
                                    }
                                    span { class: "text-xs text-text-muted",
                                        {t("Count only GhostKey-verified activity pings")}
                                    }
                                }
                                if !filter_prefs.ping_require_ghostkey
                                    && filter_prefs.min_ping_pow_bits as u32 > PING_POW_BITS
                                    && filter_prefs.min_ping_ghostkey_usd > 0
                                {
                                    p { class: "text-[11px] text-accent",
                                        {tf(
                                            "Matching rule: PoW ≥ {bits}b OR GhostKey ≥ ${usd}",
                                            &[
                                                ("bits", &filter_prefs.min_ping_pow_bits.to_string()),
                                                ("usd", &filter_prefs.min_ping_ghostkey_usd.to_string()),
                                            ],
                                        )}
                                    }
                                }
                            }
                        }

                        // Note pointing outgoing activity sharing to Identities & Forum Settings
                        p { class: "text-[11px] text-text-muted",
                            {t("Your outgoing activity sharing defaults live under Identities (Device settings), with per-forum overrides in Forum Settings.")}
                        }

                        // Hidden boards (Blacklist)
                        div { class: "border-t border-border/60 pt-4 space-y-3",
                            div { class: "flex items-center justify-between gap-2",
                                h4 { class: "text-sm font-semibold text-text inline-flex items-center gap-1.5",
                                    Ld { icon: LdEyeOff, size: 15, class: "text-accent" }
                                    span { {t("Hidden forums (Blacklist)")} }
                                }
                                if hidden_count > 0 {
                                    span { class: "px-2 py-0.5 rounded-full bg-surface border border-border text-[11px] text-text-muted",
                                        "{hidden_count}"
                                    }
                                }
                            }
                            div { class: "space-y-2",
                                label {
                                    r#for: "explore-blacklist-input",
                                    class: "block text-xs font-medium text-text-muted",
                                    {t("Add a forum to hide by ID or link")}
                                }
                                div { class: "flex items-center gap-2",
                                    input {
                                        id: "explore-blacklist-input",
                                        name: "blacklist_board",
                                        r#type: "text",
                                        class: "flex-1 min-w-0 px-3 py-1.5 rounded-lg bg-surface border border-border text-xs sm:text-sm text-text placeholder:text-text-muted font-mono focus:outline-none focus:border-accent",
                                        placeholder: t("Forum ID (base58) or /forum/… link"),
                                        value: "{blacklist_input}",
                                        oninput: move |evt| {
                                            blacklist_input.set(evt.value());
                                            blacklist_error.set(None);
                                        },
                                        onkeydown: {
                                            let mut add_on_enter = add_blacklist_entry;
                                            move |evt: KeyboardEvent| {
                                                if evt.key() == Key::Enter {
                                                    evt.prevent_default();
                                                    add_on_enter();
                                                }
                                            }
                                        },
                                    }
                                    button {
                                        r#type: "button",
                                        class: "px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs sm:text-sm font-medium transition-colors flex-shrink-0",
                                        onclick: move |_| add_blacklist_entry(),
                                        {t("Add")}
                                    }
                                }
                                if let Some(err) = blacklist_error.read().as_ref() {
                                    p { class: "text-xs text-red-400", "{err}" }
                                }
                            }

                            div { class: "space-y-2",
                                if hidden_boards.is_empty() {
                                    p { class: "text-xs sm:text-sm text-text-muted",
                                        {t("No hidden forums. Click the eye-off icon on any forum in Explore or paste its ID above.")}
                                    }
                                } else {
                                    for (bid, saved_label) in hidden_boards.iter() {
                                        {
                                            let bid_remove = bid.clone();
                                            let live_name = DIRECTORY_STATE
                                                .read()
                                                .entries
                                                .iter()
                                                .find(|e| bs58::encode(e.listing.board_owner).into_string() == *bid)
                                                .map(|e| e.listing.name.clone());
                                            let display_label = live_name
                                                .filter(|s| !s.is_empty())
                                                .or_else(|| (!saved_label.is_empty()).then(|| saved_label.clone()))
                                                .unwrap_or_else(|| t("Hidden forum"));
                                            let short_id = format_short_board_id(bid);
                                            rsx! {
                                                div {
                                                    key: "hidden-{bid}",
                                                    class: "flex items-center justify-between gap-3 px-3 py-2 rounded-lg bg-surface border border-border",
                                                    div { class: "min-w-0",
                                                        p { class: "text-sm font-medium text-text truncate", "{display_label}" }
                                                        p {
                                                            class: "text-xs font-mono text-text-muted truncate",
                                                            title: "{bid}",
                                                            "{short_id}"
                                                        }
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        class: "px-2.5 py-1 rounded-lg bg-panel hover:bg-surface-hover border border-border text-xs font-medium text-accent transition-colors flex-shrink-0",
                                                        onclick: move |_| {
                                                            unhide_directory_board(&bid_remove);
                                                            crate::components::app::toasts::show(t("Forum restored to Explore."));
                                                        },
                                                        {t("Remove")}
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    div { class: "px-5 py-3 border-t border-border flex justify-end flex-shrink-0",
                        button {
                            r#type: "button",
                            class: "px-4 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-sm text-text transition-colors",
                            onclick: move |_| blacklist_modal_open.set(false),
                            {t("Close")}
                        }
                    }
                }
            }
        }
        if *EXPLORE_INFO_MODAL.read() {
            div {
                class: "fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4",
                role: "dialog",
                aria_modal: "true",
                tabindex: "0",
                onmounted: move |evt| {
                    spawn(async move {
                        let _ = evt.set_focus(true).await;
                    });
                },
                onkeydown: move |evt: KeyboardEvent| {
                    if evt.key() == Key::Escape {
                        evt.prevent_default();
                        *EXPLORE_INFO_MODAL.write() = false;
                    }
                },
                onclick: move |_| *EXPLORE_INFO_MODAL.write() = false,
                div {
                    class: "w-full max-w-lg max-h-[85vh] flex flex-col rounded-xl bg-panel border border-border shadow-xl overflow-hidden",
                    onclick: move |evt| evt.stop_propagation(),
                    div { class: "px-5 py-3.5 border-b border-border flex items-center justify-between gap-2 flex-shrink-0",
                        h3 { class: "text-base font-semibold text-text flex items-center gap-2",
                            Ld { icon: LdInfo, size: 16, class: "text-accent flex-shrink-0" }
                            span { {t("How Explore works")} }
                        }
                        button {
                            r#type: "button",
                            class: "p-1 rounded text-text-muted hover:text-text hover:bg-surface transition-colors",
                            title: t("Close"),
                            aria_label: t("Close"),
                            onclick: move |_| *EXPLORE_INFO_MODAL.write() = false,
                            Ld { icon: LdX, size: 16 }
                        }
                    }
                    div { class: "px-5 py-4 overflow-y-auto space-y-3.5 text-xs sm:text-sm text-text-muted leading-relaxed",
                        p { class: "text-text",
                            {t("Explore is a decentralized, permissionless directory stored on Freenet. There is no central server, curator, or operator deciding which forums appear.")}
                        }
                        div { class: "rounded-lg bg-surface border border-border p-3 space-y-1",
                            p { class: "text-xs sm:text-sm font-semibold text-text",
                                {t("Which forums appear here?")}
                            }
                            p {
                                {t("Only public forums whose owner explicitly chose to publish them to Explore (in Forum Settings). Creating a public forum does not list it automatically, and private encrypted forums never appear here.")}
                            }
                        }
                        div { class: "rounded-lg bg-surface border border-border p-3 space-y-1",
                            p { class: "text-xs sm:text-sm font-semibold text-text",
                                {t("Browsing vs. joining")}
                            }
                            p {
                                {t("Clicking any forum opens a read-only preview first. Depending on the forum's entry policy, you can either join openly (with Proof-of-Work or GhostKey) or enter using an invite link from a member.")}
                            }
                        }
                        div { class: "rounded-lg bg-surface border border-border p-3 space-y-1",
                            p { class: "text-xs sm:text-sm font-semibold text-text",
                                {t("Activity, ranking & anti-spam")}
                            }
                            p {
                                {t("Active Now and Top (30d) reflect voluntary, privacy-respecting activity pings from users who keep activity sharing enabled (configurable in Identities and per-forum Settings). Listings require Proof-of-Work and can optionally include a GhostKey attestation.")}
                            }
                        }
                        div { class: "rounded-lg bg-surface border border-border p-3 space-y-1",
                            p { class: "text-xs sm:text-sm font-semibold text-text",
                                {t("Local filters & hidden forums")}
                            }
                            p {
                                {t("Everything in Filters & Settings — minimum PoW/GhostKey thresholds, weighted ranking, and your hidden forums list — is stored only on this device and affects only what you see.")}
                            }
                        }
                    }
                    div { class: "px-5 py-3 border-t border-border flex justify-end flex-shrink-0",
                        button {
                            r#type: "button",
                            class: "px-4 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-sm text-text transition-colors",
                            onclick: move |_| *EXPLORE_INFO_MODAL.write() = false,
                            {t("Close")}
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_directory_core::{
        DirectoryActivityPingV1, DirectoryListingV1, DirectoryParametersV1, SigningKeySet,
        HYBRID_DEFAULT,
    };

    fn make_entry(
        seed: u8,
        name: &str,
        updated_at: i64,
        listing_pow_bits: u32,
        ping_specs: &[(i64, u32)],
    ) -> (DirectoryBoardEntryV1, DirectoryParametersV1) {
        let params = DirectoryParametersV1::new("test-explore-filters");
        let sk = SigningKeySet::from_seed(&[seed; 32], HYBRID_DEFAULT).expect("sk");
        let vk = sk.verifying_keys();
        let listing = DirectoryListingV1::new_signed_with_options(
            &params,
            vk,
            &sk,
            name.to_string(),
            String::new(),
            String::new(),
            updated_at,
            updated_at,
            1,
            false,
            listing_pow_bits,
            None,
            None,
        )
        .expect("signed listing");
        let owner = listing.board_owner;
        let pings = ping_specs
            .iter()
            .enumerate()
            .map(|(idx, &(ts, bits))| {
                let author = [idx as u8 + 1; 32];
                DirectoryActivityPingV1::new_with_options(
                    &params,
                    owner,
                    &author,
                    ts,
                    bits,
                    None,
                    None,
                )
                .expect("ping")
            })
            .collect();
        (
            DirectoryBoardEntryV1 {
                listing,
                recent_pings: pings,
            },
            params,
        )
    }

    #[test]
    fn quality_threshold_supports_pow_ghostkey_or_and_require_modes() {
        // Default: 18b PoW passes with no GK
        assert!(passes_quality_threshold(18, None, 18, 18, 0, false));
        // Higher PoW only
        assert!(!passes_quality_threshold(18, None, 22, 18, 0, false));
        assert!(passes_quality_threshold(22, None, 22, 18, 0, false));
        // GhostKey minimum only (baseline PoW): requires GK >= $5
        assert!(!passes_quality_threshold(24, None, 18, 18, 5, false));
        assert!(!passes_quality_threshold(18, Some(1), 18, 18, 5, false));
        assert!(passes_quality_threshold(18, Some(5), 18, 18, 5, false));
        // Both elevated without require_gk => OR logic (PoW >= 22 OR GK >= $5)
        assert!(passes_quality_threshold(22, None, 22, 18, 5, false));
        assert!(passes_quality_threshold(18, Some(5), 22, 18, 5, false));
        assert!(!passes_quality_threshold(20, Some(1), 22, 18, 5, false));
        // Require GhostKey => AND logic (PoW >= 22 AND GK >= $5)
        assert!(!passes_quality_threshold(24, None, 22, 18, 5, true));
        assert!(!passes_quality_threshold(18, Some(10), 22, 18, 5, true));
        assert!(passes_quality_threshold(22, Some(5), 22, 18, 5, true));
    }

    #[test]
    fn evaluate_filters_min_matching_pings_and_inactive_30d() {
        let now = 100 * MS_PER_DAY;
        let ref_day = 100u32;
        let (new_no_pings, params) = make_entry(1, "Brand New", now - MS_PER_DAY, 18, &[]);
        let (old_inactive, _) = make_entry(2, "Abandoned", now - 45 * MS_PER_DAY, 18, &[]);
        let (active_low_pow, _) = make_entry(
            3,
            "Active",
            now - 5 * MS_PER_DAY,
            18,
            &[(now - MS_PER_DAY, 16), (now - 1000, 18)],
        );

        let def = DirectoryFilterPrefsV1::default();
        assert!(evaluate_entry(&new_no_pings, &params, &def, ref_day, now).is_some());
        assert!(evaluate_entry(&old_inactive, &params, &def, ref_day, now).is_some());

        // Hide inactive (>30d) hides abandoned forum while keeping brand-new & active
        let mut hide_old = def.clone();
        hide_old.hide_inactive_30d = true;
        assert!(evaluate_entry(&new_no_pings, &params, &hide_old, ref_day, now).is_some());
        assert!(evaluate_entry(&old_inactive, &params, &hide_old, ref_day, now).is_none());

        // Min matching pings (30d) >= 1 hides newly listed 0-ping forum
        let mut min_pings = def.clone();
        min_pings.min_matching_pings_30d = 1;
        assert!(evaluate_entry(&new_no_pings, &params, &min_pings, ref_day, now).is_none());
        let eval_active = evaluate_entry(&active_low_pow, &params, &min_pings, ref_day, now)
            .expect("active passes");
        assert_eq!(eval_active.score_30d, 2);

        // Raising min ping PoW to 18b filters out the 16b ping, leaving only 1 matching ping
        min_pings.min_ping_pow_bits = 18;
        min_pings.min_matching_pings_30d = 2;
        assert!(evaluate_entry(&active_low_pow, &params, &min_pings, ref_day, now).is_none());
        min_pings.min_matching_pings_30d = 1;
        let eval_strict = evaluate_entry(&active_low_pow, &params, &min_pings, ref_day, now)
            .expect("active still has 1 matching 18b ping");
        assert_eq!(eval_strict.score_30d, 1);
    }

    #[test]
    fn ghostkey_cap_and_weighted_ranking_work() {
        let now = 100 * MS_PER_DAY;
        let (e1, _) = make_entry(10, "Board A", now - 1000, 18, &[]);
        let (e2, _) = make_entry(11, "Board B", now - 2000, 18, &[]);
        let (e3, _) = make_entry(12, "Board C", now - 3000, 18, &[]);
        let (e4, _) = make_entry(13, "Board D", now - 4000, 18, &[]);

        let mk = |entry: DirectoryBoardEntryV1, fp: Option<[u8; 8]>, usd: Option<u32>, score_30d: usize, w30: u64, lw: u64| EvaluatedEntry {
            last_activity_at: entry.listing.updated_at,
            entry,
            listing_pow_bits: 18,
            listing_gk_usd: usd,
            listing_gk_fp: fp,
            score_7d: score_30d,
            score_30d,
            active_days_30d: score_30d.min(2),
            weighted_score_7d: w30,
            weighted_score_30d: w30,
            listing_weight: lw,
            pow_eval: PowSignalEvaluation {
                status: PowSignalStatus::Normal,
                deboost_units: 0,
                defend_units: 0,
                threshold_units: fora_pow_signal_core::BASE_CONTEST_FLOOR_UNITS,
                deboost_ballots: 0,
                defend_ballots: 0,
            },
        };

        let items = vec![
            mk(e1, Some([1u8; 8]), Some(1), 5, 5, 3),
            mk(e2, Some([1u8; 8]), Some(1), 4, 4, 3),
            mk(e3, Some([1u8; 8]), Some(1), 3, 3, 3),
            mk(e4, Some([2u8; 8]), Some(50), 2, 100, 52),
        ];

        // Default unweighted ranking: Board A (5) > Board B (4) > Board C (3) > Board D (2)
        // With max_per_ghostkey = 2, Board C (3rd from fp-same) is dropped!
        let mut prefs = DirectoryFilterPrefsV1 {
            max_per_ghostkey: 2,
            ..Default::default()
        };
        let unweighted = rank_top_30d(&items, &prefs);
        let names: Vec<&str> = unweighted.iter().map(|i| i.entry.listing.name.as_str()).collect();
        assert_eq!(names, vec!["Board A", "Board B", "Board D"]);

        // Weighted ranking ON: Board D (weight 152) jumps to #1 ahead of Board A (weight 8)!
        prefs.weighted_ranking = true;
        prefs.max_per_ghostkey = 3;
        let weighted = rank_top_30d(&items, &prefs);
        assert_eq!(weighted[0].entry.listing.name, "Board D");
        assert_eq!(weighted.len(), 4);
    }

    #[test]
    fn format_short_board_id_is_utf8_safe() {
        assert_eq!(format_short_board_id("日本語テスト掲示板"), "日本語テスト掲示板");
        assert_eq!(
            format_short_board_id("🚀🌟✨🔥💧🌊🌍🌕⭐🎯🎨🎭🎪🎫🎬🎮🎲🎳"),
            "🚀🌟✨🔥💧🌊🌍🌕…🎪🎫🎬🎮🎲🎳"
        );
        assert_eq!(
            format_short_board_id("BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW"),
            "BvbQPohf…dyaLMW"
        );
    }

    #[test]
    fn starred_and_joined_forums_are_never_collapsed_by_pow_deboost() {
        assert!(should_collapse_deboosted_forum(
            true,
            PowSignalStatus::Deboosted,
            false,
            false
        ));
        assert!(!should_collapse_deboosted_forum(
            true,
            PowSignalStatus::Deboosted,
            true,
            false
        ));
        assert!(!should_collapse_deboosted_forum(
            true,
            PowSignalStatus::Deboosted,
            false,
            true
        ));
        assert!(!should_collapse_deboosted_forum(
            false,
            PowSignalStatus::Deboosted,
            false,
            false
        ));
        assert!(!should_collapse_deboosted_forum(
            true,
            PowSignalStatus::Contested,
            false,
            false
        ));
    }
}

fn should_collapse_deboosted_forum(
    pow_signal_filter: bool,
    status: PowSignalStatus,
    already_joined: bool,
    is_starred: bool,
) -> bool {
    pow_signal_filter
        && status == PowSignalStatus::Deboosted
        && !already_joined
        && !is_starred
}
