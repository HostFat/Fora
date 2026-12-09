//! Dedicated view for contract-enforced ephemeral discussions (`#/forum/:board_id/ephemeral/:topic_id`)
//! plus the owner/admin Ephemeral Policy configuration panel for Forum Settings.

use crate::components::app::ephemeral_contract::{
    decode_ephemeral_text, effective_policy, ensure_board_ephemeral_loaded,
    ensure_topic_ephemeral_loaded, ephemeral_reg_entry, format_remaining_ttl,
    send_ephemeral_cleanup_tick, send_ephemeral_reply, set_ephemeral_policy, EPHEMERAL_TOPICS,
};
use crate::components::app::{Route, BOARDS, CURRENT_BOARD, READING_WIDTH};
use crate::components::conversation::image_composer::RichMessageBody;
use crate::components::file_attachments::{AttachFileButton, AttestationCard, FileAttachmentCards};
use crate::components::icons::Ld;
use crate::components::topic_view::helpers::{format_full_time, format_time, short_id};
use crate::i18n::{t, tf};
use crate::util::avatar::member_avatar_url;
use crate::util::mentions::MentionDirectory;
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{LdClock, LdHome, LdTrash2};
use fora_core::board_state::member::MemberId;
use fora_core::board_state::message::MessageId;
use fora_core::crypto::KeySetId;
use fora_ephemeral_core::EphemeralModeV1;

const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 24 * HOUR_MS;

pub const EPHEMERAL_TTL_PRESETS: &[(i64, &str)] = &[
    (0, "Permanent (no expiration)"),
    (24 * HOUR_MS, "24 hours"),
    (3 * DAY_MS, "3 days"),
    (7 * DAY_MS, "7 days"),
    (14 * DAY_MS, "14 days"),
    (30 * DAY_MS, "30 days"),
    (90 * DAY_MS, "90 days"),
];

pub fn mode_label(mode: EphemeralModeV1) -> String {
    match mode {
        EphemeralModeV1::TopicFromCreation => t("Whole topic expires after creation"),
        EphemeralModeV1::TopicFromInactivity => t("Whole topic expires after inactivity"),
        EphemeralModeV1::PerMessage => t("Each reply expires after TTL"),
    }
}

pub fn mode_to_str(mode: EphemeralModeV1) -> &'static str {
    match mode {
        EphemeralModeV1::TopicFromCreation => "creation",
        EphemeralModeV1::TopicFromInactivity => "inactivity",
        EphemeralModeV1::PerMessage => "per_message",
    }
}

pub fn str_to_mode(s: &str) -> EphemeralModeV1 {
    match s {
        "inactivity" => EphemeralModeV1::TopicFromInactivity,
        "per_message" => EphemeralModeV1::PerMessage,
        _ => EphemeralModeV1::TopicFromCreation,
    }
}

fn decode_msg_id(raw: &str) -> Option<MessageId> {
    let bytes = bs58::decode(raw).into_vec().ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(MessageId::from_bytes(arr))
}

#[component]
pub fn EphemeralTopicView(board_id: String, topic_id: String) -> Element {
    let navigator = navigator();
    let mut reply_text = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut tick_busy = use_signal(|| false);

    let tid_opt = decode_msg_id(&topic_id);
    let board = use_memo(move || {
        let key = CURRENT_BOARD.read().owner_key?;
        BOARDS.read().map.get(&key).cloned()
    });
    let mention_dir_memo = use_memo(move || {
        board
            .read()
            .as_ref()
            .map(MentionDirectory::from_board)
            .unwrap_or_default()
    });

    use_effect(move || {
        if let Some(bd) = board.read().as_ref() {
            ensure_board_ephemeral_loaded(bd.owner_vk);
            if let Some(tid) = tid_opt {
                if let Some(reg) = ephemeral_reg_entry(bd.owner_vk, tid) {
                    ensure_topic_ephemeral_loaded(bd.owner_vk, &reg);
                }
            }
        }
    });

    let Some(tid) = tid_opt else {
        return rsx! {
            div { class: "max-w-3xl mx-auto px-4 py-8 text-red-400",
                {t("The topic id in this link is not valid.")}
            }
        };
    };
    let Some(board_data) = board.read().clone() else {
        return rsx! {
            div { class: "max-w-3xl mx-auto px-4 py-8 text-text-muted",
                {t("Loading forum…")}
            }
        };
    };

    let owner = board_data.owner_vk;
    let width_class = READING_WIDTH.read().container_class();
    let self_id = MemberId::from(&board_data.self_sk.verifying_key());
    let can_reply = !board_data.spectator && board_data.may_write_content();
    let images_allowed =
        board_data.board_state.configuration.configuration.max_images_per_message > 0;
    let now = fora_core::board_state::rate_limit::system_time_ms(
        crate::util::get_current_system_time(),
    );

    let reg = ephemeral_reg_entry(owner, tid);
    let state_opt = EPHEMERAL_TOPICS.read().get(&(owner, tid)).cloned();

    let Some(reg_entry) = reg else {
        return rsx! {
            div { class: "{width_class} py-6 space-y-4",
                div { class: "rounded-xl border border-amber-500/35 bg-amber-500/10 p-5 space-y-2",
                    div { class: "flex items-center gap-2 text-amber-500 font-semibold text-sm",
                        Ld { icon: LdClock, size: 16 }
                        span { {t("Ephemeral discussion expired or not found")} }
                    }
                    p { class: "text-xs text-text-muted",
                        {t("This ephemeral topic may have reached its contract-enforced expiration time and been purged.")}
                    }
                    button {
                        r#type: "button",
                        class: "px-3 py-1.5 rounded-lg border border-border bg-panel hover:bg-surface text-xs text-text",
                        onclick: move |_| {
                            navigator.push(Route::Posts {
                                board_id: board_id.clone(),
                            });
                        },
                        {t("← Back to forum")}
                    }
                }
            }
        };
    };

    let expires_at = match reg_entry.mode {
        EphemeralModeV1::TopicFromCreation => reg_entry.created_at_ms.saturating_add(reg_entry.ttl_ms),
        EphemeralModeV1::TopicFromInactivity | EphemeralModeV1::PerMessage => {
            let last = state_opt
                .as_ref()
                .map(|s| s.last_activity_ms.max(reg_entry.last_activity_ms))
                .unwrap_or(reg_entry.last_activity_ms);
            last.saturating_add(reg_entry.ttl_ms)
        }
    };
    let is_expired = state_opt.as_ref().is_some_and(|s| s.expired)
        || reg_entry.is_expired_at(now);
    let can_tick = !board_data.spectator
        && (board_data.owner_key().key_set_id() == owner
            || *self_id.as_bytes() == reg_entry.author_id);

    let title_str = state_opt
        .as_ref()
        .and_then(|s| s.op.as_ref())
        .and_then(|op| decode_ephemeral_text(&board_data, &op.title))
        .or_else(|| decode_ephemeral_text(&board_data, &reg_entry.title))
        .unwrap_or_else(|| t("Untitled"));

    let mention_dir = mention_dir_memo.read();

    rsx! {
        div { class: "flex-1 min-h-0 w-full overflow-y-auto",
            div { class: "{width_class} py-4 space-y-4",
                // Breadcrumb
                div { class: "flex items-center justify-between gap-2 flex-wrap text-xs",
                    button {
                        r#type: "button",
                        class: "inline-flex items-center gap-1.5 text-text-muted hover:text-accent transition-colors",
                        onclick: {
                            let bid = board_id.clone();
                            move |_| {
                                navigator.push(Route::Posts {
                                    board_id: bid.clone(),
                                });
                            }
                        },
                        Ld { icon: LdHome, size: 14, class: "text-accent" }
                        span { {t("Back to forum")} }
                    }
                    if can_tick && !is_expired {
                        button {
                            r#type: "button",
                            disabled: *tick_busy.read(),
                            class: "inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-amber-500/40 bg-amber-500/10 hover:bg-amber-500/20 text-amber-500 text-xs font-medium transition-colors",
                            onclick: {
                                let reg_tick = reg_entry.clone();
                                move |_| {
                                    if *tick_busy.peek() {
                                        return;
                                    }
                                    let reg_c = reg_tick.clone();
                                    tick_busy.set(true);
                                    spawn(async move {
                                        match send_ephemeral_cleanup_tick(owner, reg_c).await {
                                            Ok(()) => crate::components::app::toasts::show(t(
                                                "Ephemeral cleanup tick applied by contract.",
                                            )),
                                            Err(err) => crate::components::app::toasts::show_error(err),
                                        }
                                        tick_busy.set(false);
                                    });
                                }
                            },
                            Ld { icon: LdTrash2, size: 12 }
                            span { {t("Purge expired now")} }
                        }
                    }
                }

                // Contract-enforced ephemeral banner
                div { class: "rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 flex items-center justify-between gap-3 flex-wrap text-xs",
                    div { class: "flex items-center gap-2 min-w-0",
                        Ld { icon: LdClock, size: 16, class: "text-amber-500 flex-shrink-0" }
                        div { class: "min-w-0",
                            div { class: "font-semibold text-amber-500",
                                {t("Contract-enforced ephemeral discussion")}
                            }
                            div { class: "text-text-muted",
                                "{mode_label(reg_entry.mode)}"
                                if reg_entry.keep_op_forever && reg_entry.mode == EphemeralModeV1::PerMessage {
                                    " · " {t("OP stays permanently")}
                                }
                            }
                        }
                    }
                    span { class: "px-2.5 py-1 rounded-full bg-panel border border-amber-500/40 text-amber-500 font-semibold",
                        if reg_entry.keep_op_forever && reg_entry.mode == EphemeralModeV1::PerMessage {
                            {tf("Replies TTL: {ttl}", &[("ttl", &format_remaining_ttl(now + reg_entry.ttl_ms, now))])}
                        } else {
                            {tf("Expires in: {ttl}", &[("ttl", &format_remaining_ttl(expires_at, now))])}
                        }
                    }
                }

                if is_expired {
                    div { class: "rounded-xl border border-border bg-panel p-6 text-center space-y-2",
                        p { class: "text-sm font-semibold text-text",
                            {t("This ephemeral discussion has expired and been purged by the contract.")}
                        }
                        p { class: "text-xs text-text-muted",
                            {t("All expired content has been deterministically removed from the CRDT state.")}
                        }
                    }
                } else {
                    // Thread container
                    div { class: "border border-border rounded-xl bg-panel divide-y divide-border/70 overflow-hidden",
                        div { class: "bg-thread-head px-4 py-2.5",
                            h1 { class: "text-sm sm:text-base font-bold text-text break-words",
                                "{title_str}"
                            }
                        }

                        // OP
                        if let Some(op) = state_opt.as_ref().and_then(|s| s.op.as_ref()) {
                            {
                                let op_member = MemberId::from_bytes(op.author_id);
                                let op_author = board_data
                                    .display_nickname(op_member)
                                    .unwrap_or_else(|| short_id(op_member));
                                let op_avatar = member_avatar_url(&board_data, op_member);
                                let raw_body = decode_ephemeral_text(&board_data, &op.body)
                                    .unwrap_or_default();
                                let (no_files, op_files) =
                                    crate::components::app::file_contract::extract_file_tokens_with_flags(&raw_body);
                                let (clean, op_atts) =
                                    crate::components::app::attestation_contract::extract_verified_attestation_tokens(&no_files);
                                let html = mention_dir.render_html(&clean, Some(self_id));
                                rsx! {
                                    div { class: "p-4 space-y-2.5",
                                        div { class: "flex items-center gap-2 text-xs",
                                            img { src: "{op_avatar}", alt: "", class: "w-7 h-7 rounded-full object-cover" }
                                            span { class: "font-semibold text-accent", "{op_author}" }
                                            span { class: "px-1.5 py-0.5 rounded bg-accent/15 text-accent text-[10px] font-medium", {t("OP")} }
                                            span { class: "text-text-muted", title: "{format_full_time(op.created_at_ms)}", "{format_time(op.created_at_ms)}" }
                                        }
                                        RichMessageBody { html, images: Vec::new(), auto_load: false }
                                        FileAttachmentCards { owner, attachments: op_files }
                                        for (idx, att) in op_atts.iter().enumerate() {
                                            div { key: "eph-op-att-{idx}", AttestationCard { payload: att.clone() } }
                                        }
                                    }
                                }
                            }
                        } else {
                            div { class: "p-4 text-xs text-text-muted",
                                {t("Loading ephemeral topic content…")}
                            }
                        }

                        // Live replies (filtering out any reply past TTL at `now`)
                        if let Some(st) = state_opt.as_ref() {
                            for rep in st.replies.iter().filter(|r| {
                                reg_entry.mode != EphemeralModeV1::PerMessage
                                    || now < r.created_at_ms.saturating_add(reg_entry.ttl_ms)
                            }) {
                                {
                                    let r_key = bs58::encode(rep.reply_id).into_string();
                                    let r_member = MemberId::from_bytes(rep.author_id);
                                    let r_author = board_data
                                        .display_nickname(r_member)
                                        .unwrap_or_else(|| short_id(r_member));
                                    let r_avatar = member_avatar_url(&board_data, r_member);
                                    let raw = decode_ephemeral_text(&board_data, &rep.body)
                                        .unwrap_or_default();
                                    let (no_files, r_files) =
                                        crate::components::app::file_contract::extract_file_tokens_with_flags(&raw);
                                    let (clean, r_atts) =
                                        crate::components::app::attestation_contract::extract_verified_attestation_tokens(&no_files);
                                    let html = mention_dir.render_html(&clean, Some(self_id));
                                    let r_exp = rep.created_at_ms.saturating_add(reg_entry.ttl_ms);
                                    rsx! {
                                        div { key: "eph-rep-{r_key}", class: "p-4 space-y-2 bg-surface/25",
                                            div { class: "flex items-center justify-between gap-2 text-xs",
                                                div { class: "flex items-center gap-2",
                                                    img { src: "{r_avatar}", alt: "", class: "w-6 h-6 rounded-full object-cover" }
                                                    span { class: "font-semibold text-accent", "{r_author}" }
                                                    span { class: "text-text-muted", title: "{format_full_time(rep.created_at_ms)}", "{format_time(rep.created_at_ms)}" }
                                                }
                                                if reg_entry.mode == EphemeralModeV1::PerMessage {
                                                    span { class: "text-[11px] text-amber-500 font-mono",
                                                        "⏱ {format_remaining_ttl(r_exp, now)}"
                                                    }
                                                }
                                            }
                                            RichMessageBody { html, images: Vec::new(), auto_load: false }
                                            FileAttachmentCards { owner, attachments: r_files }
                                            for (idx, att) in r_atts.iter().enumerate() {
                                                div { key: "eph-r-att-{r_key}-{idx}", AttestationCard { payload: att.clone() } }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Reply box
                    if can_reply {
                        div { class: "rounded-xl border border-border bg-panel p-3.5 space-y-2.5",
                            textarea {
                                class: "w-full min-h-24 px-3 py-2 rounded-lg bg-surface border border-border text-sm text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50 resize-y",
                                placeholder: t("Write an ephemeral reply…"),
                                value: "{reply_text}",
                                oninput: move |e| reply_text.set(e.value()),
                            }
                            div { class: "flex items-center justify-between gap-2 flex-wrap",
                                div { class: "flex items-center gap-2",
                                    if images_allowed {
                                        AttachFileButton {
                                            owner,
                                            input_id: "ephemeral-reply-file-input".to_string(),
                                            on_attached: move |token: String| {
                                                let mut cur = reply_text.peek().clone();
                                                if !cur.is_empty() && !cur.ends_with('\n') {
                                                    cur.push('\n');
                                                }
                                                cur.push_str(&token);
                                                cur.push('\n');
                                                reply_text.set(cur);
                                            },
                                        }
                                    }
                                }
                                button {
                                    r#type: "button",
                                    disabled: *busy.read() || reply_text.read().trim().is_empty(),
                                    class: "px-4 py-1.5 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-50 text-white text-xs font-semibold transition-colors",
                                    onclick: {
                                        let reg_send = reg_entry.clone();
                                        move |_| {
                                            if *busy.peek() {
                                                return;
                                            }
                                            let body = reply_text.peek().trim().to_string();
                                            if body.is_empty() {
                                                return;
                                            }
                                            let reg_c = reg_send.clone();
                                            busy.set(true);
                                            spawn(async move {
                                                match send_ephemeral_reply(owner, reg_c, body).await {
                                                    Ok(()) => reply_text.set(String::new()),
                                                    Err(err) => crate::components::app::toasts::show_error(err),
                                                }
                                                busy.set(false);
                                            });
                                        }
                                    },
                                    {if *busy.read() { t("Posting…") } else { t("Post reply") }}
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Owner/Admin configuration panel for contract-enforced ephemeral policies
/// (forum-wide default or per-section override), mounted inside Forum Settings.
#[component]
pub fn EphemeralPolicySettingsPanel(board_vk: KeySetId) -> Element {
    let mut section_choice = use_signal(String::new);
    let mut enabled = use_signal(|| false);
    let mut default_ttl = use_signal(|| 0i64);
    let mut max_ttl = use_signal(|| 0i64);
    let mut mode = use_signal(|| EphemeralModeV1::TopicFromCreation);
    let mut keep_op_forever = use_signal(|| false);
    let mut allow_author_opt_in = use_signal(|| true);
    let mut busy = use_signal(|| false);

    use_effect(move || {
        ensure_board_ephemeral_loaded(board_vk);
    });

    // Hydrate fields whenever selected scope changes
    use_effect(move || {
        let sec = decode_msg_id(&section_choice.read());
        let bd_opt = BOARDS.peek().map.get(&board_vk).cloned();
        if let Some(bd) = bd_opt {
            if let Some(pol) = effective_policy(&bd, sec) {
                enabled.set(pol.enabled);
                default_ttl.set(pol.default_ttl_ms.unwrap_or(0));
                max_ttl.set(pol.max_ttl_ms.unwrap_or(0));
                mode.set(pol.mode);
                keep_op_forever.set(pol.keep_op_forever);
                allow_author_opt_in.set(pol.allow_author_opt_in);
            } else {
                enabled.set(false);
                default_ttl.set(0);
                max_ttl.set(0);
                mode.set(EphemeralModeV1::TopicFromCreation);
                keep_op_forever.set(false);
                allow_author_opt_in.set(true);
            }
        }
    });

    let sections: Vec<(String, String)> = BOARDS
        .read()
        .map
        .get(&board_vk)
        .map(|bd| {
            bd.board_state
                .sections
                .sections
                .iter()
                .filter(|s| !s.section.deleted && !s.section.is_group)
                .map(|s| {
                    let id = bs58::encode(s.section.id.as_bytes()).into_string();
                    let label = crate::components::app::topic_contract::section_name(bd, &s.section.id)
                        .unwrap_or_else(|| s.section.name.clone());
                    (id, label)
                })
                .collect()
        })
        .unwrap_or_default();

    let cur_mode = *mode.read();

    rsx! {
        div { class: "rounded-xl border border-border/70 bg-bg/40 p-4 space-y-3",
            div { class: "flex items-center justify-between gap-2 flex-wrap",
                div { class: "flex items-center gap-1.5 text-sm font-semibold text-text",
                    Ld { icon: LdClock, size: 15, class: "text-amber-500" }
                    span { {t("Ephemeral Discussions (Contract-enforced TTL)")} }
                }
            }
            p { class: "text-xs text-text-muted leading-relaxed",
                {t("Configure automatic, contract-enforced expiration for this forum or specific sections. Topic authors can also enable expiration per discussion within your maximum limit.")}
            }

            div { class: "grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs",
                div { class: "space-y-1",
                    label { class: "font-semibold text-text-muted", {t("Apply to:")} }
                    select {
                        class: "w-full px-2.5 py-1.5 rounded-lg bg-surface border border-border text-text",
                        value: "{section_choice}",
                        onchange: move |e| section_choice.set(e.value()),
                        option { value: "", {t("Entire forum (default)")} }
                        for (sid, sname) in sections.iter() {
                            option { key: "eph-sec-{sid}", value: "{sid}", "{sname}" }
                        }
                    }
                }
                div { class: "space-y-1",
                    label { class: "font-semibold text-text-muted", {t("Expiration mode:")} }
                    select {
                        class: "w-full px-2.5 py-1.5 rounded-lg bg-surface border border-border text-text",
                        value: "{mode_to_str(cur_mode)}",
                        onchange: move |e| mode.set(str_to_mode(&e.value())),
                        option { value: "creation", {t("Whole topic expires after creation")} }
                        option { value: "inactivity", {t("Whole topic expires after inactivity")} }
                        option { value: "per_message", {t("Each reply expires after TTL")} }
                    }
                }
                div { class: "space-y-1",
                    label { class: "font-semibold text-text-muted", {t("Default TTL:")} }
                    select {
                        class: "w-full px-2.5 py-1.5 rounded-lg bg-surface border border-border text-text",
                        value: "{default_ttl}",
                        onchange: move |e| {
                            if let Ok(v) = e.value().parse::<i64>() {
                                default_ttl.set(v);
                                if v > 0 {
                                    enabled.set(true);
                                }
                            }
                        },
                        for (ms, lbl) in EPHEMERAL_TTL_PRESETS.iter() {
                            option { key: "def-ttl-{ms}", value: "{ms}", {t(lbl)} }
                        }
                    }
                }
                div { class: "space-y-1",
                    label { class: "font-semibold text-text-muted", {t("Maximum allowed TTL:")} }
                    select {
                        class: "w-full px-2.5 py-1.5 rounded-lg bg-surface border border-border text-text",
                        value: "{max_ttl}",
                        onchange: move |e| {
                            if let Ok(v) = e.value().parse::<i64>() {
                                max_ttl.set(v);
                                if v > 0 {
                                    enabled.set(true);
                                }
                            }
                        },
                        option { value: "0", {t("No maximum limit")} }
                        for (ms, lbl) in EPHEMERAL_TTL_PRESETS.iter().filter(|(ms, _)| *ms > 0) {
                            option { key: "max-ttl-{ms}", value: "{ms}", {t(lbl)} }
                        }
                    }
                }
            }

            div { class: "space-y-1.5 text-xs",
                if cur_mode == EphemeralModeV1::PerMessage {
                    label { class: "flex items-center gap-2 cursor-pointer text-text",
                        input {
                            r#type: "checkbox",
                            checked: *keep_op_forever.read(),
                            onchange: move |e| keep_op_forever.set(e.checked()),
                        }
                        span { {t("Keep original post (OP) permanently — only replies expire")} }
                    }
                }
                label { class: "flex items-center gap-2 cursor-pointer text-text",
                    input {
                        r#type: "checkbox",
                        checked: *allow_author_opt_in.read(),
                        onchange: move |e| allow_author_opt_in.set(e.checked()),
                    }
                    span { {t("Allow topic authors to activate expiration on individual discussions")} }
                }
            }

            button {
                r#type: "button",
                disabled: *busy.read(),
                class: "px-3.5 py-1.5 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-50 text-white text-xs font-semibold transition-colors",
                onclick: move |_| {
                    if *busy.peek() {
                        return;
                    }
                    let sec = decode_msg_id(&section_choice.peek());
                    let def_v = *default_ttl.peek();
                    let max_v = *max_ttl.peek();
                    let is_en = *enabled.peek() || def_v > 0 || max_v > 0;
                    let m = *mode.peek();
                    let keep_op = *keep_op_forever.peek() && m == EphemeralModeV1::PerMessage;
                    let opt_in = *allow_author_opt_in.peek();
                    busy.set(true);
                    spawn(async move {
                        match set_ephemeral_policy(
                            board_vk,
                            sec,
                            is_en,
                            (def_v > 0).then_some(def_v),
                            (max_v > 0).then_some(max_v),
                            m,
                            keep_op,
                            opt_in,
                        )
                        .await
                        {
                            Ok(()) => crate::components::app::toasts::show(t("Ephemeral policy saved.")),
                            Err(err) => crate::components::app::toasts::show_error(err),
                        }
                        busy.set(false);
                    });
                },
                {if *busy.read() { t("Saving…") } else { t("Save ephemeral policy") }}
            }
        }
    }
}
