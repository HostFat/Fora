//! `fora-cli` — Headless CLI for administering Fora boards on Freenet.
//!
//! Keeps its signing key strictly on local disk (`%APPDATA%\fora-cli\store.cbor`
//! or `~/.config/fora-cli/store.cbor`) and talks directly to the local Freenet
//! node's WebSocket API without touching browser storage or contract WASMs.

mod board;
mod client;
mod commands;
mod store;

use clap::{Args, Parser, Subcommand};
use client::{locate_contracts_dir, FreenetClient, DEFAULT_WS_URL};
use commands::roles::RolePermsInput;
use fora_core::board_state::topics::TopicFlagKind;
use std::path::PathBuf;
use store::default_state_dir;

#[derive(Parser)]
#[command(
    name = "fora-cli",
    version,
    about = "Headless CLI for managing Fora boards on Freenet (admin/agent automation)"
)]
struct Cli {
    /// Freenet node WebSocket API URL.
    #[arg(long, env = "FORA_WS_URL", default_value = DEFAULT_WS_URL, global = true)]
    ws_url: String,

    /// Directory containing local CLI identity & board credentials (never commit to git).
    #[arg(long, env = "FORA_CLI_DIR", global = true)]
    state_dir: Option<PathBuf>,

    /// Optional directory with contract `.wasm` files (auto-detects ui/public/contracts or uses built-in embedded WASMs).
    #[arg(long, env = "FORA_CONTRACTS_DIR", global = true)]
    contracts_dir: Option<PathBuf>,

    /// Emit structured JSON output instead of human-readable text.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Manage the local CLI agent identity key (kept strictly on disk).
    Identity {
        #[command(subcommand)]
        action: IdentityAction,
    },
    /// Join a Fora board using an invite link, invite file, or public open join.
    Join {
        /// Invite URL (`#/invite/...` or `#/join/...`) or raw base58 code.
        invite: Option<String>,
        /// Read invite URL/code from a local file (avoids shell/chat history).
        #[arg(long)]
        invite_file: Option<String>,
        /// Join a public open-join board directly by its base58 Board ID (or `#/forum/<ID>` URL).
        #[arg(long)]
        open_join: Option<String>,
        /// Nickname to publish to the board's profile shard.
        #[arg(long)]
        nickname: Option<String>,
    },
    /// Inspect board configuration, agent admin/kill-switch status, and members.
    Board {
        #[command(subcommand)]
        action: BoardAction,
    },
    /// Create section group headings.
    Group {
        #[command(subcommand)]
        action: GroupAction,
    },
    /// List, create, update, and delete board sections and groups.
    Section {
        #[command(subcommand)]
        action: SectionAction,
    },
    /// List, create, delete, assign, and revoke board roles.
    Role {
        #[command(subcommand)]
        action: RoleAction,
    },
    /// List, read, create, reply to, and moderate topics.
    Topic {
        #[command(subcommand)]
        action: TopicAction,
    },
    /// Invite, promote, ban, and unban board members.
    Member {
        #[command(subcommand)]
        action: MemberAction,
    },
    /// Inspect or update the board-wide top news banner (requires Owner or Admin with can_edit_news).
    News {
        #[command(subcommand)]
        action: NewsAction,
    },
}

#[derive(Subcommand)]
enum IdentityAction {
    /// Generate a fresh local CLI identity keypair on disk (idempotent unless --force).
    Init {
        #[arg(long, default_value = "ForaAssistant")]
        nickname: String,
        /// Overwrite any existing local identity store.
        #[arg(long)]
        force: bool,
    },
    /// Show the public Member ID, KeySet ID, and joined boards (never prints private keys).
    Show,
}

#[derive(Subcommand)]
enum BoardAction {
    /// Show live board info and whether the CLI agent is currently Admin / Revoked / Banned.
    Status {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
    },
    /// List members across all shards with nicknames and roles.
    Members {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
    },
}

#[derive(Subcommand)]
enum GroupAction {
    /// Create a top-level (or nested) group heading for organizing sections.
    Create {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        parent: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        icon: Option<String>,
        #[arg(long, default_value = "#6366f1")]
        color: String,
        #[arg(long)]
        sort_order: Option<i32>,
    },
}

#[derive(Subcommand)]
enum SectionAction {
    /// List all active groups and sections on a board.
    List {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
    },
    /// Create a new topic section (and publish its page-0 section contract).
    Create {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
        #[arg(long)]
        name: String,
        /// Optional parent group or section ID (hex).
        #[arg(long)]
        parent: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        icon: Option<String>,
        #[arg(long, default_value = "#6366f1")]
        color: String,
        /// Restrict posting/access to these role IDs (32-char hex; repeat flag for multiple).
        #[arg(long = "allow-role")]
        allow_roles: Vec<String>,
        /// Disable image attachments in this section.
        #[arg(long)]
        no_images: bool,
        /// Override auto-moderated topics setting for this section.
        #[arg(long)]
        auto_moderated: Option<bool>,
        #[arg(long)]
        sort_order: Option<i32>,
    },
    /// Update an existing group or section's name, description, icon, color, or sort order.
    Update {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
        #[arg(long)]
        section: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        icon: Option<String>,
        #[arg(long)]
        color: Option<String>,
        #[arg(long)]
        sort_order: Option<i32>,
    },
    /// Delete (tombstone) a group or section.
    Delete {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
        #[arg(long)]
        section: String,
    },
}

#[derive(Args, Clone)]
struct RolePermFlags {
    #[arg(long)]
    manage_access: bool,
    #[arg(long)]
    distribute_keys: bool,
    #[arg(long)]
    edit: bool,
    #[arg(long)]
    delete: bool,
    #[arg(long)]
    close: bool,
    #[arg(long)]
    pin: bool,
    #[arg(long)]
    r#move: bool,
    #[arg(long)]
    trash: bool,
    #[arg(long)]
    images: bool,
    #[arg(long)]
    retire_images: bool,
    /// Limit moderation powers to specific section IDs (repeat flag for multiple).
    #[arg(long = "scope")]
    scope: Vec<String>,
}

impl From<RolePermFlags> for RolePermsInput {
    fn from(f: RolePermFlags) -> Self {
        Self {
            can_manage_access: f.manage_access,
            can_distribute_keys: f.distribute_keys,
            can_edit_posts: f.edit,
            can_delete_posts: f.delete,
            can_close_posts: f.close,
            can_pin_posts: f.pin,
            can_move_posts: f.r#move,
            can_manage_trash: f.trash,
            can_attach_images: f.images,
            can_retire_images: f.retire_images,
            scope: f.scope,
        }
    }
}

#[derive(Subcommand)]
enum RoleAction {
    /// List active roles and their assigned members.
    List {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
    },
    /// Create a new named role with specific permissions.
    Create {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
        #[arg(long)]
        name: String,
        #[command(flatten)]
        perms: RolePermFlags,
    },
    /// Delete (tombstone) a role.
    Delete {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
        #[arg(long)]
        role: String,
    },
    /// Assign a role to a board member.
    Assign {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
        #[arg(long)]
        role: String,
        #[arg(long)]
        member: String,
    },
    /// Revoke a role from a board member.
    Revoke {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
        #[arg(long)]
        role: String,
        #[arg(long)]
        member: String,
    },
}

#[derive(Subcommand)]
enum TopicAction {
    /// List topics in a section (or flat root board).
    List {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
        #[arg(long)]
        section: Option<String>,
        #[arg(long, default_value_t = 0)]
        page: u32,
    },
    /// Read a topic's body and replies.
    Read {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
        #[arg(long)]
        topic: String,
        #[arg(long, default_value_t = 0)]
        part: u32,
    },
    /// Create a new topic (optionally pinned or closed).
    Create {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
        #[arg(long)]
        section: Option<String>,
        #[arg(long)]
        title: String,
        /// Optional BitcoinTalk-style message icon emoji (e.g. "❓", "💡", "🐛", "📢").
        #[arg(long)]
        icon: Option<String>,
        /// Markdown body text (or pass --body-file to read from disk).
        #[arg(long)]
        body: Option<String>,
        #[arg(long)]
        body_file: Option<String>,
        #[arg(long)]
        pin: bool,
        #[arg(long)]
        close: bool,
        #[arg(long)]
        auto_moderated: bool,
    },
    /// Post a reply to an existing topic.
    Reply {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
        #[arg(long)]
        topic: String,
        #[arg(long)]
        body: Option<String>,
        #[arg(long)]
        body_file: Option<String>,
        #[arg(long)]
        reply_to: Option<String>,
        #[arg(long, default_value_t = 0)]
        part: u32,
    },
    /// Pin, unpin, close, reopen, hide, or unhide a topic.
    Flag {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
        #[arg(long)]
        topic: String,
        #[arg(long)]
        section: Option<String>,
        /// Flag kind: pin, unpin, close, reopen, hide, unhide.
        #[arg(long)]
        action: String,
    },
}

#[derive(Subcommand)]
enum MemberAction {
    /// Generate a direct one-time invite code signed by the agent.
    Invite {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
    },
    /// Promote an open-join newcomer to a permanent full member.
    Promote {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
        #[arg(long)]
        member: String,
    },
    /// Ban a board member (optionally with an expiration hint in hours).
    Ban {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
        #[arg(long)]
        member: String,
        #[arg(long)]
        hours: Option<u64>,
    },
    /// Unban a previously banned board member.
    Unban {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
        #[arg(long)]
        member: String,
    },
}

#[derive(Subcommand)]
enum NewsAction {
    /// Show the current top news banner and whether the CLI agent can edit it.
    Show {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
    },
    /// Set and enable the top news banner (supports inline Markdown).
    Set {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
        /// Inline Markdown news message (max 512 bytes).
        #[arg(long)]
        text: String,
        /// Hide the "News:" prefix label beside the megaphone icon.
        #[arg(long)]
        hide_label: bool,
    },
    /// Disable (hide) the top news banner while keeping its draft text.
    Disable {
        #[arg(long, env = "FORA_BOARD")]
        board: String,
    },
}

fn read_body_arg(body: Option<String>, body_file: Option<String>) -> Result<String, String> {
    match (body, body_file) {
        (Some(b), _) => Ok(b),
        (None, Some(path)) => std::fs::read_to_string(&path)
            .map_err(|e| format!("Failed to read body file {path}: {e}")),
        (None, None) => Err("Provide either --body or --body-file".to_string()),
    }
}

fn main() {
    // Windows defaults to a 1 MiB main-thread stack, which is tight for
    // ML-DSA-65 / SLH-DSA key generation plus async command futures. Run the
    // CLI on a dedicated 8 MiB stack thread with 8 MiB Tokio worker threads.
    let handle = std::thread::Builder::new()
        .name("fora-cli-main".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(8 * 1024 * 1024)
                .build()
                .expect("failed to build tokio runtime");
            rt.block_on(run())
        })
        .expect("failed to spawn fora-cli thread");

    match handle.join() {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            eprintln!("Error: {err}");
            std::process::exit(1);
        }
        Err(_) => {
            eprintln!("Error: fora-cli panicked");
            std::process::exit(1);
        }
    }
}

async fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let state_dir = match cli.state_dir {
        Some(d) => d,
        None => default_state_dir()?,
    };

    // Offline identity commands don't need a Freenet node connection.
    if let Command::Identity { action } = cli.command {
        return match action {
            IdentityAction::Init { nickname, force } => {
                commands::identity::cmd_identity_init(&state_dir, nickname, force, cli.json)
            }
            IdentityAction::Show => commands::identity::cmd_identity_show(&state_dir, cli.json),
        };
    }

    let contracts_dir = locate_contracts_dir(cli.contracts_dir.as_deref())?;
    let mut client = FreenetClient::connect(&cli.ws_url, contracts_dir).await?;

    match cli.command {
        Command::Identity { .. } => unreachable!(),
        Command::Join {
            invite,
            invite_file,
            open_join,
            nickname,
        } => {
            Box::pin(commands::identity::cmd_join(
                &mut client,
                &state_dir,
                invite,
                invite_file,
                open_join,
                nickname,
                cli.json,
            ))
            .await
        }
        Command::Board { action } => match action {
            BoardAction::Status { board } => {
                commands::board::cmd_board_status(&mut client, &state_dir, &board, cli.json).await
            }
            BoardAction::Members { board } => {
                commands::board::cmd_board_members(&mut client, &state_dir, &board, cli.json).await
            }
        },
        Command::Group { action } => match action {
            GroupAction::Create {
                board,
                name,
                parent,
                description,
                icon,
                color,
                sort_order,
            } => {
                commands::sections::cmd_section_create(
                    &mut client,
                    &state_dir,
                    &board,
                    true,
                    name,
                    parent,
                    description,
                    icon,
                    color,
                    Vec::new(),
                    true,
                    None,
                    sort_order,
                    cli.json,
                )
                .await
            }
        },
        Command::Section { action } => match action {
            SectionAction::List { board } => {
                commands::sections::cmd_section_list(&mut client, &state_dir, &board, cli.json)
                    .await
            }
            SectionAction::Create {
                board,
                name,
                parent,
                description,
                icon,
                color,
                allow_roles,
                no_images,
                auto_moderated,
                sort_order,
            } => {
                commands::sections::cmd_section_create(
                    &mut client,
                    &state_dir,
                    &board,
                    false,
                    name,
                    parent,
                    description,
                    icon,
                    color,
                    allow_roles,
                    !no_images,
                    auto_moderated,
                    sort_order,
                    cli.json,
                )
                .await
            }
            SectionAction::Update {
                board,
                section,
                name,
                description,
                icon,
                color,
                sort_order,
            } => {
                commands::sections::cmd_section_update(
                    &mut client,
                    &state_dir,
                    &board,
                    &section,
                    name,
                    description,
                    icon,
                    color,
                    sort_order,
                    cli.json,
                )
                .await
            }
            SectionAction::Delete { board, section } => {
                commands::sections::cmd_section_delete(
                    &mut client,
                    &state_dir,
                    &board,
                    &section,
                    cli.json,
                )
                .await
            }
        },
        Command::Role { action } => match action {
            RoleAction::List { board } => {
                commands::roles::cmd_role_list(&mut client, &state_dir, &board, cli.json).await
            }
            RoleAction::Create { board, name, perms } => {
                commands::roles::cmd_role_create(
                    &mut client,
                    &state_dir,
                    &board,
                    name,
                    perms.into(),
                    cli.json,
                )
                .await
            }
            RoleAction::Delete { board, role } => {
                commands::roles::cmd_role_delete(&mut client, &state_dir, &board, &role, cli.json)
                    .await
            }
            RoleAction::Assign {
                board,
                role,
                member,
            } => {
                commands::roles::cmd_role_assign_or_revoke(
                    &mut client,
                    &state_dir,
                    &board,
                    &role,
                    &member,
                    false,
                    cli.json,
                )
                .await
            }
            RoleAction::Revoke {
                board,
                role,
                member,
            } => {
                commands::roles::cmd_role_assign_or_revoke(
                    &mut client,
                    &state_dir,
                    &board,
                    &role,
                    &member,
                    true,
                    cli.json,
                )
                .await
            }
        },
        Command::Topic { action } => match action {
            TopicAction::List {
                board,
                section,
                page,
            } => {
                commands::topics::cmd_topic_list(
                    &mut client,
                    &state_dir,
                    &board,
                    section,
                    page,
                    cli.json,
                )
                .await
            }
            TopicAction::Read { board, topic, part } => {
                commands::topics::cmd_topic_read(
                    &mut client,
                    &state_dir,
                    &board,
                    &topic,
                    part,
                    cli.json,
                )
                .await
            }
            TopicAction::Create {
                board,
                section,
                title,
                icon,
                body,
                body_file,
                pin,
                close,
                auto_moderated,
            } => {
                let body_text = read_body_arg(body, body_file)?;
                let full_title = match icon.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(glyph) => format!("{glyph} {}", title.trim()),
                    None => title,
                };
                Box::pin(commands::topics::cmd_topic_create(
                    &mut client,
                    &state_dir,
                    &board,
                    section,
                    full_title,
                    body_text,
                    pin,
                    close,
                    auto_moderated,
                    cli.json,
                ))
                .await
            }
            TopicAction::Reply {
                board,
                topic,
                body,
                body_file,
                reply_to,
                part,
            } => {
                let body_text = read_body_arg(body, body_file)?;
                Box::pin(commands::topics::cmd_topic_reply(
                    &mut client,
                    &state_dir,
                    &board,
                    &topic,
                    body_text,
                    reply_to,
                    part,
                    cli.json,
                ))
                .await
            }
            TopicAction::Flag {
                board,
                topic,
                section,
                action,
            } => {
                let (kind, value) = match action.trim().to_ascii_lowercase().as_str() {
                    "pin" => (TopicFlagKind::Pinned, true),
                    "unpin" => (TopicFlagKind::Pinned, false),
                    "close" => (TopicFlagKind::Closed, true),
                    "reopen" => (TopicFlagKind::Closed, false),
                    "hide" => (TopicFlagKind::Hidden, true),
                    "unhide" => (TopicFlagKind::Hidden, false),
                    other => {
                        return Err(format!(
                            "Unknown flag action '{other}' (expected: pin, unpin, close, reopen, hide, unhide)"
                        ));
                    }
                };
                Box::pin(commands::topics::cmd_topic_flag(
                    &mut client,
                    &state_dir,
                    &board,
                    &topic,
                    section,
                    kind,
                    value,
                    cli.json,
                ))
                .await
            }
        },
        Command::Member { action } => match action {
            MemberAction::Invite { board } => {
                commands::members::cmd_member_invite(&mut client, &state_dir, &board, cli.json)
                    .await
            }
            MemberAction::Promote { board, member } => {
                commands::members::cmd_member_promote(
                    &mut client,
                    &state_dir,
                    &board,
                    &member,
                    cli.json,
                )
                .await
            }
            MemberAction::Ban {
                board,
                member,
                hours,
            } => {
                commands::members::cmd_member_ban(
                    &mut client,
                    &state_dir,
                    &board,
                    &member,
                    hours,
                    cli.json,
                )
                .await
            }
            MemberAction::Unban { board, member } => {
                commands::members::cmd_member_unban(
                    &mut client,
                    &state_dir,
                    &board,
                    &member,
                    cli.json,
                )
                .await
            }
        },
        Command::News { action } => match action {
            NewsAction::Show { board } => {
                commands::news::cmd_news_show(&mut client, &state_dir, &board, cli.json).await
            }
            NewsAction::Set {
                board,
                text,
                hide_label,
            } => {
                commands::news::cmd_news_set(
                    &mut client,
                    &state_dir,
                    &board,
                    true,
                    !hide_label,
                    Some(text),
                    cli.json,
                )
                .await
            }
            NewsAction::Disable { board } => {
                commands::news::cmd_news_set(
                    &mut client,
                    &state_dir,
                    &board,
                    false,
                    true,
                    None,
                    cli.json,
                )
                .await
            }
        },
    }
}
