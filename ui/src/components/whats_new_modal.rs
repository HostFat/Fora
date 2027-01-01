//! Centered "What's new" modal shown once after updating to a newer Fora
//! web-container version. Uses exclusively semantic theme tokens (`bg-panel`,
//! `bg-surface`, `text-text`, `text-text-muted`, `border-border`, `bg-accent`)
//! so it remains crisp and readable across every light and dark theme.

use crate::components::app::web_update::current_web_version;
use crate::components::app::{
    mark_web_version_seen, BOARDS, LAST_SEEN_WEB_VERSION, UI_PREFS_LOADED_SIGNAL,
};
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{LdSparkles, LdX};

/// Maximum number of recent release-note versions kept in the changelog view.
const MAX_VERSIONS_SHOWN: usize = 15;
const INITIAL_COLLAPSED_VERSIONS: usize = 5;

/// Opens the What's New / Changelog modal on demand (e.g. from the About dialog).
pub static WHATS_NEW_FORCE_OPEN: GlobalSignal<bool> = Global::new(|| false);

pub fn open_changelog() {
    *WHATS_NEW_FORCE_OPEN.write() = true;
}

pub struct ReleaseNoteEntry {
    pub version: u64,
    pub items: &'static [&'static str],
}

/// Chronological user-facing highlights for recent releases (oldest → newest).
/// Keep entries short, clear, and covered by the 14-language i18n catalogs.
pub const RELEASE_NOTES: &[ReleaseNoteEntry] = &[
    ReleaseNoteEntry {
        version: 893,
        items: &[
            "Per-forum Topics and Replies counters under every member's avatar and in member profiles, with Owner/Admin verification and reconciliation.",
            "Custom per-forum avatar upload right inside the Identities drawer (for forums where custom avatars are enabled).",
            "Owner badge publicly visible on split-owner forums (configurable in Forum Settings) and automatic self-heal for missing member/profile records.",
            "Persistent nickname loading indicator until the real nickname arrives, plus automatic background retry.",
        ],
    },
    ReleaseNoteEntry {
        version: 894,
        items: &[
            "Quoting a post now inserts the quote directly into the Quick Reply box and focuses it, so you can reply without opening the full editor.",
            "Zero-valued Topics and Replies counters are now hidden under avatars and in member profiles.",
        ],
    },
    ReleaseNoteEntry {
        version: 895,
        items: &[
            "1-click Community Fork for public forums: create an independent forum with a censorship-resistant pre-fork archive, immutable 'Fork of' provenance badge, and anti-impersonation warnings.",
            "Inherited members can reclaim their identity and control over their pre-fork posts in 1 click on the fork, or continue archived topics without touching the original forum.",
        ],
    },
    ReleaseNoteEntry {
        version: 896,
        items: &[
            "Quote-on-highlight: select any text inside a post and click 'Quote selection' to insert it straight into Quick Reply.",
            "Auto-saved local drafts for new topics and replies, unread 'New messages' divider with auto-scroll & Jump to unread.",
            "Markdown spoilers (||hidden text||) and GFM table styling, GitHub/Discord-style 6-emoji reactions, personal bookmarks with notes, poll expiration presets, multi-forum & DM desktop notifications, and full Changelog history in About.",
        ],
    },
    ReleaseNoteEntry {
        version: 897,
        items: &[
            "Topic Tags (up to 5 per topic, automatically E2E-encrypted on private forums) with instant tag filtering on every forum.",
            "Q&A 'Mark as solution' (Accepted Answer): topic authors, owners, and admins can mark a reply as the solved answer with a pinned callout box under the OP and a Solved filter.",
            "Unified Home Feed (#/feed): deterministic local stream across your joined non-muted forums with Unread, Recent (with anti-noise max-3-consecutive balancing), and Active (7d) tabs.",
        ],
    },
    ReleaseNoteEntry {
        version: 899,
        items: &[
            "Expanded Markdown syntax highlighting (C/C++, Go, Java/Kotlin, SQL, TOML/YAML, HTML/CSS, PowerShell, Diff/Patch, block comments) with language badge and 1-click Copy code button.",
            "Automatic End-to-End Encrypted Vault sync for personal Bookmarks & notes across devices.",
            "Export cryptographic thread proof (.json) with original hybrid Ed25519 + ML-DSA-65 signatures and 100% offline verifier in About.",
            "Improved custom avatar reliability (auto-retry on reconnect, instant self-heal re-PUT for owned avatars, and full local state preservation) and moved the Fork button cleanly into Forum Settings.",
        ],
    },
    ReleaseNoteEntry {
        version: 900,
        items: &[
            "Universal File Attachments (PDF, audio with inline player, zip, text/code patches up to 20 MiB in 1 MiB chunks, E2E-encrypted on private forums) via the new isolated fora-file-contract.",
            "Voluntary Cross-Identity Attestations: dual-signed links between separate forum identities and signed role/reputation proofs, usable both as portable tokens in posts and pinned/revocable on member profiles.",
            "Contract-Enforced Ephemeral Forums, Sections & Topics: deterministic expiration by topic creation, inactivity, or per-reply TTL (with optional 'Keep OP permanently' toggle) via the new isolated fora-ephemeral-contract.",
        ],
    },
    ReleaseNoteEntry {
        version: 901,
        items: &[
            "Owner Canary (Dead-Man's Switch) + passive last signed owner activity indicator: warns the community to evaluate a Fork if an owner misses their signed heartbeat interval.",
            "Official Partial Redactions & Moderator Notes: Owner, Admins, and official Moderators can mask specific prohibited words as [redacted] and attach separate signed moderation notes without altering the author's original signature.",
            "Community Soft Moderation Overlays ('Moderators & Teams'): follow solo Moderators (1 person) or Moderation Teams (2+ persons), set your own quorum, endorse/highlight quality posts, or hide noise in 1 click without splitting the community.",
        ],
    },
    ReleaseNoteEntry {
        version: 903,
        items: &[
            "Local Time Machine anti-destruction protection: automatically stores healthy IndexedDB forum snapshots and freezes the last healthy state if sudden mass deletion occurs, with 1-Click Fork (public forums) and healthy snapshot export.",
            "Clearer user-chosen moderation button ('Mod Filters · Off / N') so community-chosen moderators & teams are immediately distinct from official forum staff.",
            "Faster Freenet loading & lighter containers: split Core/Extensions immutable contract containers (~750 KB each) and 5 parallel UI WASM chunks.",
        ],
    },
    ReleaseNoteEntry {
        version: 911,
        items: &[
            "Inline WebM, MP4, M4V, OGV & MOV video support: drag, drop, or attach videos up to 20 MiB with NSFW marking, magic-byte verification, E2E encryption on private forums, and an inline HTML5 player.",
            "Per-forum video auto-load setting in Forum Settings (accessible to spectators): click-to-load by default, with optional size thresholds (2 / 5 / 10 / 20 MiB) that also respect NSFW rules.",
            "Expanded safe raster image formats: added JPEG XL (JXL), BMP, and ICO client-side conversion to WebP alongside PNG/APNG, JPEG, WebP (static & animated), GIF, AVIF, and HEIC/HEIF.",
        ],
    },
    ReleaseNoteEntry {
        version: 912,
        items: &[
            "Explore is now Fora's default homepage (direct forum links and dedicated independent forum sites still open straight to their forum).",
            "New Imageboards (Beta) accessible from the discreet pill in Explore: owner-run anonymous boards (Classic Board view by default, plus Feed & Catalog), >>quote hover previews, backlinks, greentext, sage, homonym disambiguation, and 1-Click Fork.",
            "Shared Media v2 contract & Presidio Epochs: unified images + WebM/MP4/OGV/MOV up to 20 MiB, Activity-Budget Freeze & auto-quarantine against unattended raids, and Owner-delegated Safety Mods able to physically retire illegal media.",
        ],
    },
    ReleaseNoteEntry {
        version: 914,
        items: &[
            "Automatic WebP video thumbnails (blurred when NSFW) for both Forum video attachments and Imageboard Media v2 posts.",
            "Strict Freenet chunk confirmation & retry on video/media uploads (never publishes broken links silently), plus persistent failure alerts with Retry and Author 'Repair from original file' (SHA-256 verified re-upload).",
            "Compact mobile-first Imageboard layout with collapsible board info, inline Quick Reply without leaving the board page, Fork confirmation modal inheriting all existing threads & replies, anti-destruction Owner Delist (only while 0 new posts) vs Step Down, and local board hiding.",
        ],
    },
    ReleaseNoteEntry {
        version: 915,
        items: &[
            "Fixed update banner overlapping the 'This device' drawer and made it compact ('New version vNNN' + clickable info icon).",
            "Inline 'Identities ›' button inside the 24-word backup reminder bar on mobile, and cleaner progressive disclosure (info icons & collapsible advanced sections) across This Device, Backup, Create Imageboard, and Create Forum.",
            "Unified smart timestamps across Forums, topic lists (showing only the latest message time), and Imageboards: time only today, weekday + time within the week, full date + time when older.",
        ],
    },
    ReleaseNoteEntry {
        version: 916,
        items: &[
            "Unified top bar on Explore ('Select or Create Forum' with no extra globe icon) and dedicated Imageboards header ('Imageboards' in directory, '/slug/ · Title' inside a board, hiding previous forum controls).",
            "Fixed and upgraded WebP thumbnails for videos and images across Forums (including drag-and-drop / paste / media button) and Imageboards, with compact 4chan-style thumbnail sizing and reliable compression for vertical phone videos.",
        ],
    },
    ReleaseNoteEntry {
        version: 917,
        items: &[
            "Fixed Chromium/Brave video thumbnail decoding (temporary offscreen mount + seek/play nudge) and Imageboard image thumbnail URL handling, plus live composer thumbnail previews and Forum cold-boot thumbnail retry.",
            "Local SHA-256 duplicate media detection across all known Forums and Imageboards: shows non-blocking links to where an image or video was already posted, and automatically reuses the existing Freenet file (0-byte instant upload) when posting in the same board or forum.",
        ],
    },
    ReleaseNoteEntry {
        version: 918,
        items: &[
            "Fixed premature NETWORK_NO_SOURCE abort on HTML5 video load (`emptied` transient) so WebP video thumbnails now generate reliably across all supported video formats (MP4, WebM, M4V, OGV, MOV) in both Forums and Imageboards.",
            "Aligned Imageboard action bar button heights (Favorite, Copy link, Fork, Presidio, and + New thread) to a uniform compact height.",
        ],
    },
    ReleaseNoteEntry {
        version: 919,
        items: &[
            "Autoplay on video thumbnail click in both Forums and Imageboards (only on explicit user click, with automatic muted fallback if the browser's autoplay policy blocks unmuted playback after download).",
            "Twin 'Forums | Imageboards (Beta)' homepage tabs in Explore & Imageboards, plus an 'Imageboards (Beta)' entry with 1-click favorite board chips inside the top dropdown menu and desktop sidebar.",
        ],
    },
    ReleaseNoteEntry {
        version: 920,
        items: &[
            "Moved the side-by-side Forums (Fora logo) & Imageboards (Beta) buttons to the left of the top bar (compact icons on mobile, removing the redundant center logo), and unified Sidebar View header with Explore/Imageboards + This device (fixing the broken sidebar logo and hiding leaked forum/spectator bars on Imageboards).",
            "Polished Imageboards UX: uniform button heights across directory cards & board headers, click-to-copy Board ID, disabled empty Open button + Enter-to-open, compact mobile '+ Imageboard' button next to Show NSFW and My Safety Mod ID, and removed redundant Refresh buttons.",
        ],
    },
    ReleaseNoteEntry {
        version: 921,
        items: &[
            "Full Mod Filters (user-chosen Moderators & Moderation Teams) on Imageboards: subscribe with 1-of-N / 2-of-N thresholds, volunteer as a Moderator or Team using your separate moderation identity while keeping posts 100% anonymous, hide/recommend threads & replies, view Transparency Logs, and copy your Safety Mod ID directly inside Mod Filters.",
            "Local Time Machine for Imageboards: automatic IndexedDB board snapshots, sudden mass-deletion detection & automatic snapshot freeze, JSON export, and 1-Click Fork from healthy snapshot (excluding any blocked illegal media hashes).",
            "Mobile layout polish across Forums & Imageboards: uniform toolbar & card button heights, left-side Forums/Imageboards icons inside mobile forums, compact 2-row Imageboards directory toolbar with inline open arrow, and mobile 3-dots board menu + icon-only New thread & Mod Filters.",
        ],
    },
    ReleaseNoteEntry {
        version: 922,
        items: &[
            "Fixed sandboxed-iframe persistence across Freenet reloads: Imageboards ownership keys, Safety Mod ID, favorites, aliases, filters, Bookmarks/Following fallback, and both Forum & Imageboard Local Time Machines now persist inside the Freenet delegate and sync E2E-encrypted inside your Personal Vault (24-word recovery phrase).",
            "Fresh Beta Imageboards directory (`v02`) removing pre-fix orphaned test boards, plus automatic filtering of abandoned boards where the owner officially stepped down (locally toggleable via 'Show abandoned'), reversible 'Resume ownership', and a distinct Owner crown icon on Presidio.",
        ],
    },
    ReleaseNoteEntry {
        version: 923,
        items: &[
            "Fixed Imageboards view-mode selector ('Classic Board' / 'Feed' / 'Catalog') snapping back after 1–2 seconds by keeping view mode and abandoned-board toggle strictly device-local.",
            "Redesigned Imageboards UI inspired by classic imageboards: borderless click-to-play thumbnails with centered play button & format/size badge, side-by-side floated thumbnails on desktop with clean full-width stacking on mobile, compact square-thumbnail Feed rows, thick OP accent stripe with indented replies, and a quick 'Bottom' jump button in thread headers.",
        ],
    },
    ReleaseNoteEntry {
        version: 924,
        items: &[
            "Fixed cross-node Imageboard reply sync between Board and Thread contracts: inline replies now fetch/fallback-PUT the standalone Thread contract reliably, live updates CRDT-merge without clobbering newer replies, and Thread view automatically merges and self-heals any replies present in Board previews.",
        ],
    },
    ReleaseNoteEntry {
        version: 925,
        items: &[
            "Softened dark mode themes (D1 Emerald, D2 Cyan, D3 Amber) with calmer charcoal surfaces, desaturated accents, and no neon button glow.",
            "Added compact Report buttons outside every Imageboard thread (Classic Board OPs & preview replies, Feed, and Catalog) and icon-only Report on mobile threads, with a quick confirmation dialog and optional reason.",
            "Fixed the Public Gateway warning banner: private LAN and Tailscale nodes no longer trigger it, and dismissing it now persists across reloads.",
        ],
    },
    ReleaseNoteEntry {
        version: 926,
        items: &[
            "Reporting an Imageboard post now immediately hides it locally into a 1-line bar with an Unhide button (restoring both the post and any blocked media).",
            "Upgraded the Owner/Safety Mod Presidio reports queue with OP/Reply and Media badges, thread title, reported post excerpt, Open thread, Dismiss (for false positives), and Remove & Retire — plus red '⚑ Reported' badges directly on flagged threads and posts.",
            "Enabled Forum full-member sponsorship for PoW newcomers (when member invites are enabled): permanent members (including previously promoted ex-PoW members) can sponsor newcomers into their invite tree via a compact mobile icon + info popover so PoW shutdowns never remove them.",
        ],
    },
    ReleaseNoteEntry {
        version: 927,
        items: &[
            "Imageboards v2 (with automatic v1→v2 migration): Owners can now edit board settings anytime (title, description, optional Rules modal, 3-tier General / Spicy / NSFW rating, independent tripcodes & per-thread IDs toggles, capacity caps, and dynamic PoW / Raid Mode presets), and pin up to 3 sticky threads immune to catalog rotation.",
            "On-chain anonymous report cancellation on Imageboards: reporters can click 'Cancel report' on their hidden post bar to retract their own report across all peers via commit-reveal.",
            "Toned down Forum colors across Light themes (L1/L2/L3), theme swatches, section accent bars, board badges, and topic status pills for calmer long-session reading.",
        ],
    },
    ReleaseNoteEntry {
        version: 928,
        items: &[
            "Added a Calliope-style full-viewport Imageboard Lightbox with gallery navigation (←/→), click-to-zoom, Save, and Copy link — plus a device preference in This device → Display preferences (and inside the Lightbox) to choose between inline-then-lightbox (default) or 1-click direct lightbox.",
            "Upgraded Imageboard tripcodes with a show/hide eye toggle, live !tripcode preview, and an optional progressive nickname (Nick!xxxxxxxx, also supporting Name#secret).",
            "Fixed Imageboard per-thread colored IDs (deterministic high-contrast colored pills and persistent per-thread local ID continuity across reloads/tabs), fixed favorite/hidden/delisted board persistence across Vault sync and v1→v2 migration, and fixed desktop forum header nickname truncation.",
        ],
    },
    ReleaseNoteEntry {
        version: 929,
        items: &[
            "Forum section color picker now supports full custom colors (color spectrum + #hex input), a 'No color line' option (default for new sections), and a 1-click 'Apply to all sections' action for forum owners.",
            "Added a local 'Forum section color lines' toggle in This device → Display preferences so any reader can hide section accent lines across all forums.",
        ],
    },
    ReleaseNoteEntry {
        version: 930,
        items: &[
            "Fixed Imageboard per-thread colored IDs inside Freenet's sandboxed iframe: the same poster now consistently keeps the same ID and color across the OP, replies, and reloads within a thread while staying completely unlinkable across different threads.",
        ],
    },
    ReleaseNoteEntry {
        version: 931,
        items: &[
            "Made entire thread cards clickable across all Imageboard display modes (Catalog including preview thumbnails, Feed, and Classic) for faster desktop & mobile navigation, while keeping media expand/lightbox, inline quick replies, action buttons, and drag/long-press text selection unaffected.",
        ],
    },
    ReleaseNoteEntry {
        version: 933,
        items: &[
            "Immutable 7-digit Imageboard post numbers that never shift when replies are removed, with clear (Removed) markers on deleted quotes and inline removal confirmation.",
        ],
    },
    ReleaseNoteEntry {
        version: 935,
        items: &[
            "Compact /slug/ Imageboard directory mode, 'My unlisted boards' bar with saved slugs, irreversible owner key-burn step-down, and visibility controls.",
        ],
    },
    ReleaseNoteEntry {
        version: 937,
        items: &[
            "Community Proof-of-Work directory signals (Contest / Defend) with automatic Deboosted/Contested filtering, BLAKE3 default plus optional Argon2id 16 MiB engine, and streamlined Imageboard headers.",
        ],
    },
    ReleaseNoteEntry {
        version: 942,
        items: &[
            "Refined Community PoW signals with adaptive median thresholds, automatic media preview hiding on contested public boards, unlocked previews for unlisted and favorited boards, and a how-it-works info dialog.",
        ],
    },
    ReleaseNoteEntry {
        version: 943,
        items: &[
            "New personal Media section (#/media) gathering your direct uploads, Imageboards, and joined Forums in one gallery, plus 1-click standalone immutable Freenet share pages for images and videos.",
        ],
    },
    ReleaseNoteEntry {
        version: 946,
        items: &[
            "Content-addressed immutable media share pages with cross-user discovery, SHA-256 deduplication across sources in #/media, automatic background hydration with on-demand NSFW loading, and full Imageboards graduation (Beta label removed).",
        ],
    },
    ReleaseNoteEntry {
        version: 947,
        items: &[
            "Lazy DM creation preventing duplicate chats and empty-chat notifications, full-bleed chat layout, direct Send DM button in member profiles, compact 1-icon mobile section switcher, single-row read-only forum banner, and Time Machine partial-sync guard.",
        ],
    },
    ReleaseNoteEntry {
        version: 949,
        items: &[
            "Moved '+ New Imageboard' and '+ New Forum' buttons left of search, added empty-search creation prompts, and added suggested missing topics/slugs with clear owner responsibility notices.",
        ],
    },
    ReleaseNoteEntry {
        version: 950,
        items: &[
            "Imageboard 5-minute quick edits before the next reply and unlimited owner updates on pinned thread OPs, durable epoch media quarantine/freeze counting, hidden-source exclusion in #/media, and proper double-newline paragraph spacing in Forums and Imageboards.",
        ],
    },
    ReleaseNoteEntry {
        version: 951,
        items: &[
            "Author self-delete on Imageboards (delete post, delete file only, or delete an empty thread with physical Media v2 retirement), permanent board-scoped PoW signals preserving historical votes across upgrades, fixed Hidden (N) toggle for hidden NSFW/Spicy boards, and resilient async board loading.",
        ],
    },
    ReleaseNoteEntry {
        version: 952,
        items: &[
            "Lighter, unobtrusive '· Edited' indicator for 5-minute author quick edits on Imageboards and updated in-app changelog history.",
        ],
    },
    ReleaseNoteEntry {
        version: 953,
        items: &[
            "Clipboard image paste (Ctrl+V): paste screenshots anywhere inside an Imageboard (automatically opens New thread or attaches to the open reply box), inside any Imageboard thread, on #/media, and directly from Forum Quick Reply.",
        ],
    },
    ReleaseNoteEntry {
        version: 954,
        items: &[
            "Private imageboards: visitors can now post, reply, edit, delete, report, and load full threads on unlisted boards without parameter errors, save any unlisted board with one click (separate from Favorites), and browse all owned, saved, and favorited unlisted boards in a dedicated Private boards section.",
            "Time Machine scalability: local Forum and Imageboard snapshots now use compressed binary CBOR+LZ4 storage with a 512 KiB persistence cap, coalesced background saves, and tighter reply caps while keeping alerted snapshots protected.",
        ],
    },
    ReleaseNoteEntry {
        version: 955,
        items: &[
            "Completed missing translations across all 13 non-English languages (including Official Chat, Forum links, migration notices, and recovery hints) and added an automated test to prevent English fallbacks in future releases.",
        ],
    },
    ReleaseNoteEntry {
        version: 956,
        items: &[
            "Anti-pre-mining Bitcoin beacon (freenet/freenet-bitcoin): PoW Signal votes and Imageboard Raid Mode now anchor automatically to verified Bitcoin mainnet blocks read directly on Freenet, with strict fail-open fallback if the bridge is offline.",
            "Added a live Bitcoin block status indicator in the PoW filter bar and info modal, an optional session-only 'BTC-anchored only' vote filter against pre-mining attacks, and ecosystem credit in About.",
        ],
    },
    ReleaseNoteEntry {
        version: 957,
        items: &[
            "Linked the freenet-bitcoin live Freenet webapp directly from the PoW info modal and About dialog (adapting automatically between your local/LAN Freenet node and public gateways), and improved adaptive cross-app link routing on LAN and self-hosted Freenet gateways.",
        ],
    },
    ReleaseNoteEntry {
        version: 958,
        items: &[
            "Added an adaptive link to the official Fora community chat on River in the global footer (compact icon on mobile) and in the About dialog, routing automatically through your active local, LAN, or gateway Freenet node.",
        ],
    },
    ReleaseNoteEntry {
        version: 959,
        items: &[
            "Compacted the global footer spacing on mobile (hiding dash separators and aligning pill heights) so all footer controls fit cleanly on a single row.",
        ],
    },
    ReleaseNoteEntry {
        version: 960,
        items: &[
            "Global drag & drop file uploads across Imageboards (opens New Thread or attaches to reply), #/media, and Forum composers (New Topic & Full Reply — images, videos, and generic files with auto-expanded options).",
            "Imageboard media UX upgrades: moved media format/size captions cleanly below thumbnails, added click-to-shrink on expanded images and a Shrink button for expanded images & videos.",
            "Spoiler text ([spoiler]...[/spoiler] and ||...||) and click-to-reveal Spoiler images across both Imageboards and Forums (zero contract changes).",
            "Imageboard thread upgrades: (You) badges, >>post (You) citations and 'Quotes you' reply highlights, 4chan-style >greentext quote-on-selection, and clickable Poster ID highlighting.",
        ],
    },
    ReleaseNoteEntry {
        version: 961,
        items: &[
            "Faster Imageboard typing: isolated New Thread, Quick Reply, Thread Reply, and Edit forms so keystrokes no longer re-render the full board or thread.",
            "Imageboard Thread Watcher: track threads with unread counts, (You) reply alerts, auto-watch on post/reply, and 1-click Prune dead (strictly local, zero background NSFW fetches).",
            "Imageboard Unread Indicators: '+N new' badges on board thread cards and a 'New replies' divider inside threads.",
            "1-click local Hide Thread on Imageboard cards, with a collapsible 'Hidden threads' bar to unhide individually or all at once.",
        ],
    },
    ReleaseNoteEntry {
        version: 962,
        items: &[
            "Cleaner Media gallery (#/media): show a single primary source link per card with a compact inline '+N' toggle only when the same file appears across distinct boards or forums, and deduplicate delisted/migrated board instances and same-board threads.",
        ],
    },
    ReleaseNoteEntry {
        version: 963,
        items: &[
            "Imageboard Anonymous Posting Privacy (in #/ib and every board bar): switch between Device-local, Session-only (RAM), and Burner-per-post keys, or reset your local anonymous salt (and optionally watched/unread history) in 1 click.",
            "Remember Show Spicy and Show NSFW toggles across reloads in #/ib and #/media (still default OFF on fresh devices).",
            "Mobile polish on Imageboards: centered Watched Threads & Privacy popovers so they never clip off-screen, compact icon+count Hidden button on mobile, and a distinct Bell icon for Watched threads.",
        ],
    },
    ReleaseNoteEntry {
        version: 964,
        items: &[
            "Imageboard NSFW & Spoiler checkboxes now cover text-only posts too (click-to-reveal for everyone including the author, safe previews in Catalog/Feed/hover quotes, persistent badges when expanded, and auto-reset after posting).",
            "Optional 'NSFW previews' toggle inside NSFW-rated imageboards to browse NSFW thumbnails unblurred while keeping Spoilers hidden until clicked.",
            "Cleaner Imageboard headers: unified the duplicate thread Watch/Watched bells into one single Bell popover with a 1-click Watch-this-thread toggle, and moved the Privacy button to the upper row on mobile inside boards.",
        ],
    },
    ReleaseNoteEntry {
        version: 965,
        items: &[
            "Automatic Freenet contract Unsubscribe (freenet-core >= 0.2.178): frees node subscription slots when forum LRU caches evict old topics, section pages, or shards, and when removing a forum or leaving a Spectator preview.",
            "Smart Imageboard subscription management: keeps live subscriptions for the active board/thread, starred boards, Watched threads, and a compact recent LRU buffer, immediately unsubscribing on Unwatch, Hide, Forget, Prune, or turning Show NSFW off.",
            "Live Subscriptions counter (X / 500) in About and tightened forum shard cache caps (64/64/64) to stay comfortably within the node's per-client subscription limit.",
        ],
    },
    ReleaseNoteEntry {
        version: 966,
        items: &[
            "Major host-node CPU speedup across all 13 migratable Forum, DM, Vault, Directory, and Imageboard contracts: opted into #[contract(update_validates)] with automatic legacy carry-forward so Freenet nodes skip redundant full-state re-validation on every update.",
            "Imageboard contract v5: incremental update_state verifies only newly added posts/edits/deletes (cutting per-reply hybrid PQ signature checks from O(N) to O(1)) and adds optional Bitcoin block hash/height anchoring on new threads and replies when freenet-bitcoin is live.",
        ],
    },
    ReleaseNoteEntry {
        version: 967,
        items: &[
            "Clear post-upgrade migration feedback: Explore (#/explore), Imageboards (#/ib), and a compact top banner now show when existing forums and imageboards are being automatically imported from a previous contract version instead of flashing empty states.",
            "Faster automatic contract carry-forward without manual page refreshes: Explore now triggers legacy directory recovery on timeout too, and Imageboards starts legacy directory import after 7s instead of 20s.",
        ],
    },
    ReleaseNoteEntry {
        version: 968,
        items: &[
            "Forum emoji reactions: clicking or tapping anywhere on a reaction now toggles it directly, hovering on desktop shows who reacted, and long-pressing on mobile shows the same names tooltip (own posts stay read-only).",
            "Fixed the contract upgrade banner reappearing after reloads or for optional background contracts: it now shows only while active forums, topics, or imageboards are genuinely importing from a previous contract version.",
        ],
    },
    ReleaseNoteEntry {
        version: 969,
        items: &[
            "Popular Threads on Imageboards (#/ib): browse up to 8 active threads across public boards with instant thumbnails and an independent Options filter (Show Worksafe Content Only by default, Worksafe + Spicy, NSFW Only, or All Content) that respects zero-fetch privacy, spoilers, and Presidio quarantine.",
        ],
    },
    ReleaseNoteEntry {
        version: 970,
        items: &[
            "Compact Popular Threads cards on Imageboards (#/ib): smaller thumbnails on desktop and mobile, tighter 2-line text excerpts on mobile, and reply count moved into the card header.",
        ],
    },
    ReleaseNoteEntry {
        version: 971,
        items: &[
            "Popular Threads on desktop now renders uncropped, compact centered thumbnails and prioritizes media threads (4chan-style); newly created imageboards now enable \"Require media for new threads\" by default.",
        ],
    },
    ReleaseNoteEntry {
        version: 972,
        items: &[
            "Saved Forums (⭐): star any public forum from Explore or from its read-only preview bar to keep quick access in Explore and the forum switcher without joining or opening background subscriptions — even if the owner later delists it from Explore.",
            "Fixed long unbroken nicknames (such as pasted IDs) overflowing the desktop author column in forum topics and member lists, and added a non-blocking warning if a Forum ID or URL is pasted into the Nickname field.",
        ],
    },
    ReleaseNoteEntry {
        version: 973,
        items: &[
            "Community PoW signals now stay active across a 60-day rolling window (20 epochs, using one-shot reads for closed historical epochs so active subscriptions drop from 4 to 2) with gentler decay and device-local memory for previously Deboosted targets until fresh Defend votes arrive.",
        ],
    },
    ReleaseNoteEntry {
        version: 975,
        items: &[
            "Fixed a startup delegate timeout race that could reset local UI preferences, DM read/mute state, or member favorites on slow cold node boots, and ensured the 24-word recovery reminder stays permanently hidden once your backup is confirmed.",
        ],
    },
    ReleaseNoteEntry {
        version: 976,
        items: &[
            "Global unread message badges are now visible everywhere in the top bar (including Explore, Imageboards, and Media) and browser tab title, respecting each forum's notification mode (All vs Mentions & replies vs Muted), with detailed 'messages in topics' tooltips and per-topic +N/New pills in Notifications.",
            "Newly created forums now default to All activity notifications for their owner, and live in-app clickable toasts alert you to new topics and replies even inside Freenet's sandboxed iframe.",
        ],
    },
    ReleaseNoteEntry {
        version: 977,
        items: &[
            "Global Imageboards notifications: a live badge on the Imageboards tab (and browser tab title) now tracks pending Presidio reports (highlighted in red), unread Watched Thread replies, and new posts on boards you own or moderate — with clickable live toasts and per-board Notifications mode (All posts / Reports only / Off) inside the Presidio panel.",
        ],
    },
    ReleaseNoteEntry {
        version: 979,
        items: &[
            "Media (#/media) upgrades: end-to-end encrypted standalone pages & multi-media Albums (ChaCha20-Poly1305 with the key kept only in the #k= URL fragment, zero plaintext metadata on Freenet), default WebP optimization (max 2048px, EXIF stripped) with a Keep original file option, 1-click Copy raw link, Save to Fora link import, and portable JSON list Export/Import.",
        ],
    },
    ReleaseNoteEntry {
        version: 981,
        items: &[
            "Smart Imageboard Presidio auto-renew: visiting an imageboard you own or moderate now automatically renews its Presidio heartbeat once half the Canary window has passed (only when zero reports are pending and no quarantine/freeze is active, configurable in the Presidio panel).",
            "Added a direct Renew Heartbeat button inside the overdue/quarantine banner, plus visual Presidio due/overdue reminders on #/ib and in the global Imageboards badge.",
        ],
    },
    ReleaseNoteEntry {
        version: 982,
        items: &[
            "Clickable Media (#/media) previews: tapping or clicking any video or image card now plays videos and opens full images right inside an inline lightbox (with Save, Share page, and discussion jump), or opens encrypted/album pages directly.",
        ],
    },
    ReleaseNoteEntry {
        version: 983,
        items: &[
            "BitcoinTalk-style Last Post column on forum topic lists and section cards: see who replied last and when without opening each topic, and click it to jump straight to the last post (even on multi-page topics).",
            "Desktop mode switcher (Forums | Imageboards | Media) now stays visible to the left of your nickname inside forums, keeping 1-click navigation and live notification badges always in view.",
        ],
    },
    ReleaseNoteEntry {
        version: 984,
        items: &[
            "Encrypted Vault sync for forum read state and notification settings: read topics, Mark all read, per-forum notification mode (All vs Mentions & replies vs Muted), and the topics you replied to now stay in sync across devices and survive page reloads.",
        ],
    },
    ReleaseNoteEntry {
        version: 986,
        items: &[
            "Forum Recent Topics now sorts strictly by recent activity or newest creation date without forcing pinned threads from every section to the top (pinned topics stay fixed at the top inside their own sections, and on flat forums without sections).",
        ],
    },
    ReleaseNoteEntry {
        version: 987,
        items: &[
            "Faster direct Imageboard & thread links: opening a direct /#/ib/... link now fetches the board and thread immediately in parallel with the directory (instead of waiting for directory and legacy probes), skips redundant legacy probes during cold startup, parallelizes legacy checks, and adds a Retry button.",
        ],
    },
    ReleaseNoteEntry {
        version: 988,
        items: &[
            "Fixed Unified Feed (#/feed) links so opening a topic stays inside the app without reloading the Freenet iframe or dropping the WebSocket.",
            "Topics that are no longer found on Freenet now stop spinning after migration checks complete and offer Retry, Mark as read, and Back actions.",
            "Fixed Sign in with Viso on custom domains (using a same-origin relative path for Freenet's shell bridge) and added an Opening Viso indicator, toast errors, and a direct Open Viso fallback link.",
        ],
    },
    ReleaseNoteEntry {
        version: 989,
        items: &[
            "Fixed Sign in with Viso return URLs on self-hosted personal Freenet peers behind custom domain names so Viso returns directly to Fora (/v1/contract/web/...) instead of the peer root.",
        ],
    },
    ReleaseNoteEntry {
        version: 990,
        items: &[
            "Coalesced Personal Vault sync for topic read-state updates (25s debounce) to reduce background network traffic and stay within Freenet's per-contract bandwidth budgets, while keeping key, profile, board, and bookmark sync immediate.",
            "Tightened local cache limits on public/hosted Freenet gateways (1 MiB for image renewal copies, 128 KiB each for Forum and Imageboard Time Machine snapshots) to stay well within hosted delegate storage quotas without changing limits on local nodes.",
        ],
    },
    ReleaseNoteEntry {
        version: 991,
        items: &[
            "Cleaner forum post layout: moved Follow author into the left author sidebar on every post (OP and replies), moved Follow, Bookmark, and Report into the top-right post header on desktop, and removed the empty default thumbs-up shortcut so only active reactions and Add reaction appear below each message.",
        ],
    },
    ReleaseNoteEntry {
        version: 992,
        items: &[
            "Fixed public forums being permanently auto-hidden from Explore after a temporary 12-second preview timeout or cold-node NotFound, and added a clickable hidden-forums pill directly on Explore so any locally hidden forum can be restored in one click.",
        ],
    },
    ReleaseNoteEntry {
        version: 993,
        items: &[
            "Media (#/media) mobile actions bar now fits on a single row (New album & Save link with labels, compact Export & Import icons on narrow screens).",
            "Progressive handling of unattended Imageboards: canary-expired boards are excluded from Popular Threads, display a direct banner linking to an actively moderated same-slug board when one exists, and automatically move to the collapsible Abandoned / Unattended section after 3 days past Canary expiry if a healthy replacement exists (or 14 days without one) — immediately returning if the owner renews Presidio.",
        ],
    },
    ReleaseNoteEntry {
        version: 994,
        items: &[
            "Fixed Imageboards device-local preferences (including Compact vs Detailed directory layout, Classic vs Catalog view, and filter toggles) resetting on reload due to early directory sync overwriting delegate storage before persisted preferences finished loading.",
        ],
    },
    ReleaseNoteEntry {
        version: 995,
        items: &[
            "Aligned local delegate storage caps with freenet-core's 16 MiB per-value and 64 MiB per-delegate limits: image renewal copies and queued pending uploads now cap at 7 MiB raw locally (512 KiB hosted) with strict serialized size enforcement (15 MiB local / 1 MiB hosted).",
        ],
    },
];

fn notes_for_transition(last_seen: Option<u64>, current: u64) -> Vec<&'static ReleaseNoteEntry> {
    let mut matched: Vec<&'static ReleaseNoteEntry> = match last_seen {
        Some(prev) if prev < current => RELEASE_NOTES
            .iter()
            .filter(|entry| entry.version > prev && entry.version <= current && !entry.items.is_empty())
            .collect(),
        Some(_) => Vec::new(),
        // Existing user upgrading from a version before release-notes tracking existed:
        // show only the current release's highlights once.
        None => RELEASE_NOTES
            .iter()
            .filter(|entry| entry.version == current && !entry.items.is_empty())
            .collect(),
    };
    if matched.len() > MAX_VERSIONS_SHOWN {
        matched = matched.split_off(matched.len() - MAX_VERSIONS_SHOWN);
    }
    matched.reverse(); // Newest version first
    matched
}

#[component]
pub fn WhatsNewModal() -> Element {
    let mut dismissed_for_session = use_signal(|| false);
    let mut show_all_versions = use_signal(|| false);

    let force_open = *WHATS_NEW_FORCE_OPEN.read();
    let prefs_loaded = *UI_PREFS_LOADED_SIGNAL.read();
    let last_seen = *LAST_SEEN_WEB_VERSION.read();
    let has_existing_user_data = {
        let boards = BOARDS.read();
        !boards.map.is_empty() || !boards.profiles.is_empty()
    };

    let current = current_web_version();

    // Silently record the current version for brand-new devices (no existing
    // forums/identities) or for minor technical updates that have no release
    // notes, so they are never shown a stale or empty popup.
    use_effect(move || {
        let loaded = *UI_PREFS_LOADED_SIGNAL.read();
        if !loaded {
            return;
        }
        let Some(cur) = current_web_version() else {
            return;
        };
        let seen = *LAST_SEEN_WEB_VERSION.read();
        if seen.is_some_and(|v| v >= cur) {
            return;
        }
        let has_data = {
            let boards = BOARDS.read();
            !boards.map.is_empty() || !boards.profiles.is_empty()
        };
        if seen.is_none() && !has_data {
            mark_web_version_seen(cur);
            return;
        }
        if notes_for_transition(seen, cur).is_empty() {
            mark_web_version_seen(cur);
        }
    });

    let all_history: Vec<&'static ReleaseNoteEntry> = {
        let mut list: Vec<_> = RELEASE_NOTES
            .iter()
            .filter(|e| !e.items.is_empty())
            .collect();
        if list.len() > MAX_VERSIONS_SHOWN {
            list = list.split_off(list.len() - MAX_VERSIONS_SHOWN);
        }
        list.reverse();
        list
    };

    let (entries, title, subtitle) = if force_open {
        let count_str = all_history.len().to_string();
        (
            all_history,
            t("Changelog & release history"),
            tf("Showing recent Fora releases (up to {count} versions).", &[("count", &count_str)]),
        )
    } else {
        if *dismissed_for_session.read() || !prefs_loaded {
            return rsx! {};
        }
        let Some(cur) = current else {
            return rsx! {};
        };
        if last_seen.is_some_and(|v| v >= cur) {
            return rsx! {};
        }
        if last_seen.is_none() && !has_existing_user_data {
            return rsx! {};
        }
        let matched = notes_for_transition(last_seen, cur);
        if matched.is_empty() {
            return rsx! {};
        }
        let title = tf("What's new in v{version}", &[("version", &cur.to_string())]);
        let subtitle = match last_seen {
            Some(prev) => tf(
                "Updated from v{from} to v{to}.",
                &[("from", &prev.to_string()), ("to", &cur.to_string())],
            ),
            None => t("Fora has been updated with the latest improvements."),
        };
        (matched, title, subtitle)
    };

    let total_entries = entries.len();
    let expanded = *show_all_versions.read();
    let visible_entries: Vec<&'static ReleaseNoteEntry> = if expanded || total_entries <= INITIAL_COLLAPSED_VERSIONS {
        entries
    } else {
        entries.into_iter().take(INITIAL_COLLAPSED_VERSIONS).collect()
    };

    let mut dismiss = move || {
        *WHATS_NEW_FORCE_OPEN.write() = false;
        show_all_versions.set(false);
        if !force_open {
            dismissed_for_session.set(true);
            if let Some(cur) = current {
                mark_web_version_seen(cur);
            }
        }
    };

    rsx! {
        div {
            class: "fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-[1px]",
            role: "dialog",
            aria_modal: "true",
            aria_label: "{title}",
            tabindex: "-1",
            onkeydown: move |evt: KeyboardEvent| {
                if evt.key() == Key::Escape {
                    evt.prevent_default();
                    dismiss();
                }
            },
            onclick: move |_| dismiss(),
            div {
                class: "relative z-10 w-full max-w-lg rounded-2xl border-2 border-border bg-panel text-text shadow-2xl overflow-hidden",
                onclick: move |evt| evt.stop_propagation(),

                // Header
                div { class: "flex items-start justify-between gap-3 px-5 py-4 border-b border-border bg-surface",
                    div { class: "flex items-start gap-2.5 min-w-0",
                        div { class: "mt-0.5 text-accent flex-shrink-0",
                            Ld { icon: LdSparkles, size: 18 }
                        }
                        div { class: "min-w-0",
                            h2 { class: "text-base font-semibold text-text leading-snug",
                                "{title}"
                            }
                            p { class: "text-xs text-text-muted mt-0.5",
                                "{subtitle}"
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "p-1.5 rounded-lg text-text-muted hover:text-text hover:bg-surface-hover cursor-pointer transition-colors flex-shrink-0",
                        aria_label: t("Close"),
                        title: t("Close"),
                        onclick: move |_| dismiss(),
                        Ld { icon: LdX, size: 16 }
                    }
                }

                // Body
                div { class: "px-5 py-4 max-h-[65vh] overflow-y-auto space-y-4 bg-panel text-text",
                    for entry in visible_entries {
                        div { key: "rel-{entry.version}", class: "space-y-2.5",
                            div { class: "flex items-center gap-2",
                                span { class: "text-xs font-mono font-semibold px-2 py-0.5 rounded-md bg-surface border border-border text-accent",
                                    "v{entry.version}"
                                }
                            }
                            ul { class: "space-y-2",
                                for item in entry.items.iter() {
                                    li { class: "flex items-start gap-2.5 text-sm leading-relaxed text-text",
                                        span {
                                            class: "mt-2 w-1.5 h-1.5 rounded-full bg-accent flex-shrink-0",
                                            aria_hidden: "true",
                                        }
                                        span { class: "min-w-0 flex-1", {t(item)} }
                                    }
                                }
                            }
                        }
                    }
                    if total_entries > INITIAL_COLLAPSED_VERSIONS {
                        div { class: "pt-1 flex justify-center",
                            button {
                                r#type: "button",
                                class: "px-3 py-1.5 rounded-lg border border-border bg-surface hover:bg-surface-hover text-xs font-medium text-accent transition-colors",
                                onclick: move |_| show_all_versions.set(!expanded),
                                if expanded {
                                    {t("Show fewer versions")}
                                } else {
                                    {tf("Show all {count} versions", &[("count", &total_entries.to_string())])}
                                }
                            }
                        }
                    }
                }

                // Footer
                div { class: "flex items-center justify-end px-5 py-3.5 border-t border-border bg-surface",
                    button {
                        r#type: "button",
                        class: "px-4 py-2 rounded-lg bg-accent hover:bg-accent-hover text-white text-sm font-medium cursor-pointer transition-colors",
                        onclick: move |_| dismiss(),
                        {t("Got it")}
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notes_for_transition_handles_upgrade_and_same_version() {
        assert!(!notes_for_transition(Some(892), 893).is_empty());
        assert!(notes_for_transition(Some(893), 893).is_empty());
        assert!(notes_for_transition(Some(900), 893).is_empty());
        assert!(!notes_for_transition(None, 893).is_empty());
    }
}
