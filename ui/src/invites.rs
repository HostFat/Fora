//! Handles pending board invitations and join requests
//!
//! This module manages the state of board invitations that are in the process
//! of being accepted or retrieved.

use fora_core::board_state::member::AuthorizedMember;
use fora_core::board_state::message::MessageId;
use fora_core::crypto::{ForaSigningKey, KeySetId};
use std::collections::HashMap;

/// Collection of pending board join requests
#[derive(Clone, Debug, Default)]
pub struct PendingInvites {
    /// Map of board owner key set IDs to pending join information
    pub map: HashMap<KeySetId, PendingBoardJoin>, // TODO: Make this private and use methods to access
}

impl PendingInvites {
    /// Creates a new instance of `PendingInvites`
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
        }
    }
}

/// Information about a pending board join
#[derive(Clone, Debug)]
pub struct PendingBoardJoin {
    /// The authorized member data for the join (`None` for compact QR invites
    /// where the inviter already published `AuthorizedMember` to the board's
    /// member shard; `Some` for legacy/programmatic/token/open-join flows).
    pub authorized_member: Option<AuthorizedMember>,
    /// The signing key for the invited member
    pub invitee_signing_key: ForaSigningKey,
    /// User's preferred nickname for this board
    pub preferred_nickname: String,
    /// Current status of the join request
    pub status: PendingBoardStatus,
    /// Timestamp (ms since epoch) when the status moved to `Subscribing`,
    /// used to detect stuck invitations that need retry.
    pub subscribing_since: Option<f64>,
    /// Number of times this invitation GET has been retried after timeout.
    /// On retry_count >= 1, falls back to requesting contract code from the
    /// network in case the local copy is stale.
    pub retry_count: u32,
    /// Category keys carried by the invite link. They are stored in the board
    /// once its state arrives, so the new member can read those categories
    /// without waiting for a key holder to come online.
    pub category_keys: Vec<(MessageId, [u8; 32])>,
    /// Local root profile the member key was chosen from, when there is one.
    pub profile_id: Option<String>,
}

/// Status of a pending board join request
#[derive(Clone, Debug, PartialEq)]
pub enum PendingBoardStatus {
    /// Ready to subscribe to board data
    PendingSubscription,
    /// Subscription request sent, waiting for response
    Subscribing,
    /// Successfully subscribed and retrieved board data
    Subscribed,
    /// Error occurred during subscription or retrieval
    Error(String),
}
