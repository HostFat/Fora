//! State version tracking for contract migrations.
//!
//! The version field allows contracts to:
//! 1. Detect states from older contract versions
//! 2. Reject states from unknown future versions
//! 3. Perform migration logic if needed

use super::{ChatBoardParametersV1, ChatBoardStateV1};
use freenet_scaffold::ComposableState;
use serde::{Deserialize, Serialize};

/// Current state version. Increment when making breaking changes to state format.
pub const CURRENT_STATE_VERSION: u32 = 1;

/// Wrapper for state version that implements ComposableState.
///
/// The version is metadata about the state format, not user content.
/// It doesn't change via deltas - it's set when the state is created
/// and verified to be compatible when loaded.
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug)]
pub struct StateVersion(pub u32);

impl ComposableState for StateVersion {
    type ParentState = ChatBoardStateV1;
    type Summary = u32;
    type Delta = ();
    type Parameters = ChatBoardParametersV1;

    fn verify(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
    ) -> Result<(), String> {
        // Accept version 0 (legacy states without version) and current version
        // Reject unknown future versions
        if self.0 > CURRENT_STATE_VERSION {
            return Err(format!(
                "Unknown state version {}. This contract supports versions 0-{}. \
                 Please upgrade your client.",
                self.0, CURRENT_STATE_VERSION
            ));
        }
        Ok(())
    }

    fn summarize(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
    ) -> Self::Summary {
        self.0
    }

    fn delta(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
        _old_state_summary: &Self::Summary,
    ) -> Option<Self::Delta> {
        // Version never changes via delta
        None
    }

    fn apply_delta(
        &mut self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
        _delta: &Option<Self::Delta>,
    ) -> Result<(), String> {
        // Version doesn't change via delta
        // When migrating, the contract would set this directly
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use freenet_stdlib::prelude::serde_json;

    #[test]
    fn test_version_default_is_zero() {
        let v = StateVersion::default();
        assert_eq!(v.0, 0);
    }

    #[test]
    fn test_version_verify_accepts_current() {
        let v = StateVersion(CURRENT_STATE_VERSION);
        let parent = ChatBoardStateV1::default();
        let params = ChatBoardParametersV1 {
            owner: crate::crypto::ForaSigningKey::from_bytes(&[1u8; 32]).key_set_id(),
        };
        assert!(v.verify(&parent, &params).is_ok());
    }

    #[test]
    fn test_version_verify_accepts_legacy() {
        let v = StateVersion(0);
        let parent = ChatBoardStateV1::default();
        let params = ChatBoardParametersV1 {
            owner: crate::crypto::ForaSigningKey::from_bytes(&[2u8; 32]).key_set_id(),
        };
        assert!(v.verify(&parent, &params).is_ok());
    }

    #[test]
    fn test_version_verify_rejects_future() {
        let v = StateVersion(CURRENT_STATE_VERSION + 1);
        let parent = ChatBoardStateV1::default();
        let params = ChatBoardParametersV1 {
            owner: crate::crypto::ForaSigningKey::from_bytes(&[3u8; 32]).key_set_id(),
        };
        assert!(v.verify(&parent, &params).is_err());
    }

    #[test]
    fn test_version_serialization_roundtrip() {
        // Test that version field serializes and deserializes correctly
        let v = StateVersion(CURRENT_STATE_VERSION);
        let serialized = serde_json::to_string(&v).unwrap();
        let deserialized: StateVersion = serde_json::from_str(&serialized).unwrap();
        assert_eq!(v, deserialized);
    }

    #[test]
    fn test_state_without_version_field_deserializes_with_default() {
        // Simulate a legacy state JSON that doesn't have a version field
        // The #[serde(default)] attribute should make version = 0
        use crate::board_state::configuration::{AuthorizedConfigurationV1, Configuration};

        let owner_sk = crate::crypto::ForaSigningKey::from_bytes(&[4u8; 32]);

        // Create a minimal state and serialize it
        let mut state = ChatBoardStateV1::default();
        let config = Configuration {
            owner_member_id: owner_sk.member_id(),
            updated_at: std::time::SystemTime::UNIX_EPOCH,
            ..Default::default()
        };
        state.configuration = AuthorizedConfigurationV1::new(config, &owner_sk);

        // Serialize to JSON, then manually remove the version field to simulate legacy state
        let mut json_value: serde_json::Value = serde_json::to_value(&state).unwrap();
        if let serde_json::Value::Object(ref mut map) = json_value {
            map.remove("version");
        }
        let legacy_json = serde_json::to_string(&json_value).unwrap();

        // Deserialize - should use default version (0)
        let deserialized: ChatBoardStateV1 = serde_json::from_str(&legacy_json).unwrap();
        assert_eq!(
            deserialized.version.0, 0,
            "Legacy state without version field should deserialize with version=0"
        );
    }

    #[test]
    fn test_state_with_version_field_roundtrips() {
        use crate::board_state::configuration::{AuthorizedConfigurationV1, Configuration};

        let owner_sk = crate::crypto::ForaSigningKey::from_bytes(&[5u8; 32]);

        let mut state = ChatBoardStateV1::default();
        let config = Configuration {
            owner_member_id: owner_sk.member_id(),
            updated_at: std::time::SystemTime::UNIX_EPOCH,
            ..Default::default()
        };
        state.configuration = AuthorizedConfigurationV1::new(config, &owner_sk);
        state.version = StateVersion(CURRENT_STATE_VERSION);

        // Serialize and deserialize
        let json = serde_json::to_string(&state).unwrap();
        let deserialized: ChatBoardStateV1 = serde_json::from_str(&json).unwrap();

        assert_eq!(deserialized.version.0, CURRENT_STATE_VERSION);
    }
}
