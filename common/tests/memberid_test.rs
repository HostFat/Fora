use fora_core::board_state::member::MemberId;
use fora_core::crypto::{identity_key_set_id, ForaSigningKey};
use std::collections::HashSet;
use std::str::FromStr;

#[cfg(test)]
mod id_tests {
    use super::*;
    use rand::RngCore;

    #[test]
    fn member_ids_are_key_set_id_derived_and_roundtrip() {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        let signing_key = ForaSigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        let member_id: MemberId = MemberId::from(&verifying_key);

        assert_eq!(member_id.as_bytes().len(), 32);
        assert_eq!(
            member_id.as_bytes(),
            identity_key_set_id(&verifying_key).as_bytes()
        );

        let display = format!("{}", member_id);
        assert_eq!(MemberId::from_str(&display).unwrap(), member_id);
    }

    #[test]
    fn display_strings_are_unique_at_forum_scale() {
        let mut display_ids = HashSet::new();
        for i in 0u32..128 {
            let mut seed = [0u8; 32];
            seed[..4].copy_from_slice(&i.to_le_bytes());
            let signing_key = ForaSigningKey::from_bytes(&seed);
            let member_id = signing_key.member_id();
            assert!(
                display_ids.insert(format!("{}", member_id)),
                "two member ids rendered the same display string"
            );
        }
        for i in 0u32..10_000 {
            let hash = blake3::hash(&i.to_le_bytes());
            let member_id = MemberId::from_bytes(*hash.as_bytes());
            assert!(
                display_ids.insert(format!("{}", member_id)),
                "two member ids rendered the same display string"
            );
        }
    }
}
