use fora_core::board_state::ban::{AuthorizedUserBan, UserBan};
use fora_core::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
use fora_core::board_state::member::{AuthorizedMember, Member};
use fora_core::board_state::privacy::{
    BoardCipherSpec, BoardDisplayMetadata, PrivacyMode, SealedBytes,
};
use fora_core::board_state::secret::{
    AuthorizedEncryptedSecretForMember, AuthorizedSecretVersionRecord, BoardSecretsV1,
    EncryptedSecretForMemberV1, SecretVersionRecordV1, SecretsDelta,
};
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1, OwnerKeysV1};
use fora_core::crypto::{AlgId, ForaSigningKey, VerifyingKeySet};
use freenet_scaffold::ComposableState;
use rand::rngs::OsRng;
use rand::RngCore;
use std::time::SystemTime;

fn random_sk() -> ForaSigningKey {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    ForaSigningKey::from_bytes(&seed)
}

/// Helper function to generate a random 32-byte secret
fn generate_board_secret() -> [u8; 32] {
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    secret
}

/// Helper to encrypt a secret for a member using ECIES (via the Ed25519 half of their VerifyingKeySet)
/// Returns (ciphertext, nonce, ephemeral_public_key)
fn encrypt_secret_for_member(
    secret: &[u8; 32],
    member_vks: &VerifyingKeySet,
) -> (Vec<u8>, [u8; 12], [u8; 32]) {
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};
    use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

    let ed_tagged = member_vks
        .get(AlgId::ED25519)
        .expect("Ed25519 key in VerifyingKeySet")
        .to_bytes();
    let ed_bytes: [u8; 32] = ed_tagged[6..].try_into().unwrap();
    let member_vk = ed25519_dalek::VerifyingKey::from_bytes(&ed_bytes).unwrap();

    // Convert Ed25519 public key to X25519
    let member_x25519_bytes = member_vk.to_montgomery().to_bytes();
    let member_x25519 = X25519PublicKey::from(member_x25519_bytes);

    // Generate ephemeral key pair
    let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
    let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);

    // Perform ECDH
    let shared_secret = ephemeral_secret.diffie_hellman(&member_x25519);

    // Derive encryption key from shared secret
    let cipher = Aes256Gcm::new_from_slice(shared_secret.as_bytes()).unwrap();

    // Generate random nonce
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    // Encrypt the secret
    let ciphertext = cipher.encrypt(nonce, secret.as_ref()).unwrap();

    (ciphertext, nonce_bytes, ephemeral_public.to_bytes())
}

#[test]
fn test_private_board_creation_and_encryption() {
    // Create owner signing key
    let owner_sk = random_sk();
    let owner_vk = owner_sk.verifying_key();
    let owner_id = owner_sk.member_id();

    // Generate board secret
    let board_secret = generate_board_secret();

    // Create encrypted secret for owner
    let (ciphertext, nonce, ephemeral_key) = encrypt_secret_for_member(&board_secret, &owner_vk);

    let encrypted_secret = EncryptedSecretForMemberV1 {
        member_id: owner_id,
        secret_version: 0,
        ciphertext,
        nonce,
        sender_ephemeral_public_key: ephemeral_key,
        provider: owner_id,
        category_id: None,
    };

    let auth_encrypted_secret =
        AuthorizedEncryptedSecretForMember::new(encrypted_secret, &owner_sk);

    // Create secret version record
    let secret_version = SecretVersionRecordV1 {
        version: 0,
        cipher_spec: BoardCipherSpec::Aes256Gcm,
        created_at: SystemTime::now(),
        category_id: None,
    };

    let auth_secret_version = AuthorizedSecretVersionRecord::new(secret_version, &owner_sk);

    // Create board secrets
    let secrets = BoardSecretsV1 {
        current_version: 0,
        versions: vec![auth_secret_version],
        encrypted_secrets: vec![auth_encrypted_secret],
    };

    // Create private board configuration
    let config = Configuration {
        privacy_mode: PrivacyMode::Private,
        display: BoardDisplayMetadata {
            name: SealedBytes::public("Test Private Board".to_string().into_bytes()),
            description: None,
        },
        owner_member_id: owner_id,
        updated_at: std::time::SystemTime::UNIX_EPOCH,
        ..Default::default()
    };

    let board_state = ChatBoardStateV1 {
        owner_keys: OwnerKeysV1::new(owner_vk),
        configuration: AuthorizedConfigurationV1::new(config, &owner_sk),
        secrets,
        ..Default::default()
    };

    let parameters = ChatBoardParametersV1 {
        owner: owner_sk.key_set_id(),
    };

    // Verify the board state
    board_state
        .verify(&board_state, &parameters)
        .expect("Board state should verify");

    // Verify it's a private board
    assert_eq!(
        board_state.configuration.configuration.privacy_mode,
        PrivacyMode::Private
    );

    // Verify secrets are present
    assert_eq!(board_state.secrets.current_version, 0);
    assert_eq!(board_state.secrets.versions.len(), 1);
    assert_eq!(board_state.secrets.encrypted_secrets.len(), 1);
}

#[test]
fn test_private_board_member_addition_with_secrets() {
    // Create owner
    let owner_sk = random_sk();
    let owner_vk = owner_sk.verifying_key();
    let owner_id = owner_sk.member_id();

    // Create initial private board
    let mut board_state = ChatBoardStateV1 {
        owner_keys: OwnerKeysV1::new(owner_vk.clone()),
        configuration: AuthorizedConfigurationV1::new(
            Configuration {
                privacy_mode: PrivacyMode::Private,
                display: BoardDisplayMetadata {
                    name: SealedBytes::public("Private Board".to_string().into_bytes()),
                    description: None,
                },
                owner_member_id: owner_id,
                updated_at: std::time::SystemTime::UNIX_EPOCH,
                ..Default::default()
            },
            &owner_sk,
        ),
        ..Default::default()
    };

    // Add initial secret
    let board_secret = generate_board_secret();
    let (ciphertext, nonce, ephemeral_key) = encrypt_secret_for_member(&board_secret, &owner_vk);

    let secret_version = SecretVersionRecordV1 {
        version: 0,
        cipher_spec: BoardCipherSpec::Aes256Gcm,
        created_at: SystemTime::now(),
        category_id: None,
    };

    board_state.secrets = BoardSecretsV1 {
        current_version: 0,
        versions: vec![AuthorizedSecretVersionRecord::new(
            secret_version,
            &owner_sk,
        )],
        encrypted_secrets: vec![AuthorizedEncryptedSecretForMember::new(
            EncryptedSecretForMemberV1 {
                member_id: owner_id,
                secret_version: 0,
                ciphertext,
                nonce,
                sender_ephemeral_public_key: ephemeral_key,
                provider: owner_id,
                category_id: None,
            },
            &owner_sk,
        )],
    };

    // Add a new member
    let member_sk = random_sk();
    let member_vk = member_sk.verifying_key();
    let member_id = member_sk.member_id();

    let member = Member {
        owner_member_id: owner_id,
        invited_by: owner_id,
        member_vk: member_vk.clone(),
        join_proof: None,
        open_join: None,
    };

    let auth_member = AuthorizedMember::new(member, &owner_sk);
    board_state.members.members.push(auth_member);

    // Generate encrypted secret for new member
    let (ciphertext, nonce, ephemeral_key) = encrypt_secret_for_member(&board_secret, &member_vk);

    let encrypted_secret_for_member = EncryptedSecretForMemberV1 {
        member_id,
        secret_version: 0,
        ciphertext,
        nonce,
        sender_ephemeral_public_key: ephemeral_key,
        provider: owner_id,
        category_id: None,
    };

    board_state
        .secrets
        .encrypted_secrets
        .push(AuthorizedEncryptedSecretForMember::new(
            encrypted_secret_for_member,
            &owner_sk,
        ));

    let parameters = ChatBoardParametersV1 {
        owner: owner_sk.key_set_id(),
    };

    // Verify the board state
    board_state
        .verify(&board_state, &parameters)
        .expect("Operation should succeed");

    // Verify both members have encrypted secrets
    assert_eq!(board_state.secrets.encrypted_secrets.len(), 2);
    assert!(board_state
        .secrets
        .encrypted_secrets
        .iter()
        .any(|s| s.secret.member_id == owner_id));
    assert!(board_state
        .secrets
        .encrypted_secrets
        .iter()
        .any(|s| s.secret.member_id == member_id));
}

#[test]
fn test_secret_rotation() {
    // Create owner
    let owner_sk = random_sk();
    let owner_vk = owner_sk.verifying_key();
    let owner_id = owner_sk.member_id();

    // Create member
    let member_sk = random_sk();
    let member_vk = member_sk.verifying_key();
    let member_id = member_sk.member_id();

    // Create initial private board with both members
    let mut board_state = ChatBoardStateV1 {
        owner_keys: OwnerKeysV1::new(owner_vk.clone()),
        configuration: AuthorizedConfigurationV1::new(
            Configuration {
                privacy_mode: PrivacyMode::Private,
                display: BoardDisplayMetadata {
                    name: SealedBytes::public("Private Board".to_string().into_bytes()),
                    description: None,
                },
                owner_member_id: owner_id,
                updated_at: std::time::SystemTime::UNIX_EPOCH,
                ..Default::default()
            },
            &owner_sk,
        ),
        ..Default::default()
    };

    // Add member
    board_state.members.members.push(AuthorizedMember::new(
        Member {
            owner_member_id: owner_id,
            invited_by: owner_id,
            member_vk: member_vk.clone(),
            join_proof: None,
            open_join: None,
        },
        &owner_sk,
    ));

    // Initial secret (version 0)
    let secret_v0 = generate_board_secret();
    let (ct1, n1, ek1) = encrypt_secret_for_member(&secret_v0, &owner_vk);
    let (ct2, n2, ek2) = encrypt_secret_for_member(&secret_v0, &member_vk);

    board_state.secrets = BoardSecretsV1 {
        current_version: 0,
        versions: vec![AuthorizedSecretVersionRecord::new(
            SecretVersionRecordV1 {
                version: 0,
                cipher_spec: BoardCipherSpec::Aes256Gcm,
                created_at: SystemTime::now(),
                category_id: None,
            },
            &owner_sk,
        )],
        encrypted_secrets: vec![
            AuthorizedEncryptedSecretForMember::new(
                EncryptedSecretForMemberV1 {
                    member_id: owner_id,
                    secret_version: 0,
                    ciphertext: ct1,
                    nonce: n1,
                    sender_ephemeral_public_key: ek1,
                    provider: owner_id,
                    category_id: None,
                },
                &owner_sk,
            ),
            AuthorizedEncryptedSecretForMember::new(
                EncryptedSecretForMemberV1 {
                    member_id,
                    secret_version: 0,
                    ciphertext: ct2,
                    nonce: n2,
                    sender_ephemeral_public_key: ek2,
                    provider: owner_id,
                    category_id: None,
                },
                &owner_sk,
            ),
        ],
    };

    // Rotate to version 1
    let secret_v1 = generate_board_secret();
    let (ct1_v1, n1_v1, ek1_v1) = encrypt_secret_for_member(&secret_v1, &owner_vk);
    let (ct2_v1, n2_v1, ek2_v1) = encrypt_secret_for_member(&secret_v1, &member_vk);

    let rotation_delta = SecretsDelta {
        current_version: Some(1),
        new_versions: vec![AuthorizedSecretVersionRecord::new(
            SecretVersionRecordV1 {
                version: 1,
                cipher_spec: BoardCipherSpec::Aes256Gcm,
                created_at: SystemTime::now(),
                category_id: None,
            },
            &owner_sk,
        )],
        new_encrypted_secrets: vec![
            AuthorizedEncryptedSecretForMember::new(
                EncryptedSecretForMemberV1 {
                    member_id: owner_id,
                    secret_version: 1,
                    ciphertext: ct1_v1,
                    nonce: n1_v1,
                    sender_ephemeral_public_key: ek1_v1,
                    provider: owner_id,
                    category_id: None,
                },
                &owner_sk,
            ),
            AuthorizedEncryptedSecretForMember::new(
                EncryptedSecretForMemberV1 {
                    member_id,
                    secret_version: 1,
                    ciphertext: ct2_v1,
                    nonce: n2_v1,
                    sender_ephemeral_public_key: ek2_v1,
                    provider: owner_id,
                    category_id: None,
                },
                &owner_sk,
            ),
        ],
    };

    let parameters = ChatBoardParametersV1 {
        owner: owner_sk.key_set_id(),
    };
    let current_state = board_state.clone();

    // Apply rotation delta
    board_state
        .secrets
        .apply_delta(&current_state, &parameters, &Some(rotation_delta))
        .expect("Operation should succeed");

    // Verify rotation succeeded
    assert_eq!(board_state.secrets.current_version, 1);
    assert_eq!(board_state.secrets.versions.len(), 2); // v0 and v1
    assert_eq!(board_state.secrets.encrypted_secrets.len(), 4); // 2 members × 2 versions

    // Verify both members have secrets for both versions
    assert!(board_state
        .secrets
        .encrypted_secrets
        .iter()
        .any(|s| s.secret.member_id == owner_id && s.secret.secret_version == 0));
    assert!(board_state
        .secrets
        .encrypted_secrets
        .iter()
        .any(|s| s.secret.member_id == owner_id && s.secret.secret_version == 1));
    assert!(board_state
        .secrets
        .encrypted_secrets
        .iter()
        .any(|s| s.secret.member_id == member_id && s.secret.secret_version == 0));
    assert!(board_state
        .secrets
        .encrypted_secrets
        .iter()
        .any(|s| s.secret.member_id == member_id && s.secret.secret_version == 1));
}

#[test]
fn test_ban_member_excludes_from_new_secrets() {
    // Create owner
    let owner_sk = random_sk();
    let owner_vk = owner_sk.verifying_key();
    let owner_id = owner_sk.member_id();

    // Create two members
    let member1_sk = random_sk();
    let member1_vk = member1_sk.verifying_key();
    let member1_id = member1_sk.member_id();

    let member2_sk = random_sk();
    let member2_vk = member2_sk.verifying_key();
    let member2_id = member2_sk.member_id();

    // Create initial private board
    let mut board_state = ChatBoardStateV1 {
        owner_keys: OwnerKeysV1::new(owner_vk.clone()),
        configuration: AuthorizedConfigurationV1::new(
            Configuration {
                privacy_mode: PrivacyMode::Private,
                display: BoardDisplayMetadata {
                    name: SealedBytes::public("Private Board".to_string().into_bytes()),
                    description: None,
                },
                owner_member_id: owner_id,
                updated_at: std::time::SystemTime::UNIX_EPOCH,
                ..Default::default()
            },
            &owner_sk,
        ),
        ..Default::default()
    };

    // Add both members
    board_state.members.members.push(AuthorizedMember::new(
        Member {
            owner_member_id: owner_id,
            invited_by: owner_id,
            member_vk: member1_vk.clone(),
            join_proof: None,
            open_join: None,
        },
        &owner_sk,
    ));
    board_state.members.members.push(AuthorizedMember::new(
        Member {
            owner_member_id: owner_id,
            invited_by: owner_id,
            member_vk: member2_vk.clone(),
            join_proof: None,
            open_join: None,
        },
        &owner_sk,
    ));

    // Initial secret with all three (owner + 2 members)
    let secret_v0 = generate_board_secret();
    let (ct1, n1, ek1) = encrypt_secret_for_member(&secret_v0, &owner_vk);
    let (ct2, n2, ek2) = encrypt_secret_for_member(&secret_v0, &member1_vk);
    let (ct3, n3, ek3) = encrypt_secret_for_member(&secret_v0, &member2_vk);

    board_state.secrets = BoardSecretsV1 {
        current_version: 0,
        versions: vec![AuthorizedSecretVersionRecord::new(
            SecretVersionRecordV1 {
                version: 0,
                cipher_spec: BoardCipherSpec::Aes256Gcm,
                created_at: SystemTime::now(),
                category_id: None,
            },
            &owner_sk,
        )],
        encrypted_secrets: vec![
            AuthorizedEncryptedSecretForMember::new(
                EncryptedSecretForMemberV1 {
                    member_id: owner_id,
                    secret_version: 0,
                    ciphertext: ct1,
                    nonce: n1,
                    sender_ephemeral_public_key: ek1,
                    provider: owner_id,
                    category_id: None,
                },
                &owner_sk,
            ),
            AuthorizedEncryptedSecretForMember::new(
                EncryptedSecretForMemberV1 {
                    member_id: member1_id,
                    secret_version: 0,
                    ciphertext: ct2,
                    nonce: n2,
                    sender_ephemeral_public_key: ek2,
                    provider: owner_id,
                    category_id: None,
                },
                &owner_sk,
            ),
            AuthorizedEncryptedSecretForMember::new(
                EncryptedSecretForMemberV1 {
                    member_id: member2_id,
                    secret_version: 0,
                    ciphertext: ct3,
                    nonce: n3,
                    sender_ephemeral_public_key: ek3,
                    provider: owner_id,
                    category_id: None,
                },
                &owner_sk,
            ),
        ],
    };

    // Ban member1
    let ban = UserBan {
        owner_member_id: owner_id,
        banned_at: SystemTime::now(),
        banned_user: member1_id,
        expires_at: None,
        target_member: None,
        invite_chain: Vec::new(),
        banned_ghostkey_fingerprint: None,
        banned_viso_pk: None,
    };

    board_state
        .bans
        .0
        .push(AuthorizedUserBan::new(ban, owner_id, &owner_sk));

    // Rotate secret (version 1) - should only include owner and member2, NOT member1
    let secret_v1 = generate_board_secret();
    let (ct1_v1, n1_v1, ek1_v1) = encrypt_secret_for_member(&secret_v1, &owner_vk);
    let (ct3_v1, n3_v1, ek3_v1) = encrypt_secret_for_member(&secret_v1, &member2_vk);

    let rotation_delta = SecretsDelta {
        current_version: Some(1),
        new_versions: vec![AuthorizedSecretVersionRecord::new(
            SecretVersionRecordV1 {
                version: 1,
                cipher_spec: BoardCipherSpec::Aes256Gcm,
                created_at: SystemTime::now(),
                category_id: None,
            },
            &owner_sk,
        )],
        new_encrypted_secrets: vec![
            AuthorizedEncryptedSecretForMember::new(
                EncryptedSecretForMemberV1 {
                    member_id: owner_id,
                    secret_version: 1,
                    ciphertext: ct1_v1,
                    nonce: n1_v1,
                    sender_ephemeral_public_key: ek1_v1,
                    provider: owner_id,
                    category_id: None,
                },
                &owner_sk,
            ),
            // NOTE: member1 is NOT included here
            AuthorizedEncryptedSecretForMember::new(
                EncryptedSecretForMemberV1 {
                    member_id: member2_id,
                    secret_version: 1,
                    ciphertext: ct3_v1,
                    nonce: n3_v1,
                    sender_ephemeral_public_key: ek3_v1,
                    provider: owner_id,
                    category_id: None,
                },
                &owner_sk,
            ),
        ],
    };

    let parameters = ChatBoardParametersV1 {
        owner: owner_sk.key_set_id(),
    };
    let current_state = board_state.clone();

    // Apply rotation delta
    board_state
        .secrets
        .apply_delta(&current_state, &parameters, &Some(rotation_delta))
        .expect("Operation should succeed");

    // Verify rotation succeeded
    assert_eq!(board_state.secrets.current_version, 1);

    // Verify member1 does NOT have a secret for version 1 (forward secrecy)
    assert!(!board_state
        .secrets
        .encrypted_secrets
        .iter()
        .any(|s| s.secret.member_id == member1_id && s.secret.secret_version == 1));

    // Verify owner and member2 DO have secrets for version 1
    assert!(board_state
        .secrets
        .encrypted_secrets
        .iter()
        .any(|s| s.secret.member_id == owner_id && s.secret.secret_version == 1));
    assert!(board_state
        .secrets
        .encrypted_secrets
        .iter()
        .any(|s| s.secret.member_id == member2_id && s.secret.secret_version == 1));

    // Verify member1 still has secret for version 0 (can decrypt old messages)
    assert!(board_state
        .secrets
        .encrypted_secrets
        .iter()
        .any(|s| s.secret.member_id == member1_id && s.secret.secret_version == 0));
}
