//! Freenet delegate for `plaza-dm`.
//!
//! The delegate owns the DM identity seed, device signing/key-encapsulation
//! seeds, conversation keys and the local index. The web app sends requests
//! through `DmDelegateRequestMsg` and receives `DmDelegateResponseMsg`.

#![allow(unexpected_cfgs)]

mod state;

use freenet_stdlib::prelude::{
    delegate, ApplicationMessage, DelegateContext, DelegateCtx, DelegateError, DelegateInterface,
    InboundDelegateMsg, MessageOrigin, OutboundDelegateMsg, Parameters,
};
use fora_dm_core::delegate::{
    DmDelegateEnvelope, DmDelegateResponseEnvelope, DmDelegateResponseMsg,
};
use state::DmDelegateStateV1;

const STATE_KEY_SUFFIX: &[u8] = b"/fora_dm_state_v1";
/// Pre-decode upper bound on inbound application message payloads (5 MiB,
/// comfortably above `MAX_BACKUP_BYTES` = 4 MiB plus CBOR envelope overhead).
const MAX_APP_MSG_PAYLOAD_BYTES: usize = 5 * 1024 * 1024;

trait SecretStore {
    fn get_secret(&self, key: &[u8]) -> Option<Vec<u8>>;
    fn set_secret(&mut self, key: &[u8], value: &[u8]) -> bool;
    fn fail_on_write_error(&self) -> bool {
        cfg!(target_family = "wasm")
    }
}

impl SecretStore for DelegateCtx {
    fn get_secret(&self, key: &[u8]) -> Option<Vec<u8>> {
        DelegateCtx::get_secret(self, key)
    }

    fn set_secret(&mut self, key: &[u8], value: &[u8]) -> bool {
        DelegateCtx::set_secret(self, key, value)
    }
}

struct DmDelegate;

fn storage_key(origin: &[u8]) -> Vec<u8> {
    let mut key = origin.to_vec();
    key.extend_from_slice(STATE_KEY_SUFFIX);
    key
}

fn check_origin(origin: Option<MessageOrigin>) -> Result<Vec<u8>, DelegateError> {
    match origin {
        Some(MessageOrigin::WebApp(contract_id)) => Ok(contract_id.as_bytes().to_vec()),
        Some(MessageOrigin::Delegate(caller)) => Err(DelegateError::Other(format!(
            "fora-dm-delegate does not accept inter-delegate calls (caller: {caller})"
        ))),
        None => Err(DelegateError::Other("missing message origin".to_string())),
        Some(_) => Err(DelegateError::Other(
            "unsupported message origin".to_string(),
        )),
    }
}

fn load_state<S: SecretStore>(
    ctx: &mut S,
    key: &[u8],
) -> Result<(DmDelegateStateV1, bool), DelegateError> {
    match ctx.get_secret(key) {
        Some(mut bytes) => {
            let result = DmDelegateStateV1::decode_with_migration(&bytes)
                .map_err(|error| DelegateError::Deser(error.to_string()));
            fora_dm_core::wipe_bytes(&mut bytes);
            result
        }
        None => Ok((DmDelegateStateV1::default(), false)),
    }
}

fn save_state<S: SecretStore>(
    ctx: &mut S,
    key: &[u8],
    state: &DmDelegateStateV1,
) -> Result<(), DelegateError> {
    let mut bytes = state
        .encode()
        .map_err(|error| DelegateError::Deser(error.to_string()))?;
    let stored = ctx.set_secret(key, &bytes);
    fora_dm_core::wipe_bytes(&mut bytes);
    if ctx.fail_on_write_error() && !stored {
        return Err(DelegateError::Other(
            "failed to store the DM delegate state".to_string(),
        ));
    }
    Ok(())
}

fn app_response(
    request_id: u64,
    response: DmDelegateResponseMsg,
) -> Result<OutboundDelegateMsg, DelegateError> {
    let mut envelope = DmDelegateResponseEnvelope {
        request_id,
        response,
    };
    let mut bytes = Vec::new();
    let ser = ciborium::ser::into_writer(&envelope, &mut bytes)
        .map_err(|error| DelegateError::Deser(format!("serialize response: {error}")));
    envelope.response.wipe_secrets();
    if let Err(error) = ser {
        fora_dm_core::wipe_bytes(&mut bytes);
        return Err(error);
    }
    let message = ApplicationMessage::new(bytes)
        .with_context(DelegateContext::default())
        .processed(true);
    Ok(OutboundDelegateMsg::ApplicationMessage(message))
}

fn process_with_store<S: SecretStore>(
    ctx: &mut S,
    _parameters: Parameters<'static>,
    origin: Option<MessageOrigin>,
    message: InboundDelegateMsg,
) -> Result<Vec<OutboundDelegateMsg>, DelegateError> {
    // Fail-closed: authenticate origin BEFORE inspecting or dispatching any message.
    let origin = check_origin(origin)?;

    let InboundDelegateMsg::ApplicationMessage(mut app_msg) = message else {
        return Err(DelegateError::Other(
            "fora-dm-delegate only accepts application messages".to_string(),
        ));
    };
    if app_msg.processed {
        fora_dm_core::wipe_bytes(&mut app_msg.payload);
        return Err(DelegateError::Other(
            "cannot process an already processed message".to_string(),
        ));
    }
    if app_msg.payload.len() > MAX_APP_MSG_PAYLOAD_BYTES {
        let len = app_msg.payload.len();
        fora_dm_core::wipe_bytes(&mut app_msg.payload);
        return Err(DelegateError::Deser(format!(
            "request payload too large ({len} bytes > {MAX_APP_MSG_PAYLOAD_BYTES} byte limit)"
        )));
    }
    let envelope: DmDelegateEnvelope = {
        let mut slice = app_msg.payload.as_slice();
        let decoded = ciborium::de::from_reader(&mut slice)
            .map_err(|error| DelegateError::Deser(format!("decode request: {error}")))
            .and_then(|val| {
                if slice.is_empty() {
                    Ok(val)
                } else {
                    Err(DelegateError::Deser(
                        "trailing bytes after request CBOR".to_string(),
                    ))
                }
            });
        fora_dm_core::wipe_bytes(&mut app_msg.payload);
        decoded?
    };
    let key = storage_key(&origin);
    let (mut state, migrated) = load_state(ctx, &key)?;
    let (response, dirty) = state.apply_with_dirty(envelope.request);
    if migrated || dirty {
        save_state(ctx, &key, &state)?;
    }
    Ok(vec![app_response(envelope.request_id, response)?])
}

#[delegate]
impl DelegateInterface for DmDelegate {
    fn process(
        ctx: &mut DelegateCtx,
        parameters: Parameters<'static>,
        origin: Option<MessageOrigin>,
        message: InboundDelegateMsg,
    ) -> Result<Vec<OutboundDelegateMsg>, DelegateError> {
        process_with_store(ctx, parameters, origin, message)
    }
}

/// Revision marker: a bump changes the delegate wasm and therefore its key.
#[no_mangle]
pub extern "C" fn fora_dm_delegate_revision() -> u32 {
    3
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_dm_core::{identity_id_from_seed, signing_key_set_from_seed};

    #[test]
    fn the_storage_key_is_namespaced_per_origin() {
        assert_eq!(storage_key(b"origin-a"), b"origin-a/fora_dm_state_v1");
        assert_eq!(storage_key(b"origin-b"), b"origin-b/fora_dm_state_v1");
    }

    #[test]
    fn an_empty_store_decodes_as_default() {
        let state = DmDelegateStateV1::default();
        let bytes = state.encode().unwrap();
        let decoded = DmDelegateStateV1::decode(&bytes).unwrap();
        assert_eq!(decoded.version, 0);
        assert!(decoded.identities.is_empty());
    }

    #[test]
    fn a_response_round_trips() {
        let vks = signing_key_set_from_seed(&[1u8; 32]).verifying_keys();
        let response = DmDelegateResponseMsg::Status {
            identity: [0u8; 32],
            verifying_keys: vks,
            devices: Vec::new(),
            conversations: 0,
            blocked: 0,
        };
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&response, &mut bytes).unwrap();
        let decoded: DmDelegateResponseMsg = ciborium::de::from_reader(bytes.as_slice()).unwrap();
        assert!(matches!(decoded, DmDelegateResponseMsg::Status { .. }));
    }

    #[derive(Default)]
    struct MockSecretStore {
        data: std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
        writes: usize,
    }

    impl SecretStore for MockSecretStore {
        fn get_secret(&self, key: &[u8]) -> Option<Vec<u8>> {
            self.data.get(key).cloned()
        }

        fn set_secret(&mut self, key: &[u8], value: &[u8]) -> bool {
            self.writes += 1;
            self.data.insert(key.to_vec(), value.to_vec());
            true
        }

        fn fail_on_write_error(&self) -> bool {
            true
        }
    }

    fn send_with_store(
        store: &mut MockSecretStore,
        origin: Option<MessageOrigin>,
        request_id: u64,
        request: fora_dm_core::delegate::DmDelegateRequestMsg,
    ) -> Result<DmDelegateResponseEnvelope, DelegateError> {
        let mut payload = Vec::new();
        ciborium::ser::into_writer(
            &DmDelegateEnvelope {
                request_id,
                request,
            },
            &mut payload,
        )
        .unwrap();
        let inbound = InboundDelegateMsg::ApplicationMessage(ApplicationMessage::new(payload));
        let out = process_with_store(store, Parameters::from(vec![]), origin, inbound)?;
        let Some(OutboundDelegateMsg::ApplicationMessage(app_msg)) = out.into_iter().next() else {
            panic!("expected ApplicationMessage response");
        };
        Ok(ciborium::de::from_reader(app_msg.payload.as_slice()).unwrap())
    }

    #[test]
    fn rejects_missing_origin_before_dispatch() {
        // Invalid CBOR payload proves origin is checked before message dispatch/deser.
        let inbound = InboundDelegateMsg::ApplicationMessage(ApplicationMessage::new(vec![0xff]));
        let result = DmDelegate::process(
            &mut DelegateCtx::default(),
            Parameters::from(vec![]),
            None,
            inbound,
        );
        match result {
            Err(DelegateError::Other(msg)) => {
                assert!(msg.contains("missing message origin"), "got: {msg}");
            }
            other => panic!("expected DelegateError::Other, got {other:?}"),
        }
    }

    #[test]
    fn rejects_inter_delegate_origin_before_dispatch() {
        use freenet_stdlib::prelude::{CodeHash, DelegateKey};

        let caller = DelegateKey::new([55u8; 32], CodeHash::new([66u8; 32]));
        let inbound = InboundDelegateMsg::ApplicationMessage(ApplicationMessage::new(vec![]));
        let result = DmDelegate::process(
            &mut DelegateCtx::default(),
            Parameters::from(vec![]),
            Some(MessageOrigin::Delegate(caller)),
            inbound,
        );
        match result {
            Err(DelegateError::Other(msg)) => {
                assert!(
                    msg.contains("does not accept inter-delegate calls"),
                    "got: {msg}"
                );
            }
            other => panic!("expected DelegateError::Other, got {other:?}"),
        }
    }

    #[test]
    fn export_all_and_backup_are_origin_isolated() {
        use freenet_stdlib::prelude::ContractInstanceId;
        use fora_dm_core::delegate::{DmBackupV1, DmDelegateRequestMsg};

        let mut store = MockSecretStore::default();
        let origin_a = Some(MessageOrigin::WebApp(ContractInstanceId::new([1u8; 32])));
        let origin_b = Some(MessageOrigin::WebApp(ContractInstanceId::new([2u8; 32])));

        let init_a = send_with_store(
            &mut store,
            origin_a.clone(),
            1,
            DmDelegateRequestMsg::InitIdentity {
                identity_seed: [11u8; 32],
            },
        )
        .unwrap();
        assert!(matches!(init_a.response, DmDelegateResponseMsg::Ok));

        // Origin A's ExportAll returns Origin A's identity + active_identity.
        let exp_a = send_with_store(&mut store, origin_a, 2, DmDelegateRequestMsg::ExportAll)
            .unwrap();
        let DmDelegateResponseMsg::Backup { bytes: bytes_a } = exp_a.response else {
            panic!("expected Backup from Origin A");
        };
        let parsed_a: DmBackupV1 = ciborium::de::from_reader(bytes_a.as_slice()).unwrap();
        assert_eq!(parsed_a.identities.len(), 1);
        assert!(parsed_a.active_identity.is_some());

        // Origin B's ExportAll returns ZERO identities (cannot read Origin A's state).
        let exp_b = send_with_store(&mut store, origin_b, 3, DmDelegateRequestMsg::ExportAll)
            .unwrap();
        let DmDelegateResponseMsg::Backup { bytes: bytes_b } = exp_b.response else {
            panic!("expected Backup from Origin B");
        };
        let parsed_b: DmBackupV1 = ciborium::de::from_reader(bytes_b.as_slice()).unwrap();
        assert!(parsed_b.identities.is_empty());
        assert!(parsed_b.active_identity.is_none());
    }

    #[test]
    fn idempotent_open_conversation_key_skips_state_rewrite() {
        use freenet_stdlib::prelude::ContractInstanceId;
        use fora_dm_core::delegate::DmDelegateRequestMsg;

        let mut store = MockSecretStore::default();
        let origin = Some(MessageOrigin::WebApp(ContractInstanceId::new([7u8; 32])));
        let alice_seed = [11u8; 32];
        let bob_seed = [44u8; 32];
        let alice_id = identity_id_from_seed(&alice_seed);
        let bob_id = identity_id_from_seed(&bob_seed);

        send_with_store(
            &mut store,
            origin.clone(),
            1,
            DmDelegateRequestMsg::InitIdentity {
                identity_seed: alice_seed,
            },
        )
        .unwrap();
        send_with_store(
            &mut store,
            origin.clone(),
            2,
            DmDelegateRequestMsg::InitIdentity {
                identity_seed: bob_seed,
            },
        )
        .unwrap();
        let DmDelegateResponseMsg::DeviceCreated {
            device: alice_dev, ..
        } = send_with_store(
            &mut store,
            origin.clone(),
            3,
            DmDelegateRequestMsg::CreateDevice {
                identity: alice_id,
                label: "Alice".to_string(),
                signing_seed: [21u8; 32],
                kem_seed: [31u8; 32],
                created_at: 1_000,
            },
        )
        .unwrap()
        .response
        else {
            panic!("expected alice device");
        };
        let DmDelegateResponseMsg::DeviceCreated {
            device: bob_dev, ..
        } = send_with_store(
            &mut store,
            origin.clone(),
            4,
            DmDelegateRequestMsg::CreateDevice {
                identity: bob_id,
                label: "Bob".to_string(),
                signing_seed: [22u8; 32],
                kem_seed: [32u8; 32],
                created_at: 1_000,
            },
        )
        .unwrap()
        .response
        else {
            panic!("expected bob device");
        };
        send_with_store(
            &mut store,
            origin.clone(),
            5,
            DmDelegateRequestMsg::StoreConversationKey {
                identity: alice_id,
                contract_key: [1u8; 32],
                conversation_id: [2u8; 32],
                key_version: 0,
                key: [9u8; 32],
                peer: bob_id,
                title: None,
                generation: 0,
                created_at: 1_000,
            },
        )
        .unwrap();
        let DmDelegateResponseMsg::SealedKey { key: sealed } = send_with_store(
            &mut store,
            origin.clone(),
            6,
            DmDelegateRequestMsg::SealConversationKey {
                identity: alice_id,
                sealer_device: alice_dev.device_id,
                contract_key: [1u8; 32],
                conversation_id: [2u8; 32],
                key_version: 0,
                target_member: bob_id,
                target_device: bob_dev.device_id,
                target_kem_pk: bob_dev.kem_pk,
                nonce: [9u8; 24],
                sealed_at: 1_100,
            },
        )
        .unwrap()
        .response
        else {
            panic!("expected sealed key");
        };

        let writes_before = store.writes;
        let first = send_with_store(
            &mut store,
            origin.clone(),
            7,
            DmDelegateRequestMsg::OpenConversationKey {
                identity: bob_id,
                device_id: bob_dev.device_id,
                contract_key: [1u8; 32],
                conversation_id: [2u8; 32],
                signer_vks: alice_dev.verifying_keys.clone(),
                record: sealed.clone(),
            },
        )
        .unwrap();
        assert!(matches!(
            first.response,
            DmDelegateResponseMsg::ConversationKey {
                key: Some(k),
                ..
            } if k == [9u8; 32]
        ));
        assert_eq!(store.writes, writes_before + 1);

        let second = send_with_store(
            &mut store,
            origin,
            8,
            DmDelegateRequestMsg::OpenConversationKey {
                identity: bob_id,
                device_id: bob_dev.device_id,
                contract_key: [1u8; 32],
                conversation_id: [2u8; 32],
                signer_vks: alice_dev.verifying_keys,
                record: sealed,
            },
        )
        .unwrap();
        assert!(matches!(
            second.response,
            DmDelegateResponseMsg::ConversationKey {
                key: Some(k),
                ..
            } if k == [9u8; 32]
        ));
        assert_eq!(
            store.writes,
            writes_before + 1,
            "idempotent OpenConversationKey must not rewrite persisted state"
        );
    }

    #[test]
    fn idempotent_init_identity_skips_rewrite_and_u32_max_version_still_persists() {
        use freenet_stdlib::prelude::ContractInstanceId;
        use fora_dm_core::delegate::DmDelegateRequestMsg;

        let mut store = MockSecretStore::default();
        let origin = Some(MessageOrigin::WebApp(ContractInstanceId::new([9u8; 32])));
        let seed = [51u8; 32];

        send_with_store(
            &mut store,
            origin.clone(),
            1,
            DmDelegateRequestMsg::InitIdentity {
                identity_seed: seed,
            },
        )
        .unwrap();
        let writes_after_first = store.writes;

        // Re-initializing the already-active identity must NOT trigger a storage rewrite.
        send_with_store(
            &mut store,
            origin.clone(),
            2,
            DmDelegateRequestMsg::InitIdentity {
                identity_seed: seed,
            },
        )
        .unwrap();
        assert_eq!(store.writes, writes_after_first);

        // Force stored version to u32::MAX; next mutating request must wrap and still persist.
        let key = storage_key(ContractInstanceId::new([9u8; 32]).as_bytes());
        let (mut persisted, _) =
            DmDelegateStateV1::decode_with_migration(store.get_secret(&key).unwrap().as_slice())
                .unwrap();
        persisted.version = u32::MAX;
        store.set_secret(&key, &persisted.encode().unwrap());
        let writes_before_wrap = store.writes;

        let resp = send_with_store(
            &mut store,
            origin,
            3,
            DmDelegateRequestMsg::BlockIdentity {
                identity: identity_id_from_seed(&seed),
                target: [0x77u8; 32],
                blocked: true,
            },
        )
        .unwrap();
        assert!(matches!(resp.response, DmDelegateResponseMsg::Ok));
        assert_eq!(
            store.writes,
            writes_before_wrap + 1,
            "mutation at u32::MAX version must still persist via explicit dirty flag"
        );
        let (reloaded, _) =
            DmDelegateStateV1::decode_with_migration(store.get_secret(&key).unwrap().as_slice())
                .unwrap();
        assert_eq!(reloaded.version, 0);
        assert_eq!(
            reloaded.identity(&identity_id_from_seed(&seed)).unwrap().blocked,
            vec![[0x77u8; 32]]
        );
    }
}
