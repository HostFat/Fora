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
use plaza_dm_core::delegate::{
    DmDelegateEnvelope, DmDelegateResponseEnvelope, DmDelegateResponseMsg,
};
use state::DmDelegateStateV1;

const STATE_KEY_SUFFIX: &[u8] = b"/plaza_dm_state_v1";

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
            "plaza-dm-delegate does not accept inter-delegate calls (caller: {caller})"
        ))),
        None => Err(DelegateError::Other("missing message origin".to_string())),
        Some(_) => Err(DelegateError::Other(
            "unsupported message origin".to_string(),
        )),
    }
}

fn load_state<S: SecretStore>(ctx: &mut S, key: &[u8]) -> Result<DmDelegateStateV1, DelegateError> {
    match ctx.get_secret(key) {
        Some(bytes) => DmDelegateStateV1::decode(&bytes)
            .map_err(|error| DelegateError::Deser(error.to_string())),
        None => Ok(DmDelegateStateV1::default()),
    }
}

fn save_state<S: SecretStore>(
    ctx: &mut S,
    key: &[u8],
    state: &DmDelegateStateV1,
) -> Result<(), DelegateError> {
    let bytes = state
        .encode()
        .map_err(|error| DelegateError::Deser(error.to_string()))?;
    let stored = ctx.set_secret(key, &bytes);
    if ctx.fail_on_write_error() && !stored {
        return Err(DelegateError::Other(
            "failed to store the DM delegate state".to_string(),
        ));
    }
    Ok(())
}

fn app_response(
    request_id: u64,
    response: &DmDelegateResponseMsg,
) -> Result<OutboundDelegateMsg, DelegateError> {
    let envelope = DmDelegateResponseEnvelope {
        request_id,
        response: response.clone(),
    };
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&envelope, &mut bytes)
        .map_err(|error| DelegateError::Deser(format!("serialize response: {error}")))?;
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

    let InboundDelegateMsg::ApplicationMessage(app_msg) = message else {
        return Err(DelegateError::Other(
            "plaza-dm-delegate only accepts application messages".to_string(),
        ));
    };
    if app_msg.processed {
        return Err(DelegateError::Other(
            "cannot process an already processed message".to_string(),
        ));
    }
    let envelope: DmDelegateEnvelope =
        ciborium::de::from_reader(app_msg.payload.as_slice())
            .map_err(|error| DelegateError::Deser(format!("decode request: {error}")))?;
    let key = storage_key(&origin);
    let mut state = load_state(ctx, &key)?;
    let prev_version = state.version;
    let response = state.apply(envelope.request);
    if state.version != prev_version {
        save_state(ctx, &key, &state)?;
    }
    Ok(vec![app_response(envelope.request_id, &response)?])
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
pub extern "C" fn plaza_dm_delegate_revision() -> u32 {
    2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_storage_key_is_namespaced_per_origin() {
        assert_eq!(storage_key(b"origin-a"), b"origin-a/plaza_dm_state_v1");
        assert_eq!(storage_key(b"origin-b"), b"origin-b/plaza_dm_state_v1");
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
        let response = DmDelegateResponseMsg::Status {
            identity: [0u8; 32],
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
    }

    impl SecretStore for MockSecretStore {
        fn get_secret(&self, key: &[u8]) -> Option<Vec<u8>> {
            self.data.get(key).cloned()
        }

        fn set_secret(&mut self, key: &[u8], value: &[u8]) -> bool {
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
        request: plaza_dm_core::delegate::DmDelegateRequestMsg,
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
        use plaza_dm_core::delegate::{DmBackupV1, DmDelegateRequestMsg};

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
}
