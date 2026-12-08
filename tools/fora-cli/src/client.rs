//! Native Freenet WebSocket client & contract WASM key derivation.
//!
//! Uses `freenet_stdlib::client_api::WebApi` over `tokio-tungstenite` against
//! the local Freenet node (`ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native`).

use freenet_stdlib::client_api::{ClientRequest, ContractRequest, ContractResponse, HostResponse, WebApi};
use freenet_stdlib::prelude::{
    ContractCode, ContractContainer, ContractInstanceId, ContractKey, ContractWasmAPIVersion,
    Parameters, UpdateData, WrappedContract, WrappedState,
};
use fora_core::board_state::activity::ActivityParametersV1;
use fora_core::board_state::member_shards::MemberShardParametersV1;
use fora_core::board_state::message::MessageId;
use fora_core::board_state::profiles::ProfileShardParametersV1;
use fora_core::board_state::sections::{SectionId, SectionParametersV1};
use fora_core::board_state::ChatBoardParametersV1;
use fora_core::crypto::KeySetId;
use fora_topic_core::TopicParamsV1;
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::time::timeout;

pub const DEFAULT_WS_URL: &str =
    "ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native";

const DEFAULT_OP_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ContractKind {
    Board,
    MemberShard,
    ProfileShard,
    Section,
    Topic,
    Activity,
}

impl ContractKind {
    pub fn wasm_filename(self) -> &'static str {
        match self {
            ContractKind::Board => "fora_contract.wasm",
            ContractKind::MemberShard => "fora_member_contract.wasm",
            ContractKind::ProfileShard => "fora_profile_contract.wasm",
            ContractKind::Section => "fora_section_contract.wasm",
            ContractKind::Topic => "fora_topic_contract.wasm",
            ContractKind::Activity => "fora_activity_contract.wasm",
        }
    }

    pub fn embedded_wasm(self) -> &'static [u8] {
        match self {
            ContractKind::Board => include_bytes!("../../../ui/public/contracts/fora_contract.wasm"),
            ContractKind::MemberShard => {
                include_bytes!("../../../ui/public/contracts/fora_member_contract.wasm")
            }
            ContractKind::ProfileShard => {
                include_bytes!("../../../ui/public/contracts/fora_profile_contract.wasm")
            }
            ContractKind::Section => {
                include_bytes!("../../../ui/public/contracts/fora_section_contract.wasm")
            }
            ContractKind::Topic => {
                include_bytes!("../../../ui/public/contracts/fora_topic_contract.wasm")
            }
            ContractKind::Activity => {
                include_bytes!("../../../ui/public/contracts/fora_activity_contract.wasm")
            }
        }
    }
}

/// Locate an on-disk `contracts/` directory if explicitly specified or present
/// in an enclosing repository checkout. Returns `Ok(None)` when running as a
/// standalone binary outside a checkout, in which case built-in embedded WASMs
/// are used automatically.
pub fn locate_contracts_dir(override_dir: Option<&Path>) -> Result<Option<PathBuf>, String> {
    if let Some(dir) = override_dir {
        if dir.join("fora_contract.wasm").exists() {
            return Ok(Some(dir.to_path_buf()));
        }
        return Err(format!(
            "fora_contract.wasm not found in {}",
            dir.display()
        ));
    }

    // Check relative to current working directory and executable directory.
    let mut candidates = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        let mut p = Some(cwd.as_path());
        while let Some(dir) = p {
            candidates.push(dir.join("ui").join("public").join("contracts"));
            p = dir.parent();
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut p = exe.parent();
        while let Some(dir) = p {
            candidates.push(dir.join("ui").join("public").join("contracts"));
            p = dir.parent();
        }
    }

    for candidate in candidates {
        if candidate.join("fora_contract.wasm").exists() {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

pub fn to_cbor_vec<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(value, &mut bytes)
        .map_err(|e| format!("CBOR serialization failed: {e}"))?;
    Ok(bytes)
}

pub struct FreenetClient {
    api: WebApi,
    contracts_dir: Option<PathBuf>,
    wasm_cache: HashMap<ContractKind, Vec<u8>>,
    op_timeout: Duration,
}

impl FreenetClient {
    pub async fn connect(ws_url: &str, contracts_dir: Option<PathBuf>) -> Result<Self, String> {
        let (ws_stream, _) = timeout(
            Duration::from_secs(15),
            tokio_tungstenite::connect_async(ws_url),
        )
        .await
        .map_err(|_| format!("Timed out connecting to Freenet node at {ws_url}"))?
        .map_err(|e| format!("Failed to connect to Freenet node at {ws_url}: {e}"))?;
        let api = WebApi::start(ws_stream);
        Ok(Self {
            api,
            contracts_dir,
            wasm_cache: HashMap::new(),
            op_timeout: DEFAULT_OP_TIMEOUT,
        })
    }

    pub fn load_wasm(&mut self, kind: ContractKind) -> Result<Vec<u8>, String> {
        if let Some(bytes) = self.wasm_cache.get(&kind) {
            return Ok(bytes.clone());
        }
        let bytes = match &self.contracts_dir {
            Some(dir) => {
                let path = dir.join(kind.wasm_filename());
                fs::read(&path)
                    .map_err(|e| format!("Failed to read contract WASM {}: {e}", path.display()))?
            }
            None => kind.embedded_wasm().to_vec(),
        };
        self.wasm_cache.insert(kind, bytes.clone());
        Ok(bytes)
    }

    pub fn contract_key(
        &mut self,
        kind: ContractKind,
        params_bytes: Vec<u8>,
    ) -> Result<(ContractKey, ContractContainer), String> {
        let wasm = self.load_wasm(kind)?;
        let code = ContractCode::from(wasm);
        let params = Parameters::from(params_bytes);
        let key = ContractKey::from_params_and_code(params.clone(), code.clone());
        let container = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
            std::sync::Arc::new(code),
            params,
        )));
        Ok((key, container))
    }

    pub fn board_key(&mut self, owner: KeySetId) -> Result<(ContractKey, ContractContainer), String> {
        let params = to_cbor_vec(&ChatBoardParametersV1 { owner })?;
        self.contract_key(ContractKind::Board, params)
    }

    pub fn member_shard_key(
        &mut self,
        owner: KeySetId,
        bucket: u16,
        page: u32,
    ) -> Result<(ContractKey, ContractContainer), String> {
        let params = to_cbor_vec(&MemberShardParametersV1::with_page(owner, bucket, page))?;
        self.contract_key(ContractKind::MemberShard, params)
    }

    pub fn profile_shard_key(
        &mut self,
        owner: KeySetId,
        bucket: u16,
        page: u32,
    ) -> Result<(ContractKey, ContractContainer), String> {
        let params = to_cbor_vec(&ProfileShardParametersV1::with_page(owner, bucket, page))?;
        self.contract_key(ContractKind::ProfileShard, params)
    }

    pub fn section_key(
        &mut self,
        owner: KeySetId,
        section: SectionId,
        page: u32,
    ) -> Result<(ContractKey, ContractContainer), String> {
        let params = to_cbor_vec(&SectionParametersV1 {
            owner,
            section,
            page,
        })?;
        self.contract_key(ContractKind::Section, params)
    }

    pub fn topic_key(
        &mut self,
        owner: KeySetId,
        topic_id: MessageId,
        part: u32,
    ) -> Result<(ContractKey, ContractContainer), String> {
        let params = to_cbor_vec(&TopicParamsV1::new(owner, *topic_id.as_bytes(), part))?;
        self.contract_key(ContractKind::Topic, params)
    }

    pub fn activity_key(
        &mut self,
        owner: KeySetId,
        section: Option<SectionId>,
    ) -> Result<(ContractKey, ContractContainer), String> {
        let params = to_cbor_vec(&ActivityParametersV1 { owner, section })?;
        self.contract_key(ContractKind::Activity, params)
    }

    /// GET a contract's raw state bytes. Returns `Ok(None)` if the contract
    /// does not exist yet on the network (`NotFound`).
    pub async fn get_raw(&mut self, key: ContractKey) -> Result<Option<Vec<u8>>, String> {
        let target_id = *key.id();
        self.api
            .send(ClientRequest::ContractOp(ContractRequest::Get {
                key: target_id,
                return_contract_code: false,
                subscribe: false,
                blocking_subscribe: false,
            }))
            .await
            .map_err(|e| format!("WebApi send GET failed for {target_id}: {e}"))?;

        let deadline = tokio::time::Instant::now() + self.op_timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(format!("Timed out waiting for GET response on {target_id}"));
            }
            let res = timeout(remaining, self.api.recv())
                .await
                .map_err(|_| format!("Timed out waiting for GET response on {target_id}"))?;
            match res {
                Ok(HostResponse::ContractResponse(ContractResponse::GetResponse {
                    key: resp_key,
                    state,
                    ..
                })) if *resp_key.id() == target_id => {
                    return Ok(Some(state.as_ref().to_vec()));
                }
                Ok(HostResponse::ContractResponse(ContractResponse::NotFound {
                    instance_id,
                })) if instance_id == target_id => {
                    return Ok(None);
                }
                Ok(HostResponse::ContractResponse(ContractResponse::UpdateNotification { .. })) => {
                    continue;
                }
                Ok(other) => {
                    return Err(format!(
                        "Unexpected host response while GETting {target_id}: {other:?}"
                    ));
                }
                Err(err) => {
                    let msg = err.to_string();
                    if msg.contains("NotFound")
                        || msg.contains("not found")
                        || msg.contains("Failed to get contract")
                    {
                        return Ok(None);
                    }
                    return Err(format!("GET {target_id} failed: {msg}"));
                }
            }
        }
    }

    /// PUT a brand-new (or additive) contract state to the Freenet node.
    pub async fn put_raw(
        &mut self,
        container: ContractContainer,
        state_bytes: Vec<u8>,
    ) -> Result<ContractKey, String> {
        let target_id = *container.key().id();
        self.api
            .send(ClientRequest::ContractOp(ContractRequest::Put {
                contract: container,
                state: WrappedState::new(state_bytes),
                related_contracts: Default::default(),
                subscribe: false,
                blocking_subscribe: false,
            }))
            .await
            .map_err(|e| format!("WebApi send PUT failed for {target_id}: {e}"))?;

        let deadline = tokio::time::Instant::now() + self.op_timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(format!("Timed out waiting for PUT response on {target_id}"));
            }
            let res = timeout(remaining, self.api.recv())
                .await
                .map_err(|_| format!("Timed out waiting for PUT response on {target_id}"))?;
            match res {
                Ok(HostResponse::ContractResponse(ContractResponse::PutResponse { key }))
                    if *key.id() == target_id =>
                {
                    return Ok(key);
                }
                Ok(HostResponse::ContractResponse(ContractResponse::UpdateNotification { .. })) => {
                    continue;
                }
                Ok(other) => {
                    return Err(format!(
                        "Unexpected host response while PUTting {target_id}: {other:?}"
                    ));
                }
                Err(err) => {
                    return Err(format!("PUT {target_id} rejected by node: {err}"));
                }
            }
        }
    }

    /// UPDATE an existing contract with a CBOR delta (or state) payload.
    pub async fn update_delta_raw(
        &mut self,
        key: ContractKey,
        delta_bytes: Vec<u8>,
    ) -> Result<(), String> {
        let target_id = *key.id();
        self.api
            .send(ClientRequest::ContractOp(ContractRequest::Update {
                key,
                data: UpdateData::Delta(delta_bytes.into()),
            }))
            .await
            .map_err(|e| format!("WebApi send UPDATE failed for {target_id}: {e}"))?;

        let deadline = tokio::time::Instant::now() + self.op_timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(format!(
                    "Timed out waiting for UPDATE response on {target_id}"
                ));
            }
            let res = timeout(remaining, self.api.recv())
                .await
                .map_err(|_| format!("Timed out waiting for UPDATE response on {target_id}"))?;
            match res {
                Ok(HostResponse::ContractResponse(ContractResponse::UpdateResponse {
                    key: resp_key,
                    ..
                })) if *resp_key.id() == target_id => {
                    return Ok(());
                }
                Ok(HostResponse::ContractResponse(ContractResponse::UpdateNotification { .. })) => {
                    continue;
                }
                Ok(other) => {
                    return Err(format!(
                        "Unexpected host response while UPDATEing {target_id}: {other:?}"
                    ));
                }
                Err(err) => {
                    return Err(format!("UPDATE {target_id} rejected by node: {err}"));
                }
            }
        }
    }

    pub async fn get_cbor<T: serde::de::DeserializeOwned>(
        &mut self,
        key: ContractKey,
    ) -> Result<Option<T>, String> {
        match self.get_raw(key).await? {
            None => Ok(None),
            Some(bytes) if bytes.is_empty() => Ok(None),
            Some(bytes) => {
                let decoded: T = fora_core::cbor_de::decode_slice(&bytes)
                    .map_err(|e| format!("CBOR decode failed for {}: {e}", key.id()))?;
                Ok(Some(decoded))
            }
        }
    }

    /// Helper for contracts whose first write may need PUT (when NotFound) and
    /// subsequent writes use UPDATE delta.
    pub async fn put_or_update_delta(
        &mut self,
        key: ContractKey,
        container: ContractContainer,
        exists: bool,
        full_state_bytes: Vec<u8>,
        delta_bytes: Vec<u8>,
    ) -> Result<ContractInstanceId, String> {
        let id = *key.id();
        if exists {
            self.update_delta_raw(key, delta_bytes).await?;
        } else {
            self.put_raw(container, full_state_bytes).await?;
        }
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_wasms_have_valid_magic_header() {
        let kinds = [
            ContractKind::Board,
            ContractKind::MemberShard,
            ContractKind::ProfileShard,
            ContractKind::Section,
            ContractKind::Topic,
            ContractKind::Activity,
        ];
        for kind in kinds {
            let bytes = kind.embedded_wasm();
            assert!(
                bytes.len() > 1024,
                "{:?} embedded WASM unexpectedly small ({} bytes)",
                kind,
                bytes.len()
            );
            assert_eq!(
                &bytes[..4],
                b"\0asm",
                "{:?} embedded WASM missing \\0asm header",
                kind
            );
        }
    }

    #[test]
    fn explicit_missing_contracts_dir_returns_error() {
        let missing = PathBuf::from("nonexistent_contracts_dir_for_test_12345");
        assert!(locate_contracts_dir(Some(&missing)).is_err());
    }
}
