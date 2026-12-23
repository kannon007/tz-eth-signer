//! Strongly typed JSON DTOs for experimental V25 (`/api/v1/v25/*`) endpoints:
//! - `GET /api/v1/v25/status` (`StatusResponseV25`)
//! - `GET /api/v1/v25/pubkeys` (`GetPubkeysResponseV25`)
//! - `POST /api/v1/v25/sign/{pubkey}` (`SignV25Request` / `SignV25Response`)

use serde::{Deserialize, Serialize};
use tz_signer_wire::pq_v25::{
    CeremonyStatusV25, Erc8517Role, LeanXmssV25PublicKey, V25ConsensusDuty, V5Mode,
    ValidatorPubkeyInfoV25, V25_PUBLIC_KEY_LEN, V25_ROOT_LEN, V25_UPPER_PATH_LEN,
};
use tz_signer_wire::pq_v25_ext::{
    BootStateV25, SignV25Response, StatusResponseV25, StorageFaultV25, TaTelemetryV25,
    ValidatorSlotSummaryV25,
};
use tz_signer_wire::pq_v25_handover::SlotHandoverStateV25;
use tz_signer_wire::{ForkInfo, Root};

use crate::api_types::{encode_hex_0x, eth_serde, parse_hex_fixed, ApiParseError};
use crate::bls_dto::{AttDataDto, ExitDto, ForkInfoDto};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct V25CeremonyStatusDto {
    pub slot_id: u16,
    pub next_chunk: u32,
    pub subchunk_count: u16,
    pub chunk_count: u32,
    pub finalized: bool,
    pub final_root: Option<String>,
    pub xmss_pk: Option<String>,
    pub promoted: bool,
}

impl From<CeremonyStatusV25> for V25CeremonyStatusDto {
    fn from(s: CeremonyStatusV25) -> Self {
        Self {
            slot_id: s.slot_id.0,
            next_chunk: s.next_chunk,
            subchunk_count: s.subchunk_count,
            chunk_count: s.chunk_count,
            finalized: s.finalized,
            final_root: s.final_root.map(|r| encode_hex_0x(&r)),
            xmss_pk: s.xmss_pk.as_ref().map(|pk| encode_hex_0x(pk.as_bytes())),
            promoted: s.promoted,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct V25TaTelemetryDto {
    pub resident_heap_bytes: u64,
    pub peak_heap_bytes: u64,
    pub peak_stack_bytes: u64,
    pub last_batch_rpmb_write_delta: u64,
}

impl From<TaTelemetryV25> for V25TaTelemetryDto {
    fn from(t: TaTelemetryV25) -> Self {
        Self {
            resident_heap_bytes: t.resident_heap_bytes,
            peak_heap_bytes: t.peak_heap_bytes,
            peak_stack_bytes: t.peak_stack_bytes,
            last_batch_rpmb_write_delta: t.last_batch_rpmb_write_delta,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct V25ValidatorSlotSummaryDto {
    pub slot_id: u8,
    pub mode: String,
    pub role: String,
    pub erc8517_account: Option<u32>,
    pub xmss_pk: Option<String>,
    pub finalized: bool,
    pub tombstoned: bool,
    pub dpa_strikes: u8,
    pub next_leaf: u64,
    pub handover_state: String,
    pub expected_source_device_pk: Option<String>,
}

fn handover_state_name(s: SlotHandoverStateV25) -> &'static str {
    match s {
        SlotHandoverStateV25::NativeFresh => "NativeFresh",
        SlotHandoverStateV25::HandoverLocked => "HandoverLocked",
        SlotHandoverStateV25::UnlockedByTombstone => "UnlockedByTombstone",
        SlotHandoverStateV25::UnlockedByEmergencySkip => "UnlockedByEmergencySkip",
    }
}

impl From<ValidatorSlotSummaryV25> for V25ValidatorSlotSummaryDto {
    fn from(s: ValidatorSlotSummaryV25) -> Self {
        Self {
            slot_id: s.slot_id,
            mode: match s.mode {
                V5Mode::Fixed => "Fixed".into(),
                V5Mode::Orbit => "Orbit".into(),
            },
            role: match s.role {
                Erc8517Role::Validator => "Validator".into(),
                Erc8517Role::Builder => "Builder".into(),
            },
            erc8517_account: s.erc8517_account,
            xmss_pk: s.xmss_pk.as_ref().map(|pk| encode_hex_0x(pk.as_bytes())),
            finalized: s.finalized,
            tombstoned: s.tombstoned,
            dpa_strikes: s.dpa_strikes,
            next_leaf: s.next_leaf,
            handover_state: handover_state_name(s.handover_state).into(),
            expected_source_device_pk: s.expected_source_device_pk.map(|pk| encode_hex_0x(&pk)),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct V25StatusResponseDto {
    pub boot_state: String,
    pub storage_fault: Option<String>,
    pub init_id: Option<String>,
    pub manifest_gen: u64,
    pub v25_admin_nonce: u64,
    pub admin_xmss_last_leaves: Vec<Option<u32>>,
    pub active_slot_count: u8,
    pub slots: Vec<V25ValidatorSlotSummaryDto>,
    pub active_ceremony: Option<V25CeremonyStatusDto>,
    pub telemetry: Option<V25TaTelemetryDto>,
    pub device_attest_pk: Option<String>,
    pub import_x25519_pk: Option<String>,
    pub has_import_pq_psk: bool,
}

fn boot_state_name(s: BootStateV25) -> &'static str {
    match s {
        BootStateV25::B0 => "B0",
        BootStateV25::P1 => "P1",
        BootStateV25::P2 => "P2",
        BootStateV25::P3SwmPending => "P3SwmPending",
        BootStateV25::P3ColdPending => "P3ColdPending",
        BootStateV25::P4BootSealBPending => "P4BootSealBPending",
        BootStateV25::P4ManifestPending => "P4ManifestPending",
        BootStateV25::P4AnchorPending => "P4AnchorPending",
        BootStateV25::P5Sealed => "P5Sealed",
        BootStateV25::T1 => "T1",
        BootStateV25::T2 => "T2",
        BootStateV25::T3 => "T3",
        BootStateV25::T4 => "T4",
        BootStateV25::T5 => "T5",
        BootStateV25::F1 => "F1",
        BootStateV25::F2 => "F2",
        BootStateV25::F3 => "F3",
        BootStateV25::F4 => "F4",
    }
}

fn storage_fault_name(f: StorageFaultV25) -> &'static str {
    match f {
        StorageFaultV25::TornPreparing => "TornPreparing",
        StorageFaultV25::TornVault => "TornVault",
        StorageFaultV25::TornDirectory => "TornDirectory",
        StorageFaultV25::TornSwmOrCold => "TornSwmOrCold",
        StorageFaultV25::TornSealOrManifest => "TornSealOrManifest",
        StorageFaultV25::MissingPrefix => "MissingPrefix",
        StorageFaultV25::IdentityConflict => "IdentityConflict",
        StorageFaultV25::PostSealCorruptOrRollback => "PostSealCorruptOrRollback",
        StorageFaultV25::RevokedTombstone => "RevokedTombstone",
        StorageFaultV25::MixedLegacyV4 => "MixedLegacyV4",
    }
}

impl From<StatusResponseV25> for V25StatusResponseDto {
    fn from(s: StatusResponseV25) -> Self {
        Self {
            boot_state: boot_state_name(s.boot_state).into(),
            storage_fault: s.storage_fault.map(|f| storage_fault_name(f).into()),
            init_id: s.init_id.map(|id| encode_hex_0x(&id)),
            manifest_gen: s.manifest_gen,
            v25_admin_nonce: s.v25_admin_nonce,
            admin_xmss_last_leaves: s.admin_xmss_last_leaves,
            active_slot_count: s.active_slot_count,
            slots: s.slots.into_iter().map(Into::into).collect(),
            active_ceremony: s.active_ceremony.map(Into::into),
            telemetry: s.telemetry.map(Into::into),
            device_attest_pk: s.device_attest_pk.map(|pk| encode_hex_0x(&pk)),
            import_x25519_pk: s.import_x25519_pk.map(|pk| encode_hex_0x(&pk)),
            has_import_pq_psk: s.has_import_pq_psk,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct V25ValidatorPubkeyDto {
    pub slot_id: u16,
    pub bls_pk: Option<String>,
    pub xmss_pk: Option<String>,
    pub xmss_root_finalized: bool,
}

impl From<ValidatorPubkeyInfoV25> for V25ValidatorPubkeyDto {
    fn from(v: ValidatorPubkeyInfoV25) -> Self {
        Self {
            slot_id: v.slot_id.0,
            bls_pk: v.bls_pk.map(|b| encode_hex_0x(&b)),
            xmss_pk: v.xmss_pk.as_ref().map(|x| encode_hex_0x(x.as_bytes())),
            xmss_root_finalized: v.xmss_root_finalized,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct V25SignResponseDto {
    pub slot_id: u8,
    pub leaf_index: u32,
    pub signature: String,
    pub signing_message: String,
}

impl From<SignV25Response> for V25SignResponseDto {
    fn from(r: SignV25Response) -> Self {
        Self {
            slot_id: r.slot_id,
            leaf_index: r.leaf_index,
            signature: encode_hex_0x(r.signature.as_bytes()),
            signing_message: encode_hex_0x(r.signing_message.as_bytes()),
        }
    }
}

pub fn parse_v25_pubkey(id: &str) -> Result<LeanXmssV25PublicKey, ApiParseError> {
    let bytes = parse_hex_fixed::<V25_PUBLIC_KEY_LEN>(id, "v25_pubkey")?;
    Ok(LeanXmssV25PublicKey::from_bytes(bytes))
}

#[derive(Deserialize)]
struct BlockProposalDto {
    #[serde(alias = "slot", with = "eth_serde::u64_val")]
    block_slot: u64,
    #[serde(alias = "root", with = "eth_serde::hex_fixed")]
    block_root: Root,
}

#[derive(Deserialize)]
struct SignV25EnvelopeDto {
    #[serde(rename = "type")]
    req_type: String,
    fork_info: ForkInfoDto,
    #[serde(default)]
    attestation: Option<AttDataDto>,
    #[serde(default)]
    block_proposal: Option<BlockProposalDto>,
    #[serde(default)]
    block_slot: Option<serde_json::Value>,
    #[serde(default, with = "eth_serde::opt_hex_fixed")]
    block_root: Option<Root>,
    #[serde(default)]
    voluntary_exit: Option<ExitDto>,
    #[serde(default)]
    slot_id: Option<u8>,
    #[serde(default)]
    leaf_index: Option<serde_json::Value>,
    #[serde(default)]
    require_witness: bool,
    #[serde(default)]
    upper_path: Option<Vec<String>>,
    #[serde(default, with = "eth_serde::opt_hex_fixed")]
    level10_root: Option<[u8; V25_ROOT_LEN]>,
}

/// Decoded `POST /api/v1/v25/sign/{pubkey}` request ready for local `.tzw5` witness resolution.
pub struct ParsedV25SignRequest {
    pub slot_id: Option<u8>,
    pub leaf_index: Option<u32>,
    pub duty: V25ConsensusDuty,
    pub require_witness: bool,
    pub upper_path: Option<[[u8; V25_ROOT_LEN]; V25_UPPER_PATH_LEN]>,
    pub level10_root: Option<[u8; V25_ROOT_LEN]>,
}

fn parse_opt_u32(val: Option<serde_json::Value>, field: &str) -> Result<Option<u32>, ApiParseError> {
    let Some(v) = val else { return Ok(None) };
    match v {
        serde_json::Value::Number(n) => n
            .as_u64()
            .and_then(|x| u32::try_from(x).ok())
            .map(Some)
            .ok_or_else(|| ApiParseError(format!("{field}: out-of-range u32"))),
        serde_json::Value::String(s) => s
            .parse::<u32>()
            .map(Some)
            .map_err(|e| ApiParseError(format!("{field}: invalid u32 string: {e}"))),
        _ => Err(ApiParseError(format!("{field}: expected u32 or decimal string"))),
    }
}

fn parse_opt_u64(val: Option<serde_json::Value>, field: &str) -> Result<Option<u64>, ApiParseError> {
    let Some(v) = val else { return Ok(None) };
    match v {
        serde_json::Value::Number(n) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| ApiParseError(format!("{field}: invalid u64"))),
        serde_json::Value::String(s) => s
            .parse::<u64>()
            .map(Some)
            .map_err(|e| ApiParseError(format!("{field}: invalid u64 string: {e}"))),
        _ => Err(ApiParseError(format!("{field}: expected u64 or decimal string"))),
    }
}

pub fn parse_v25_sign_request(body: &[u8]) -> Result<ParsedV25SignRequest, ApiParseError> {
    let env: SignV25EnvelopeDto =
        serde_json::from_slice(body).map_err(|e| ApiParseError(format!("invalid JSON: {e}")))?;
    let fork_info: ForkInfo = env.fork_info.into();
    let duty = match env.req_type.as_str() {
        "ATTESTATION" => {
            let att = env
                .attestation
                .ok_or_else(|| ApiParseError("missing attestation".into()))?;
            V25ConsensusDuty::Attestation { fork_info, attestation: att.into() }
        }
        "BLOCK_PROPOSAL" | "BLOCK_V2" => {
            let (block_slot, block_root) = if let Some(bp) = env.block_proposal {
                (bp.block_slot, bp.block_root)
            } else {
                let s = parse_opt_u64(env.block_slot, "block_slot")?
                    .ok_or_else(|| ApiParseError("missing block_slot".into()))?;
                let r = env
                    .block_root
                    .ok_or_else(|| ApiParseError("missing block_root".into()))?;
                (s, r)
            };
            V25ConsensusDuty::BlockProposal { fork_info, block_slot, block_root }
        }
        "VOLUNTARY_EXIT" => {
            let exit = env
                .voluntary_exit
                .ok_or_else(|| ApiParseError("missing voluntary_exit".into()))?;
            V25ConsensusDuty::VoluntaryExit { fork_info, voluntary_exit: exit.into() }
        }
        other => {
            return Err(ApiParseError(format!("unsupported V25 request type: {other}")));
        }
    };

    let leaf_index = parse_opt_u32(env.leaf_index, "leaf_index")?;
    let upper_path = match env.upper_path {
        None => None,
        Some(nodes) => {
            if nodes.len() != V25_UPPER_PATH_LEN {
                return Err(ApiParseError(format!(
                    "upper_path: expected exactly {V25_UPPER_PATH_LEN} nodes, got {}",
                    nodes.len()
                )));
            }
            let mut arr = [[0u8; V25_ROOT_LEN]; V25_UPPER_PATH_LEN];
            for (i, hex_node) in nodes.iter().enumerate() {
                arr[i] = parse_hex_fixed::<V25_ROOT_LEN>(hex_node, "upper_path")?;
            }
            Some(arr)
        }
    };

    Ok(ParsedV25SignRequest {
        slot_id: env.slot_id,
        leaf_index,
        duty,
        require_witness: env.require_witness,
        upper_path,
        level10_root: env.level10_root,
    })
}
