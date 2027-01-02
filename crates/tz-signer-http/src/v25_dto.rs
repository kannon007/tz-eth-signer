//! Strongly typed JSON DTOs for experimental V25 endpoints:
//! - `GET /api/v1/v25/status` (`StatusResponseV25`)
//! - `POST /api/v1/eth2/sign/{pubkey}` (`V25SignResponseDto` / `parse_v25_pubkey`)

use serde::{Deserialize, Serialize};
use tz_signer_wire::pq_v25::{CeremonyStatusV25, LeanXmssV25PublicKey, V25_PUBLIC_KEY_LEN};
use tz_signer_wire::pq_v25_ext::{
    SignV25Response, StatusResponseV25, TaTelemetryV25, ValidatorSlotSummaryV25,
};

use crate::api_types::{encode_hex_0x, parse_hex_fixed, ApiParseError};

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
    pub last_batch_est_rpmb_payload_frames: u64,
}

impl From<TaTelemetryV25> for V25TaTelemetryDto {
    fn from(t: TaTelemetryV25) -> Self {
        Self {
            resident_heap_bytes: t.resident_heap_bytes,
            peak_heap_bytes: t.peak_heap_bytes,
            peak_stack_bytes: t.peak_stack_bytes,
            last_batch_est_rpmb_payload_frames: t.last_batch_est_rpmb_payload_frames,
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
    pub vrf_root: Option<String>,
    pub finalized: bool,
    pub tombstoned: bool,
    pub dpa_strikes: u8,
    pub next_leaf: u64,
    pub handover_state: String,
    pub expected_source_device_pk: Option<String>,
}

impl From<ValidatorSlotSummaryV25> for V25ValidatorSlotSummaryDto {
    fn from(s: ValidatorSlotSummaryV25) -> Self {
        Self {
            slot_id: s.slot_id,
            mode: format!("{:?}", s.mode),
            role: format!("{:?}", s.role),
            erc8517_account: s.erc8517_account,
            xmss_pk: s.xmss_pk.as_ref().map(|pk| encode_hex_0x(pk.as_bytes())),
            vrf_root: s.vrf_root.map(|r| encode_hex_0x(&r)),
            finalized: s.finalized,
            tombstoned: s.tombstoned,
            dpa_strikes: s.dpa_strikes,
            next_leaf: s.next_leaf,
            handover_state: format!("{:?}", s.handover_state),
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

impl From<StatusResponseV25> for V25StatusResponseDto {
    fn from(s: StatusResponseV25) -> Self {
        Self {
            boot_state: format!("{:?}", s.boot_state),
            storage_fault: s.storage_fault.map(|f| format!("{f:?}")),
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
