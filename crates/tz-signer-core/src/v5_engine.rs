//! V5 `CMD_*_V25` dispatch and public handlers on `SignerEngine`.
//!
//! - Under `experimental-suites` (without `v25-dev-unlocked`): fail-closed front gate returning
//!   `TaError::InvalidScheme` for every `CMD_*_V25` command.
//! - Under `experimental-suites,v25-dev-unlocked`: full `V5CleanSlate` dispatch.

use alloc::vec::Vec;
#[cfg(feature = "v25-dev-unlocked")]
use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25, InitRequestV25, InitResponseV25};
#[cfg(feature = "v25-dev-unlocked")]
use tz_signer_wire::pq_v25::{
    ExportLevel10RootsRequestV25, ExportLevel10RootsResponseV25, FinalizeBatchRequestV25,
    FinalizeBatchResponseV25, FinalizeTreeRequestV25, FinalizeTreeResponseV25,
    GetPubkeysResponseV25, SignBatchRequestV25, SignBatchResponseV25,
};
#[cfg(feature = "v25-dev-unlocked")]
use tz_signer_wire::pq_v25_ext::{
    BootStateV25, Eip8559ExportResponseV25, Eip8559ImportResponseV25, SignV25Request,
    SignV25Response, StatusResponseV25, StorageFaultV25,
};
#[cfg(feature = "v25-dev-unlocked")]
use tz_signer_wire::pq_v25_handover::Eip8559BoardFreezeResponseV25;
#[cfg(feature = "v25-dev-unlocked")]
use tz_signer_wire::pq_v25_vrf::{
    ExportVrfLevel10RootsRequestV25, ExportVrfLevel10RootsResponseV25, RevealVrfRequestV25,
    RevealVrfResponseV25,
};
#[cfg(feature = "v25-dev-unlocked")]
use tz_signer_wire::{
    decode_frame, LeafRegionBounds, StatusResponse, CMD_ADMIN_V25, CMD_EIP8559_EXPORT_V25,
    CMD_EIP8559_IMPORT_V25, CMD_EXPORT_LEVEL10_ROOTS_V25, CMD_FINALIZE_BATCH_V25,
    CMD_FINALIZE_TREE_V25, CMD_GENERATE_VALIDATOR_V25, CMD_GET_FROZEN_BUNDLE_V25,
    CMD_GET_PUBKEYS_V25, CMD_REVEAL_VRF_V25, CMD_SIGN_BATCH_V25, CMD_SIGN_V25, CMD_STATUS_V25,
};
use tz_signer_wire::TaError;
use tz_signer_wire::{CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, CMD_INIT_V25};
#[cfg(feature = "v25-dev-unlocked")]
use tz_signer_wire::pq_v25::V5_MAX_VALIDATORS_WIRE;
#[cfg(feature = "v25-dev-unlocked")]
use tz_signer_wire::{AdminCommandEnvelopeV25, MAX_WIRE_MESSAGE_SIZE};

/// Maximum framed byte length attested on Secure World UART1 for whole-board freeze/re-export.
pub const V25_UART_LOG_MAX_BOARD_BYTES: usize = 32_768;

/// Maximum framed output byte length for `CMD_FINALIZE_BATCH_V25` (covers both XMSS and VRF
/// height-10 roots without truncating UART1 attestation or hitting `ShortBuffer`).
pub const V25_FINALIZE_BATCH_MAX_OUTPUT_BYTES: usize = 2048;

/// Returns `true` iff `cmd_id` belongs to the 15 V5 commands (`0x0009..=0x0017`).
pub const fn is_v25_cmd(cmd_id: u32) -> bool {
    matches!(cmd_id, CMD_INIT_V25..=CMD_EXPORT_VRF_LEVEL10_ROOTS_V25)
}

/// Shared `#![no_std]` pre-commit `p1_out` capacity calculation for all 15 `CMD_*_V25` commands
/// (`0x0009..=0x0017`), invoked by `tz-signer-ta` before mutating RPMB or burning XMSS leaves.
///
/// In `experimental-suites` locked builds (without `v25-dev-unlocked`), every V5 command fails
/// closed at the front gate with `TaError::InvalidScheme` (~4 B), so `Some(64)` avoids masking
/// `InvalidScheme` behind `ShortBuffer`.
pub fn min_output_capacity_v25(
    cmd_id: u32,
    input_frame: &[u8],
    slot_count: usize,
) -> Option<usize> {
    if !is_v25_cmd(cmd_id) {
        return None;
    }

    #[cfg(not(feature = "v25-dev-unlocked"))]
    {
        let _ = (input_frame, slot_count);
        Some(64)
    }

    #[cfg(feature = "v25-dev-unlocked")]
    {
        let slots = slot_count.min(V5_MAX_VALIDATORS_WIRE);
        Some(match cmd_id {
            CMD_INIT_V25 | CMD_EIP8559_IMPORT_V25 => 256,
            CMD_ADMIN_V25 => match decode_frame::<AdminCommandEnvelopeV25>(input_frame) {
                Ok(env) => match env.raw_action.first().copied() {
                    Some(6) => 3072,
                    Some(7) => 1536,
                    Some(1 | 2 | 9) => 512,
                    Some(11) => 512usize
                        .saturating_add(slots.saturating_mul(640))
                        .clamp(1536, MAX_WIRE_MESSAGE_SIZE),
                    Some(_) => 256,
                    None => 64,
                },
                Err(_) => 64,
            },
            CMD_GENERATE_VALIDATOR_V25 | CMD_FINALIZE_TREE_V25 | CMD_EXPORT_LEVEL10_ROOTS_V25 => 512,
            CMD_FINALIZE_BATCH_V25 => V25_FINALIZE_BATCH_MAX_OUTPUT_BYTES,
            CMD_EXPORT_VRF_LEVEL10_ROOTS_V25 => 1024,
            CMD_EIP8559_EXPORT_V25 | CMD_REVEAL_VRF_V25 => 1536,
            CMD_GET_FROZEN_BUNDLE_V25 => 512usize
                .saturating_add(slots.saturating_mul(640))
                .clamp(1536, MAX_WIRE_MESSAGE_SIZE),
            CMD_SIGN_V25 => 2560,
            CMD_STATUS_V25 => 640usize
                .saturating_add(slots.saturating_mul(160))
                .clamp(640, MAX_WIRE_MESSAGE_SIZE),
            CMD_GET_PUBKEYS_V25 => 64usize
                .saturating_add(slots.saturating_mul(160))
                .clamp(256, MAX_WIRE_MESSAGE_SIZE),
            CMD_SIGN_BATCH_V25 => match decode_frame::<SignBatchRequestV25>(input_frame) {
                Ok(req) => 64usize
                    .saturating_add(req.items.len().saturating_mul(2400))
                    .clamp(256, MAX_WIRE_MESSAGE_SIZE),
                Err(_) => 64,
            },
            _ => 64,
        })
    }
}

#[cfg(feature = "v25-dev-unlocked")]
use crate::crypto::admin_auth_v25::compute_admin_set_hash_v25;
#[cfg(feature = "v25-dev-unlocked")]
use crate::engine::EngineStore;
use crate::engine::SignerEngine;
use crate::ledger::storage::{EntropySource, MonotonicClock, SecureStorage};
#[cfg(feature = "v25-dev-unlocked")]
use crate::v5_ceremony::{
    execute_export_level10_roots_v5, execute_finalize_batch_v5, execute_finalize_tree_v5,
};
#[cfg(feature = "v25-dev-unlocked")]
use crate::v5_handover::{execute_eip8559_export_v5, execute_eip8559_import_v5};
#[cfg(feature = "v25-dev-unlocked")]
use crate::v5_handover_freeze::execute_get_frozen_bundle_v5;
#[cfg(feature = "v25-dev-unlocked")]
use crate::v5_init::execute_init_v25;
#[cfg(feature = "v25-dev-unlocked")]
use crate::v5_sign::{execute_sign_batch_v25, execute_sign_v25};
#[cfg(feature = "v25-dev-unlocked")]
use crate::v5_slots::{
    dispatch_admin_action_v5, get_pubkeys_v5, verify_and_decode_admin_v5,
};
#[cfg(feature = "v25-dev-unlocked")]
use crate::v5_store::V5CleanSlateStore;
#[cfg(feature = "v25-dev-unlocked")]
use crate::v5_vrf::{execute_export_vrf_level10_roots_v5, execute_reveal_vrf_v5};

impl<S: SecureStorage, E: EntropySource, C: MonotonicClock> SignerEngine<S, E, C> {
    pub fn is_v25_enabled(&self) -> bool {
        cfg!(feature = "v25-dev-unlocked")
    }

    #[cfg(not(feature = "v25-dev-unlocked"))]
    pub(crate) fn dispatch_v25_command(&mut self, _cmd_id: u32, _input_frame: &[u8]) -> Vec<u8> {
        Self::wrap_res::<()>(Err(TaError::InvalidScheme))
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub fn v5_store(&self) -> &V5CleanSlateStore {
        let EngineStore::V5CleanSlate(ref s) = self.store;
        s
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub fn v5_boot_state(&self) -> BootStateV25 {
        self.v5_store().boot_state
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub fn v5_storage_fault(&self) -> Option<StorageFaultV25> {
        self.v5_store().storage_fault
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub(crate) fn handle_v4_compat_status_on_v5(&self) -> Result<StatusResponse, TaError> {
        let s = self.v5_store();
        s.require_operational()?;
        let v = s.vault.as_ref().ok_or(TaError::NotInitialized)?;
        let sdir = s.sdir.as_ref().ok_or(TaError::NotInitialized)?;
        let cold = s.cold.as_ref().ok_or(TaError::NotInitialized)?;
        Ok(StatusResponse {
            initialized: true,
            genesis_validators_root: v.genesis_validators_root,
            genesis_fork_version: v.genesis_fork_version,
            chain_id: v.chain_id,
            network_class: v.network_class,
            admin_nonce: v.admin_nonce,
            admin_set_hash: compute_admin_set_hash_v25(&v.admin_policy),
            admin_xmss_last_leaves: v.admin_xmss_last_leaves.clone(),
            import_x25519_pk: v.import_x25519_pk(),
            epoch_lease: v.epoch_lease,
            region_bounds: LeafRegionBounds::default_regions(),
            slot_count: sdir.entries.len() as u16,
            active_slot_count: s.active_slot_count() as u16,
            locked_dpa_count: cold.slots.iter().filter(|c| c.is_dpa_locked()).count() as u16,
            policy: v.policy_config.clone(),
        })
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub(crate) fn dispatch_v25_command(&mut self, cmd_id: u32, input_frame: &[u8]) -> Vec<u8> {
        match cmd_id {
            CMD_INIT_V25 => Self::wrap_res(
                decode_frame::<InitRequestV25>(input_frame)
                    .map_err(|_| TaError::InvalidFrame)
                    .and_then(|r| self.handle_init_v25(&r)),
            ),
            CMD_ADMIN_V25 => Self::wrap_res(self.handle_admin_v25(input_frame)),
            CMD_GET_PUBKEYS_V25 => Self::wrap_res(self.handle_get_pubkeys_v25()),
            CMD_STATUS_V25 => Self::wrap_res(self.handle_status_v25()),
            CMD_GENERATE_VALIDATOR_V25 => {
                Self::wrap_res(self.handle_generate_validator_v25_cmd(input_frame))
            }
            CMD_FINALIZE_TREE_V25 => Self::wrap_res(
                decode_frame::<FinalizeTreeRequestV25>(input_frame)
                    .map_err(|_| TaError::InvalidFrame)
                    .and_then(|r| self.handle_finalize_tree_v25(&r)),
            ),
            CMD_FINALIZE_BATCH_V25 => Self::wrap_res(
                decode_frame::<FinalizeBatchRequestV25>(input_frame)
                    .map_err(|_| TaError::InvalidFrame)
                    .and_then(|r| self.handle_finalize_batch_v25(&r)),
            ),
            CMD_SIGN_BATCH_V25 => Self::wrap_res(
                decode_frame::<SignBatchRequestV25>(input_frame)
                    .map_err(|_| TaError::InvalidFrame)
                    .and_then(|r| self.handle_sign_batch_v25(&r)),
            ),
            CMD_SIGN_V25 => Self::wrap_res(
                decode_frame::<SignV25Request>(input_frame)
                    .map_err(|_| TaError::InvalidFrame)
                    .and_then(|r| self.handle_sign_v25(&r)),
            ),
            CMD_EIP8559_EXPORT_V25 => Self::wrap_res(self.handle_eip8559_export_v25(input_frame)),
            CMD_EIP8559_IMPORT_V25 => Self::wrap_res(self.handle_eip8559_import_v25(input_frame)),
            CMD_EXPORT_LEVEL10_ROOTS_V25 => Self::wrap_res(
                decode_frame::<ExportLevel10RootsRequestV25>(input_frame)
                    .map_err(|_| TaError::InvalidFrame)
                    .and_then(|r| self.handle_export_level10_roots_v25(&r)),
            ),
            CMD_GET_FROZEN_BUNDLE_V25 => Self::wrap_res(self.handle_get_frozen_bundle_v25()),
            CMD_REVEAL_VRF_V25 => Self::wrap_res(
                decode_frame::<RevealVrfRequestV25>(input_frame)
                    .map_err(|_| TaError::InvalidFrame)
                    .and_then(|r| self.handle_reveal_vrf_v25(&r)),
            ),
            CMD_EXPORT_VRF_LEVEL10_ROOTS_V25 => Self::wrap_res(
                decode_frame::<ExportVrfLevel10RootsRequestV25>(input_frame)
                    .map_err(|_| TaError::InvalidFrame)
                    .and_then(|r| self.handle_export_vrf_level10_roots_v25(&r)),
            ),
            _ => Self::wrap_res::<()>(Err(TaError::InvalidFrame)),
        }
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub fn handle_init_v25(&mut self, req: &InitRequestV25) -> Result<InitResponseV25, TaError> {
        let EngineStore::V5CleanSlate(ref mut s) = self.store;
        execute_init_v25(s, &mut self.storage, &mut self.entropy, req)
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub fn handle_status_v25(&self) -> Result<StatusResponseV25, TaError> {
        Ok(self.v5_store().status_response())
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub fn handle_get_pubkeys_v25(&self) -> Result<GetPubkeysResponseV25, TaError> {
        get_pubkeys_v5(self.v5_store())
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub fn handle_admin_v25(&mut self, input_frame: &[u8]) -> Result<AdminResponseV25, TaError> {
        let EngineStore::V5CleanSlate(ref mut s) = self.store;
        let (staged_vault, action) = verify_and_decode_admin_v5(s, input_frame)?;
        dispatch_admin_action_v5(s, &mut self.storage, &mut self.entropy, staged_vault, action)
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub fn handle_generate_validator_v25_cmd(
        &mut self,
        input_frame: &[u8],
    ) -> Result<AdminResponseV25, TaError> {
        let EngineStore::V5CleanSlate(ref mut s) = self.store;
        let (staged_vault, action) = verify_and_decode_admin_v5(s, input_frame)?;
        match action {
            AdminActionV25::GenerateValidator(_) => dispatch_admin_action_v5(
                s,
                &mut self.storage,
                &mut self.entropy,
                staged_vault,
                action,
            ),
            _ => Err(TaError::PolicyViolation),
        }
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub fn handle_finalize_tree_v25(
        &mut self,
        req: &FinalizeTreeRequestV25,
    ) -> Result<FinalizeTreeResponseV25, TaError> {
        let EngineStore::V5CleanSlate(ref mut s) = self.store;
        execute_finalize_tree_v5(s, &mut self.storage, req)
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub fn handle_finalize_batch_v25(
        &mut self,
        req: &FinalizeBatchRequestV25,
    ) -> Result<FinalizeBatchResponseV25, TaError> {
        let EngineStore::V5CleanSlate(ref mut s) = self.store;
        execute_finalize_batch_v5(s, &mut self.storage, req)
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub fn handle_sign_v25(&mut self, req: &SignV25Request) -> Result<SignV25Response, TaError> {
        let now_ms = self.clock.now_ms();
        let EngineStore::V5CleanSlate(ref mut s) = self.store;
        execute_sign_v25(s, &mut self.storage, req, now_ms)
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub fn handle_sign_batch_v25(
        &mut self,
        req: &SignBatchRequestV25,
    ) -> Result<SignBatchResponseV25, TaError> {
        let now_ms = self.clock.now_ms();
        let EngineStore::V5CleanSlate(ref mut s) = self.store;
        execute_sign_batch_v25(s, &mut self.storage, req, now_ms)
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub fn handle_eip8559_export_v25(
        &mut self,
        input_frame: &[u8],
    ) -> Result<Eip8559ExportResponseV25, TaError> {
        let EngineStore::V5CleanSlate(ref mut s) = self.store;
        let (staged_vault, action) = verify_and_decode_admin_v5(s, input_frame)?;
        match action {
            AdminActionV25::Eip8559Export(req) => {
                execute_eip8559_export_v5(s, &mut self.storage, Some(staged_vault), &req)
            }
            _ => Err(TaError::PolicyViolation),
        }
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub fn handle_eip8559_import_v25(
        &mut self,
        input_frame: &[u8],
    ) -> Result<Eip8559ImportResponseV25, TaError> {
        let EngineStore::V5CleanSlate(ref mut s) = self.store;
        let (staged_vault, action) = verify_and_decode_admin_v5(s, input_frame)?;
        match action {
            AdminActionV25::Eip8559Import(req) => {
                execute_eip8559_import_v5(s, &mut self.storage, Some(staged_vault), &req)
            }
            _ => Err(TaError::PolicyViolation),
        }
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub fn handle_export_level10_roots_v25(
        &self,
        req: &ExportLevel10RootsRequestV25,
    ) -> Result<ExportLevel10RootsResponseV25, TaError> {
        execute_export_level10_roots_v5(self.v5_store(), req)
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub fn handle_get_frozen_bundle_v25(&self) -> Result<Eip8559BoardFreezeResponseV25, TaError> {
        execute_get_frozen_bundle_v5(self.v5_store())
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub fn handle_reveal_vrf_v25(
        &self,
        req: &RevealVrfRequestV25,
    ) -> Result<RevealVrfResponseV25, TaError> {
        let now_ms = self.clock.now_ms();
        execute_reveal_vrf_v5(self.v5_store(), &self.storage, req, now_ms)
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub fn handle_export_vrf_level10_roots_v25(
        &self,
        req: &ExportVrfLevel10RootsRequestV25,
    ) -> Result<ExportVrfLevel10RootsResponseV25, TaError> {
        execute_export_vrf_level10_roots_v5(self.v5_store(), req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tz_signer_wire::CMD_FINALIZE_BATCH_V25;

    #[test]
    fn min_output_capacity_v25_finalize_batch_and_vrf_roots_caps() {
        #[cfg(feature = "v25-dev-unlocked")]
        {
            assert_eq!(
                min_output_capacity_v25(CMD_FINALIZE_BATCH_V25, &[], 0),
                Some(V25_FINALIZE_BATCH_MAX_OUTPUT_BYTES)
            );
            assert_eq!(
                min_output_capacity_v25(CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, &[], 0),
                Some(1024)
            );
        }
        #[cfg(not(feature = "v25-dev-unlocked"))]
        {
            assert_eq!(min_output_capacity_v25(CMD_FINALIZE_BATCH_V25, &[], 0), Some(64));
            assert_eq!(
                min_output_capacity_v25(CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, &[], 0),
                Some(64)
            );
        }
    }
}
