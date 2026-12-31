//! Strictly read-only V5 `leanVRF` (`eth-xmss-vrf v0.7.0`) commands:
//! - `CMD_REVEAL_VRF_V25` (`0x0016`): 0 RPMB writes, 0 XMSS leaf burn, 0 DPA strikes.
//! - `CMD_EXPORT_VRF_LEVEL10_ROOTS_V25` (`0x0017`): 0 RPMB writes, public height-10 roots only.

use alloc::vec::Vec;
use tz_signer_wire::pq_v25::Erc8517Role;
use tz_signer_wire::pq_v25_ext::ValidatorTargetV25;
use tz_signer_wire::pq_v25_vrf::{
    ExportVrfLevel10RootsRequestV25, ExportVrfLevel10RootsResponseV25, RevealVrfRequestV25,
    RevealVrfResponseV25, VrfProofV25, V25_VRF_UPPER_PATH_LEN,
};
use tz_signer_wire::{TaError, ValidatorSlotId};

use crate::crypto::lean_vrf::{
    vrf_level10_root, vrf_prove_pruned, vrf_prove_with_upper_path, vrf_verify,
};
use crate::fork::pq_consensus::check_epoch_lease;
use crate::ledger::storage::SecureStorage;
use crate::v5_cache::load_vrfcache;
use crate::v5_pop::slot_coverage_end;
use crate::v5_sign::persisted_high_slot_v5;
use crate::v5_store::V5CleanSlateStore;

/// Strictly read-only V5 VRF reveal (`CMD_REVEAL_VRF_V25`).
/// Enforces `P5Sealed`, Validator role, `registered && xmss_finalized && !tombstoned &&
/// !dpa_locked && !handover_locked`, `slot < cov_end`, `EpochLease`, `IntraBootBurstGuard`,
/// and for `b = 32` verifies `upper_path` climbs to `vslot.vrf_root` BEFORE releasing the proof.
pub fn execute_reveal_vrf_v5<S: SecureStorage>(
    store: &V5CleanSlateStore,
    storage: &S,
    req: &RevealVrfRequestV25,
    now_ms: u64,
) -> Result<RevealVrfResponseV25, TaError> {
    store.require_operational()?;
    let vault = store.vault.as_ref().ok_or(TaError::NotInitialized)?;
    let sdir = store.sdir.as_ref().ok_or(TaError::NotInitialized)?;
    let swm = store.swm.as_ref().ok_or(TaError::NotInitialized)?;
    let cold = store.cold.as_ref().ok_or(TaError::NotInitialized)?;

    let slot_id = match &req.target {
        ValidatorTargetV25::Slot(id) => *id,
        ValidatorTargetV25::Pubkey(pk) => {
            sdir.entry_by_xmss(pk).ok_or(TaError::UnknownValidator)?.slot_id
        }
    };

    let entry = sdir.entry(slot_id).ok_or(TaError::UnknownValidator)?;
    if entry.role != Erc8517Role::Validator {
        return Err(TaError::PolicyViolation);
    }
    if entry.tombstoned {
        return Err(TaError::ValidatorDisabled);
    }
    let cold_slot = cold.slot(slot_id).ok_or(TaError::UnknownValidator)?;
    if cold_slot.tombstoned {
        return Err(TaError::ValidatorDisabled);
    }
    if cold_slot.is_dpa_locked() {
        return Err(TaError::ValidatorLockedDpa);
    }
    if cold_slot.is_handover_locked() {
        return Err(TaError::ValidatorHandoverLocked);
    }
    if !entry.registered {
        return Err(TaError::UnknownValidator);
    }
    if !entry.xmss_finalized {
        return Err(TaError::ValidatorPendingRoot);
    }

    let vslot = vault.slot(slot_id).ok_or(TaError::UnknownValidator)?;
    let vrf_seed = vslot.vrf_seed.ok_or(TaError::InvalidScheme)?;
    let vrf_root = vslot.vrf_root.ok_or(TaError::ValidatorPendingRoot)?;
    if vrf_root == [0u8; 40] {
        return Err(TaError::PolicyViolation);
    }

    let cov_end = slot_coverage_end(vslot.log_lifetime);
    if req.slot >= cov_end {
        return Err(TaError::PolicyViolation);
    }

    let spe = vault.slots_per_epoch;
    let epoch = req.slot / spe;
    check_epoch_lease(&vault.epoch_lease, epoch)?;

    let lease_min_slot = vault.epoch_lease.min_epoch.saturating_mul(spe);
    let persisted_hi = persisted_high_slot_v5(swm, slot_id, spe);
    store.burst.check(
        ValidatorSlotId(u16::from(slot_id)),
        req.slot,
        persisted_hi,
        lease_min_slot,
        spe,
        false,
        now_ms,
    )?;

    let (output, proof_bytes) = if vslot.log_lifetime == 32 {
        let Some(ref nodes) = req.upper_path else {
            return Err(TaError::InvalidWitness);
        };
        let Ok(arr): Result<[[u8; 40]; V25_VRF_UPPER_PATH_LEN], _> = nodes.as_slice().try_into()
        else {
            return Err(TaError::InvalidWitness);
        };
        vrf_prove_with_upper_path(&vrf_seed, &vrf_root, req.slot, &arr)
            .ok_or(TaError::InvalidWitness)?
    } else {
        if req.upper_path.is_some() {
            return Err(TaError::InvalidWitness);
        }
        let cache = load_vrfcache(storage, slot_id, vslot.log_lifetime)?;
        vrf_prove_pruned(&vrf_seed, vslot.log_lifetime, &cache, req.slot)
            .ok_or(TaError::CryptoError)?
    };

    if vrf_verify(&vrf_root, req.slot, &proof_bytes) != Some(output) {
        return Err(TaError::CryptoError);
    }

    Ok(RevealVrfResponseV25 {
        slot_id,
        slot: req.slot,
        output,
        proof: VrfProofV25::from_bytes(proof_bytes),
    })
}

/// Strictly read-only export of `1..=16` public height-10 VRF subtree roots (`0x0017`).
pub fn execute_export_vrf_level10_roots_v5(
    store: &V5CleanSlateStore,
    req: &ExportVrfLevel10RootsRequestV25,
) -> Result<ExportVrfLevel10RootsResponseV25, TaError> {
    store.require_operational()?;
    req.validate_shape()?;

    let vault = store.vault.as_ref().ok_or(TaError::NotInitialized)?;
    let sdir = store.sdir.as_ref().ok_or(TaError::NotInitialized)?;

    let vrf_seed = if let Some(vslot) = vault.slot(req.slot_id) {
        if vslot.log_lifetime != 32 || vslot.role != Erc8517Role::Validator {
            return Err(TaError::PolicyViolation);
        }
        if sdir.entry(req.slot_id).is_some_and(|e| e.tombstoned) {
            return Err(TaError::ValidatorDisabled);
        }
        vslot.vrf_seed.ok_or(TaError::InvalidScheme)?
    } else if let Some(cer) = store.ceremony.as_ref() {
        if cer.slot_u8() != req.slot_id || cer.promoted {
            return Err(TaError::UnknownValidator);
        }
        if cer.role != Erc8517Role::Validator {
            return Err(TaError::PolicyViolation);
        }
        cer.vrf.as_ref().ok_or(TaError::InvalidScheme)?.vrf_seed
    } else {
        return Err(TaError::UnknownValidator);
    };

    let mut roots = Vec::with_capacity(usize::from(req.count));
    for i in 0..u32::from(req.count) {
        let subtree_idx = req
            .start_subtree
            .checked_add(i)
            .ok_or(TaError::PolicyViolation)?;
        roots.push(vrf_level10_root(&vrf_seed, subtree_idx));
    }
    Ok(ExportVrfLevel10RootsResponseV25 {
        slot_id: req.slot_id,
        start_subtree: req.start_subtree,
        roots,
    })
}
