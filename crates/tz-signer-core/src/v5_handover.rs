//! EIP-8559 v6 offline handover export, `--freeze-for-handover` permanent `gen == 0`
//! revocation tombstone, and atomic monotonic-union anti-rollback import.

use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use tz_signer_wire::pq_v25::LeanXmssV25PublicKey;
use tz_signer_wire::pq_v25_ext::{
    Eip8559ExportRequestV25, Eip8559ExportResponseV25, Eip8559ImportRequestV25,
    Eip8559ImportResponseV25, Eip8559IntervalV25,
};
use tz_signer_wire::TaError;
use tz_v5::boot_classify::{DiskClassification, PostSealFault};
use tz_v5::handover::{revocation_receipt, Closed, HandoverBundle, EIP8559_VERSION};
use tz_v5::policy::Mode;

use crate::ledger::storage::{SecureStorage, V5_OBJ_ANCHOR};
use crate::v5_store::{classification_to_wire, write_and_verify_raw, V5CleanSlateStore};
use crate::v5_types::VaultV5;

/// Exports complete EIP-8559 v6 closed intervals (`U = U_base ∪ hot(state, mode)`) and shared
/// Block/FFG watermarks. When `freeze_for_handover == true`, writes a permanent `gen == 0`
/// `AnchorV5` revocation tombstone to RPMB and immediately locks the engine permanently.
pub fn execute_eip8559_export_v5<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    staged_vault: Option<VaultV5>,
    req: &Eip8559ExportRequestV25,
) -> Result<Eip8559ExportResponseV25, TaError> {
    store.require_operational()?;
    let vault = store.vault.as_ref().ok_or(TaError::NotInitialized)?;
    let sdir = store.sdir.as_ref().ok_or(TaError::NotInitialized)?;
    let swm = store.swm.as_ref().ok_or(TaError::NotInitialized)?;
    let cold = store.cold.as_ref().ok_or(TaError::NotInitialized)?;

    let entry = sdir.entry(req.slot_id).ok_or(TaError::UnknownValidator)?;
    let pk_arr = entry.xmss_pk.ok_or(TaError::InvalidScheme)?;
    let (mode, state) = swm.slot(req.slot_id).ok_or(TaError::UnknownValidator)?;
    let cold_slot = cold.slot(req.slot_id).ok_or(TaError::UnknownValidator)?;
    let base_closed = cold_slot.to_closed()?;

    let expanded =
        Closed::expand_from_state(state, mode, &base_closed).ok_or(TaError::CapacityExceeded)?;
    let (inclusive, count) = expanded.export_inclusive();
    let closed_intervals: Vec<Eip8559IntervalV25> = inclusive[..count]
        .iter()
        .map(|&(first, last)| Eip8559IntervalV25 { first, last })
        .collect();

    let (highest_source_epoch, highest_target_epoch) = match state.vote {
        Some((s, t)) => (Some(s), Some(t)),
        None => (None, None),
    };
    let gvr = vault.genesis_validators_root;
    let wire_mode = entry.mode;

    let mut receipt_bytes = None;
    if req.freeze_for_handover {
        let transfer_id = req
            .transfer_id
            .filter(|id| *id != [0u8; 32])
            .ok_or(TaError::PolicyViolation)?;
        if let Some(sv) = staged_vault {
            store.commit_snapshot(storage, Some(sv), None, None, None)?;
        }
        let cur_anchor = store.anchor.ok_or(TaError::StorageError)?;
        let init_id = store.init_id.ok_or(TaError::StorageError)?;
        let tombstone = revocation_receipt(init_id, &cur_anchor, transfer_id)
            .map_err(|_| TaError::StorageError)?;
        let raw = tombstone.encode().map_err(|_| TaError::StorageError)?;
        write_and_verify_raw(storage, V5_OBJ_ANCHOR, &raw)?;

        // Permanently lock in-memory engine matching cold-reopen classification.
        let revoked = DiskClassification::F3(PostSealFault::RevokedTombstone);
        let (bs, fault) = classification_to_wire(revoked);
        store.anchor = Some(tombstone);
        store.classification = revoked;
        store.boot_state = bs;
        store.storage_fault = fault;
        receipt_bytes = Some(raw);
    } else if let Some(sv) = staged_vault {
        store.commit_snapshot(storage, Some(sv), None, None, None)?;
    }

    Ok(Eip8559ExportResponseV25 {
        format_version: EIP8559_VERSION,
        slot_id: req.slot_id,
        genesis_validators_root: gvr,
        xmss_pk: LeanXmssV25PublicKey::from_bytes(pk_arr),
        mode: wire_mode,
        closed_intervals,
        highest_block_slot: state.block,
        highest_source_epoch,
        highest_target_epoch,
        frozen: req.freeze_for_handover,
        revocation_receipt: receipt_bytes,
    })
}

/// Atomically imports EIP-8559 v6 closed intervals and watermarks:
/// - Validates version, GVR, pubkey, non-zero `transfer_id`, FFG pair shape, and `first <= last`.
/// - Coalesces unsorted/overlapping intervals (`<= 16` segments) via monotonic union anti-rollback.
/// - Rejects the entire batch atomically on any violation (zero RPMB writes).
/// - NEVER auto-unlocks a tombstoned or DPA-locked validator!
pub fn execute_eip8559_import_v5<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    staged_vault: Option<VaultV5>,
    req: &Eip8559ImportRequestV25,
) -> Result<Eip8559ImportResponseV25, TaError> {
    store.require_operational()?;
    if req.format_version != EIP8559_VERSION || req.transfer_id == [0u8; 32] {
        return Err(TaError::PolicyViolation);
    }
    let vault = store.vault.as_ref().ok_or(TaError::NotInitialized)?;
    let sdir = store.sdir.as_ref().ok_or(TaError::NotInitialized)?;
    let swm = store.swm.as_ref().ok_or(TaError::NotInitialized)?;
    let cold = store.cold.as_ref().ok_or(TaError::NotInitialized)?;

    if !bool::from(
        req.genesis_validators_root
            .ct_eq(&vault.genesis_validators_root),
    ) {
        return Err(TaError::PolicyViolation);
    }
    let entry = sdir.entry(req.slot_id).ok_or(TaError::UnknownValidator)?;
    let expected_pk = entry.xmss_pk.ok_or(TaError::InvalidScheme)?;
    let req_pk = req.xmss_pk.try_to_array().map_err(|_| TaError::InvalidFrame)?;
    if !bool::from(req_pk.ct_eq(&expected_pk)) {
        return Err(TaError::PolicyViolation);
    }

    let highest_vote = match (req.highest_source_epoch, req.highest_target_epoch) {
        (None, None) => None,
        (Some(s), Some(t)) => {
            if !tz_v5::valid_vote(s, t) {
                return Err(TaError::PolicyViolation);
            }
            Some((s, t))
        }
        _ => return Err(TaError::PolicyViolation),
    };

    let mut imported_closed = Closed::default();
    let pairs: Vec<(u32, u32)> = req
        .closed_intervals
        .iter()
        .map(|iv| (iv.first, iv.last))
        .collect();
    imported_closed
        .import(&pairs)
        .ok_or(TaError::PolicyViolation)?;

    let (mode, cur_state) = swm.slot(req.slot_id).ok_or(TaError::UnknownValidator)?;
    let cold_slot = cold.slot(req.slot_id).ok_or(TaError::UnknownValidator)?;
    let cur_base = cold_slot.to_closed()?;
    let cur_u = Closed::expand_from_state(cur_state, mode, &cur_base)
        .ok_or(TaError::StorageError)?;

    let bundle = HandoverBundle {
        version: req.format_version,
        gvr: req.genesis_validators_root,
        xmss_pk: req_pk,
        closed: imported_closed,
        highest_block_slot: req.highest_block_slot,
        highest_vote,
    };
    let (merged_closed, merged_block, merged_vote) = bundle
        .merge_anti_rollback(
            &vault.genesis_validators_root,
            &expected_pk,
            &cur_u,
            cur_state.block,
            cur_state.vote,
        )
        .map_err(|_| TaError::PolicyViolation)?;

    let mut next_state = cur_state;
    next_state.block = merged_block;
    next_state.vote = merged_vote;
    if mode == Mode::Orbit {
        if let Some(&(0, hi)) = merged_closed.as_slice().first() {
            next_state.next = next_state.next.max(hi);
        }
    }

    let mut next_swm = swm.clone();
    next_swm
        .set_slot(req.slot_id, mode, next_state)
        .ok_or(TaError::StorageError)?;

    let mut next_cold = cold.clone();
    let cs = next_cold.slot_mut(req.slot_id).ok_or(TaError::UnknownValidator)?;
    // Explicitly preserve tombstoned & dpa_strikes (NEVER auto-unlock!).
    cs.set_closed(&merged_closed);
    cs.last_handover_transfer_id = Some(req.transfer_id);

    let manifest_gen = store.commit_snapshot(
        storage,
        staged_vault,
        None,
        Some(next_swm),
        Some(next_cold),
    )?;
    Ok(Eip8559ImportResponseV25 {
        slot_id: req.slot_id,
        merged_interval_count: merged_closed.len() as u8,
        manifest_gen,
    })
}
