//! V5 48-slot crash-atomic PQ signing (`CMD_SIGN_V25` and `CMD_SIGN_BATCH_V25`)
//! sharing `SwmTableV5` (84 B `TZSW\x05B`) and single-anchor `Anchor_v5`.

use alloc::vec::Vec;
use tz_signer_wire::pq_v25::{
    Erc8517Role, LeanXmssV25Message, LeanXmssV25PublicKey, SignBatchItemResultV25,
    SignBatchRequestV25, SignBatchResponseV25, V25ConsensusDuty, V25_UPPER_PATH_LEN,
};
use tz_signer_wire::pq_v25_ext::{SignV25Request, SignV25Response, ValidatorTargetV25};
use tz_signer_wire::{TaError, ValidatorSlotId, MAX_BATCH_SIZE};
use tz_v5::handover::Closed;
use tz_v5::policy::{Duty, Mode, State};
use tz_v5::swm_table::SwmTableV5;

use crate::crypto::xmss_v25;
use crate::fork::pq_consensus::{
    check_attestation_epoch_lease, check_epoch_lease, IntraBootBurstGuard,
};
use crate::ledger::storage::SecureStorage;
use crate::v25_duty::map_v25_duty;
use crate::v5_commit::advance_cursors_past_closed;
use crate::v5_pop::slot_coverage_end;
use crate::v5_store::V5CleanSlateStore;
use crate::v5_types::{ColdV5, SDirV5, VaultV5};

pub use crate::v5_bls::execute_bls_batch_on_v5;

/// Hard per-batch ceiling on DPA witness-failure strikes across a single `CMD_SIGN_BATCH_V25`
/// call so one adversarial batch cannot instantly exhaust the 3-strike lockout fuse or burn
/// unbounded WOTS subtree compute.
pub const MAX_DPA_STRIKES_PER_BATCH: u8 = 1;

enum PlannedPqV5 {
    Sign {
        slot_id: u8,
        pk: LeanXmssV25PublicKey,
        leaf_index: u32,
        message: [u8; 40],
        auth_path: Option<[[u8; 20]; 32]>,
    },
    Rejected(TaError),
}

pub(crate) fn persisted_high_slot_v5(swm: &SwmTableV5, slot_id: u8, spe: u64) -> Option<u64> {
    let (_, st) = swm.slot(slot_id)?;
    let mut hi = st.block;
    if let Some((_, te)) = st.vote {
        let s = te.saturating_mul(spe);
        hi = Some(hi.map_or(s, |p| p.max(s)));
    }
    if let Some(sl) = st.slot {
        hi = Some(hi.map_or(sl, |p| p.max(sl)));
    }
    hi
}

fn duty_to_tz_v5(duty: &V25ConsensusDuty) -> Duty {
    match duty {
        V25ConsensusDuty::Attestation { attestation, .. } => {
            Duty::Vote(attestation.source.epoch, attestation.target.epoch)
        }
        V25ConsensusDuty::BlockProposal { header, .. } => Duty::Block(header.slot),
        V25ConsensusDuty::VoluntaryExit { .. } => Duty::Exit,
    }
}

fn plan_pq_leaf(
    mode: Mode,
    mut state: State,
    duty: Duty,
    cov_end: u64,
    closed: &Closed,
    requested_leaf: Option<u32>,
) -> Result<(State, u32), TaError> {
    match mode {
        Mode::Orbit => {
            if let Some(req_leaf) = requested_leaf {
                if u64::from(req_leaf) >= cov_end
                    || u64::from(req_leaf) < state.next
                    || closed.contains(req_leaf)
                {
                    return Err(TaError::LeafReuseViolation);
                }
            }
            advance_cursors_past_closed(Mode::Orbit, &mut state, closed);
            if let Some(req_leaf) = requested_leaf {
                if u64::from(req_leaf) != state.next {
                    return Err(TaError::CursorMismatch);
                }
            }
        }
        Mode::Fixed => {
            if matches!(duty, Duty::Exit | Duty::PreRegister | Duty::Bid) {
                if let Some(req_leaf) = requested_leaf {
                    let cur = if matches!(duty, Duty::Bid) { state.bid } else { state.general };
                    if u64::from(req_leaf) >= cov_end || u64::from(req_leaf) < cur || closed.contains(req_leaf) {
                        return Err(TaError::LeafReuseViolation);
                    }
                }
                advance_cursors_past_closed(Mode::Fixed, &mut state, closed);
            }
        }
    }

    let (next_state, planned) = state
        .plan(mode, duty, &[(0, cov_end)], closed.as_slice())
        .ok_or_else(|| {
            let mut probe_state = state;
            if probe_state.protect(duty).is_none() {
                TaError::SlashingViolation
            } else {
                TaError::LeafReuseViolation
            }
        })?;

    if let Some(req_leaf) = requested_leaf {
        if req_leaf != planned {
            return Err(TaError::CursorMismatch);
        }
    }
    Ok((next_state, planned))
}

#[allow(clippy::too_many_arguments)]
fn stage_pq_v5_item(
    vault: &VaultV5,
    sdir: &SDirV5,
    committed_swm: &SwmTableV5,
    staged_swm: &mut SwmTableV5,
    staged_cold: &mut ColdV5,
    staged_burst: &mut IntraBootBurstGuard,
    slot_id: u8,
    requested_leaf: Option<u32>,
    duty: &V25ConsensusDuty,
    upper_path: Option<&[[u8; 20]]>,
    now_ms: u64,
) -> Result<PlannedPqV5, (TaError, bool)> {
    let Some(entry) = sdir.entry(slot_id) else { return Err((TaError::UnknownValidator, false)); };
    if entry.tombstoned { return Err((TaError::ValidatorDisabled, false)); }
    let Some(cold_slot) = staged_cold.slot_mut(slot_id) else { return Err((TaError::UnknownValidator, false)); };
    if cold_slot.tombstoned { return Err((TaError::ValidatorDisabled, false)); }
    if cold_slot.is_dpa_locked() { return Err((TaError::ValidatorLockedDpa, false)); }
    if cold_slot.is_handover_locked() { return Err((TaError::ValidatorHandoverLocked, false)); }
    if !entry.registered { return Err((TaError::UnknownValidator, false)); }
    if !entry.xmss_finalized { return Err((TaError::ValidatorPendingRoot, false)); }
    if entry.role == Erc8517Role::Builder && !matches!(duty, V25ConsensusDuty::VoluntaryExit { .. }) {
        return Err((TaError::PolicyViolation, false));
    }
    let vslot = vault.slot(slot_id).ok_or((TaError::UnknownValidator, false))?;
    let xmss_seed = vslot.xmss_seed.ok_or((TaError::InvalidScheme, false))?;
    let pk_arr = vslot.xmss_pk.ok_or((TaError::ValidatorPendingRoot, false))?;
    let pk = LeanXmssV25PublicKey::from_bytes(pk_arr);

    let spe = vault.slots_per_epoch;
    let lease_min_slot = vault.epoch_lease.min_epoch.saturating_mul(spe);
    let persisted_hi = persisted_high_slot_v5(committed_swm, slot_id, spe);

    let mapped = map_v25_duty(
        &vault.genesis_validators_root,
        vault.chain_id,
        &vault.policy_config,
        duty,
    )
    .map_err(|e| (e, false))?;
    if let Some(src) = mapped.source_epoch {
        check_attestation_epoch_lease(&vault.epoch_lease, src, mapped.epoch)
            .map_err(|e| (e, false))?;
    } else {
        check_epoch_lease(&vault.epoch_lease, mapped.epoch).map_err(|e| (e, false))?;
    }

    let (mode, cur_state) = staged_swm
        .slot(slot_id)
        .ok_or((TaError::UnknownValidator, false))?;
    let base_closed = cold_slot.to_closed().map_err(|e| (e, false))?;
    let cov_end = slot_coverage_end(vslot.log_lifetime);
    let tz_duty = duty_to_tz_v5(duty);

    let (next_state, leaf_index) =
        plan_pq_leaf(mode, cur_state, tz_duty, cov_end, &base_closed, requested_leaf)
            .map_err(|e| (e, false))?;

    let vsid = ValidatorSlotId(u16::from(slot_id));
    staged_burst
        .check(
            vsid,
            mapped.slot,
            persisted_hi,
            lease_min_slot,
            spe,
            mapped.is_sequential,
            now_ms,
        )
        .map_err(|e| (e, false))?;

    let auth_path = if vslot.log_lifetime == 32 {
        let Some(nodes) = upper_path else {
            return Err((TaError::InvalidWitness, false));
        };
        let Ok(arr): Result<[[u8; 20]; V25_UPPER_PATH_LEN], _> = nodes.try_into() else {
            return Err((TaError::InvalidWitness, false));
        };
        let Some(lower) =
            xmss_v25::verify_production_upper_path_lower(&xmss_seed, &pk, leaf_index, &arr)
        else {
            cold_slot.dpa_strikes = cold_slot.dpa_strikes.saturating_add(1);
            return Err((TaError::InvalidWitness, true));
        };
        let mut full = [[0u8; 20]; 32];
        full[..10].copy_from_slice(&lower);
        full[10..].copy_from_slice(&arr);
        Some(full)
    } else {
        if upper_path.is_some() {
            return Err((TaError::InvalidWitness, false));
        }
        None
    };

    staged_swm.set_slot(slot_id, mode, next_state).ok_or((TaError::StorageError, false))?;
    staged_burst.commit(vsid, mapped.slot, persisted_hi, lease_min_slot, spe, mapped.is_sequential, now_ms);
    Ok(PlannedPqV5::Sign { slot_id, pk, leaf_index, message: mapped.message, auth_path })
}

fn emit_pq_signature<S: SecureStorage>(
    vault: &VaultV5,
    storage: &S,
    slot_id: u8,
    pk: &LeanXmssV25PublicKey,
    leaf_index: u32,
    message: &[u8; 40],
    auth_path: Option<&[[u8; 20]; 32]>,
) -> Result<tz_signer_wire::pq_v25::LeanXmssV25Signature, TaError> {
    let vslot = vault.slot(slot_id).ok_or(TaError::UnknownValidator)?;
    let seed = vslot.xmss_seed.ok_or(TaError::InvalidScheme)?;
    let sig = if let Some(auth) = auth_path {
        xmss_v25::sign_from_seed_with_auth_path(&seed, pk, auth, message, leaf_index)
    } else {
        let pcache = V5CleanSlateStore::load_pcache(storage, slot_id)?;
        xmss_v25::sign_from_seed_cache(&seed, pk, pcache.as_slice(), message, leaf_index)
    }
    .map_err(|_| TaError::InvalidSignature)?;
    if sig.try_leaf_index_be().ok() != Some(leaf_index) || xmss_v25::verify(pk, message, &sig).is_err()
    {
        return Err(TaError::InvalidSignature);
    }
    Ok(sig)
}

pub fn execute_sign_v25<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    req: &SignV25Request,
    now_ms: u64,
) -> Result<SignV25Response, TaError> {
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

    let mut staged_swm = swm.clone();
    let mut staged_cold = cold.clone();
    let mut staged_burst = store.burst.clone();
    match stage_pq_v5_item(
        vault,
        sdir,
        swm,
        &mut staged_swm,
        &mut staged_cold,
        &mut staged_burst,
        slot_id,
        req.leaf_index,
        &req.duty,
        req.upper_path.as_deref(),
        now_ms,
    ) {
        Ok(PlannedPqV5::Sign {
            slot_id,
            pk,
            leaf_index,
            message,
            auth_path,
        }) => {
            store.commit_snapshot(storage, None, None, Some(staged_swm), None)?;
            store.burst = staged_burst;
            let vault_ref = store.vault.as_ref().ok_or(TaError::StorageError)?;
            let signature = emit_pq_signature(
                vault_ref,
                storage,
                slot_id,
                &pk,
                leaf_index,
                &message,
                auth_path.as_ref(),
            )?;
            Ok(SignV25Response {
                slot_id,
                leaf_index,
                signature,
                signing_message: LeanXmssV25Message::from_bytes(message),
            })
        }
        Ok(PlannedPqV5::Rejected(e)) => Err(e),
        Err((e, dpa_strike)) => {
            if dpa_strike {
                store.commit_snapshot(storage, None, None, None, Some(staged_cold))?;
            }
            Err(e)
        }
    }
}

pub fn execute_sign_batch_v25<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    req: &SignBatchRequestV25,
    now_ms: u64,
) -> Result<SignBatchResponseV25, TaError> {
    store.require_operational()?;
    if req.items.is_empty() || req.items.len() > MAX_BATCH_SIZE {
        return Err(TaError::BatchLimitExceeded);
    }
    let vault = store.vault.as_ref().ok_or(TaError::NotInitialized)?;
    let sdir = store.sdir.as_ref().ok_or(TaError::NotInitialized)?;
    let swm = store.swm.as_ref().ok_or(TaError::NotInitialized)?;
    let cold = store.cold.as_ref().ok_or(TaError::NotInitialized)?;

    let mut staged_swm = swm.clone();
    let mut staged_cold = cold.clone();
    let mut staged_burst = store.burst.clone();
    let mut swm_dirty = false;
    let mut cold_dirty = false;
    let mut batch_dpa_strikes = 0u8;
    let mut struck_slots_mask = 0u64;
    let mut plan = Vec::with_capacity(req.items.len());

    for item in &req.items {
        let Ok(slot_id) = u8::try_from(item.slot_id.0) else {
            plan.push(PlannedPqV5::Rejected(TaError::UnknownValidator));
            continue;
        };
        let slot_bit = 1u64.checked_shl(u32::from(slot_id)).unwrap_or(0);
        let is_b32_slot = vault.slot(slot_id).is_some_and(|vs| vs.log_lifetime == 32);
        if (struck_slots_mask & slot_bit) != 0
            || (batch_dpa_strikes >= MAX_DPA_STRIKES_PER_BATCH && is_b32_slot)
        {
            plan.push(PlannedPqV5::Rejected(TaError::InvalidWitness));
            continue;
        }
        match stage_pq_v5_item(
            vault,
            sdir,
            swm,
            &mut staged_swm,
            &mut staged_cold,
            &mut staged_burst,
            slot_id,
            Some(item.leaf_index),
            &item.duty,
            item.upper_path.as_deref(),
            now_ms,
        ) {
            Ok(p) => {
                swm_dirty = true;
                plan.push(p);
            }
            Err((e, strike)) => {
                if strike {
                    cold_dirty = true;
                    batch_dpa_strikes = batch_dpa_strikes.saturating_add(1);
                    struck_slots_mask |= slot_bit;
                }
                plan.push(PlannedPqV5::Rejected(e));
            }
        }
    }

    if swm_dirty || cold_dirty {
        store.commit_snapshot(
            storage,
            None,
            None,
            swm_dirty.then_some(staged_swm),
            cold_dirty.then_some(staged_cold),
        )?;
        if swm_dirty {
            store.burst = staged_burst;
        }
    }

    let vault_ref = store.vault.as_ref().ok_or(TaError::StorageError)?;
    let mut results = Vec::with_capacity(plan.len());
    for p in plan {
        results.push(match p {
            PlannedPqV5::Rejected(e) => SignBatchItemResultV25::Error(e),
            PlannedPqV5::Sign {
                slot_id,
                pk,
                leaf_index,
                message,
                auth_path,
            } => match emit_pq_signature(
                vault_ref,
                storage,
                slot_id,
                &pk,
                leaf_index,
                &message,
                auth_path.as_ref(),
            ) {
                Ok(signature) => SignBatchItemResultV25::XmssSignature {
                    signature,
                    signing_message: LeanXmssV25Message::from_bytes(message),
                },
                Err(e) => SignBatchItemResultV25::Error(e),
            },
        });
    }
    Ok(SignBatchResponseV25 { results })
}
