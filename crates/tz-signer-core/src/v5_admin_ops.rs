//! V5 governance operations (`RotatePolicyV25`, `DisableValidatorV25`, `ResetDpaLockoutV25`)
//! and multi-slot pubkey queries.

use alloc::vec::Vec;
use tz_signer_wire::admin_auth_v25::AdminResponseV25;
use tz_signer_wire::pq_v25::{
    GetPubkeysResponseV25, LeanXmssV25PublicKey, ValidatorPubkeyInfoV25,
};
use tz_signer_wire::pq_v25_ext::{DisableValidatorV25, ResetDpaLockoutV25, RotatePolicyV25};
use tz_signer_wire::{
    GetPubkeysResponse, TaError, ValidatorPubkeyInfo, ValidatorSlotId, SCHEME_BLS,
    SCHEME_DUAL_BLS_XMSS,
};
use tz_v5::handover::Closed;
use tz_v5::policy::{Mode, State, BID};

use crate::crypto::admin_auth_v25::validate_admin_policy_v25;
use crate::ledger::storage::SecureStorage;
use crate::v5_commit::advance_cursors_past_closed;
use crate::v5_store::V5CleanSlateStore;
use crate::v5_types::{mode_to_tz_v5, sha256_bytes, VaultV5, MAX_RETIRED_ADMIN_XMSS_KEYS};
use crate::vault::{validate_epoch_lease, validate_policy_config};

pub fn execute_rotate_policy_v5<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    mut staged_vault: VaultV5,
    req: &RotatePolicyV25,
) -> Result<AdminResponseV25, TaError> {
    let mut next_sdir = store.sdir.as_ref().ok_or(TaError::NotInitialized)?.clone();
    if req.directory_generation < next_sdir.directory_gen {
        return Err(TaError::PolicyViolation);
    }
    if let Some(ref new_ap) = req.admin_policy {
        validate_admin_policy_v25(new_ap).map_err(|_| TaError::PolicyViolation)?;
        let mut retired = staged_vault.retired_admin_xmss_watermarks.clone();
        let new_hashes: Vec<Option<[u8; 32]>> = new_ap
            .signers
            .iter()
            .map(|ns| ns.xmss.as_ref().map(|pk| sha256_bytes(pk.as_bytes())))
            .collect();
        let carried: Vec<Option<u32>> = new_hashes
            .iter()
            .map(|&nh| {
                let h = nh?;
                let from_active = staged_vault
                    .admin_policy
                    .signers
                    .iter()
                    .zip(staged_vault.admin_xmss_last_leaves.iter())
                    .find_map(|(os, &leaf)| {
                        let opk = os.xmss.as_ref()?;
                        (sha256_bytes(opk.as_bytes()) == h).then_some(leaf).flatten()
                    });
                let from_retired = retired
                    .iter()
                    .find_map(|&(rh, rl)| (rh == h).then_some(rl));
                match (from_active, from_retired) {
                    (Some(a), Some(r)) => Some(a.max(r)),
                    (a, r) => a.or(r),
                }
            })
            .collect();
        retired.retain(|&(rh, _)| !new_hashes.iter().any(|&nh| nh == Some(rh)));
        for (os, &leaf_opt) in staged_vault
            .admin_policy
            .signers
            .iter()
            .zip(staged_vault.admin_xmss_last_leaves.iter())
        {
            if let (Some(opk), Some(leaf)) = (os.xmss.as_ref(), leaf_opt) {
                let h = sha256_bytes(opk.as_bytes());
                if new_hashes.iter().any(|&nh| nh == Some(h)) {
                    continue;
                }
                if let Some(existing) = retired.iter_mut().find(|(rh, _)| *rh == h) {
                    existing.1 = existing.1.max(leaf);
                } else {
                    if retired.len() >= MAX_RETIRED_ADMIN_XMSS_KEYS {
                        return Err(TaError::CapacityExceeded);
                    }
                    retired.push((h, leaf));
                }
            }
        }
        staged_vault.admin_policy = new_ap.clone();
        staged_vault.admin_xmss_last_leaves = carried;
        staged_vault.retired_admin_xmss_watermarks = retired;
    }
    if let Some(ref new_pc) = req.policy_config {
        validate_policy_config(new_pc)?;
        validate_epoch_lease(&staged_vault.epoch_lease, new_pc.preset.slots_per_epoch())?;
        staged_vault.policy_config = new_pc.clone();
        staged_vault.slots_per_epoch = new_pc.preset.slots_per_epoch();
    }
    let mut clear_burst = false;
    if let Some(new_lease) = req.epoch_lease {
        validate_epoch_lease(&new_lease, staged_vault.slots_per_epoch)?;
        staged_vault.epoch_lease = new_lease;
        clear_burst = true;
    }

    let mut next_swm = None;
    let mut next_cold = None;
    if let Some((slot_id, new_v5_mode)) = req.slot_mode_override {
        let entry = next_sdir.entry_mut(slot_id).ok_or(TaError::UnknownValidator)?;
        let mut swm = store.swm.as_ref().ok_or(TaError::NotInitialized)?.clone();
        let mut cold = store.cold.as_ref().ok_or(TaError::NotInitialized)?.clone();
        let (old_mode, old_state) = swm.slot(slot_id).ok_or(TaError::UnknownValidator)?;
        let new_mode = mode_to_tz_v5(new_v5_mode);
        let cold_slot = cold.slot_mut(slot_id).ok_or(TaError::UnknownValidator)?;
        let base_closed = cold_slot.to_closed()?;
        let expanded = Closed::expand_from_state(old_state, old_mode, &base_closed)
            .ok_or(TaError::CapacityExceeded)?;
        cold_slot.set_closed(&expanded);
        let mut new_state = match new_mode {
            Mode::Orbit => State {
                block: old_state.block,
                vote: old_state.vote,
                slot: old_state.slot,
                ..State::default()
            },
            Mode::Fixed => State {
                block: old_state.block,
                vote: old_state.vote,
                slot: old_state.slot,
                bid: BID,
                ..State::default()
            },
        };
        advance_cursors_past_closed(new_mode, &mut new_state, &expanded);
        entry.mode = new_v5_mode;
        swm.set_slot(slot_id, new_mode, new_state).ok_or(TaError::StorageError)?;
        next_swm = Some(swm);
        next_cold = Some(cold);
    }

    next_sdir.directory_gen = req.directory_generation.max(next_sdir.directory_gen.saturating_add(1));
    let mut swm_sync = match next_swm {
        Some(swm) => swm,
        None => store.swm.as_ref().ok_or(TaError::NotInitialized)?.clone(),
    };
    swm_sync.directory_gen = next_sdir.directory_gen;

    store.commit_snapshot(storage, Some(staged_vault), Some(next_sdir), Some(swm_sync), next_cold)?;
    if clear_burst {
        store.burst.clear_all();
    }
    Ok(AdminResponseV25::PolicyRotated)
}

pub fn execute_disable_validator_v5<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    staged_vault: VaultV5,
    req: DisableValidatorV25,
) -> Result<AdminResponseV25, TaError> {
    let mut next_sdir = store.sdir.as_ref().ok_or(TaError::NotInitialized)?.clone();
    let mut next_cold = store.cold.as_ref().ok_or(TaError::NotInitialized)?.clone();
    next_sdir.entry_mut(req.slot_id).ok_or(TaError::UnknownValidator)?.tombstoned = true;
    next_cold.slot_mut(req.slot_id).ok_or(TaError::UnknownValidator)?.tombstoned = true;
    store.commit_snapshot(storage, Some(staged_vault), Some(next_sdir), None, Some(next_cold))?;
    Ok(AdminResponseV25::ValidatorDisabled { slot_id: req.slot_id })
}

pub fn execute_reset_dpa_lockout_v5<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    staged_vault: VaultV5,
    req: ResetDpaLockoutV25,
) -> Result<AdminResponseV25, TaError> {
    let mut next_cold = store.cold.as_ref().ok_or(TaError::NotInitialized)?.clone();
    let cs = next_cold.slot_mut(req.slot_id).ok_or(TaError::UnknownValidator)?;
    cs.dpa_strikes = 0;
    store.commit_snapshot(storage, Some(staged_vault), None, None, Some(next_cold))?;
    Ok(AdminResponseV25::DpaLockoutReset { slot_id: req.slot_id })
}

pub fn get_pubkeys_v5(store: &V5CleanSlateStore) -> Result<GetPubkeysResponseV25, TaError> {
    store.require_operational()?;
    let sdir = store.sdir.as_ref().ok_or(TaError::NotInitialized)?;
    let validators = sdir
        .entries
        .iter()
        .map(|e| ValidatorPubkeyInfoV25 {
            slot_id: ValidatorSlotId(u16::from(e.slot_id)),
            bls_pk: e.bls_pk,
            xmss_pk: e.xmss_pk.map(LeanXmssV25PublicKey::from_bytes),
            vrf_root: e.vrf_root,
            xmss_root_finalized: e.xmss_finalized,
        })
        .collect();
    Ok(GetPubkeysResponseV25 { validators })
}

pub fn get_pubkeys_v4_compat_v5(store: &V5CleanSlateStore) -> Result<GetPubkeysResponse, TaError> {
    store.require_operational()?;
    let sdir = store.sdir.as_ref().ok_or(TaError::NotInitialized)?;
    let cold = store.cold.as_ref().ok_or(TaError::NotInitialized)?;
    let validators = sdir
        .entries
        .iter()
        .filter(|e| e.bls_pk.is_some())
        .map(|e| ValidatorPubkeyInfo {
            slot_id: ValidatorSlotId(u16::from(e.slot_id)),
            scheme_id: if e.xmss_pk.is_some() { SCHEME_DUAL_BLS_XMSS } else { SCHEME_BLS },
            bls_pk: e.bls_pk,
            xmss_pk: None,
            xmss_public_param: None,
            xmss_root_finalized: e.xmss_finalized,
            vrf_roots: [None, None],
            gen_next_leaf: 0,
            bid_next_leaf: 0,
            att_high_leaf: None,
            slot_high_leaf: None,
            vrf_high_slot: None,
            tombstoned: e.tombstoned,
            dpa_locked: cold.slot(e.slot_id).is_some_and(|c| c.is_dpa_locked()),
        })
        .collect();
    Ok(GetPubkeysResponse { validators })
}
