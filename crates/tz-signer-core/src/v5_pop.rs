//! V5 EIP-8483 (12/29) Proof-of-Possession signing (TA-authoritative `pq_data`: Validator `80 B`
//! `xmss_pk || vrf_root` with non-zero `vrf_root` check, Builder `40 B` `xmss_pk`; arbitrary unused
//! `pop_leaf`; write-ahead burn via `Anchor_v5`; atomic bad-`upper_path` nonce+DPA strike commit)
//! and `RegisterValidator`.

use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use tz_signer_wire::admin_auth_v25::AdminResponseV25;
use tz_signer_wire::pq_v25::{
    Erc8517Role, LeanXmssV25Message, LeanXmssV25PublicKey, LeanXmssV25Signature,
    ValidatorPubkeyInfoV25, V25_UPPER_PATH_LEN,
};
use tz_signer_wire::pq_v25_ext::{Eip8483PqDataV25, SignEip8483PopV25};
use tz_signer_wire::TaError;
use tz_v5::handover::Closed;
use tz_v5::policy::{Mode, ATT, END};

use crate::crypto::{bls, xmss_v25};
use crate::fork::eip8483::compute_eip8483_pop_message;
use crate::ledger::storage::SecureStorage;
use crate::v5_cache::load_pcache;
use crate::v5_store::V5CleanSlateStore;
use crate::v5_types::VaultV5;

pub(crate) fn slot_coverage_end(log_lifetime: u8) -> u64 {
    if log_lifetime >= 32 {
        END
    } else {
        1u64 << log_lifetime
    }
}

fn select_unused_pop_leaf(
    requested: Option<u32>,
    mode: Mode,
    state: tz_v5::policy::State,
    closed: &Closed,
    cov_end: u64,
) -> Result<u32, TaError> {
    let full_u = Closed::expand_from_state(state, mode, closed).ok_or(TaError::StorageError)?;
    if let Some(leaf) = requested {
        if u64::from(leaf) >= cov_end || full_u.contains(leaf) {
            return Err(TaError::LeafReuseViolation);
        }
        return Ok(leaf);
    }
    let (mut cand, limit) = match mode {
        Mode::Orbit => (state.next, cov_end),
        Mode::Fixed => (state.general, ATT.min(cov_end)),
    };
    for &(a, b) in full_u.as_slice() {
        if b <= cand {
            continue;
        }
        if a <= cand && cand < b {
            cand = b;
        } else {
            break;
        }
    }
    if cand >= limit {
        return Err(TaError::LeafReuseViolation);
    }
    u32::try_from(cand).map_err(|_| TaError::LeafReuseViolation)
}

/// Secure-World EIP-8483 (12/29) PoP signing with TA-authoritative `pq_data` assembly.
/// On bad `upper_path`, atomically persists BOTH `v25_admin_nonce` + `admin_xmss_last_leaves`
/// AND the DPA strike counter via `Anchor_v5` so replaying the envelope fails with `InvalidAdminNonce`.
pub fn execute_sign_eip8483_pop_v5<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    staged_vault: VaultV5,
    req: &SignEip8483PopV25,
) -> Result<AdminResponseV25, TaError> {
    req.validate_shape()?;
    let sdir = store.sdir.as_ref().ok_or(TaError::NotInitialized)?;
    let swm = store.swm.as_ref().ok_or(TaError::NotInitialized)?;
    let cold = store.cold.as_ref().ok_or(TaError::NotInitialized)?;

    if req.chain_id != staged_vault.chain_id
        || !bool::from(
            req.genesis_validators_root
                .ct_eq(&staged_vault.genesis_validators_root),
        )
    {
        return Err(TaError::PolicyViolation);
    }
    let entry = sdir.entry(req.slot_id).ok_or(TaError::UnknownValidator)?;
    if entry.tombstoned {
        return Err(TaError::ValidatorDisabled);
    }
    let cold_slot = cold.slot(req.slot_id).ok_or(TaError::UnknownValidator)?;
    if cold_slot.tombstoned {
        return Err(TaError::ValidatorDisabled);
    }
    if cold_slot.is_dpa_locked() {
        return Err(TaError::ValidatorLockedDpa);
    }
    if cold_slot.is_handover_locked() {
        return Err(TaError::ValidatorHandoverLocked);
    }
    if entry.registered {
        return Err(TaError::PolicyViolation);
    }
    if !entry.xmss_finalized {
        return Err(TaError::ValidatorPendingRoot);
    }
    if let Some(stored_bls) = entry.bls_pk {
        if !bool::from(stored_bls.ct_eq(&req.bls_pk)) {
            return Err(TaError::PolicyViolation);
        }
    } else {
        bls::validate_public_key(&req.bls_pk).map_err(|_| TaError::PolicyViolation)?;
    }

    let vslot = staged_vault.slot(req.slot_id).ok_or(TaError::UnknownValidator)?;
    let xmss_seed = vslot.xmss_seed.ok_or(TaError::InvalidScheme)?;
    let xmss_pk_arr = vslot.xmss_pk.ok_or(TaError::ValidatorPendingRoot)?;
    let pq_data = match entry.role {
        Erc8517Role::Validator => {
            let vrf_root = vslot.vrf_root.ok_or(TaError::PolicyViolation)?;
            if vrf_root == [0u8; 40] {
                return Err(TaError::PolicyViolation);
            }
            let mut raw = Vec::with_capacity(80);
            raw.extend_from_slice(&xmss_pk_arr);
            raw.extend_from_slice(&vrf_root);
            Eip8483PqDataV25::try_from_slice(Erc8517Role::Validator, &raw)
                .map_err(|_| TaError::CryptoError)?
        }
        Erc8517Role::Builder => Eip8483PqDataV25::try_from_slice(Erc8517Role::Builder, &xmss_pk_arr)
            .map_err(|_| TaError::CryptoError)?,
    };

    let pk = LeanXmssV25PublicKey::from_bytes(xmss_pk_arr);
    let (mode, swm_state) = swm.slot(req.slot_id).ok_or(TaError::UnknownValidator)?;
    let base_closed = cold_slot.to_closed()?;
    let cov_end = slot_coverage_end(vslot.log_lifetime);
    let pop_leaf = select_unused_pop_leaf(req.pop_leaf, mode, swm_state, &base_closed, cov_end)?;

    let auth_path = if vslot.log_lifetime == 32 {
        let Some(ref nodes) = req.upper_path else {
            return Err(TaError::InvalidWitness);
        };
        let Ok(arr): Result<[[u8; 20]; V25_UPPER_PATH_LEN], _> = nodes.as_slice().try_into()
        else {
            return Err(TaError::InvalidWitness);
        };
        let Some(lower) =
            xmss_v25::verify_production_upper_path_lower(&xmss_seed, &pk, pop_leaf, &arr)
        else {
            let mut next_cold = cold.clone();
            if let Some(cs) = next_cold.slot_mut(req.slot_id) {
                cs.dpa_strikes = cs.dpa_strikes.saturating_add(1);
            }
            store.commit_snapshot(storage, Some(staged_vault), None, None, Some(next_cold))?;
            return Err(TaError::InvalidWitness);
        };
        let mut full = [[0u8; 20]; 32];
        full[..10].copy_from_slice(&lower);
        full[10..].copy_from_slice(&arr);
        Some(full)
    } else {
        if req.upper_path.is_some() {
            return Err(TaError::InvalidWitness);
        }
        None
    };

    let pop_msg = compute_eip8483_pop_message(
        entry.role,
        staged_vault.chain_id,
        &req.bls_pk,
        &xmss_pk_arr,
    );

    // Write-ahead burn pop_leaf via Anchor_v5 BEFORE computing WOTS+C chains!
    let mut next_closed = base_closed;
    next_closed
        .insert(u64::from(pop_leaf), u64::from(pop_leaf) + 1)
        .ok_or(TaError::CapacityExceeded)?;
    let mut next_swm = swm.clone();
    let mut next_state = swm_state;
    match mode {
        Mode::Orbit if u64::from(pop_leaf) == next_state.next => {
            next_state.next = u64::from(pop_leaf) + 1;
        }
        Mode::Fixed if u64::from(pop_leaf) == next_state.general && next_state.general < ATT => {
            next_state.general = u64::from(pop_leaf) + 1;
        }
        _ => {}
    }
    next_swm
        .set_slot(req.slot_id, mode, next_state)
        .ok_or(TaError::StorageError)?;
    let mut next_cold = cold.clone();
    let cs = next_cold.slot_mut(req.slot_id).ok_or(TaError::UnknownValidator)?;
    cs.set_closed(&next_closed);
    cs.pending_pop = Some((pop_leaf, pop_msg));

    store.commit_snapshot(storage, Some(staged_vault), None, Some(next_swm), Some(next_cold))?;

    let sig = if let Some(ref auth) = auth_path {
        xmss_v25::sign_from_seed_with_auth_path(&xmss_seed, &pk, auth, &pop_msg, pop_leaf)
    } else {
        let pcache = load_pcache(storage, req.slot_id)?;
        xmss_v25::sign_from_seed_cache(&xmss_seed, &pk, pcache.as_slice(), &pop_msg, pop_leaf)
    }
    .map_err(|_| TaError::CryptoError)?;

    if sig.try_leaf_index_be().ok() != Some(pop_leaf)
        || xmss_v25::verify(&pk, &pop_msg, &sig).is_err()
    {
        return Err(TaError::InvalidSignature);
    }
    Ok(AdminResponseV25::Eip8483PopSigned {
        slot_id: req.slot_id,
        pop_leaf,
        pq_data,
        pop_message: LeanXmssV25Message::from_bytes(pop_msg),
        signature: sig,
    })
}

pub fn execute_register_validator_v5<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    staged_vault: VaultV5,
    validator: ValidatorPubkeyInfoV25,
    proof_of_possession: LeanXmssV25Signature,
) -> Result<AdminResponseV25, TaError> {
    let slot_id = u8::try_from(validator.slot_id.0).map_err(|_| TaError::PolicyViolation)?;
    let sdir = store.sdir.as_ref().ok_or(TaError::NotInitialized)?;
    let swm = store.swm.as_ref().ok_or(TaError::NotInitialized)?;
    let cold = store.cold.as_ref().ok_or(TaError::NotInitialized)?;

    let entry = sdir.entry(slot_id).ok_or(TaError::UnknownValidator)?;
    if entry.registered || !entry.xmss_finalized || entry.tombstoned {
        return Err(TaError::PolicyViolation);
    }
    let pk = validator.xmss_pk.as_ref().ok_or(TaError::PolicyViolation)?;
    let pk_arr = pk.try_to_array().map_err(|_| TaError::InvalidFrame)?;
    if !entry.xmss_pk.is_some_and(|k| bool::from(k.ct_eq(&pk_arr))) {
        return Err(TaError::PolicyViolation);
    }
    if let Some(bpk) = validator.bls_pk {
        if let Some(stored_bls) = entry.bls_pk {
            if !bool::from(stored_bls.ct_eq(&bpk)) {
                return Err(TaError::PolicyViolation);
            }
        }
    }
    if let Some(vr) = validator.vrf_root {
        if !entry.vrf_root.is_some_and(|k| bool::from(k.ct_eq(&vr))) {
            return Err(TaError::PolicyViolation);
        }
    }
    let pop_leaf = proof_of_possession
        .try_leaf_index_be()
        .map_err(|_| TaError::InvalidFrame)?;
    let cold_slot = cold.slot(slot_id).ok_or(TaError::UnknownValidator)?;
    let (mode, swm_state) = swm.slot(slot_id).ok_or(TaError::UnknownValidator)?;
    let vslot = staged_vault.slot(slot_id).ok_or(TaError::UnknownValidator)?;

    let mut next_cold = cold.clone();
    let mut next_swm = None;
    let cs = next_cold.slot_mut(slot_id).ok_or(TaError::UnknownValidator)?;
    if let Some((pending_leaf, pending_msg)) = cold_slot.pending_pop {
        if pending_leaf != pop_leaf {
            return Err(TaError::InvalidSignature);
        }
        xmss_v25::verify(pk, &pending_msg, &proof_of_possession)
            .map_err(|_| TaError::InvalidSignature)?;
        cs.pending_pop = None;
    } else {
        let bls_pk = validator
            .bls_pk
            .or(entry.bls_pk)
            .ok_or(TaError::PolicyViolation)?;
        bls::validate_public_key(&bls_pk).map_err(|_| TaError::PolicyViolation)?;
        let pop_msg = compute_eip8483_pop_message(
            entry.role,
            staged_vault.chain_id,
            &bls_pk,
            &pk_arr,
        );
        xmss_v25::verify(pk, &pop_msg, &proof_of_possession)
            .map_err(|_| TaError::InvalidSignature)?;
        let cov_end = slot_coverage_end(vslot.log_lifetime);
        let base_closed = cold_slot.to_closed()?;
        let full_u = Closed::expand_from_state(swm_state, mode, &base_closed)
            .ok_or(TaError::StorageError)?;
        if u64::from(pop_leaf) >= cov_end || full_u.contains(pop_leaf) {
            return Err(TaError::LeafReuseViolation);
        }
        let mut updated_closed = base_closed;
        updated_closed
            .insert(u64::from(pop_leaf), u64::from(pop_leaf) + 1)
            .ok_or(TaError::CapacityExceeded)?;
        cs.set_closed(&updated_closed);
        let mut sw = swm.clone();
        let mut st = swm_state;
        if mode == Mode::Orbit && u64::from(pop_leaf) == st.next {
            st.next = u64::from(pop_leaf) + 1;
            sw.set_slot(slot_id, mode, st).ok_or(TaError::StorageError)?;
            next_swm = Some(sw);
        }
    }

    let mut next_sdir = sdir.clone();
    next_sdir.entry_mut(slot_id).ok_or(TaError::UnknownValidator)?.registered = true;
    store.commit_snapshot(
        storage,
        Some(staged_vault),
        Some(next_sdir),
        next_swm,
        Some(next_cold),
    )?;
    Ok(AdminResponseV25::ValidatorRegistered { slot_id, pop_leaf })
}
