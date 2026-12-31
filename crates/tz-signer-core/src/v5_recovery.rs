//! V5 encrypted validator import (`ImportValidatorV25`, unconditionally `HandoverLocked`)
//! and audited emergency skip-ahead recovery (`EmergencySkipAheadRecoverV25`).

use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use tz_signer_wire::admin_auth_v25::AdminResponseV25;
use tz_signer_wire::commands::IMPORT_KEY_V5_DOMAIN;
use tz_signer_wire::pq_v25::{
    Erc8517Role, LeanXmssV25PublicKey, ValidatorPubkeyInfoV25, V5_MAX_VALIDATORS_WIRE,
};
use tz_signer_wire::pq_v25_handover::{
    EmergencySkipAheadRecoverV25, ImportValidatorV25, V5KeyImportSecret,
};
use tz_signer_wire::{TaError, ValidatorSlotId};
use tz_v5::handover::Closed;
use tz_v5::policy::{Mode, ATT, BID, END, SLOT};
use zeroize::Zeroizing;

use crate::crypto::admin_auth::{validate_ed25519_pk, X25519SecretKey};
use crate::crypto::bls::BlsSecretKey;
use crate::crypto::lean_vrf::vrf_pruned_root_and_l10_cache;
use crate::ledger::storage::SecureStorage;
use crate::v25_state::V25ProductionCeremony;
use crate::v5_cache::{write_pcache, write_vrfcache};
use crate::v5_commit::advance_cursors_past_closed;
use crate::v5_pop::slot_coverage_end;
use crate::v5_store::V5CleanSlateStore;
use crate::v5_types::{
    initial_state_for_mode, mode_to_tz_v5, HandoverAuditRecord, SlotHandoverState, V5ColdSlot,
    V5SdirEntry, V5VaultSlot, VaultV5,
};
use crate::vault::validate_epoch_lease;

/// Decrypts an `ImportValidatorV25` envelope (`HKDF(X25519 || import_pq_psk_or_init_id)` +
/// ChaCha20-Poly1305 under `TZ-SIGNER-IMPORT-V5`) and provisions the slot UNCONDITIONALLY in
/// `SlotHandoverState::HandoverLocked` (immediate pruned `0..=16` OR `b = 32` ceremony).
pub fn execute_import_validator_v5<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    mut staged_vault: VaultV5,
    req: &ImportValidatorV25,
) -> Result<AdminResponseV25, TaError> {
    req.validate_shape()?;
    let sdir = store.sdir.as_ref().ok_or(TaError::NotInitialized)?;
    let swm = store.swm.as_ref().ok_or(TaError::NotInitialized)?;
    let cold = store.cold.as_ref().ok_or(TaError::NotInitialized)?;

    if sdir.entry(req.slot_id).is_some() || staged_vault.slot(req.slot_id).is_some() {
        return Err(TaError::AlreadyInitialized);
    }
    if sdir.entries.len() >= V5_MAX_VALIDATORS_WIRE {
        return Err(TaError::CapacityExceeded);
    }
    if let Some(acct) = req.erc8517_account {
        if sdir.has_erc8517_collision(staged_vault.chain_id, req.role, acct) {
            return Err(TaError::PolicyViolation);
        }
    }
    if let Some(expected_pk) = req.expected_source_device_pk {
        validate_ed25519_pk(&expected_pk).map_err(|_| TaError::PolicyViolation)?;
        if bool::from(expected_pk.ct_eq(&staged_vault.device_attest_pk())) {
            return Err(TaError::PolicyViolation);
        }
    }

    let import_sk = X25519SecretKey::from_bytes(&staged_vault.import_x25519_sk)
        .map_err(|_| TaError::CryptoError)?;
    let pq_psk = staged_vault.import_pq_psk.unwrap_or(staged_vault.init_id);
    let plaintext = import_sk
        .decrypt_pq_envelope(
            IMPORT_KEY_V5_DOMAIN,
            &pq_psk,
            &req.ephemeral_x25519_pk,
            &req.ciphertext,
            &staged_vault.genesis_validators_root,
            staged_vault.chain_id,
            staged_vault.network_class,
            staged_vault.admin_nonce,
        )
        .map_err(|_| TaError::CryptoError)?;

    let (secret, rest) = postcard::take_from_bytes::<V5KeyImportSecret>(plaintext.as_slice())
        .map_err(|_| TaError::InvalidFrame)?;
    if !rest.is_empty() {
        return Err(TaError::InvalidFrame);
    }
    if bool::from(secret.xmss_seed.ct_eq(&[0u8; 32])) {
        return Err(TaError::PolicyViolation);
    }
    let vrf_seed = match (req.role, secret.vrf_seed) {
        (Erc8517Role::Validator, Some(vs)) if !bool::from(vs.ct_eq(&[0u8; 32])) => Some(vs),
        (Erc8517Role::Builder, None) => None,
        _ => return Err(TaError::PolicyViolation),
    };
    let (bls_sk, bls_pk) = match (req.role, secret.bls_sk) {
        (Erc8517Role::Builder, Some(_)) => return Err(TaError::PolicyViolation),
        (_, None) => (None, None),
        (Erc8517Role::Validator, Some(raw_sk)) => {
            let sk = BlsSecretKey::from_bytes(&raw_sk).map_err(|_| TaError::CryptoError)?;
            let pk = sk.public_key().map_err(|_| TaError::CryptoError)?;
            if staged_vault.slot_by_bls(&pk).is_some() {
                return Err(TaError::PolicyViolation);
            }
            (Some(raw_sk), Some(pk))
        }
    };

    if req.is_streaming_ceremony() {
        if store.ceremony.as_ref().is_some_and(|c| !c.promoted) {
            return Err(TaError::AlreadyInitialized);
        }
        let ceremony = V25ProductionCeremony::new_imported(
            req.slot_id,
            req.mode,
            req.role,
            req.erc8517_account,
            secret.xmss_seed,
            vrf_seed,
            req.expected_source_device_pk,
            bls_sk,
        );
        store.save_ceremony(storage, ceremony)?;
        store.commit_snapshot(storage, Some(staged_vault), None, None, None)?;
        return Ok(AdminResponseV25::CeremonyInitialized { slot_id: req.slot_id });
    }

    let (pk, cache) = lean_xmss_v25::generate_from_seed_log_lifetime(&secret.xmss_seed, req.log_lifetime)
        .ok_or(TaError::CapacityExceeded)?;
    let cache = Zeroizing::new(cache);
    let pk_bytes = pk.to_bytes();
    if sdir.has_xmss_pk(&pk_bytes) {
        return Err(TaError::PolicyViolation);
    }
    let vrf_root = if let Some(vs) = vrf_seed {
        let (root, vcache) =
            vrf_pruned_root_and_l10_cache(&vs, req.log_lifetime).ok_or(TaError::CapacityExceeded)?;
        if root == [0u8; 40] {
            return Err(TaError::CryptoError);
        }
        write_vrfcache(storage, req.slot_id, &vcache)?;
        Some(root)
    } else {
        None
    };
    write_pcache(storage, req.slot_id, cache.as_slice())?;

    let mut next_sdir = sdir.clone();
    next_sdir.directory_gen = next_sdir
        .directory_gen
        .checked_add(1)
        .ok_or(TaError::StorageError)?;
    next_sdir.entries.push(V5SdirEntry {
        slot_id: req.slot_id,
        role: req.role,
        mode: req.mode,
        bls_pk,
        xmss_pk: Some(pk_bytes),
        vrf_root,
        xmss_finalized: true,
        registered: true,
        tombstoned: false,
        erc8517_chain_id: req.erc8517_account.map(|_| staged_vault.chain_id),
        erc8517_account: req.erc8517_account,
        log_lifetime: req.log_lifetime,
    });
    staged_vault.slots.push(V5VaultSlot {
        slot_id: req.slot_id,
        bls_sk,
        bls_pk,
        xmss_seed: Some(secret.xmss_seed),
        xmss_pk: Some(pk_bytes),
        vrf_seed,
        vrf_root,
        log_lifetime: req.log_lifetime,
        role: req.role,
        erc8517_account: req.erc8517_account,
    });

    let mut next_swm = swm.clone();
    let tz_mode = mode_to_tz_v5(req.mode);
    next_swm
        .set_slot(req.slot_id, tz_mode, initial_state_for_mode(tz_mode))
        .ok_or(TaError::StorageError)?;
    let mut next_cold = cold.clone();
    next_cold.slots.push(V5ColdSlot::new_handover_locked(
        req.slot_id,
        req.expected_source_device_pk,
    ));

    store.commit_snapshot(
        storage,
        Some(staged_vault),
        Some(next_sdir),
        Some(next_swm),
        Some(next_cold),
    )?;
    Ok(AdminResponseV25::ValidatorGenerated(ValidatorPubkeyInfoV25 {
        slot_id: ValidatorSlotId(u16::from(req.slot_id)),
        bls_pk,
        xmss_pk: Some(LeanXmssV25PublicKey::from_bytes(pk_bytes)),
        vrf_root,
        xmss_root_finalized: true,
    }))
}

/// Validates minimum closed-prefix / region coverage for `EmergencySkipAheadRecoverV25`.
///
/// Operational precondition for `Mode::Orbit`: because Orbit mode allocates leaves sequentially
/// without an epoch-to-leaf mapping, operators recovering a permanently destroyed board MUST
/// supply a `[0, prefix_end)` skip range strictly covering every leaf ever signed by the old
/// board (enforcing at minimum `prefix_end > cur_next` plus the epoch/target lower bounds below).
#[allow(clippy::too_many_arguments)]
fn validate_skip_coverage(
    mode: Mode,
    role: Erc8517Role,
    log_lifetime: u8,
    cur_next: u64,
    min_epoch: u64,
    min_target_epoch: Option<u64>,
    spe: u64,
    skip_closed: &Closed,
) -> Result<(), TaError> {
    let Some(&(0, prefix_end)) = skip_closed.as_slice().first() else {
        return Err(TaError::PolicyViolation);
    };
    if prefix_end < 1 {
        return Err(TaError::PolicyViolation);
    }
    if mode == Mode::Orbit {
        if prefix_end <= cur_next {
            return Err(TaError::PolicyViolation);
        }
        let req_end = match (role, log_lifetime) {
            (Erc8517Role::Validator, 32) if min_epoch >= 1 => 1u64
                .checked_add(min_epoch.checked_mul(spe).ok_or(TaError::PolicyViolation)?)
                .ok_or(TaError::PolicyViolation)?,
            (Erc8517Role::Validator, 32) => match min_target_epoch {
                Some(t) => 1u64.checked_add(t).and_then(|x| x.checked_add(1)).ok_or(TaError::PolicyViolation)?,
                None => 1,
            },
            (Erc8517Role::Validator, _) => 1u64
                .checked_add(min_epoch.max(min_target_epoch.map_or(0, |t| t.saturating_add(1))))
                .ok_or(TaError::PolicyViolation)?,
            (Erc8517Role::Builder, _) if min_epoch >= 1 => 1u64
                .checked_add(min_epoch)
                .ok_or(TaError::PolicyViolation)?
                .max(2),
            (Erc8517Role::Builder, _) => 1,
        };
        if prefix_end < req_end {
            return Err(TaError::PolicyViolation);
        }
    }
    if mode == Mode::Fixed && log_lifetime == 32 && min_epoch >= 1 {
        let att_end = ATT.checked_add(min_epoch).ok_or(TaError::PolicyViolation)?;
        if att_end > BID
            || !skip_closed
                .as_slice()
                .iter()
                .any(|&(a, b)| a <= ATT && att_end <= b)
        {
            return Err(TaError::PolicyViolation);
        }
        let slot_span = min_epoch
            .checked_mul(spe)
            .and_then(|x| x.checked_mul(8))
            .ok_or(TaError::PolicyViolation)?;
        let slot_end = SLOT.checked_add(slot_span).ok_or(TaError::PolicyViolation)?;
        if slot_end > END
            || !skip_closed
                .as_slice()
                .iter()
                .any(|&(a, b)| a <= SLOT && slot_end <= b)
        {
            return Err(TaError::PolicyViolation);
        }
    }
    Ok(())
}

/// Fail-closed audited emergency skip-ahead recovery for a `HandoverLocked` slot when the
/// source device is permanently destroyed. Zero RPMB writes on any validation error; NEVER
/// unlocks tombstoned or 3-strike DPA-locked slots.
pub fn execute_emergency_skip_ahead_v5<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    mut staged_vault: VaultV5,
    req: &EmergencySkipAheadRecoverV25,
) -> Result<AdminResponseV25, TaError> {
    req.validate_shape()?;
    let sdir = store.sdir.as_ref().ok_or(TaError::NotInitialized)?;
    let swm = store.swm.as_ref().ok_or(TaError::NotInitialized)?;
    let cold = store.cold.as_ref().ok_or(TaError::NotInitialized)?;

    let entry = sdir.entry(req.slot_id).ok_or(TaError::UnknownValidator)?;
    let vslot = staged_vault.slot(req.slot_id).ok_or(TaError::UnknownValidator)?;
    let (mode, cur_state) = swm.slot(req.slot_id).ok_or(TaError::UnknownValidator)?;
    let cold_slot = cold.slot(req.slot_id).ok_or(TaError::UnknownValidator)?;

    if entry.tombstoned || cold_slot.tombstoned {
        return Err(TaError::ValidatorDisabled);
    }
    if cold_slot.is_dpa_locked() {
        return Err(TaError::ValidatorLockedDpa);
    }
    if !cold_slot.is_handover_locked() {
        return Err(TaError::PolicyViolation);
    }

    let spe = staged_vault.slots_per_epoch;
    validate_epoch_lease(&req.new_lease, spe)?;
    let cur_lease = staged_vault.epoch_lease;
    if req.new_lease.min_epoch < cur_lease.min_epoch
        || req.new_lease.max_epoch < cur_lease.max_epoch
    {
        return Err(TaError::PolicyViolation);
    }
    if cold_slot.expected_source_device_pk.is_some() && req.new_lease.min_epoch < 1 {
        return Err(TaError::PolicyViolation);
    }
    if entry.role == Erc8517Role::Builder
        && (req.min_block_slot.is_some()
            || req.min_source_epoch.is_some()
            || req.min_target_epoch.is_some())
    {
        return Err(TaError::PolicyViolation);
    }

    let req_vote = match (req.min_source_epoch, req.min_target_epoch) {
        (None, None) => None,
        (Some(s), Some(t)) => {
            if !tz_v5::valid_vote(s, t) {
                return Err(TaError::PolicyViolation);
            }
            Some((s, t))
        }
        _ => return Err(TaError::PolicyViolation),
    };
    if entry.role == Erc8517Role::Validator {
        let min_block = req.min_block_slot.ok_or(TaError::PolicyViolation)?;
        let (_, min_tgt) = req_vote.ok_or(TaError::PolicyViolation)?;
        if req.new_lease.min_epoch >= 1 {
            let min_slot_floor = req
                .new_lease
                .min_epoch
                .checked_mul(spe)
                .and_then(|x| x.checked_sub(1))
                .ok_or(TaError::PolicyViolation)?;
            if min_block < min_slot_floor || min_tgt < req.new_lease.min_epoch - 1 {
                return Err(TaError::PolicyViolation);
            }
        }
    }

    let cov_end = slot_coverage_end(vslot.log_lifetime);
    for iv in &req.skip_closed_intervals {
        if !iv.is_valid() || u64::from(iv.last) >= cov_end {
            return Err(TaError::PolicyViolation);
        }
    }
    let mut skip_closed = Closed::default();
    let pairs: Vec<(u32, u32)> = req
        .skip_closed_intervals
        .iter()
        .map(|iv| (iv.first, iv.last))
        .collect();
    skip_closed
        .import(&pairs)
        .ok_or(TaError::PolicyViolation)?;
    let skipped_leaf_count = skip_closed
        .as_slice()
        .iter()
        .try_fold(0u64, |acc, &(a, b)| acc.checked_add(b - a))
        .ok_or(TaError::PolicyViolation)?;
    if skipped_leaf_count < 1 {
        return Err(TaError::PolicyViolation);
    }
    validate_skip_coverage(
        mode,
        entry.role,
        vslot.log_lifetime,
        cur_state.next,
        req.new_lease.min_epoch,
        req.min_target_epoch,
        spe,
        &skip_closed,
    )?;

    let cur_base = cold_slot.to_closed()?;
    let cur_u = Closed::expand_from_state(cur_state, mode, &cur_base)
        .ok_or(TaError::StorageError)?;
    let merged_closed = cur_u
        .union(&skip_closed)
        .ok_or(TaError::CapacityExceeded)?;
    if !merged_closed.is_superset_of(&cur_u) {
        return Err(TaError::PolicyViolation);
    }

    let merged_block = match (cur_state.block, req.min_block_slot) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let merged_vote = match (cur_state.vote, req_vote) {
        (Some((cs, ct)), Some((is, it))) => {
            let (s, t) = (cs.max(is), ct.max(it));
            if !tz_v5::valid_vote(s, t) {
                return Err(TaError::PolicyViolation);
            }
            Some((s, t))
        }
        (a, b) => a.or(b),
    };

    let mut next_state = cur_state;
    next_state.block = merged_block;
    next_state.vote = merged_vote;
    advance_cursors_past_closed(mode, &mut next_state, &merged_closed);

    let mut next_swm = swm.clone();
    next_swm
        .set_slot(req.slot_id, mode, next_state)
        .ok_or(TaError::StorageError)?;

    let mut next_cold = cold.clone();
    let cs = next_cold.slot_mut(req.slot_id).ok_or(TaError::UnknownValidator)?;
    cs.set_closed(&merged_closed);
    cs.handover_state = SlotHandoverState::UnlockedByEmergencySkip;
    cs.expected_source_device_pk = None;
    cs.handover_audit = Some(HandoverAuditRecord::EmergencySkipAhead {
        recovery_id: req.recovery_id,
        skipped_leaf_count,
    });

    staged_vault.epoch_lease = req.new_lease;
    let manifest_gen = store.commit_snapshot(
        storage,
        Some(staged_vault),
        None,
        Some(next_swm),
        Some(next_cold),
    )?;
    store.burst.reset_slot(ValidatorSlotId(u16::from(req.slot_id)));
    Ok(AdminResponseV25::EmergencyRecovered {
        slot_id: req.slot_id,
        skipped_leaf_count,
        merged_interval_count: merged_closed.len() as u8,
        new_lease: req.new_lease,
        manifest_gen,
    })
}
