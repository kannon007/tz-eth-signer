//! V5 48-slot validator provisioning (`GenerateValidator` + power-loss idempotent `PromoteProductionCeremony`)
//! and M-of-N `AdminCommandEnvelopeV25` authentication & dispatch.

use subtle::ConstantTimeEq;
use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminCommandEnvelopeV25, AdminResponseV25};
use tz_signer_wire::pq_v25::{
    Erc8517Role, GenerateValidatorRequestV25, LeanXmssV25PublicKey, V5Mode, ValidatorPubkeyInfoV25,
    V5_MAX_VALIDATORS_WIRE,
};
use tz_signer_wire::pq_v25_ext::PromoteProductionCeremonyV25;
use tz_signer_wire::{decode_frame, Bytes48, TaError, ValidatorSlotId};
use zeroize::Zeroizing;

use crate::crypto::admin_auth_v25::verify_admin_envelope_v25;
use crate::crypto::lean_vrf::vrf_pruned_root_and_l10_cache;
use crate::crypto::{bls::BlsSecretKey, erc8517, CryptoError};
use crate::ledger::storage::{EntropySource, SecureStorage};
use crate::v25_state::V25ProductionCeremony;
use crate::v5_admin_ops::{
    execute_disable_validator_v5, execute_reset_dpa_lockout_v5, execute_rotate_policy_v5,
};
use crate::v5_cache::{write_pcache, write_vrfcache};
use crate::v5_handover::{execute_eip8559_export_v5, execute_eip8559_import_v5};
use crate::v5_handover_freeze::execute_eip8559_freeze_board_v5;
use crate::v5_pop::{execute_register_validator_v5, execute_sign_eip8483_pop_v5};
use crate::v5_recovery::{execute_emergency_skip_ahead_v5, execute_import_validator_v5};
use crate::v5_store::V5CleanSlateStore;
use crate::v5_types::{
    initial_state_for_mode, mode_to_tz_v5, SDirV5, V5ColdSlot, V5SdirEntry, V5VaultSlot, VaultV5,
};

pub use crate::v5_admin_ops::{get_pubkeys_v4_compat_v5, get_pubkeys_v5};

fn map_admin_err(e: CryptoError) -> TaError {
    match e {
        CryptoError::InvalidAdminNonce | CryptoError::NonceOverflow => TaError::InvalidAdminNonce,
        CryptoError::InvalidPolicyConfig => TaError::PolicyViolation,
        _ => TaError::UnauthorizedAdmin,
    }
}

/// Verifies M-of-N `AdminCommandEnvelopeV25` before decoding `AdminActionV25`, returning
/// a staged `VaultV5` with incremented `admin_nonce` and updated `admin_xmss_last_leaves`.
pub fn verify_and_decode_admin_v5(
    store: &V5CleanSlateStore,
    input_frame: &[u8],
) -> Result<(VaultV5, AdminActionV25), TaError> {
    store.require_operational()?;
    let env: AdminCommandEnvelopeV25 =
        decode_frame(input_frame).map_err(|_| TaError::InvalidFrame)?;
    let vault = store.vault.as_ref().ok_or(TaError::NotInitialized)?;
    env.validate_shape(vault.admin_policy.signers.len(), vault.admin_policy.threshold)?;
    let (next_nonce, next_leaves) = verify_admin_envelope_v25(
        &vault.admin_policy.signers,
        vault.admin_policy.threshold,
        &vault.device_attest_pk(),
        &vault.init_id,
        &vault.genesis_validators_root,
        vault.chain_id,
        vault.network_class,
        vault.admin_nonce,
        &vault.admin_xmss_last_leaves,
        &env,
    )
    .map_err(map_admin_err)?;
    let (action, rest) = postcard::take_from_bytes::<AdminActionV25>(&env.raw_action)
        .map_err(|_| TaError::InvalidFrame)?;
    if !rest.is_empty() {
        return Err(TaError::InvalidFrame);
    }
    let mut staged_vault = vault.clone();
    staged_vault.admin_nonce = next_nonce;
    staged_vault.admin_xmss_last_leaves = next_leaves;
    Ok((staged_vault, action))
}

pub fn dispatch_admin_action_v5<S: SecureStorage, E: EntropySource>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    entropy: &mut E,
    staged_vault: VaultV5,
    action: AdminActionV25,
) -> Result<AdminResponseV25, TaError> {
    match action {
        AdminActionV25::RotatePolicy(req) => {
            execute_rotate_policy_v5(store, storage, staged_vault, &req)
        }
        AdminActionV25::GenerateValidator(req) => {
            execute_generate_validator_v5(store, storage, entropy, staged_vault, &req)
        }
        AdminActionV25::PromoteProductionCeremony(req) => {
            execute_promote_ceremony_v5(store, storage, entropy, staged_vault, req)
        }
        AdminActionV25::RegisterValidator {
            validator,
            proof_of_possession,
        } => execute_register_validator_v5(store, storage, staged_vault, validator, proof_of_possession),
        AdminActionV25::DisableValidator(req) => {
            execute_disable_validator_v5(store, storage, staged_vault, req)
        }
        AdminActionV25::ResetDpaLockout(req) => {
            execute_reset_dpa_lockout_v5(store, storage, staged_vault, req)
        }
        AdminActionV25::SignEip8483Pop(req) => {
            execute_sign_eip8483_pop_v5(store, storage, staged_vault, &req)
        }
        AdminActionV25::Eip8559Export(req) => {
            let resp = execute_eip8559_export_v5(store, storage, Some(staged_vault), &req)?;
            Ok(AdminResponseV25::Eip8559Exported(resp))
        }
        AdminActionV25::Eip8559Import(req) => {
            let resp = execute_eip8559_import_v5(store, storage, Some(staged_vault), &req)?;
            Ok(AdminResponseV25::Eip8559Imported(resp))
        }
        AdminActionV25::ImportValidator(req) => {
            execute_import_validator_v5(store, storage, staged_vault, &req)
        }
        AdminActionV25::EmergencySkipAheadRecover(req) => {
            execute_emergency_skip_ahead_v5(store, storage, staged_vault, &req)
        }
        AdminActionV25::Eip8559FreezeBoard(req) => {
            let resp = execute_eip8559_freeze_board_v5(store, storage, staged_vault, &req)?;
            Ok(AdminResponseV25::Eip8559BoardFrozen(resp))
        }
    }
}

type RoleBlsKeypair = (Option<[u8; 32]>, Option<[u8; 48]>);

fn generate_bls_for_role<E: EntropySource>(
    entropy: &mut E,
    role: Erc8517Role,
) -> Result<RoleBlsKeypair, TaError> {
    if role != Erc8517Role::Validator {
        return Ok((None, None));
    }
    let mut ikm = Zeroizing::new([0u8; 32]);
    entropy
        .fill_random(ikm.as_mut_slice())
        .map_err(|_| TaError::CryptoError)?;
    let sk = BlsSecretKey::key_gen(ikm.as_slice()).map_err(|_| TaError::CryptoError)?;
    let pk = sk.public_key().map_err(|_| TaError::CryptoError)?;
    Ok((Some(*sk.as_secret_bytes()), Some(pk)))
}

pub(crate) fn begin_streaming_ceremony<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    staged_vault: VaultV5,
    ceremony: V25ProductionCeremony,
) -> Result<AdminResponseV25, TaError> {
    if store.ceremony.as_ref().is_some_and(|c| !c.promoted) {
        return Err(TaError::AlreadyInitialized);
    }
    let slot_id = ceremony.slot_u8();
    store.save_ceremony(storage, ceremony)?;
    store.commit_snapshot(storage, Some(staged_vault), None, None, None)?;
    Ok(AdminResponseV25::CeremonyInitialized { slot_id })
}

pub(crate) type PrunedProvisionedKeys =
    ([u8; 40], Option<[u8; 40]>, Zeroizing<alloc::vec::Vec<u8>>);

pub(crate) fn provision_pruned_xmss_vrf<S: SecureStorage>(
    storage: &mut S,
    sdir: &SDirV5,
    slot_id: u8,
    role: Erc8517Role,
    log_lifetime: u8,
    xmss_seed: &[u8; 32],
    vrf_seed: Option<&[u8; 32]>,
) -> Result<PrunedProvisionedKeys, TaError> {
    let (pk, cache) = lean_xmss_v25::generate_from_seed_log_lifetime(xmss_seed, log_lifetime)
        .ok_or(TaError::CapacityExceeded)?;
    let cache = Zeroizing::new(cache);
    let pk_bytes = pk.to_bytes();
    if sdir.has_xmss_pk(&pk_bytes) {
        return Err(TaError::PolicyViolation);
    }
    let vrf_root = match (role, vrf_seed) {
        (Erc8517Role::Validator, Some(vs)) => {
            let (root, vcache) = vrf_pruned_root_and_l10_cache(vs, log_lifetime)
                .ok_or(TaError::CapacityExceeded)?;
            if root == [0u8; 40] {
                return Err(TaError::CryptoError);
            }
            write_vrfcache(storage, slot_id, &vcache)?;
            Some(root)
        }
        (Erc8517Role::Builder, None) => None,
        _ => return Err(TaError::PolicyViolation),
    };
    Ok((pk_bytes, vrf_root, cache))
}

pub(crate) struct NewSlotSpecV5 {
    pub slot_id: u8,
    pub role: Erc8517Role,
    pub mode: V5Mode,
    pub log_lifetime: u8,
    pub erc8517_account: Option<u32>,
    pub bls_sk: Option<Zeroizing<[u8; 32]>>,
    pub bls_pk: Option<Bytes48>,
    pub xmss_seed: Zeroizing<[u8; 32]>,
    pub xmss_pk: [u8; 40],
    pub vrf_seed: Option<Zeroizing<[u8; 32]>>,
    pub vrf_root: Option<[u8; 40]>,
    pub registered: bool,
    pub cold_slot: V5ColdSlot,
}

pub(crate) fn check_new_slot_available(
    sdir: &SDirV5,
    vault: &VaultV5,
    slot_id: u8,
    role: Erc8517Role,
    erc8517_account: Option<u32>,
) -> Result<(), TaError> {
    if sdir.entry(slot_id).is_some() || vault.slot(slot_id).is_some() {
        return Err(TaError::AlreadyInitialized);
    }
    if sdir.entries.len() >= V5_MAX_VALIDATORS_WIRE {
        return Err(TaError::CapacityExceeded);
    }
    if erc8517_account.is_some_and(|a| sdir.has_erc8517_collision(vault.chain_id, role, a)) {
        return Err(TaError::PolicyViolation);
    }
    Ok(())
}

/// Assembles `SDirV5` / `VaultV5` / `SwmTableV5` / `ColdV5` entries for a newly provisioned
/// validator or builder slot and commits atomically via `Anchor_v5`.
pub(crate) fn insert_slot_and_commit<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    mut staged_vault: VaultV5,
    spec: NewSlotSpecV5,
) -> Result<ValidatorPubkeyInfoV25, TaError> {
    let (sdir, swm, cold) = store.dir_swm_cold()?;
    let mut next_sdir = sdir.clone();
    next_sdir.directory_gen = next_sdir.directory_gen.checked_add(1).ok_or(TaError::StorageError)?;
    next_sdir.entries.push(V5SdirEntry {
        slot_id: spec.slot_id, role: spec.role, mode: spec.mode, bls_pk: spec.bls_pk,
        xmss_pk: Some(spec.xmss_pk), vrf_root: spec.vrf_root, xmss_finalized: true,
        registered: spec.registered, tombstoned: false,
        erc8517_chain_id: spec.erc8517_account.map(|_| staged_vault.chain_id),
        erc8517_account: spec.erc8517_account, log_lifetime: spec.log_lifetime,
    });
    staged_vault.slots.push(V5VaultSlot {
        slot_id: spec.slot_id, bls_sk: spec.bls_sk.as_deref().copied(), bls_pk: spec.bls_pk,
        xmss_seed: Some(*spec.xmss_seed), xmss_pk: Some(spec.xmss_pk),
        vrf_seed: spec.vrf_seed.as_deref().copied(), vrf_root: spec.vrf_root,
        log_lifetime: spec.log_lifetime, role: spec.role, erc8517_account: spec.erc8517_account,
    });
    let mut next_swm = swm.clone();
    let tz_mode = mode_to_tz_v5(spec.mode);
    next_swm
        .set_slot(spec.slot_id, tz_mode, initial_state_for_mode(tz_mode))
        .ok_or(TaError::StorageError)?;
    let mut next_cold = cold.clone();
    next_cold.slots.push(spec.cold_slot);

    store.commit_snapshot(storage, Some(staged_vault), Some(next_sdir), Some(next_swm), Some(next_cold))?;
    Ok(ValidatorPubkeyInfoV25 {
        slot_id: ValidatorSlotId(u16::from(spec.slot_id)),
        bls_pk: spec.bls_pk,
        xmss_pk: Some(LeanXmssV25PublicKey::from_bytes(spec.xmss_pk)),
        vrf_root: spec.vrf_root,
        xmss_root_finalized: true,
    })
}

fn execute_generate_validator_v5<S: SecureStorage, E: EntropySource>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    entropy: &mut E,
    staged_vault: VaultV5,
    req: &GenerateValidatorRequestV25,
) -> Result<AdminResponseV25, TaError> {
    req.validate_shape()?;
    let (sdir, _, _) = store.dir_swm_cold()?;
    check_new_slot_available(sdir, &staged_vault, req.slot_id, req.role, req.erc8517_account)?;

    let (seed, vrf_seed) = if let Some(acct) = req.erc8517_account {
        erc8517::derive_erc8517_seeds(
            &staged_vault.master_seed,
            staged_vault.chain_id,
            req.role,
            acct,
        )
        .ok_or(TaError::PolicyViolation)?
    } else {
        let mut raw = Zeroizing::new([0u8; 32]);
        entropy
            .fill_random(raw.as_mut_slice())
            .map_err(|_| TaError::CryptoError)?;
        let vrf = if req.role == Erc8517Role::Validator {
            let mut vraw = Zeroizing::new([0u8; 32]);
            entropy
                .fill_random(vraw.as_mut_slice())
                .map_err(|_| TaError::CryptoError)?;
            Some(vraw)
        } else {
            None
        };
        (raw, vrf)
    };

    if req.is_streaming_ceremony() {
        let ceremony = V25ProductionCeremony::new(
            req.slot_id,
            req.mode,
            req.role,
            req.erc8517_account,
            *seed,
            vrf_seed.as_deref().copied(),
        );
        return begin_streaming_ceremony(store, storage, staged_vault, ceremony);
    }

    let (pk_bytes, vrf_root, cache) = provision_pruned_xmss_vrf(
        storage,
        sdir,
        req.slot_id,
        req.role,
        req.log_lifetime,
        &seed,
        vrf_seed.as_deref(),
    )?;
    let (bls_sk, bls_pk) = generate_bls_for_role(entropy, req.role)?;
    write_pcache(storage, req.slot_id, cache.as_slice())?;

    let info = insert_slot_and_commit(
        store,
        storage,
        staged_vault,
        NewSlotSpecV5 {
            slot_id: req.slot_id, role: req.role, mode: req.mode, log_lifetime: req.log_lifetime,
            erc8517_account: req.erc8517_account, bls_sk: bls_sk.map(Zeroizing::new), bls_pk,
            xmss_seed: seed, xmss_pk: pk_bytes, vrf_seed, vrf_root,
            registered: false, cold_slot: V5ColdSlot::new(req.slot_id),
        },
    )?;
    Ok(AdminResponseV25::ValidatorGenerated(info))
}

/// Power-loss idempotent promotion of a finalized `b = 32` ceremony with full A/B seed wipe.
fn execute_promote_ceremony_v5<S: SecureStorage, E: EntropySource>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    entropy: &mut E,
    staged_vault: VaultV5,
    req: PromoteProductionCeremonyV25,
) -> Result<AdminResponseV25, TaError> {
    let ceremony = store.ceremony.as_ref().ok_or(TaError::NotInitialized)?.clone();
    if ceremony.slot_u8() != req.slot_id || ceremony.final_root.is_none() {
        return Err(TaError::PolicyViolation);
    }
    let sdir = store.sdir.as_ref().ok_or(TaError::NotInitialized)?;

    if let Some(existing) = sdir.entry(req.slot_id) {
        let existing_pk = existing.xmss_pk.ok_or(TaError::AlreadyInitialized)?;
        let existing_bls_pk = existing.bls_pk;
        let existing_vrf_root = existing.vrf_root;
        let expected_pk = if ceremony.promoted {
            existing_pk
        } else {
            ceremony
                .public_key()
                .ok_or(TaError::PolicyViolation)?
                .try_to_array()
                .map_err(|_| TaError::CryptoError)?
        };
        if !bool::from(existing_pk.ct_eq(&expected_pk)) {
            return Err(TaError::AlreadyInitialized);
        }
        let mut wiped = ceremony;
        wiped.wipe_secrets_after_promotion();
        store.wipe_ceremony_both_sides(storage, wiped)?;
        store.commit_snapshot(storage, Some(staged_vault), None, None, None)?;
        return Ok(AdminResponseV25::ValidatorGenerated(ValidatorPubkeyInfoV25 {
            slot_id: ValidatorSlotId(u16::from(req.slot_id)),
            bls_pk: existing_bls_pk,
            xmss_pk: Some(LeanXmssV25PublicKey::from_bytes(existing_pk)),
            vrf_root: existing_vrf_root,
            xmss_root_finalized: true,
        }));
    }

    if ceremony.promoted {
        return Err(TaError::PolicyViolation);
    }
    let pk = ceremony.public_key().ok_or(TaError::PolicyViolation)?;
    let pk_bytes = pk.try_to_array().map_err(|_| TaError::CryptoError)?;
    if sdir.has_xmss_pk(&pk_bytes) {
        return Err(TaError::PolicyViolation);
    }
    let (vrf_seed, vrf_root) = match ceremony.role {
        Erc8517Role::Validator => {
            let v = ceremony.vrf.as_ref().ok_or(TaError::PolicyViolation)?;
            let vr = v.final_root.ok_or(TaError::PolicyViolation)?;
            if vr == [0u8; 40] || bool::from(v.vrf_seed.ct_eq(&[0u8; 32])) {
                return Err(TaError::PolicyViolation);
            }
            (Some(v.vrf_seed), Some(vr))
        }
        Erc8517Role::Builder => (None, None),
    };
    let (bls_sk, bls_pk) = if ceremony.handover_locked {
        match ceremony.imported_bls_sk {
            Some(raw) => {
                let sk = BlsSecretKey::from_bytes(&raw).map_err(|_| TaError::CryptoError)?;
                let bpk = sk.public_key().map_err(|_| TaError::CryptoError)?;
                if staged_vault.slot_by_bls(&bpk).is_some() {
                    return Err(TaError::PolicyViolation);
                }
                (Some(raw), Some(bpk))
            }
            None => (None, None),
        }
    } else {
        generate_bls_for_role(entropy, ceremony.role)?
    };

    let cold_slot = if ceremony.handover_locked {
        V5ColdSlot::new_handover_locked(req.slot_id, ceremony.expected_source_device_pk)
    } else {
        V5ColdSlot::new(req.slot_id)
    };
    let info = insert_slot_and_commit(
        store,
        storage,
        staged_vault,
        NewSlotSpecV5 {
            slot_id: req.slot_id, role: ceremony.role, mode: ceremony.mode, log_lifetime: 32,
            erc8517_account: ceremony.erc8517_account, bls_sk: bls_sk.map(Zeroizing::new), bls_pk,
            xmss_seed: Zeroizing::new(ceremony.seed), xmss_pk: pk_bytes,
            vrf_seed: vrf_seed.map(Zeroizing::new), vrf_root,
            registered: ceremony.handover_locked, cold_slot,
        },
    )?;

    let mut wiped = ceremony;
    wiped.wipe_secrets_after_promotion();
    store.wipe_ceremony_both_sides(storage, wiped)?;
    Ok(AdminResponseV25::ValidatorGenerated(info))
}
