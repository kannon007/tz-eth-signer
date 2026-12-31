//! M-of-N Ed25519 Admin Ceremony Dispatch (`CMD_ADMIN`) for Production BLS V4.1.

use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use tz_signer_wire::{
    AdminAction, AdminCommandEnvelope, AdminResponse, Bytes32, ForkInfo, KeyImportSecret, TaError,
    ValidatorSlotId, VoluntaryExit, BACKUP_DOMAIN_PREFIX, IMPORT_KEY_DOMAIN_PREFIX,
    MAX_IMPORT_BUNDLES, MAX_VALIDATOR_SLOTS, SCHEME_BLS,
};
use zeroize::Zeroizing;

use crate::admin_keys::{stage_generate_key, stage_import_key};
use crate::crypto::admin_auth::{encrypt_pq_envelope, validate_admin_policy, verify_admin_signatures};
use crate::fork::pq_consensus::IntraBootBurstGuard;
use crate::fork::ssz_root::{
    compute_domain, compute_fork_version, compute_signing_root, hash_tree_root_voluntary_exit,
    DOMAIN_VOLUNTARY_EXIT,
};
use crate::ledger::bls_eip3076::{export_interchange_from_records, validate_and_merge_interchange};
use crate::ledger::storage::{EntropySource, SecureStorage, StorageSlot};
use crate::ledger::swm_codec::{HotLedger, SlotLedgerRecord};
use crate::vault::{
    validate_epoch_lease, validate_policy_config, validate_scheme_id, ValidatorSecretSlot,
    VaultState,
};

pub(crate) fn commit_staged<S: SecureStorage>(
    vault: &VaultState,
    ledger: &HotLedger,
    storage: &mut S,
    dirty_sdir: bool,
    dirty_swm: bool,
) -> Result<(), TaError> {
    if dirty_sdir {
        storage
            .commit_slot(StorageSlot::SlashingDir, &vault.encode_sdir()?)
            .map_err(|_| TaError::StorageError)?;
    }
    if dirty_swm {
        storage
            .commit_slot(StorageSlot::SlashingWatermarks, &ledger.encode())
            .map_err(|_| TaError::StorageError)?;
    }
    storage
        .commit_slot(StorageSlot::Vault, vault.encode_vault()?.as_slice())
        .map_err(|_| TaError::StorageError)
}

pub fn execute_admin<S: SecureStorage, E: EntropySource>(
    vault: &mut VaultState,
    ledger: &mut HotLedger,
    burst: &mut IntraBootBurstGuard,
    storage: &mut S,
    entropy: &mut E,
    env: &AdminCommandEnvelope,
) -> Result<AdminResponse, TaError> {
    let (next_nonce, updated_xmss_leaves) = verify_admin_signatures(
        &vault.admin_policy,
        &vault.genesis_validators_root,
        vault.chain_id,
        vault.network_class,
        vault.admin_nonce,
        &vault.admin_xmss_last_leaves,
        env.nonce,
        &env.raw_action,
        &env.signatures,
    )
    .map_err(|e| match e {
        crate::crypto::CryptoError::InvalidAdminNonce
        | crate::crypto::CryptoError::NonceOverflow => TaError::InvalidAdminNonce,
        _ => TaError::UnauthorizedAdmin,
    })?;

    let (action, rest) =
        postcard::take_from_bytes::<AdminAction>(&env.raw_action).map_err(|_| TaError::InvalidFrame)?;
    if !rest.is_empty() {
        return Err(TaError::InvalidFrame);
    }

    let mut staged_vault = vault.clone();
    staged_vault.admin_nonce = next_nonce;
    staged_vault.admin_xmss_last_leaves = updated_xmss_leaves;
    let mut staged_ledger = ledger.clone();
    let (mut dirty_sdir, mut dirty_swm) = (false, false);

    let response = match action {
        AdminAction::GenerateKey {
            scheme_id,
            with_vrf,
            inline_finalize_top: _,
        } => {
            if scheme_id != SCHEME_BLS || with_vrf {
                return Err(TaError::InvalidScheme);
            }
            validate_scheme_id(scheme_id)?;
            let info = stage_generate_key(&mut staged_vault, &mut staged_ledger, entropy)?;
            dirty_sdir = true;
            dirty_swm = true;
            AdminResponse::KeyGenerated(info)
        }
        AdminAction::ImportEncryptedKeys { bundles } => {
            if bundles.is_empty() || bundles.len() > MAX_IMPORT_BUNDLES {
                return Err(TaError::InvalidFrame);
            }
            let mut seen_ephemeral: BTreeSet<Bytes32> = BTreeSet::new();
            let mut imported = Vec::with_capacity(bundles.len());
            for b in &bundles {
                if !seen_ephemeral.insert(b.ephemeral_x25519_pk) {
                    return Err(TaError::CryptoError);
                }
                if b.scheme_id != SCHEME_BLS {
                    return Err(TaError::InvalidScheme);
                }
                validate_scheme_id(b.scheme_id)?;
                let pt = staged_vault
                    .import_x25519_sk
                    .decrypt_pq_envelope(
                        IMPORT_KEY_DOMAIN_PREFIX,
                        &staged_vault.pq_psk,
                        &b.ephemeral_x25519_pk,
                        &b.ciphertext,
                        &staged_vault.genesis_validators_root,
                        staged_vault.chain_id,
                        staged_vault.network_class,
                        next_nonce,
                    )
                    .map_err(|_| TaError::CryptoError)?;
                let (secret, rem) = postcard::take_from_bytes::<KeyImportSecret>(pt.as_slice())
                    .map_err(|_| TaError::InvalidFrame)?;
                if !rem.is_empty() {
                    return Err(TaError::InvalidFrame);
                }
                let info = stage_import_key(&mut staged_vault, &mut staged_ledger, &secret)?;
                imported.push(info);
            }
            dirty_sdir = true;
            dirty_swm = true;
            AdminResponse::KeysImported(imported)
        }
        AdminAction::DisableKey { slot_id } => {
            staged_ledger
                .records
                .get_mut(usize::from(slot_id.0))
                .ok_or(TaError::UnknownValidator)?
                .tombstone = true;
            dirty_swm = true;
            AdminResponse::KeyDisabled { slot_id }
        }
        AdminAction::ExportEncryptedBackup { recipient_x25519_pk } => {
            let payload: Vec<(u16, KeyImportSecret)> = staged_vault
                .slots
                .iter()
                .map(|s| {
                    (
                        s.scheme_id,
                        KeyImportSecret {
                            bls_sk: s.bls_sk.as_ref().map(|k| *k.as_secret_bytes()),
                            xmss_seed: s.xmss_seed.as_ref().map(|k| **k),
                            xmss_pk: s.xmss_pk,
                            vrf_seed: s.vrf_seed.as_ref().map(|k| **k),
                            vrf_root: s.vrf_roots[0].map(|(_, r)| r),
                            vrf_chunk_idx: s.vrf_roots[0].map_or(0, |(c, _)| c),
                        },
                    )
                })
                .collect();
            let raw_pt =
                Zeroizing::new(postcard::to_allocvec(&payload).map_err(|_| TaError::CryptoError)?);
            let mut eph_sk = Zeroizing::new([0u8; 32]);
            entropy
                .fill_random(eph_sk.as_mut_slice())
                .map_err(|_| TaError::CryptoError)?;
            let (ephemeral_x25519_pk, ciphertext) = encrypt_pq_envelope(
                BACKUP_DOMAIN_PREFIX,
                &eph_sk,
                &recipient_x25519_pk,
                &staged_vault.pq_psk,
                raw_pt.as_slice(),
                &staged_vault.genesis_validators_root,
                staged_vault.chain_id,
                staged_vault.network_class,
                next_nonce,
            )
            .map_err(|_| TaError::CryptoError)?;
            AdminResponse::BackupExported {
                ephemeral_x25519_pk,
                ciphertext,
            }
        }
        AdminAction::UpdateEpochLease { lease } => {
            validate_epoch_lease(&lease, staged_vault.policy.preset.slots_per_epoch())?;
            staged_vault.epoch_lease = lease;
            commit_staged(&staged_vault, &staged_ledger, storage, false, false)?;
            *vault = staged_vault;
            burst.clear_all();
            return Ok(AdminResponse::LeaseUpdated(lease));
        }
        AdminAction::SkipAheadRecover {
            slot_id,
            new_lease,
            reset_dpa_strikes,
        } => {
            let spe = staged_vault.policy.preset.slots_per_epoch();
            validate_epoch_lease(&new_lease, spe)?;
            let rec = staged_ledger
                .records
                .get_mut(usize::from(slot_id.0))
                .ok_or(TaError::UnknownValidator)?;
            if rec.tombstone {
                return Err(TaError::ValidatorDisabled);
            }
            if rec.active_bls && new_lease.min_epoch > 0 {
                let min_blk_floor = new_lease.min_epoch.saturating_mul(spe).saturating_sub(1);
                let min_tgt_floor = new_lease.min_epoch.saturating_sub(1);
                let min_src_floor = new_lease.min_epoch.saturating_sub(2);
                rec.bls
                    .merge_monotonic(Some(min_blk_floor), Some(min_src_floor), Some(min_tgt_floor));
            }
            rec.pq_recovery_locked = false;
            if reset_dpa_strikes {
                rec.reset_dpa_strikes();
            }
            staged_vault.epoch_lease = new_lease;
            commit_staged(&staged_vault, &staged_ledger, storage, false, true)?;
            *vault = staged_vault;
            *ledger = staged_ledger;
            burst.reset_slot(slot_id);
            return Ok(AdminResponse::SkipAheadApplied { slot_id, new_lease });
        }
        AdminAction::RotateAdminSet { new_policy } => {
            validate_admin_policy(&new_policy).map_err(|_| TaError::PolicyViolation)?;
            let count = new_policy.signers.len();
            staged_vault.admin_policy = new_policy;
            staged_vault.admin_xmss_last_leaves = vec![None; count];
            AdminResponse::AdminSetRotated {
                admin_set_hash: staged_vault.admin_set_hash(),
            }
        }
        AdminAction::UpdatePolicy { policy } => {
            validate_policy_config(&policy)?;
            validate_epoch_lease(&staged_vault.epoch_lease, policy.preset.slots_per_epoch())?;
            staged_vault.policy = policy;
            AdminResponse::PolicyUpdated
        }
        AdminAction::SignPreSignedExit {
            slot_id,
            fork_info,
            voluntary_exit,
        } => {
            return exec_sign_presigned_exit(
                vault,
                storage,
                staged_vault,
                staged_ledger,
                slot_id,
                &fork_info,
                &voluntary_exit,
            );
        }
        AdminAction::ImportSlashingInterchange { interchange } => {
            let (res, merged) = validate_and_merge_interchange(
                &staged_vault.genesis_validators_root,
                staged_vault.slots.len(),
                |pk| {
                    staged_vault
                        .bls_index
                        .get(pk)
                        .and_then(|id| staged_ledger.records.get(usize::from(id.0)))
                        .map(|r| r.bls)
                },
                &interchange,
            )
            .map_err(|e| match e {
                crate::ledger::SlashingError::CapacityExceeded => TaError::CapacityExceeded,
                _ => TaError::PolicyViolation,
            })?;
            if res.contains_slashable_data {
                return Err(TaError::PolicyViolation);
            }
            for (pk, bls_rec) in merged {
                if let Some(&slot_id) = staged_vault.bls_index.get(&pk) {
                    staged_ledger.records[usize::from(slot_id.0)].bls = bls_rec;
                } else {
                    if staged_vault.slots.len() >= MAX_VALIDATOR_SLOTS {
                        return Err(TaError::CapacityExceeded);
                    }
                    let slot_id = ValidatorSlotId(staged_vault.slots.len() as u16);
                    staged_vault.slots.push(ValidatorSecretSlot {
                        slot_id,
                        scheme_id: SCHEME_BLS,
                        bls_sk: None,
                        bls_pk: Some(pk),
                        xmss_seed: None,
                        xmss_public_param: None,
                        xmss_pk: None,
                        vrf_seed: None,
                        vrf_roots: [None, None],
                    });
                    staged_vault.bls_index.insert(pk, slot_id);
                    let mut rec = SlotLedgerRecord::new(&staged_vault.region_bounds, true);
                    rec.bls = bls_rec;
                    rec.tombstone = true;
                    staged_ledger.records.push(rec);
                    dirty_sdir = true;
                }
            }
            dirty_swm = true;
            AdminResponse::InterchangeImported {
                contains_slashable_data: res.contains_slashable_data,
            }
        }
        AdminAction::ExportSlashingInterchange => {
            let pairs: Vec<_> = staged_vault
                .slots
                .iter()
                .zip(staged_ledger.records.iter())
                .filter_map(|(s, r)| s.bls_pk.map(|pk| (pk, r.bls)))
                .collect();
            AdminResponse::InterchangeExported(export_interchange_from_records(
                staged_vault.genesis_validators_root,
                &pairs,
            ))
        }
        AdminAction::ResetDpaLockout { slot_id } => {
            staged_ledger
                .records
                .get_mut(usize::from(slot_id.0))
                .ok_or(TaError::UnknownValidator)?
                .reset_dpa_strikes();
            dirty_swm = true;
            AdminResponse::DpaLockoutReset { slot_id }
        }
    };

    commit_staged(&staged_vault, &staged_ledger, storage, dirty_sdir, dirty_swm)?;
    *vault = staged_vault;
    if dirty_swm {
        *ledger = staged_ledger;
    }
    Ok(response)
}

fn exec_sign_presigned_exit<S: SecureStorage>(
    vault: &mut VaultState,
    storage: &mut S,
    staged_vault: VaultState,
    staged_ledger: HotLedger,
    slot_id: ValidatorSlotId,
    fork_info: &ForkInfo,
    voluntary_exit: &VoluntaryExit,
) -> Result<AdminResponse, TaError> {
    if !bool::from(
        fork_info
            .genesis_validators_root
            .ct_eq(&staged_vault.genesis_validators_root),
    ) {
        return Err(TaError::PolicyViolation);
    }
    let idx = usize::from(slot_id.0);
    let _slot = staged_vault.slot(slot_id).ok_or(TaError::UnknownValidator)?;
    let rec = staged_ledger.records.get(idx).ok_or(TaError::UnknownValidator)?;
    if rec.tombstone {
        return Err(TaError::ValidatorDisabled);
    }

    let ctx = staged_vault.signing_context();
    let fv = ctx
        .capella_fork_version
        .unwrap_or_else(|| compute_fork_version(&fork_info.fork, voluntary_exit.epoch));
    let domain = compute_domain(DOMAIN_VOLUNTARY_EXIT, fv, fork_info.genesis_validators_root);
    let signing_root = compute_signing_root(
        hash_tree_root_voluntary_exit(voluntary_exit).map_err(|_| TaError::InvalidFrame)?,
        domain,
    );

    commit_staged(&staged_vault, &staged_ledger, storage, false, false)?;
    *vault = staged_vault;

    let slot_ref = vault.slot(slot_id).ok_or(TaError::UnknownValidator)?;
    let bls_signature = match &slot_ref.bls_sk {
        Some(sk) => Some(sk.sign(&signing_root).map_err(|_| TaError::CryptoError)?.to_vec()),
        None => None,
    };
    Ok(AdminResponse::PreSignedExit {
        slot_id,
        signing_root,
        bls_signature,
    })
}
