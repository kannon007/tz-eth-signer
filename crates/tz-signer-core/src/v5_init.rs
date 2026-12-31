//! Clean-slate `CMD_INIT_V25` (`BootSeal` S1..S5) bootstrap & same-`init_id` resumption.

use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use tz_signer_wire::admin_auth_v25::{InitRequestV25, InitResponseV25, InitStageV25};
use tz_signer_wire::TaError;
use tz_v5::boot_classify::{DiskClassification, P3ResumeStep, P4ResumeStep};
use tz_v5::boot_seal::{
    AnchorV5, BootSeal, ManifestV5, SnapshotHashes, ACTIVE_SIDE_BOOT_SEAL_BIT,
};
use tz_v5::swm_table::SwmTableV5;
use zeroize::Zeroizing;

use crate::crypto::admin_auth::validate_ed25519_pk;
use crate::crypto::admin_auth_v25::{
    compute_admin_set_hash_v25, compute_init_id_v5_for_request, verify_init_v25_self_signatures,
};
use crate::ledger::storage::{
    EntropySource, SecureStorage, V5_OBJ_ANCHOR, V5_OBJ_BOOT_SEAL_A, V5_OBJ_BOOT_SEAL_B,
    V5_OBJ_COLD_A, V5_OBJ_MANIFEST_A, V5_OBJ_SDIR_A, V5_OBJ_SWM_A, V5_OBJ_VAULT_A,
};
use crate::v5_store::{classification_to_wire, write_and_verify_raw, V5CleanSlateStore};
use crate::v5_types::{sha256_bytes, ColdV5, SDirV5, VaultV5, V5_DATA_VERSION};
use crate::vault::{validate_epoch_lease, validate_policy_config};

fn stage_order(stage: InitStageV25) -> u8 {
    match stage {
        InitStageV25::S1Preparing => 1,
        InitStageV25::S2Vault => 2,
        InitStageV25::S3Directory => 3,
        InitStageV25::S4SwmAndCold => 4,
        InitStageV25::S5SealAndAnchor | InitStageV25::FullBootstrap => 5,
    }
}

fn update_classification(store: &mut V5CleanSlateStore, next: DiskClassification) {
    let (bs, fault) = classification_to_wire(next);
    store.classification = next;
    store.boot_state = bs;
    store.storage_fault = fault;
    store.init_id = next.init_id();
}

/// Executes or resumes clean-slate `CMD_INIT_V25` (`S1..S5`) directly on an empty (`B0`)
/// or matching-`init_id` (`P1..P4`) V5 disk without any V4 `CMD_INIT` dependency.
pub fn execute_init_v25<S: SecureStorage, E: EntropySource>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    entropy: &mut E,
    req: &InitRequestV25,
) -> Result<InitResponseV25, TaError> {
    if store.classification.is_hard_stop() {
        return Err(TaError::StorageError);
    }
    if store.classification.is_operational() {
        return Err(TaError::AlreadyInitialized);
    }
    req.validate_shape()?;
    validate_policy_config(&req.policy)?;
    validate_epoch_lease(&req.epoch_lease, req.slots_per_epoch)?;
    if req.slots_per_epoch != req.policy.preset.slots_per_epoch() {
        return Err(TaError::PolicyViolation);
    }

    let init_id =
        compute_init_id_v5_for_request(req).map_err(|_| TaError::PolicyViolation)?;
    if let Some(expected) = req.expected_init_id {
        if expected != init_id {
            return Err(TaError::PolicyViolation);
        }
    }
    let initial_xmss_leaves =
        verify_init_v25_self_signatures(req, &init_id).map_err(|_| TaError::UnauthorizedAdmin)?;

    if !store.classification.can_begin_fresh_init() && !store.classification.can_resume_init(init_id)
    {
        return Err(TaError::PolicyViolation);
    }

    let target = stage_order(req.stage);
    let mut completed = InitStageV25::S1Preparing;

    // S1: BootSeal Preparing (A)
    if matches!(store.classification, DiskClassification::B0) {
        let seal_a = BootSeal::preparing(init_id).map_err(|_| TaError::StorageError)?;
        let raw = seal_a.encode().map_err(|_| TaError::StorageError)?;
        write_and_verify_raw(storage, V5_OBJ_BOOT_SEAL_A, &raw)?;
        update_classification(store, DiskClassification::P1 { init_id });
        completed = InitStageV25::S1Preparing;
    }

    // S2: Vault_v5 (gen = 1)
    if target >= 2 && matches!(store.classification, DiskClassification::P1 { .. }) {
        let mut master_seed = Zeroizing::new([0u8; 32]);
        let mut device_attest_sk = Zeroizing::new([0u8; 32]);
        let mut import_x25519_sk = Zeroizing::new([0u8; 32]);
        entropy
            .fill_random(master_seed.as_mut_slice())
            .map_err(|_| TaError::CryptoError)?;
        entropy
            .fill_random(device_attest_sk.as_mut_slice())
            .map_err(|_| TaError::CryptoError)?;
        entropy
            .fill_random(import_x25519_sk.as_mut_slice())
            .map_err(|_| TaError::CryptoError)?;
        if bool::from(device_attest_sk.ct_eq(&[0u8; 32]))
            || bool::from(import_x25519_sk.ct_eq(&[0u8; 32]))
        {
            return Err(TaError::CryptoError);
        }
        let vault = VaultV5 {
            version: V5_DATA_VERSION,
            gen: 1,
            init_id,
            genesis_validators_root: req.genesis_validators_root,
            genesis_fork_version: req.genesis_fork_version,
            chain_id: req.chain_id,
            network_class: req.network_class,
            slots_per_epoch: req.slots_per_epoch,
            default_mode: req.mode,
            admin_policy: req.admin_policy.clone(),
            admin_nonce: 0,
            admin_xmss_last_leaves: initial_xmss_leaves,
            retired_admin_xmss_watermarks: Vec::new(),
            policy_config: req.policy.clone(),
            epoch_lease: req.epoch_lease,
            master_seed: *master_seed,
            device_attest_sk: *device_attest_sk,
            import_x25519_sk: *import_x25519_sk,
            import_pq_psk: req.pq_psk,
            slots: Vec::new(),
        };
        validate_ed25519_pk(&vault.device_attest_pk()).map_err(|_| TaError::CryptoError)?;
        let raw = vault.encode()?;
        write_and_verify_raw(storage, V5_OBJ_VAULT_A, &raw)?;
        store.vault_hash = Some(sha256_bytes(&raw));
        store.vault = Some(vault);
        update_classification(store, DiskClassification::P2 { init_id });
        completed = InitStageV25::S2Vault;
    }

    // S3: SDir_v5 (gen = 1, directory_gen = 1)
    if target >= 3 && matches!(store.classification, DiskClassification::P2 { .. }) {
        let sdir = SDirV5::new_empty(init_id, req.genesis_validators_root, req.chain_id);
        let raw = sdir.encode()?;
        write_and_verify_raw(storage, V5_OBJ_SDIR_A, &raw)?;
        store.sdir_hash = Some(sha256_bytes(&raw));
        store.sdir = Some(sdir);
        update_classification(
            store,
            DiskClassification::P3 { init_id, step: P3ResumeStep::WriteSwmAndCold },
        );
        completed = InitStageV25::S3Directory;
    }

    // S4: SWM_v5 (4,105 B) + authenticated empty Cold_v5 (gen = 1)
    if target >= 4 {
        if matches!(
            store.classification,
            DiskClassification::P3 { step: P3ResumeStep::WriteSwmAndCold, .. }
        ) {
            let swm = SwmTableV5::new_empty(1, init_id, 1).ok_or(TaError::StorageError)?;
            let raw = swm.encode().ok_or(TaError::StorageError)?;
            write_and_verify_raw(storage, V5_OBJ_SWM_A, &raw)?;
            store.swm_hash = Some(sha256_bytes(&raw));
            store.swm = Some(swm);
            update_classification(
                store,
                DiskClassification::P3 { init_id, step: P3ResumeStep::WriteEmptyColdOnly },
            );
        }
        if matches!(
            store.classification,
            DiskClassification::P3 { step: P3ResumeStep::WriteEmptyColdOnly, .. }
        ) {
            let cold = ColdV5::new_empty(init_id);
            let raw = cold.encode()?;
            write_and_verify_raw(storage, V5_OBJ_COLD_A, &raw)?;
            store.cold_hash = Some(sha256_bytes(&raw));
            store.cold = Some(cold);
            update_classification(
                store,
                DiskClassification::P4 { init_id, step: P4ResumeStep::WriteBootSealB },
            );
            completed = InitStageV25::S4SwmAndCold;
        }
    }

    // S5: BootSeal Sealed (B) -> Manifest_v5 (gen = 1) -> Anchor_v5 (gen = 1)
    if target >= 5 {
        if matches!(
            store.classification,
            DiskClassification::P4 { step: P4ResumeStep::WriteBootSealB, .. }
        ) {
            let seal_b = BootSeal::sealed(init_id).map_err(|_| TaError::StorageError)?;
            let raw = seal_b.encode().map_err(|_| TaError::StorageError)?;
            write_and_verify_raw(storage, V5_OBJ_BOOT_SEAL_B, &raw)?;
            store.boot_seal_b_hash = Some(sha256_bytes(&raw));
            update_classification(
                store,
                DiskClassification::P4 { init_id, step: P4ResumeStep::WriteManifest },
            );
        }
        if matches!(
            store.classification,
            DiskClassification::P4 { step: P4ResumeStep::WriteManifest, .. }
        ) {
            let hashes = SnapshotHashes {
                vault_hash: store.vault_hash.ok_or(TaError::StorageError)?,
                sdir_hash: store.sdir_hash.ok_or(TaError::StorageError)?,
                swm_hash: store.swm_hash.ok_or(TaError::StorageError)?,
                cold_hash: store.cold_hash.ok_or(TaError::StorageError)?,
                boot_seal_b_hash: store.boot_seal_b_hash.ok_or(TaError::StorageError)?,
            };
            let manifest = ManifestV5 {
                gen: 1,
                init_id,
                active_sides_mask: ACTIVE_SIDE_BOOT_SEAL_BIT,
                hashes,
            };
            let raw = manifest.encode().map_err(|_| TaError::StorageError)?;
            write_and_verify_raw(storage, V5_OBJ_MANIFEST_A, &raw)?;
            store.manifest = Some(manifest);
            store.manifest_side_is_b = false;
            update_classification(
                store,
                DiskClassification::P4 { init_id, step: P4ResumeStep::CommitAnchor },
            );
        }
        if matches!(
            store.classification,
            DiskClassification::P4 { step: P4ResumeStep::CommitAnchor, .. }
        ) {
            let manifest = store.manifest.ok_or(TaError::StorageError)?;
            let m_hash = manifest.hash().map_err(|_| TaError::StorageError)?;
            let anchor = AnchorV5::active(1, m_hash).map_err(|_| TaError::StorageError)?;
            let raw = anchor.encode().map_err(|_| TaError::StorageError)?;
            write_and_verify_raw(storage, V5_OBJ_ANCHOR, &raw)?;
            store.anchor = Some(anchor);
            update_classification(store, DiskClassification::P5 { init_id, gen: 1 });
            completed = InitStageV25::S5SealAndAnchor;
        }
    }

    let admin_set_hash = compute_admin_set_hash_v25(&req.admin_policy);
    let device_attest_pk = store.vault.as_ref().map(VaultV5::device_attest_pk);
    Ok(InitResponseV25 {
        init_id,
        completed_stage: completed,
        boot_state: store.boot_state,
        admin_set_hash,
        device_attest_pk,
    })
}
