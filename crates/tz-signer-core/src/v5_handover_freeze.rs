//! Whole-board multi-slot atomic freeze (`AdminActionV25::Eip8559FreezeBoard`,
//! `attest_schema_version = 3`), 2-phase RPMB persistence (`V5_OBJ_FREEZE_BUNDLE`),
//! and strictly read-only F3 idempotent re-export (`CMD_GET_FROZEN_BUNDLE_V25`).

use alloc::vec::Vec;
use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tz_signer_wire::pq_v25::{
    Erc8517Role, LeanXmssV25PublicKey, V5_ANCHOR_LEN, V5_MAX_VALIDATORS_WIRE,
};
use tz_signer_wire::pq_v25_ext::Eip8559IntervalV25;
use tz_signer_wire::pq_v25_handover::{
    Eip8559BoardFreezeRequestV25, Eip8559BoardFreezeResponseV25, Eip8559BoardFrozenSlotV25,
};
use tz_signer_wire::{Root, TaError};
use tz_v5::boot_classify::{DiskClassification, PostSealFault};
use tz_v5::boot_seal::{
    compute_revocation_anchor, AnchorV5, BootSeal, BootSealState, ManifestV5, ACTIVE_SIDE_VAULT_BIT,
};
use tz_v5::handover::{
    compute_target_bound_transfer_id, revocation_receipt, Closed, EIP8559_VERSION,
};
use tz_v5::handover_board::{
    compute_board_handover_attestation_digest, compute_board_slots_hash,
    compute_slot_handover_digest, BoardHandoverAttestationInput,
    HANDOVER_ATTEST_SCHEMA_VERSION_V3,
};
use zeroize::Zeroizing;

use crate::crypto::admin_auth::{validate_ed25519_pk, verify_ed25519_strict};
use crate::ledger::storage::{
    RawObjectState, SecureStorage, V5_OBJ_BOOT_SEAL_B, V5_OBJ_FREEZE_BUNDLE, V5_OBJ_MANIFEST_A,
    V5_OBJ_MANIFEST_B, V5_OBJ_VAULT_A, V5_OBJ_VAULT_B,
};
use crate::v5_store::{write_and_verify_raw, V5CleanSlateStore};
use crate::v5_types::{decode_tagged, encode_tagged, sha256_bytes, VaultV5, V5_DATA_VERSION};

pub const FREEZE_BUNDLE_V5_MAGIC: [u8; 4] = *b"TZFB";

/// Unsigned durable whole-board freeze snapshot stored in `V5_OBJ_FREEZE_BUNDLE` during Phase A
/// (prior to Phase B `AnchorV5(gen==0, REVOKED)` commit) and re-signed deterministically in F3.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FreezeBundleRecordV5 {
    pub version: u8,
    pub attest_schema_version: u8,
    pub genesis_validators_root: Root,
    pub source_init_id: [u8; 32],
    pub source_device_pk: [u8; 32],
    pub source_anchor_gen: u64,
    pub source_manifest_hash: [u8; 32],
    pub target_device_pk: [u8; 32],
    pub target_nonce: [u8; 32],
    pub transfer_id: [u8; 32],
    #[serde(with = "tz_signer_wire::codec::fixed_array")]
    pub revocation_receipt: [u8; V5_ANCHOR_LEN],
    pub board_slots_hash: [u8; 32],
    #[serde(deserialize_with = "tz_signer_wire::bounded::deserialize_vec::<_, _, V5_MAX_VALIDATORS_WIRE>")]
    pub slots: Vec<Eip8559BoardFrozenSlotV25>,
}

impl FreezeBundleRecordV5 {
    pub fn encode(&self) -> Result<Vec<u8>, TaError> {
        encode_tagged(FREEZE_BUNDLE_V5_MAGIC, self)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, TaError> {
        let rec: Self = decode_tagged(FREEZE_BUNDLE_V5_MAGIC, raw)?;
        if rec.version != V5_DATA_VERSION
            || rec.attest_schema_version != HANDOVER_ATTEST_SCHEMA_VERSION_V3
            || rec.genesis_validators_root == [0u8; 32]
            || rec.source_init_id == [0u8; 32]
            || rec.source_anchor_gen < 1
            || rec.source_manifest_hash == [0u8; 32]
            || rec.slots.is_empty()
            || rec.slots.len() > V5_MAX_VALIDATORS_WIRE
        {
            return Err(TaError::StorageError);
        }
        validate_ed25519_pk(&rec.source_device_pk).map_err(|_| TaError::StorageError)?;
        validate_ed25519_pk(&rec.target_device_pk).map_err(|_| TaError::StorageError)?;
        if bool::from(rec.source_device_pk.ct_eq(&rec.target_device_pk))
            || bool::from(rec.target_nonce.ct_eq(&[0u8; 32]))
        {
            return Err(TaError::StorageError);
        }
        let exp_tid = compute_target_bound_transfer_id(&rec.target_device_pk, &rec.target_nonce)
            .map_err(|_| TaError::StorageError)?;
        if !bool::from(rec.transfer_id.ct_eq(&exp_tid)) {
            return Err(TaError::StorageError);
        }
        let prev_anchor = AnchorV5::active(rec.source_anchor_gen, rec.source_manifest_hash)
            .map_err(|_| TaError::StorageError)?;
        let exp_receipt = compute_revocation_anchor(rec.source_init_id, &prev_anchor, rec.transfer_id)
            .and_then(|a| a.encode())
            .map_err(|_| TaError::StorageError)?;
        if !bool::from(rec.revocation_receipt.ct_eq(&exp_receipt)) {
            return Err(TaError::StorageError);
        }
        let mut digests = Vec::with_capacity(rec.slots.len());
        let mut prev_pk: Option<[u8; 40]> = None;
        for slot in &rec.slots {
            let pk_arr = slot.xmss_pk.try_to_array().map_err(|_| TaError::StorageError)?;
            if prev_pk.is_some_and(|prev| pk_arr <= prev) {
                return Err(TaError::StorageError);
            }
            prev_pk = Some(pk_arr);
            let mut closed = Closed::default();
            let pairs: Vec<(u32, u32)> = slot.closed_intervals.iter().map(|i| (i.first, i.last)).collect();
            closed.import(&pairs).ok_or(TaError::StorageError)?;
            let vote = match (slot.highest_source_epoch, slot.highest_target_epoch) {
                (None, None) => None,
                (Some(s), Some(t)) => Some((s, t)),
                _ => return Err(TaError::StorageError),
            };
            let calc = compute_slot_handover_digest(
                &rec.genesis_validators_root, &pk_arr, &closed, slot.highest_block_slot, vote,
            )
            .map_err(|_| TaError::StorageError)?;
            if !bool::from(calc.ct_eq(&slot.slot_digest)) {
                return Err(TaError::StorageError);
            }
            digests.push(calc);
        }
        let calc_board_hash = compute_board_slots_hash(&digests).map_err(|_| TaError::StorageError)?;
        if !bool::from(calc_board_hash.ct_eq(&rec.board_slots_hash)) {
            return Err(TaError::StorageError);
        }
        Ok(rec)
    }
}

pub(crate) fn validate_target_device_pk_strict(
    target_device_pk: &[u8; 32],
    source_device_pk: &[u8; 32],
) -> Result<(), TaError> {
    validate_ed25519_pk(target_device_pk).map_err(|_| TaError::PolicyViolation)?;
    let non_canon = (target_device_pk[31] & 0x7F) == 0x7F
        && target_device_pk[1..31] == [0xFF; 30]
        && target_device_pk[0] >= 0xED;
    if non_canon || bool::from(target_device_pk.ct_eq(source_device_pk)) {
        return Err(TaError::PolicyViolation);
    }
    Ok(())
}

/// Deterministically signs `record` using RFC 8032 Ed25519 `device_attest_sk`.
pub fn sign_freeze_bundle(
    record: &FreezeBundleRecordV5,
    device_attest_sk: &[u8; 32],
) -> Result<Eip8559BoardFreezeResponseV25, TaError> {
    let digest = compute_board_handover_attestation_digest(&BoardHandoverAttestationInput {
        source_init_id: record.source_init_id,
        source_anchor_gen: record.source_anchor_gen,
        source_manifest_hash: record.source_manifest_hash,
        source_device_pk: record.source_device_pk,
        transfer_id: record.transfer_id,
        genesis_validators_root: record.genesis_validators_root,
        slot_count: record.slots.len() as u16,
        board_slots_hash: record.board_slots_hash,
        revocation_receipt: record.revocation_receipt,
    })
    .map_err(|_| TaError::CryptoError)?;

    let signing_key = SigningKey::from_bytes(device_attest_sk);
    let sig = signing_key.sign(&digest).to_bytes();
    verify_ed25519_strict(&record.source_device_pk, &digest, &sig)
        .map_err(|_| TaError::CryptoError)?;

    Ok(Eip8559BoardFreezeResponseV25 {
        format_version: EIP8559_VERSION,
        attest_schema_version: HANDOVER_ATTEST_SCHEMA_VERSION_V3,
        genesis_validators_root: record.genesis_validators_root,
        source_init_id: record.source_init_id,
        source_device_pk: record.source_device_pk,
        source_anchor_gen: record.source_anchor_gen,
        source_manifest_hash: record.source_manifest_hash,
        target_device_pk: record.target_device_pk,
        target_nonce: record.target_nonce,
        transfer_id: record.transfer_id,
        revocation_receipt: record.revocation_receipt,
        board_slots_hash: record.board_slots_hash,
        handover_attestation_sig: sig,
        slots: record.slots.clone(),
    })
}

/// Whole-board 2-phase atomic freeze (`attest_schema_version = 3`):
/// - Collects ALL `!tombstoned` active slots (`1..=48`), refusing `0` active slots, unpromoted
///   `b = 32` ceremonies (`PolicyViolation`), or any `HandoverLocked` slot (`ValidatorHandoverLocked`)
///   with `0` RPMB writes.
/// - Phase A (`P5Sealed`): persists unsigned `FreezeBundleRecordV5` to `V5_OBJ_FREEZE_BUNDLE` + readback.
/// - Phase B: writes permanent `AnchorV5(gen == 0, REVOKED)` + locks RAM into `F3(RevokedTombstone)`.
/// - Phase C: scrubs validator secrets from F3 RAM (retaining only `revoked_device_attest_sk`) and
///   returns the deterministic RFC 8032 Ed25519-signed whole-board bundle.
pub fn execute_eip8559_freeze_board_v5<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    staged_vault: VaultV5,
    req: &Eip8559BoardFreezeRequestV25,
) -> Result<Eip8559BoardFreezeResponseV25, TaError> {
    store.require_operational()?;
    if store.ceremony.as_ref().is_some_and(|c| !c.promoted) {
        return Err(TaError::PolicyViolation);
    }
    let vault = store.vault.as_ref().ok_or(TaError::NotInitialized)?;
    let sdir = store.sdir.as_ref().ok_or(TaError::NotInitialized)?;
    let swm = store.swm.as_ref().ok_or(TaError::NotInitialized)?;
    let cold = store.cold.as_ref().ok_or(TaError::NotInitialized)?;

    let source_device_pk = vault.device_attest_pk();
    if bool::from(req.target_nonce.ct_eq(&[0u8; 32])) {
        return Err(TaError::PolicyViolation);
    }
    validate_target_device_pk_strict(&req.target_device_pk, &source_device_pk)?;
    let transfer_id = compute_target_bound_transfer_id(&req.target_device_pk, &req.target_nonce)
        .map_err(|_| TaError::PolicyViolation)?;

    let gvr = vault.genesis_validators_root;
    let source_init_id = vault.init_id;
    let mut active_slots: Vec<([u8; 40], Eip8559BoardFrozenSlotV25)> = Vec::new();

    for entry in &sdir.entries {
        if entry.tombstoned { continue; }
        let cold_slot = cold.slot(entry.slot_id).ok_or(TaError::StorageError)?;
        if cold_slot.tombstoned { continue; }
        if cold_slot.is_handover_locked() { return Err(TaError::ValidatorHandoverLocked); }
        if !entry.xmss_finalized { return Err(TaError::ValidatorPendingRoot); }
        let pk_arr = entry.xmss_pk.ok_or(TaError::InvalidScheme)?;
        let (mode, state) = swm.slot(entry.slot_id).ok_or(TaError::StorageError)?;
        if entry.role == Erc8517Role::Builder && (state.block.is_some() || state.vote.is_some()) {
            return Err(TaError::StorageError);
        }
        let base_closed = cold_slot.to_closed()?;
        let expanded = Closed::expand_from_state(state, mode, &base_closed).ok_or(TaError::CapacityExceeded)?;
        let (inclusive, count) = expanded.export_inclusive();
        let closed_intervals = inclusive[..count]
            .iter()
            .map(|&(first, last)| Eip8559IntervalV25 { first, last })
            .collect();
        let (highest_source_epoch, highest_target_epoch) = state.vote.unzip();
        let slot_digest = compute_slot_handover_digest(&gvr, &pk_arr, &expanded, state.block, state.vote)
            .map_err(|_| TaError::CryptoError)?;
        active_slots.push((
            pk_arr,
            Eip8559BoardFrozenSlotV25 {
                slot_id: entry.slot_id, role: entry.role,
                xmss_pk: LeanXmssV25PublicKey::from_bytes(pk_arr), mode: entry.mode,
                closed_intervals, highest_block_slot: state.block,
                highest_source_epoch, highest_target_epoch, slot_digest,
            },
        ));
    }

    if active_slots.is_empty() {
        return Err(TaError::PolicyViolation);
    }
    active_slots.sort_by(|a, b| a.0.cmp(&b.0));
    let slots: Vec<Eip8559BoardFrozenSlotV25> = active_slots.into_iter().map(|(_, s)| s).collect();
    let slot_digests: Vec<[u8; 32]> = slots.iter().map(|s| s.slot_digest).collect();
    let board_slots_hash =
        compute_board_slots_hash(&slot_digests).map_err(|_| TaError::CryptoError)?;

    // Advance admin_nonce & admin_xmss_last_leaves before freezing anchor.
    store.commit_snapshot(storage, Some(staged_vault), None, None, None)?;
    let cur_anchor = store.anchor.ok_or(TaError::StorageError)?;
    if cur_anchor.gen < 1 || cur_anchor.manifest_hash == [0u8; 32] {
        return Err(TaError::StorageError);
    }
    let source_anchor_gen = cur_anchor.gen;
    let source_manifest_hash = cur_anchor.manifest_hash;
    let tombstone = revocation_receipt(source_init_id, &cur_anchor, transfer_id)
        .map_err(|_| TaError::StorageError)?;
    let raw_receipt = tombstone.encode().map_err(|_| TaError::StorageError)?;

    let record = FreezeBundleRecordV5 {
        version: V5_DATA_VERSION,
        attest_schema_version: HANDOVER_ATTEST_SCHEMA_VERSION_V3,
        genesis_validators_root: gvr,
        source_init_id,
        source_device_pk,
        source_anchor_gen,
        source_manifest_hash,
        target_device_pk: req.target_device_pk,
        target_nonce: req.target_nonce,
        transfer_id,
        revocation_receipt: raw_receipt,
        board_slots_hash,
        slots,
    };

    // Phase A (still P5Sealed): write unsigned FreezeBundleRecordV5 + readback.
    let bundle_raw = record.encode()?;
    write_and_verify_raw(storage, V5_OBJ_FREEZE_BUNDLE, &bundle_raw)?;

    let attest_sk = Zeroizing::new(store.vault.as_ref().ok_or(TaError::StorageError)?.device_attest_sk);

    // Phase B: permanent AnchorV5(gen == 0, REVOKED) commit + poison F3 before signing.
    store.commit_revocation_anchor(storage, tombstone, &raw_receipt)?;

    // Scrub validator seeds/keys from F3 RAM immediately; retain ONLY bundle + device_attest_sk.
    store.vault = None;
    store.sdir = None;
    store.swm = None;
    store.cold = None;
    store.ceremony = None;
    store.revoked_freeze_bundle = Some(record.clone());
    store.revoked_device_attest_sk = Some(attest_sk.clone());

    // Phase C: deterministic RFC 8032 Ed25519 signature over board attestation digest.
    sign_freeze_bundle(&record, &attest_sk)
}

/// Strictly read-only idempotent re-export of the frozen whole-board handover bundle
/// (`CMD_GET_FROZEN_BUNDLE_V25`). Succeeds ONLY in `F3(RevokedTombstone)` with a verified
/// durable `V5_OBJ_FREEZE_BUNDLE`; 0 RPMB writes; byte-for-byte identical across reboots.
pub fn execute_get_frozen_bundle_v5(
    store: &V5CleanSlateStore,
) -> Result<Eip8559BoardFreezeResponseV25, TaError> {
    if !matches!(
        store.classification,
        DiskClassification::F3(PostSealFault::RevokedTombstone)
    ) {
        return Err(if store.classification.is_hard_stop() {
            TaError::StorageError
        } else {
            TaError::PolicyViolation
        });
    }
    let (Some(bundle), Some(sk)) = (
        store.revoked_freeze_bundle.as_ref(),
        store.revoked_device_attest_sk.as_ref(),
    ) else {
        return Err(TaError::StorageError);
    };
    sign_freeze_bundle(bundle, sk)
}

/// Chain-verifies `V5_OBJ_FREEZE_BUNDLE` against a revoked `AnchorV5`, sealed `BootSeal`,
/// `ManifestV5`, and `VaultV5`, returning `(FreezeBundleRecordV5, Zeroizing<device_attest_sk>)`
/// while immediately dropping/zeroizing `VaultV5` so validator seeds never remain in F3 RAM.
pub(crate) fn load_verified_revoked_freeze_bundle<S: SecureStorage>(
    storage: &S,
    anchor: &AnchorV5,
) -> Option<(FreezeBundleRecordV5, Zeroizing<[u8; 32]>)> {
    let read_present = |id: &[u8]| match storage.read_raw_object(id) {
        Ok(RawObjectState::Present(b)) => Some(b),
        _ => None,
    };
    let anchor_raw = anchor.encode().ok()?;
    let record = FreezeBundleRecordV5::decode(&read_present(V5_OBJ_FREEZE_BUNDLE)?).ok()?;
    if !bool::from(record.revocation_receipt.ct_eq(&anchor_raw)) { return None; }
    let seal_b_raw = read_present(V5_OBJ_BOOT_SEAL_B)?;
    let seal_b = BootSeal::decode(&seal_b_raw).ok()?;
    if seal_b.state != BootSealState::Sealed || seal_b.init_id != record.source_init_id { return None; }
    let seal_b_hash = sha256_bytes(&seal_b_raw);
    let find_manifest = |id: &[u8]| {
        let m = ManifestV5::decode(&read_present(id)?).ok()?;
        (m.gen == record.source_anchor_gen
            && m.init_id == record.source_init_id
            && m.hashes.boot_seal_b_hash == seal_b_hash
            && m.hash().ok() == Some(record.source_manifest_hash))
        .then_some(m)
    };
    let manifest = find_manifest(V5_OBJ_MANIFEST_A).or_else(|| find_manifest(V5_OBJ_MANIFEST_B))?;
    let vault_id = if manifest.active_side_is_b(ACTIVE_SIDE_VAULT_BIT) { V5_OBJ_VAULT_B } else { V5_OBJ_VAULT_A };
    let vault_raw = read_present(vault_id)?;
    if sha256_bytes(&vault_raw) != manifest.hashes.vault_hash { return None; }
    let (vault, _) = VaultV5::decode(&vault_raw).ok()?;
    if vault.init_id != record.source_init_id
        || !bool::from(vault.device_attest_pk().ct_eq(&record.source_device_pk))
    {
        return None;
    }
    let sk = Zeroizing::new(vault.device_attest_sk);
    drop(vault);
    Some((record, sk))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_v3_board_import_digest(
    req: &tz_signer_wire::pq_v25_ext::Eip8559ImportRequestV25,
    source_init_id: [u8; 32],
    source_anchor_gen: u64,
    source_manifest_hash: [u8; 32],
    source_device_pk: [u8; 32],
    req_pk: [u8; 40],
    imported_closed: &Closed,
    highest_vote: Option<(u64, u64)>,
    receipt: [u8; V5_ANCHOR_LEN],
    slot_digests: &[[u8; 32]],
) -> Result<[u8; 32], TaError> {
    let my_digest = compute_slot_handover_digest(
        &req.genesis_validators_root,
        &req_pk,
        imported_closed,
        req.highest_block_slot,
        highest_vote,
    )
    .map_err(|_| TaError::PolicyViolation)?;
    if !slot_digests.iter().any(|d| bool::from(d.ct_eq(&my_digest))) {
        return Err(TaError::PolicyViolation);
    }
    let board_slots_hash =
        compute_board_slots_hash(slot_digests).map_err(|_| TaError::PolicyViolation)?;
    compute_board_handover_attestation_digest(&BoardHandoverAttestationInput {
        source_init_id,
        source_anchor_gen,
        source_manifest_hash,
        source_device_pk,
        transfer_id: req.transfer_id,
        genesis_validators_root: req.genesis_validators_root,
        slot_count: slot_digests.len() as u16,
        board_slots_hash,
        revocation_receipt: receipt,
    })
    .map_err(|_| TaError::PolicyViolation)
}
