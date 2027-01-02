//! Unified `#13059` (`attest_schema_version = 1`, `optee-rpmb-v5`) single/multi-slot atomic
//! freeze (`TZF2` Phase A `V5_OBJ_FREEZE_BUNDLE` -> Phase B `AnchorV5(gen==0, REVOKED)` ->
//! Phase C / F3 strictly read-only per-slot Ed25519 signing of `H_handover[i]`).

use alloc::vec::Vec;
use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tz_signer_wire::pq_v25::{
    Erc8517Role, LeanXmssV25PublicKey, V5Mode, V5_ANCHOR_LEN, V5_MAX_CLOSED_INTERVALS,
    V5_MAX_VALIDATORS_WIRE,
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
    compute_handover_attestation_digest, compute_target_bound_transfer_id, revocation_receipt,
    Closed, HandoverAttestationInput, ATTEST_SCHEMA_VERSION_V1, EIP8559_VERSION,
    OPTEE_RPMB_V5_PROFILE,
};
use zeroize::Zeroizing;

use crate::crypto::admin_auth::{validate_ed25519_pk, verify_ed25519_strict};
use crate::ledger::storage::{
    RawObjectState, SecureStorage, V5_OBJ_BOOT_SEAL_B, V5_OBJ_FREEZE_BUNDLE, V5_OBJ_MANIFEST_A,
    V5_OBJ_MANIFEST_B, V5_OBJ_VAULT_A, V5_OBJ_VAULT_B,
};
use crate::v5_store::{write_and_verify_raw, V5CleanSlateStore};
use crate::v5_types::{decode_tagged, encode_tagged, sha256_bytes, VaultV5, V5_DATA_VERSION};

pub const FREEZE_BUNDLE_V5_MAGIC: [u8; 4] = *b"TZF2";

/// Unsigned per-slot freeze record persisted in `V5_OBJ_FREEZE_BUNDLE` (`TZF2`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FreezeBundleSlotRecordV5 {
    pub slot_id: u8,
    pub role: Erc8517Role,
    pub xmss_pk: LeanXmssV25PublicKey,
    pub mode: V5Mode,
    #[serde(deserialize_with = "tz_signer_wire::bounded::deserialize_vec::<_, _, V5_MAX_CLOSED_INTERVALS>")]
    pub closed_intervals: Vec<Eip8559IntervalV25>,
    pub highest_block_slot: Option<u64>,
    pub highest_source_epoch: Option<u64>,
    pub highest_target_epoch: Option<u64>,
    pub handover_digest: [u8; 32],
}

/// Unsigned durable freeze snapshot (`TZF2`, `V5_DATA_VERSION = 8`, `attest_schema_version = 1`)
/// stored during Phase A before Phase B `AnchorV5(gen == 0, REVOKED)` commit and re-signed per
/// slot deterministically in Phase C / F3 `CMD_GET_FROZEN_BUNDLE_V25`.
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
    #[serde(deserialize_with = "tz_signer_wire::bounded::deserialize_vec::<_, _, V5_MAX_VALIDATORS_WIRE>")]
    pub slots: Vec<FreezeBundleSlotRecordV5>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_slot_h_handover(
    gvr: Root,
    xmss_pk: [u8; 40],
    closed: &Closed,
    highest_block_slot: Option<u64>,
    highest_vote: Option<(u64, u64)>,
    source_device_pk: [u8; 32],
    transfer_id: [u8; 32],
    revocation_receipt: [u8; V5_ANCHOR_LEN],
) -> Result<[u8; 32], TaError> {
    let mut blks = [(0u64, None); 1];
    let blk_slice = match highest_block_slot {
        Some(s) => {
            blks[0] = (s, None);
            &blks[..1]
        }
        None => &blks[..0],
    };
    let mut atts = [(0u64, 0u64, None); 1];
    let att_slice = match highest_vote {
        Some((s, t)) => {
            atts[0] = (s, t, None);
            &atts[..1]
        }
        None => &atts[..0],
    };
    compute_handover_attestation_digest(&HandoverAttestationInput {
        profile: OPTEE_RPMB_V5_PROFILE,
        genesis_validators_root: gvr,
        xmss_pk,
        closed,
        signed_blocks: blk_slice,
        signed_attestations: att_slice,
        source_device_pk,
        transfer_id: Some(transfer_id),
        revocation_receipt,
    })
    .map_err(|_| TaError::StorageError)
}

impl FreezeBundleRecordV5 {
    pub fn encode(&self) -> Result<Vec<u8>, TaError> {
        encode_tagged(FREEZE_BUNDLE_V5_MAGIC, self)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, TaError> {
        let rec: Self = decode_tagged(FREEZE_BUNDLE_V5_MAGIC, raw)?;
        if rec.version != V5_DATA_VERSION
            || rec.attest_schema_version != ATTEST_SCHEMA_VERSION_V1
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
            let calc = compute_slot_h_handover(
                rec.genesis_validators_root,
                pk_arr,
                &closed,
                slot.highest_block_slot,
                vote,
                rec.source_device_pk,
                rec.transfer_id,
                rec.revocation_receipt,
            )?;
            if !bool::from(calc.ct_eq(&slot.handover_digest)) {
                return Err(TaError::StorageError);
            }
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

/// Deterministically signs every slot's `H_handover[i]` using RFC 8032 Ed25519 `device_attest_sk`.
pub fn sign_freeze_bundle(
    record: &FreezeBundleRecordV5,
    device_attest_sk: &[u8; 32],
) -> Result<Eip8559BoardFreezeResponseV25, TaError> {
    let signing_key = SigningKey::from_bytes(device_attest_sk);
    let mut signed_slots = Vec::with_capacity(record.slots.len());
    for s in &record.slots {
        let sig = signing_key.sign(&s.handover_digest).to_bytes();
        verify_ed25519_strict(&record.source_device_pk, &s.handover_digest, &sig)
            .map_err(|_| TaError::CryptoError)?;
        signed_slots.push(Eip8559BoardFrozenSlotV25 {
            slot_id: s.slot_id,
            role: s.role,
            xmss_pk: s.xmss_pk.clone(),
            mode: s.mode,
            closed_intervals: s.closed_intervals.clone(),
            highest_block_slot: s.highest_block_slot,
            highest_source_epoch: s.highest_source_epoch,
            highest_target_epoch: s.highest_target_epoch,
            handover_digest: s.handover_digest,
            handover_attestation_sig: sig,
        });
    }
    Ok(Eip8559BoardFreezeResponseV25 {
        format_version: EIP8559_VERSION,
        attest_schema_version: ATTEST_SCHEMA_VERSION_V1,
        genesis_validators_root: record.genesis_validators_root,
        source_init_id: record.source_init_id,
        source_device_pk: record.source_device_pk,
        source_anchor_gen: record.source_anchor_gen,
        source_manifest_hash: record.source_manifest_hash,
        target_device_pk: record.target_device_pk,
        target_nonce: record.target_nonce,
        transfer_id: record.transfer_id,
        revocation_receipt: record.revocation_receipt,
        slots: signed_slots,
    })
}

pub(crate) fn closed_to_wire_intervals(closed: &Closed) -> Vec<Eip8559IntervalV25> {
    let (inclusive, count) = closed.export_inclusive();
    inclusive[..count]
        .iter()
        .map(|&(first, last)| Eip8559IntervalV25 { first, last })
        .collect()
}

pub(crate) fn prepare_revocation_receipt<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    staged_vault: Option<VaultV5>,
    source_init_id: [u8; 32],
    transfer_id: [u8; 32],
) -> Result<(AnchorV5, AnchorV5, [u8; V5_ANCHOR_LEN]), TaError> {
    if let Some(sv) = staged_vault {
        store.commit_snapshot(storage, Some(sv), None, None, None)?;
    }
    let cur_anchor = store.anchor.ok_or(TaError::StorageError)?;
    if cur_anchor.gen < 1 || cur_anchor.manifest_hash == [0u8; 32] {
        return Err(TaError::StorageError);
    }
    let tombstone =
        revocation_receipt(source_init_id, &cur_anchor, transfer_id).map_err(|_| TaError::StorageError)?;
    let raw_receipt = tombstone.encode().map_err(|_| TaError::StorageError)?;
    Ok((cur_anchor, tombstone, raw_receipt))
}

/// Persists Phase A `V5_OBJ_FREEZE_BUNDLE` (`TZF2`) -> Phase B permanent `AnchorV5(gen == 0, REVOKED)`
/// -> scrubs validator secrets from F3 RAM -> Phase C per-slot deterministic Ed25519 signing.
pub(crate) fn commit_and_sign_freeze_record<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    record: FreezeBundleRecordV5,
    tombstone: AnchorV5,
    raw_receipt: &[u8; V5_ANCHOR_LEN],
) -> Result<Eip8559BoardFreezeResponseV25, TaError> {
    let bundle_raw = record.encode()?;
    write_and_verify_raw(storage, V5_OBJ_FREEZE_BUNDLE, &bundle_raw)?;

    let attest_sk =
        Zeroizing::new(store.vault.as_ref().ok_or(TaError::StorageError)?.device_attest_sk);

    store.commit_revocation_anchor(storage, tombstone, raw_receipt)?;

    store.revoked_freeze_bundle = Some(record.clone());
    store.revoked_device_attest_sk = Some(attest_sk.clone());

    sign_freeze_bundle(&record, &attest_sk)
}

/// Whole-board 2-phase atomic freeze (`#13059` `attest_schema_version = 1`, `k = 1..=48` slots).
pub fn execute_eip8559_freeze_board_v5<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    staged_vault: VaultV5,
    req: &Eip8559BoardFreezeRequestV25,
) -> Result<Eip8559BoardFreezeResponseV25, TaError> {
    let (vault, sdir, swm, cold) = store.operational_refs()?;
    if store.ceremony.as_ref().is_some_and(|c| !c.promoted) {
        return Err(TaError::PolicyViolation);
    }

    let source_device_pk = vault.device_attest_pk();
    if bool::from(req.target_nonce.ct_eq(&[0u8; 32])) {
        return Err(TaError::PolicyViolation);
    }
    validate_target_device_pk_strict(&req.target_device_pk, &source_device_pk)?;
    let transfer_id = compute_target_bound_transfer_id(&req.target_device_pk, &req.target_nonce)
        .map_err(|_| TaError::PolicyViolation)?;

    let gvr = vault.genesis_validators_root;
    let source_init_id = vault.init_id;
    let mut staged_slots = Vec::new();
    for entry in &sdir.entries {
        if !store.is_slot_active(entry) { continue; }
        let cold_slot = cold.slot(entry.slot_id).ok_or(TaError::StorageError)?;
        if cold_slot.is_handover_locked() { return Err(TaError::ValidatorHandoverLocked); }
        if !entry.xmss_finalized { return Err(TaError::ValidatorPendingRoot); }
        let pk_arr = entry.xmss_pk.ok_or(TaError::InvalidScheme)?;
        let (mode, state) = swm.slot(entry.slot_id).ok_or(TaError::StorageError)?;
        if entry.role == Erc8517Role::Builder && (state.block.is_some() || state.vote.is_some()) {
            return Err(TaError::StorageError);
        }
        let base_closed = cold_slot.to_closed()?;
        let expanded = Closed::expand_from_state(state, mode, &base_closed)
            .ok_or(TaError::CapacityExceeded)?;
        let closed_intervals = closed_to_wire_intervals(&expanded);
        staged_slots.push((
            pk_arr, entry.slot_id, entry.role, entry.mode, expanded,
            closed_intervals, state.block, state.vote,
        ));
    }
    if staged_slots.is_empty() {
        return Err(TaError::PolicyViolation);
    }
    staged_slots.sort_by_key(|a| a.0);

    // Advance admin_nonce & admin_xmss_last_leaves before freezing anchor.
    let (cur_anchor, tombstone, raw_receipt) = prepare_revocation_receipt(
        store,
        storage,
        Some(staged_vault),
        source_init_id,
        transfer_id,
    )?;

    let mut slots = Vec::with_capacity(staged_slots.len());
    for (pk_arr, slot_id, role, mode, expanded, closed_intervals, blk, vote) in staged_slots {
        let handover_digest = compute_slot_h_handover(
            gvr, pk_arr, &expanded, blk, vote, source_device_pk, transfer_id, raw_receipt,
        )?;
        let (highest_source_epoch, highest_target_epoch) = vote.unzip();
        slots.push(FreezeBundleSlotRecordV5 {
            slot_id,
            role,
            xmss_pk: LeanXmssV25PublicKey::from_bytes(pk_arr),
            mode,
            closed_intervals,
            highest_block_slot: blk,
            highest_source_epoch,
            highest_target_epoch,
            handover_digest,
        });
    }

    let record = FreezeBundleRecordV5 {
        version: V5_DATA_VERSION,
        attest_schema_version: ATTEST_SCHEMA_VERSION_V1,
        genesis_validators_root: gvr,
        source_init_id,
        source_device_pk,
        source_anchor_gen: cur_anchor.gen,
        source_manifest_hash: cur_anchor.manifest_hash,
        target_device_pk: req.target_device_pk,
        target_nonce: req.target_nonce,
        transfer_id,
        revocation_receipt: raw_receipt,
        slots,
    };
    commit_and_sign_freeze_record(store, storage, record, tombstone, &raw_receipt)
}

/// Strictly read-only idempotent re-export (`CMD_GET_FROZEN_BUNDLE_V25`) in `F3(RevokedTombstone)`.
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

/// Chain-verifies `V5_OBJ_FREEZE_BUNDLE` (`TZF2`) against revoked `AnchorV5`, sealed `BootSeal`,
/// `ManifestV5`, and `VaultV5`, scrubbing `VaultV5` immediately after extracting `device_attest_sk`.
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
    let vault_raw = Zeroizing::new(read_present(vault_id)?);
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
