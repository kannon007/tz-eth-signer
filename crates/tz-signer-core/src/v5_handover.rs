//! Native `ethereum/EIPs#13059` EIP-8559 v6 offline handover export, unified Phase A/B/C
//! `--freeze-for-handover`, and verified atomic monotonic-union anti-rollback import.

use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use tz_signer_wire::pq_v25::{Erc8517Role, LeanXmssV25PublicKey};
use tz_signer_wire::pq_v25_ext::{
    Eip8559ExportRequestV25, Eip8559ExportResponseV25, Eip8559ImportRequestV25,
    Eip8559ImportResponseV25, Eip8559IntervalV25,
};
use tz_signer_wire::TaError;
use tz_v5::boot_seal::{compute_revocation_anchor, AnchorV5, ANCHOR_FLAG_REVOKED};
use tz_v5::handover::{
    compute_handover_attestation_digest, compute_target_bound_transfer_id, revocation_receipt,
    verify_canonical_used_leaf_ranges, Closed, HandoverAttestationInput, HandoverBundle,
    ATTEST_SCHEMA_VERSION_V1, EIP8559_VERSION, OPTEE_RPMB_V5_PROFILE,
};

use crate::crypto::admin_auth::{validate_ed25519_pk, verify_ed25519_strict};
use crate::ledger::storage::SecureStorage;
use crate::v5_commit::advance_cursors_past_closed;
use crate::v5_handover_freeze::{
    commit_and_sign_freeze_record, compute_slot_h_handover, validate_target_device_pk_strict,
    FreezeBundleRecordV5, FreezeBundleSlotRecordV5,
};
use crate::v5_store::V5CleanSlateStore;
use crate::v5_types::{sha256_bytes, HandoverAuditRecord, SlotHandoverState, VaultV5, V5_DATA_VERSION};

/// Exports complete EIP-8559 v6 closed intervals (`U = U_base ∪ hot(state, mode)`) and shared
/// Block/FFG watermarks. When `freeze_for_handover == true`, executes the unified Phase A (`TZF2`)
/// -> Phase B (`AnchorV5(gen == 0, REVOKED)`) -> Phase C (`H_handover` Ed25519 signature) pipeline.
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
    let source_device_pk = vault.device_attest_pk();

    let entry = sdir.entry(req.slot_id).ok_or(TaError::UnknownValidator)?;
    let pk_arr = entry.xmss_pk.ok_or(TaError::InvalidScheme)?;
    let (mode, state) = swm.slot(req.slot_id).ok_or(TaError::UnknownValidator)?;
    let cold_slot = cold.slot(req.slot_id).ok_or(TaError::UnknownValidator)?;
    if cold_slot.is_handover_locked() { return Err(TaError::ValidatorHandoverLocked); }
    if !req.freeze_for_handover && !entry.tombstoned { return Err(TaError::PolicyViolation); }
    if req.freeze_for_handover
        && (entry.tombstoned || sdir.entries.iter().any(|e| e.slot_id != req.slot_id && !e.tombstoned))
    {
        return Err(TaError::PolicyViolation);
    }
    if entry.role == Erc8517Role::Builder && (state.block.is_some() || state.vote.is_some()) {
        return Err(TaError::StorageError);
    }
    let target_binding = if req.freeze_for_handover {
        let (Some(target_device_pk), Some(target_nonce)) = (req.target_device_pk, req.target_nonce) else {
            return Err(TaError::PolicyViolation);
        };
        if bool::from(target_nonce.ct_eq(&[0u8; 32])) { return Err(TaError::PolicyViolation); }
        validate_target_device_pk_strict(&target_device_pk, &source_device_pk)?;
        let transfer_id = compute_target_bound_transfer_id(&target_device_pk, &target_nonce)
            .map_err(|_| TaError::PolicyViolation)?;
        Some((target_device_pk, target_nonce, transfer_id))
    } else if req.target_device_pk.is_some() || req.target_nonce.is_some() {
        return Err(TaError::PolicyViolation);
    } else {
        None
    };

    let base_closed = cold_slot.to_closed()?;
    let expanded =
        Closed::expand_from_state(state, mode, &base_closed).ok_or(TaError::CapacityExceeded)?;
    let (inclusive, count) = expanded.export_inclusive();
    let closed_intervals: Vec<Eip8559IntervalV25> = inclusive[..count]
        .iter()
        .map(|&(first, last)| Eip8559IntervalV25 { first, last })
        .collect();
    let (highest_source_epoch, highest_target_epoch) = state.vote.unzip();
    let gvr = vault.genesis_validators_root;
    let source_init_id = vault.init_id;
    let wire_mode = entry.mode;
    let role = entry.role;

    if let Some((target_device_pk, target_nonce, transfer_id)) = target_binding {
        if let Some(sv) = staged_vault {
            store.commit_snapshot(storage, Some(sv), None, None, None)?;
        }
        let cur_anchor = store.anchor.ok_or(TaError::StorageError)?;
        if cur_anchor.gen < 1 || cur_anchor.manifest_hash == [0u8; 32] {
            return Err(TaError::StorageError);
        }
        let source_anchor_gen = cur_anchor.gen;
        let source_manifest_hash = cur_anchor.manifest_hash;
        let tombstone = revocation_receipt(source_init_id, &cur_anchor, transfer_id)
            .map_err(|_| TaError::StorageError)?;
        let raw_receipt = tombstone.encode().map_err(|_| TaError::StorageError)?;

        let handover_digest = compute_slot_h_handover(
            gvr, pk_arr, &expanded, state.block, state.vote, source_device_pk, transfer_id, raw_receipt,
        )?;
        let record = FreezeBundleRecordV5 {
            version: V5_DATA_VERSION,
            attest_schema_version: ATTEST_SCHEMA_VERSION_V1,
            genesis_validators_root: gvr,
            source_init_id,
            source_device_pk,
            source_anchor_gen,
            source_manifest_hash,
            target_device_pk,
            target_nonce,
            transfer_id,
            revocation_receipt: raw_receipt,
            slots: alloc::vec![FreezeBundleSlotRecordV5 {
                slot_id: req.slot_id,
                role,
                xmss_pk: LeanXmssV25PublicKey::from_bytes(pk_arr),
                mode: wire_mode,
                closed_intervals: closed_intervals.clone(),
                highest_block_slot: state.block,
                highest_source_epoch,
                highest_target_epoch,
                handover_digest,
            }],
        };
        let signed = commit_and_sign_freeze_record(store, storage, record, tombstone, &raw_receipt)?;
        let sig = signed.slots[0].handover_attestation_sig;

        return Ok(Eip8559ExportResponseV25 {
            format_version: EIP8559_VERSION,
            slot_id: req.slot_id,
            genesis_validators_root: gvr,
            xmss_pk: LeanXmssV25PublicKey::from_bytes(pk_arr),
            mode: wire_mode,
            closed_intervals,
            highest_block_slot: state.block,
            highest_source_epoch,
            highest_target_epoch,
            frozen: true,
            revocation_receipt: Some(raw_receipt),
            source_init_id,
            source_device_pk,
            source_anchor_gen: Some(source_anchor_gen),
            source_manifest_hash: Some(source_manifest_hash),
            transfer_id: Some(transfer_id),
            handover_digest: Some(handover_digest),
            handover_attestation_sig: Some(sig),
            target_device_pk: Some(target_device_pk),
            target_nonce: Some(target_nonce),
        });
    }

    if let Some(sv) = staged_vault {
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
        frozen: false,
        revocation_receipt: None,
        source_init_id,
        source_device_pk,
        source_anchor_gen: None,
        source_manifest_hash: None,
        transfer_id: None,
        handover_digest: None,
        handover_attestation_sig: None,
        target_device_pk: None,
        target_nonce: None,
    })
}

fn verify_frozen_tombstone_proof(
    req: &Eip8559ImportRequestV25,
    local_device_pk: &[u8; 32],
    is_locked: bool,
    expected_source_pk: Option<[u8; 32]>,
    req_pk: [u8; 40],
    imported_closed: &Closed,
    highest_vote: Option<(u64, u64)>,
) -> Result<HandoverAuditRecord, TaError> {
    let (
        Some(source_init_id),
        Some(source_anchor_gen),
        Some(source_manifest_hash),
        Some(source_device_pk),
        Some(receipt),
        Some(att_sig),
        Some(target_nonce),
    ) = (
        req.source_init_id,
        req.source_anchor_gen,
        req.source_manifest_hash,
        req.source_device_pk,
        req.source_revocation_receipt,
        req.handover_attestation_sig,
        req.target_nonce,
    )
    else {
        return Err(TaError::PolicyViolation);
    };

    if source_init_id == [0u8; 32]
        || source_anchor_gen < 1
        || source_manifest_hash == [0u8; 32]
        || bool::from(target_nonce.ct_eq(&[0u8; 32]))
    {
        return Err(TaError::PolicyViolation);
    }
    validate_ed25519_pk(&source_device_pk).map_err(|_| TaError::PolicyViolation)?;
    if bool::from(source_device_pk.ct_eq(local_device_pk)) {
        return Err(TaError::PolicyViolation);
    }
    if is_locked {
        let pinned = expected_source_pk.ok_or(TaError::PolicyViolation)?;
        if !bool::from(source_device_pk.ct_eq(&pinned)) {
            return Err(TaError::PolicyViolation);
        }
    }
    let expected_transfer_id = compute_target_bound_transfer_id(local_device_pk, &target_nonce)
        .map_err(|_| TaError::PolicyViolation)?;
    if !bool::from(req.transfer_id.ct_eq(&expected_transfer_id)) {
        return Err(TaError::PolicyViolation);
    }

    let decoded_anchor = AnchorV5::decode(&receipt).map_err(|_| TaError::PolicyViolation)?;
    if decoded_anchor.gen != 0
        || decoded_anchor.flags != ANCHOR_FLAG_REVOKED
        || decoded_anchor.manifest_hash == [0u8; 32]
    {
        return Err(TaError::PolicyViolation);
    }
    let prev_anchor = AnchorV5::active(source_anchor_gen, source_manifest_hash)
        .map_err(|_| TaError::PolicyViolation)?;
    let expected_tombstone = compute_revocation_anchor(source_init_id, &prev_anchor, req.transfer_id)
        .map_err(|_| TaError::PolicyViolation)?;
    let expected_receipt = expected_tombstone
        .encode()
        .map_err(|_| TaError::PolicyViolation)?;
    if !bool::from(receipt.ct_eq(&expected_receipt)) {
        return Err(TaError::PolicyViolation);
    }

    let fallback_blk = req.highest_block_slot.map(|s| [(s, None)]);
    let blocks_slice: &[(u64, Option<[u8; 32]>)] = if !req.signed_blocks.is_empty() {
        &req.signed_blocks
    } else if let Some(ref fb) = fallback_blk {
        fb
    } else {
        &[]
    };
    let fallback_att = highest_vote.map(|(s, t)| [(s, t, None)]);
    let atts_slice: &[(u64, u64, Option<[u8; 32]>)] = if !req.signed_attestations.is_empty() {
        &req.signed_attestations
    } else if let Some(ref fa) = fallback_att {
        fa
    } else {
        &[]
    };

    let digest = compute_handover_attestation_digest(&HandoverAttestationInput {
        profile: OPTEE_RPMB_V5_PROFILE,
        genesis_validators_root: req.genesis_validators_root,
        xmss_pk: req_pk,
        closed: imported_closed,
        signed_blocks: blocks_slice,
        signed_attestations: atts_slice,
        source_device_pk,
        transfer_id: Some(req.transfer_id),
        revocation_receipt: receipt,
    })
    .map_err(|_| TaError::PolicyViolation)?;

    verify_ed25519_strict(&source_device_pk, &digest, &att_sig)
        .map_err(|_| TaError::InvalidSignature)?;

    Ok(HandoverAuditRecord::Tombstone {
        source_device_pk,
        source_init_id,
        source_anchor_gen,
        revocation_digest: sha256_bytes(&receipt),
    })
}

/// Atomically imports EIP-8559 v6 closed intervals and watermarks (0 RPMB writes on any failure).
/// Unlocks `HandoverLocked` slots ONLY upon verified `#13059` `H_handover` Ed25519 proof + pinned
/// `source_device_pk` + target-bound `transfer_id` + 48 B `AnchorV5(gen == 0, REVOKED)`.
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

    if !bool::from(req.genesis_validators_root.ct_eq(&vault.genesis_validators_root)) {
        return Err(TaError::PolicyViolation);
    }
    let entry = sdir.entry(req.slot_id).ok_or(TaError::UnknownValidator)?;
    let expected_pk = entry.xmss_pk.ok_or(TaError::InvalidScheme)?;
    let req_pk = req.xmss_pk.try_to_array().map_err(|_| TaError::InvalidFrame)?;
    if !bool::from(req_pk.ct_eq(&expected_pk)) {
        return Err(TaError::PolicyViolation);
    }
    if entry.role == Erc8517Role::Builder
        && (req.highest_block_slot.is_some()
            || req.highest_source_epoch.is_some()
            || req.highest_target_epoch.is_some()
            || !req.signed_blocks.is_empty()
            || !req.signed_attestations.is_empty())
    {
        return Err(TaError::PolicyViolation);
    }
    if !req.signed_blocks.is_empty() && req.highest_block_slot != req.signed_blocks.iter().map(|&(s, _)| s).max() {
        return Err(TaError::PolicyViolation);
    }
    let highest_vote = match (req.highest_source_epoch, req.highest_target_epoch) {
        (None, None) => None,
        (Some(s), Some(t)) if tz_v5::valid_vote(s, t) => Some((s, t)),
        _ => return Err(TaError::PolicyViolation),
    };
    if !req.signed_attestations.is_empty() {
        if req.signed_attestations.iter().any(|&(s, t, _)| !tz_v5::valid_vote(s, t)) {
            return Err(TaError::PolicyViolation);
        }
        let max_s = req.signed_attestations.iter().map(|&(s, _, _)| s).max().unwrap_or(0);
        let max_t = req.signed_attestations.iter().map(|&(_, t, _)| t).max().unwrap_or(0);
        if highest_vote != Some((max_s, max_t)) { return Err(TaError::PolicyViolation); }
    }

    let pairs: Vec<(u32, u32)> = req.closed_intervals.iter().map(|iv| (iv.first, iv.last)).collect();
    if req.frozen {
        verify_canonical_used_leaf_ranges(&pairs).map_err(|_| TaError::PolicyViolation)?;
    }
    let mut imported_closed = Closed::default();
    imported_closed.import(&pairs).ok_or(TaError::PolicyViolation)?;

    let (mode, cur_state) = swm.slot(req.slot_id).ok_or(TaError::UnknownValidator)?;
    let cold_slot = cold.slot(req.slot_id).ok_or(TaError::UnknownValidator)?;
    let is_locked = cold_slot.is_handover_locked();
    if (is_locked || req.require_verified_tombstone) && !req.frozen {
        return Err(TaError::PolicyViolation);
    }
    if !req.frozen
        && (req.source_init_id.is_some()
            || req.source_anchor_gen.is_some()
            || req.source_manifest_hash.is_some()
            || req.source_device_pk.is_some()
            || req.source_revocation_receipt.is_some()
            || req.handover_attestation_sig.is_some()
            || req.target_nonce.is_some())
    {
        return Err(TaError::PolicyViolation);
    }
    let need_tombstone = is_locked || req.require_verified_tombstone || req.frozen;
    let verified_audit = if need_tombstone {
        Some(verify_frozen_tombstone_proof(
            req, &vault.device_attest_pk(), is_locked, cold_slot.expected_source_device_pk,
            req_pk, &imported_closed, highest_vote,
        )?)
    } else {
        None
    };

    let cur_base = cold_slot.to_closed()?;
    let cur_u = Closed::expand_from_state(cur_state, mode, &cur_base).ok_or(TaError::StorageError)?;
    let bundle = HandoverBundle {
        version: req.format_version, gvr: req.genesis_validators_root, xmss_pk: req_pk,
        closed: imported_closed, highest_block_slot: req.highest_block_slot, highest_vote,
    };
    let (merged_closed, merged_block, merged_vote) = bundle
        .merge_anti_rollback(
            &vault.genesis_validators_root, &expected_pk, &cur_u, cur_state.block, cur_state.vote,
        )
        .map_err(|_| TaError::PolicyViolation)?;

    let mut next_state = cur_state;
    next_state.block = merged_block;
    next_state.vote = merged_vote;
    advance_cursors_past_closed(mode, &mut next_state, &merged_closed);

    let mut next_swm = swm.clone();
    next_swm.set_slot(req.slot_id, mode, next_state).ok_or(TaError::StorageError)?;
    let mut next_cold = cold.clone();
    let cs = next_cold.slot_mut(req.slot_id).ok_or(TaError::UnknownValidator)?;
    cs.set_closed(&merged_closed);
    cs.last_handover_transfer_id = Some(req.transfer_id);
    if is_locked {
        cs.handover_state = SlotHandoverState::UnlockedByTombstone;
        cs.expected_source_device_pk = None;
        cs.handover_audit = verified_audit;
    }

    let manifest_gen = store.commit_snapshot(storage, staged_vault, None, Some(next_swm), Some(next_cold))?;
    Ok(Eip8559ImportResponseV25 {
        slot_id: req.slot_id,
        merged_interval_count: merged_closed.len() as u8,
        manifest_gen,
        unlocked_handover_lock: is_locked,
        verified_tombstone: need_tombstone,
    })
}
