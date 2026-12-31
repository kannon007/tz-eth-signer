//! Crash-Atomic Group Commit BLS Signing Path (`CMD_SIGN_BATCH`).
//! Writes ONLY `tz_signer_swm_v4` once BEFORE computing or releasing any BLS signature.

use alloc::vec::Vec;
use tz_signer_wire::{
    Bytes32, Bytes48, SignBatchItem, SignBatchItemResult, SignBatchRequest, SignBatchResponse,
    SigningPayload, TaError, ValidatorSlotId, MAX_BATCH_SIZE,
};

use crate::crypto::bls;
use crate::fork::pq_consensus::{
    bls_payload_lease_slot, check_epoch_lease, check_payload_policy, IntraBootBurstGuard,
};
use crate::fork::ssz_root::{compute_payload_signing_root, SigningContext};
use crate::ledger::storage::{SecureStorage, StorageSlot};
use crate::ledger::swm_codec::HotLedger;
use crate::vault::VaultState;

enum PlannedSign {
    Bls { slot_id: ValidatorSlotId, signing_root: Bytes32 },
    Rejected(TaError),
}

pub(crate) fn execute_sign_batch<S: SecureStorage>(
    v: &VaultState,
    l: &mut HotLedger,
    burst: &mut IntraBootBurstGuard,
    storage: &mut S,
    req: &SignBatchRequest,
    now_ms: u64,
) -> Result<SignBatchResponse, TaError> {
    if req.items.is_empty() || req.items.len() > MAX_BATCH_SIZE {
        return Err(TaError::BatchLimitExceeded);
    }
    let ctx = v.signing_context();
    let spe = v.policy.preset.slots_per_epoch();
    let lease_min_slot = v.epoch_lease.min_epoch.saturating_mul(spe);
    let mut staged_ledger = l.clone();
    let mut staged_burst = burst.clone();
    let mut swm_dirty = false;
    let mut burst_dirty = false;
    let mut plan = Vec::with_capacity(req.items.len());

    for item in &req.items {
        let planned = match item {
            SignBatchItem::Bls { pubkey, payload } => match stage_bls_item(
                v,
                l,
                &ctx,
                spe,
                lease_min_slot,
                &mut staged_ledger,
                &mut staged_burst,
                pubkey,
                payload,
                now_ms,
            ) {
                Ok((slot_id, signing_root, mutated, burst_mutated)) => {
                    swm_dirty |= mutated;
                    burst_dirty |= burst_mutated;
                    PlannedSign::Bls { slot_id, signing_root }
                }
                Err(e) => PlannedSign::Rejected(e),
            },
        };
        plan.push(planned);
    }

    // Single write-ahead crash-atomic RPMB commit of `tz_signer_swm_v4` BEFORE any signing math!
    if swm_dirty {
        let swm_bytes = staged_ledger.encode();
        storage
            .commit_slot(StorageSlot::SlashingWatermarks, &swm_bytes)
            .map_err(|_| TaError::StorageError)?;
        *l = staged_ledger;
    }
    if burst_dirty {
        *burst = staged_burst;
    }

    let mut results = Vec::with_capacity(plan.len());
    for p in plan {
        results.push(match p {
            PlannedSign::Rejected(e) => SignBatchItemResult::Error(e),
            PlannedSign::Bls { slot_id, signing_root } => {
                let s = v.slot(slot_id).unwrap();
                match s.bls_sk.as_ref().and_then(|sk| sk.sign(&signing_root).ok()) {
                    Some(sig) if bls::verify_signing_root(&s.bls_pk.unwrap(), &signing_root, &sig) => {
                        SignBatchItemResult::BlsSignature { signature: sig, signing_root }
                    }
                    _ => SignBatchItemResult::Error(TaError::InvalidSignature),
                }
            }
        });
    }
    Ok(SignBatchResponse { results })
}

#[allow(clippy::too_many_arguments)]
fn stage_bls_item(
    v: &VaultState,
    committed_ledger: &HotLedger,
    ctx: &SigningContext,
    spe: u64,
    lease_min_slot: u64,
    staged_ledger: &mut HotLedger,
    staged_burst: &mut IntraBootBurstGuard,
    pubkey: &Bytes48,
    payload: &SigningPayload,
    now_ms: u64,
) -> Result<(ValidatorSlotId, Bytes32, bool, bool), TaError> {
    let &slot_id = v.bls_index.get(pubkey).ok_or(TaError::UnknownValidator)?;
    let idx = usize::from(slot_id.0);
    if v.slot(slot_id).and_then(|s| s.bls_sk.as_ref()).is_none() {
        return Err(TaError::InvalidScheme);
    }
    let persisted_hi = committed_ledger
        .records
        .get(idx)
        .and_then(|r| r.persisted_high_slot(spe));
    let rec = staged_ledger.records.get_mut(idx).ok_or(TaError::UnknownValidator)?;
    if rec.tombstone {
        return Err(TaError::ValidatorDisabled);
    }
    if rec.pq_recovery_locked {
        return Err(TaError::PolicyViolation);
    }
    check_payload_policy(
        &v.genesis_validators_root,
        &v.genesis_fork_version,
        &v.policy,
        pubkey,
        payload,
    )?;
    let slot_epoch = bls_payload_lease_slot(payload, &v.policy, spe)?;
    if let Some((_, ep)) = slot_epoch {
        check_epoch_lease(&v.epoch_lease, ep)?;
    }
    let signing_root =
        compute_payload_signing_root(payload, ctx).map_err(|_| TaError::InvalidFrame)?;
    let mut candidate_bls = rec.bls;
    let mut mutated = false;
    match payload {
        SigningPayload::Block { block, .. } => {
            candidate_bls
                .check_and_update_block(block.slot)
                .map_err(|_| TaError::SlashingViolation)?;
            mutated = true;
        }
        SigningPayload::BlockV2 { block, .. } => {
            candidate_bls
                .check_and_update_block(block.slot())
                .map_err(|_| TaError::SlashingViolation)?;
            mutated = true;
        }
        SigningPayload::Attestation { attestation, .. } => {
            candidate_bls
                .check_and_update_attestation(attestation.source.epoch, attestation.target.epoch)
                .map_err(|_| TaError::SlashingViolation)?;
            mutated = true;
        }
        _ => {}
    }
    let mut burst_mutated = false;
    if let Some((slot, _)) = slot_epoch {
        staged_burst.check(slot_id, slot, persisted_hi, lease_min_slot, spe, false, now_ms)?;
        staged_burst.commit(slot_id, slot, persisted_hi, lease_min_slot, spe, false, now_ms);
        burst_mutated = true;
    }
    rec.bls = candidate_bls;
    Ok((slot_id, signing_root, mutated, burst_mutated))
}
