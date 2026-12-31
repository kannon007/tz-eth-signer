//! Native BLS12-381 `CMD_SIGN_BATCH` coexistence on a pure `V5CleanSlate` disk,
//! sharing `SwmTableV5` (84 B `TZSW\x05B`) and single-anchor `Anchor_v5` with V5 PQ.

use alloc::vec::Vec;
use tz_signer_wire::{
    SignBatchItem, SignBatchItemResult, SignBatchRequest, SignBatchResponse, SigningPayload,
    TaError, ValidatorSlotId, MAX_BATCH_SIZE,
};
use tz_v5::policy::Duty;

use crate::crypto::{bls, bls::BlsSecretKey};
use crate::fork::pq_consensus::{
    bls_payload_lease_slot, check_attestation_epoch_lease, check_epoch_lease, check_payload_policy,
};
use crate::fork::ssz_root::compute_payload_signing_root;
use crate::ledger::storage::SecureStorage;
use crate::v5_sign::persisted_high_slot_v5;
use crate::v5_store::V5CleanSlateStore;

pub fn execute_bls_batch_on_v5<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    req: &SignBatchRequest,
    now_ms: u64,
) -> Result<SignBatchResponse, TaError> {
    store.require_operational()?;
    if req.items.is_empty() || req.items.len() > MAX_BATCH_SIZE {
        return Err(TaError::BatchLimitExceeded);
    }
    if req
        .items
        .iter()
        .any(|it| !matches!(it, SignBatchItem::Bls { .. }))
    {
        return Err(TaError::InvalidScheme);
    }
    let vault = store.vault.as_ref().ok_or(TaError::NotInitialized)?;
    let sdir = store.sdir.as_ref().ok_or(TaError::NotInitialized)?;
    let swm = store.swm.as_ref().ok_or(TaError::NotInitialized)?;
    let cold = store.cold.as_ref().ok_or(TaError::NotInitialized)?;
    let ctx = vault.signing_context();
    let spe = vault.slots_per_epoch;
    let lease_min_slot = vault.epoch_lease.min_epoch.saturating_mul(spe);

    let mut staged_swm = swm.clone();
    let mut staged_burst = store.burst.clone();
    let mut swm_dirty = false;
    let mut burst_dirty = false;
    let mut plan: Vec<Result<(u8, [u8; 32]), TaError>> = Vec::with_capacity(req.items.len());

    for item in &req.items {
        let SignBatchItem::Bls { pubkey, payload } = item else {
            return Err(TaError::InvalidScheme);
        };
        let res = (|| -> Result<(u8, [u8; 32]), TaError> {
            let vslot = vault.slot_by_bls(pubkey).ok_or(TaError::UnknownValidator)?;
            let slot_id = vslot.slot_id;
            if vslot.bls_sk.is_none() {
                return Err(TaError::InvalidScheme);
            }
            let entry = sdir.entry(slot_id).ok_or(TaError::UnknownValidator)?;
            if entry.tombstoned {
                return Err(TaError::ValidatorDisabled);
            }
            if !entry.registered {
                return Err(TaError::UnknownValidator);
            }
            let cold_slot = cold.slot(slot_id).ok_or(TaError::UnknownValidator)?;
            if cold_slot.tombstoned {
                return Err(TaError::ValidatorDisabled);
            }
            if cold_slot.is_dpa_locked() {
                return Err(TaError::ValidatorLockedDpa);
            }
            if cold_slot.is_handover_locked() {
                return Err(TaError::ValidatorHandoverLocked);
            }
            check_payload_policy(
                &vault.genesis_validators_root,
                &vault.genesis_fork_version,
                &vault.policy_config,
                pubkey,
                payload,
            )?;
            let slot_epoch = bls_payload_lease_slot(payload, &vault.policy_config, spe)?;
            if let SigningPayload::Attestation { attestation, .. } = payload {
                check_attestation_epoch_lease(
                    &vault.epoch_lease,
                    attestation.source.epoch,
                    attestation.target.epoch,
                )?;
            } else if let Some((_, ep)) = slot_epoch {
                check_epoch_lease(&vault.epoch_lease, ep)?;
            }
            let signing_root =
                compute_payload_signing_root(payload, &ctx).map_err(|_| TaError::InvalidFrame)?;
            let (mode, mut state) = staged_swm.slot(slot_id).ok_or(TaError::UnknownValidator)?;
            let mut mutated = false;
            match payload {
                SigningPayload::Block { block, .. } => {
                    state
                        .protect(Duty::Block(block.slot))
                        .ok_or(TaError::SlashingViolation)?;
                    mutated = true;
                }
                SigningPayload::BlockV2 { block, .. } => {
                    state
                        .protect(Duty::Block(block.slot()))
                        .ok_or(TaError::SlashingViolation)?;
                    mutated = true;
                }
                SigningPayload::Attestation { attestation, .. } => {
                    state
                        .protect(Duty::Vote(
                            attestation.source.epoch,
                            attestation.target.epoch,
                        ))
                        .ok_or(TaError::SlashingViolation)?;
                    mutated = true;
                }
                _ => {}
            }
            if let Some((slot, _)) = slot_epoch {
                let vsid = ValidatorSlotId(u16::from(slot_id));
                let persisted_hi = persisted_high_slot_v5(swm, slot_id, spe);
                staged_burst.check(vsid, slot, persisted_hi, lease_min_slot, spe, false, now_ms)?;
                staged_burst.commit(vsid, slot, persisted_hi, lease_min_slot, spe, false, now_ms);
                burst_dirty = true;
            }
            if mutated {
                staged_swm
                    .set_slot(slot_id, mode, state)
                    .ok_or(TaError::StorageError)?;
                swm_dirty = true;
            }
            Ok((slot_id, signing_root))
        })();
        plan.push(res);
    }

    if swm_dirty {
        store.commit_snapshot(storage, None, None, Some(staged_swm), None)?;
    }
    if burst_dirty {
        store.burst = staged_burst;
    }

    let vault_ref = store.vault.as_ref().ok_or(TaError::StorageError)?;
    let mut results = Vec::with_capacity(plan.len());
    for entry in plan {
        results.push(match entry {
            Err(e) => SignBatchItemResult::Error(e),
            Ok((slot_id, signing_root)) => {
                let Some(vslot) = vault_ref.slot(slot_id) else {
                    results.push(SignBatchItemResult::Error(TaError::UnknownValidator));
                    continue;
                };
                let (Some(sk_bytes), Some(pk_bytes)) = (vslot.bls_sk, vslot.bls_pk) else {
                    results.push(SignBatchItemResult::Error(TaError::InvalidScheme));
                    continue;
                };
                match BlsSecretKey::from_bytes(&sk_bytes)
                    .and_then(|sk| sk.sign(&signing_root))
                {
                    Ok(sig) if bls::verify_signing_root(&pk_bytes, &signing_root, &sig) => {
                        SignBatchItemResult::BlsSignature {
                            signature: sig,
                            signing_root,
                        }
                    }
                    _ => SignBatchItemResult::Error(TaError::InvalidSignature),
                }
            }
        });
    }
    Ok(SignBatchResponse { results })
}
