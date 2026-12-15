//! Crash-Atomic Group Commit Signing Path (`CMD_SIGN_BATCH`, Invariants I1, I3, I5).
//! Writes ONLY `tz_signer_swm_v4` once BEFORE computing or releasing any cryptographic output.

use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use tz_signer_wire::{
    Bytes32, Bytes48, ForkInfo, PqDutyPayload, SignBatchItem, SignBatchItemResult,
    SignBatchRequest, SignBatchResponse, SigningPayload, TaError, ValidatorSlotId, VrfWitness,
    XmssWitness, MAX_BATCH_SIZE, XMSS_V,
};

use crate::admin_sign::{sign_and_self_verify_xmss, verify_xmss_witness_and_resolve};
use crate::crypto::{bls, vrf};
use crate::fork::pq_consensus::{
    check_epoch_lease, check_payload_policy, map_pq_duty, IntraBootBurstGuard,
};
use crate::fork::ssz_root::{compute_payload_signing_root, SigningContext};
use crate::ledger::storage::{SecureStorage, StorageSlot};
use crate::ledger::xmss_region::HotLedger;
use crate::vault::VaultState;

enum PlannedSign {
    Bls { slot_id: ValidatorSlotId, signing_root: Bytes32 },
    Xmss {
        slot_id: ValidatorSlotId,
        leaf_index: u32,
        signing_root: Bytes32,
        randomizer: [u8; 16],
        digits: [u8; XMSS_V],
        witness: XmssWitness,
    },
    Vrf { slot_id: ValidatorSlotId, slot: u64 },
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
    let mut staged_ledger = l.clone();
    let mut staged_burst = burst.clone();
    let mut swm_dirty = false;
    let mut plan = Vec::with_capacity(req.items.len());

    for item in &req.items {
        let planned = match item {
            SignBatchItem::Bls { pubkey, payload } => {
                match stage_bls_item(v, &ctx, &mut staged_ledger, pubkey, payload) {
                    Ok((slot_id, signing_root, mutated)) => {
                        swm_dirty |= mutated;
                        PlannedSign::Bls { slot_id, signing_root }
                    }
                    Err(e) => PlannedSign::Rejected(e),
                }
            }
            SignBatchItem::Xmss { slot_id, duty, witness, c_offset } => {
                match stage_xmss_item(
                    v, &ctx, &mut staged_ledger, &mut staged_burst, *slot_id, duty, witness, *c_offset, now_ms,
                ) {
                    Ok((leaf_index, signing_root, randomizer, digits)) => {
                        swm_dirty = true;
                        PlannedSign::Xmss {
                            slot_id: *slot_id, leaf_index, signing_root, randomizer, digits, witness: witness.clone(),
                        }
                    }
                    Err((e, strike)) => {
                        swm_dirty |= strike;
                        PlannedSign::Rejected(e)
                    }
                }
            }
            SignBatchItem::Vrf { slot_id, fork_info, slot, witness } => {
                match stage_vrf_item(
                    v, spe, &mut staged_ledger, &mut staged_burst, *slot_id, fork_info, *slot, witness, now_ms,
                ) {
                    Ok(()) => {
                        swm_dirty = true;
                        PlannedSign::Vrf { slot_id: *slot_id, slot: *slot }
                    }
                    Err((e, strike)) => {
                        swm_dirty |= strike;
                        PlannedSign::Rejected(e)
                    }
                }
            }
        };
        plan.push(planned);
    }

    // Single write-ahead crash-atomic RPMB commit of `tz_signer_swm_v4` BEFORE any signing math!
    if swm_dirty {
        let swm_bytes = staged_ledger.encode();
        storage.commit_slot(StorageSlot::SlashingWatermarks, &swm_bytes).map_err(|_| TaError::StorageError)?;
        *l = staged_ledger;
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
            PlannedSign::Xmss { slot_id, leaf_index, signing_root, randomizer, digits, witness } => {
                let s = v.slot(slot_id).unwrap();
                match sign_and_self_verify_xmss(
                    &s.xmss_pk.unwrap(), s.xmss_seed.as_ref().unwrap(), leaf_index, &signing_root, randomizer, &digits, &witness,
                ) {
                    Ok(full) => SignBatchItemResult::XmssSignature { leaf_index, signature: full.to_vec(), signing_root },
                    Err(e) => SignBatchItemResult::Error(e),
                }
            }
            PlannedSign::Vrf { slot_id, slot } => {
                let s = v.slot(slot_id).unwrap();
                let secret = vrf::vrf_secret(s.vrf_seed.as_ref().unwrap(), &v.genesis_validators_root, slot);
                let output = vrf::vrf_output(&v.genesis_validators_root, slot, &secret);
                SignBatchItemResult::VrfReveal { slot, secret: *secret, output }
            }
        });
    }
    Ok(SignBatchResponse { results })
}

fn stage_bls_item(
    v: &VaultState,
    ctx: &SigningContext,
    staged_ledger: &mut HotLedger,
    pubkey: &Bytes48,
    payload: &SigningPayload,
) -> Result<(ValidatorSlotId, Bytes32, bool), TaError> {
    let &slot_id = v.bls_index.get(pubkey).ok_or(TaError::UnknownValidator)?;
    let idx = usize::from(slot_id.0);
    if v.slot(slot_id).and_then(|s| s.bls_sk.as_ref()).is_none() {
        return Err(TaError::InvalidScheme);
    }
    let rec = staged_ledger.records.get_mut(idx).ok_or(TaError::UnknownValidator)?;
    if rec.tombstone { return Err(TaError::ValidatorDisabled); }
    check_payload_policy(&v.genesis_validators_root, &v.genesis_fork_version, &v.policy, pubkey, payload)?;
    let signing_root = compute_payload_signing_root(payload, ctx).map_err(|_| TaError::InvalidFrame)?;
    let mut mutated = false;
    match payload {
        SigningPayload::Block { block, .. } => {
            rec.bls.check_and_update_block(block.slot).map_err(|_| TaError::SlashingViolation)?;
            mutated = true;
        }
        SigningPayload::BlockV2 { block, .. } => {
            rec.bls.check_and_update_block(block.slot()).map_err(|_| TaError::SlashingViolation)?;
            mutated = true;
        }
        SigningPayload::Attestation { attestation, .. } => {
            rec.bls.check_and_update_attestation(attestation.source.epoch, attestation.target.epoch)
                .map_err(|_| TaError::SlashingViolation)?;
            mutated = true;
        }
        _ => {}
    }
    Ok((slot_id, signing_root, mutated))
}

#[allow(clippy::too_many_arguments)]
fn stage_xmss_item(
    v: &VaultState,
    ctx: &SigningContext,
    staged_ledger: &mut HotLedger,
    staged_burst: &mut IntraBootBurstGuard,
    slot_id: ValidatorSlotId,
    duty: &PqDutyPayload,
    witness: &XmssWitness,
    c_offset: u32,
    now_ms: u64,
) -> Result<(u32, Bytes32, [u8; 16], [u8; XMSS_V]), (TaError, bool)> {
    let idx = usize::from(slot_id.0);
    let slot = v.slot(slot_id).ok_or((TaError::UnknownValidator, false))?;
    let rec = staged_ledger.records.get_mut(idx).ok_or((TaError::UnknownValidator, false))?;
    if rec.tombstone { return Err((TaError::ValidatorDisabled, false)); }
    if rec.is_dpa_locked() { return Err((TaError::ValidatorLockedDpa, false)); }
    let xmss_pk = slot.xmss_pk.ok_or((TaError::ValidatorPendingRoot, false))?;
    let xmss_seed = slot.xmss_seed.as_ref().ok_or((TaError::InvalidScheme, false))?;

    // 1. ForkMap + Policy + Lease + Burst + FFG Surround-Vote + Region Unused (0 secret access!).
    let mapped = map_pq_duty(
        &v.genesis_validators_root, ctx, &v.policy, &v.region_bounds, slot.bls_pk.as_ref(),
        duty, rec.region_2_gen_next, rec.region_3_bid_next,
    ).map_err(|e| (e, false))?;
    check_epoch_lease(&v.epoch_lease, mapped.epoch).map_err(|e| (e, false))?;
    staged_burst.check(slot_id, mapped.slot, now_ms).map_err(|e| (e, false))?;
    if rec.is_leaf_used_or_closed(mapped.leaf_index, &v.region_bounds) {
        return Err((TaError::LeafReuseViolation, false));
    }
    // Check PQ Gasper FFG surround-vote guard on candidate watermark BEFORE touching secrets (#197 #3)!
    let mut candidate_bls = rec.bls;
    if let Some((src, tgt)) = mapped.ffg_attestation {
        candidate_bls.check_and_update_attestation(src, tgt).map_err(|_| (TaError::SlashingViolation, false))?;
    }

    // 2. Strict Invariant I5: c_offset range -> top_sig (0 secrets) -> bottom_path (3-strike fuse!) -> resolve_r0!
    let (randomizer, digits) = verify_xmss_witness_and_resolve(
        &xmss_pk, xmss_seed, mapped.leaf_index, &mapped.signing_root, witness, c_offset, rec,
    )?;

    // 3. Stage LeafRegion + shared FFG watermark + burst anchor.
    rec.claim_xmss_leaf(mapped.region, mapped.leaf_index, &v.region_bounds)
        .map_err(|_| (TaError::LeafReuseViolation, false))?;
    rec.bls = candidate_bls;
    staged_burst.commit(slot_id, mapped.slot, now_ms);
    Ok((mapped.leaf_index, mapped.signing_root, randomizer, digits))
}

#[allow(clippy::too_many_arguments)]
fn stage_vrf_item(
    v: &VaultState,
    spe: u64,
    staged_ledger: &mut HotLedger,
    staged_burst: &mut IntraBootBurstGuard,
    slot_id: ValidatorSlotId,
    fork_info: &ForkInfo,
    slot_num: u64,
    witness: &VrfWitness,
    now_ms: u64,
) -> Result<(), (TaError, bool)> {
    if !bool::from(fork_info.genesis_validators_root.ct_eq(&v.genesis_validators_root)) {
        return Err((TaError::PolicyViolation, false));
    }
    let idx = usize::from(slot_id.0);
    let slot = v.slot(slot_id).ok_or((TaError::UnknownValidator, false))?;
    let rec = staged_ledger.records.get_mut(idx).ok_or((TaError::UnknownValidator, false))?;
    if rec.tombstone { return Err((TaError::ValidatorDisabled, false)); }
    if rec.is_dpa_locked() { return Err((TaError::ValidatorLockedDpa, false)); }
    let vrf_seed = slot.vrf_seed.as_ref().ok_or((TaError::InvalidScheme, false))?;
    let sealed_root = slot.vrf_root_for_chunk(witness.chunk_idx).ok_or((TaError::ValidatorPendingRoot, false))?;

    check_epoch_lease(&v.epoch_lease, slot_num / spe).map_err(|e| (e, false))?;
    staged_burst.check(slot_id, slot_num, now_ms).map_err(|e| (e, false))?;
    let mut candidate_vrf = rec.vrf;
    candidate_vrf.claim(slot_num).map_err(|_| (TaError::VrfReplayViolation, false))?;

    let leaf = vrf::vrf_public_leaf(vrf_seed, &v.genesis_validators_root, slot_num);
    if !vrf::verify_vrf_branch(witness.chunk_idx, slot_num, leaf, &witness.path, &sealed_root) {
        rec.record_witness_failure();
        return Err((TaError::InvalidWitness, true));
    }
    rec.vrf = candidate_vrf;
    staged_burst.commit(slot_id, slot_num, now_ms);
    Ok(())
}
