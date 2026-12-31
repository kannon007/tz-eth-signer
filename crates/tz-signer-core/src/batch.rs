//! Crash-Atomic Group Commit Signing Path (`CMD_SIGN_BATCH`, Invariants I1, I3, I5).
//! Writes ONLY `tz_signer_swm_v4` once BEFORE computing or releasing any cryptographic output.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use tz_signer_wire::{
    Bytes32, Bytes48, ForkInfo, LeafRegionId, SignBatchItem, SignBatchItemResult,
    SignBatchRequest, SignBatchResponse, SignBatchXmssItem, SigningPayload, TaError,
    ValidatorSlotId, VrfWitness, XmssWitness, MAX_BATCH_SIZE, XMSS_V,
};

use crate::admin_sign::{sign_and_self_verify_xmss, verify_xmss_witness_and_resolve};
use crate::crypto::{bls, vrf};
use crate::fork::pq_consensus::{
    bls_payload_lease_slot, check_epoch_lease, check_payload_policy, map_pq_duty,
    IntraBootBurstGuard,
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
    r0_counts: &mut BTreeMap<(ValidatorSlotId, u32), u8>,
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
    let mut consumed_leaves = Vec::new();

    for item in &req.items {
        let planned = match item {
            SignBatchItem::Bls { pubkey, payload } => {
                match stage_bls_item(
                    v, l, &ctx, spe, lease_min_slot, &mut staged_ledger, &mut staged_burst,
                    pubkey, payload, now_ms,
                ) {
                    Ok((slot_id, signing_root, mutated, burst_mutated)) => {
                        swm_dirty |= mutated;
                        burst_dirty |= burst_mutated;
                        PlannedSign::Bls { slot_id, signing_root }
                    }
                    Err(e) => PlannedSign::Rejected(e),
                }
            }
            SignBatchItem::Xmss(x) => {
                let persisted_hi = l
                    .records
                    .get(usize::from(x.slot_id.0))
                    .and_then(|r| r.persisted_high_slot(&v.region_bounds, spe));
                match stage_xmss_item(
                    v, &ctx, spe, persisted_hi, lease_min_slot, &mut staged_ledger,
                    &mut staged_burst, x, now_ms,
                ) {
                    Ok((leaf_index, signing_root, randomizer, digits)) => {
                        swm_dirty = true;
                        burst_dirty = true;
                        consumed_leaves.push((x.slot_id, leaf_index));
                        PlannedSign::Xmss {
                            slot_id: x.slot_id, leaf_index, signing_root, randomizer, digits,
                            witness: x.witness.clone(),
                        }
                    }
                    Err((e, strike)) => {
                        swm_dirty |= strike;
                        PlannedSign::Rejected(e)
                    }
                }
            }
            SignBatchItem::Vrf { slot_id, fork_info, slot, witness } => {
                let persisted_hi = l
                    .records
                    .get(usize::from(slot_id.0))
                    .and_then(|r| r.persisted_high_slot(&v.region_bounds, spe));
                match stage_vrf_item(
                    v, spe, persisted_hi, lease_min_slot, &mut staged_ledger, &mut staged_burst,
                    *slot_id, fork_info, *slot, witness, now_ms,
                ) {
                    Ok(()) => {
                        swm_dirty = true;
                        burst_dirty = true;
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
        for key in consumed_leaves {
            r0_counts.remove(&key);
        }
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
        .and_then(|r| r.persisted_high_slot(&v.region_bounds, spe));
    let rec = staged_ledger.records.get_mut(idx).ok_or(TaError::UnknownValidator)?;
    if rec.tombstone { return Err(TaError::ValidatorDisabled); }
    if rec.pq_recovery_locked { return Err(TaError::PolicyViolation); }
    check_payload_policy(&v.genesis_validators_root, &v.genesis_fork_version, &v.policy, pubkey, payload)?;
    // H2 & H6 & M12: Enforce EpochLease + IntraBootBurstGuard on slot/epoch-bearing BLS duties
    // so a compromised REE cannot jump `highest_block_slot`/`highest_target_epoch` to `lease_max_slot` at t=0.
    let slot_epoch = bls_payload_lease_slot(payload, &v.policy, spe)?;
    if let Some((_, ep)) = slot_epoch {
        check_epoch_lease(&v.epoch_lease, ep)?;
    }
    let signing_root = compute_payload_signing_root(payload, ctx).map_err(|_| TaError::InvalidFrame)?;
    let mut candidate_bls = rec.bls;
    let mut mutated = false;
    match payload {
        SigningPayload::Block { block, .. } => {
            candidate_bls.check_and_update_block(block.slot).map_err(|_| TaError::SlashingViolation)?;
            mutated = true;
        }
        SigningPayload::BlockV2 { block, .. } => {
            candidate_bls.check_and_update_block(block.slot()).map_err(|_| TaError::SlashingViolation)?;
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

#[allow(clippy::too_many_arguments)]
fn stage_xmss_item(
    v: &VaultState,
    ctx: &SigningContext,
    spe: u64,
    persisted_hi: Option<u64>,
    lease_min_slot: u64,
    staged_ledger: &mut HotLedger,
    staged_burst: &mut IntraBootBurstGuard,
    item: &SignBatchXmssItem,
    now_ms: u64,
) -> Result<(u32, Bytes32, [u8; 16], [u8; XMSS_V]), (TaError, bool)> {
    let slot_id = item.slot_id;
    let idx = usize::from(slot_id.0);
    let slot = v.slot(slot_id).ok_or((TaError::UnknownValidator, false))?;
    let rec = staged_ledger.records.get_mut(idx).ok_or((TaError::UnknownValidator, false))?;
    if rec.tombstone { return Err((TaError::ValidatorDisabled, false)); }
    if rec.pq_recovery_locked { return Err((TaError::PolicyViolation, false)); }
    if rec.is_dpa_locked() { return Err((TaError::ValidatorLockedDpa, false)); }
    let xmss_pk = slot.xmss_pk.ok_or((TaError::ValidatorPendingRoot, false))?;
    let xmss_seed = slot.xmss_seed.as_ref().ok_or((TaError::InvalidScheme, false))?;

    // 1. ForkMap + Cursor Skew + Lease + Region Unused + Shared BLS/PQ Slashing + Burst (0 secret access!).
    let mapped = map_pq_duty(
        &v.genesis_validators_root, ctx, &v.policy, &v.region_bounds, slot.bls_pk.as_ref(),
        &item.duty, rec.region_2_gen_next, rec.region_3_bid_next,
    ).map_err(|e| (e, false))?;
    // C6: Reject host/TA sequential cursor skew cleanly with 0 DPA strikes before witness checks.
    if item.expected_leaf_index.is_some_and(|exp| exp != mapped.leaf_index) {
        return Err((TaError::CursorMismatch, false));
    }
    check_epoch_lease(&v.epoch_lease, mapped.epoch).map_err(|e| (e, false))?;
    if rec.is_leaf_used_or_closed(mapped.leaf_index, &v.region_bounds) {
        return Err((TaError::LeafReuseViolation, false));
    }
    // Check shared FFG surround-vote & dual-mode block slot watermarks BEFORE touching secrets (H6)!
    let mut candidate_bls = rec.bls;
    if let Some((src, tgt)) = mapped.ffg_attestation {
        candidate_bls.check_and_update_attestation(src, tgt).map_err(|_| (TaError::SlashingViolation, false))?;
    }
    if let Some(blk_slot) = mapped.block_slot {
        candidate_bls.check_and_update_block(blk_slot).map_err(|_| (TaError::SlashingViolation, false))?;
    }
    let is_seq = matches!(mapped.region, LeafRegionId::General | LeafRegionId::BuilderBid);
    staged_burst
        .check(slot_id, mapped.slot, persisted_hi, lease_min_slot, spe, is_seq, now_ms)
        .map_err(|e| (e, false))?;

    // 2. Strict Invariant I5: c_offset range -> top_sig (0 secrets) -> bottom_path (3-strike fuse!) -> resolve_r0 (3-strike fuse!)
    let (randomizer, digits) = verify_xmss_witness_and_resolve(
        &xmss_pk, xmss_seed, mapped.leaf_index, &mapped.signing_root, &item.witness, item.c_offset, rec,
    )?;

    // 3. Stage LeafRegion + shared FFG/block watermarks + burst anchor.
    rec.claim_xmss_leaf(mapped.region, mapped.leaf_index, &v.region_bounds)
        .map_err(|_| (TaError::LeafReuseViolation, false))?;
    rec.bls = candidate_bls;
    staged_burst.commit(slot_id, mapped.slot, persisted_hi, lease_min_slot, spe, is_seq, now_ms);
    Ok((mapped.leaf_index, mapped.signing_root, randomizer, digits))
}

#[allow(clippy::too_many_arguments)]
fn stage_vrf_item(
    v: &VaultState,
    spe: u64,
    persisted_hi: Option<u64>,
    lease_min_slot: u64,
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
    if rec.pq_recovery_locked { return Err((TaError::PolicyViolation, false)); }
    if rec.is_dpa_locked() { return Err((TaError::ValidatorLockedDpa, false)); }
    let vrf_seed = slot.vrf_seed.as_ref().ok_or((TaError::InvalidScheme, false))?;
    let sealed_root = slot.vrf_root_for_chunk(witness.chunk_idx).ok_or((TaError::ValidatorPendingRoot, false))?;

    check_epoch_lease(&v.epoch_lease, slot_num / spe).map_err(|e| (e, false))?;
    let mut candidate_vrf = rec.vrf;
    candidate_vrf.claim(slot_num).map_err(|_| (TaError::VrfReplayViolation, false))?;
    staged_burst
        .check(slot_id, slot_num, persisted_hi, lease_min_slot, spe, false, now_ms)
        .map_err(|e| (e, false))?;

    let leaf = vrf::vrf_public_leaf(vrf_seed, &v.genesis_validators_root, slot_num);
    if !vrf::verify_vrf_branch(witness.chunk_idx, slot_num, leaf, &witness.path, &sealed_root) {
        rec.record_witness_failure();
        return Err((TaError::InvalidWitness, true));
    }
    rec.vrf = candidate_vrf;
    staged_burst.commit(slot_id, slot_num, persisted_hi, lease_min_slot, spe, false, now_ms);
    Ok(())
}
