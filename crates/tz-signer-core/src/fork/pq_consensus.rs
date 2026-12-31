//! Pluggable PQ Consensus Fork Adapters (`PqGasper8530` / `PqOrbit`), BLS/PQ Policy Guard,
//! `EpochLease` checker, and intra-boot `CNTPCT_EL0` slot-advancement burst limiter (Invariant I3).

use subtle::ConstantTimeEq;
use tz_signer_wire::{
    AggregateAndProofV2Data, Bytes20, Bytes48, EpochLease, ForkName, LeafRegionBounds,
    LeafRegionId, PolicyConfig, PqConsensusMode, PqDutyPayload, Root, SigningPayload, TaError,
};

pub use crate::fork::burst::{
    IntraBootBurstGuard, BOOT_SLOT_ALLOWANCE, INITIAL_ONBOARDING_EPOCHS, MS_PER_ADVANCED_SLOT,
    MS_PER_SEQ_DUTY, SEQ_DUTY_BURST_ALLOWANCE,
};

use crate::fork::ssz_root::{
    compute_domain, compute_fork_version, compute_signing_root,
    hash_tree_root_aggregate_and_proof_electra, hash_tree_root_aggregate_and_proof_gloas,
    hash_tree_root_aggregate_and_proof_phase0, hash_tree_root_attestation_data,
    hash_tree_root_beacon_block_header, hash_tree_root_contribution_and_proof,
    hash_tree_root_execution_payload_bid_gloas, hash_tree_root_validator_registration,
    hash_tree_root_voluntary_exit, SigningContext, DOMAIN_AGGREGATE_AND_PROOF,
    DOMAIN_APPLICATION_BUILDER, DOMAIN_BEACON_ATTESTER, DOMAIN_BEACON_BUILDER,
    DOMAIN_BEACON_PROPOSER, DOMAIN_CONTRIBUTION_AND_PROOF, DOMAIN_SYNC_COMMITTEE,
    DOMAIN_VOLUNTARY_EXIT, ZERO_ROOT,
};

/// Result of mapping a structured PQ duty through Layer 4 into Layer 2 (`LeafRegionId`, `leaf_index`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqDutyMapping {
    pub signing_root: Root,
    pub region: LeafRegionId,
    pub leaf_index: u32,
    pub epoch: u64,
    /// Verified consensus slot for burst guard (strictly consistent with `epoch` and `EpochLease`).
    pub slot: u64,
    /// Optional FFG `(source_epoch, target_epoch)` checked against shared 24B surround-vote watermarks.
    pub ffg_attestation: Option<(u64, u64)>,
    /// Optional block proposal slot checked against shared `rec.bls.highest_block_slot` (H6).
    pub block_slot: Option<u64>,
}

#[inline]
pub fn check_epoch_lease(lease: &EpochLease, epoch: u64) -> Result<(), TaError> {
    if epoch < lease.min_epoch || epoch > lease.max_epoch { Err(TaError::LeaseViolation) } else { Ok(()) }
}

/// Source-floor fencing for FFG attestations: requires both `source_epoch >= lease.min_epoch`
/// and `lease.min_epoch <= target_epoch <= lease.max_epoch` (prevents surround-vote anchoring
/// below a freshly rotated lease floor).
#[inline]
pub fn check_attestation_epoch_lease(
    lease: &EpochLease,
    source_epoch: u64,
    target_epoch: u64,
) -> Result<(), TaError> {
    if source_epoch < lease.min_epoch
        || target_epoch < lease.min_epoch
        || target_epoch > lease.max_epoch
    {
        Err(TaError::LeaseViolation)
    } else {
        Ok(())
    }
}

fn check_fee_and_gas(policy: &PolicyConfig, addr: &Bytes20, gas: u64) -> Result<(), TaError> {
    if !policy.allow_any_fee_recipient
        && !policy.fee_recipient_allowlist.iter().any(|a| bool::from(a.ct_eq(addr)))
    {
        return Err(TaError::PolicyViolation);
    }
    if gas == 0 || gas > policy.max_gas_limit {
        return Err(TaError::PolicyViolation);
    }
    Ok(())
}

pub fn check_payload_policy(
    gvr: &Root,
    genesis_fork_version: &[u8; 4],
    policy: &PolicyConfig,
    signing_pubkey: &Bytes48,
    payload: &SigningPayload,
) -> Result<(), TaError> {
    if let Some(fi) = payload.fork_info() {
        if !bool::from(fi.genesis_validators_root.ct_eq(gvr)) {
            return Err(TaError::PolicyViolation);
        }
    }
    match payload {
        SigningPayload::Deposit { deposit } => {
            if !policy.allow_deposit
                || !bool::from(deposit.genesis_fork_version.ct_eq(genesis_fork_version))
                || !bool::from(deposit.pubkey.ct_eq(signing_pubkey))
            {
                return Err(TaError::PolicyViolation);
            }
            Ok(())
        }
        SigningPayload::VoluntaryExit { .. } => {
            if !policy.allow_voluntary_exit { Err(TaError::PolicyViolation) } else { Ok(()) }
        }
        SigningPayload::ValidatorRegistration { validator_registration: vr } => {
            if !bool::from(vr.pubkey.ct_eq(signing_pubkey)) { return Err(TaError::PolicyViolation); }
            check_fee_and_gas(policy, &vr.fee_recipient, vr.gas_limit)
        }
        SigningPayload::ExecutionPayloadBid { data, .. } => {
            check_fee_and_gas(policy, &data.fee_recipient, data.gas_limit)
        }
        SigningPayload::ExecutionPayloadEnvelope { data, .. } => {
            check_fee_and_gas(policy, &data.payload.fee_recipient, data.payload.gas_limit)
        }
        SigningPayload::ProposerPreferences { data, .. } => {
            check_fee_and_gas(policy, &data.fee_recipient, data.target_gas_limit)
        }
        SigningPayload::BuilderRequestAuth { .. } => {
            if !policy.allow_builder_request_auth { Err(TaError::PolicyViolation) } else { Ok(()) }
        }
        _ => Ok(()),
    }
}

/// Validates slot/epoch consistency on BLS payloads and returns `(slot, epoch)` to enforce against
/// `EpochLease` and `IntraBootBurstGuard` (`None` only for timeless `Deposit` or `ValidatorRegistration` without `genesis_time`).
pub fn bls_payload_lease_slot(
    payload: &SigningPayload,
    policy: &PolicyConfig,
    spe: u64,
) -> Result<Option<(u64, u64)>, TaError> {
    match payload {
        SigningPayload::AggregationSlot { slot, .. } => Ok(Some((*slot, *slot / spe))),
        SigningPayload::AggregateAndProof { aggregate_and_proof: aap, .. } => {
            let d = &aap.aggregate.data;
            if d.slot / spe != d.target.epoch { return Err(TaError::PolicyViolation); }
            Ok(Some((d.slot, d.target.epoch)))
        }
        SigningPayload::AggregateAndProofV2 { aggregate_and_proof, .. } => {
            let d = match aggregate_and_proof.as_ref() {
                AggregateAndProofV2Data::Phase0(aap) => &aap.aggregate.data,
                AggregateAndProofV2Data::Electra(aap) => &aap.aggregate.data,
            };
            if d.slot / spe != d.target.epoch { return Err(TaError::PolicyViolation); }
            Ok(Some((d.slot, d.target.epoch)))
        }
        SigningPayload::Attestation { attestation, .. } => {
            if attestation.slot / spe != attestation.target.epoch { return Err(TaError::PolicyViolation); }
            Ok(Some((attestation.slot, attestation.target.epoch)))
        }
        SigningPayload::Block { block, .. } => Ok(Some((block.slot, block.slot / spe))),
        SigningPayload::BlockV2 { block, .. } => {
            let s = block.slot();
            Ok(Some((s, s / spe)))
        }
        SigningPayload::RandaoReveal { epoch, .. } => Ok(Some((epoch.saturating_mul(spe), *epoch))),
        SigningPayload::VoluntaryExit { voluntary_exit, .. } => {
            Ok(Some((voluntary_exit.epoch.saturating_mul(spe), voluntary_exit.epoch)))
        }
        SigningPayload::SyncCommitteeMessage { sync_committee_message, .. } => {
            let s = sync_committee_message.slot;
            Ok(Some((s, s / spe)))
        }
        SigningPayload::SyncCommitteeSelectionProof { sync_aggregator_selection_data, .. } => {
            let s = sync_aggregator_selection_data.slot;
            Ok(Some((s, s / spe)))
        }
        SigningPayload::SyncCommitteeContributionAndProof { contribution_and_proof, .. } => {
            let s = contribution_and_proof.contribution.slot;
            Ok(Some((s, s / spe)))
        }
        SigningPayload::ExecutionPayloadBid { data, .. } => Ok(Some((data.slot, data.slot / spe))),
        SigningPayload::ExecutionPayloadEnvelope { data, .. } => {
            let s = data.payload.slot_number;
            Ok(Some((s, s / spe)))
        }
        SigningPayload::PayloadAttestationMessage { data, .. } => Ok(Some((data.slot, data.slot / spe))),
        SigningPayload::ProposerPreferences { data, .. } => {
            let s = data.proposal_slot;
            Ok(Some((s, s / spe)))
        }
        SigningPayload::BuilderRequestAuth { data, .. } => Ok(Some((data.slot, data.slot / spe))),
        SigningPayload::ValidatorRegistration { validator_registration: vr } => {
            if let Some(gt) = policy.genesis_time {
                let elapsed = vr.timestamp.checked_sub(gt).ok_or(TaError::LeaseViolation)?;
                let slot = elapsed / policy.preset.seconds_per_slot();
                Ok(Some((slot, slot / spe)))
            } else {
                Ok(None)
            }
        }
        SigningPayload::Deposit { .. } => Ok(None),
    }
}

/// Returns only the lease epoch for a BLS payload (delegates to `bls_payload_lease_slot`).
pub fn bls_payload_lease_epoch(
    payload: &SigningPayload,
    policy: &PolicyConfig,
    spe: u64,
) -> Result<Option<u64>, TaError> {
    Ok(bls_payload_lease_slot(payload, policy, spe)?.map(|(_, ep)| ep))
}

/// Maps a structured Post-Quantum `PqDutyPayload` to its in-TA SSZ signing root, `LeafRegionId`,
/// deterministic `leaf_index`, and FFG surround-vote tuple (ZERO blind signing).
#[allow(clippy::too_many_arguments)]
pub fn map_pq_duty(
    gvr: &Root,
    ctx: &SigningContext,
    policy: &PolicyConfig,
    bounds: &[LeafRegionBounds; 4],
    bls_pubkey: Option<&Bytes48>,
    duty: &PqDutyPayload,
    gen_next: u32,
    bid_next: u32,
) -> Result<PqDutyMapping, TaError> {
    if let Some(fi) = duty.fork_info() {
        if !bool::from(fi.genesis_validators_root.ct_eq(gvr)) {
            return Err(TaError::PolicyViolation);
        }
    }
    let spe = ctx.preset.slots_per_epoch();
    let stride: u64 = match policy.pq_mode {
        PqConsensusMode::PqGasper8530 | PqConsensusMode::PqOrbit => 4,
    };

    match duty {
        PqDutyPayload::Attestation { fork_info, attestation } => {
            let (src, tgt) = (attestation.source.epoch, attestation.target.epoch);
            if src > tgt || (src == tgt && tgt > 0) {
                return Err(TaError::SlashingViolation);
            }
            if attestation.slot / spe != tgt {
                return Err(TaError::PolicyViolation);
            }
            let fv = compute_fork_version(&fork_info.fork, tgt);
            let domain = compute_domain(DOMAIN_BEACON_ATTESTER, fv, fork_info.genesis_validators_root);
            let obj_root = hash_tree_root_attestation_data(attestation).map_err(|_| TaError::InvalidFrame)?;
            let b = bounds[LeafRegionId::Attestation as usize];
            let leaf_index = b
                .start
                .checked_add(u32::try_from(tgt).map_err(|_| TaError::PolicyViolation)?)
                .filter(|&l| l < b.end)
                .ok_or(TaError::PolicyViolation)?;
            Ok(PqDutyMapping {
                signing_root: compute_signing_root(obj_root, domain),
                region: LeafRegionId::Attestation,
                leaf_index,
                epoch: tgt,
                slot: attestation.slot,
                ffg_attestation: Some((src, tgt)),
                block_slot: None,
            })
        }
        PqDutyPayload::BlockProposal { fork_info, header } => {
            let epoch = header.slot / spe;
            let domain = compute_domain(DOMAIN_BEACON_PROPOSER, compute_fork_version(&fork_info.fork, epoch), fork_info.genesis_validators_root);
            let obj_root = hash_tree_root_beacon_block_header(header).map_err(|_| TaError::InvalidFrame)?;
            Ok(PqDutyMapping {
                signing_root: compute_signing_root(obj_root, domain),
                region: LeafRegionId::SlotDuty,
                leaf_index: slot_duty_leaf(bounds[1], header.slot, stride, 0)?,
                epoch,
                slot: header.slot,
                ffg_attestation: None,
                block_slot: Some(header.slot),
            })
        }
        PqDutyPayload::SyncCommittee { fork_info, data } => {
            let epoch = data.slot / spe;
            let domain = compute_domain(DOMAIN_SYNC_COMMITTEE, compute_fork_version(&fork_info.fork, epoch), fork_info.genesis_validators_root);
            Ok(PqDutyMapping {
                signing_root: compute_signing_root(data.beacon_block_root, domain),
                region: LeafRegionId::SlotDuty,
                leaf_index: slot_duty_leaf(bounds[1], data.slot, stride, 1)?,
                epoch,
                slot: data.slot,
                ffg_attestation: None,
                block_slot: None,
            })
        }
        PqDutyPayload::AggregateAndProof { fork_info, version, aggregate_and_proof } => {
            let (slot, epoch, obj_root) = match (version, aggregate_and_proof.as_ref()) {
                (ForkName::Phase0 | ForkName::Altair | ForkName::Bellatrix | ForkName::Capella | ForkName::Deneb, AggregateAndProofV2Data::Phase0(aap)) => {
                    (aap.aggregate.data.slot, aap.aggregate.data.target.epoch, hash_tree_root_aggregate_and_proof_phase0(aap).map_err(|_| TaError::InvalidFrame)?)
                }
                (ForkName::Electra | ForkName::Fulu, AggregateAndProofV2Data::Electra(aap)) => {
                    (aap.aggregate.data.slot, aap.aggregate.data.target.epoch, hash_tree_root_aggregate_and_proof_electra(aap, ctx.preset).map_err(|_| TaError::InvalidFrame)?)
                }
                (ForkName::Gloas, AggregateAndProofV2Data::Electra(aap)) => {
                    (aap.aggregate.data.slot, aap.aggregate.data.target.epoch, hash_tree_root_aggregate_and_proof_gloas(aap, ctx.preset).map_err(|_| TaError::InvalidFrame)?)
                }
                _ => return Err(TaError::InvalidFrame),
            };
            if slot / spe != epoch {
                return Err(TaError::PolicyViolation);
            }
            let domain = compute_domain(DOMAIN_AGGREGATE_AND_PROOF, compute_fork_version(&fork_info.fork, epoch), fork_info.genesis_validators_root);
            Ok(PqDutyMapping {
                signing_root: compute_signing_root(obj_root, domain),
                region: LeafRegionId::SlotDuty,
                leaf_index: slot_duty_leaf(bounds[1], slot, stride, 2)?,
                epoch,
                slot,
                ffg_attestation: None,
                block_slot: None,
            })
        }
        PqDutyPayload::SyncCommitteeContributionAndProof { fork_info, contribution_and_proof } => {
            let slot = contribution_and_proof.contribution.slot;
            let epoch = slot / spe;
            let domain = compute_domain(DOMAIN_CONTRIBUTION_AND_PROOF, compute_fork_version(&fork_info.fork, epoch), fork_info.genesis_validators_root);
            let obj_root = hash_tree_root_contribution_and_proof(contribution_and_proof, ctx.preset).map_err(|_| TaError::InvalidFrame)?;
            Ok(PqDutyMapping {
                signing_root: compute_signing_root(obj_root, domain),
                region: LeafRegionId::SlotDuty,
                leaf_index: slot_duty_leaf(bounds[1], slot, stride, 3)?,
                epoch,
                slot,
                ffg_attestation: None,
                block_slot: None,
            })
        }
        PqDutyPayload::BuilderBid { fork_info, version, data } => {
            if *version != ForkName::Gloas { return Err(TaError::InvalidFrame); }
            check_fee_and_gas(policy, &data.fee_recipient, data.gas_limit)?;
            let epoch = data.slot / spe;
            let domain = compute_domain(DOMAIN_BEACON_BUILDER, compute_fork_version(&fork_info.fork, epoch), fork_info.genesis_validators_root);
            let obj_root = hash_tree_root_execution_payload_bid_gloas(data).map_err(|_| TaError::InvalidFrame)?;
            if bid_next < bounds[3].start || bid_next >= bounds[3].end { return Err(TaError::LeafReuseViolation); }
            Ok(PqDutyMapping {
                signing_root: compute_signing_root(obj_root, domain),
                region: LeafRegionId::BuilderBid,
                leaf_index: bid_next,
                epoch,
                slot: data.slot,
                ffg_attestation: None,
                block_slot: None,
            })
        }
        PqDutyPayload::ValidatorRegistration { validator_registration: vr } => {
            let bpk = bls_pubkey.ok_or(TaError::PolicyViolation)?;
            if !bool::from(vr.pubkey.ct_eq(bpk)) { return Err(TaError::PolicyViolation); }
            check_fee_and_gas(policy, &vr.fee_recipient, vr.gas_limit)?;
            let gt = policy.genesis_time.ok_or(TaError::PolicyViolation)?;
            let elapsed = vr.timestamp.checked_sub(gt).ok_or(TaError::LeaseViolation)?;
            let slot = elapsed / ctx.preset.seconds_per_slot();
            let epoch = slot / spe;
            let domain = compute_domain(DOMAIN_APPLICATION_BUILDER, ctx.genesis_fork_version, ZERO_ROOT);
            let obj_root = hash_tree_root_validator_registration(vr).map_err(|_| TaError::InvalidFrame)?;
            Ok(PqDutyMapping {
                signing_root: compute_signing_root(obj_root, domain),
                region: LeafRegionId::General,
                leaf_index: general_non_pop_leaf(bounds[2], gen_next)?,
                epoch,
                slot,
                ffg_attestation: None,
                block_slot: None,
            })
        }
        PqDutyPayload::VoluntaryExit { fork_info, voluntary_exit } => {
            if !policy.allow_voluntary_exit { return Err(TaError::PolicyViolation); }
            let epoch = voluntary_exit.epoch;
            let fv = ctx.capella_fork_version.unwrap_or_else(|| compute_fork_version(&fork_info.fork, epoch));
            let domain = compute_domain(DOMAIN_VOLUNTARY_EXIT, fv, fork_info.genesis_validators_root);
            let obj_root = hash_tree_root_voluntary_exit(voluntary_exit).map_err(|_| TaError::InvalidFrame)?;
            Ok(PqDutyMapping {
                signing_root: compute_signing_root(obj_root, domain),
                region: LeafRegionId::General,
                leaf_index: general_non_pop_leaf(bounds[2], gen_next)?,
                epoch,
                slot: epoch.saturating_mul(spe),
                ffg_attestation: None,
                block_slot: None,
            })
        }
    }
}

fn slot_duty_leaf(b: LeafRegionBounds, slot: u64, stride: u64, sub: u64) -> Result<u32, TaError> {
    let rel = slot.checked_mul(stride).and_then(|x| x.checked_add(sub)).ok_or(TaError::PolicyViolation)?;
    let leaf = b.start.checked_add(u32::try_from(rel).map_err(|_| TaError::PolicyViolation)?).ok_or(TaError::PolicyViolation)?;
    if leaf >= b.end { Err(TaError::PolicyViolation) } else { Ok(leaf) }
}

pub fn general_non_pop_leaf(b: LeafRegionBounds, gen_next: u32) -> Result<u32, TaError> {
    let leaf = gen_next.max(b.start.checked_add(1).ok_or(TaError::LeafReuseViolation)?);
    if leaf >= b.end { Err(TaError::LeafReuseViolation) } else { Ok(leaf) }
}
