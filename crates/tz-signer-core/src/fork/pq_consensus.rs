//! BLS/PQ Policy Guard, `EpochLease` checker, and intra-boot `CNTPCT_EL0` slot-advancement burst limiter.

use subtle::ConstantTimeEq;
use tz_signer_wire::{
    AggregateAndProofV2Data, Bytes20, Bytes48, EpochLease, PolicyConfig, Root, SigningPayload,
    TaError,
};

pub use crate::fork::burst::{
    IntraBootBurstGuard, BOOT_SLOT_ALLOWANCE, INITIAL_ONBOARDING_EPOCHS, MS_PER_ADVANCED_SLOT,
    MS_PER_SEQ_DUTY, SEQ_DUTY_BURST_ALLOWANCE,
};

#[inline]
pub fn check_epoch_lease(lease: &EpochLease, epoch: u64) -> Result<(), TaError> {
    if epoch < lease.min_epoch || epoch > lease.max_epoch {
        Err(TaError::LeaseViolation)
    } else {
        Ok(())
    }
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
        && !policy
            .fee_recipient_allowlist
            .iter()
            .any(|a| bool::from(a.ct_eq(addr)))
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
            if !policy.allow_voluntary_exit {
                Err(TaError::PolicyViolation)
            } else {
                Ok(())
            }
        }
        SigningPayload::ValidatorRegistration {
            validator_registration: vr,
        } => {
            if !bool::from(vr.pubkey.ct_eq(signing_pubkey)) {
                return Err(TaError::PolicyViolation);
            }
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
            if !policy.allow_builder_request_auth {
                Err(TaError::PolicyViolation)
            } else {
                Ok(())
            }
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
        SigningPayload::AggregateAndProof {
            aggregate_and_proof: aap,
            ..
        } => {
            let d = &aap.aggregate.data;
            if d.slot / spe != d.target.epoch {
                return Err(TaError::PolicyViolation);
            }
            Ok(Some((d.slot, d.target.epoch)))
        }
        SigningPayload::AggregateAndProofV2 {
            aggregate_and_proof,
            ..
        } => {
            let d = match aggregate_and_proof.as_ref() {
                AggregateAndProofV2Data::Phase0(aap) => &aap.aggregate.data,
                AggregateAndProofV2Data::Electra(aap) => &aap.aggregate.data,
            };
            if d.slot / spe != d.target.epoch {
                return Err(TaError::PolicyViolation);
            }
            Ok(Some((d.slot, d.target.epoch)))
        }
        SigningPayload::Attestation { attestation, .. } => {
            if attestation.slot / spe != attestation.target.epoch {
                return Err(TaError::PolicyViolation);
            }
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
        SigningPayload::SyncCommitteeMessage {
            sync_committee_message,
            ..
        } => {
            let s = sync_committee_message.slot;
            Ok(Some((s, s / spe)))
        }
        SigningPayload::SyncCommitteeSelectionProof {
            sync_aggregator_selection_data,
            ..
        } => {
            let s = sync_aggregator_selection_data.slot;
            Ok(Some((s, s / spe)))
        }
        SigningPayload::SyncCommitteeContributionAndProof {
            contribution_and_proof,
            ..
        } => {
            let s = contribution_and_proof.contribution.slot;
            Ok(Some((s, s / spe)))
        }
        SigningPayload::ExecutionPayloadBid { data, .. } => Ok(Some((data.slot, data.slot / spe))),
        SigningPayload::ExecutionPayloadEnvelope { data, .. } => {
            let s = data.payload.slot_number;
            Ok(Some((s, s / spe)))
        }
        SigningPayload::PayloadAttestationMessage { data, .. } => {
            Ok(Some((data.slot, data.slot / spe)))
        }
        SigningPayload::ProposerPreferences { data, .. } => {
            let s = data.proposal_slot;
            Ok(Some((s, s / spe)))
        }
        SigningPayload::BuilderRequestAuth { data, .. } => Ok(Some((data.slot, data.slot / spe))),
        SigningPayload::ValidatorRegistration {
            validator_registration: vr,
        } => {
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
