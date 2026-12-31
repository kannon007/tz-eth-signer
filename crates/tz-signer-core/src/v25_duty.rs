//! Ethereum `consensus-specs v1.7.5` (Izar / EIP-8530) signing-root mapping for `leanXMSS` v0.25.
//!
//! Every consensus duty produces the exact 40-byte Izar `compute_signing_root` output:
//! `hash_tree_root(SigningData { object_root, domain }) || [0u8; 8]`.

use subtle::ConstantTimeEq;
use tz_signer_wire::pq_v25::{Erc8517Role, V25ConsensusDuty};
use tz_signer_wire::{Bytes20, PolicyConfig, Root, TaError};
use tz_v5::policy::Duty;

pub fn duty_to_tz_v5(duty: &V25ConsensusDuty) -> Duty {
    match duty {
        V25ConsensusDuty::Attestation { attestation, .. } => {
            Duty::Vote(attestation.source.epoch, attestation.target.epoch)
        }
        V25ConsensusDuty::BlockProposal { header, .. } => Duty::Block(header.slot),
        V25ConsensusDuty::PayloadAttestation { data, .. } => Duty::Ptc(data.slot),
        V25ConsensusDuty::ProposerPreferences { data, .. } => Duty::Preference(data.proposal_slot),
        V25ConsensusDuty::ExecutionPayloadEnvelope { data, .. } => {
            Duty::Envelope(data.payload.slot_number)
        }
        V25ConsensusDuty::BuilderBid { .. } => Duty::Bid,
        V25ConsensusDuty::VoluntaryExit { .. } => Duty::Exit,
    }
}

pub(crate) fn check_role_duty_permission(
    role: Erc8517Role,
    duty: &V25ConsensusDuty,
) -> Result<(), TaError> {
    match duty {
        V25ConsensusDuty::BlockProposal { .. }
        | V25ConsensusDuty::Attestation { .. }
        | V25ConsensusDuty::PayloadAttestation { .. }
        | V25ConsensusDuty::ProposerPreferences { .. } => {
            if role == Erc8517Role::Validator { Ok(()) } else { Err(TaError::PolicyViolation) }
        }
        V25ConsensusDuty::ExecutionPayloadEnvelope { data, .. } => {
            let expected = if data.builder_index == u64::MAX {
                Erc8517Role::Validator
            } else {
                Erc8517Role::Builder
            };
            if role == expected { Ok(()) } else { Err(TaError::PolicyViolation) }
        }
        V25ConsensusDuty::BuilderBid { data, .. } => {
            if role == Erc8517Role::Builder && data.builder_index != u64::MAX {
                Ok(())
            } else {
                Err(TaError::PolicyViolation)
            }
        }
        V25ConsensusDuty::VoluntaryExit { .. } => Ok(()),
    }
}

use crate::fork::ssz_root::{
    compute_domain, compute_fork_version, compute_signing_root, hash_tree_root_attestation_data,
    hash_tree_root_beacon_block_header, hash_tree_root_execution_payload_bid_gloas,
    hash_tree_root_execution_payload_envelope_v25, hash_tree_root_payload_attestation_data_gloas,
    hash_tree_root_proposer_preferences_gloas, hash_tree_root_voluntary_exit,
    DOMAIN_BEACON_ATTESTER, DOMAIN_BEACON_BUILDER, DOMAIN_BEACON_PROPOSER,
    DOMAIN_PROPOSER_PREFERENCES, DOMAIN_PTC_ATTESTER, DOMAIN_VOLUNTARY_EXIT,
};

/// Computes the exact 32-byte Ethereum SSZ `signing_root` for any V5 consensus duty
/// (used by `tz-signer-http` for pre-SMC `signingRoot` cross-verification).
pub fn compute_v25_duty_signing_root(
    duty: &V25ConsensusDuty,
    slots_per_epoch: u64,
    capella_fork_version: Option<tz_signer_wire::Version>,
) -> Result<Root, TaError> {
    let spe = slots_per_epoch.max(1);
    let (domain_type, fv, gvr, obj_root) = match duty {
        V25ConsensusDuty::Attestation { fork_info, attestation } => (
            DOMAIN_BEACON_ATTESTER,
            compute_fork_version(&fork_info.fork, attestation.target.epoch),
            fork_info.genesis_validators_root,
            hash_tree_root_attestation_data(attestation).map_err(|_| TaError::InvalidFrame)?,
        ),
        V25ConsensusDuty::BlockProposal { fork_info, header } => (
            DOMAIN_BEACON_PROPOSER,
            compute_fork_version(&fork_info.fork, header.slot / spe),
            fork_info.genesis_validators_root,
            hash_tree_root_beacon_block_header(header).map_err(|_| TaError::InvalidFrame)?,
        ),
        V25ConsensusDuty::PayloadAttestation { fork_info, data } => (
            DOMAIN_PTC_ATTESTER,
            compute_fork_version(&fork_info.fork, data.slot / spe),
            fork_info.genesis_validators_root,
            hash_tree_root_payload_attestation_data_gloas(data).map_err(|_| TaError::InvalidFrame)?,
        ),
        V25ConsensusDuty::ProposerPreferences { fork_info, data } => (
            DOMAIN_PROPOSER_PREFERENCES,
            compute_fork_version(&fork_info.fork, data.proposal_slot / spe),
            fork_info.genesis_validators_root,
            hash_tree_root_proposer_preferences_gloas(data).map_err(|_| TaError::InvalidFrame)?,
        ),
        V25ConsensusDuty::ExecutionPayloadEnvelope { fork_info, data } => (
            DOMAIN_BEACON_BUILDER,
            compute_fork_version(&fork_info.fork, data.payload.slot_number / spe),
            fork_info.genesis_validators_root,
            hash_tree_root_execution_payload_envelope_v25(data).map_err(|_| TaError::InvalidFrame)?,
        ),
        V25ConsensusDuty::BuilderBid { fork_info, data } => (
            DOMAIN_BEACON_BUILDER,
            compute_fork_version(&fork_info.fork, data.slot / spe),
            fork_info.genesis_validators_root,
            hash_tree_root_execution_payload_bid_gloas(data).map_err(|_| TaError::InvalidFrame)?,
        ),
        V25ConsensusDuty::VoluntaryExit { fork_info, voluntary_exit } => (
            DOMAIN_VOLUNTARY_EXIT,
            capella_fork_version
                .unwrap_or_else(|| compute_fork_version(&fork_info.fork, voluntary_exit.epoch)),
            fork_info.genesis_validators_root,
            hash_tree_root_voluntary_exit(voluntary_exit).map_err(|_| TaError::InvalidFrame)?,
        ),
    };
    let domain = compute_domain(domain_type, fv, gvr);
    Ok(compute_signing_root(obj_root, domain))
}

/// Pads a 32-byte Ethereum SSZ `signing_root` with 8 trailing zero bytes into the exact
/// 40-byte Izar (`consensus-specs v1.7.5` / EIP-8530) `leanXMSS` message.
#[inline]
pub fn pad_signing_root_40(signing_root: Root) -> [u8; 40] {
    let mut out = [0u8; 40];
    out[..32].copy_from_slice(&signing_root);
    out
}

fn check_fee_and_gas(
    policy: &PolicyConfig,
    fee_recipient: &Bytes20,
    gas_limit: u64,
) -> Result<(), TaError> {
    if gas_limit == 0 || gas_limit > policy.max_gas_limit {
        return Err(TaError::PolicyViolation);
    }
    if !policy.allow_any_fee_recipient
        && !policy
            .fee_recipient_allowlist
            .iter()
            .any(|a| bool::from(a.ct_eq(fee_recipient)))
    {
        return Err(TaError::PolicyViolation);
    }
    Ok(())
}

pub(crate) struct MappedV25Duty {
    pub(crate) message: [u8; 40],
    pub(crate) source_epoch: Option<u64>,
    pub(crate) epoch: u64,
    pub(crate) slot: u64,
    pub(crate) is_sequential: bool,
}

pub(crate) fn map_v25_duty(
    gvr: &Root,
    policy: &PolicyConfig,
    duty: &V25ConsensusDuty,
) -> Result<MappedV25Duty, TaError> {
    let spe = policy.preset.slots_per_epoch();
    match duty {
        V25ConsensusDuty::Attestation {
            fork_info,
            attestation,
        } => {
            if !bool::from(fork_info.genesis_validators_root.ct_eq(gvr)) {
                return Err(TaError::PolicyViolation);
            }
            let (src, tgt) = (attestation.source.epoch, attestation.target.epoch);
            if !tz_v5::valid_vote(src, tgt) {
                return Err(TaError::SlashingViolation);
            }
            if attestation.slot / spe != tgt {
                return Err(TaError::PolicyViolation);
            }
            let fv = compute_fork_version(&fork_info.fork, tgt);
            let domain = compute_domain(DOMAIN_BEACON_ATTESTER, fv, fork_info.genesis_validators_root);
            let obj_root =
                hash_tree_root_attestation_data(attestation).map_err(|_| TaError::InvalidFrame)?;
            Ok(MappedV25Duty {
                message: pad_signing_root_40(compute_signing_root(obj_root, domain)),
                source_epoch: Some(src),
                epoch: tgt,
                slot: attestation.slot,
                is_sequential: false,
            })
        }
        V25ConsensusDuty::BlockProposal { fork_info, header } => {
            if !bool::from(fork_info.genesis_validators_root.ct_eq(gvr)) {
                return Err(TaError::PolicyViolation);
            }
            let epoch = header.slot / spe;
            let fv = compute_fork_version(&fork_info.fork, epoch);
            let domain = compute_domain(DOMAIN_BEACON_PROPOSER, fv, fork_info.genesis_validators_root);
            let obj_root =
                hash_tree_root_beacon_block_header(header).map_err(|_| TaError::InvalidFrame)?;
            Ok(MappedV25Duty {
                message: pad_signing_root_40(compute_signing_root(obj_root, domain)),
                source_epoch: None,
                epoch,
                slot: header.slot,
                is_sequential: false,
            })
        }
        V25ConsensusDuty::PayloadAttestation { fork_info, data } => {
            if !bool::from(fork_info.genesis_validators_root.ct_eq(gvr)) {
                return Err(TaError::PolicyViolation);
            }
            let epoch = data.slot / spe;
            let fv = compute_fork_version(&fork_info.fork, epoch);
            let domain = compute_domain(DOMAIN_PTC_ATTESTER, fv, fork_info.genesis_validators_root);
            let obj_root = hash_tree_root_payload_attestation_data_gloas(data)
                .map_err(|_| TaError::InvalidFrame)?;
            Ok(MappedV25Duty {
                message: pad_signing_root_40(compute_signing_root(obj_root, domain)),
                source_epoch: None,
                epoch,
                slot: data.slot,
                is_sequential: false,
            })
        }
        V25ConsensusDuty::ProposerPreferences { fork_info, data } => {
            if !bool::from(fork_info.genesis_validators_root.ct_eq(gvr)) {
                return Err(TaError::PolicyViolation);
            }
            check_fee_and_gas(policy, &data.fee_recipient, data.target_gas_limit)?;
            let epoch = data.proposal_slot / spe;
            let fv = compute_fork_version(&fork_info.fork, epoch);
            let domain =
                compute_domain(DOMAIN_PROPOSER_PREFERENCES, fv, fork_info.genesis_validators_root);
            let obj_root = hash_tree_root_proposer_preferences_gloas(data)
                .map_err(|_| TaError::InvalidFrame)?;
            Ok(MappedV25Duty {
                message: pad_signing_root_40(compute_signing_root(obj_root, domain)),
                source_epoch: None,
                epoch,
                slot: data.proposal_slot,
                is_sequential: false,
            })
        }
        V25ConsensusDuty::ExecutionPayloadEnvelope { fork_info, data } => {
            if !bool::from(fork_info.genesis_validators_root.ct_eq(gvr)) {
                return Err(TaError::PolicyViolation);
            }
            let slot = data.payload.slot_number;
            let epoch = slot / spe;
            let fv = compute_fork_version(&fork_info.fork, epoch);
            let domain = compute_domain(DOMAIN_BEACON_BUILDER, fv, fork_info.genesis_validators_root);
            let obj_root = hash_tree_root_execution_payload_envelope_v25(data)
                .map_err(|_| TaError::InvalidFrame)?;
            Ok(MappedV25Duty {
                message: pad_signing_root_40(compute_signing_root(obj_root, domain)),
                source_epoch: None,
                epoch,
                slot,
                is_sequential: false,
            })
        }
        V25ConsensusDuty::BuilderBid { fork_info, data } => {
            if !bool::from(fork_info.genesis_validators_root.ct_eq(gvr)) {
                return Err(TaError::PolicyViolation);
            }
            if data.builder_index == u64::MAX {
                return Err(TaError::PolicyViolation);
            }
            check_fee_and_gas(policy, &data.fee_recipient, data.gas_limit)?;
            let epoch = data.slot / spe;
            let fv = compute_fork_version(&fork_info.fork, epoch);
            let domain = compute_domain(DOMAIN_BEACON_BUILDER, fv, fork_info.genesis_validators_root);
            let obj_root = hash_tree_root_execution_payload_bid_gloas(data)
                .map_err(|_| TaError::InvalidFrame)?;
            Ok(MappedV25Duty {
                message: pad_signing_root_40(compute_signing_root(obj_root, domain)),
                source_epoch: None,
                epoch,
                slot: data.slot,
                is_sequential: true,
            })
        }
        V25ConsensusDuty::VoluntaryExit {
            fork_info,
            voluntary_exit,
        } => {
            if !bool::from(fork_info.genesis_validators_root.ct_eq(gvr)) {
                return Err(TaError::PolicyViolation);
            }
            if !policy.allow_voluntary_exit {
                return Err(TaError::PolicyViolation);
            }
            let epoch = voluntary_exit.epoch;
            let fv = policy
                .capella_fork_version
                .unwrap_or_else(|| compute_fork_version(&fork_info.fork, epoch));
            let domain = compute_domain(DOMAIN_VOLUNTARY_EXIT, fv, fork_info.genesis_validators_root);
            let obj_root =
                hash_tree_root_voluntary_exit(voluntary_exit).map_err(|_| TaError::InvalidFrame)?;
            Ok(MappedV25Duty {
                message: pad_signing_root_40(compute_signing_root(obj_root, domain)),
                source_epoch: None,
                epoch,
                slot: epoch.saturating_mul(spe),
                is_sequential: true,
            })
        }
    }
}
