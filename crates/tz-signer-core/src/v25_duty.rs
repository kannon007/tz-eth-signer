//! Deterministic domain-separated consensus duty mapping (`TZ-V25-DUTY-V1`) for `leanXMSS` v0.25.

use subtle::ConstantTimeEq;
use tz_signer_wire::pq_v25::V25ConsensusDuty;
use tz_signer_wire::{PolicyConfig, Root, TaError};

use crate::crypto::keccak_sponge::Keccak256;
use crate::fork::ssz_root::{
    compute_domain, compute_fork_version, compute_signing_root, hash_tree_root_attestation_data,
    hash_tree_root_beacon_block_header, hash_tree_root_voluntary_exit, DOMAIN_BEACON_ATTESTER,
    DOMAIN_BEACON_PROPOSER, DOMAIN_VOLUNTARY_EXIT,
};

pub const V25_DUTY_DOMAIN_PREFIX: &[u8] = b"TZ-V25-DUTY-V1";
pub const DUTY_TAG_ATTESTATION: u8 = 1;
pub const DUTY_TAG_BLOCK_PROPOSAL: u8 = 2;
pub const DUTY_TAG_VOLUNTARY_EXIT: u8 = 3;

/// Computes the deterministic 40-byte domain-separated v25 signing message inside Secure World:
/// `Keccak256("TZ-V25-DUTY-V1" || duty_tag || chain_id_be || gvr || ssz_signing_root) || slot_or_epoch_be`.
pub fn compute_v25_duty_message(
    duty_tag: u8,
    chain_id: u64,
    gvr: &Root,
    ssz_signing_root: &Root,
    slot_or_epoch: u64,
) -> [u8; 40] {
    let mut h = Keccak256::new();
    h.update(V25_DUTY_DOMAIN_PREFIX)
        .update(&[duty_tag])
        .update(&chain_id.to_be_bytes())
        .update(gvr)
        .update(ssz_signing_root);
    let digest = h.finalize();
    let mut out = [0u8; 40];
    out[..32].copy_from_slice(&digest);
    out[32..40].copy_from_slice(&slot_or_epoch.to_be_bytes());
    out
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
    chain_id: u64,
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
            let ssz_root = compute_signing_root(obj_root, domain);
            let message = compute_v25_duty_message(
                DUTY_TAG_ATTESTATION,
                chain_id,
                gvr,
                &ssz_root,
                attestation.slot,
            );
            Ok(MappedV25Duty {
                message,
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
            let ssz_root = compute_signing_root(obj_root, domain);
            let message = compute_v25_duty_message(
                DUTY_TAG_BLOCK_PROPOSAL,
                chain_id,
                gvr,
                &ssz_root,
                header.slot,
            );
            Ok(MappedV25Duty {
                message,
                source_epoch: None,
                epoch,
                slot: header.slot,
                is_sequential: false,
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
            let ssz_root = compute_signing_root(obj_root, domain);
            let message =
                compute_v25_duty_message(DUTY_TAG_VOLUNTARY_EXIT, chain_id, gvr, &ssz_root, epoch);
            Ok(MappedV25Duty {
                message,
                source_epoch: None,
                epoch,
                slot: epoch.saturating_mul(spe),
                is_sequential: true,
            })
        }
    }
}
