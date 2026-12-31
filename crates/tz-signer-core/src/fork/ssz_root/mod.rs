pub mod bitfields;
pub mod consensus;
pub mod gloas;
pub mod izar;
pub mod merkle;

pub use bitfields::*;
pub use consensus::*;
pub use gloas::*;
pub use izar::*;
pub use merkle::*;

use tz_signer_wire::*;

// Official Ethereum consensus-specs & builder-specs domain type constants.
pub const DOMAIN_BEACON_PROPOSER: DomainType = [0x00, 0x00, 0x00, 0x00];
pub const DOMAIN_BEACON_ATTESTER: DomainType = [0x01, 0x00, 0x00, 0x00];
pub const DOMAIN_RANDAO: DomainType = [0x02, 0x00, 0x00, 0x00];
pub const DOMAIN_DEPOSIT: DomainType = [0x03, 0x00, 0x00, 0x00];
pub const DOMAIN_VOLUNTARY_EXIT: DomainType = [0x04, 0x00, 0x00, 0x00];
pub const DOMAIN_SELECTION_PROOF: DomainType = [0x05, 0x00, 0x00, 0x00];
pub const DOMAIN_AGGREGATE_AND_PROOF: DomainType = [0x06, 0x00, 0x00, 0x00];
pub const DOMAIN_SYNC_COMMITTEE: DomainType = [0x07, 0x00, 0x00, 0x00];
pub const DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF: DomainType = [0x08, 0x00, 0x00, 0x00];
pub const DOMAIN_CONTRIBUTION_AND_PROOF: DomainType = [0x09, 0x00, 0x00, 0x00];
pub const DOMAIN_APPLICATION_BUILDER: DomainType = [0x00, 0x00, 0x00, 0x01];
pub const DOMAIN_BEACON_BUILDER: DomainType = [0x0B, 0x00, 0x00, 0x00];
pub const DOMAIN_PTC_ATTESTER: DomainType = [0x0C, 0x00, 0x00, 0x00];
pub const DOMAIN_PROPOSER_PREFERENCES: DomainType = [0x0D, 0x00, 0x00, 0x00];
pub const DOMAIN_BUILDER_REQUEST_AUTH: DomainType = [0x0B, 0x00, 0x00, 0x01];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningContext {
    pub preset: NetworkPreset,
    pub genesis_fork_version: Version,
    pub capella_fork_version: Option<Version>,
}

impl Default for SigningContext {
    fn default() -> Self {
        Self {
            preset: NetworkPreset::Mainnet,
            genesis_fork_version: [0, 0, 0, 0],
            capella_fork_version: None,
        }
    }
}

#[inline]
pub fn compute_fork_version(fork: &Fork, epoch: u64) -> Version {
    if epoch < fork.epoch {
        fork.previous_version
    } else {
        fork.current_version
    }
}

pub fn compute_fork_data_root(current_version: Version, genesis_validators_root: Root) -> Root {
    sha256_pair(&bytes4_chunk(&current_version), &genesis_validators_root)
}

pub fn compute_domain(
    domain_type: DomainType,
    fork_version: Version,
    genesis_validators_root: Root,
) -> Domain {
    let fork_data_root = compute_fork_data_root(fork_version, genesis_validators_root);
    let mut domain = [0u8; 32];
    domain[..4].copy_from_slice(&domain_type);
    domain[4..].copy_from_slice(&fork_data_root[..28]);
    domain
}

#[inline]
pub fn compute_signing_root(object_root: Root, domain: Domain) -> Root {
    sha256_pair(&object_root, &domain)
}

/// Computes the exact Ethereum signing root inside Secure World from raw unhashed SSZ fields.
#[inline(never)]
pub fn compute_payload_signing_root(
    payload: &SigningPayload,
    ctx: &SigningContext,
) -> Result<Root, SszError> {
    let spe = ctx.preset.slots_per_epoch();

    match payload {
        SigningPayload::AggregationSlot { fork_info, slot } => {
            let fv = compute_fork_version(&fork_info.fork, slot / spe);
            let domain = compute_domain(DOMAIN_SELECTION_PROOF, fv, fork_info.genesis_validators_root);
            Ok(compute_signing_root(u64_chunk(*slot), domain))
        }
        SigningPayload::AggregateAndProof { fork_info, aggregate_and_proof } => {
            let fv = compute_fork_version(&fork_info.fork, aggregate_and_proof.aggregate.data.target.epoch);
            let domain = compute_domain(DOMAIN_AGGREGATE_AND_PROOF, fv, fork_info.genesis_validators_root);
            Ok(compute_signing_root(hash_tree_root_aggregate_and_proof_phase0(aggregate_and_proof)?, domain))
        }
        SigningPayload::AggregateAndProofV2 { fork_info, version, aggregate_and_proof } => {
            let (epoch, obj_root) = match (version, aggregate_and_proof.as_ref()) {
                (
                    ForkName::Phase0
                    | ForkName::Altair
                    | ForkName::Bellatrix
                    | ForkName::Capella
                    | ForkName::Deneb,
                    AggregateAndProofV2Data::Phase0(aap),
                ) => (aap.aggregate.data.target.epoch, hash_tree_root_aggregate_and_proof_phase0(aap)?),
                (ForkName::Electra | ForkName::Fulu, AggregateAndProofV2Data::Electra(aap)) => {
                    (aap.aggregate.data.target.epoch, hash_tree_root_aggregate_and_proof_electra(aap, ctx.preset)?)
                }
                (ForkName::Gloas, AggregateAndProofV2Data::Electra(aap)) => {
                    (aap.aggregate.data.target.epoch, hash_tree_root_aggregate_and_proof_gloas(aap, ctx.preset)?)
                }
                _ => return Err(SszError::ForkVariantMismatch),
            };
            let fv = compute_fork_version(&fork_info.fork, epoch);
            let domain = compute_domain(DOMAIN_AGGREGATE_AND_PROOF, fv, fork_info.genesis_validators_root);
            Ok(compute_signing_root(obj_root, domain))
        }
        SigningPayload::Attestation { fork_info, attestation } => {
            let fv = compute_fork_version(&fork_info.fork, attestation.target.epoch);
            let domain = compute_domain(DOMAIN_BEACON_ATTESTER, fv, fork_info.genesis_validators_root);
            Ok(compute_signing_root(hash_tree_root_attestation_data(attestation)?, domain))
        }
        SigningPayload::Block { fork_info, block } => {
            let fv = compute_fork_version(&fork_info.fork, block.slot / spe);
            let domain = compute_domain(DOMAIN_BEACON_PROPOSER, fv, fork_info.genesis_validators_root);
            Ok(compute_signing_root(hash_tree_root_beacon_block_phase0(block)?, domain))
        }
        SigningPayload::BlockV2 { fork_info, version, block } => {
            let (slot, obj_root) = match (version, block) {
                (ForkName::Phase0, BlockV2Data::Phase0(b)) => (b.slot, hash_tree_root_beacon_block_phase0(b)?),
                (ForkName::Altair, BlockV2Data::Altair(b)) => (b.slot, hash_tree_root_beacon_block_altair(b, ctx.preset)?),
                (
                    ForkName::Bellatrix
                    | ForkName::Capella
                    | ForkName::Deneb
                    | ForkName::Electra
                    | ForkName::Fulu
                    | ForkName::Gloas
                    | ForkName::Heze
                    | ForkName::Izar,
                    BlockV2Data::Header(h),
                ) => (h.slot, hash_tree_root_beacon_block_header(h)?),
                _ => return Err(SszError::ForkVariantMismatch),
            };
            let fv = compute_fork_version(&fork_info.fork, slot / spe);
            let domain = compute_domain(DOMAIN_BEACON_PROPOSER, fv, fork_info.genesis_validators_root);
            Ok(compute_signing_root(obj_root, domain))
        }
        SigningPayload::Deposit { deposit } => {
            let domain = compute_domain(DOMAIN_DEPOSIT, deposit.genesis_fork_version, ZERO_ROOT);
            Ok(compute_signing_root(hash_tree_root_deposit_message(deposit)?, domain))
        }
        SigningPayload::RandaoReveal { fork_info, epoch } => {
            let fv = compute_fork_version(&fork_info.fork, *epoch);
            let domain = compute_domain(DOMAIN_RANDAO, fv, fork_info.genesis_validators_root);
            Ok(compute_signing_root(u64_chunk(*epoch), domain))
        }
        SigningPayload::VoluntaryExit { fork_info, voluntary_exit } => {
            let fv = ctx
                .capella_fork_version
                .unwrap_or_else(|| compute_fork_version(&fork_info.fork, voluntary_exit.epoch));
            let domain = compute_domain(DOMAIN_VOLUNTARY_EXIT, fv, fork_info.genesis_validators_root);
            Ok(compute_signing_root(hash_tree_root_voluntary_exit(voluntary_exit)?, domain))
        }
        SigningPayload::SyncCommitteeMessage { fork_info, sync_committee_message } => {
            let fv = compute_fork_version(&fork_info.fork, sync_committee_message.slot / spe);
            let domain = compute_domain(DOMAIN_SYNC_COMMITTEE, fv, fork_info.genesis_validators_root);
            Ok(compute_signing_root(sync_committee_message.beacon_block_root, domain))
        }
        SigningPayload::SyncCommitteeSelectionProof { fork_info, sync_aggregator_selection_data } => {
            let fv = compute_fork_version(&fork_info.fork, sync_aggregator_selection_data.slot / spe);
            let domain = compute_domain(DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF, fv, fork_info.genesis_validators_root);
            Ok(compute_signing_root(
                hash_tree_root_sync_aggregator_selection_data(sync_aggregator_selection_data)?,
                domain,
            ))
        }
        SigningPayload::SyncCommitteeContributionAndProof { fork_info, contribution_and_proof } => {
            let fv = compute_fork_version(&fork_info.fork, contribution_and_proof.contribution.slot / spe);
            let domain = compute_domain(DOMAIN_CONTRIBUTION_AND_PROOF, fv, fork_info.genesis_validators_root);
            Ok(compute_signing_root(
                hash_tree_root_contribution_and_proof(contribution_and_proof, ctx.preset)?,
                domain,
            ))
        }
        SigningPayload::ValidatorRegistration { validator_registration } => {
            let domain = compute_domain(DOMAIN_APPLICATION_BUILDER, ctx.genesis_fork_version, ZERO_ROOT);
            Ok(compute_signing_root(hash_tree_root_validator_registration(validator_registration)?, domain))
        }
        SigningPayload::ExecutionPayloadBid { fork_info, version, data } => {
            if *version != ForkName::Gloas {
                return Err(SszError::ForkVariantMismatch);
            }
            let fv = compute_fork_version(&fork_info.fork, data.slot / spe);
            let domain = compute_domain(DOMAIN_BEACON_BUILDER, fv, fork_info.genesis_validators_root);
            Ok(compute_signing_root(hash_tree_root_execution_payload_bid_gloas(data)?, domain))
        }
        SigningPayload::ExecutionPayloadEnvelope { fork_info, version, data } => {
            if *version != ForkName::Gloas {
                return Err(SszError::ForkVariantMismatch);
            }
            let fv = compute_fork_version(&fork_info.fork, data.payload.slot_number / spe);
            let domain = compute_domain(DOMAIN_BEACON_BUILDER, fv, fork_info.genesis_validators_root);
            Ok(compute_signing_root(hash_tree_root_execution_payload_envelope_gloas(data)?, domain))
        }
        SigningPayload::PayloadAttestationMessage { fork_info, version, data } => {
            if *version != ForkName::Gloas {
                return Err(SszError::ForkVariantMismatch);
            }
            let fv = compute_fork_version(&fork_info.fork, data.slot / spe);
            let domain = compute_domain(DOMAIN_PTC_ATTESTER, fv, fork_info.genesis_validators_root);
            Ok(compute_signing_root(hash_tree_root_payload_attestation_data_gloas(data)?, domain))
        }
        SigningPayload::ProposerPreferences { fork_info, version, data } => {
            if *version != ForkName::Gloas {
                return Err(SszError::ForkVariantMismatch);
            }
            let fv = compute_fork_version(&fork_info.fork, data.proposal_slot / spe);
            let domain = compute_domain(DOMAIN_PROPOSER_PREFERENCES, fv, fork_info.genesis_validators_root);
            Ok(compute_signing_root(hash_tree_root_proposer_preferences_gloas(data)?, domain))
        }
        SigningPayload::BuilderRequestAuth { version, data } => {
            if *version != ForkName::Gloas {
                return Err(SszError::ForkVariantMismatch);
            }
            let domain = compute_domain(DOMAIN_BUILDER_REQUEST_AUTH, ctx.genesis_fork_version, ZERO_ROOT);
            Ok(compute_signing_root(hash_tree_root_builder_request_auth_gloas(data)?, domain))
        }
    }
}
