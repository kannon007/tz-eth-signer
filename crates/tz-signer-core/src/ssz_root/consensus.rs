use tz_signer_wire::*;

use crate::ssz_root::merkle::{
    bytes20_chunk, hash_tree_root_bitlist, hash_tree_root_bitvector, hash_tree_root_bytes48,
    hash_tree_root_bytes96, hash_tree_root_list_composite, hash_tree_root_progressive_bitlist,
    merkleize, merkleize_progressive, mix_in_active_fields, mix_in_length, sha256_pair, u64_chunk,
    SszError, StreamingMerkleizer,
};

#[inline(never)]
pub fn hash_tree_root_checkpoint(cp: &Checkpoint) -> Result<Root, SszError> {
    Ok(sha256_pair(&u64_chunk(cp.epoch), &cp.root))
}

#[inline(never)]
pub fn hash_tree_root_attestation_data(data: &AttestationData) -> Result<Root, SszError> {
    let fields = [
        u64_chunk(data.slot),
        u64_chunk(data.index),
        data.beacon_block_root,
        hash_tree_root_checkpoint(&data.source)?,
        hash_tree_root_checkpoint(&data.target)?,
    ];
    merkleize(&fields, None)
}

#[inline(never)]
pub fn hash_tree_root_attestation_phase0(att: &AttestationPhase0) -> Result<Root, SszError> {
    let fields = [
        hash_tree_root_bitlist(&att.aggregation_bits, MAX_VALIDATORS_PER_COMMITTEE)?,
        hash_tree_root_attestation_data(&att.data)?,
        hash_tree_root_bytes96(&att.signature)?,
    ];
    merkleize(&fields, None)
}

#[inline(never)]
pub fn hash_tree_root_attestation_electra(
    att: &AttestationElectra,
    preset: NetworkPreset,
) -> Result<Root, SszError> {
    let max_agg_bits = preset.electra_aggregation_bits_limit();
    let committee_bits_len = preset.max_committees_per_slot();
    let fields = [
        hash_tree_root_bitlist(&att.aggregation_bits, max_agg_bits)?,
        hash_tree_root_attestation_data(&att.data)?,
        hash_tree_root_bytes96(&att.signature)?,
        hash_tree_root_bitvector(&att.committee_bits, committee_bits_len)?,
    ];
    merkleize(&fields, None)
}

/// Gloas `Attestation` is a `ProgressiveContainer(active_fields=width(4))`
/// whose `aggregation_bits` is a `ProgressiveBitList`.
#[inline(never)]
pub fn hash_tree_root_attestation_gloas(
    att: &AttestationElectra,
    preset: NetworkPreset,
) -> Result<Root, SszError> {
    let max_agg_bits = preset.electra_aggregation_bits_limit();
    let committee_bits_len = preset.max_committees_per_slot();
    let fields = [
        hash_tree_root_progressive_bitlist(&att.aggregation_bits, Some(max_agg_bits))?,
        hash_tree_root_attestation_data(&att.data)?,
        hash_tree_root_bytes96(&att.signature)?,
        hash_tree_root_bitvector(&att.committee_bits, committee_bits_len)?,
    ];
    let prog = merkleize_progressive(&fields)?;
    mix_in_active_fields(prog, 4)
}

pub fn hash_tree_root_aggregate_and_proof_phase0(
    aap: &AggregateAndProofPhase0,
) -> Result<Root, SszError> {
    let fields = [
        u64_chunk(aap.aggregator_index),
        hash_tree_root_attestation_phase0(&aap.aggregate)?,
        hash_tree_root_bytes96(&aap.selection_proof)?,
    ];
    merkleize(&fields, None)
}

pub fn hash_tree_root_aggregate_and_proof_electra(
    aap: &AggregateAndProofElectra,
    preset: NetworkPreset,
) -> Result<Root, SszError> {
    let fields = [
        u64_chunk(aap.aggregator_index),
        hash_tree_root_attestation_electra(&aap.aggregate, preset)?,
        hash_tree_root_bytes96(&aap.selection_proof)?,
    ];
    merkleize(&fields, None)
}

pub fn hash_tree_root_aggregate_and_proof_gloas(
    aap: &AggregateAndProofElectra,
    preset: NetworkPreset,
) -> Result<Root, SszError> {
    let fields = [
        u64_chunk(aap.aggregator_index),
        hash_tree_root_attestation_gloas(&aap.aggregate, preset)?,
        hash_tree_root_bytes96(&aap.selection_proof)?,
    ];
    merkleize(&fields, None)
}

pub fn hash_tree_root_beacon_block_header(h: &BeaconBlockHeader) -> Result<Root, SszError> {
    let fields = [
        u64_chunk(h.slot),
        u64_chunk(h.proposer_index),
        h.parent_root,
        h.state_root,
        h.body_root,
    ];
    merkleize(&fields, None)
}

pub fn hash_tree_root_signed_beacon_block_header(
    sh: &SignedBeaconBlockHeader,
) -> Result<Root, SszError> {
    let fields = [
        hash_tree_root_beacon_block_header(&sh.message)?,
        hash_tree_root_bytes96(&sh.signature)?,
    ];
    merkleize(&fields, None)
}

pub fn hash_tree_root_eth1_data(eth1: &Eth1Data) -> Result<Root, SszError> {
    let fields = [
        eth1.deposit_root,
        u64_chunk(eth1.deposit_count),
        eth1.block_hash,
    ];
    merkleize(&fields, None)
}

#[inline(never)]
pub fn hash_tree_root_proposer_slashing(ps: &ProposerSlashing) -> Result<Root, SszError> {
    let fields = [
        hash_tree_root_signed_beacon_block_header(&ps.signed_header_1)?,
        hash_tree_root_signed_beacon_block_header(&ps.signed_header_2)?,
    ];
    merkleize(&fields, None)
}

#[inline(never)]
pub fn hash_tree_root_indexed_attestation_phase0(
    ia: &IndexedAttestationPhase0,
) -> Result<Root, SszError> {
    if ia.attesting_indices.len() > MAX_VALIDATORS_PER_COMMITTEE {
        return Err(SszError::LimitExceeded);
    }
    let mut m = StreamingMerkleizer::new();
    m.push_u64s(&ia.attesting_indices)?;
    let idx_root = mix_in_length(
        m.finish(Some(MAX_VALIDATORS_PER_COMMITTEE / 4))?,
        ia.attesting_indices.len(),
    )?;
    let fields = [
        idx_root,
        hash_tree_root_attestation_data(&ia.data)?,
        hash_tree_root_bytes96(&ia.signature)?,
    ];
    merkleize(&fields, None)
}

#[inline(never)]
pub fn hash_tree_root_attester_slashing_phase0(
    aslash: &AttesterSlashingPhase0,
) -> Result<Root, SszError> {
    let fields = [
        hash_tree_root_indexed_attestation_phase0(&aslash.attestation_1)?,
        hash_tree_root_indexed_attestation_phase0(&aslash.attestation_2)?,
    ];
    merkleize(&fields, None)
}

pub fn hash_tree_root_deposit_data(dd: &DepositData) -> Result<Root, SszError> {
    let fields = [
        hash_tree_root_bytes48(&dd.pubkey)?,
        dd.withdrawal_credentials,
        u64_chunk(dd.amount),
        hash_tree_root_bytes96(&dd.signature)?,
    ];
    merkleize(&fields, None)
}

#[inline(never)]
pub fn hash_tree_root_deposit(dep: &Deposit) -> Result<Root, SszError> {
    let proof_root = merkleize(&dep.proof, Some(DEPOSIT_PROOF_LEN))?;
    let data_root = hash_tree_root_deposit_data(&dep.data)?;
    merkleize(&[proof_root, data_root], None)
}

pub fn hash_tree_root_voluntary_exit(ve: &VoluntaryExit) -> Result<Root, SszError> {
    merkleize(&[u64_chunk(ve.epoch), u64_chunk(ve.validator_index)], None)
}

pub fn hash_tree_root_signed_voluntary_exit(sve: &SignedVoluntaryExit) -> Result<Root, SszError> {
    let fields = [
        hash_tree_root_voluntary_exit(&sve.message)?,
        hash_tree_root_bytes96(&sve.signature)?,
    ];
    merkleize(&fields, None)
}

#[inline(never)]
pub fn hash_tree_root_beacon_block_body_phase0(
    body: &BeaconBlockBodyPhase0,
) -> Result<Root, SszError> {
    let fields = [
        hash_tree_root_bytes96(&body.randao_reveal)?,
        hash_tree_root_eth1_data(&body.eth1_data)?,
        body.graffiti,
        hash_tree_root_list_composite(
            &body.proposer_slashings,
            MAX_PROPOSER_SLASHINGS,
            hash_tree_root_proposer_slashing,
        )?,
        hash_tree_root_list_composite(
            &body.attester_slashings,
            MAX_ATTESTER_SLASHINGS_PHASE0,
            hash_tree_root_attester_slashing_phase0,
        )?,
        hash_tree_root_list_composite(
            &body.attestations,
            MAX_ATTESTATIONS_PHASE0,
            hash_tree_root_attestation_phase0,
        )?,
        hash_tree_root_list_composite(&body.deposits, MAX_DEPOSITS_PHASE0, hash_tree_root_deposit)?,
        hash_tree_root_list_composite(
            &body.voluntary_exits,
            MAX_VOLUNTARY_EXITS,
            hash_tree_root_signed_voluntary_exit,
        )?,
    ];
    merkleize(&fields, None)
}

#[inline(never)]
pub fn hash_tree_root_beacon_block_phase0(block: &BeaconBlockPhase0) -> Result<Root, SszError> {
    let body_root = hash_tree_root_beacon_block_body_phase0(&block.body)?;
    hash_tree_root_beacon_block_header(&BeaconBlockHeader {
        slot: block.slot,
        proposer_index: block.proposer_index,
        parent_root: block.parent_root,
        state_root: block.state_root,
        body_root,
    })
}

pub fn hash_tree_root_sync_aggregate(
    sa: &SyncAggregate,
    preset: NetworkPreset,
) -> Result<Root, SszError> {
    let expected_bits = preset.sync_committee_size();
    let fields = [
        hash_tree_root_bitvector(&sa.sync_committee_bits, expected_bits)?,
        hash_tree_root_bytes96(&sa.sync_committee_signature)?,
    ];
    merkleize(&fields, None)
}

#[inline(never)]
pub fn hash_tree_root_beacon_block_body_altair(
    body: &BeaconBlockBodyAltair,
    preset: NetworkPreset,
) -> Result<Root, SszError> {
    let base = &body.base;
    let fields = [
        hash_tree_root_bytes96(&base.randao_reveal)?,
        hash_tree_root_eth1_data(&base.eth1_data)?,
        base.graffiti,
        hash_tree_root_list_composite(
            &base.proposer_slashings,
            MAX_PROPOSER_SLASHINGS,
            hash_tree_root_proposer_slashing,
        )?,
        hash_tree_root_list_composite(
            &base.attester_slashings,
            MAX_ATTESTER_SLASHINGS_PHASE0,
            hash_tree_root_attester_slashing_phase0,
        )?,
        hash_tree_root_list_composite(
            &base.attestations,
            MAX_ATTESTATIONS_PHASE0,
            hash_tree_root_attestation_phase0,
        )?,
        hash_tree_root_list_composite(&base.deposits, MAX_DEPOSITS_PHASE0, hash_tree_root_deposit)?,
        hash_tree_root_list_composite(
            &base.voluntary_exits,
            MAX_VOLUNTARY_EXITS,
            hash_tree_root_signed_voluntary_exit,
        )?,
        hash_tree_root_sync_aggregate(&body.sync_aggregate, preset)?,
    ];
    merkleize(&fields, None)
}

#[inline(never)]
pub fn hash_tree_root_beacon_block_altair(
    block: &BeaconBlockAltair,
    preset: NetworkPreset,
) -> Result<Root, SszError> {
    let body_root = hash_tree_root_beacon_block_body_altair(&block.body, preset)?;
    hash_tree_root_beacon_block_header(&BeaconBlockHeader {
        slot: block.slot,
        proposer_index: block.proposer_index,
        parent_root: block.parent_root,
        state_root: block.state_root,
        body_root,
    })
}

pub fn hash_tree_root_deposit_message(dep: &DepositSigningData) -> Result<Root, SszError> {
    let fields = [
        hash_tree_root_bytes48(&dep.pubkey)?,
        dep.withdrawal_credentials,
        u64_chunk(dep.amount),
    ];
    merkleize(&fields, None)
}

pub fn hash_tree_root_sync_aggregator_selection_data(
    data: &SyncAggregatorSelectionData,
) -> Result<Root, SszError> {
    merkleize(
        &[u64_chunk(data.slot), u64_chunk(data.subcommittee_index)],
        None,
    )
}

pub fn hash_tree_root_sync_committee_contribution(
    c: &SyncCommitteeContribution,
    preset: NetworkPreset,
) -> Result<Root, SszError> {
    let expected_bits = preset.sync_committee_subcommittee_size();
    let fields = [
        u64_chunk(c.slot),
        c.beacon_block_root,
        u64_chunk(c.subcommittee_index),
        hash_tree_root_bitvector(&c.aggregation_bits, expected_bits)?,
        hash_tree_root_bytes96(&c.signature)?,
    ];
    merkleize(&fields, None)
}

pub fn hash_tree_root_contribution_and_proof(
    cap: &ContributionAndProof,
    preset: NetworkPreset,
) -> Result<Root, SszError> {
    let fields = [
        u64_chunk(cap.aggregator_index),
        hash_tree_root_sync_committee_contribution(&cap.contribution, preset)?,
        hash_tree_root_bytes96(&cap.selection_proof)?,
    ];
    merkleize(&fields, None)
}

pub fn hash_tree_root_validator_registration(vr: &ValidatorRegistration) -> Result<Root, SszError> {
    let fields = [
        bytes20_chunk(&vr.fee_recipient),
        u64_chunk(vr.gas_limit),
        u64_chunk(vr.timestamp),
        hash_tree_root_bytes48(&vr.pubkey)?,
    ];
    merkleize(&fields, None)
}
