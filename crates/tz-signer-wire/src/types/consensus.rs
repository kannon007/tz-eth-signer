use alloc::boxed::Box;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::types::{
    Bytes20, Bytes32, Bytes48, Bytes96, Root, Version, DEPOSIT_PROOF_LEN,
    MAX_AGG_BITS_BYTES_ELECTRA, MAX_AGG_BITS_BYTES_PHASE0, MAX_ATTESTATIONS_PHASE0,
    MAX_ATTESTER_SLASHINGS_PHASE0, MAX_COMMITTEE_BITS_BYTES, MAX_DEPOSITS_PHASE0,
    MAX_PROPOSER_SLASHINGS, MAX_SYNC_COMMITTEE_BITS_BYTES, MAX_SYNC_SUBCOMMITTEE_BITS_BYTES,
    MAX_VALIDATORS_PER_COMMITTEE, MAX_VOLUNTARY_EXITS,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub epoch: u64,
    pub root: Root,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationData {
    pub slot: u64,
    pub index: u64,
    pub beacon_block_root: Root,
    pub source: Checkpoint,
    pub target: Checkpoint,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationPhase0 {
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_AGG_BITS_BYTES_PHASE0>")]
    pub aggregation_bits: Vec<u8>,
    pub data: AttestationData,
    #[serde(with = "crate::codec::fixed_array")]
    pub signature: Bytes96,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationElectra {
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_AGG_BITS_BYTES_ELECTRA>")]
    pub aggregation_bits: Vec<u8>,
    pub data: AttestationData,
    #[serde(with = "crate::codec::fixed_array")]
    pub signature: Bytes96,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_COMMITTEE_BITS_BYTES>")]
    pub committee_bits: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregateAndProofPhase0 {
    pub aggregator_index: u64,
    pub aggregate: AttestationPhase0,
    #[serde(with = "crate::codec::fixed_array")]
    pub selection_proof: Bytes96,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregateAndProofElectra {
    pub aggregator_index: u64,
    pub aggregate: AttestationElectra,
    #[serde(with = "crate::codec::fixed_array")]
    pub selection_proof: Bytes96,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AggregateAndProofV2Data {
    Phase0(AggregateAndProofPhase0),
    Electra(AggregateAndProofElectra),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconBlockHeader {
    pub slot: u64,
    pub proposer_index: u64,
    pub parent_root: Root,
    pub state_root: Root,
    pub body_root: Root,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBeaconBlockHeader {
    pub message: BeaconBlockHeader,
    #[serde(with = "crate::codec::fixed_array")]
    pub signature: Bytes96,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Eth1Data {
    pub deposit_root: Root,
    pub deposit_count: u64,
    pub block_hash: Bytes32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposerSlashing {
    pub signed_header_1: SignedBeaconBlockHeader,
    pub signed_header_2: SignedBeaconBlockHeader,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedAttestationPhase0 {
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_VALIDATORS_PER_COMMITTEE>")]
    pub attesting_indices: Vec<u64>,
    pub data: AttestationData,
    #[serde(with = "crate::codec::fixed_array")]
    pub signature: Bytes96,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttesterSlashingPhase0 {
    pub attestation_1: IndexedAttestationPhase0,
    pub attestation_2: IndexedAttestationPhase0,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositData {
    #[serde(with = "crate::codec::fixed_array")]
    pub pubkey: Bytes48,
    pub withdrawal_credentials: Bytes32,
    pub amount: u64,
    #[serde(with = "crate::codec::fixed_array")]
    pub signature: Bytes96,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deposit {
    #[serde(with = "crate::codec::fixed_array")]
    pub proof: [Bytes32; DEPOSIT_PROOF_LEN],
    pub data: DepositData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoluntaryExit {
    pub epoch: u64,
    pub validator_index: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedVoluntaryExit {
    pub message: VoluntaryExit,
    #[serde(with = "crate::codec::fixed_array")]
    pub signature: Bytes96,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconBlockBodyPhase0 {
    #[serde(with = "crate::codec::fixed_array")]
    pub randao_reveal: Bytes96,
    pub eth1_data: Eth1Data,
    pub graffiti: Bytes32,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_PROPOSER_SLASHINGS>")]
    pub proposer_slashings: Vec<ProposerSlashing>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_ATTESTER_SLASHINGS_PHASE0>")]
    pub attester_slashings: Vec<AttesterSlashingPhase0>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_ATTESTATIONS_PHASE0>")]
    pub attestations: Vec<AttestationPhase0>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_DEPOSITS_PHASE0>")]
    pub deposits: Vec<Deposit>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_VOLUNTARY_EXITS>")]
    pub voluntary_exits: Vec<SignedVoluntaryExit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconBlockPhase0 {
    pub slot: u64,
    pub proposer_index: u64,
    pub parent_root: Root,
    pub state_root: Root,
    pub body: BeaconBlockBodyPhase0,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncAggregate {
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_SYNC_COMMITTEE_BITS_BYTES>")]
    pub sync_committee_bits: Vec<u8>,
    #[serde(with = "crate::codec::fixed_array")]
    pub sync_committee_signature: Bytes96,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconBlockBodyAltair {
    pub base: BeaconBlockBodyPhase0,
    pub sync_aggregate: SyncAggregate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconBlockAltair {
    pub slot: u64,
    pub proposer_index: u64,
    pub parent_root: Root,
    pub state_root: Root,
    pub body: BeaconBlockBodyAltair,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockV2Data {
    Phase0(Box<BeaconBlockPhase0>),
    Altair(Box<BeaconBlockAltair>),
    Header(BeaconBlockHeader),
}

impl BlockV2Data {
    pub fn slot(&self) -> u64 {
        match self {
            BlockV2Data::Phase0(b) => b.slot,
            BlockV2Data::Altair(b) => b.slot,
            BlockV2Data::Header(h) => h.slot,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositSigningData {
    #[serde(with = "crate::codec::fixed_array")]
    pub pubkey: Bytes48,
    pub withdrawal_credentials: Bytes32,
    pub amount: u64,
    pub genesis_fork_version: Version,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCommitteeMessageData {
    pub beacon_block_root: Root,
    pub slot: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncAggregatorSelectionData {
    pub slot: u64,
    pub subcommittee_index: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCommitteeContribution {
    pub slot: u64,
    pub beacon_block_root: Root,
    pub subcommittee_index: u64,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_SYNC_SUBCOMMITTEE_BITS_BYTES>")]
    pub aggregation_bits: Vec<u8>,
    #[serde(with = "crate::codec::fixed_array")]
    pub signature: Bytes96,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContributionAndProof {
    pub aggregator_index: u64,
    pub contribution: SyncCommitteeContribution,
    #[serde(with = "crate::codec::fixed_array")]
    pub selection_proof: Bytes96,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorRegistration {
    pub fee_recipient: Bytes20,
    pub gas_limit: u64,
    pub timestamp: u64,
    #[serde(with = "crate::codec::fixed_array")]
    pub pubkey: Bytes48,
}
