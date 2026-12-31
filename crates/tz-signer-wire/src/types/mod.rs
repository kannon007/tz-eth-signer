pub mod consensus;
pub mod gloas;
pub mod izar;

pub use consensus::*;
pub use gloas::*;
pub use izar::*;

use alloc::boxed::Box;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

pub type Bytes20 = [u8; 20];
pub type Bytes32 = [u8; 32];
pub type Bytes40 = [u8; 40];
pub type Bytes48 = [u8; 48];
pub type Bytes64 = [u8; 64];
pub type Bytes80 = [u8; 80];
pub type Bytes96 = [u8; 96];
pub type Bytes256 = [u8; 256];
pub type Version = [u8; 4];
pub type Root = [u8; 32];
pub type Domain = [u8; 32];
pub type DomainType = [u8; 4];

// Mainnet / consensus-spec structural bounds.
pub const MAX_PROPOSER_SLASHINGS: usize = 16;
pub const MAX_ATTESTER_SLASHINGS_PHASE0: usize = 2;
pub const MAX_ATTESTATIONS_PHASE0: usize = 128;
pub const MAX_DEPOSITS_PHASE0: usize = 16;
pub const MAX_VOLUNTARY_EXITS: usize = 16;
pub const DEPOSIT_PROOF_LEN: usize = 33;
pub const MAX_VALIDATORS_PER_COMMITTEE: usize = 2048;
pub const MAX_COMMITTEES_PER_SLOT_MAINNET: usize = 64;
pub const MAX_COMMITTEES_PER_SLOT_MINIMAL: usize = 4;
pub const MAX_AGG_BITS_BYTES_PHASE0: usize = 257;
pub const MAX_AGG_BITS_BYTES_ELECTRA: usize = 16385;
pub const MAX_COMMITTEE_BITS_BYTES: usize = 8;
pub const MAX_SYNC_COMMITTEE_BITS_BYTES: usize = 64;
pub const MAX_SYNC_SUBCOMMITTEE_BITS_BYTES: usize = 16;
pub const MAX_EXTRA_DATA_BYTES: usize = 32;
pub const MAX_BLOB_COMMITMENTS_PER_BLOCK: usize = 4096;
pub const MAX_WITHDRAWALS_PER_PAYLOAD: usize = 16;
pub const MAX_TRANSACTIONS_PER_PAYLOAD: usize = 1_048_576;
pub const MAX_WIRE_TRANSACTIONS_PER_PAYLOAD: usize = 32_768;
pub const MAX_DEPOSIT_REQUESTS_PER_PAYLOAD: usize = 8_192;
pub const MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD: usize = 16;
pub const MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD: usize = 2;
pub const MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD: usize = 64;
pub const MAX_LEGACY_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD: usize = 64;
pub const MAX_VALIDATOR_DEPOSIT_REQUESTS_PER_PAYLOAD: usize = 64;
pub const MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD: usize = 16;
pub const MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD: usize = 1024;
pub const MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD: usize = 1024;
pub const MAX_BUILDER_AUTH_DATA_SIZE: usize = 4096;
/// Cumulative cap on `signed_blocks + signed_attestations` across one `InterchangeData` frame.
pub const MAX_TOTAL_INTERCHANGE_ENTRIES: usize = 32_768;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum NetworkPreset {
    Mainnet = 0,
    Minimal = 1,
}

impl NetworkPreset {
    pub const fn slots_per_epoch(self) -> u64 {
        match self {
            NetworkPreset::Mainnet => 32,
            NetworkPreset::Minimal => 8,
        }
    }

    pub const fn seconds_per_slot(self) -> u64 {
        match self {
            NetworkPreset::Mainnet => 12,
            NetworkPreset::Minimal => 6,
        }
    }

    pub const fn max_committees_per_slot(self) -> usize {
        match self {
            NetworkPreset::Mainnet => MAX_COMMITTEES_PER_SLOT_MAINNET,
            NetworkPreset::Minimal => MAX_COMMITTEES_PER_SLOT_MINIMAL,
        }
    }

    pub const fn electra_aggregation_bits_limit(self) -> usize {
        MAX_VALIDATORS_PER_COMMITTEE * self.max_committees_per_slot()
    }

    pub const fn sync_committee_size(self) -> usize {
        match self {
            NetworkPreset::Mainnet => 512,
            NetworkPreset::Minimal => 32,
        }
    }

    pub const fn sync_committee_subcommittee_size(self) -> usize {
        match self {
            NetworkPreset::Mainnet => 128,
            NetworkPreset::Minimal => 8,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum ForkName {
    Phase0 = 0,
    Altair = 1,
    Bellatrix = 2,
    Capella = 3,
    Deneb = 4,
    Electra = 5,
    Fulu = 6,
    Gloas = 7,
    Heze = 8,
    Izar = 9,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fork {
    pub previous_version: Version,
    pub current_version: Version,
    pub epoch: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkInfo {
    pub fork: Fork,
    pub genesis_validators_root: Root,
}

// ---------------------------------------------------------------------------
// EIP-3076 v5 Slashing Protection Interchange Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterchangeSignedBlock {
    pub slot: u64,
    pub signing_root: Option<Root>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterchangeSignedAttestation {
    pub source_epoch: u64,
    pub target_epoch: u64,
    pub signing_root: Option<Root>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterchangeValidatorData {
    #[serde(with = "crate::codec::fixed_array")]
    pub pubkey: Bytes48,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, { crate::pq::MAX_INTERCHANGE_ENTRIES_PER_VALIDATOR }>")]
    pub signed_blocks: Vec<InterchangeSignedBlock>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, { crate::pq::MAX_INTERCHANGE_ENTRIES_PER_VALIDATOR }>")]
    pub signed_attestations: Vec<InterchangeSignedAttestation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterchangeData {
    pub format_version: u32,
    pub genesis_validators_root: Root,
    #[serde(deserialize_with = "crate::bounded::deserialize_interchange_validators")]
    pub data: Vec<InterchangeValidatorData>,
}

// ---------------------------------------------------------------------------
// All 18 Ethereum remote-signing-api v1.4.0 BLS Signing Payloads
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SigningPayload {
    AggregationSlot {
        fork_info: ForkInfo,
        slot: u64,
    },
    AggregateAndProof {
        fork_info: ForkInfo,
        aggregate_and_proof: Box<AggregateAndProofPhase0>,
    },
    AggregateAndProofV2 {
        fork_info: ForkInfo,
        version: ForkName,
        aggregate_and_proof: Box<AggregateAndProofV2Data>,
    },
    Attestation {
        fork_info: ForkInfo,
        attestation: AttestationData,
    },
    Block {
        fork_info: ForkInfo,
        block: Box<BeaconBlockPhase0>,
    },
    BlockV2 {
        fork_info: ForkInfo,
        version: ForkName,
        block: BlockV2Data,
    },
    Deposit {
        deposit: DepositSigningData,
    },
    RandaoReveal {
        fork_info: ForkInfo,
        epoch: u64,
    },
    VoluntaryExit {
        fork_info: ForkInfo,
        voluntary_exit: VoluntaryExit,
    },
    SyncCommitteeMessage {
        fork_info: ForkInfo,
        sync_committee_message: SyncCommitteeMessageData,
    },
    SyncCommitteeSelectionProof {
        fork_info: ForkInfo,
        sync_aggregator_selection_data: SyncAggregatorSelectionData,
    },
    SyncCommitteeContributionAndProof {
        fork_info: ForkInfo,
        contribution_and_proof: Box<ContributionAndProof>,
    },
    ValidatorRegistration {
        validator_registration: ValidatorRegistration,
    },
    ExecutionPayloadBid {
        fork_info: ForkInfo,
        version: ForkName,
        data: Box<ExecutionPayloadBidGloas>,
    },
    ExecutionPayloadEnvelope {
        fork_info: ForkInfo,
        version: ForkName,
        data: Box<ExecutionPayloadEnvelopeGloas>,
    },
    PayloadAttestationMessage {
        fork_info: ForkInfo,
        version: ForkName,
        data: PayloadAttestationDataGloas,
    },
    ProposerPreferences {
        fork_info: ForkInfo,
        version: ForkName,
        data: ProposerPreferencesGloas,
    },
    BuilderRequestAuth {
        version: ForkName,
        data: BuilderRequestAuthGloas,
    },
}

impl SigningPayload {
    pub fn fork_info(&self) -> Option<&ForkInfo> {
        match self {
            SigningPayload::AggregationSlot { fork_info, .. }
            | SigningPayload::AggregateAndProof { fork_info, .. }
            | SigningPayload::AggregateAndProofV2 { fork_info, .. }
            | SigningPayload::Attestation { fork_info, .. }
            | SigningPayload::Block { fork_info, .. }
            | SigningPayload::BlockV2 { fork_info, .. }
            | SigningPayload::RandaoReveal { fork_info, .. }
            | SigningPayload::VoluntaryExit { fork_info, .. }
            | SigningPayload::SyncCommitteeMessage { fork_info, .. }
            | SigningPayload::SyncCommitteeSelectionProof { fork_info, .. }
            | SigningPayload::SyncCommitteeContributionAndProof { fork_info, .. }
            | SigningPayload::ExecutionPayloadBid { fork_info, .. }
            | SigningPayload::ExecutionPayloadEnvelope { fork_info, .. }
            | SigningPayload::PayloadAttestationMessage { fork_info, .. }
            | SigningPayload::ProposerPreferences { fork_info, .. } => Some(fork_info),
            SigningPayload::Deposit { .. }
            | SigningPayload::ValidatorRegistration { .. }
            | SigningPayload::BuilderRequestAuth { .. } => None,
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            SigningPayload::AggregationSlot { .. } => "AGGREGATION_SLOT",
            SigningPayload::AggregateAndProof { .. } => "AGGREGATE_AND_PROOF",
            SigningPayload::AggregateAndProofV2 { .. } => "AGGREGATE_AND_PROOF_V2",
            SigningPayload::Attestation { .. } => "ATTESTATION",
            SigningPayload::Block { .. } => "BLOCK",
            SigningPayload::BlockV2 { .. } => "BLOCK_V2",
            SigningPayload::Deposit { .. } => "DEPOSIT",
            SigningPayload::RandaoReveal { .. } => "RANDAO_REVEAL",
            SigningPayload::VoluntaryExit { .. } => "VOLUNTARY_EXIT",
            SigningPayload::SyncCommitteeMessage { .. } => "SYNC_COMMITTEE_MESSAGE",
            SigningPayload::SyncCommitteeSelectionProof { .. } => "SYNC_COMMITTEE_SELECTION_PROOF",
            SigningPayload::SyncCommitteeContributionAndProof { .. } => {
                "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF"
            }
            SigningPayload::ValidatorRegistration { .. } => "VALIDATOR_REGISTRATION",
            SigningPayload::ExecutionPayloadBid { .. } => "EXECUTION_PAYLOAD_BID",
            SigningPayload::ExecutionPayloadEnvelope { .. } => "EXECUTION_PAYLOAD_ENVELOPE",
            SigningPayload::PayloadAttestationMessage { .. } => "PAYLOAD_ATTESTATION_MESSAGE",
            SigningPayload::ProposerPreferences { .. } => "PROPOSER_PREFERENCES",
            SigningPayload::BuilderRequestAuth { .. } => "BUILDER_REQUEST_AUTH",
        }
    }
}
