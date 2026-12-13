use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::codec::{Decoder, Encoder, WireDecode, WireEncode, WireError};
use crate::types::{
    Bytes20, Bytes32, Bytes48, Bytes96, Root, Version, DEPOSIT_PROOF_LEN,
    MAX_AGG_BITS_BYTES_ELECTRA, MAX_AGG_BITS_BYTES_PHASE0, MAX_ATTESTATIONS_PHASE0,
    MAX_ATTESTER_SLASHINGS_PHASE0, MAX_COMMITTEE_BITS_BYTES, MAX_DEPOSITS_PHASE0,
    MAX_PROPOSER_SLASHINGS, MAX_SYNC_COMMITTEE_BITS_BYTES, MAX_SYNC_SUBCOMMITTEE_BITS_BYTES,
    MAX_VALIDATORS_PER_COMMITTEE, MAX_VOLUNTARY_EXITS,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    pub epoch: u64,
    pub root: Root,
}

impl WireEncode for Checkpoint {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u64(self.epoch);
        enc.write_fixed(&self.root);
    }
}

impl WireDecode for Checkpoint {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            epoch: dec.read_u64()?,
            root: dec.read_fixed::<32>()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestationData {
    pub slot: u64,
    pub index: u64,
    pub beacon_block_root: Root,
    pub source: Checkpoint,
    pub target: Checkpoint,
}

impl WireEncode for AttestationData {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u64(self.slot);
        enc.write_u64(self.index);
        enc.write_fixed(&self.beacon_block_root);
        self.source.encode(enc);
        self.target.encode(enc);
    }
}

impl WireDecode for AttestationData {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            slot: dec.read_u64()?,
            index: dec.read_u64()?,
            beacon_block_root: dec.read_fixed::<32>()?,
            source: Checkpoint::decode(dec)?,
            target: Checkpoint::decode(dec)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationPhase0 {
    /// Raw SSZ-encoded `Bitlist[MAX_VALIDATORS_PER_COMMITTEE]` bytes (includes sentinel bit).
    pub aggregation_bits: Vec<u8>,
    pub data: AttestationData,
    pub signature: Bytes96,
}

impl WireEncode for AttestationPhase0 {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_bytes(&self.aggregation_bits);
        self.data.encode(enc);
        enc.write_fixed(&self.signature);
    }
}

impl WireDecode for AttestationPhase0 {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            aggregation_bits: dec.read_bytes(1, MAX_AGG_BITS_BYTES_PHASE0)?,
            data: AttestationData::decode(dec)?,
            signature: dec.read_fixed::<96>()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationElectra {
    /// Raw SSZ-encoded `Bitlist[MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT]`
    /// (or `ProgressiveBitList` in Gloas) bytes, including sentinel bit.
    pub aggregation_bits: Vec<u8>,
    pub data: AttestationData,
    pub signature: Bytes96,
    /// Raw SSZ-encoded `Bitvector[MAX_COMMITTEES_PER_SLOT]` bytes (8 bytes mainnet, 1 byte minimal).
    pub committee_bits: Vec<u8>,
}

impl WireEncode for AttestationElectra {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_bytes(&self.aggregation_bits);
        self.data.encode(enc);
        enc.write_fixed(&self.signature);
        enc.write_bytes(&self.committee_bits);
    }
}

impl WireDecode for AttestationElectra {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            aggregation_bits: dec.read_bytes(1, MAX_AGG_BITS_BYTES_ELECTRA)?,
            data: AttestationData::decode(dec)?,
            signature: dec.read_fixed::<96>()?,
            committee_bits: dec.read_bytes(1, MAX_COMMITTEE_BITS_BYTES)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregateAndProofPhase0 {
    pub aggregator_index: u64,
    pub aggregate: AttestationPhase0,
    pub selection_proof: Bytes96,
}

impl WireEncode for AggregateAndProofPhase0 {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u64(self.aggregator_index);
        self.aggregate.encode(enc);
        enc.write_fixed(&self.selection_proof);
    }
}

impl WireDecode for AggregateAndProofPhase0 {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            aggregator_index: dec.read_u64()?,
            aggregate: AttestationPhase0::decode(dec)?,
            selection_proof: dec.read_fixed::<96>()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregateAndProofElectra {
    pub aggregator_index: u64,
    pub aggregate: AttestationElectra,
    pub selection_proof: Bytes96,
}

impl WireEncode for AggregateAndProofElectra {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u64(self.aggregator_index);
        self.aggregate.encode(enc);
        enc.write_fixed(&self.selection_proof);
    }
}

impl WireDecode for AggregateAndProofElectra {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            aggregator_index: dec.read_u64()?,
            aggregate: AttestationElectra::decode(dec)?,
            selection_proof: dec.read_fixed::<96>()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AggregateAndProofV2Data {
    Phase0(AggregateAndProofPhase0),
    Electra(AggregateAndProofElectra),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeaconBlockHeader {
    pub slot: u64,
    pub proposer_index: u64,
    pub parent_root: Root,
    pub state_root: Root,
    pub body_root: Root,
}

impl WireEncode for BeaconBlockHeader {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u64(self.slot);
        enc.write_u64(self.proposer_index);
        enc.write_fixed(&self.parent_root);
        enc.write_fixed(&self.state_root);
        enc.write_fixed(&self.body_root);
    }
}

impl WireDecode for BeaconBlockHeader {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            slot: dec.read_u64()?,
            proposer_index: dec.read_u64()?,
            parent_root: dec.read_fixed::<32>()?,
            state_root: dec.read_fixed::<32>()?,
            body_root: dec.read_fixed::<32>()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedBeaconBlockHeader {
    pub message: BeaconBlockHeader,
    pub signature: Bytes96,
}

impl WireEncode for SignedBeaconBlockHeader {
    fn encode(&self, enc: &mut Encoder) {
        self.message.encode(enc);
        enc.write_fixed(&self.signature);
    }
}

impl WireDecode for SignedBeaconBlockHeader {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            message: BeaconBlockHeader::decode(dec)?,
            signature: dec.read_fixed::<96>()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Eth1Data {
    pub deposit_root: Root,
    pub deposit_count: u64,
    pub block_hash: Bytes32,
}

impl WireEncode for Eth1Data {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.deposit_root);
        enc.write_u64(self.deposit_count);
        enc.write_fixed(&self.block_hash);
    }
}

impl WireDecode for Eth1Data {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            deposit_root: dec.read_fixed::<32>()?,
            deposit_count: dec.read_u64()?,
            block_hash: dec.read_fixed::<32>()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProposerSlashing {
    pub signed_header_1: SignedBeaconBlockHeader,
    pub signed_header_2: SignedBeaconBlockHeader,
}

impl WireEncode for ProposerSlashing {
    fn encode(&self, enc: &mut Encoder) {
        self.signed_header_1.encode(enc);
        self.signed_header_2.encode(enc);
    }
}

impl WireDecode for ProposerSlashing {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            signed_header_1: SignedBeaconBlockHeader::decode(dec)?,
            signed_header_2: SignedBeaconBlockHeader::decode(dec)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedAttestationPhase0 {
    pub attesting_indices: Vec<u64>,
    pub data: AttestationData,
    pub signature: Bytes96,
}

impl WireEncode for IndexedAttestationPhase0 {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_vec(&self.attesting_indices);
        self.data.encode(enc);
        enc.write_fixed(&self.signature);
    }
}

impl WireDecode for IndexedAttestationPhase0 {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            attesting_indices: dec.read_vec(0, MAX_VALIDATORS_PER_COMMITTEE, 8, u64::decode)?,
            data: AttestationData::decode(dec)?,
            signature: dec.read_fixed::<96>()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttesterSlashingPhase0 {
    pub attestation_1: IndexedAttestationPhase0,
    pub attestation_2: IndexedAttestationPhase0,
}

impl WireEncode for AttesterSlashingPhase0 {
    fn encode(&self, enc: &mut Encoder) {
        self.attestation_1.encode(enc);
        self.attestation_2.encode(enc);
    }
}

impl WireDecode for AttesterSlashingPhase0 {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            attestation_1: IndexedAttestationPhase0::decode(dec)?,
            attestation_2: IndexedAttestationPhase0::decode(dec)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepositData {
    pub pubkey: Bytes48,
    pub withdrawal_credentials: Bytes32,
    pub amount: u64,
    pub signature: Bytes96,
}

impl WireEncode for DepositData {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.pubkey);
        enc.write_fixed(&self.withdrawal_credentials);
        enc.write_u64(self.amount);
        enc.write_fixed(&self.signature);
    }
}

impl WireDecode for DepositData {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            pubkey: dec.read_fixed::<48>()?,
            withdrawal_credentials: dec.read_fixed::<32>()?,
            amount: dec.read_u64()?,
            signature: dec.read_fixed::<96>()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deposit {
    pub proof: [Bytes32; DEPOSIT_PROOF_LEN],
    pub data: DepositData,
}

impl WireEncode for Deposit {
    fn encode(&self, enc: &mut Encoder) {
        for p in &self.proof {
            enc.write_fixed(p);
        }
        self.data.encode(enc);
    }
}

impl WireDecode for Deposit {
    #[inline(never)]
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        let mut proof = [[0u8; 32]; DEPOSIT_PROOF_LEN];
        for p in &mut proof {
            *p = dec.read_fixed::<32>()?;
        }
        Ok(Self {
            proof,
            data: DepositData::decode(dec)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoluntaryExit {
    pub epoch: u64,
    pub validator_index: u64,
}

impl WireEncode for VoluntaryExit {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u64(self.epoch);
        enc.write_u64(self.validator_index);
    }
}

impl WireDecode for VoluntaryExit {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            epoch: dec.read_u64()?,
            validator_index: dec.read_u64()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedVoluntaryExit {
    pub message: VoluntaryExit,
    pub signature: Bytes96,
}

impl WireEncode for SignedVoluntaryExit {
    fn encode(&self, enc: &mut Encoder) {
        self.message.encode(enc);
        enc.write_fixed(&self.signature);
    }
}

impl WireDecode for SignedVoluntaryExit {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            message: VoluntaryExit::decode(dec)?,
            signature: dec.read_fixed::<96>()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconBlockBodyPhase0 {
    pub randao_reveal: Bytes96,
    pub eth1_data: Eth1Data,
    pub graffiti: Bytes32,
    pub proposer_slashings: Vec<ProposerSlashing>,
    pub attester_slashings: Vec<AttesterSlashingPhase0>,
    pub attestations: Vec<AttestationPhase0>,
    pub deposits: Vec<Deposit>,
    pub voluntary_exits: Vec<SignedVoluntaryExit>,
}

impl WireEncode for BeaconBlockBodyPhase0 {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.randao_reveal);
        self.eth1_data.encode(enc);
        enc.write_fixed(&self.graffiti);
        enc.write_vec(&self.proposer_slashings);
        enc.write_vec(&self.attester_slashings);
        enc.write_vec(&self.attestations);
        enc.write_vec(&self.deposits);
        enc.write_vec(&self.voluntary_exits);
    }
}

impl WireDecode for BeaconBlockBodyPhase0 {
    #[inline(never)]
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            randao_reveal: dec.read_fixed::<96>()?,
            eth1_data: Eth1Data::decode(dec)?,
            graffiti: dec.read_fixed::<32>()?,
            proposer_slashings: dec.read_vec(
                0,
                MAX_PROPOSER_SLASHINGS,
                416,
                ProposerSlashing::decode,
            )?,
            attester_slashings: dec.read_vec(
                0,
                MAX_ATTESTER_SLASHINGS_PHASE0,
                456,
                AttesterSlashingPhase0::decode,
            )?,
            attestations: dec.read_vec(
                0,
                MAX_ATTESTATIONS_PHASE0,
                229,
                AttestationPhase0::decode,
            )?,
            deposits: dec.read_vec(0, MAX_DEPOSITS_PHASE0, 1240, Deposit::decode)?,
            voluntary_exits: dec.read_vec(
                0,
                MAX_VOLUNTARY_EXITS,
                112,
                SignedVoluntaryExit::decode,
            )?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconBlockPhase0 {
    pub slot: u64,
    pub proposer_index: u64,
    pub parent_root: Root,
    pub state_root: Root,
    pub body: BeaconBlockBodyPhase0,
}

impl WireEncode for BeaconBlockPhase0 {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u64(self.slot);
        enc.write_u64(self.proposer_index);
        enc.write_fixed(&self.parent_root);
        enc.write_fixed(&self.state_root);
        self.body.encode(enc);
    }
}

impl WireDecode for BeaconBlockPhase0 {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            slot: dec.read_u64()?,
            proposer_index: dec.read_u64()?,
            parent_root: dec.read_fixed::<32>()?,
            state_root: dec.read_fixed::<32>()?,
            body: BeaconBlockBodyPhase0::decode(dec)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncAggregate {
    /// Raw SSZ `Bitvector[SYNC_COMMITTEE_SIZE]` bytes (64 bytes mainnet, 4 bytes minimal).
    pub sync_committee_bits: Vec<u8>,
    pub sync_committee_signature: Bytes96,
}

impl WireEncode for SyncAggregate {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_bytes(&self.sync_committee_bits);
        enc.write_fixed(&self.sync_committee_signature);
    }
}

impl WireDecode for SyncAggregate {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        let bits = dec.read_bytes(1, MAX_SYNC_COMMITTEE_BITS_BYTES)?;
        if bits.len() != 64 && bits.len() != 4 {
            return Err(WireError::LimitExceeded);
        }
        Ok(Self {
            sync_committee_bits: bits,
            sync_committee_signature: dec.read_fixed::<96>()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconBlockBodyAltair {
    pub base: BeaconBlockBodyPhase0,
    pub sync_aggregate: SyncAggregate,
}

impl WireEncode for BeaconBlockBodyAltair {
    fn encode(&self, enc: &mut Encoder) {
        self.base.encode(enc);
        self.sync_aggregate.encode(enc);
    }
}

impl WireDecode for BeaconBlockBodyAltair {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            base: BeaconBlockBodyPhase0::decode(dec)?,
            sync_aggregate: SyncAggregate::decode(dec)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconBlockAltair {
    pub slot: u64,
    pub proposer_index: u64,
    pub parent_root: Root,
    pub state_root: Root,
    pub body: BeaconBlockBodyAltair,
}

impl WireEncode for BeaconBlockAltair {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u64(self.slot);
        enc.write_u64(self.proposer_index);
        enc.write_fixed(&self.parent_root);
        enc.write_fixed(&self.state_root);
        self.body.encode(enc);
    }
}

impl WireDecode for BeaconBlockAltair {
    #[inline(never)]
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            slot: dec.read_u64()?,
            proposer_index: dec.read_u64()?,
            parent_root: dec.read_fixed::<32>()?,
            state_root: dec.read_fixed::<32>()?,
            body: BeaconBlockBodyAltair::decode(dec)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepositSigningData {
    pub pubkey: Bytes48,
    pub withdrawal_credentials: Bytes32,
    pub amount: u64,
    pub genesis_fork_version: Version,
}

impl WireEncode for DepositSigningData {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.pubkey);
        enc.write_fixed(&self.withdrawal_credentials);
        enc.write_u64(self.amount);
        enc.write_fixed(&self.genesis_fork_version);
    }
}

impl WireDecode for DepositSigningData {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            pubkey: dec.read_fixed::<48>()?,
            withdrawal_credentials: dec.read_fixed::<32>()?,
            amount: dec.read_u64()?,
            genesis_fork_version: dec.read_fixed::<4>()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncCommitteeMessageData {
    pub beacon_block_root: Root,
    pub slot: u64,
}

impl WireEncode for SyncCommitteeMessageData {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.beacon_block_root);
        enc.write_u64(self.slot);
    }
}

impl WireDecode for SyncCommitteeMessageData {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            beacon_block_root: dec.read_fixed::<32>()?,
            slot: dec.read_u64()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncAggregatorSelectionData {
    pub slot: u64,
    pub subcommittee_index: u64,
}

impl WireEncode for SyncAggregatorSelectionData {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u64(self.slot);
        enc.write_u64(self.subcommittee_index);
    }
}

impl WireDecode for SyncAggregatorSelectionData {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            slot: dec.read_u64()?,
            subcommittee_index: dec.read_u64()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncCommitteeContribution {
    pub slot: u64,
    pub beacon_block_root: Root,
    pub subcommittee_index: u64,
    /// Raw SSZ `Bitvector[SYNC_COMMITTEE_SIZE / SYNC_COMMITTEE_SUBNET_COUNT]` bytes (16B mainnet, 1B minimal).
    pub aggregation_bits: Vec<u8>,
    pub signature: Bytes96,
}

impl WireEncode for SyncCommitteeContribution {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u64(self.slot);
        enc.write_fixed(&self.beacon_block_root);
        enc.write_u64(self.subcommittee_index);
        enc.write_bytes(&self.aggregation_bits);
        enc.write_fixed(&self.signature);
    }
}

impl WireDecode for SyncCommitteeContribution {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            slot: dec.read_u64()?,
            beacon_block_root: dec.read_fixed::<32>()?,
            subcommittee_index: dec.read_u64()?,
            aggregation_bits: dec.read_bytes(1, MAX_SYNC_SUBCOMMITTEE_BITS_BYTES)?,
            signature: dec.read_fixed::<96>()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContributionAndProof {
    pub aggregator_index: u64,
    pub contribution: SyncCommitteeContribution,
    pub selection_proof: Bytes96,
}

impl WireEncode for ContributionAndProof {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u64(self.aggregator_index);
        self.contribution.encode(enc);
        enc.write_fixed(&self.selection_proof);
    }
}

impl WireDecode for ContributionAndProof {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            aggregator_index: dec.read_u64()?,
            contribution: SyncCommitteeContribution::decode(dec)?,
            selection_proof: dec.read_fixed::<96>()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatorRegistration {
    pub fee_recipient: Bytes20,
    pub gas_limit: u64,
    pub timestamp: u64,
    pub pubkey: Bytes48,
}

impl WireEncode for ValidatorRegistration {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.fee_recipient);
        enc.write_u64(self.gas_limit);
        enc.write_u64(self.timestamp);
        enc.write_fixed(&self.pubkey);
    }
}

impl WireDecode for ValidatorRegistration {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            fee_recipient: dec.read_fixed::<20>()?,
            gas_limit: dec.read_u64()?,
            timestamp: dec.read_u64()?,
            pubkey: dec.read_fixed::<48>()?,
        })
    }
}
