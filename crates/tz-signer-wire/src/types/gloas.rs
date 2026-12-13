use alloc::vec::Vec;

use crate::codec::{Decoder, Encoder, WireDecode, WireEncode, WireError, MAX_WIRE_MESSAGE_SIZE};
use crate::types::{
    Bytes20, Bytes256, Bytes32, Bytes48, Bytes96, Root, MAX_BLOB_COMMITMENTS_PER_BLOCK,
    MAX_BUILDER_AUTH_DATA_SIZE, MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD,
    MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD, MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD,
    MAX_EXTRA_DATA_BYTES, MAX_WIRE_TRANSACTIONS_PER_PAYLOAD, MAX_WITHDRAWALS_PER_PAYLOAD,
    MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionPayloadBidGloas {
    pub parent_block_hash: Bytes32,
    pub parent_block_root: Root,
    pub block_hash: Bytes32,
    pub prev_randao: Bytes32,
    pub fee_recipient: Bytes20,
    pub gas_limit: u64,
    pub builder_index: u64,
    pub slot: u64,
    pub value: u64,
    pub execution_payment: u64,
    pub blob_kzg_commitments: Vec<Bytes48>,
    pub execution_requests_root: Root,
}

impl WireEncode for ExecutionPayloadBidGloas {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.parent_block_hash);
        enc.write_fixed(&self.parent_block_root);
        enc.write_fixed(&self.block_hash);
        enc.write_fixed(&self.prev_randao);
        enc.write_fixed(&self.fee_recipient);
        enc.write_u64(self.gas_limit);
        enc.write_u64(self.builder_index);
        enc.write_u64(self.slot);
        enc.write_u64(self.value);
        enc.write_u64(self.execution_payment);
        enc.write_vec(&self.blob_kzg_commitments);
        enc.write_fixed(&self.execution_requests_root);
    }
}

impl WireDecode for ExecutionPayloadBidGloas {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            parent_block_hash: dec.read_fixed::<32>()?,
            parent_block_root: dec.read_fixed::<32>()?,
            block_hash: dec.read_fixed::<32>()?,
            prev_randao: dec.read_fixed::<32>()?,
            fee_recipient: dec.read_fixed::<20>()?,
            gas_limit: dec.read_u64()?,
            builder_index: dec.read_u64()?,
            slot: dec.read_u64()?,
            value: dec.read_u64()?,
            execution_payment: dec.read_u64()?,
            blob_kzg_commitments: dec.read_vec(
                0,
                MAX_BLOB_COMMITMENTS_PER_BLOCK,
                48,
                <[u8; 48]>::decode,
            )?,
            execution_requests_root: dec.read_fixed::<32>()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Withdrawal {
    pub index: u64,
    pub validator_index: u64,
    pub address: Bytes20,
    pub amount: u64,
}

impl WireEncode for Withdrawal {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u64(self.index);
        enc.write_u64(self.validator_index);
        enc.write_fixed(&self.address);
        enc.write_u64(self.amount);
    }
}

impl WireDecode for Withdrawal {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            index: dec.read_u64()?,
            validator_index: dec.read_u64()?,
            address: dec.read_fixed::<20>()?,
            amount: dec.read_u64()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionPayloadGloas {
    pub parent_hash: Bytes32,
    pub fee_recipient: Bytes20,
    pub state_root: Bytes32,
    pub receipts_root: Bytes32,
    pub logs_bloom: Bytes256,
    pub prev_randao: Bytes32,
    pub block_number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub extra_data: Vec<u8>,
    /// Little-endian 256-bit unsigned integer (SSZ `Uint256`).
    pub base_fee_per_gas: Bytes32,
    pub block_hash: Bytes32,
    pub transactions: Vec<Vec<u8>>,
    pub withdrawals: Vec<Withdrawal>,
    pub blob_gas_used: u64,
    pub excess_blob_gas: u64,
    pub block_access_list: Vec<u8>,
    pub slot_number: u64,
}

impl WireEncode for ExecutionPayloadGloas {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.parent_hash);
        enc.write_fixed(&self.fee_recipient);
        enc.write_fixed(&self.state_root);
        enc.write_fixed(&self.receipts_root);
        enc.write_fixed(&self.logs_bloom);
        enc.write_fixed(&self.prev_randao);
        enc.write_u64(self.block_number);
        enc.write_u64(self.gas_limit);
        enc.write_u64(self.gas_used);
        enc.write_u64(self.timestamp);
        enc.write_bytes(&self.extra_data);
        enc.write_fixed(&self.base_fee_per_gas);
        enc.write_fixed(&self.block_hash);
        let tx_len = u32::try_from(self.transactions.len()).unwrap_or(u32::MAX);
        enc.write_u32(tx_len);
        for tx in &self.transactions {
            enc.write_bytes(tx);
        }
        enc.write_vec(&self.withdrawals);
        enc.write_u64(self.blob_gas_used);
        enc.write_u64(self.excess_blob_gas);
        enc.write_bytes(&self.block_access_list);
        enc.write_u64(self.slot_number);
    }
}

impl WireDecode for ExecutionPayloadGloas {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        let parent_hash = dec.read_fixed::<32>()?;
        let fee_recipient = dec.read_fixed::<20>()?;
        let state_root = dec.read_fixed::<32>()?;
        let receipts_root = dec.read_fixed::<32>()?;
        let logs_bloom = dec.read_fixed::<256>()?;
        let prev_randao = dec.read_fixed::<32>()?;
        let block_number = dec.read_u64()?;
        let gas_limit = dec.read_u64()?;
        let gas_used = dec.read_u64()?;
        let timestamp = dec.read_u64()?;
        let extra_data = dec.read_bytes(0, MAX_EXTRA_DATA_BYTES)?;
        let base_fee_per_gas = dec.read_fixed::<32>()?;
        let block_hash = dec.read_fixed::<32>()?;
        let transactions = dec.read_vec(0, MAX_WIRE_TRANSACTIONS_PER_PAYLOAD, 4, |d| {
            d.read_bytes(0, MAX_WIRE_MESSAGE_SIZE)
        })?;
        let withdrawals = dec.read_vec(0, MAX_WITHDRAWALS_PER_PAYLOAD, 44, Withdrawal::decode)?;
        let blob_gas_used = dec.read_u64()?;
        let excess_blob_gas = dec.read_u64()?;
        let block_access_list = dec.read_bytes(0, MAX_WIRE_MESSAGE_SIZE)?;
        let slot_number = dec.read_u64()?;
        Ok(Self {
            parent_hash,
            fee_recipient,
            state_root,
            receipts_root,
            logs_bloom,
            prev_randao,
            block_number,
            gas_limit,
            gas_used,
            timestamp,
            extra_data,
            base_fee_per_gas,
            block_hash,
            transactions,
            withdrawals,
            blob_gas_used,
            excess_blob_gas,
            block_access_list,
            slot_number,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepositRequest {
    pub pubkey: Bytes48,
    pub withdrawal_credentials: Bytes32,
    pub amount: u64,
    pub signature: Bytes96,
    pub index: u64,
}

impl WireEncode for DepositRequest {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.pubkey);
        enc.write_fixed(&self.withdrawal_credentials);
        enc.write_u64(self.amount);
        enc.write_fixed(&self.signature);
        enc.write_u64(self.index);
    }
}

impl WireDecode for DepositRequest {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            pubkey: dec.read_fixed::<48>()?,
            withdrawal_credentials: dec.read_fixed::<32>()?,
            amount: dec.read_u64()?,
            signature: dec.read_fixed::<96>()?,
            index: dec.read_u64()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WithdrawalRequest {
    pub source_address: Bytes20,
    pub validator_pubkey: Bytes48,
    pub amount: u64,
}

impl WireEncode for WithdrawalRequest {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.source_address);
        enc.write_fixed(&self.validator_pubkey);
        enc.write_u64(self.amount);
    }
}

impl WireDecode for WithdrawalRequest {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            source_address: dec.read_fixed::<20>()?,
            validator_pubkey: dec.read_fixed::<48>()?,
            amount: dec.read_u64()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsolidationRequest {
    pub source_address: Bytes20,
    pub source_pubkey: Bytes48,
    pub target_pubkey: Bytes48,
}

impl WireEncode for ConsolidationRequest {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.source_address);
        enc.write_fixed(&self.source_pubkey);
        enc.write_fixed(&self.target_pubkey);
    }
}

impl WireDecode for ConsolidationRequest {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            source_address: dec.read_fixed::<20>()?,
            source_pubkey: dec.read_fixed::<48>()?,
            target_pubkey: dec.read_fixed::<48>()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuilderDepositRequest {
    pub pubkey: Bytes48,
    pub withdrawal_credentials: Bytes32,
    pub amount: u64,
    pub signature: Bytes96,
}

impl WireEncode for BuilderDepositRequest {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.pubkey);
        enc.write_fixed(&self.withdrawal_credentials);
        enc.write_u64(self.amount);
        enc.write_fixed(&self.signature);
    }
}

impl WireDecode for BuilderDepositRequest {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            pubkey: dec.read_fixed::<48>()?,
            withdrawal_credentials: dec.read_fixed::<32>()?,
            amount: dec.read_u64()?,
            signature: dec.read_fixed::<96>()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuilderExitRequest {
    pub source_address: Bytes20,
    pub pubkey: Bytes48,
}

impl WireEncode for BuilderExitRequest {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.source_address);
        enc.write_fixed(&self.pubkey);
    }
}

impl WireDecode for BuilderExitRequest {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            source_address: dec.read_fixed::<20>()?,
            pubkey: dec.read_fixed::<48>()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionRequestsGloas {
    pub deposits: Vec<DepositRequest>,
    pub withdrawals: Vec<WithdrawalRequest>,
    pub consolidations: Vec<ConsolidationRequest>,
    pub builder_deposits: Vec<BuilderDepositRequest>,
    pub builder_exits: Vec<BuilderExitRequest>,
}

impl WireEncode for ExecutionRequestsGloas {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_vec(&self.deposits);
        enc.write_vec(&self.withdrawals);
        enc.write_vec(&self.consolidations);
        enc.write_vec(&self.builder_deposits);
        enc.write_vec(&self.builder_exits);
    }
}

impl WireDecode for ExecutionRequestsGloas {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            deposits: dec.read_vec(0, MAX_WIRE_MESSAGE_SIZE / 192, 192, DepositRequest::decode)?,
            withdrawals: dec.read_vec(
                0,
                MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD,
                76,
                WithdrawalRequest::decode,
            )?,
            consolidations: dec.read_vec(
                0,
                MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD,
                116,
                ConsolidationRequest::decode,
            )?,
            builder_deposits: dec.read_vec(
                0,
                MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD,
                184,
                BuilderDepositRequest::decode,
            )?,
            builder_exits: dec.read_vec(
                0,
                MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD,
                68,
                BuilderExitRequest::decode,
            )?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionPayloadEnvelopeGloas {
    pub payload: ExecutionPayloadGloas,
    pub execution_requests: ExecutionRequestsGloas,
    pub builder_index: u64,
    pub beacon_block_root: Root,
    pub parent_beacon_block_root: Root,
}

impl WireEncode for ExecutionPayloadEnvelopeGloas {
    fn encode(&self, enc: &mut Encoder) {
        self.payload.encode(enc);
        self.execution_requests.encode(enc);
        enc.write_u64(self.builder_index);
        enc.write_fixed(&self.beacon_block_root);
        enc.write_fixed(&self.parent_beacon_block_root);
    }
}

impl WireDecode for ExecutionPayloadEnvelopeGloas {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            payload: ExecutionPayloadGloas::decode(dec)?,
            execution_requests: ExecutionRequestsGloas::decode(dec)?,
            builder_index: dec.read_u64()?,
            beacon_block_root: dec.read_fixed::<32>()?,
            parent_beacon_block_root: dec.read_fixed::<32>()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadAttestationDataGloas {
    pub beacon_block_root: Root,
    pub slot: u64,
    pub payload_present: bool,
    pub blob_data_available: bool,
}

impl WireEncode for PayloadAttestationDataGloas {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.beacon_block_root);
        enc.write_u64(self.slot);
        enc.write_bool(self.payload_present);
        enc.write_bool(self.blob_data_available);
    }
}

impl WireDecode for PayloadAttestationDataGloas {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            beacon_block_root: dec.read_fixed::<32>()?,
            slot: dec.read_u64()?,
            payload_present: dec.read_bool()?,
            blob_data_available: dec.read_bool()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProposerPreferencesGloas {
    pub dependent_root: Root,
    pub proposal_slot: u64,
    pub validator_index: u64,
    pub fee_recipient: Bytes20,
    pub target_gas_limit: u64,
}

impl WireEncode for ProposerPreferencesGloas {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.dependent_root);
        enc.write_u64(self.proposal_slot);
        enc.write_u64(self.validator_index);
        enc.write_fixed(&self.fee_recipient);
        enc.write_u64(self.target_gas_limit);
    }
}

impl WireDecode for ProposerPreferencesGloas {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            dependent_root: dec.read_fixed::<32>()?,
            proposal_slot: dec.read_u64()?,
            validator_index: dec.read_u64()?,
            fee_recipient: dec.read_fixed::<20>()?,
            target_gas_limit: dec.read_u64()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuilderRequestAuthGloas {
    /// Non-empty opaque auth bytes (`1..=4096`).
    pub data: Vec<u8>,
    pub slot: u64,
}

impl WireEncode for BuilderRequestAuthGloas {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_bytes(&self.data);
        enc.write_u64(self.slot);
    }
}

impl WireDecode for BuilderRequestAuthGloas {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            data: dec.read_bytes(1, MAX_BUILDER_AUTH_DATA_SIZE)?,
            slot: dec.read_u64()?,
        })
    }
}
