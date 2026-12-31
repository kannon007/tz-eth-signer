//! Declarative `serde::Deserialize` DTOs for Gloas (EIP-7732) Web3Signer v1.4.0 signing types.

use serde::Deserialize;
use tz_signer_wire::*;

use crate::api_types::eth_serde;

#[derive(Deserialize)]
pub(crate) struct ExecBidGloasDto {
    #[serde(with = "eth_serde::hex_fixed")] parent_block_hash: Bytes32,
    #[serde(with = "eth_serde::hex_fixed")] parent_block_root: Root,
    #[serde(with = "eth_serde::hex_fixed")] block_hash: Bytes32,
    #[serde(with = "eth_serde::hex_fixed")] prev_randao: Bytes32,
    #[serde(with = "eth_serde::hex_fixed")] fee_recipient: Bytes20,
    #[serde(with = "eth_serde::u64_val")] gas_limit: u64,
    #[serde(with = "eth_serde::u64_val")] builder_index: u64,
    #[serde(with = "eth_serde::u64_val")] slot: u64,
    #[serde(with = "eth_serde::u64_val")] value: u64,
    #[serde(with = "eth_serde::u64_val")] execution_payment: u64,
    #[serde(with = "eth_serde::vec_hex_fixed")] blob_kzg_commitments: Vec<Bytes48>,
    #[serde(with = "eth_serde::hex_fixed")] execution_requests_root: Root,
}
impl From<ExecBidGloasDto> for ExecutionPayloadBidGloas {
    fn from(d: ExecBidGloasDto) -> Self {
        Self {
            parent_block_hash: d.parent_block_hash, parent_block_root: d.parent_block_root, block_hash: d.block_hash,
            prev_randao: d.prev_randao, fee_recipient: d.fee_recipient, gas_limit: d.gas_limit, builder_index: d.builder_index,
            slot: d.slot, value: d.value, execution_payment: d.execution_payment,
            blob_kzg_commitments: d.blob_kzg_commitments, execution_requests_root: d.execution_requests_root,
        }
    }
}

#[derive(Deserialize)]
struct WithdrawalDto {
    #[serde(with = "eth_serde::u64_val")] index: u64,
    #[serde(with = "eth_serde::u64_val")] validator_index: u64,
    #[serde(with = "eth_serde::hex_fixed")] address: Bytes20,
    #[serde(with = "eth_serde::u64_val")] amount: u64,
}
impl From<WithdrawalDto> for Withdrawal {
    fn from(d: WithdrawalDto) -> Self {
        Self { index: d.index, validator_index: d.validator_index, address: d.address, amount: d.amount }
    }
}

#[derive(Deserialize)]
pub(crate) struct ExecPayloadGloasDto {
    #[serde(with = "eth_serde::hex_fixed")] parent_hash: Bytes32,
    #[serde(with = "eth_serde::hex_fixed")] fee_recipient: Bytes20,
    #[serde(with = "eth_serde::hex_fixed")] state_root: Bytes32,
    #[serde(with = "eth_serde::hex_fixed")] receipts_root: Bytes32,
    #[serde(with = "eth_serde::hex_fixed")] logs_bloom: Bytes256,
    #[serde(with = "eth_serde::hex_fixed")] prev_randao: Bytes32,
    #[serde(with = "eth_serde::u64_val")] block_number: u64,
    #[serde(with = "eth_serde::u64_val")] gas_limit: u64,
    #[serde(with = "eth_serde::u64_val")] gas_used: u64,
    #[serde(with = "eth_serde::u64_val")] timestamp: u64,
    #[serde(with = "eth_serde::hex_vec")] extra_data: Vec<u8>,
    #[serde(with = "eth_serde::u256_dec_le")] base_fee_per_gas: Bytes32,
    #[serde(with = "eth_serde::hex_fixed")] block_hash: Bytes32,
    #[serde(with = "eth_serde::vec_hex_vec")] transactions: Vec<Vec<u8>>,
    withdrawals: Vec<WithdrawalDto>,
    #[serde(with = "eth_serde::u64_val")] blob_gas_used: u64,
    #[serde(with = "eth_serde::u64_val")] excess_blob_gas: u64,
    #[serde(with = "eth_serde::hex_vec")] block_access_list: Vec<u8>,
    #[serde(with = "eth_serde::u64_val")] slot_number: u64,
}
impl From<ExecPayloadGloasDto> for ExecutionPayloadGloas {
    fn from(d: ExecPayloadGloasDto) -> Self {
        Self {
            parent_hash: d.parent_hash, fee_recipient: d.fee_recipient, state_root: d.state_root, receipts_root: d.receipts_root,
            logs_bloom: d.logs_bloom, prev_randao: d.prev_randao, block_number: d.block_number, gas_limit: d.gas_limit,
            gas_used: d.gas_used, timestamp: d.timestamp, extra_data: d.extra_data, base_fee_per_gas: d.base_fee_per_gas,
            block_hash: d.block_hash, transactions: d.transactions, withdrawals: d.withdrawals.into_iter().map(Into::into).collect(),
            blob_gas_used: d.blob_gas_used, excess_blob_gas: d.excess_blob_gas, block_access_list: d.block_access_list,
            slot_number: d.slot_number,
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct DepReqDto { #[serde(with = "eth_serde::hex_fixed")] pubkey: Bytes48, #[serde(with = "eth_serde::hex_fixed")] withdrawal_credentials: Bytes32, #[serde(with = "eth_serde::u64_val")] amount: u64, #[serde(with = "eth_serde::hex_fixed")] signature: Bytes96, #[serde(with = "eth_serde::u64_val")] index: u64 }
impl From<DepReqDto> for DepositRequest {
    fn from(x: DepReqDto) -> Self { Self { pubkey: x.pubkey, withdrawal_credentials: x.withdrawal_credentials, amount: x.amount, signature: x.signature, index: x.index } }
}
#[derive(Deserialize)]
pub(crate) struct WdReqDto { #[serde(with = "eth_serde::hex_fixed")] source_address: Bytes20, #[serde(with = "eth_serde::hex_fixed")] validator_pubkey: Bytes48, #[serde(with = "eth_serde::u64_val")] amount: u64 }
impl From<WdReqDto> for WithdrawalRequest {
    fn from(x: WdReqDto) -> Self { Self { source_address: x.source_address, validator_pubkey: x.validator_pubkey, amount: x.amount } }
}
#[derive(Deserialize)]
pub(crate) struct ConsReqDto { #[serde(with = "eth_serde::hex_fixed")] source_address: Bytes20, #[serde(with = "eth_serde::hex_fixed")] source_pubkey: Bytes48, #[serde(with = "eth_serde::hex_fixed")] target_pubkey: Bytes48 }
impl From<ConsReqDto> for ConsolidationRequest {
    fn from(x: ConsReqDto) -> Self { Self { source_address: x.source_address, source_pubkey: x.source_pubkey, target_pubkey: x.target_pubkey } }
}
#[derive(Deserialize)]
pub(crate) struct BDepReqDto { #[serde(with = "eth_serde::hex_fixed")] pubkey: Bytes48, #[serde(with = "eth_serde::hex_fixed")] withdrawal_credentials: Bytes32, #[serde(with = "eth_serde::u64_val")] amount: u64, #[serde(with = "eth_serde::hex_fixed")] signature: Bytes96 }
impl From<BDepReqDto> for BuilderDepositRequest {
    fn from(x: BDepReqDto) -> Self { Self { pubkey: x.pubkey, withdrawal_credentials: x.withdrawal_credentials, amount: x.amount, signature: x.signature } }
}
#[derive(Deserialize)]
pub(crate) struct BExitReqDto { #[serde(with = "eth_serde::hex_fixed")] source_address: Bytes20, #[serde(with = "eth_serde::hex_fixed")] pubkey: Bytes48 }
impl From<BExitReqDto> for BuilderExitRequest {
    fn from(x: BExitReqDto) -> Self { Self { source_address: x.source_address, pubkey: x.pubkey } }
}

#[derive(Deserialize)]
pub(crate) struct ExecReqsGloasDto {
    deposits: Vec<DepReqDto>,
    withdrawals: Vec<WdReqDto>,
    consolidations: Vec<ConsReqDto>,
    builder_deposits: Vec<BDepReqDto>,
    builder_exits: Vec<BExitReqDto>,
}
impl From<ExecReqsGloasDto> for ExecutionRequestsGloas {
    fn from(d: ExecReqsGloasDto) -> Self {
        Self {
            deposits: d.deposits.into_iter().map(|x| DepositRequest { pubkey: x.pubkey, withdrawal_credentials: x.withdrawal_credentials, amount: x.amount, signature: x.signature, index: x.index }).collect(),
            withdrawals: d.withdrawals.into_iter().map(|x| WithdrawalRequest { source_address: x.source_address, validator_pubkey: x.validator_pubkey, amount: x.amount }).collect(),
            consolidations: d.consolidations.into_iter().map(|x| ConsolidationRequest { source_address: x.source_address, source_pubkey: x.source_pubkey, target_pubkey: x.target_pubkey }).collect(),
            builder_deposits: d.builder_deposits.into_iter().map(|x| BuilderDepositRequest { pubkey: x.pubkey, withdrawal_credentials: x.withdrawal_credentials, amount: x.amount, signature: x.signature }).collect(),
            builder_exits: d.builder_exits.into_iter().map(|x| BuilderExitRequest { source_address: x.source_address, pubkey: x.pubkey }).collect(),
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct ExecEnvGloasDto {
    payload: ExecPayloadGloasDto,
    execution_requests: ExecReqsGloasDto,
    #[serde(with = "eth_serde::u64_val")] builder_index: u64,
    #[serde(with = "eth_serde::hex_fixed")] beacon_block_root: Root,
    #[serde(with = "eth_serde::hex_fixed")] parent_beacon_block_root: Root,
}
impl From<ExecEnvGloasDto> for ExecutionPayloadEnvelopeGloas {
    fn from(d: ExecEnvGloasDto) -> Self {
        Self { payload: d.payload.into(), execution_requests: d.execution_requests.into(), builder_index: d.builder_index, beacon_block_root: d.beacon_block_root, parent_beacon_block_root: d.parent_beacon_block_root }
    }
}

#[derive(Deserialize)]
pub(crate) struct PayloadAttDto {
    #[serde(with = "eth_serde::hex_fixed")] pub beacon_block_root: Root,
    #[serde(with = "eth_serde::u64_val")] pub slot: u64,
    pub payload_present: bool,
    pub blob_data_available: bool,
}

#[derive(Deserialize)]
pub(crate) struct ProposerPrefDto {
    #[serde(with = "eth_serde::hex_fixed")] pub dependent_root: Root,
    #[serde(with = "eth_serde::u64_val")] pub proposal_slot: u64,
    #[serde(with = "eth_serde::u64_val")] pub validator_index: u64,
    #[serde(with = "eth_serde::hex_fixed")] pub fee_recipient: Bytes20,
    #[serde(with = "eth_serde::u64_val")] pub target_gas_limit: u64,
}

#[derive(Deserialize)]
pub(crate) struct BuilderAuthDto {
    #[serde(with = "eth_serde::hex_vec")] pub data: Vec<u8>,
    #[serde(with = "eth_serde::u64_val")] pub slot: u64,
}
