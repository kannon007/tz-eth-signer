//! Declarative `serde::Deserialize` DTOs for Phase0..Fulu Web3Signer v1.4.0 signing types
//! and unified BLS / Post-Quantum signing request envelope parsers.

use serde::Deserialize;
use tz_signer_wire::*;

use crate::api_types::{eth_serde, ApiParseError, ParsedBlsSignRequest, ParsedPqSignRequest};
use crate::gloas_dto::{
    BuilderAuthDto, ExecBidGloasDto, ExecEnvGloasDto, PayloadAttDto, ProposerPrefDto,
};

fn parse_fork_name(s: &str) -> Result<ForkName, ApiParseError> {
    match s.to_ascii_uppercase().as_str() {
        "PHASE0" => Ok(ForkName::Phase0),
        "ALTAIR" => Ok(ForkName::Altair),
        "BELLATRIX" => Ok(ForkName::Bellatrix),
        "CAPELLA" => Ok(ForkName::Capella),
        "DENEB" => Ok(ForkName::Deneb),
        "ELECTRA" => Ok(ForkName::Electra),
        "FULU" => Ok(ForkName::Fulu),
        "GLOAS" => Ok(ForkName::Gloas),
        other => Err(ApiParseError(format!("unsupported fork version: {other}"))),
    }
}

#[derive(Debug, Deserialize)]
pub struct ForkDto {
    #[serde(alias = "previousVersion", with = "eth_serde::hex_fixed")] previous_version: Version,
    #[serde(alias = "currentVersion", with = "eth_serde::hex_fixed")] current_version: Version,
    #[serde(with = "eth_serde::u64_val")] epoch: u64,
}
#[derive(Debug, Deserialize)]
pub struct ForkInfoDto {
    fork: ForkDto,
    #[serde(alias = "genesisValidatorsRoot", with = "eth_serde::hex_fixed")] genesis_validators_root: Root,
}
impl From<ForkInfoDto> for ForkInfo {
    fn from(d: ForkInfoDto) -> Self {
        Self {
            fork: Fork { previous_version: d.fork.previous_version, current_version: d.fork.current_version, epoch: d.fork.epoch },
            genesis_validators_root: d.genesis_validators_root,
        }
    }
}

#[derive(Deserialize)]
struct CheckpointDto { #[serde(with = "eth_serde::u64_val")] epoch: u64, #[serde(with = "eth_serde::hex_fixed")] root: Root }
impl From<CheckpointDto> for Checkpoint { fn from(d: CheckpointDto) -> Self { Self { epoch: d.epoch, root: d.root } } }

#[derive(Deserialize)]
struct AttDataDto {
    #[serde(with = "eth_serde::u64_val")] slot: u64,
    #[serde(with = "eth_serde::u64_val")] index: u64,
    #[serde(alias = "beaconBlockRoot", with = "eth_serde::hex_fixed")] beacon_block_root: Root,
    source: CheckpointDto,
    target: CheckpointDto,
}
impl From<AttDataDto> for AttestationData {
    fn from(d: AttDataDto) -> Self { Self { slot: d.slot, index: d.index, beacon_block_root: d.beacon_block_root, source: d.source.into(), target: d.target.into() } }
}

#[derive(Deserialize)]
struct AttP0Dto { #[serde(alias = "aggregationBits", with = "eth_serde::hex_vec")] aggregation_bits: Vec<u8>, data: AttDataDto, #[serde(with = "eth_serde::hex_fixed")] signature: Bytes96 }
impl From<AttP0Dto> for AttestationPhase0 { fn from(d: AttP0Dto) -> Self { Self { aggregation_bits: d.aggregation_bits, data: d.data.into(), signature: d.signature } } }

#[derive(Deserialize)]
struct AttElDto { #[serde(alias = "aggregationBits", with = "eth_serde::hex_vec")] aggregation_bits: Vec<u8>, data: AttDataDto, #[serde(with = "eth_serde::hex_fixed")] signature: Bytes96, #[serde(alias = "committeeBits", with = "eth_serde::hex_vec")] committee_bits: Vec<u8> }
impl From<AttElDto> for AttestationElectra { fn from(d: AttElDto) -> Self { Self { aggregation_bits: d.aggregation_bits, data: d.data.into(), signature: d.signature, committee_bits: d.committee_bits } } }

#[derive(Deserialize)]
struct AggP0Dto { #[serde(alias = "aggregatorIndex", with = "eth_serde::u64_val")] aggregator_index: u64, aggregate: AttP0Dto, #[serde(alias = "selectionProof", with = "eth_serde::hex_fixed")] selection_proof: Bytes96 }
impl From<AggP0Dto> for AggregateAndProofPhase0 { fn from(d: AggP0Dto) -> Self { Self { aggregator_index: d.aggregator_index, aggregate: d.aggregate.into(), selection_proof: d.selection_proof } } }

#[derive(Deserialize)]
struct AggElDto { #[serde(alias = "aggregatorIndex", with = "eth_serde::u64_val")] aggregator_index: u64, aggregate: AttElDto, #[serde(alias = "selectionProof", with = "eth_serde::hex_fixed")] selection_proof: Bytes96 }
impl From<AggElDto> for AggregateAndProofElectra { fn from(d: AggElDto) -> Self { Self { aggregator_index: d.aggregator_index, aggregate: d.aggregate.into(), selection_proof: d.selection_proof } } }

#[derive(Deserialize)]
struct HeaderDto { #[serde(with = "eth_serde::u64_val")] slot: u64, #[serde(alias = "proposerIndex", with = "eth_serde::u64_val")] proposer_index: u64, #[serde(alias = "parentRoot", with = "eth_serde::hex_fixed")] parent_root: Root, #[serde(alias = "stateRoot", with = "eth_serde::hex_fixed")] state_root: Root, #[serde(alias = "bodyRoot", with = "eth_serde::hex_fixed")] body_root: Root }
impl From<HeaderDto> for BeaconBlockHeader { fn from(d: HeaderDto) -> Self { Self { slot: d.slot, proposer_index: d.proposer_index, parent_root: d.parent_root, state_root: d.state_root, body_root: d.body_root } } }

#[derive(Deserialize)]
struct SignedHeaderDto { message: HeaderDto, #[serde(with = "eth_serde::hex_fixed")] signature: Bytes96 }
impl From<SignedHeaderDto> for SignedBeaconBlockHeader { fn from(d: SignedHeaderDto) -> Self { Self { message: d.message.into(), signature: d.signature } } }

#[derive(Deserialize)]
struct PropSlashDto { #[serde(alias = "signedHeader1")] signed_header_1: SignedHeaderDto, #[serde(alias = "signedHeader2")] signed_header_2: SignedHeaderDto }
#[derive(Deserialize)]
struct IdxAttDto { #[serde(alias = "attestingIndices", with = "eth_serde::vec_u64_val")] attesting_indices: Vec<u64>, data: AttDataDto, #[serde(with = "eth_serde::hex_fixed")] signature: Bytes96 }
impl From<IdxAttDto> for IndexedAttestationPhase0 { fn from(d: IdxAttDto) -> Self { Self { attesting_indices: d.attesting_indices, data: d.data.into(), signature: d.signature } } }
#[derive(Deserialize)]
struct AttSlashDto { #[serde(alias = "attestation1")] attestation_1: IdxAttDto, #[serde(alias = "attestation2")] attestation_2: IdxAttDto }
#[derive(Deserialize)]
struct Eth1Dto { #[serde(alias = "depositRoot", with = "eth_serde::hex_fixed")] deposit_root: Root, #[serde(alias = "depositCount", with = "eth_serde::u64_val")] deposit_count: u64, #[serde(alias = "blockHash", with = "eth_serde::hex_fixed")] block_hash: Bytes32 }
#[derive(Deserialize)]
struct DepDataDto { #[serde(with = "eth_serde::hex_fixed")] pubkey: Bytes48, #[serde(alias = "withdrawalCredentials", with = "eth_serde::hex_fixed")] withdrawal_credentials: Bytes32, #[serde(with = "eth_serde::u64_val")] amount: u64, #[serde(with = "eth_serde::hex_fixed")] signature: Bytes96 }
#[derive(Deserialize)]
struct DepDto { #[serde(with = "eth_serde::array_hex_fixed")] proof: [Bytes32; DEPOSIT_PROOF_LEN], data: DepDataDto }
#[derive(Deserialize)]
struct ExitDto { #[serde(with = "eth_serde::u64_val")] epoch: u64, #[serde(alias = "validatorIndex", with = "eth_serde::u64_val")] validator_index: u64 }
impl From<ExitDto> for VoluntaryExit { fn from(d: ExitDto) -> Self { Self { epoch: d.epoch, validator_index: d.validator_index } } }
#[derive(Deserialize)]
struct SignedExitDto { message: ExitDto, #[serde(with = "eth_serde::hex_fixed")] signature: Bytes96 }
#[derive(Deserialize)]
struct SyncAggDto { #[serde(alias = "syncCommitteeBits", with = "eth_serde::hex_vec")] sync_committee_bits: Vec<u8>, #[serde(alias = "syncCommitteeSignature", with = "eth_serde::hex_fixed")] sync_committee_signature: Bytes96 }

#[derive(Deserialize)]
struct BlockBodyDto {
    #[serde(alias = "randaoReveal", with = "eth_serde::hex_fixed")] randao_reveal: Bytes96,
    #[serde(alias = "eth1Data")] eth1_data: Eth1Dto,
    #[serde(with = "eth_serde::hex_fixed")] graffiti: Bytes32,
    #[serde(alias = "proposerSlashings")] proposer_slashings: Vec<PropSlashDto>,
    #[serde(alias = "attesterSlashings")] attester_slashings: Vec<AttSlashDto>,
    attestations: Vec<AttP0Dto>,
    deposits: Vec<DepDto>,
    #[serde(alias = "voluntaryExits")] voluntary_exits: Vec<SignedExitDto>,
    #[serde(default, alias = "syncAggregate")] sync_aggregate: Option<SyncAggDto>,
}
impl BlockBodyDto {
    fn into_phase0(self) -> BeaconBlockBodyPhase0 {
        BeaconBlockBodyPhase0 {
            randao_reveal: self.randao_reveal,
            eth1_data: Eth1Data { deposit_root: self.eth1_data.deposit_root, deposit_count: self.eth1_data.deposit_count, block_hash: self.eth1_data.block_hash },
            graffiti: self.graffiti,
            proposer_slashings: self.proposer_slashings.into_iter().map(|x| ProposerSlashing { signed_header_1: x.signed_header_1.into(), signed_header_2: x.signed_header_2.into() }).collect(),
            attester_slashings: self.attester_slashings.into_iter().map(|x| AttesterSlashingPhase0 { attestation_1: x.attestation_1.into(), attestation_2: x.attestation_2.into() }).collect(),
            attestations: self.attestations.into_iter().map(Into::into).collect(),
            deposits: self.deposits.into_iter().map(|x| Deposit { proof: x.proof, data: DepositData { pubkey: x.data.pubkey, withdrawal_credentials: x.data.withdrawal_credentials, amount: x.data.amount, signature: x.data.signature } }).collect(),
            voluntary_exits: self.voluntary_exits.into_iter().map(|x| SignedVoluntaryExit { message: x.message.into(), signature: x.signature }).collect(),
        }
    }
}

#[derive(Deserialize)]
struct BlockDto { #[serde(with = "eth_serde::u64_val")] slot: u64, #[serde(alias = "proposerIndex", with = "eth_serde::u64_val")] proposer_index: u64, #[serde(alias = "parentRoot", with = "eth_serde::hex_fixed")] parent_root: Root, #[serde(alias = "stateRoot", with = "eth_serde::hex_fixed")] state_root: Root, body: BlockBodyDto }
impl BlockDto {
    fn into_phase0(self) -> BeaconBlockPhase0 { BeaconBlockPhase0 { slot: self.slot, proposer_index: self.proposer_index, parent_root: self.parent_root, state_root: self.state_root, body: self.body.into_phase0() } }
    fn into_altair(mut self) -> Result<BeaconBlockAltair, ApiParseError> {
        let sa = self.body.sync_aggregate.take().ok_or_else(|| ApiParseError("missing sync_aggregate".into()))?;
        Ok(BeaconBlockAltair { slot: self.slot, proposer_index: self.proposer_index, parent_root: self.parent_root, state_root: self.state_root, body: BeaconBlockBodyAltair { base: self.body.into_phase0(), sync_aggregate: SyncAggregate { sync_committee_bits: sa.sync_committee_bits, sync_committee_signature: sa.sync_committee_signature } } })
    }
}

#[derive(Deserialize)]
struct DepSignDto { #[serde(with = "eth_serde::hex_fixed")] pubkey: Bytes48, #[serde(with = "eth_serde::hex_fixed")] withdrawal_credentials: Bytes32, #[serde(with = "eth_serde::u64_val")] amount: u64, #[serde(with = "eth_serde::hex_fixed")] genesis_fork_version: Version }
#[derive(Deserialize)]
struct SyncMsgDto { #[serde(with = "eth_serde::hex_fixed")] beacon_block_root: Root, #[serde(with = "eth_serde::u64_val")] slot: u64 }
#[derive(Deserialize)]
struct SyncSelDto { #[serde(with = "eth_serde::u64_val")] slot: u64, #[serde(with = "eth_serde::u64_val")] subcommittee_index: u64 }
#[derive(Deserialize)]
struct SyncContribDto { #[serde(with = "eth_serde::u64_val")] slot: u64, #[serde(with = "eth_serde::hex_fixed")] beacon_block_root: Root, #[serde(with = "eth_serde::u64_val")] subcommittee_index: u64, #[serde(with = "eth_serde::hex_vec")] aggregation_bits: Vec<u8>, #[serde(with = "eth_serde::hex_fixed")] signature: Bytes96 }
#[derive(Deserialize)]
struct ContribProofDto { #[serde(with = "eth_serde::u64_val")] aggregator_index: u64, contribution: SyncContribDto, #[serde(with = "eth_serde::hex_fixed")] selection_proof: Bytes96 }
impl From<ContribProofDto> for ContributionAndProof {
    fn from(d: ContribProofDto) -> Self {
        Self { aggregator_index: d.aggregator_index, selection_proof: d.selection_proof, contribution: SyncCommitteeContribution { slot: d.contribution.slot, beacon_block_root: d.contribution.beacon_block_root, subcommittee_index: d.contribution.subcommittee_index, aggregation_bits: d.contribution.aggregation_bits, signature: d.contribution.signature } }
    }
}
#[derive(Deserialize)]
struct ValRegDto { #[serde(with = "eth_serde::hex_fixed")] fee_recipient: Bytes20, #[serde(with = "eth_serde::u64_val")] gas_limit: u64, #[serde(with = "eth_serde::u64_val")] timestamp: u64, #[serde(with = "eth_serde::hex_fixed")] pubkey: Bytes48 }
impl From<ValRegDto> for ValidatorRegistration { fn from(d: ValRegDto) -> Self { Self { fee_recipient: d.fee_recipient, gas_limit: d.gas_limit, timestamp: d.timestamp, pubkey: d.pubkey } } }
#[derive(Deserialize)]
struct SlotDto { #[serde(with = "eth_serde::u64_val")] slot: u64 }
#[derive(Deserialize)]
struct EpochDto { #[serde(with = "eth_serde::u64_val")] epoch: u64 }
#[derive(Deserialize)]
struct VerRawDto { version: String, data: serde_json::Value }
#[derive(Deserialize)]
struct BlockV2Dto { version: String, block: Option<BlockDto>, #[serde(alias = "blockHeader")] block_header: Option<HeaderDto> }

#[derive(Deserialize)]
struct SignEnvelopeDto {
    #[serde(rename = "type")] req_type: String,
    #[serde(default, rename = "signingRoot", alias = "signing_root", with = "eth_serde::opt_hex_fixed")] signing_root: Option<Root>,
    #[serde(default)] fork_info: Option<ForkInfoDto>,
    #[serde(default)] aggregation_slot: Option<SlotDto>,
    #[serde(default)] aggregate_and_proof: Option<serde_json::Value>,
    #[serde(default)] attestation: Option<AttDataDto>,
    #[serde(default)] block: Option<BlockDto>,
    #[serde(default, alias = "beaconBlock")] beacon_block: Option<BlockV2Dto>,
    #[serde(default, alias = "blockHeader")] block_header: Option<HeaderDto>,
    #[serde(default)] deposit: Option<DepSignDto>,
    #[serde(default)] randao_reveal: Option<EpochDto>,
    #[serde(default)] voluntary_exit: Option<ExitDto>,
    #[serde(default)] sync_committee_message: Option<SyncMsgDto>,
    #[serde(default)] sync_aggregator_selection_data: Option<SyncSelDto>,
    #[serde(default)] contribution_and_proof: Option<ContribProofDto>,
    #[serde(default)] validator_registration: Option<ValRegDto>,
    #[serde(default)] execution_payload_bid: Option<VerRawDto>,
    #[serde(default)] execution_payload_envelope: Option<VerRawDto>,
    #[serde(default)] payload_attestation_message: Option<VerRawDto>,
    #[serde(default)] proposer_preferences: Option<VerRawDto>,
    #[serde(default)] builder_request_auth: Option<VerRawDto>,
    #[serde(default, with = "opt_u64")] epoch: Option<u64>,
}

mod opt_u64 {
    use super::*;
    #[derive(Deserialize)] #[serde(transparent)] struct W(#[serde(with = "eth_serde::u64_val")] u64);
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> { Ok(Option::<W>::deserialize(d)?.map(|w| w.0)) }
}

fn de_val<T: for<'de> Deserialize<'de>>(v: serde_json::Value, f: &str) -> Result<T, ApiParseError> {
    serde_json::from_value(v).map_err(|e| ApiParseError(format!("{f}: {e}")))
}
fn req_fi(fi: Option<ForkInfoDto>) -> Result<ForkInfo, ApiParseError> { fi.map(Into::into).ok_or_else(|| ApiParseError("missing fork_info".into())) }
fn req_some<T>(v: Option<T>, name: &str) -> Result<T, ApiParseError> { v.ok_or_else(|| ApiParseError(format!("missing {name}"))) }
fn req_gloas(v: &str, kind: &str) -> Result<ForkName, ApiParseError> {
    let f = parse_fork_name(v)?;
    if f != ForkName::Gloas { return Err(ApiParseError(format!("{kind} requires GLOAS"))); }
    Ok(f)
}
fn parse_agg_v2(raw: serde_json::Value) -> Result<(ForkName, AggregateAndProofV2Data), ApiParseError> {
    let w: VerRawDto = de_val(raw, "aggregate_and_proof")?;
    let ver = parse_fork_name(&w.version)?;
    let data = match ver {
        ForkName::Electra | ForkName::Fulu | ForkName::Gloas => AggregateAndProofV2Data::Electra(de_val::<AggElDto>(w.data, "data")?.into()),
        _ => AggregateAndProofV2Data::Phase0(de_val::<AggP0Dto>(w.data, "data")?.into()),
    };
    Ok((ver, data))
}

pub(crate) fn parse_bls_envelope(body: &[u8]) -> Result<ParsedBlsSignRequest, ApiParseError> {
    let env: SignEnvelopeDto = serde_json::from_slice(body).map_err(|e| ApiParseError(format!("invalid JSON: {e}")))?;
    let expected_signing_root = env.signing_root;
    let payload = match env.req_type.as_str() {
        "AGGREGATION_SLOT" => SigningPayload::AggregationSlot { fork_info: req_fi(env.fork_info)?, slot: req_some(env.aggregation_slot, "aggregation_slot")?.slot },
        "AGGREGATE_AND_PROOF" => SigningPayload::AggregateAndProof { fork_info: req_fi(env.fork_info)?, aggregate_and_proof: Box::new(de_val::<AggP0Dto>(req_some(env.aggregate_and_proof, "aggregate_and_proof")?, "aggregate_and_proof")?.into()) },
        "AGGREGATE_AND_PROOF_V2" => { let (version, d) = parse_agg_v2(req_some(env.aggregate_and_proof, "aggregate_and_proof")?)?; SigningPayload::AggregateAndProofV2 { fork_info: req_fi(env.fork_info)?, version, aggregate_and_proof: Box::new(d) } }
        "ATTESTATION" => SigningPayload::Attestation { fork_info: req_fi(env.fork_info)?, attestation: req_some(env.attestation, "attestation")?.into() },
        "BLOCK" => SigningPayload::Block { fork_info: req_fi(env.fork_info)?, block: Box::new(req_some(env.block, "block")?.into_phase0()) },
        "BLOCK_V2" => {
            let w = req_some(env.beacon_block, "beacon_block")?;
            let version = parse_fork_name(&w.version)?;
            let block = match version {
                ForkName::Phase0 => BlockV2Data::Phase0(Box::new(req_some(w.block, "block")?.into_phase0())),
                ForkName::Altair => BlockV2Data::Altair(Box::new(req_some(w.block, "block")?.into_altair()?)),
                _ => BlockV2Data::Header(req_some(w.block_header, "block_header")?.into()),
            };
            SigningPayload::BlockV2 { fork_info: req_fi(env.fork_info)?, version, block }
        }
        "DEPOSIT" => { let d = req_some(env.deposit, "deposit")?; SigningPayload::Deposit { deposit: DepositSigningData { pubkey: d.pubkey, withdrawal_credentials: d.withdrawal_credentials, amount: d.amount, genesis_fork_version: d.genesis_fork_version } } }
        "RANDAO_REVEAL" => SigningPayload::RandaoReveal { fork_info: req_fi(env.fork_info)?, epoch: req_some(env.randao_reveal, "randao_reveal")?.epoch },
        "VOLUNTARY_EXIT" => SigningPayload::VoluntaryExit { fork_info: req_fi(env.fork_info)?, voluntary_exit: req_some(env.voluntary_exit, "voluntary_exit")?.into() },
        "SYNC_COMMITTEE_MESSAGE" => { let m = req_some(env.sync_committee_message, "sync_committee_message")?; SigningPayload::SyncCommitteeMessage { fork_info: req_fi(env.fork_info)?, sync_committee_message: SyncCommitteeMessageData { beacon_block_root: m.beacon_block_root, slot: m.slot } } }
        "SYNC_COMMITTEE_SELECTION_PROOF" => { let s = req_some(env.sync_aggregator_selection_data, "sync_aggregator_selection_data")?; SigningPayload::SyncCommitteeSelectionProof { fork_info: req_fi(env.fork_info)?, sync_aggregator_selection_data: SyncAggregatorSelectionData { slot: s.slot, subcommittee_index: s.subcommittee_index } } }
        "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF" => SigningPayload::SyncCommitteeContributionAndProof { fork_info: req_fi(env.fork_info)?, contribution_and_proof: Box::new(req_some(env.contribution_and_proof, "contribution_and_proof")?.into()) },
        "VALIDATOR_REGISTRATION" => SigningPayload::ValidatorRegistration { validator_registration: req_some(env.validator_registration, "validator_registration")?.into() },
        "EXECUTION_PAYLOAD_BID" => { let w = req_some(env.execution_payload_bid, "execution_payload_bid")?; SigningPayload::ExecutionPayloadBid { fork_info: req_fi(env.fork_info)?, version: req_gloas(&w.version, "EXECUTION_PAYLOAD_BID")?, data: Box::new(de_val::<ExecBidGloasDto>(w.data, "data")?.into()) } }
        "EXECUTION_PAYLOAD_ENVELOPE" => { let w = req_some(env.execution_payload_envelope, "execution_payload_envelope")?; SigningPayload::ExecutionPayloadEnvelope { fork_info: req_fi(env.fork_info)?, version: req_gloas(&w.version, "EXECUTION_PAYLOAD_ENVELOPE")?, data: Box::new(de_val::<ExecEnvGloasDto>(w.data, "data")?.into()) } }
        "PAYLOAD_ATTESTATION_MESSAGE" => { let w = req_some(env.payload_attestation_message, "payload_attestation_message")?; let d: PayloadAttDto = de_val(w.data, "data")?; SigningPayload::PayloadAttestationMessage { fork_info: req_fi(env.fork_info)?, version: req_gloas(&w.version, "PAYLOAD_ATTESTATION_MESSAGE")?, data: PayloadAttestationDataGloas { beacon_block_root: d.beacon_block_root, slot: d.slot, payload_present: d.payload_present, blob_data_available: d.blob_data_available } } }
        "PROPOSER_PREFERENCES" => { let w = req_some(env.proposer_preferences, "proposer_preferences")?; let d: ProposerPrefDto = de_val(w.data, "data")?; SigningPayload::ProposerPreferences { fork_info: req_fi(env.fork_info)?, version: req_gloas(&w.version, "PROPOSER_PREFERENCES")?, data: ProposerPreferencesGloas { dependent_root: d.dependent_root, proposal_slot: d.proposal_slot, validator_index: d.validator_index, fee_recipient: d.fee_recipient, target_gas_limit: d.target_gas_limit } } }
        "BUILDER_REQUEST_AUTH" => { let w = req_some(env.builder_request_auth, "builder_request_auth")?; let d: BuilderAuthDto = de_val(w.data, "data")?; if d.data.is_empty() { return Err(ApiParseError("builder_request_auth data empty".into())); } SigningPayload::BuilderRequestAuth { version: req_gloas(&w.version, "BUILDER_REQUEST_AUTH")?, data: BuilderRequestAuthGloas { data: d.data, slot: d.slot } } }
        other => return Err(ApiParseError(format!("unsupported BLS request type: {other}"))),
    };
    Ok(ParsedBlsSignRequest { payload, expected_signing_root })
}

pub(crate) fn parse_pq_envelope(body: &[u8]) -> Result<ParsedPqSignRequest, ApiParseError> {
    let env: SignEnvelopeDto = serde_json::from_slice(body).map_err(|e| ApiParseError(format!("invalid JSON: {e}")))?;
    let expected_signing_root = env.signing_root;
    let duty = match env.req_type.as_str() {
        "ATTESTATION" => PqDutyPayload::Attestation { fork_info: req_fi(env.fork_info)?, attestation: req_some(env.attestation, "attestation")?.into() },
        "BLOCK_PROPOSAL" | "BLOCK_V2" => {
            let header = if let Some(h) = env.block_header { h.into() } else if let Some(w) = env.beacon_block { req_some(w.block_header, "block_header")?.into() } else { return Err(ApiParseError("missing block_header".into())); };
            PqDutyPayload::BlockProposal { fork_info: req_fi(env.fork_info)?, header }
        }
        "SYNC_COMMITTEE_MESSAGE" => { let m = req_some(env.sync_committee_message, "sync_committee_message")?; PqDutyPayload::SyncCommittee { fork_info: req_fi(env.fork_info)?, data: SyncCommitteeMessageData { beacon_block_root: m.beacon_block_root, slot: m.slot } } }
        "AGGREGATE_AND_PROOF_V2" => { let (version, d) = parse_agg_v2(req_some(env.aggregate_and_proof, "aggregate_and_proof")?)?; PqDutyPayload::AggregateAndProof { fork_info: req_fi(env.fork_info)?, version, aggregate_and_proof: Box::new(d) } }
        "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF" => PqDutyPayload::SyncCommitteeContributionAndProof { fork_info: req_fi(env.fork_info)?, contribution_and_proof: Box::new(req_some(env.contribution_and_proof, "contribution_and_proof")?.into()) },
        "EXECUTION_PAYLOAD_BID" | "BUILDER_BID" => { let w = req_some(env.execution_payload_bid, "execution_payload_bid")?; PqDutyPayload::BuilderBid { fork_info: req_fi(env.fork_info)?, version: req_gloas(&w.version, "EXECUTION_PAYLOAD_BID")?, data: Box::new(de_val::<ExecBidGloasDto>(w.data, "data")?.into()) } }
        "VALIDATOR_REGISTRATION" => PqDutyPayload::ValidatorRegistration { epoch: req_some(env.epoch, "epoch")?, validator_registration: req_some(env.validator_registration, "validator_registration")?.into() },
        "VOLUNTARY_EXIT" => PqDutyPayload::VoluntaryExit { fork_info: req_fi(env.fork_info)?, voluntary_exit: req_some(env.voluntary_exit, "voluntary_exit")?.into() },
        other => return Err(ApiParseError(format!("unsupported PQ request type: {other}"))),
    };
    Ok(ParsedPqSignRequest { duty, expected_signing_root })
}
