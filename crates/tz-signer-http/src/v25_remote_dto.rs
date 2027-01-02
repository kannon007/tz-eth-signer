//! Standard Web3Signer / Lodestar JSON DTOs for V5 `leanXMSS` Remote Signing API
//! (`POST /api/v1/eth2/sign/{40B_pubkey}`), covering all 6 Izar consensus duties +
//! `VOLUNTARY_EXIT` + `PQ_VRF_PROOF`.

use serde::{Deserialize, Serialize};
use tz_signer_wire::pq_v25::{V25ConsensusDuty, V25_ROOT_LEN, V25_UPPER_PATH_LEN};
use tz_signer_wire::pq_v25_vrf::{RevealVrfResponseV25, V25_VRF_ROOT_LEN, V25_VRF_UPPER_PATH_LEN};
use tz_signer_wire::*;

use crate::api_types::{encode_hex_0x, eth_serde, parse_hex_fixed, ApiParseError};
use crate::bls_dto::{AttDataDto, ExitDto, ForkInfoDto, HeaderDto};
use crate::gloas_dto::{
    BDepReqDto, BExitReqDto, ConsReqDto, DepReqDto, ExecBidGloasDto, ExecPayloadGloasDto,
    ExecReqsGloasDto, PayloadAttDto, WdReqDto,
};

#[derive(Deserialize)]
struct ValPqRegDto {
    #[serde(with = "eth_serde::hex_fixed")] source_address: Bytes20,
    #[serde(with = "eth_serde::hex_fixed")] validator_pubkey: Bytes48,
    #[serde(with = "eth_serde::hex_fixed")] pq_data: Bytes80,
    #[serde(with = "eth_serde::u64_val")] sweep_threshold: u64,
}

#[derive(Deserialize)]
struct BldPqRegDto {
    #[serde(with = "eth_serde::hex_fixed")] source_address: Bytes20,
    #[serde(with = "eth_serde::hex_fixed")] builder_pubkey: Bytes48,
    #[serde(with = "eth_serde::hex_fixed")] pq_data: Bytes40,
}

#[derive(Deserialize)]
struct ValDepIzarDto {
    #[serde(with = "eth_serde::hex_fixed")] pubkey: Bytes40,
    #[serde(with = "eth_serde::hex_fixed")] vrf_root: Bytes40,
    #[serde(with = "eth_serde::hex_fixed")] execution_address: Bytes20,
    #[serde(with = "eth_serde::u64_val")] max_effective_balance: u64,
    #[serde(with = "eth_serde::u64_val")] amount: u64,
}

#[derive(Deserialize)]
struct BldDepIzarDto {
    #[serde(with = "eth_serde::hex_fixed")] pubkey: Bytes40,
    #[serde(with = "eth_serde::hex_fixed")] execution_address: Bytes20,
    #[serde(with = "eth_serde::u64_val")] amount: u64,
}

#[derive(Deserialize)]
struct ExecReqsCommonDto {
    #[serde(default)] deposits: Vec<DepReqDto>,
    #[serde(default)] withdrawals: Vec<WdReqDto>,
    #[serde(default)] consolidations: Vec<ConsReqDto>,
    #[serde(default)] builder_exits: Vec<BExitReqDto>,
    #[serde(default)] validator_pq_registrations: Vec<ValPqRegDto>,
    #[serde(default)] builder_pq_registrations: Vec<BldPqRegDto>,
}

#[derive(Deserialize)]
struct ExecReqsHezeDto {
    #[serde(flatten)] common: ExecReqsCommonDto,
    #[serde(default)] builder_deposits: Vec<BDepReqDto>,
}

#[derive(Deserialize)]
struct ExecReqsIzarDto {
    #[serde(flatten)] common: ExecReqsCommonDto,
    #[serde(default)] legacy_builder_deposits: Vec<BDepReqDto>,
    #[serde(default)] validator_deposits: Vec<ValDepIzarDto>,
    #[serde(default)] builder_deposits: Vec<BldDepIzarDto>,
}

#[derive(Deserialize)]
struct ExecEnvV25Dto {
    payload: ExecPayloadGloasDto,
    execution_requests: serde_json::Value,
    #[serde(with = "eth_serde::u64_val")] builder_index: u64,
    #[serde(with = "eth_serde::hex_fixed")] beacon_block_root: Root,
    #[serde(with = "eth_serde::hex_fixed")] parent_beacon_block_root: Root,
}

#[derive(Deserialize)]
struct ProposerPrefFlexDto {
    #[serde(default, with = "eth_serde::opt_hex_fixed")] dependent_root: Option<Root>,
    #[serde(with = "eth_serde::u64_val")] proposal_slot: u64,
    #[serde(with = "eth_serde::u64_val")] validator_index: u64,
    #[serde(with = "eth_serde::hex_fixed")] fee_recipient: Bytes20,
    #[serde(alias = "gas_limit", with = "eth_serde::u64_val")] target_gas_limit: u64,
}

#[derive(Deserialize)]
struct V25BeaconBlockFlexDto {
    #[serde(default, alias = "blockHeader")] block_header: Option<HeaderDto>,
}

#[derive(Deserialize)]
struct V25VrfSubDto {
    #[serde(with = "eth_serde::u64_val")] slot: u64,
}

#[derive(Deserialize)]
struct RemoteV25EnvelopeDto {
    #[serde(rename = "type")] req_type: String,
    #[serde(default, rename = "signingRoot", alias = "signing_root", with = "eth_serde::opt_hex_fixed")]
    signing_root: Option<Root>,
    #[serde(default)] fork_info: Option<ForkInfoDto>,
    #[serde(default)] attestation: Option<AttDataDto>,
    #[serde(default, alias = "blockHeader")] block_header: Option<HeaderDto>,
    #[serde(default, alias = "beaconBlock")] beacon_block: Option<V25BeaconBlockFlexDto>,
    #[serde(default)] block_proposal: Option<serde_json::Value>,
    #[serde(default)] block_slot: Option<serde_json::Value>,
    #[serde(default)] block_root: Option<serde_json::Value>,
    #[serde(default)] payload_attestation_message: Option<serde_json::Value>,
    #[serde(default)] proposer_preferences: Option<serde_json::Value>,
    #[serde(default)] execution_payload_envelope: Option<serde_json::Value>,
    #[serde(default)] execution_payload_bid: Option<serde_json::Value>,
    #[serde(default)] voluntary_exit: Option<ExitDto>,
    #[serde(default)] pq_vrf_proof: Option<V25VrfSubDto>,
    #[serde(default)] slot: Option<serde_json::Value>,
    #[serde(default)] slot_id: Option<u8>,
    #[serde(default)] leaf_index: Option<serde_json::Value>,
    #[serde(default)] require_witness: bool,
    #[serde(default)] upper_path: Option<Vec<String>>,
    #[serde(default)] level10_root: Option<String>,
}

pub enum ParsedV25RemoteKind {
    Sign {
        duty: V25ConsensusDuty,
        expected_signing_root: Option<Root>,
        slot_id: Option<u8>,
        leaf_index: Option<u32>,
        require_witness: bool,
        upper_path: Option<[[u8; V25_ROOT_LEN]; V25_UPPER_PATH_LEN]>,
        level10_root: Option<[u8; V25_ROOT_LEN]>,
    },
    Vrf {
        slot: u64,
        slot_id: Option<u8>,
        require_witness: bool,
        upper_path: Option<[[u8; V25_VRF_ROOT_LEN]; V25_VRF_UPPER_PATH_LEN]>,
        level10_root: Option<[u8; V25_VRF_ROOT_LEN]>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct V25VrfRevealResponseDto {
    pub slot_id: u8,
    pub slot: String,
    pub output: String,
    pub proof: String,
}

impl From<RevealVrfResponseV25> for V25VrfRevealResponseDto {
    fn from(r: RevealVrfResponseV25) -> Self {
        Self {
            slot_id: r.slot_id,
            slot: r.slot.to_string(),
            output: encode_hex_0x(&r.output),
            proof: encode_hex_0x(r.proof.as_bytes()),
        }
    }
}

fn parse_u64_val(v: serde_json::Value, field: &str) -> Result<u64, ApiParseError> {
    match v {
        serde_json::Value::Number(n) => n.as_u64().ok_or_else(|| ApiParseError(format!("{field}: invalid u64"))),
        serde_json::Value::String(s) => s.parse::<u64>().map_err(|e| ApiParseError(format!("{field}: {e}"))),
        _ => Err(ApiParseError(format!("{field}: expected u64 or decimal string"))),
    }
}

fn parse_opt_u32(val: Option<serde_json::Value>, field: &str) -> Result<Option<u32>, ApiParseError> {
    let Some(v) = val else { return Ok(None) };
    let n = parse_u64_val(v, field)?;
    u32::try_from(n).map(Some).map_err(|_| ApiParseError(format!("{field}: out-of-range u32")))
}

fn unwrap_versioned(v: serde_json::Value) -> (Option<String>, serde_json::Value) {
    if let serde_json::Value::Object(ref map) = v {
        if let (Some(serde_json::Value::String(ver)), Some(data)) = (map.get("version"), map.get("data")) {
            return (Some(ver.to_ascii_uppercase()), data.clone());
        }
    }
    (None, v)
}

fn parse_versioned_dto<T: serde::de::DeserializeOwned>(
    raw: Option<serde_json::Value>,
    field: &str,
) -> Result<T, ApiParseError> {
    let val = raw.ok_or_else(|| ApiParseError(format!("missing {field}")))?;
    let (_, data) = unwrap_versioned(val);
    serde_json::from_value(data).map_err(|e| ApiParseError(format!("{field}: {e}")))
}

struct ConvertedCommonReqs {
    deposits: Vec<DepositRequest>,
    withdrawals: Vec<WithdrawalRequest>,
    consolidations: Vec<ConsolidationRequest>,
    builder_exits: Vec<BuilderExitRequest>,
    val_pq: Vec<ValidatorPqRegistrationRequest>,
    bld_pq: Vec<BuilderPqRegistrationRequest>,
}

impl ExecReqsCommonDto {
    fn convert(self) -> Result<ConvertedCommonReqs, ApiParseError> {
        let val_pq = self.validator_pq_registrations.into_iter().map(|x| {
            let sweep_threshold = u16::try_from(x.sweep_threshold)
                .map_err(|_| ApiParseError("sweep_threshold out of u16 range".into()))?;
            Ok(ValidatorPqRegistrationRequest {
                source_address: x.source_address, validator_pubkey: x.validator_pubkey,
                pq_data: x.pq_data, sweep_threshold,
            })
        }).collect::<Result<Vec<_>, ApiParseError>>()?;
        let bld_pq = self.builder_pq_registrations.into_iter().map(|x| BuilderPqRegistrationRequest {
            source_address: x.source_address, builder_pubkey: x.builder_pubkey, pq_data: x.pq_data,
        }).collect();
        Ok(ConvertedCommonReqs {
            deposits: self.deposits.into_iter().map(Into::into).collect(),
            withdrawals: self.withdrawals.into_iter().map(Into::into).collect(),
            consolidations: self.consolidations.into_iter().map(Into::into).collect(),
            builder_exits: self.builder_exits.into_iter().map(Into::into).collect(),
            val_pq,
            bld_pq,
        })
    }
}

fn parse_exec_envelope(raw: serde_json::Value) -> Result<ExecutionPayloadEnvelopeV25, ApiParseError> {
    let (ver, data) = unwrap_versioned(raw);
    let env: ExecEnvV25Dto = serde_json::from_value(data)
        .map_err(|e| ApiParseError(format!("execution_payload_envelope: {e}")))?;
    let fork_tag = ver.as_deref().unwrap_or_else(|| match env.execution_requests {
        serde_json::Value::Object(ref m)
            if m.contains_key("validator_deposits") || m.contains_key("legacy_builder_deposits") => "IZAR",
        serde_json::Value::Object(ref m) if m.contains_key("validator_pq_registrations") => "HEZE",
        serde_json::Value::Object(_) => "GLOAS",
        _ => "IZAR",
    });
    let execution_requests = match fork_tag {
        "GLOAS" => {
            let g: ExecReqsGloasDto = serde_json::from_value(env.execution_requests)
                .map_err(|e| ApiParseError(format!("execution_requests(GLOAS): {e}")))?;
            ExecutionRequestsFork::Gloas(g.into())
        }
        "HEZE" => {
            let h: ExecReqsHezeDto = serde_json::from_value(env.execution_requests)
                .map_err(|e| ApiParseError(format!("execution_requests(HEZE): {e}")))?;
            let c = h.common.convert()?;
            ExecutionRequestsFork::Heze(ExecutionRequestsHeze {
                deposits: c.deposits, withdrawals: c.withdrawals, consolidations: c.consolidations,
                builder_deposits: h.builder_deposits.into_iter().map(Into::into).collect(),
                builder_exits: c.builder_exits,
                validator_pq_registrations: c.val_pq, builder_pq_registrations: c.bld_pq,
            })
        }
        "IZAR" => {
            let iz: ExecReqsIzarDto = serde_json::from_value(env.execution_requests)
                .map_err(|e| ApiParseError(format!("execution_requests(IZAR): {e}")))?;
            let c = iz.common.convert()?;
            ExecutionRequestsFork::Izar(ExecutionRequestsIzar {
                deposits: c.deposits, withdrawals: c.withdrawals, consolidations: c.consolidations,
                legacy_builder_deposits: iz.legacy_builder_deposits.into_iter().map(Into::into).collect(),
                builder_exits: c.builder_exits,
                validator_pq_registrations: c.val_pq, builder_pq_registrations: c.bld_pq,
                validator_deposits: iz.validator_deposits.into_iter().map(|d| ValidatorDepositRequestIzar {
                    pubkey: d.pubkey, vrf_root: d.vrf_root, execution_address: d.execution_address,
                    max_effective_balance: d.max_effective_balance, amount: d.amount,
                }).collect(),
                builder_deposits: iz.builder_deposits.into_iter().map(|d| BuilderDepositRequestIzar {
                    pubkey: d.pubkey, execution_address: d.execution_address, amount: d.amount,
                }).collect(),
            })
        }
        other => return Err(ApiParseError(format!("unsupported execution_payload_envelope version: {other}"))),
    };
    Ok(ExecutionPayloadEnvelopeV25 {
        payload: env.payload.into(), execution_requests, builder_index: env.builder_index,
        beacon_block_root: env.beacon_block_root, parent_beacon_block_root: env.parent_beacon_block_root,
    })
}

fn parse_fixed_path<const L: usize, const N: usize>(
    nodes: Option<Vec<String>>,
) -> Result<Option<[[u8; L]; N]>, ApiParseError> {
    let Some(list) = nodes else { return Ok(None) };
    if list.len() != N {
        return Err(ApiParseError(format!("upper_path: expected {N} nodes, got {}", list.len())));
    }
    let mut out = [[0u8; L]; N];
    for (i, hex_node) in list.iter().enumerate() {
        out[i] = parse_hex_fixed::<L>(hex_node, "upper_path")?;
    }
    Ok(Some(out))
}

pub fn parse_v25_remote_request(body: &[u8]) -> Result<ParsedV25RemoteKind, ApiParseError> {
    let env: RemoteV25EnvelopeDto =
        serde_json::from_slice(body).map_err(|e| ApiParseError(format!("invalid JSON: {e}")))?;
    if env.req_type == "PQ_VRF_PROOF" {
        let slot = match (env.pq_vrf_proof, env.slot) {
            (Some(s), _) => s.slot,
            (None, Some(v)) => parse_u64_val(v, "slot")?,
            (None, None) => return Err(ApiParseError("missing slot for PQ_VRF_PROOF".into())),
        };
        return Ok(ParsedV25RemoteKind::Vrf {
            slot, slot_id: env.slot_id, require_witness: env.require_witness,
            upper_path: parse_fixed_path::<V25_VRF_ROOT_LEN, V25_VRF_UPPER_PATH_LEN>(env.upper_path)?,
            level10_root: env.level10_root.as_deref()
                .map(|s| parse_hex_fixed::<V25_VRF_ROOT_LEN>(s, "level10_root")).transpose()?,
        });
    }

    let fork_info: ForkInfo = env.fork_info.ok_or_else(|| ApiParseError("missing fork_info".into()))?.into();
    let duty = match env.req_type.as_str() {
        "ATTESTATION" => V25ConsensusDuty::Attestation {
            fork_info,
            attestation: env.attestation.ok_or_else(|| ApiParseError("missing attestation".into()))?.into(),
        },
        "BLOCK_PROPOSAL" | "BLOCK_V2" => {
            if env.block_proposal.is_some() || env.block_slot.is_some() || env.block_root.is_some() {
                return Err(ApiParseError(
                    "raw block_root/block_slot blind signing is forbidden; supply full 5-field block_header".into(),
                ));
            }
            let header = match (env.block_header, env.beacon_block) {
                (Some(h), _) => h.into(),
                (None, Some(bb)) => bb.block_header.ok_or_else(|| ApiParseError("missing beacon_block.block_header".into()))?.into(),
                (None, None) => return Err(ApiParseError("missing block_header".into())),
            };
            V25ConsensusDuty::BlockProposal { fork_info, header }
        }
        "PAYLOAD_ATTESTATION_MESSAGE" => {
            let d: PayloadAttDto = parse_versioned_dto(env.payload_attestation_message, "payload_attestation_message")?;
            V25ConsensusDuty::PayloadAttestation {
                fork_info,
                data: PayloadAttestationDataGloas {
                    beacon_block_root: d.beacon_block_root, slot: d.slot,
                    payload_present: d.payload_present, blob_data_available: d.blob_data_available,
                },
            }
        }
        "PROPOSER_PREFERENCES" => {
            let d: ProposerPrefFlexDto = parse_versioned_dto(env.proposer_preferences, "proposer_preferences")?;
            V25ConsensusDuty::ProposerPreferences {
                fork_info,
                data: ProposerPreferencesGloas {
                    dependent_root: d.dependent_root.unwrap_or([0u8; 32]),
                    proposal_slot: d.proposal_slot, validator_index: d.validator_index,
                    fee_recipient: d.fee_recipient, target_gas_limit: d.target_gas_limit,
                },
            }
        }
        "EXECUTION_PAYLOAD_ENVELOPE" => {
            let raw = env.execution_payload_envelope.ok_or_else(|| ApiParseError("missing execution_payload_envelope".into()))?;
            V25ConsensusDuty::ExecutionPayloadEnvelope { fork_info, data: Box::new(parse_exec_envelope(raw)?) }
        }
        "EXECUTION_PAYLOAD_BID" | "BUILDER_BID" => V25ConsensusDuty::BuilderBid {
            fork_info,
            data: parse_versioned_dto::<ExecBidGloasDto>(env.execution_payload_bid, "execution_payload_bid")?.into(),
        },
        "VOLUNTARY_EXIT" => V25ConsensusDuty::VoluntaryExit {
            fork_info,
            voluntary_exit: env.voluntary_exit.ok_or_else(|| ApiParseError("missing voluntary_exit".into()))?.into(),
        },
        other => return Err(ApiParseError(format!("unsupported V25 request type: {other}"))),
    };
    Ok(ParsedV25RemoteKind::Sign {
        duty, expected_signing_root: env.signing_root, slot_id: env.slot_id,
        leaf_index: parse_opt_u32(env.leaf_index, "leaf_index")?,
        require_witness: env.require_witness,
        upper_path: parse_fixed_path::<V25_ROOT_LEN, V25_UPPER_PATH_LEN>(env.upper_path)?,
        level10_root: env.level10_root.as_deref()
            .map(|s| parse_hex_fixed::<V25_ROOT_LEN>(s, "level10_root")).transpose()?,
    })
}
