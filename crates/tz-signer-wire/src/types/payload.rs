use alloc::boxed::Box;

use crate::codec::{Decoder, Encoder, WireDecode, WireEncode, WireError};
use crate::types::{
    AggregateAndProofElectra, AggregateAndProofPhase0, AggregateAndProofV2Data, AttestationData,
    BeaconBlockAltair, BeaconBlockHeader, BeaconBlockPhase0, BlockV2Data, BuilderRequestAuthGloas,
    ContributionAndProof, DepositSigningData, ExecutionPayloadBidGloas,
    ExecutionPayloadEnvelopeGloas, ForkInfo, ForkName, PayloadAttestationDataGloas,
    ProposerPreferencesGloas, SyncAggregatorSelectionData, SyncCommitteeMessageData,
    ValidatorRegistration, VoluntaryExit,
};

/// Complete, unhashed signing payloads for all 18 `ethereum/remote-signing-api` v1.4.0 request types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningPayload {
    /// 1. `AGGREGATION_SLOT`
    AggregationSlot { fork_info: ForkInfo, slot: u64 },
    /// 2. `AGGREGATE_AND_PROOF` (Phase0-Deneb deprecated)
    AggregateAndProof {
        fork_info: ForkInfo,
        aggregate_and_proof: Box<AggregateAndProofPhase0>,
    },
    /// 3. `AGGREGATE_AND_PROOF_V2` (Phase0..Deneb, Electra, Fulu, Gloas)
    AggregateAndProofV2 {
        fork_info: ForkInfo,
        version: ForkName,
        aggregate_and_proof: Box<AggregateAndProofV2Data>,
    },
    /// 4. `ATTESTATION` (slashable)
    Attestation {
        fork_info: ForkInfo,
        attestation: AttestationData,
    },
    /// 5. `BLOCK` (Phase0 deprecated, slashable)
    Block {
        fork_info: ForkInfo,
        block: Box<BeaconBlockPhase0>,
    },
    /// 6. `BLOCK_V2` (Phase0..Gloas, slashable)
    BlockV2 {
        fork_info: ForkInfo,
        version: ForkName,
        block: BlockV2Data,
    },
    /// 7. `DEPOSIT` (no `fork_info`, zero GVR domain)
    Deposit { deposit: DepositSigningData },
    /// 8. `RANDAO_REVEAL`
    RandaoReveal { fork_info: ForkInfo, epoch: u64 },
    /// 9. `VOLUNTARY_EXIT` (policy-locked, EIP-7044)
    VoluntaryExit {
        fork_info: ForkInfo,
        voluntary_exit: VoluntaryExit,
    },
    /// 10. `SYNC_COMMITTEE_MESSAGE`
    SyncCommitteeMessage {
        fork_info: ForkInfo,
        sync_committee_message: SyncCommitteeMessageData,
    },
    /// 11. `SYNC_COMMITTEE_SELECTION_PROOF`
    SyncCommitteeSelectionProof {
        fork_info: ForkInfo,
        sync_aggregator_selection_data: SyncAggregatorSelectionData,
    },
    /// 12. `SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF`
    SyncCommitteeContributionAndProof {
        fork_info: ForkInfo,
        contribution_and_proof: Box<ContributionAndProof>,
    },
    /// 13. `VALIDATOR_REGISTRATION` (no `fork_info`, zero GVR domain, policy-locked)
    ValidatorRegistration {
        validator_registration: ValidatorRegistration,
    },
    /// 14. `EXECUTION_PAYLOAD_BID` (Gloas, policy-locked)
    ExecutionPayloadBid {
        fork_info: ForkInfo,
        version: ForkName,
        data: Box<ExecutionPayloadBidGloas>,
    },
    /// 15. `EXECUTION_PAYLOAD_ENVELOPE` (Gloas, policy-locked)
    ExecutionPayloadEnvelope {
        fork_info: ForkInfo,
        version: ForkName,
        data: Box<ExecutionPayloadEnvelopeGloas>,
    },
    /// 16. `PAYLOAD_ATTESTATION_MESSAGE` (Gloas)
    PayloadAttestationMessage {
        fork_info: ForkInfo,
        version: ForkName,
        data: PayloadAttestationDataGloas,
    },
    /// 17. `PROPOSER_PREFERENCES` (Gloas, policy-locked)
    ProposerPreferences {
        fork_info: ForkInfo,
        version: ForkName,
        data: ProposerPreferencesGloas,
    },
    /// 18. `BUILDER_REQUEST_AUTH` (Gloas, no `fork_info`, zero GVR domain)
    BuilderRequestAuth {
        version: ForkName,
        data: BuilderRequestAuthGloas,
    },
}

impl SigningPayload {
    /// Returns the `ForkInfo` if this signing request type carries one.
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

    /// Returns the canonical `remote-signing-api` v1.4.0 signing type name (safe for operator logs).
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

impl WireEncode for SigningPayload {
    fn encode(&self, enc: &mut Encoder) {
        match self {
            SigningPayload::AggregationSlot { fork_info, slot } => {
                enc.write_u8(1);
                fork_info.encode(enc);
                enc.write_u64(*slot);
            }
            SigningPayload::AggregateAndProof {
                fork_info,
                aggregate_and_proof,
            } => {
                enc.write_u8(2);
                fork_info.encode(enc);
                aggregate_and_proof.encode(enc);
            }
            SigningPayload::AggregateAndProofV2 {
                fork_info,
                version,
                aggregate_and_proof,
            } => {
                enc.write_u8(3);
                fork_info.encode(enc);
                version.encode(enc);
                match aggregate_and_proof.as_ref() {
                    AggregateAndProofV2Data::Phase0(v) => v.encode(enc),
                    AggregateAndProofV2Data::Electra(v) => v.encode(enc),
                }
            }
            SigningPayload::Attestation {
                fork_info,
                attestation,
            } => {
                enc.write_u8(4);
                fork_info.encode(enc);
                attestation.encode(enc);
            }
            SigningPayload::Block { fork_info, block } => {
                enc.write_u8(5);
                fork_info.encode(enc);
                block.encode(enc);
            }
            SigningPayload::BlockV2 {
                fork_info,
                version,
                block,
            } => {
                enc.write_u8(6);
                fork_info.encode(enc);
                version.encode(enc);
                match block {
                    BlockV2Data::Phase0(b) => b.encode(enc),
                    BlockV2Data::Altair(b) => b.encode(enc),
                    BlockV2Data::Header(h) => h.encode(enc),
                }
            }
            SigningPayload::Deposit { deposit } => {
                enc.write_u8(7);
                deposit.encode(enc);
            }
            SigningPayload::RandaoReveal { fork_info, epoch } => {
                enc.write_u8(8);
                fork_info.encode(enc);
                enc.write_u64(*epoch);
            }
            SigningPayload::VoluntaryExit {
                fork_info,
                voluntary_exit,
            } => {
                enc.write_u8(9);
                fork_info.encode(enc);
                voluntary_exit.encode(enc);
            }
            SigningPayload::SyncCommitteeMessage {
                fork_info,
                sync_committee_message,
            } => {
                enc.write_u8(10);
                fork_info.encode(enc);
                sync_committee_message.encode(enc);
            }
            SigningPayload::SyncCommitteeSelectionProof {
                fork_info,
                sync_aggregator_selection_data,
            } => {
                enc.write_u8(11);
                fork_info.encode(enc);
                sync_aggregator_selection_data.encode(enc);
            }
            SigningPayload::SyncCommitteeContributionAndProof {
                fork_info,
                contribution_and_proof,
            } => {
                enc.write_u8(12);
                fork_info.encode(enc);
                contribution_and_proof.encode(enc);
            }
            SigningPayload::ValidatorRegistration {
                validator_registration,
            } => {
                enc.write_u8(13);
                validator_registration.encode(enc);
            }
            SigningPayload::ExecutionPayloadBid {
                fork_info,
                version,
                data,
            } => {
                enc.write_u8(14);
                fork_info.encode(enc);
                version.encode(enc);
                data.encode(enc);
            }
            SigningPayload::ExecutionPayloadEnvelope {
                fork_info,
                version,
                data,
            } => {
                enc.write_u8(15);
                fork_info.encode(enc);
                version.encode(enc);
                data.encode(enc);
            }
            SigningPayload::PayloadAttestationMessage {
                fork_info,
                version,
                data,
            } => {
                enc.write_u8(16);
                fork_info.encode(enc);
                version.encode(enc);
                data.encode(enc);
            }
            SigningPayload::ProposerPreferences {
                fork_info,
                version,
                data,
            } => {
                enc.write_u8(17);
                fork_info.encode(enc);
                version.encode(enc);
                data.encode(enc);
            }
            SigningPayload::BuilderRequestAuth { version, data } => {
                enc.write_u8(18);
                version.encode(enc);
                data.encode(enc);
            }
        }
    }
}

impl WireDecode for SigningPayload {
    #[inline(never)]
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.read_u8()? {
            1 => Ok(SigningPayload::AggregationSlot {
                fork_info: ForkInfo::decode(dec)?,
                slot: dec.read_u64()?,
            }),
            2 => Ok(SigningPayload::AggregateAndProof {
                fork_info: ForkInfo::decode(dec)?,
                aggregate_and_proof: Box::new(AggregateAndProofPhase0::decode(dec)?),
            }),
            3 => {
                let fork_info = ForkInfo::decode(dec)?;
                let version = ForkName::decode(dec)?;
                let aggregate_and_proof = match version {
                    ForkName::Phase0
                    | ForkName::Altair
                    | ForkName::Bellatrix
                    | ForkName::Capella
                    | ForkName::Deneb => {
                        AggregateAndProofV2Data::Phase0(AggregateAndProofPhase0::decode(dec)?)
                    }
                    ForkName::Electra | ForkName::Fulu | ForkName::Gloas => {
                        AggregateAndProofV2Data::Electra(AggregateAndProofElectra::decode(dec)?)
                    }
                };
                Ok(SigningPayload::AggregateAndProofV2 {
                    fork_info,
                    version,
                    aggregate_and_proof: Box::new(aggregate_and_proof),
                })
            }
            4 => Ok(SigningPayload::Attestation {
                fork_info: ForkInfo::decode(dec)?,
                attestation: AttestationData::decode(dec)?,
            }),
            5 => Ok(SigningPayload::Block {
                fork_info: ForkInfo::decode(dec)?,
                block: Box::new(BeaconBlockPhase0::decode(dec)?),
            }),
            6 => {
                let fork_info = ForkInfo::decode(dec)?;
                let version = ForkName::decode(dec)?;
                let block = match version {
                    ForkName::Phase0 => {
                        BlockV2Data::Phase0(Box::new(BeaconBlockPhase0::decode(dec)?))
                    }
                    ForkName::Altair => {
                        BlockV2Data::Altair(Box::new(BeaconBlockAltair::decode(dec)?))
                    }
                    ForkName::Bellatrix
                    | ForkName::Capella
                    | ForkName::Deneb
                    | ForkName::Electra
                    | ForkName::Fulu
                    | ForkName::Gloas => BlockV2Data::Header(BeaconBlockHeader::decode(dec)?),
                };
                Ok(SigningPayload::BlockV2 {
                    fork_info,
                    version,
                    block,
                })
            }
            7 => Ok(SigningPayload::Deposit {
                deposit: DepositSigningData::decode(dec)?,
            }),
            8 => Ok(SigningPayload::RandaoReveal {
                fork_info: ForkInfo::decode(dec)?,
                epoch: dec.read_u64()?,
            }),
            9 => Ok(SigningPayload::VoluntaryExit {
                fork_info: ForkInfo::decode(dec)?,
                voluntary_exit: VoluntaryExit::decode(dec)?,
            }),
            10 => Ok(SigningPayload::SyncCommitteeMessage {
                fork_info: ForkInfo::decode(dec)?,
                sync_committee_message: SyncCommitteeMessageData::decode(dec)?,
            }),
            11 => Ok(SigningPayload::SyncCommitteeSelectionProof {
                fork_info: ForkInfo::decode(dec)?,
                sync_aggregator_selection_data: SyncAggregatorSelectionData::decode(dec)?,
            }),
            12 => Ok(SigningPayload::SyncCommitteeContributionAndProof {
                fork_info: ForkInfo::decode(dec)?,
                contribution_and_proof: Box::new(ContributionAndProof::decode(dec)?),
            }),
            13 => Ok(SigningPayload::ValidatorRegistration {
                validator_registration: ValidatorRegistration::decode(dec)?,
            }),
            14 => {
                let fork_info = ForkInfo::decode(dec)?;
                let version = ForkName::decode(dec)?;
                if version != ForkName::Gloas {
                    return Err(WireError::InvalidForkVariant);
                }
                Ok(SigningPayload::ExecutionPayloadBid {
                    fork_info,
                    version,
                    data: Box::new(ExecutionPayloadBidGloas::decode(dec)?),
                })
            }
            15 => {
                let fork_info = ForkInfo::decode(dec)?;
                let version = ForkName::decode(dec)?;
                if version != ForkName::Gloas {
                    return Err(WireError::InvalidForkVariant);
                }
                Ok(SigningPayload::ExecutionPayloadEnvelope {
                    fork_info,
                    version,
                    data: Box::new(ExecutionPayloadEnvelopeGloas::decode(dec)?),
                })
            }
            16 => {
                let fork_info = ForkInfo::decode(dec)?;
                let version = ForkName::decode(dec)?;
                if version != ForkName::Gloas {
                    return Err(WireError::InvalidForkVariant);
                }
                Ok(SigningPayload::PayloadAttestationMessage {
                    fork_info,
                    version,
                    data: PayloadAttestationDataGloas::decode(dec)?,
                })
            }
            17 => {
                let fork_info = ForkInfo::decode(dec)?;
                let version = ForkName::decode(dec)?;
                if version != ForkName::Gloas {
                    return Err(WireError::InvalidForkVariant);
                }
                Ok(SigningPayload::ProposerPreferences {
                    fork_info,
                    version,
                    data: ProposerPreferencesGloas::decode(dec)?,
                })
            }
            18 => {
                let version = ForkName::decode(dec)?;
                if version != ForkName::Gloas {
                    return Err(WireError::InvalidForkVariant);
                }
                Ok(SigningPayload::BuilderRequestAuth {
                    version,
                    data: BuilderRequestAuthGloas::decode(dec)?,
                })
            }
            t => Err(WireError::InvalidTag(t)),
        }
    }
}
