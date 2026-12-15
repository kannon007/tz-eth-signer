use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use crate::*;

fn sample_fork_info() -> ForkInfo {
    ForkInfo {
        fork: Fork {
            previous_version: [0, 0, 0, 1],
            current_version: [0, 0, 0, 2],
            epoch: 10,
        },
        genesis_validators_root: [0xAB; 32],
    }
}

fn sample_att_data() -> AttestationData {
    AttestationData {
        slot: 64,
        index: 3,
        beacon_block_root: [0x11; 32],
        source: Checkpoint {
            epoch: 1,
            root: [0x22; 32],
        },
        target: Checkpoint {
            epoch: 2,
            root: [0x33; 32],
        },
    }
}

fn sample_block_body_phase0() -> BeaconBlockBodyPhase0 {
    BeaconBlockBodyPhase0 {
        randao_reveal: [0x44; 96],
        eth1_data: Eth1Data {
            deposit_root: [0x55; 32],
            deposit_count: 100,
            block_hash: [0x66; 32],
        },
        graffiti: [0x77; 32],
        proposer_slashings: vec![ProposerSlashing {
            signed_header_1: SignedBeaconBlockHeader {
                message: BeaconBlockHeader {
                    slot: 1,
                    proposer_index: 2,
                    parent_root: [1; 32],
                    state_root: [2; 32],
                    body_root: [3; 32],
                },
                signature: [4; 96],
            },
            signed_header_2: SignedBeaconBlockHeader {
                message: BeaconBlockHeader {
                    slot: 1,
                    proposer_index: 2,
                    parent_root: [5; 32],
                    state_root: [6; 32],
                    body_root: [7; 32],
                },
                signature: [8; 96],
            },
        }],
        attester_slashings: vec![AttesterSlashingPhase0 {
            attestation_1: IndexedAttestationPhase0 {
                attesting_indices: vec![1, 2, 3],
                data: sample_att_data(),
                signature: [0x12; 96],
            },
            attestation_2: IndexedAttestationPhase0 {
                attesting_indices: vec![2, 3, 4],
                data: sample_att_data(),
                signature: [0x13; 96],
            },
        }],
        attestations: vec![AttestationPhase0 {
            aggregation_bits: vec![0x01, 0x03],
            data: sample_att_data(),
            signature: [0x14; 96],
        }],
        deposits: vec![Deposit {
            proof: [[0x15; 32]; 33],
            data: DepositData {
                pubkey: [0x16; 48],
                withdrawal_credentials: [0x17; 32],
                amount: 32_000_000_000,
                signature: [0x18; 96],
            },
        }],
        voluntary_exits: vec![SignedVoluntaryExit {
            message: VoluntaryExit {
                epoch: 5,
                validator_index: 99,
            },
            signature: [0x19; 96],
        }],
    }
}

fn all_18_payloads() -> Vec<SigningPayload> {
    let fi = sample_fork_info();
    let att_data = sample_att_data();
    let aap_p0 = AggregateAndProofPhase0 {
        aggregator_index: 7,
        aggregate: AttestationPhase0 {
            aggregation_bits: vec![0x00, 0x01, 0x01],
            data: att_data,
            signature: [0xAA; 96],
        },
        selection_proof: [0xBB; 96],
    };
    let aap_el = AggregateAndProofElectra {
        aggregator_index: 8,
        aggregate: AttestationElectra {
            aggregation_bits: vec![0x00, 0x01, 0x01],
            data: att_data,
            signature: [0xCC; 96],
            committee_bits: vec![0, 0, 0, 0, 0, 0, 0, 1],
        },
        selection_proof: [0xDD; 96],
    };
    let block_p0 = BeaconBlockPhase0 {
        slot: 100,
        proposer_index: 12,
        parent_root: [0x01; 32],
        state_root: [0x02; 32],
        body: sample_block_body_phase0(),
    };
    let block_altair = BeaconBlockAltair {
        slot: 101,
        proposer_index: 13,
        parent_root: [0x03; 32],
        state_root: [0x04; 32],
        body: BeaconBlockBodyAltair {
            base: sample_block_body_phase0(),
            sync_aggregate: SyncAggregate {
                sync_committee_bits: vec![0xFF; 64],
                sync_committee_signature: [0xEE; 96],
            },
        },
    };
    let header = BeaconBlockHeader {
        slot: 200,
        proposer_index: 42,
        parent_root: [0x10; 32],
        state_root: [0x20; 32],
        body_root: [0x30; 32],
    };

    vec![
        SigningPayload::AggregationSlot {
            fork_info: fi,
            slot: 123,
        },
        SigningPayload::AggregateAndProof {
            fork_info: fi,
            aggregate_and_proof: Box::new(aap_p0.clone()),
        },
        SigningPayload::AggregateAndProofV2 {
            fork_info: fi,
            version: ForkName::Deneb,
            aggregate_and_proof: Box::new(AggregateAndProofV2Data::Phase0(aap_p0)),
        },
        SigningPayload::AggregateAndProofV2 {
            fork_info: fi,
            version: ForkName::Electra,
            aggregate_and_proof: Box::new(AggregateAndProofV2Data::Electra(aap_el.clone())),
        },
        SigningPayload::AggregateAndProofV2 {
            fork_info: fi,
            version: ForkName::Gloas,
            aggregate_and_proof: Box::new(AggregateAndProofV2Data::Electra(aap_el)),
        },
        SigningPayload::Attestation {
            fork_info: fi,
            attestation: att_data,
        },
        SigningPayload::Block {
            fork_info: fi,
            block: Box::new(block_p0.clone()),
        },
        SigningPayload::BlockV2 {
            fork_info: fi,
            version: ForkName::Phase0,
            block: BlockV2Data::Phase0(Box::new(block_p0)),
        },
        SigningPayload::BlockV2 {
            fork_info: fi,
            version: ForkName::Altair,
            block: BlockV2Data::Altair(Box::new(block_altair)),
        },
        SigningPayload::BlockV2 {
            fork_info: fi,
            version: ForkName::Gloas,
            block: BlockV2Data::Header(header),
        },
        SigningPayload::Deposit {
            deposit: DepositSigningData {
                pubkey: [0x21; 48],
                withdrawal_credentials: [0x22; 32],
                amount: 32_000_000_000,
                genesis_fork_version: [0, 0, 0, 1],
            },
        },
        SigningPayload::RandaoReveal {
            fork_info: fi,
            epoch: 99,
        },
        SigningPayload::VoluntaryExit {
            fork_info: fi,
            voluntary_exit: VoluntaryExit {
                epoch: 500,
                validator_index: 1234,
            },
        },
        SigningPayload::SyncCommitteeMessage {
            fork_info: fi,
            sync_committee_message: SyncCommitteeMessageData {
                beacon_block_root: [0x31; 32],
                slot: 400,
            },
        },
        SigningPayload::SyncCommitteeSelectionProof {
            fork_info: fi,
            sync_aggregator_selection_data: SyncAggregatorSelectionData {
                slot: 400,
                subcommittee_index: 2,
            },
        },
        SigningPayload::SyncCommitteeContributionAndProof {
            fork_info: fi,
            contribution_and_proof: Box::new(ContributionAndProof {
                aggregator_index: 11,
                contribution: SyncCommitteeContribution {
                    slot: 400,
                    beacon_block_root: [0x32; 32],
                    subcommittee_index: 1,
                    aggregation_bits: vec![0xAA; 16],
                    signature: [0x33; 96],
                },
                selection_proof: [0x34; 96],
            }),
        },
        SigningPayload::ValidatorRegistration {
            validator_registration: ValidatorRegistration {
                fee_recipient: [0x41; 20],
                gas_limit: 30_000_000,
                timestamp: 1_700_000_000,
                pubkey: [0x42; 48],
            },
        },
        SigningPayload::ExecutionPayloadBid {
            fork_info: fi,
            version: ForkName::Gloas,
            data: Box::new(ExecutionPayloadBidGloas {
                parent_block_hash: [0x50; 32],
                parent_block_root: [0x51; 32],
                block_hash: [0x52; 32],
                prev_randao: [0x53; 32],
                fee_recipient: [0x54; 20],
                gas_limit: 36_000_000,
                builder_index: 9,
                slot: 500,
                value: 1_000_000_000,
                execution_payment: 500_000,
                blob_kzg_commitments: vec![[0x55; 48], [0x56; 48]],
                execution_requests_root: [0x57; 32],
            }),
        },
        SigningPayload::ExecutionPayloadEnvelope {
            fork_info: fi,
            version: ForkName::Gloas,
            data: Box::new(ExecutionPayloadEnvelopeGloas {
                payload: ExecutionPayloadGloas {
                    parent_hash: [0x60; 32],
                    fee_recipient: [0x61; 20],
                    state_root: [0x62; 32],
                    receipts_root: [0x63; 32],
                    logs_bloom: [0x64; 256],
                    prev_randao: [0x65; 32],
                    block_number: 12345,
                    gas_limit: 36_000_000,
                    gas_used: 15_000_000,
                    timestamp: 1_800_000_000,
                    extra_data: vec![1, 2, 3],
                    base_fee_per_gas: [
                        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0,
                    ],
                    block_hash: [0x66; 32],
                    transactions: vec![vec![0x02, 0xf8, 0x01]],
                    withdrawals: vec![Withdrawal {
                        index: 1,
                        validator_index: 2,
                        address: [0x67; 20],
                        amount: 32_000_000,
                    }],
                    blob_gas_used: 131072,
                    excess_blob_gas: 0,
                    block_access_list: vec![0xAA, 0xBB],
                    slot_number: 500,
                },
                execution_requests: ExecutionRequestsGloas {
                    deposits: vec![DepositRequest {
                        pubkey: [0x70; 48],
                        withdrawal_credentials: [0x71; 32],
                        amount: 32_000_000_000,
                        signature: [0x72; 96],
                        index: 0,
                    }],
                    withdrawals: vec![WithdrawalRequest {
                        source_address: [0x73; 20],
                        validator_pubkey: [0x74; 48],
                        amount: 1_000_000,
                    }],
                    consolidations: vec![ConsolidationRequest {
                        source_address: [0x75; 20],
                        source_pubkey: [0x76; 48],
                        target_pubkey: [0x77; 48],
                    }],
                    builder_deposits: vec![BuilderDepositRequest {
                        pubkey: [0x78; 48],
                        withdrawal_credentials: [0x79; 32],
                        amount: 1_000_000_000,
                        signature: [0x7A; 96],
                    }],
                    builder_exits: vec![BuilderExitRequest {
                        source_address: [0x7B; 20],
                        pubkey: [0x7C; 48],
                    }],
                },
                builder_index: 9,
                beacon_block_root: [0x7D; 32],
                parent_beacon_block_root: [0x7E; 32],
            }),
        },
        SigningPayload::PayloadAttestationMessage {
            fork_info: fi,
            version: ForkName::Gloas,
            data: PayloadAttestationDataGloas {
                beacon_block_root: [0x80; 32],
                slot: 500,
                payload_present: true,
                blob_data_available: false,
            },
        },
        SigningPayload::ProposerPreferences {
            fork_info: fi,
            version: ForkName::Gloas,
            data: ProposerPreferencesGloas {
                dependent_root: [0x81; 32],
                proposal_slot: 532,
                validator_index: 5,
                fee_recipient: [0x82; 20],
                target_gas_limit: 60_000_000,
            },
        },
        SigningPayload::BuilderRequestAuth {
            version: ForkName::Gloas,
            data: BuilderRequestAuthGloas {
                data: b"builder.example.org".to_vec(),
                slot: 532,
            },
        },
    ]
}

#[test]
fn roundtrip_all_18_signing_payloads_in_batch() {
    let items: Vec<SignRequestItem> = all_18_payloads()
        .into_iter()
        .enumerate()
        .map(|(i, payload)| SignRequestItem {
            pubkey: [i as u8; 48],
            expected_signing_root: if i % 2 == 0 { Some([0x99; 32]) } else { None },
            payload,
        })
        .collect();

    let batch = SignBatchRequest { items };
    let encoded = batch.to_framed_bytes();
    let decoded = SignBatchRequest::from_framed_bytes(&encoded).expect("decode batch");
    assert_eq!(batch, decoded);
}

#[test]
fn roundtrip_init_admin_and_responses() {
    let init = InitRequest {
        genesis_validators_root: [0xAA; 32],
        genesis_fork_version: [0x10, 0x00, 0x09, 0x10],
        admin_policy: AdminPolicy {
            threshold: 2,
            signers: vec![[0xBB; 32], [0xBC; 32], [0xBD; 32]],
        },
        initial_policy: PolicyConfig {
            preset: NetworkPreset::Mainnet,
            fee_recipient_allowlist: vec![[0x11; 20], [0x22; 20]],
            allow_any_fee_recipient: false,
            max_gas_limit: 60_000_000,
            allow_voluntary_exit: false,
            allow_deposit: false,
            capella_fork_version: Some([0x03, 0x00, 0x00, 0x00]),
        },
    };
    let enc = init.to_framed_bytes();
    assert_eq!(InitRequest::from_framed_bytes(&enc).unwrap(), init);

    // M-of-N RotateAdminSet, RotateImportKey & SignPreSignedExit wire roundtrip
    let rot_admin = AdminAction::RotateAdminSet(AdminPolicy {
        threshold: 2,
        signers: vec![[0xDE; 32], [0xDF; 32]],
    });
    assert_eq!(
        AdminAction::from_bytes(&rot_admin.to_bytes()).unwrap(),
        rot_admin
    );
    assert_eq!(
        AdminAction::from_bytes(&AdminAction::RotateImportKey.to_bytes()).unwrap(),
        AdminAction::RotateImportKey
    );
    let pse_action = AdminAction::SignPreSignedExit {
        pubkey: [0x42; 48],
        epoch: 123_456,
        validator_index: 9876,
        fork_info: sample_fork_info(),
    };
    assert_eq!(
        AdminAction::from_bytes(&pse_action.to_bytes()).unwrap(),
        pse_action
    );
    let rot_admin_resp = AdminResponse::AdminSetRotated(AdminPolicy {
        threshold: 2,
        signers: vec![[0xDE; 32], [0xDF; 32]],
    });
    assert_eq!(
        AdminResponse::from_framed_bytes(&rot_admin_resp.to_framed_bytes()).unwrap(),
        rot_admin_resp
    );
    let rot_imp_resp = AdminResponse::ImportKeyRotated {
        new_import_pubkey: [0xAD; 32],
    };
    assert_eq!(
        AdminResponse::from_framed_bytes(&rot_imp_resp.to_framed_bytes()).unwrap(),
        rot_imp_resp
    );
    let pse_resp = AdminResponse::PreSignedExit {
        pubkey: [0x42; 48],
        epoch: 123_456,
        validator_index: 9876,
        signing_root: [0x33; 32],
        signature: [0x44; 96],
    };
    assert_eq!(
        AdminResponse::from_framed_bytes(&pse_resp.to_framed_bytes()).unwrap(),
        pse_resp
    );
    assert_eq!(
        TaResult::Ok(pse_resp).to_framed_bytes().len(),
        MAX_PRESIGNED_EXIT_RESPONSE_FRAMED_LEN
    );

    // RT4-02: Verify worst-case framed response size constants exactly match wire layouts
    assert_eq!(
        TaResult::<InitResponse>::Err(TaErrorCode::InternalError)
            .to_framed_bytes()
            .len(),
        MAX_TA_ERROR_FRAMED_LEN
    );
    assert_eq!(
        TaResult::Ok(InitResponse {
            genesis_validators_root: [0; 32],
            admin_nonce: 0,
            import_pubkey: [0; 32],
        })
        .to_framed_bytes()
        .len(),
        MAX_INIT_RESPONSE_FRAMED_LEN
    );
    assert_eq!(
        TaResult::Ok(GetPubkeysResponse {
            pubkeys: vec![[0u8; 48]; MAX_VALIDATORS],
        })
        .to_framed_bytes()
        .len(),
        MAX_GET_PUBKEYS_RESPONSE_FRAMED_LEN
    );
    assert_eq!(
        TaResult::Ok(SignBatchResponse {
            results: vec![SignItemResult::Signature([0u8; 96]); MAX_BATCH_SIZE],
        })
        .to_framed_bytes()
        .len(),
        MAX_SIGN_BATCH_RESPONSE_FRAMED_LEN
    );
    assert_eq!(
        TaResult::Ok(StatusResponse {
            initialized: true,
            genesis_validators_root: [0; 32],
            genesis_fork_version: [0; 4],
            admin_nonce: u64::MAX,
            admin_threshold: MAX_ADMIN_SIGNERS as u8,
            admin_pubkeys: vec![[0xEE; 32]; MAX_ADMIN_SIGNERS],
            import_pubkey: [0; 32],
            active_key_count: MAX_VALIDATORS as u32,
            tombstone_count: MAX_SLASHING_RECORDS as u32,
            policy: PolicyConfig {
                preset: NetworkPreset::Mainnet,
                fee_recipient_allowlist: vec![[0xAA; 20]; MAX_FEE_RECIPIENT_ALLOWLIST],
                allow_any_fee_recipient: false,
                max_gas_limit: u64::MAX,
                allow_voluntary_exit: true,
                allow_deposit: true,
                capella_fork_version: Some([3, 0, 0, 0]),
            },
        })
        .to_framed_bytes()
        .len(),
        MAX_STATUS_RESPONSE_FRAMED_LEN
    );

    let env = AdminCommandEnvelope {
        nonce: 42,
        action: AdminAction::ImportEncryptedKey {
            ephemeral_pubkey: [0x5A; 32],
            ciphertext: [0x6B; 48],
        },
        signatures: vec![
            AdminSignature {
                signer_index: 0,
                signature: [0xCC; 64],
            },
            AdminSignature {
                signer_index: 2,
                signature: [0xCD; 64],
            },
        ],
    };
    let enc_env = env.to_framed_bytes();
    let split = split_framed_admin_envelope(&enc_env).unwrap();
    assert_eq!(split.nonce, 42);
    assert_eq!(split.sig_count, 2);
    assert_eq!(split.signatures(), env.signatures.as_slice());
    assert_eq!(
        AdminAction::from_bytes(split.raw_action).unwrap(),
        env.action
    );

    let dec_env = AdminCommandEnvelope::from_framed_bytes(&enc_env).unwrap();
    assert_eq!(dec_env, env);

    // RT-06: >1024 (e.g. 1500) slashing records round-trip cleanly in AdminResponse::WatermarksExported
    let mut records = Vec::with_capacity(1500);
    for i in 0..1500u64 {
        let mut pk = [0u8; 48];
        pk[..8].copy_from_slice(&i.to_le_bytes());
        records.push(InterchangeValidatorData {
            pubkey: pk,
            signed_blocks: vec![InterchangeSignedBlock {
                slot: i,
                signing_root: None,
            }],
            signed_attestations: vec![InterchangeSignedAttestation {
                source_epoch: i,
                target_epoch: i + 1,
                signing_root: None,
            }],
        });
    }
    let resp = AdminResponse::WatermarksExported(InterchangeData {
        format_version: 5,
        genesis_validators_root: [0xAA; 32],
        data: records,
    });
    let framed_resp = resp.to_framed_bytes();
    let decoded_resp = AdminResponse::from_framed_bytes(&framed_resp).unwrap();
    assert_eq!(decoded_resp, resp);
}

#[test]
fn rejects_malformed_truncated_trailing_and_oom_bombs() {
    // Invalid magic
    assert_eq!(
        InitRequest::from_framed_bytes(b"BAD!\x01"),
        Err(WireError::InvalidMagic)
    );
    // Unsupported version
    assert_eq!(
        InitRequest::from_framed_bytes(b"TZS1\x99"),
        Err(WireError::UnsupportedVersion(0x99))
    );
    // Trailing garbage
    let mut framed = InitResponse {
        genesis_validators_root: [0; 32],
        admin_nonce: 0,
        import_pubkey: [0x42; 32],
    }
    .to_framed_bytes();
    framed.push(0x00);
    assert_eq!(
        InitResponse::from_framed_bytes(&framed),
        Err(WireError::TrailingBytes)
    );
    // Forged huge length prefix OOM bomb
    let mut oom_bomb = Vec::new();
    oom_bomb.extend_from_slice(&WIRE_MAGIC);
    oom_bomb.push(WIRE_VERSION);
    oom_bomb.extend_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        SignBatchRequest::from_framed_bytes(&oom_bomb),
        Err(WireError::LimitExceeded)
    );
    // Empty batch rejected
    let mut empty_batch = Vec::new();
    empty_batch.extend_from_slice(&WIRE_MAGIC);
    empty_batch.push(WIRE_VERSION);
    empty_batch.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        SignBatchRequest::from_framed_bytes(&empty_batch),
        Err(WireError::EmptyRequiredField)
    );
    // Empty BuilderRequestAuth.data rejected
    let bad_auth = SigningPayload::BuilderRequestAuth {
        version: ForkName::Gloas,
        data: BuilderRequestAuthGloas {
            data: Vec::new(),
            slot: 1,
        },
    };
    assert_eq!(
        SigningPayload::from_framed_bytes(&bad_auth.to_framed_bytes()),
        Err(WireError::EmptyRequiredField)
    );
    // Invalid bool byte
    let mut bad_bool = PayloadAttestationDataGloas {
        beacon_block_root: [0; 32],
        slot: 1,
        payload_present: true,
        blob_data_available: false,
    }
    .to_bytes();
    bad_bool[40] = 2;
    assert_eq!(
        PayloadAttestationDataGloas::from_bytes(&bad_bool),
        Err(WireError::InvalidBool(2))
    );
}

#[test]
fn rejects_empty_tx_heap_oom_amplification_bomb_a01() {
    // Craft a <500 KiB wire ExecutionPayloadGloas with 100,000 empty (0-byte) transactions.
    // Without per-field & cumulative allocation budgets, Vec<Vec<u8>> would allocate 2.4 MiB+ on AArch64.
    let mut enc = Encoder::new();
    enc.write_fixed(&[0u8; 32]); // parent_hash
    enc.write_fixed(&[0u8; 20]); // fee_recipient
    enc.write_fixed(&[0u8; 32]); // state_root
    enc.write_fixed(&[0u8; 32]); // receipts_root
    enc.write_fixed(&[0u8; 256]); // logs_bloom
    enc.write_fixed(&[0u8; 32]); // prev_randao
    enc.write_u64(1); // block_number
    enc.write_u64(30_000_000); // gas_limit
    enc.write_u64(0); // gas_used
    enc.write_u64(1); // timestamp
    enc.write_bytes(&[]); // extra_data
    enc.write_fixed(&[0u8; 32]); // base_fee_per_gas
    enc.write_fixed(&[0u8; 32]); // block_hash
    enc.write_u32(100_000); // 100,000 empty txs
    for _ in 0..100_000 {
        enc.write_u32(0);
    }
    enc.write_u32(0); // withdrawals
    enc.write_u64(0); // blob_gas_used
    enc.write_u64(0); // excess_blob_gas
    enc.write_bytes(&[]); // block_access_list
    enc.write_u64(1); // slot_number

    let raw = enc.into_vec();
    assert!(raw.len() < 512 * 1024);
    assert_eq!(
        ExecutionPayloadGloas::from_bytes(&raw),
        Err(WireError::LimitExceeded)
    );

    // Also verify cumulative budget across multiple items in one SignBatchRequest:
    // 5 payloads each carrying 20,000 empty txs (each < MAX_WIRE_TRANSACTIONS_PER_PAYLOAD,
    // total wire < 450 KiB, but 100,000 * size_of::<Vec<u8>>() = 2.4 MiB > MAX_DECODE_ALLOC_BYTES).
    let single_payload = ExecutionPayloadEnvelopeGloas {
        payload: ExecutionPayloadGloas {
            parent_hash: [0; 32],
            fee_recipient: [0; 20],
            state_root: [0; 32],
            receipts_root: [0; 32],
            logs_bloom: [0; 256],
            prev_randao: [0; 32],
            block_number: 1,
            gas_limit: 30_000_000,
            gas_used: 0,
            timestamp: 1,
            extra_data: Vec::new(),
            base_fee_per_gas: [0; 32],
            block_hash: [0; 32],
            transactions: vec![Vec::new(); 20_000],
            withdrawals: Vec::new(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
            block_access_list: Vec::new(),
            slot_number: 1,
        },
        execution_requests: ExecutionRequestsGloas {
            deposits: Vec::new(),
            withdrawals: Vec::new(),
            consolidations: Vec::new(),
            builder_deposits: Vec::new(),
            builder_exits: Vec::new(),
        },
        builder_index: 1,
        beacon_block_root: [0; 32],
        parent_beacon_block_root: [0; 32],
    };
    let batch = SignBatchRequest {
        items: (0..5)
            .map(|_| SignRequestItem {
                pubkey: [0x11; 48],
                expected_signing_root: None,
                payload: SigningPayload::ExecutionPayloadEnvelope {
                    fork_info: sample_fork_info(),
                    version: ForkName::Gloas,
                    data: Box::new(single_payload.clone()),
                },
            })
            .collect(),
    };
    let framed = batch.to_framed_bytes();
    assert!(framed.len() < 512 * 1024);
    assert_eq!(
        SignBatchRequest::from_framed_bytes(&framed),
        Err(WireError::LimitExceeded)
    );
}

#[test]
fn roundtrip_all_17_sign_error_codes_and_payload_type_names() {
    let all_codes = [
        SignErrorCode::UnknownPubkey,
        SignErrorCode::SlashingViolation,
        SignErrorCode::PolicyViolation,
        SignErrorCode::GenesisValidatorsRootMismatch,
        SignErrorCode::SigningRootMismatch,
        SignErrorCode::InvalidRequest,
        SignErrorCode::StorageOrInternalError,
        SignErrorCode::PolicyFeeRecipientNotAllowed,
        SignErrorCode::PolicyGasLimitExceeded,
        SignErrorCode::PolicyVoluntaryExitDisabled,
        SignErrorCode::PolicyDepositDisabled,
        SignErrorCode::PolicyDepositForkVersionMismatch,
        SignErrorCode::PolicyPayloadPubkeyMismatch,
        SignErrorCode::SlashingBlockSlotTooLow,
        SignErrorCode::SlashingInvalidSourceTarget,
        SignErrorCode::SlashingSourceEpochTooLow,
        SignErrorCode::SlashingTargetEpochTooLow,
    ];
    for code in all_codes {
        let mut enc = Encoder::new();
        code.encode(&mut enc);
        let bytes = enc.into_vec();
        assert_eq!(bytes.len(), 1);
        let mut dec = Decoder::new(&bytes);
        assert_eq!(SignErrorCode::decode(&mut dec).unwrap(), code);
    }
    assert!(SignErrorCode::PolicyFeeRecipientNotAllowed.is_policy_violation());
    assert!(SignErrorCode::PolicyVoluntaryExitDisabled.is_policy_violation());
    assert!(SignErrorCode::GenesisValidatorsRootMismatch.is_policy_violation());
    assert!(!SignErrorCode::SlashingBlockSlotTooLow.is_policy_violation());
    assert!(SignErrorCode::SlashingBlockSlotTooLow.is_slashing_violation());
    assert!(SignErrorCode::SlashingTargetEpochTooLow.is_slashing_violation());
    assert!(!SignErrorCode::PolicyGasLimitExceeded.is_slashing_violation());

    let mut names: Vec<&str> = all_18_payloads().iter().map(|p| p.type_name()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), 18);
    assert!(names.contains(&"ATTESTATION"));
    assert!(names.contains(&"BLOCK_V2"));
    assert!(names.contains(&"VALIDATOR_REGISTRATION"));
    assert!(names.contains(&"BUILDER_REQUEST_AUTH"));
}
