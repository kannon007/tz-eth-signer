#![cfg(feature = "experimental-suites")]
//! Roundtrip and bound tests for V5 extension wire payloads (`pq_v25_ext.rs` & `admin_auth_v25.rs`).

use tz_signer_wire::{
    decode_frame, encode_frame, AdminActionV25, AdminKeyV25, AdminPolicyV25, AdminResponseV25,
    BootStateV25, CeremonyStatusV25, DisableValidatorV25, Eip8483PqDataV25,
    Eip8559ExportRequestV25, Eip8559ExportResponseV25, Eip8559ImportRequestV25,
    Eip8559ImportResponseV25, Eip8559IntervalV25, EpochLease, Erc8517Role, Fork, ForkInfo,
    GenerateValidatorRequestV25, InitResponseV25, InitStageV25, LeanXmssV25Message,
    LeanXmssV25PublicKey, LeanXmssV25Signature, PromoteProductionCeremonyV25, ResetDpaLockoutV25,
    RotatePolicyV25, SignEip8483PopV25, SignV25Request, SignV25Response, StatusResponseV25,
    StorageFaultV25, TaError, TaTelemetryV25, V25ConsensusDuty, V5Mode, ValidatorPubkeyInfoV25,
    ValidatorSlotId, ValidatorSlotSummaryV25, ValidatorTargetV25, WireError,
    CMD_EIP8559_EXPORT_V25, CMD_EIP8559_IMPORT_V25, CMD_SIGN_V25, EIP8483_BUILDER_PQ_DATA_LEN,
    EIP8483_VALIDATOR_PQ_DATA_LEN, V25_MESSAGE_LEN, V25_PUBLIC_KEY_LEN, V25_SIGNATURE_LEN,
    V25_UPPER_PATH_LEN, V5_ANCHOR_LEN, V5_MAX_CLOSED_INTERVALS, V5_MAX_VALIDATORS_WIRE,
};

fn sample_pk(seed: u8) -> LeanXmssV25PublicKey {
    LeanXmssV25PublicKey::from_bytes([seed; V25_PUBLIC_KEY_LEN])
}

#[test]
fn status_response_v25_roundtrip_and_bounds() {
    assert_eq!(CMD_SIGN_V25, 0x0011);
    assert_eq!(CMD_EIP8559_EXPORT_V25, 0x0012);
    assert_eq!(CMD_EIP8559_IMPORT_V25, 0x0013);
    assert!(BootStateV25::P5Sealed.is_operational());
    assert!(!BootStateV25::P4AnchorPending.is_operational());
    assert!(BootStateV25::F4.is_hard_stop());
    assert_eq!(StorageFaultV25::MixedLegacyV4.to_ta_error(), TaError::StorageError);

    let status = StatusResponseV25 {
        boot_state: BootStateV25::P5Sealed,
        storage_fault: None,
        init_id: Some([0x11; 32]),
        manifest_gen: 12,
        v25_admin_nonce: 5,
        admin_xmss_last_leaves: vec![Some(3), None, Some(19)],
        active_slot_count: 1,
        slots: vec![ValidatorSlotSummaryV25 {
            slot_id: 0,
            mode: V5Mode::Fixed,
            role: Erc8517Role::Validator,
            erc8517_account: Some(7),
            xmss_pk: Some(sample_pk(0x22)),
            finalized: true,
            tombstoned: false,
            dpa_strikes: 0,
            next_leaf: 42,
        }],
        active_ceremony: Some(CeremonyStatusV25 {
            slot_id: ValidatorSlotId(1),
            next_chunk: 5,
            subchunk_count: 64,
            chunk_count: 5,
            finalized: false,
            final_root: None,
            xmss_pk: None,
            promoted: false,
        }),
        telemetry: Some(TaTelemetryV25 {
            resident_heap_bytes: 98_304,
            peak_heap_bytes: 131_072,
            peak_stack_bytes: 28_672,
            last_batch_rpmb_write_delta: 17,
        }),
    };
    let enc = encode_frame(&status).unwrap();
    assert_eq!(decode_frame::<StatusResponseV25>(&enc).unwrap(), status);

    // Exceeding V5_MAX_VALIDATORS_WIRE (48) slots rejected at decode time.
    let mut bad = status;
    bad.slots = (0..=(V5_MAX_VALIDATORS_WIRE as u8))
        .map(|slot_id| ValidatorSlotSummaryV25 {
            slot_id,
            mode: V5Mode::Orbit,
            role: Erc8517Role::Builder,
            erc8517_account: None,
            xmss_pk: None,
            finalized: false,
            tombstoned: false,
            dpa_strikes: 0,
            next_leaf: 0,
        })
        .collect();
    assert_eq!(
        decode_frame::<StatusResponseV25>(&encode_frame(&bad).unwrap()),
        Err(WireError::CodecError)
    );
}

#[test]
fn eip8483_pop_validator_80b_and_builder_40b_roundtrip_and_rejection() {
    let mut val_raw = [0u8; EIP8483_VALIDATOR_PQ_DATA_LEN];
    val_raw[..40].fill(0x33);
    val_raw[40..].fill(0x44);
    let val_pq = Eip8483PqDataV25::try_from_slice(Erc8517Role::Validator, &val_raw).unwrap();
    assert_eq!(val_pq.try_xmss_pubkey().unwrap(), sample_pk(0x33));

    let bld_raw = [0x55u8; EIP8483_BUILDER_PQ_DATA_LEN];
    let bld_pq = Eip8483PqDataV25::try_from_slice(Erc8517Role::Builder, &bld_raw).unwrap();
    assert_eq!(bld_pq.try_xmss_pubkey().unwrap(), sample_pk(0x55));

    // Wrong lengths rejected without panicking.
    assert_eq!(
        Eip8483PqDataV25::try_from_slice(Erc8517Role::Validator, &bld_raw),
        Err(WireError::CodecError)
    );
    assert_eq!(
        Eip8483PqDataV25::try_from_slice(Erc8517Role::Builder, &val_raw),
        Err(WireError::CodecError)
    );
    assert_eq!(
        Eip8483PqDataV25::try_from_slice(Erc8517Role::Builder, &[0u8; 39]),
        Err(WireError::CodecError)
    );

    let pop = SignEip8483PopV25 {
        slot_id: 2,
        role: Erc8517Role::Validator,
        pq_data: val_pq,
        pop_leaf: Some(0),
        chain_id: 1,
        genesis_validators_root: [0x11; 32],
        contract_domain: [0x77; 32],
        bls_pk: Some([0x88; 48]),
        erc8517_account: Some(9),
        upper_path: Some(vec![[0xaa; 20]; V25_UPPER_PATH_LEN]),
    };
    assert_eq!(pop.validate_shape(), Ok(()));
    assert_eq!(decode_frame::<SignEip8483PopV25>(&encode_frame(&pop).unwrap()).unwrap(), pop);

    // Mismatched role vs pq_data length fails validate_shape cleanly.
    let mut bad_role = pop;
    bad_role.role = Erc8517Role::Builder;
    assert_eq!(bad_role.validate_shape(), Err(TaError::PolicyViolation));
}

#[test]
fn eip8559_handover_and_sign_v25_and_all_admin_actions_roundtrip() {
    let pk = sample_pk(0x12);
    let sig = LeanXmssV25Signature::from_bytes([0x34; V25_SIGNATURE_LEN]);
    let msg = LeanXmssV25Message::from_bytes([0x56; V25_MESSAGE_LEN]);
    let val = ValidatorPubkeyInfoV25 {
        slot_id: ValidatorSlotId(7),
        bls_pk: Some([0x56; 48]),
        xmss_pk: Some(pk.clone()),
        xmss_root_finalized: true,
    };

    let export_req = Eip8559ExportRequestV25 {
        slot_id: 3,
        freeze_for_handover: true,
        transfer_id: Some([0xaa; 32]),
    };
    let export_resp = Eip8559ExportResponseV25 {
        format_version: 6,
        slot_id: 3,
        genesis_validators_root: [0xbb; 32],
        xmss_pk: pk.clone(),
        mode: V5Mode::Fixed,
        closed_intervals: vec![
            Eip8559IntervalV25 { first: 0, last: 10 },
            Eip8559IntervalV25 { first: 1081, last: 1081 },
        ],
        highest_block_slot: Some(10),
        highest_source_epoch: Some(1),
        highest_target_epoch: Some(2),
        frozen: true,
        revocation_receipt: Some([0xcc; V5_ANCHOR_LEN]),
    };
    assert!(export_resp.closed_intervals[0].is_valid());
    assert_eq!(
        decode_frame::<Eip8559ExportResponseV25>(&encode_frame(&export_resp).unwrap()).unwrap(),
        export_resp
    );

    // Exceeding V5_MAX_CLOSED_INTERVALS (16) rejected at decode time.
    let mut bad_export = export_resp.clone();
    bad_export.closed_intervals = (0..=(V5_MAX_CLOSED_INTERVALS as u32))
        .map(|i| Eip8559IntervalV25 { first: i * 10, last: i * 10 + 1 })
        .collect();
    assert_eq!(
        decode_frame::<Eip8559ExportResponseV25>(&encode_frame(&bad_export).unwrap()),
        Err(WireError::CodecError)
    );

    let import_req = Eip8559ImportRequestV25 {
        format_version: 6,
        slot_id: 3,
        genesis_validators_root: [0xbb; 32],
        xmss_pk: pk.clone(),
        closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 10 }],
        highest_block_slot: Some(10),
        highest_source_epoch: Some(1),
        highest_target_epoch: Some(2),
        source_revocation_receipt: Some([0xcc; V5_ANCHOR_LEN]),
        transfer_id: [0xaa; 32],
    };
    let import_resp = Eip8559ImportResponseV25 {
        slot_id: 3,
        merged_interval_count: 1,
        manifest_gen: 14,
    };

    let init_resp = InitResponseV25 {
        init_id: [0x19; 32],
        completed_stage: InitStageV25::S5SealAndAnchor,
        boot_state: BootStateV25::P5Sealed,
        admin_set_hash: [0x29; 32],
    };
    assert_eq!(
        decode_frame::<InitResponseV25>(&encode_frame(&init_resp).unwrap()).unwrap(),
        init_resp
    );

    let sign_req = SignV25Request {
        target: ValidatorTargetV25::Pubkey(pk.clone()),
        leaf_index: Some(1080),
        duty: V25ConsensusDuty::BlockProposal {
            fork_info: ForkInfo {
                fork: Fork {
                    previous_version: [0x04, 0, 0, 0],
                    current_version: [0x05, 0, 0, 0],
                    epoch: 10,
                },
                genesis_validators_root: [0xbb; 32],
            },
            block_slot: 320,
            block_root: [0xdd; 32],
        },
        upper_path: Some(vec![[0xee; 20]; V25_UPPER_PATH_LEN]),
    };
    assert_eq!(
        decode_frame::<SignV25Request>(&encode_frame(&sign_req).unwrap()).unwrap(),
        sign_req
    );
    let sign_resp = SignV25Response {
        slot_id: 3,
        leaf_index: 1080,
        signature: sig.clone(),
        signing_message: msg.clone(),
    };
    assert_eq!(
        decode_frame::<SignV25Response>(&encode_frame(&sign_resp).unwrap()).unwrap(),
        sign_resp
    );

    let bld_pq = Eip8483PqDataV25::try_from_slice(Erc8517Role::Builder, &[0x12; 40]).unwrap();
    let actions = vec![
        AdminActionV25::RotatePolicy(RotatePolicyV25 {
            admin_policy: Some(AdminPolicyV25 {
                threshold: 1,
                signers: vec![AdminKeyV25 { ed25519_pk: [0x11; 32], xmss: Some(pk.clone()) }],
            }),
            policy_config: None,
            epoch_lease: Some(EpochLease { min_epoch: 10, max_epoch: 200 }),
            slot_mode_override: Some((0, V5Mode::Orbit)),
            directory_generation: 3,
        }),
        AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id: 0,
            log_lifetime: 32,
            mode: V5Mode::Fixed,
            role: Erc8517Role::Validator,
            erc8517_account: Some(1),
        }),
        AdminActionV25::PromoteProductionCeremony(PromoteProductionCeremonyV25 { slot_id: 0 }),
        AdminActionV25::RegisterValidator {
            validator: val.clone(),
            proof_of_possession: sig.clone(),
        },
        AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }),
        AdminActionV25::ResetDpaLockout(ResetDpaLockoutV25 { slot_id: 0 }),
        AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
            slot_id: 0,
            role: Erc8517Role::Builder,
            pq_data: bld_pq.clone(),
            pop_leaf: None,
            chain_id: 1,
            genesis_validators_root: [0x11; 32],
            contract_domain: [0x22; 32],
            bls_pk: None,
            erc8517_account: None,
            upper_path: None,
        }),
        AdminActionV25::Eip8559Export(export_req),
        AdminActionV25::Eip8559Import(import_req),
    ];
    for action in actions {
        assert_eq!(decode_frame::<AdminActionV25>(&encode_frame(&action).unwrap()).unwrap(), action);
    }

    let responses = vec![
        AdminResponseV25::PolicyRotated,
        AdminResponseV25::ValidatorGenerated(val),
        AdminResponseV25::CeremonyInitialized { slot_id: 0 },
        AdminResponseV25::ValidatorRegistered { slot_id: 0, pop_leaf: 0 },
        AdminResponseV25::ValidatorDisabled { slot_id: 0 },
        AdminResponseV25::DpaLockoutReset { slot_id: 0 },
        AdminResponseV25::Eip8483PopSigned {
            slot_id: 0,
            pop_leaf: 0,
            pq_data: bld_pq,
            pop_message: msg,
            signature: sig,
        },
        AdminResponseV25::Eip8559Exported(export_resp),
        AdminResponseV25::Eip8559Imported(import_resp),
    ];
    for response in responses {
        assert_eq!(
            decode_frame::<AdminResponseV25>(&encode_frame(&response).unwrap()).unwrap(),
            response
        );
    }
}
