#![cfg(feature = "experimental-suites")]
//! Roundtrip and bound tests for V5 extension wire payloads (`pq_v25_ext.rs` & `admin_auth_v25.rs`).

use tz_signer_wire::{
    decode_frame, encode_frame, AdminActionV25, AdminKeyV25, AdminPolicyV25, AdminResponseV25,
    BeaconBlockHeader, BootStateV25, CeremonyStatusV25, DisableValidatorV25, Eip8483PqDataV25,
    Eip8559BoardFreezeRequestV25, Eip8559BoardFreezeResponseV25, Eip8559BoardFrozenSlotV25,
    Eip8559ExportRequestV25, Eip8559ExportResponseV25, Eip8559ImportRequestV25,
    Eip8559ImportResponseV25, Eip8559IntervalV25, EmergencySkipAheadRecoverV25, EpochLease,
    Erc8517Role, ExportLevel10RootsRequestV25, ExportLevel10RootsResponseV25,
    ExportVrfLevel10RootsRequestV25, ExportVrfLevel10RootsResponseV25, Fork, ForkInfo,
    GenerateValidatorRequestV25, ImportValidatorV25, InitResponseV25, InitStageV25,
    LeanXmssV25Message, LeanXmssV25PublicKey, LeanXmssV25Signature, PromoteProductionCeremonyV25,
    ResetDpaLockoutV25, RevealVrfRequestV25, RevealVrfResponseV25, RotatePolicyV25,
    SignEip8483PopV25, SignV25Request, SignV25Response, SlotHandoverStateV25, StatusResponseV25,
    StorageFaultV25, TaError, TaTelemetryV25, V25ConsensusDuty, V5KeyImportSecret, V5Mode,
    ValidatorPubkeyInfoV25, ValidatorSlotId, ValidatorSlotSummaryV25, ValidatorTargetV25,
    VrfProofV25, WireError, CMD_EIP8559_EXPORT_V25, CMD_EIP8559_IMPORT_V25,
    CMD_EXPORT_LEVEL10_ROOTS_V25, CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, CMD_GET_FROZEN_BUNDLE_V25,
    CMD_REVEAL_VRF_V25, CMD_SIGN_V25, EIP8483_BUILDER_PQ_DATA_LEN, EIP8483_VALIDATOR_PQ_DATA_LEN,
    V25_MESSAGE_LEN, V25_PUBLIC_KEY_LEN, V25_SIGNATURE_LEN, V25_UPPER_PATH_LEN,
    V25_VRF_PROOF_LEN, V5_ANCHOR_LEN, V5_MAX_CLOSED_INTERVALS, V5_MAX_VALIDATORS_WIRE,
};
use zeroize::Zeroize;

fn sample_pk(seed: u8) -> LeanXmssV25PublicKey {
    LeanXmssV25PublicKey::from_bytes([seed; V25_PUBLIC_KEY_LEN])
}

#[test]
fn status_response_v25_roundtrip_and_bounds() {
    assert_eq!(CMD_SIGN_V25, 0x0011);
    assert_eq!(CMD_EIP8559_EXPORT_V25, 0x0012);
    assert_eq!(CMD_EIP8559_IMPORT_V25, 0x0013);
    assert_eq!(CMD_EXPORT_LEVEL10_ROOTS_V25, 0x0014);
    assert_eq!(CMD_GET_FROZEN_BUNDLE_V25, 0x0015);
    assert_eq!(CMD_REVEAL_VRF_V25, 0x0016);
    assert_eq!(CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, 0x0017);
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
            slot_id: 0, mode: V5Mode::Fixed, role: Erc8517Role::Validator, erc8517_account: Some(7),
            xmss_pk: Some(sample_pk(0x22)), vrf_root: Some([0x33; 40]), finalized: true,
            tombstoned: false, dpa_strikes: 0, next_leaf: 42,
            handover_state: SlotHandoverStateV25::HandoverLocked,
            expected_source_device_pk: Some([0x77; 32]),
        }],
        active_ceremony: Some(CeremonyStatusV25 {
            slot_id: ValidatorSlotId(1), next_chunk: 5, subchunk_count: 64, chunk_count: 5,
            finalized: false, final_root: None, xmss_pk: None, promoted: false,
        }),
        telemetry: Some(TaTelemetryV25 {
            resident_heap_bytes: 98_304, peak_heap_bytes: 131_072, peak_stack_bytes: 28_672,
            last_batch_est_rpmb_payload_frames: 17,
        }),
        device_attest_pk: Some([0x44; 32]),
        import_x25519_pk: Some([0x55; 32]),
        has_import_pq_psk: true,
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
            vrf_root: None,
            finalized: false,
            tombstoned: false,
            dpa_strikes: 0,
            next_leaf: 0,
            handover_state: SlotHandoverStateV25::NativeFresh,
            expected_source_device_pk: None,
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
        bls_pk: [0x88; 48],
        pop_leaf: Some(0),
        chain_id: 1,
        genesis_validators_root: [0x11; 32],
        upper_path: Some(vec![[0xaa; 20]; V25_UPPER_PATH_LEN]),
    };
    assert_eq!(pop.validate_shape(), Ok(()));
    assert_eq!(decode_frame::<SignEip8483PopV25>(&encode_frame(&pop).unwrap()).unwrap(), pop);

    let mut bad_pop = pop;
    bad_pop.bls_pk = [0u8; 48];
    assert_eq!(bad_pop.validate_shape(), Err(TaError::PolicyViolation));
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
        vrf_root: Some([0x78; 40]),
        xmss_root_finalized: true,
    };

    let export_req = Eip8559ExportRequestV25 {
        slot_id: 3, freeze_for_handover: true, target_device_pk: Some([0x55; 32]), target_nonce: Some([0x66; 32]),
    };
    assert_eq!(decode_frame::<Eip8559ExportRequestV25>(&encode_frame(&export_req).unwrap()).unwrap(), export_req);
    let nf_export_req = Eip8559ExportRequestV25 {
        slot_id: 3, freeze_for_handover: false, target_device_pk: None, target_nonce: None,
    };
    assert_eq!(decode_frame::<Eip8559ExportRequestV25>(&encode_frame(&nf_export_req).unwrap()).unwrap(), nf_export_req);
    let export_resp = Eip8559ExportResponseV25 {
        format_version: 6, slot_id: 3, genesis_validators_root: [0xbb; 32], xmss_pk: pk.clone(),
        mode: V5Mode::Fixed,
        closed_intervals: vec![
            Eip8559IntervalV25 { first: 0, last: 10 }, Eip8559IntervalV25 { first: 1081, last: 1081 },
        ],
        highest_block_slot: Some(10), highest_source_epoch: Some(1), highest_target_epoch: Some(2),
        frozen: true, revocation_receipt: Some([0xcc; V5_ANCHOR_LEN]),
        source_init_id: [0x11; 32], source_device_pk: [0x22; 32],
        source_anchor_gen: Some(9), source_manifest_hash: Some([0x33; 32]),
        transfer_id: Some([0xaa; 32]), handover_digest: Some([0xab; 32]),
        handover_attestation_sig: Some([0x44; 64]),
        target_device_pk: Some([0x55; 32]), target_nonce: Some([0x66; 32]),
    };
    assert!(export_resp.closed_intervals[0].is_valid());
    assert_eq!(decode_frame::<Eip8559ExportResponseV25>(&encode_frame(&export_resp).unwrap()).unwrap(), export_resp);
    let nf_export_resp = Eip8559ExportResponseV25 {
        frozen: false, revocation_receipt: None, source_anchor_gen: None, source_manifest_hash: None,
        transfer_id: None, handover_digest: None, handover_attestation_sig: None,
        target_device_pk: None, target_nonce: None,
        ..export_resp.clone()
    };
    assert_eq!(decode_frame::<Eip8559ExportResponseV25>(&encode_frame(&nf_export_resp).unwrap()).unwrap(), nf_export_resp);

    // Exceeding V5_MAX_CLOSED_INTERVALS (16) rejected at decode time.
    let mut bad_export = export_resp.clone();
    bad_export.closed_intervals = (0..=(V5_MAX_CLOSED_INTERVALS as u32))
        .map(|i| Eip8559IntervalV25 { first: i * 10, last: i * 10 + 1 })
        .collect();
    assert_eq!(decode_frame::<Eip8559ExportResponseV25>(&encode_frame(&bad_export).unwrap()), Err(WireError::CodecError));

    let import_req = Eip8559ImportRequestV25 {
        format_version: 6, slot_id: 3, genesis_validators_root: [0xbb; 32], xmss_pk: pk.clone(),
        closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 10 }],
        highest_block_slot: Some(10), highest_source_epoch: Some(1), highest_target_epoch: Some(2),
        source_revocation_receipt: Some([0xcc; V5_ANCHOR_LEN]), transfer_id: [0xaa; 32],
        frozen: true, source_init_id: Some([0x11; 32]), source_anchor_gen: Some(9),
        source_manifest_hash: Some([0x33; 32]), source_device_pk: Some([0x22; 32]),
        handover_attestation_sig: Some([0x44; 64]), require_verified_tombstone: true,
        target_nonce: Some([0x66; 32]), signed_blocks: vec![(10, Some([0x12; 32]))],
        signed_attestations: vec![(1, 2, None)],
    };
    assert_eq!(decode_frame::<Eip8559ImportRequestV25>(&encode_frame(&import_req).unwrap()).unwrap(), import_req);
    let nf_import_req = Eip8559ImportRequestV25 {
        source_revocation_receipt: None, frozen: false, source_init_id: None, source_anchor_gen: None,
        source_manifest_hash: None, source_device_pk: None, handover_attestation_sig: None,
        require_verified_tombstone: false, target_nonce: None, ..import_req.clone()
    };
    assert_eq!(decode_frame::<Eip8559ImportRequestV25>(&encode_frame(&nf_import_req).unwrap()).unwrap(), nf_import_req);
    let import_resp = Eip8559ImportResponseV25 {
        slot_id: 3,
        merged_interval_count: 1,
        manifest_gen: 14,
        unlocked_handover_lock: true,
        verified_tombstone: true,
    };

    let init_resp = InitResponseV25 {
        init_id: [0x19; 32],
        completed_stage: InitStageV25::S5SealAndAnchor,
        boot_state: BootStateV25::P5Sealed,
        admin_set_hash: [0x29; 32],
        device_attest_pk: Some([0x39; 32]),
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
            header: BeaconBlockHeader {
                slot: 320,
                proposer_index: 7,
                parent_root: [0x11; 32],
                state_root: [0x22; 32],
                body_root: [0xdd; 32],
            },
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
            bls_pk: [0x88; 48],
            pop_leaf: None,
            chain_id: 1,
            genesis_validators_root: [0x11; 32],
            upper_path: None,
        }),
        AdminActionV25::Eip8559Export(export_req),
        AdminActionV25::Eip8559Import(import_req),
        AdminActionV25::ImportValidator(ImportValidatorV25 {
            slot_id: 4,
            log_lifetime: 8,
            mode: V5Mode::Orbit,
            role: Erc8517Role::Validator,
            erc8517_account: Some(5),
            expected_source_device_pk: Some([0x22; 32]),
            ephemeral_x25519_pk: [0x33; 32],
            ciphertext: vec![0xab; 48],
        }),
        AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 {
            slot_id: 4,
            recovery_id: [0x77; 32],
            skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 99 }],
            new_lease: EpochLease { min_epoch: 10, max_epoch: 500 },
            min_block_slot: Some(319),
            min_source_epoch: Some(8),
            min_target_epoch: Some(9),
        }),
        AdminActionV25::Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25 {
            target_device_pk: [0x55; 32], target_nonce: [0x66; 32],
        }),
    ];
    for (idx, action) in actions.into_iter().enumerate() {
        let raw = postcard::to_allocvec(&action).unwrap();
        assert_eq!(raw[0], idx as u8);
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
            slot_id: 0, pop_leaf: 0, pq_data: bld_pq, pop_message: msg, signature: sig,
        },
        AdminResponseV25::Eip8559Exported(export_resp),
        AdminResponseV25::Eip8559Imported(import_resp),
        AdminResponseV25::EmergencyRecovered {
            slot_id: 4, skipped_leaf_count: 100, merged_interval_count: 1,
            new_lease: EpochLease { min_epoch: 10, max_epoch: 500 }, manifest_gen: 19,
        },
        AdminResponseV25::Eip8559BoardFrozen(Eip8559BoardFreezeResponseV25 {
            format_version: 6, attest_schema_version: 1, genesis_validators_root: [0xbb; 32],
            source_init_id: [0x11; 32], source_device_pk: [0x22; 32], source_anchor_gen: 9,
            source_manifest_hash: [0x33; 32], target_device_pk: [0x55; 32], target_nonce: [0x66; 32],
            transfer_id: [0xaa; 32], revocation_receipt: [0xcc; V5_ANCHOR_LEN],
            slots: vec![Eip8559BoardFrozenSlotV25 {
                slot_id: 3, xmss_pk: pk, role: Erc8517Role::Validator, mode: V5Mode::Fixed,
                closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 10 }],
                highest_block_slot: Some(10), highest_source_epoch: Some(1),
                highest_target_epoch: Some(2), handover_digest: [0x88; 32],
                handover_attestation_sig: [0x44; 64],
            }],
        }),
    ];
    let l10_req = ExportLevel10RootsRequestV25 { slot_id: 0, start_subtree: 0, count: 4 };
    assert_eq!(decode_frame::<ExportLevel10RootsRequestV25>(&encode_frame(&l10_req).unwrap()).unwrap(), l10_req);
    let l10_resp = ExportLevel10RootsResponseV25 {
        slot_id: 0, public_param: [0x11; 20], start_subtree: 0, roots: vec![[0x22; 20]; 4],
    };
    assert_eq!(decode_frame::<ExportLevel10RootsResponseV25>(&encode_frame(&l10_resp).unwrap()).unwrap(), l10_resp);
    let vrf_req = RevealVrfRequestV25 { target: ValidatorTargetV25::Slot(0), slot: 42, upper_path: None };
    assert_eq!(decode_frame::<RevealVrfRequestV25>(&encode_frame(&vrf_req).unwrap()).unwrap(), vrf_req);
    let vrf_resp = RevealVrfResponseV25 {
        slot_id: 0, slot: 42, output: [0x11; 40], proof: VrfProofV25::from_bytes([0x22; V25_VRF_PROOF_LEN]),
    };
    assert_eq!(decode_frame::<RevealVrfResponseV25>(&encode_frame(&vrf_resp).unwrap()).unwrap(), vrf_resp);
    let vl10_req = ExportVrfLevel10RootsRequestV25 { slot_id: 0, start_subtree: 0, count: 2 };
    assert_eq!(decode_frame::<ExportVrfLevel10RootsRequestV25>(&encode_frame(&vl10_req).unwrap()).unwrap(), vl10_req);
    let vl10_resp = ExportVrfLevel10RootsResponseV25 { slot_id: 0, start_subtree: 0, roots: vec![[0x33; 40]; 2] };
    assert_eq!(decode_frame::<ExportVrfLevel10RootsResponseV25>(&encode_frame(&vl10_resp).unwrap()).unwrap(), vl10_resp);
    for (idx, response) in responses.into_iter().enumerate() {
        let raw = postcard::to_allocvec(&response).unwrap();
        assert_eq!(raw[0], idx as u8);
        assert_eq!(
            decode_frame::<AdminResponseV25>(&encode_frame(&response).unwrap()).unwrap(),
            response
        );
    }
}

#[test]
fn ta_error_discriminant_23_and_v5_key_import_secret_redaction_and_zeroize() {
    assert_eq!(postcard::to_allocvec(&TaError::NotInitialized).unwrap(), vec![0]);
    assert_eq!(postcard::to_allocvec(&TaError::BatchLimitExceeded).unwrap(), vec![22]);
    assert_eq!(postcard::to_allocvec(&TaError::ValidatorHandoverLocked).unwrap(), vec![23]);
    assert_eq!(
        decode_frame::<TaError>(&encode_frame(&TaError::ValidatorHandoverLocked).unwrap()).unwrap(),
        TaError::ValidatorHandoverLocked
    );

    let mut sec = V5KeyImportSecret { xmss_seed: [0xA5; 32], bls_sk: Some([0x5A; 32]), vrf_seed: Some([0x3C; 32]) };
    assert_eq!(format!("{sec:?}"), "V5KeyImportSecret(<redacted>)");
    assert_eq!(
        decode_frame::<V5KeyImportSecret>(&encode_frame(&sec).unwrap()).unwrap(),
        sec
    );
    sec.zeroize();
    assert_eq!(sec.xmss_seed, [0u8; 32]);
    assert!(sec.bls_sk.is_none());
    assert!(sec.vrf_seed.is_none());

    let imp = ImportValidatorV25 {
        slot_id: 0,
        log_lifetime: 8,
        mode: V5Mode::Fixed,
        role: Erc8517Role::Validator,
        erc8517_account: None,
        expected_source_device_pk: Some([0x11; 32]),
        ephemeral_x25519_pk: [0x22; 32],
        ciphertext: vec![0x33; 32],
    };
    assert_eq!(imp.validate_shape(), Ok(()));
    let mut bad_imp = imp.clone();
    bad_imp.ciphertext = vec![0x33; 15];
    assert_eq!(bad_imp.validate_shape(), Err(TaError::InvalidFrame));
    let mut bad_pk = imp;
    bad_pk.expected_source_device_pk = Some([0u8; 32]);
    assert_eq!(bad_pk.validate_shape(), Err(TaError::PolicyViolation));

    let rec = EmergencySkipAheadRecoverV25 {
        slot_id: 0,
        recovery_id: [0x99; 32],
        skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 10 }],
        new_lease: EpochLease { min_epoch: 1, max_epoch: 100 },
        min_block_slot: Some(31),
        min_source_epoch: Some(0),
        min_target_epoch: Some(1),
    };
    assert_eq!(rec.validate_shape(), Ok(()));
    let mut empty_rec = rec;
    empty_rec.skip_closed_intervals.clear();
    assert_eq!(empty_rec.validate_shape(), Err(TaError::PolicyViolation));
}
