//! Wire roundtrip, panic-free parser, and malformed-length rejection tests for v25 primitives.

use tz_signer_wire::{
    DIRECTORY_V5_DOMAIN_PREFIX, EIP8559_TARGET_BIND_DOMAIN, EIP8559_V5_HANDOVER_DOMAIN,
    IMPORT_KEY_V5_DOMAIN, INIT_ID_V5_DOMAIN_PREFIX, INIT_V25_DOMAIN_PREFIX,
    REVOKE_V5_DOMAIN_PREFIX,
};

#[test]
fn v5_domain_prefixes_are_reexported_and_exact() {
    for (actual, expected) in [
        (INIT_V25_DOMAIN_PREFIX, &b"TZ-INIT-V25"[..]),
        (INIT_ID_V5_DOMAIN_PREFIX, b"TZ-INIT-ID-V5"),
        (DIRECTORY_V5_DOMAIN_PREFIX, b"TZ-DIRECTORY-V5"),
        (REVOKE_V5_DOMAIN_PREFIX, b"TZ-REVOKE-V5"),
        (EIP8559_V5_HANDOVER_DOMAIN, b"EIP-8559-HANDOVER-V1"),
        (EIP8559_TARGET_BIND_DOMAIN, b"EIP-8559-TARGET-BIND-V1"),
        (IMPORT_KEY_V5_DOMAIN, b"TZ-SIGNER-IMPORT-V5"),
    ] {
        assert_eq!(actual, expected);
    }
}

#[cfg(feature = "experimental-suites")]
mod v25_experimental {
    use core::fmt::Debug;
    use serde::{de::DeserializeOwned, Serialize};
    use tz_signer_wire::*;
    use zeroize::Zeroize;

    fn assert_roundtrip<T: Serialize + DeserializeOwned + PartialEq + Debug>(val: &T) {
        let enc = encode_frame(val).unwrap();
        assert_eq!(decode_frame::<T>(&enc).unwrap(), *val);
    }

    fn sample_pk(seed: u8) -> LeanXmssV25PublicKey {
        LeanXmssV25PublicKey::from_bytes([seed; V25_PUBLIC_KEY_LEN])
    }

    fn sample_fork_info() -> ForkInfo {
        ForkInfo {
            fork: Fork { previous_version: [0x04, 0, 0, 0], current_version: [0x05, 0, 0, 0], epoch: 100 },
            genesis_validators_root: [0xaa; 32],
        }
    }

    fn sample_policy() -> PolicyConfig {
        PolicyConfig {
            preset: NetworkPreset::Mainnet, capella_fork_version: Some([0x03, 0, 0, 0]),
            allow_any_fee_recipient: false, fee_recipient_allowlist: vec![[0x11; 20]],
            max_gas_limit: 36_000_000, allow_voluntary_exit: false, allow_deposit: false,
            allow_builder_request_auth: false, genesis_time: Some(1_606_824_023),
            pq_mode: PqConsensusMode::PqGasper8530,
        }
    }

    fn raw_vec_frame(bytes: &[u8]) -> Vec<u8> {
        let mut frame = Vec::from(WIRE_MAGIC);
        frame.push(WIRE_VERSION);
        frame.extend_from_slice(&postcard::to_allocvec(&bytes.to_vec()).unwrap());
        frame
    }

    #[test]
    fn panic_free_checked_constructors_and_malformed_decodes() {
        let mut pk_bytes = [0u8; V25_PUBLIC_KEY_LEN];
        pk_bytes[..20].fill(0x11);
        pk_bytes[20..].fill(0x22);
        let pk = LeanXmssV25PublicKey::try_from_slice(&pk_bytes).unwrap();
        assert_eq!((pk.try_public_param(), pk.try_root(), pk.try_to_array()), (Ok([0x11; 20]), Ok([0x22; 20]), Ok(pk_bytes)));

        let mut sig_bytes = [0u8; V25_SIGNATURE_LEN];
        sig_bytes[..4].copy_from_slice(&0x01020304u32.to_be_bytes());
        let sig = LeanXmssV25Signature::try_from_slice(&sig_bytes).unwrap();
        assert_eq!(sig.try_leaf_index_be(), Ok(0x01020304));
        let reg = LeanXmssV25Registration { public_key: pk.clone(), proof_of_possession: sig };
        assert_eq!(reg.try_leaf_index(), Ok(0x01020304));
        assert_roundtrip(&reg);
        assert_eq!(LeanXmssV25Message::try_from_slice(&[0x55; V25_MESSAGE_LEN]).unwrap().try_to_array(), Ok([0x55; V25_MESSAGE_LEN]));

        for bad_len in [0usize, 1, 19, 20, 39, 41, 100] {
            let v = vec![0xaa; bad_len];
            let f = raw_vec_frame(&v);
            assert_eq!(LeanXmssV25PublicKey::try_from_slice(&v), Err(WireError::CodecError));
            assert_eq!(LeanXmssV25Message::try_from_slice(&v), Err(WireError::CodecError));
            assert_eq!(decode_frame::<LeanXmssV25PublicKey>(&f), Err(WireError::CodecError));
            assert_eq!(decode_frame::<LeanXmssV25Message>(&f), Err(WireError::CodecError));
        }
        for bad_sig_len in [0usize, 3, 4, 2263, 2265] {
            let v = vec![0xbb; bad_sig_len];
            assert_eq!(LeanXmssV25Signature::try_from_slice(&v), Err(WireError::CodecError));
            assert_eq!(decode_frame::<LeanXmssV25Signature>(&raw_vec_frame(&v)), Err(WireError::CodecError));
        }
        let valid_frame = encode_frame(&pk).unwrap();
        for cut in 0..valid_frame.len() {
            assert!(decode_frame::<LeanXmssV25PublicKey>(&valid_frame[..cut]).is_err());
        }
    }

    #[test]
    fn generate_validator_init_and_admin_envelope_validation_and_bounds() {
        for (slot_id, log_lifetime, expect) in [
            (47, 0, Ok(())), (47, 8, Ok(())), (47, 16, Ok(())), (47, 32, Ok(())),
            (0, 17, Err(TaError::CapacityExceeded)), (0, 20, Err(TaError::CapacityExceeded)),
            (0, 31, Err(TaError::CapacityExceeded)), (48, 10, Err(TaError::CapacityExceeded)),
            (0, 33, Err(TaError::InvalidFrame)),
        ] {
            let req = GenerateValidatorRequestV25 {
                slot_id, log_lifetime, mode: V5Mode::Fixed, role: Erc8517Role::Validator, erc8517_account: Some(42),
            };
            assert_eq!(req.validate_shape(), expect);
            if expect.is_ok() {
                assert_eq!(req.is_streaming_ceremony(), log_lifetime == 32);
                assert_roundtrip(&req);
            }
        }

        let mut sig_bytes = [0u8; V25_SIGNATURE_LEN];
        sig_bytes[..4].copy_from_slice(&7u32.to_be_bytes());
        let admin_sig = AdminSignatureV25 { signer_index: 0, ed25519_sig: [0x44; 64], xmss_sig: Some(LeanXmssV25Signature::from_bytes(sig_bytes)) };
        let env = AdminCommandEnvelopeV25 { nonce: 9, raw_action: vec![0xa1, 0x01], signatures: vec![admin_sig.clone()] };
        assert_eq!(env.validate_shape(1, 1), Ok(()));
        assert_roundtrip(&env);

        let mut req = InitRequestV25 {
            genesis_validators_root: [0x11; 32], genesis_fork_version: [0x01, 0, 0, 0], chain_id: 1,
            network_class: NetworkClass::Mainnet, slots_per_epoch: 32, mode: V5Mode::Fixed,
            epoch_lease: EpochLease { min_epoch: 0, max_epoch: 1000 },
            admin_policy: AdminPolicyV25 { threshold: 1, signers: vec![AdminKeyV25 { ed25519_pk: [0x22; 32], xmss: Some(sample_pk(0x33)) }] },
            policy: sample_policy(), stage: InitStageV25::S1Preparing, expected_init_id: Some([0x99; 32]),
            admin_signatures: vec![admin_sig], pq_psk: Some([0x77; 32]),
        };
        assert_eq!(req.validate_shape(), Ok(()));
        assert_roundtrip(&req);
        req.admin_signatures = (0..=(MAX_ADMIN_SIGNERS as u8))
            .map(|idx| AdminSignatureV25 { signer_index: idx, ed25519_sig: [idx; 64], xmss_sig: None }).collect();
        assert_eq!(decode_frame::<InitRequestV25>(&encode_frame(&req).unwrap()), Err(WireError::CodecError));
    }

    #[test]
    fn sign_batch_finalize_pubkeys_status_and_eip8483_roundtrips_and_bounds() {
        assert_eq!((CMD_FINALIZE_BATCH_V25, V25_MAX_FINALIZE_BATCH, V25_UPPER_PATH_LEN), (0x0010, 64, 22));
        for (cmd, val) in [
            (CMD_SIGN_V25, 0x0011), (CMD_EIP8559_EXPORT_V25, 0x0012), (CMD_EIP8559_IMPORT_V25, 0x0013),
            (CMD_EXPORT_LEVEL10_ROOTS_V25, 0x0014), (CMD_GET_FROZEN_BUNDLE_V25, 0x0015),
            (CMD_REVEAL_VRF_V25, 0x0016), (CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, 0x0017),
        ] {
            assert_eq!(cmd, val);
        }
        assert!(BootStateV25::P5Sealed.is_operational() && !BootStateV25::P4AnchorPending.is_operational() && BootStateV25::F4.is_hard_stop());
        assert_eq!(StorageFaultV25::MixedLegacyV4.to_ta_error(), TaError::StorageError);

        let fk = sample_fork_info();
        let hdr = BeaconBlockHeader { slot: 321, proposer_index: 2, parent_root: [0x11; 32], state_root: [0x22; 32], body_root: [0xcc; 32] };
        assert_roundtrip(&SignBatchRequestV25 {
            items: vec![
                SignBatchItemV25 {
                    slot_id: ValidatorSlotId(1), leaf_index: 10, upper_path: None,
                    duty: V25ConsensusDuty::Attestation {
                        fork_info: fk, attestation: AttestationData { slot: 320, index: 2, beacon_block_root: [0xbb; 32], source: Checkpoint { epoch: 9, root: [1; 32] }, target: Checkpoint { epoch: 10, root: [2; 32] } },
                    },
                },
                SignBatchItemV25 { slot_id: ValidatorSlotId(2), leaf_index: 1_048_576, duty: V25ConsensusDuty::BlockProposal { fork_info: fk, header: hdr }, upper_path: Some(vec![[0x55; 20]; V25_UPPER_PATH_LEN]) },
                SignBatchItemV25 { slot_id: ValidatorSlotId(3), leaf_index: 4, duty: V25ConsensusDuty::VoluntaryExit { fork_info: fk, voluntary_exit: VoluntaryExit { epoch: 10, validator_index: 99 } }, upper_path: Some(vec![[0x66; 20]; V25_UPPER_PATH_LEN]) },
            ],
        });
        for bad_len in [0usize, 21, 23] {
            let bad = SignBatchItemV25 { slot_id: ValidatorSlotId(1), leaf_index: 1, duty: V25ConsensusDuty::BlockProposal { fork_info: fk, header: hdr }, upper_path: Some(vec![[0x77; 20]; bad_len]) };
            assert_eq!(decode_frame::<SignBatchItemV25>(&encode_frame(&bad).unwrap()), Err(WireError::CodecError));
        }

        let pk = sample_pk(0x9a);
        assert_roundtrip(&SignBatchResponseV25 {
            results: vec![SignBatchItemResultV25::XmssSignature {
                signature: LeanXmssV25Signature::from_bytes([0x33; V25_SIGNATURE_LEN]),
                signing_message: LeanXmssV25Message::from_bytes([0x77; V25_MESSAGE_LEN]),
            }],
        });
        assert_roundtrip(&FinalizeTreeRequestV25 { slot_id: ValidatorSlotId(4), chunk_index: 4095, finalize: true, subchunk_index: Some(4095) });
        assert_roundtrip(&FinalizeTreeResponseV25::ChunkCommitted { next_chunk: 4096, next_subchunk: 0, finalized: true, xmss_pk: Some(pk.clone()), public_param: [0xab; 20], level10_root: Some((4_194_303, [0xcd; 20])), vrf_level10_root: Some((1_048_575, [0xee; 40])) });
        assert_roundtrip(&FinalizeBatchRequestV25 { slot_id: ValidatorSlotId(0), chunk_index: 2, start_subchunk: 4094, count: 4 });
        assert_roundtrip(&FinalizeBatchResponseV25 { committed: 64, next_chunk: 10, next_subchunk: 128, finalized: false, xmss_pk: None, public_param: [0xab; 20], level10_roots: vec![(10_240, [0xde; 20])], vrf_level10_roots: vec![(2_560, [0xef; 40])], error: Some(TaError::CursorMismatch) });
        assert_roundtrip(&CeremonyStatusV25 { slot_id: ValidatorSlotId(4), next_chunk: 4096, subchunk_count: 0, chunk_count: 4096, finalized: true, final_root: Some([0xef; 20]), xmss_pk: Some(pk.clone()), promoted: true });
        assert_roundtrip(&GetPubkeysResponseV25 { validators: vec![ValidatorPubkeyInfoV25 { slot_id: ValidatorSlotId(3), bls_pk: Some([0x22; 48]), xmss_pk: Some(pk.clone()), vrf_root: Some([0x44; 40]), xmss_root_finalized: true }] });

        let mut status = StatusResponseV25 {
            boot_state: BootStateV25::P5Sealed, storage_fault: None, init_id: Some([0x11; 32]), manifest_gen: 12,
            v25_admin_nonce: 5, admin_xmss_last_leaves: vec![Some(3), None, Some(19)], active_slot_count: 1,
            slots: vec![ValidatorSlotSummaryV25 {
                slot_id: 0, mode: V5Mode::Fixed, role: Erc8517Role::Validator, erc8517_account: Some(7),
                xmss_pk: Some(sample_pk(0x22)), vrf_root: Some([0x33; 40]), finalized: true, tombstoned: false,
                dpa_strikes: 0, next_leaf: 42, handover_state: SlotHandoverStateV25::HandoverLocked, expected_source_device_pk: Some([0x77; 32]),
            }],
            active_ceremony: Some(CeremonyStatusV25 { slot_id: ValidatorSlotId(1), next_chunk: 5, subchunk_count: 64, chunk_count: 5, finalized: false, final_root: None, xmss_pk: None, promoted: false }),
            telemetry: Some(TaTelemetryV25 { resident_heap_bytes: 98_304, peak_heap_bytes: 131_072, peak_stack_bytes: 28_672, last_batch_est_rpmb_payload_frames: 17 }),
            device_attest_pk: Some([0x44; 32]), import_x25519_pk: Some([0x55; 32]), has_import_pq_psk: true,
        };
        assert_roundtrip(&status);
        status.slots = (0..=(V5_MAX_VALIDATORS_WIRE as u8)).map(|slot_id| ValidatorSlotSummaryV25 {
            slot_id, mode: V5Mode::Orbit, role: Erc8517Role::Builder, erc8517_account: None, xmss_pk: None, vrf_root: None,
            finalized: false, tombstoned: false, dpa_strikes: 0, next_leaf: 0, handover_state: SlotHandoverStateV25::NativeFresh, expected_source_device_pk: None,
        }).collect();
        assert_eq!(decode_frame::<StatusResponseV25>(&encode_frame(&status).unwrap()), Err(WireError::CodecError));

        // EIP-8483 80B / 40B pq_data & PoP validation.
        let mut val_raw = [0x44u8; EIP8483_VALIDATOR_PQ_DATA_LEN];
        val_raw[..40].fill(0x33);
        let bld_raw = [0x55u8; EIP8483_BUILDER_PQ_DATA_LEN];
        assert_eq!(Eip8483PqDataV25::try_from_slice(Erc8517Role::Validator, &val_raw).unwrap().try_xmss_pubkey().unwrap(), sample_pk(0x33));
        assert_eq!(Eip8483PqDataV25::try_from_slice(Erc8517Role::Builder, &bld_raw).unwrap().try_xmss_pubkey().unwrap(), sample_pk(0x55));
        for (role, slice) in [(Erc8517Role::Validator, &bld_raw[..]), (Erc8517Role::Builder, &val_raw[..]), (Erc8517Role::Builder, &[0u8; 39][..])] {
            assert_eq!(Eip8483PqDataV25::try_from_slice(role, slice), Err(WireError::CodecError));
        }
        let mut pop = SignEip8483PopV25 { slot_id: 2, bls_pk: [0x88; 48], pop_leaf: Some(0), chain_id: 1, genesis_validators_root: [0x11; 32], upper_path: Some(vec![[0xaa; 20]; V25_UPPER_PATH_LEN]) };
        assert_eq!(pop.validate_shape(), Ok(()));
        assert_roundtrip(&pop);
        pop.bls_pk = [0u8; 48];
        assert_eq!(pop.validate_shape(), Err(TaError::PolicyViolation));
    }

    #[test]
    fn eip8559_handover_sign_v25_all_admin_actions_and_secret_zeroize() {
        let pk = sample_pk(0x12);
        let sig = LeanXmssV25Signature::from_bytes([0x34; V25_SIGNATURE_LEN]);
        let msg = LeanXmssV25Message::from_bytes([0x56; V25_MESSAGE_LEN]);
        let val = ValidatorPubkeyInfoV25 { slot_id: ValidatorSlotId(7), bls_pk: Some([0x56; 48]), xmss_pk: Some(pk.clone()), vrf_root: Some([0x78; 40]), xmss_root_finalized: true };

        let export_req = Eip8559ExportRequestV25 { slot_id: 3, freeze_for_handover: true, target_device_pk: Some([0x55; 32]), target_nonce: Some([0x66; 32]) };
        assert_roundtrip(&export_req);
        assert_roundtrip(&Eip8559ExportRequestV25 { slot_id: 3, freeze_for_handover: false, target_device_pk: None, target_nonce: None });

        let export_resp = Eip8559ExportResponseV25 {
            format_version: 6, slot_id: 3, genesis_validators_root: [0xbb; 32], xmss_pk: pk.clone(), mode: V5Mode::Fixed,
            closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 10 }, Eip8559IntervalV25 { first: 1081, last: 1081 }],
            highest_block_slot: Some(10), highest_source_epoch: Some(1), highest_target_epoch: Some(2),
            frozen: true, revocation_receipt: Some([0xcc; V5_ANCHOR_LEN]), source_init_id: [0x11; 32], source_device_pk: [0x22; 32],
            source_anchor_gen: Some(9), source_manifest_hash: Some([0x33; 32]), transfer_id: Some([0xaa; 32]),
            handover_digest: Some([0xab; 32]), handover_attestation_sig: Some([0x44; 64]),
            target_device_pk: Some([0x55; 32]), target_nonce: Some([0x66; 32]),
        };
        assert!(export_resp.closed_intervals[0].is_valid());
        assert_roundtrip(&export_resp);
        assert_roundtrip(&Eip8559ExportResponseV25 {
            frozen: false, revocation_receipt: None, source_anchor_gen: None, source_manifest_hash: None,
            transfer_id: None, handover_digest: None, handover_attestation_sig: None, target_device_pk: None, target_nonce: None,
            ..export_resp.clone()
        });
        let mut bad_export = export_resp.clone();
        bad_export.closed_intervals = (0..=(V5_MAX_CLOSED_INTERVALS as u32)).map(|i| Eip8559IntervalV25 { first: i * 10, last: i * 10 + 1 }).collect();
        assert_eq!(decode_frame::<Eip8559ExportResponseV25>(&encode_frame(&bad_export).unwrap()), Err(WireError::CodecError));

        let import_req = Eip8559ImportRequestV25 {
            format_version: 6, slot_id: 3, genesis_validators_root: [0xbb; 32], xmss_pk: pk.clone(),
            closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 10 }],
            highest_block_slot: Some(10), highest_source_epoch: Some(1), highest_target_epoch: Some(2),
            source_revocation_receipt: Some([0xcc; V5_ANCHOR_LEN]), transfer_id: [0xaa; 32], frozen: true,
            source_init_id: Some([0x11; 32]), source_anchor_gen: Some(9), source_manifest_hash: Some([0x33; 32]),
            source_device_pk: Some([0x22; 32]), handover_attestation_sig: Some([0x44; 64]),
            require_verified_tombstone: true, target_nonce: Some([0x66; 32]),
            signed_blocks: vec![(10, Some([0x12; 32]))], signed_attestations: vec![(1, 2, None)],
        };
        assert_roundtrip(&import_req);
        assert_roundtrip(&Eip8559ImportRequestV25 {
            source_revocation_receipt: None, frozen: false, source_init_id: None, source_anchor_gen: None,
            source_manifest_hash: None, source_device_pk: None, handover_attestation_sig: None,
            require_verified_tombstone: false, target_nonce: None, ..import_req.clone()
        });
        assert_roundtrip(&InitResponseV25 { init_id: [0x19; 32], completed_stage: InitStageV25::S5SealAndAnchor, boot_state: BootStateV25::P5Sealed, admin_set_hash: [0x29; 32], device_attest_pk: Some([0x39; 32]) });
        assert_roundtrip(&SignV25Request {
            target: ValidatorTargetV25::Pubkey(pk.clone()), leaf_index: Some(1080), upper_path: Some(vec![[0xee; 20]; V25_UPPER_PATH_LEN]),
            duty: V25ConsensusDuty::BlockProposal {
                fork_info: sample_fork_info(),
                header: BeaconBlockHeader { slot: 320, proposer_index: 7, parent_root: [0x11; 32], state_root: [0x22; 32], body_root: [0xdd; 32] },
            },
        });
        assert_roundtrip(&SignV25Response { slot_id: 3, leaf_index: 1080, signature: sig.clone(), signing_message: msg.clone() });
        assert_roundtrip(&ExportLevel10RootsRequestV25 { slot_id: 0, start_subtree: 0, count: 4 });
        assert_roundtrip(&ExportLevel10RootsResponseV25 { slot_id: 0, public_param: [0x11; 20], start_subtree: 0, roots: vec![[0x22; 20]; 4] });
        assert_roundtrip(&RevealVrfRequestV25 { target: ValidatorTargetV25::Slot(0), slot: 42, upper_path: None });
        assert_roundtrip(&RevealVrfResponseV25 { slot_id: 0, slot: 42, output: [0x11; 40], proof: VrfProofV25::from_bytes([0x22; V25_VRF_PROOF_LEN]) });
        assert_roundtrip(&ExportVrfLevel10RootsRequestV25 { slot_id: 0, start_subtree: 0, count: 2 });
        assert_roundtrip(&ExportVrfLevel10RootsResponseV25 { slot_id: 0, start_subtree: 0, roots: vec![[0x33; 40]; 2] });

        let actions = vec![
            AdminActionV25::RotatePolicy(RotatePolicyV25 {
                admin_policy: Some(AdminPolicyV25 { threshold: 1, signers: vec![AdminKeyV25 { ed25519_pk: [0x11; 32], xmss: Some(pk.clone()) }] }),
                policy_config: None, epoch_lease: Some(EpochLease { min_epoch: 10, max_epoch: 200 }), slot_mode_override: Some((0, V5Mode::Orbit)), directory_generation: 3,
            }),
            AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 { slot_id: 0, log_lifetime: 32, mode: V5Mode::Fixed, role: Erc8517Role::Validator, erc8517_account: Some(1) }),
            AdminActionV25::PromoteProductionCeremony(PromoteProductionCeremonyV25 { slot_id: 0 }),
            AdminActionV25::RegisterValidator { validator: val.clone(), proof_of_possession: sig.clone() },
            AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }),
            AdminActionV25::ResetDpaLockout(ResetDpaLockoutV25 { slot_id: 0 }),
            AdminActionV25::SignEip8483Pop(SignEip8483PopV25 { slot_id: 0, bls_pk: [0x88; 48], pop_leaf: None, chain_id: 1, genesis_validators_root: [0x11; 32], upper_path: None }),
            AdminActionV25::Eip8559Export(export_req),
            AdminActionV25::Eip8559Import(import_req),
            AdminActionV25::ImportValidator(ImportValidatorV25 { slot_id: 4, log_lifetime: 8, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: Some(5), expected_source_device_pk: Some([0x22; 32]), ephemeral_x25519_pk: [0x33; 32], ciphertext: vec![0xab; 48] }),
            AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 { slot_id: 4, recovery_id: [0x77; 32], skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 99 }], new_lease: EpochLease { min_epoch: 10, max_epoch: 500 }, min_block_slot: Some(319), min_source_epoch: Some(8), min_target_epoch: Some(9) }),
            AdminActionV25::Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25 { target_device_pk: [0x55; 32], target_nonce: [0x66; 32] }),
        ];
        for (idx, a) in actions.into_iter().enumerate() {
            assert_eq!(postcard::to_allocvec(&a).unwrap()[0], idx as u8);
            assert_roundtrip(&a);
        }

        let bld_pq = Eip8483PqDataV25::try_from_slice(Erc8517Role::Builder, &[0x12; 40]).unwrap();
        let responses = vec![
            AdminResponseV25::PolicyRotated,
            AdminResponseV25::ValidatorGenerated(val),
            AdminResponseV25::CeremonyInitialized { slot_id: 0 },
            AdminResponseV25::ValidatorRegistered { slot_id: 0, pop_leaf: 0 },
            AdminResponseV25::ValidatorDisabled { slot_id: 0 },
            AdminResponseV25::DpaLockoutReset { slot_id: 0 },
            AdminResponseV25::Eip8483PopSigned { slot_id: 0, pop_leaf: 0, pq_data: bld_pq, pop_message: msg, signature: sig },
            AdminResponseV25::Eip8559Exported(export_resp),
            AdminResponseV25::Eip8559Imported(Eip8559ImportResponseV25 { slot_id: 3, merged_interval_count: 1, manifest_gen: 14, unlocked_handover_lock: true, verified_tombstone: true }),
            AdminResponseV25::EmergencyRecovered { slot_id: 4, skipped_leaf_count: 100, merged_interval_count: 1, new_lease: EpochLease { min_epoch: 10, max_epoch: 500 }, manifest_gen: 19 },
            AdminResponseV25::Eip8559BoardFrozen(Eip8559BoardFreezeResponseV25 {
                format_version: 6, attest_schema_version: 1, genesis_validators_root: [0xbb; 32],
                source_init_id: [0x11; 32], source_device_pk: [0x22; 32], source_anchor_gen: 9, source_manifest_hash: [0x33; 32],
                target_device_pk: [0x55; 32], target_nonce: [0x66; 32], transfer_id: [0xaa; 32], revocation_receipt: [0xcc; V5_ANCHOR_LEN],
                slots: vec![Eip8559BoardFrozenSlotV25 {
                    slot_id: 3, xmss_pk: pk, role: Erc8517Role::Validator, mode: V5Mode::Fixed,
                    closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 10 }],
                    highest_block_slot: Some(10), highest_source_epoch: Some(1), highest_target_epoch: Some(2),
                    handover_digest: [0x88; 32], handover_attestation_sig: [0x44; 64],
                }],
            }),
        ];
        for (idx, r) in responses.into_iter().enumerate() {
            assert_eq!(postcard::to_allocvec(&r).unwrap()[0], idx as u8);
            assert_roundtrip(&r);
        }

        // TaError discriminant stability, V5KeyImportSecret redaction/zeroize, ImportValidator & EmergencySkipAhead shape.
        assert_eq!((postcard::to_allocvec(&TaError::NotInitialized).unwrap(), postcard::to_allocvec(&TaError::BatchLimitExceeded).unwrap(), postcard::to_allocvec(&TaError::ValidatorHandoverLocked).unwrap()), (vec![0], vec![22], vec![23]));
        assert_roundtrip(&TaError::ValidatorHandoverLocked);

        let mut sec = V5KeyImportSecret { xmss_seed: [0xA5; 32], bls_sk: Some([0x5A; 32]), vrf_seed: Some([0x3C; 32]) };
        assert_eq!(format!("{sec:?}"), "V5KeyImportSecret(<redacted>)");
        assert_roundtrip(&sec);
        sec.zeroize();
        assert!(sec.xmss_seed == [0u8; 32] && sec.bls_sk.is_none() && sec.vrf_seed.is_none());

        let imp = ImportValidatorV25 { slot_id: 0, log_lifetime: 8, mode: V5Mode::Fixed, role: Erc8517Role::Validator, erc8517_account: None, expected_source_device_pk: Some([0x11; 32]), ephemeral_x25519_pk: [0x22; 32], ciphertext: vec![0x33; 32] };
        assert_eq!(imp.validate_shape(), Ok(()));
        assert_eq!(ImportValidatorV25 { ciphertext: vec![0x33; 15], ..imp.clone() }.validate_shape(), Err(TaError::InvalidFrame));
        assert_eq!(ImportValidatorV25 { expected_source_device_pk: Some([0; 32]), ..imp }.validate_shape(), Err(TaError::PolicyViolation));

        let mut rec = EmergencySkipAheadRecoverV25 { slot_id: 0, recovery_id: [0x99; 32], skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 10 }], new_lease: EpochLease { min_epoch: 1, max_epoch: 100 }, min_block_slot: Some(31), min_source_epoch: Some(0), min_target_epoch: Some(1) };
        assert_eq!(rec.validate_shape(), Ok(()));
        rec.skip_closed_intervals.clear();
        assert_eq!(rec.validate_shape(), Err(TaError::PolicyViolation));
    }
}
