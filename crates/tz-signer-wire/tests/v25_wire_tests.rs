//! Wire roundtrip, panic-free parser, and malformed-length rejection tests for v25 primitives.

use tz_signer_wire::{
    ADMIN_DOMAIN_PREFIX_V5, DIRECTORY_V5_DOMAIN_PREFIX, EIP8559_TARGET_BIND_DOMAIN,
    EIP8559_V5_HANDOVER_DOMAIN, IMPORT_KEY_V5_DOMAIN, INIT_ID_V5_DOMAIN_PREFIX,
    INIT_V25_DOMAIN_PREFIX, REVOKE_V5_DOMAIN_PREFIX,
};

#[test]
fn v5_domain_prefixes_are_reexported_and_exact() {
    assert_eq!(ADMIN_DOMAIN_PREFIX_V5, b"TZ-SIGNER-ADMIN-V5");
    assert_eq!(INIT_V25_DOMAIN_PREFIX, b"TZ-INIT-V25");
    assert_eq!(INIT_ID_V5_DOMAIN_PREFIX, b"TZ-INIT-ID-V5");
    assert_eq!(DIRECTORY_V5_DOMAIN_PREFIX, b"TZ-DIRECTORY-V5");
    assert_eq!(REVOKE_V5_DOMAIN_PREFIX, b"TZ-REVOKE-V5");
    assert_eq!(EIP8559_V5_HANDOVER_DOMAIN, b"EIP-8559-HANDOVER-V1");
    assert_eq!(EIP8559_TARGET_BIND_DOMAIN, b"EIP-8559-TARGET-BIND-V1");
    assert_eq!(IMPORT_KEY_V5_DOMAIN, b"TZ-SIGNER-IMPORT-V5");
}

#[cfg(feature = "experimental-suites")]
mod v25_experimental {
    use tz_signer_wire::{
        decode_frame, encode_frame, AdminCommandEnvelopeV25, AdminKeyV25, AdminPolicyV25,
        AdminSignatureV25, AttestationData, CeremonyStatusV25, Checkpoint, EpochLease, Erc8517Role,
        FinalizeBatchRequestV25, FinalizeBatchResponseV25, FinalizeTreeRequestV25,
        FinalizeTreeResponseV25, Fork, ForkInfo, GenerateValidatorRequestV25, GetPubkeysResponseV25,
        InitRequestV25, InitStageV25, LeanXmssV25Message, LeanXmssV25PublicKey,
        LeanXmssV25Registration, LeanXmssV25Signature, NetworkClass, NetworkPreset, PolicyConfig,
        PqConsensusMode, SignBatchItemResultV25, SignBatchItemV25, SignBatchRequestV25,
        SignBatchResponseV25, TaError, V25ConsensusDuty, V5Mode, ValidatorPubkeyInfoV25,
        ValidatorSlotId, VoluntaryExit, WireError, CMD_FINALIZE_BATCH_V25, MAX_ADMIN_SIGNERS,
        V25_MAX_FINALIZE_BATCH, V25_MESSAGE_LEN, V25_PUBLIC_KEY_LEN, V25_SIGNATURE_LEN,
        V25_UPPER_PATH_LEN, WIRE_MAGIC, WIRE_VERSION,
    };

    fn sample_fork_info() -> ForkInfo {
        ForkInfo {
            fork: Fork {
                previous_version: [0x04, 0, 0, 0],
                current_version: [0x05, 0, 0, 0],
                epoch: 100,
            },
            genesis_validators_root: [0xaa; 32],
        }
    }

    fn sample_policy() -> PolicyConfig {
        PolicyConfig {
            preset: NetworkPreset::Mainnet,
            capella_fork_version: Some([0x03, 0, 0, 0]),
            allow_any_fee_recipient: false,
            fee_recipient_allowlist: vec![[0x11; 20]],
            max_gas_limit: 36_000_000,
            allow_voluntary_exit: false,
            allow_deposit: false,
            allow_builder_request_auth: false,
            genesis_time: Some(1_606_824_023),
            pq_mode: PqConsensusMode::PqGasper8530,
        }
    }

    fn raw_vec_frame(bytes: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&WIRE_MAGIC);
        frame.push(WIRE_VERSION);
        let body = postcard::to_allocvec(&bytes.to_vec()).unwrap();
        frame.extend_from_slice(&body);
        frame
    }

    #[test]
    fn panic_free_checked_constructors_and_malformed_decodes() {
        let mut pk_bytes = [0u8; V25_PUBLIC_KEY_LEN];
        pk_bytes[..20].fill(0x11);
        pk_bytes[20..].fill(0x22);
        let pk = LeanXmssV25PublicKey::try_from_slice(&pk_bytes).unwrap();
        assert_eq!(pk.try_public_param(), Ok([0x11; 20]));
        assert_eq!(pk.try_root(), Ok([0x22; 20]));
        assert_eq!(pk.try_to_array(), Ok(pk_bytes));

        let mut sig_bytes = [0u8; V25_SIGNATURE_LEN];
        sig_bytes[..4].copy_from_slice(&0x01020304u32.to_be_bytes());
        let sig = LeanXmssV25Signature::try_from_slice(&sig_bytes).unwrap();
        assert_eq!(sig.try_leaf_index_be(), Ok(0x01020304));
        let reg = LeanXmssV25Registration { public_key: pk.clone(), proof_of_possession: sig };
        assert_eq!(reg.try_leaf_index(), Ok(0x01020304));
        assert_eq!(
            decode_frame::<LeanXmssV25Registration>(&encode_frame(&reg).unwrap()).unwrap(),
            reg
        );

        let msg = LeanXmssV25Message::try_from_slice(&[0x55; V25_MESSAGE_LEN]).unwrap();
        assert_eq!(msg.try_to_array(), Ok([0x55; V25_MESSAGE_LEN]));

        // Truncated, empty, and oversized slices return Err cleanly without panicking.
        for bad_len in [0usize, 1, 19, 20, 39, 41, 100] {
            assert_eq!(
                LeanXmssV25PublicKey::try_from_slice(&vec![0u8; bad_len]),
                Err(WireError::CodecError)
            );
            assert_eq!(
                LeanXmssV25Message::try_from_slice(&vec![0u8; bad_len]),
                Err(WireError::CodecError)
            );
            let frame = raw_vec_frame(&vec![0xaa; bad_len]);
            assert_eq!(decode_frame::<LeanXmssV25PublicKey>(&frame), Err(WireError::CodecError));
            assert_eq!(decode_frame::<LeanXmssV25Message>(&frame), Err(WireError::CodecError));
        }

        for bad_sig_len in [0usize, 3, 4, 2263, 2265] {
            assert_eq!(
                LeanXmssV25Signature::try_from_slice(&vec![0u8; bad_sig_len]),
                Err(WireError::CodecError)
            );
            let frame = raw_vec_frame(&vec![0xbb; bad_sig_len]);
            assert_eq!(decode_frame::<LeanXmssV25Signature>(&frame), Err(WireError::CodecError));
        }

        // Truncated wire frames never panic.
        let valid_frame = encode_frame(&pk).unwrap();
        for cut in 0..valid_frame.len() {
            assert!(decode_frame::<LeanXmssV25PublicKey>(&valid_frame[..cut]).is_err());
        }
    }

    #[test]
    fn generate_validator_request_converged_lifetime_and_slot_rules() {
        for b in [0u8, 8, 16, 32] {
            let req = GenerateValidatorRequestV25 {
                slot_id: 47,
                log_lifetime: b,
                mode: V5Mode::Fixed,
                role: Erc8517Role::Validator,
                erc8517_account: Some(42),
            };
            assert_eq!(req.validate_shape(), Ok(()));
            assert_eq!(req.is_streaming_ceremony(), b == 32);
            let enc = encode_frame(&req).unwrap();
            assert_eq!(decode_frame::<GenerateValidatorRequestV25>(&enc).unwrap(), req);
        }
        for b in [17u8, 20, 31] {
            let req = GenerateValidatorRequestV25 {
                slot_id: 0,
                log_lifetime: b,
                mode: V5Mode::Orbit,
                role: Erc8517Role::Builder,
                erc8517_account: None,
            };
            assert_eq!(req.validate_shape(), Err(TaError::CapacityExceeded));
        }
        let bad_slot = GenerateValidatorRequestV25 {
            slot_id: 48,
            log_lifetime: 10,
            mode: V5Mode::Orbit,
            role: Erc8517Role::Validator,
            erc8517_account: None,
        };
        assert_eq!(bad_slot.validate_shape(), Err(TaError::CapacityExceeded));
        let bad_b = GenerateValidatorRequestV25 {
            slot_id: 0,
            log_lifetime: 33,
            mode: V5Mode::Orbit,
            role: Erc8517Role::Validator,
            erc8517_account: None,
        };
        assert_eq!(bad_b.validate_shape(), Err(TaError::InvalidFrame));
    }

    #[test]
    fn init_request_and_admin_envelope_v25_validation_and_bounds() {
        let mut sig_bytes = [0u8; V25_SIGNATURE_LEN];
        sig_bytes[..4].copy_from_slice(&7u32.to_be_bytes());
        let admin_sig = AdminSignatureV25 {
            signer_index: 0,
            ed25519_sig: [0x44; 64],
            xmss_sig: Some(LeanXmssV25Signature::from_bytes(sig_bytes)),
        };
        let env = AdminCommandEnvelopeV25 {
            nonce: 9,
            raw_action: vec![0xa1, 0x01],
            signatures: vec![admin_sig.clone()],
        };
        assert_eq!(env.validate_shape(1, 1), Ok(()));
        let dec_env: AdminCommandEnvelopeV25 = decode_frame(&encode_frame(&env).unwrap()).unwrap();
        assert_eq!(dec_env, env);

        let req = InitRequestV25 {
            genesis_validators_root: [0x11; 32],
            genesis_fork_version: [0x01, 0x00, 0x00, 0x00],
            chain_id: 1,
            network_class: NetworkClass::Mainnet,
            slots_per_epoch: 32,
            mode: V5Mode::Fixed,
            epoch_lease: EpochLease { min_epoch: 0, max_epoch: 1000 },
            admin_policy: AdminPolicyV25 {
                threshold: 1,
                signers: vec![AdminKeyV25 {
                    ed25519_pk: [0x22; 32],
                    xmss: Some(LeanXmssV25PublicKey::from_bytes([0x33; V25_PUBLIC_KEY_LEN])),
                }],
            },
            policy: sample_policy(),
            stage: InitStageV25::S1Preparing,
            expected_init_id: Some([0x99; 32]),
            admin_signatures: vec![admin_sig],
            pq_psk: Some([0x77; 32]),
        };
        assert_eq!(req.validate_shape(), Ok(()));
        assert_eq!(decode_frame::<InitRequestV25>(&encode_frame(&req).unwrap()).unwrap(), req);

        // Exceeding MAX_ADMIN_SIGNERS rejected at decode time.
        let mut oversized = req;
        oversized.admin_signatures = (0..=(MAX_ADMIN_SIGNERS as u8))
            .map(|idx| AdminSignatureV25 { signer_index: idx, ed25519_sig: [idx; 64], xmss_sig: None })
            .collect();
        assert_eq!(
            decode_frame::<InitRequestV25>(&encode_frame(&oversized).unwrap()),
            Err(WireError::CodecError)
        );
    }

    #[test]
    fn sign_batch_finalize_and_pubkeys_v25_roundtrip() {
        assert_eq!(CMD_FINALIZE_BATCH_V25, 0x0010);
        assert_eq!(V25_MAX_FINALIZE_BATCH, 64);
        assert_eq!(V25_UPPER_PATH_LEN, 22);
        let fk = sample_fork_info();
        let req = SignBatchRequestV25 {
            items: vec![
                SignBatchItemV25 {
                    slot_id: ValidatorSlotId(1),
                    leaf_index: 10,
                    duty: V25ConsensusDuty::Attestation {
                        fork_info: fk,
                        attestation: AttestationData {
                            slot: 320,
                            index: 2,
                            beacon_block_root: [0xbb; 32],
                            source: Checkpoint { epoch: 9, root: [0x01; 32] },
                            target: Checkpoint { epoch: 10, root: [0x02; 32] },
                        },
                    },
                    upper_path: None,
                },
                SignBatchItemV25 {
                    slot_id: ValidatorSlotId(2),
                    leaf_index: 1_048_576,
                    duty: V25ConsensusDuty::BlockProposal {
                        fork_info: fk,
                        header: tz_signer_wire::BeaconBlockHeader {
                            slot: 321,
                            proposer_index: 2,
                            parent_root: [0x11; 32],
                            state_root: [0x22; 32],
                            body_root: [0xcc; 32],
                        },
                    },
                    upper_path: Some(vec![[0x55; 20]; V25_UPPER_PATH_LEN]),
                },
                SignBatchItemV25 {
                    slot_id: ValidatorSlotId(3),
                    leaf_index: 4,
                    duty: V25ConsensusDuty::VoluntaryExit {
                        fork_info: fk,
                        voluntary_exit: VoluntaryExit { epoch: 10, validator_index: 99 },
                    },
                    upper_path: Some(vec![[0x66; 20]; V25_UPPER_PATH_LEN]),
                },
            ],
        };
        assert_eq!(decode_frame::<SignBatchRequestV25>(&encode_frame(&req).unwrap()).unwrap(), req);

        for bad_len in [0usize, 21, 23] {
            let bad = SignBatchItemV25 {
                slot_id: ValidatorSlotId(1),
                leaf_index: 1,
                duty: V25ConsensusDuty::BlockProposal {
                    fork_info: fk,
                    header: tz_signer_wire::BeaconBlockHeader {
                        slot: 1,
                        proposer_index: 0,
                        parent_root: [0x11; 32],
                        state_root: [0x22; 32],
                        body_root: [0xdd; 32],
                    },
                },
                upper_path: Some(vec![[0x77; 20]; bad_len]),
            };
            assert_eq!(
                decode_frame::<SignBatchItemV25>(&encode_frame(&bad).unwrap()),
                Err(WireError::CodecError)
            );
        }

        let pk = LeanXmssV25PublicKey::from_bytes([0x9a; V25_PUBLIC_KEY_LEN]);
        let batch_resp = SignBatchResponseV25 {
            results: vec![SignBatchItemResultV25::XmssSignature {
                signature: LeanXmssV25Signature::from_bytes([0x33; V25_SIGNATURE_LEN]),
                signing_message: LeanXmssV25Message::from_bytes([0x77; V25_MESSAGE_LEN]),
            }],
        };
        assert_eq!(
            decode_frame::<SignBatchResponseV25>(&encode_frame(&batch_resp).unwrap()).unwrap(),
            batch_resp
        );

        let f_req = FinalizeTreeRequestV25 {
            slot_id: ValidatorSlotId(4),
            chunk_index: 4095,
            finalize: true,
            subchunk_index: Some(4095),
        };
        assert_eq!(
            decode_frame::<FinalizeTreeRequestV25>(&encode_frame(&f_req).unwrap()).unwrap(),
            f_req
        );
        let f_resp = FinalizeTreeResponseV25::ChunkCommitted {
            next_chunk: 4096,
            next_subchunk: 0,
            finalized: true,
            xmss_pk: Some(pk.clone()),
            public_param: [0xab; 20],
            level10_root: Some((4_194_303, [0xcd; 20])),
            vrf_level10_root: Some((1_048_575, [0xee; 40])),
        };
        assert_eq!(
            decode_frame::<FinalizeTreeResponseV25>(&encode_frame(&f_resp).unwrap()).unwrap(),
            f_resp
        );
        let fb_req = FinalizeBatchRequestV25 {
            slot_id: ValidatorSlotId(0),
            chunk_index: 2,
            start_subchunk: 4094,
            count: 4,
        };
        assert_eq!(
            decode_frame::<FinalizeBatchRequestV25>(&encode_frame(&fb_req).unwrap()).unwrap(),
            fb_req
        );
        let fb_resp = FinalizeBatchResponseV25 {
            committed: 64,
            next_chunk: 10,
            next_subchunk: 128,
            finalized: false,
            xmss_pk: None,
            public_param: [0xab; 20],
            level10_roots: vec![(10_240, [0xde; 20])],
            vrf_level10_roots: vec![(2_560, [0xef; 40])],
            error: Some(TaError::CursorMismatch),
        };
        assert_eq!(
            decode_frame::<FinalizeBatchResponseV25>(&encode_frame(&fb_resp).unwrap()).unwrap(),
            fb_resp
        );
        let c_status = CeremonyStatusV25 {
            slot_id: ValidatorSlotId(4),
            next_chunk: 4096,
            subchunk_count: 0,
            chunk_count: 4096,
            finalized: true,
            final_root: Some([0xef; 20]),
            xmss_pk: Some(pk.clone()),
            promoted: true,
        };
        assert_eq!(
            decode_frame::<CeremonyStatusV25>(&encode_frame(&c_status).unwrap()).unwrap(),
            c_status
        );
        let pubkeys = GetPubkeysResponseV25 {
            validators: vec![ValidatorPubkeyInfoV25 {
                slot_id: ValidatorSlotId(3),
                bls_pk: Some([0x22; 48]),
                xmss_pk: Some(pk),
                vrf_root: Some([0x44; 40]),
                xmss_root_finalized: true,
            }],
        };
        assert_eq!(
            decode_frame::<GetPubkeysResponseV25>(&encode_frame(&pubkeys).unwrap()).unwrap(),
            pubkeys
        );
    }
}
