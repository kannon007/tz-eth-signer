use alloc::boxed::Box;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use ed25519_dalek::{Signer as _, SigningKey};
use tz_signer_wire::*;

use crate::crypto::*;
use crate::engine::SignerEngine;
use crate::policy::compute_admin_action_digest;
use crate::slashing::*;
use crate::ssz_root::*;
use crate::storage::test_harness::{DeterministicTestRng, MemoryStorage};
use crate::storage::StorageSlot;

fn hex_decode(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    assert_eq!(s.len() % 2, 0);
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16).unwrap() as u8;
        let lo = (bytes[i + 1] as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn hex_fixed<const N: usize>(s: &str) -> [u8; N] {
    let v = hex_decode(s);
    assert_eq!(v.len(), N, "hex len mismatch for {s}");
    let mut arr = [0u8; N];
    arr.copy_from_slice(&v);
    arr
}

fn sign_admin_cmd(
    admin_sk: &SigningKey,
    gvr: &Root,
    nonce: u64,
    action: AdminAction,
) -> AdminCommandEnvelope {
    sign_admin_cmd_multi(&[(0, admin_sk)], gvr, nonce, action)
}

fn sign_admin_cmd_multi(
    signers: &[(u8, &SigningKey)],
    gvr: &Root,
    nonce: u64,
    action: AdminAction,
) -> AdminCommandEnvelope {
    let digest = compute_admin_action_digest(gvr, nonce, &action);
    let signatures = signers
        .iter()
        .map(|(idx, sk)| AdminSignature {
            signer_index: *idx,
            signature: sk.sign(&digest).to_bytes(),
        })
        .collect();
    AdminCommandEnvelope {
        nonce,
        action,
        signatures,
    }
}

#[test]
fn ssz_signing_roots_match_remote_signing_api_v1_4_0_vectors() {
    let gvr = hex_fixed::<32>("0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673");
    let fork_info = ForkInfo {
        fork: Fork {
            previous_version: [0, 0, 0, 1],
            current_version: [0, 0, 0, 1],
            epoch: 1,
        },
        genesis_validators_root: gvr,
    };
    let ctx = SigningContext {
        preset: NetworkPreset::Mainnet,
        genesis_fork_version: [0, 0, 0, 1],
        capella_fork_version: None,
    };

    // 1. AGGREGATION_SLOT
    let sr = compute_payload_signing_root(
        &SigningPayload::AggregationSlot {
            fork_info,
            slot: 119,
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(
        sr,
        hex_fixed::<32>("0x1fb90dd6e8b2670e6949347bc4eaacd37f9b6cc6e42c559973e362c800e853b9")
    );

    // 2. ATTESTATION
    let sr = compute_payload_signing_root(
        &SigningPayload::Attestation {
            fork_info,
            attestation: AttestationData {
                slot: 32,
                index: 0,
                beacon_block_root: hex_fixed::<32>(
                    "0xb2eedb01adbd02c828d5eec09b4c70cbba12ffffba525ebf48aca33028e8ad89",
                ),
                source: Checkpoint {
                    epoch: 0,
                    root: ZERO_ROOT,
                },
                target: Checkpoint {
                    epoch: 0,
                    root: hex_fixed::<32>(
                        "0xb2eedb01adbd02c828d5eec09b4c70cbba12ffffba525ebf48aca33028e8ad89",
                    ),
                },
            },
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(
        sr,
        hex_fixed::<32>("0x548c9a015f4c96cb8b1ddbbdfca85846f85bf9f344a434c140f378cdfb5341f0")
    );

    // 2b. BLOCK_V2 (BELLATRIX and GLOAS)
    let sr_bellatrix = compute_payload_signing_root(
        &SigningPayload::BlockV2 {
            fork_info,
            version: ForkName::Bellatrix,
            block: BlockV2Data::Header(BeaconBlockHeader {
                slot: 0,
                proposer_index: 4666673844721362956,
                parent_root: hex_fixed::<32>(
                    "0x367cbd40ac7318427aadb97345a91fa2e965daf3158d7f1846f1306305f41bef",
                ),
                state_root: hex_fixed::<32>(
                    "0xfd18cf40cc907a739be483f1ca0ee23ad65cdd3df23205eabc6d660a75d1f54e",
                ),
                body_root: hex_fixed::<32>(
                    "0xe74b0fc13f19ae2077403afa03fdc155484f22d05d93eb084473951bb3a8d1ae",
                ),
            }),
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(
        sr_bellatrix,
        hex_fixed::<32>("0x26d0ee0b6c2261cd6010112a024de4f3d2e1e9844d11d60b057fac344c745464")
    );

    let sr_gloas_blk = compute_payload_signing_root(
        &SigningPayload::BlockV2 {
            fork_info,
            version: ForkName::Gloas,
            block: BlockV2Data::Header(BeaconBlockHeader {
                slot: 0,
                proposer_index: 4666673844721362956,
                parent_root: hex_fixed::<32>(
                    "0x367cbd40ac7318427aadb97345a91fa2e965daf3158d7f1846f1306305f41bef",
                ),
                state_root: hex_fixed::<32>(
                    "0xfd18cf40cc907a739be483f1ca0ee23ad65cdd3df23205eabc6d660a75d1f54e",
                ),
                body_root: hex_fixed::<32>(
                    "0xa759d8029a69d4fdd8b3996086e9722983977e4efc1f12f4098ea3d93e868a6b",
                ),
            }),
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(
        sr_gloas_blk,
        hex_fixed::<32>("0xaa2e0c465c1a45d7b6637fcce4ad6ceb71fc12064b548078d619a411f0de8adc")
    );

    // 3. AGGREGATE_AND_PROOF_V2 (DENEB, ELECTRA/FULU, GLOAS)
    let att_data = AttestationData {
        slot: 0,
        index: 0,
        beacon_block_root: hex_fixed::<32>(
            "0x100814c335d0ced5014cfa9d2e375e6d9b4e197381f8ce8af0473200fdc917fd",
        ),
        source: Checkpoint {
            epoch: 0,
            root: ZERO_ROOT,
        },
        target: Checkpoint {
            epoch: 0,
            root: hex_fixed::<32>(
                "0x100814c335d0ced5014cfa9d2e375e6d9b4e197381f8ce8af0473200fdc917fd",
            ),
        },
    };
    let sig = hex_fixed::<96>(
        "0xa627242e4a5853708f4ebf923960fb8192f93f2233cd347e05239d86dd9fb66b721ceec1baeae6647f498c9126074f1101a87854d674b6eebc220fd8c3d8405bdfd8e286b707975d9e00a56ec6cbbf762f23607d490f0bbb16c3e0e483d51875",
    );
    let sel_proof = hex_fixed::<96>(
        "0xa63f73a03f1f42b1fd0a988b614d511eb346d0a91c809694ef76df5ae021f0f144d64e612d735bc8820950cf6f7f84cd0ae194bfe3d4242fe79688f83462e3f69d9d33de71aab0721b7dab9d6960875e5fdfd26b171a75fb51af822043820c47",
    );
    let sr_deneb = compute_payload_signing_root(
        &SigningPayload::AggregateAndProofV2 {
            fork_info,
            version: ForkName::Deneb,
            aggregate_and_proof: Box::new(AggregateAndProofV2Data::Phase0(
                AggregateAndProofPhase0 {
                    aggregator_index: 1,
                    aggregate: AttestationPhase0 {
                        aggregation_bits: hex_decode("0x00000101"),
                        data: att_data,
                        signature: sig,
                    },
                    selection_proof: sel_proof,
                },
            )),
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(
        sr_deneb,
        hex_fixed::<32>("0x8d777156899cb02e0e66217afd832886239752a59a393218f6c603bcf615b4f8")
    );

    let aap_electra = AggregateAndProofElectra {
        aggregator_index: 1,
        aggregate: AttestationElectra {
            aggregation_bits: hex_decode("0x0000000000000000000000000000000000000000000101"),
            data: att_data,
            signature: sig,
            committee_bits: hex_decode("0x0000000000000001"),
        },
        selection_proof: sel_proof,
    };
    let sr_electra = compute_payload_signing_root(
        &SigningPayload::AggregateAndProofV2 {
            fork_info,
            version: ForkName::Electra,
            aggregate_and_proof: Box::new(AggregateAndProofV2Data::Electra(aap_electra.clone())),
        },
        &ctx,
    )
    .unwrap();
    // Matches remote-signing-api PR #35 corrected Electra/Fulu signingRoot.
    assert_eq!(
        sr_electra,
        hex_fixed::<32>("0x1180bcb41bda522b3420274c6e4931c37ecf4eef99a57e4d04fc81e82b2ced40")
    );

    let sr_gloas = compute_payload_signing_root(
        &SigningPayload::AggregateAndProofV2 {
            fork_info,
            version: ForkName::Gloas,
            aggregate_and_proof: Box::new(AggregateAndProofV2Data::Electra(aap_electra)),
        },
        &ctx,
    )
    .unwrap();
    // Matches remote-signing-api v1.4.0 Gloas ProgressiveContainer signingRoot.
    assert_eq!(
        sr_gloas,
        hex_fixed::<32>("0xcbc14a290b4a07a5c9302b2d7467fe7694a5dc2c93167f6a1e5662dd06b8501a")
    );

    // 4. RANDAO_REVEAL
    let sr = compute_payload_signing_root(
        &SigningPayload::RandaoReveal {
            fork_info,
            epoch: 3,
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(
        sr,
        hex_fixed::<32>("0x3d047c51a8b03630781dc4c5519c17f7de87174246ff2deed0f195c6c775f91e")
    );

    // 5. VOLUNTARY_EXIT (standard & EIP-7044 Capella override)
    let ve_payload = SigningPayload::VoluntaryExit {
        fork_info,
        voluntary_exit: VoluntaryExit {
            epoch: 119,
            validator_index: 0,
        },
    };
    let sr = compute_payload_signing_root(&ve_payload, &ctx).unwrap();
    assert_eq!(
        sr,
        hex_fixed::<32>("0x38e9f1cfe7926ce5366b633b7fc7113129025737394002d2637faaeefc56913d")
    );
    // EIP-7044 Capella fork pinning overrides higher fork_info versions cleanly.
    let deneb_fi = ForkInfo {
        fork: Fork {
            previous_version: [0x03, 0, 0, 0],
            current_version: [0x04, 0, 0, 0],
            epoch: 100,
        },
        genesis_validators_root: gvr,
    };
    let capella_ctx = SigningContext {
        preset: NetworkPreset::Mainnet,
        genesis_fork_version: [0, 0, 0, 0],
        capella_fork_version: Some([0x03, 0, 0, 0]),
    };
    let sr_7044 = compute_payload_signing_root(
        &SigningPayload::VoluntaryExit {
            fork_info: deneb_fi,
            voluntary_exit: VoluntaryExit {
                epoch: 200,
                validator_index: 7,
            },
        },
        &capella_ctx,
    )
    .unwrap();
    let expected_7044_domain = compute_domain(DOMAIN_VOLUNTARY_EXIT, [0x03, 0, 0, 0], gvr);
    let expected_7044 = compute_signing_root(
        hash_tree_root_voluntary_exit(&VoluntaryExit {
            epoch: 200,
            validator_index: 7,
        })
        .unwrap(),
        expected_7044_domain,
    );
    assert_eq!(sr_7044, expected_7044);

    // 6. SYNC_COMMITTEE_MESSAGE
    let sr = compute_payload_signing_root(
        &SigningPayload::SyncCommitteeMessage {
            fork_info,
            sync_committee_message: SyncCommitteeMessageData {
                beacon_block_root: hex_fixed::<32>(
                    "0x235bc3400c2839fd856a524871200bd5e362db615fc4565e1870ed9a2a936464",
                ),
                slot: 0,
            },
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(
        sr,
        hex_fixed::<32>("0xa6f60df2817ea5b52eed1fefebbad746ef64c6249fc05c90c9e0f520cc75bb95")
    );

    // 7. SYNC_COMMITTEE_SELECTION_PROOF
    let sr = compute_payload_signing_root(
        &SigningPayload::SyncCommitteeSelectionProof {
            fork_info,
            sync_aggregator_selection_data: SyncAggregatorSelectionData {
                slot: 0,
                subcommittee_index: 0,
            },
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(
        sr,
        hex_fixed::<32>("0x50d85c783ab27c1eb3f3efa914b91cb93ffd677137b15c27ba5bb548306e6963")
    );

    // 8. SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF
    // Note: upstream `remote-signing-api v1.4.0` `sign.yaml` uses 1-byte `aggregation_bits` (`0x24`, Minimal preset).
    // Under RT4-05, a Mainnet context MUST reject the 1-byte bitvector while Minimal computes the exact spec root.
    let scc_payload = SigningPayload::SyncCommitteeContributionAndProof {
        fork_info,
        contribution_and_proof: Box::new(ContributionAndProof {
            aggregator_index: 11,
            contribution: SyncCommitteeContribution {
                slot: 0,
                beacon_block_root: hex_fixed::<32>(
                    "0x235bc3400c2839fd856a524871200bd5e362db615fc4565e1870ed9a2a936464",
                ),
                subcommittee_index: 1,
                aggregation_bits: hex_decode("0x24"),
                signature: hex_fixed::<96>(
                    "0x9005ed0936f527d416609285b355fe6b9610d730c18b9d2f4942ba7d0eb95ba304ff46b6a2fb86f0c756bf09274db8e11399b7642f9fc5ae50b5bd9c1d87654277a19bfc3df78d36da16f44a48630d9550774a4ca9f3a5b55bbf33345ad2ec71",
                ),
            },
            selection_proof: hex_fixed::<96>(
                "0x8f5c34de9e22ceaa7e8d165fc0553b32f02188539e89e2cc91e2eb9077645986550d872ee3403204ae5d554eae3cac12124e18d2324bccc814775316aaef352abc0450812b3ca9fde96ecafa911b3b8bfddca8db4027f08e29c22a9c370ad933",
            ),
        }),
    };
    assert_eq!(
        compute_payload_signing_root(&scc_payload, &ctx),
        Err(SszError::InvalidBitvector)
    );
    let minimal_ctx = SigningContext {
        preset: NetworkPreset::Minimal,
        ..ctx
    };
    let sr = compute_payload_signing_root(&scc_payload, &minimal_ctx).unwrap();
    assert_eq!(
        sr,
        hex_fixed::<32>("0xae94702468b584a3b1c422bc1b39cc523d9175ba3b9ac1cccb699c00507cc1a5")
    );

    // 9. VALIDATOR_REGISTRATION (zero GVR domain)
    let sr = compute_payload_signing_root(
        &SigningPayload::ValidatorRegistration {
            validator_registration: ValidatorRegistration {
                fee_recipient: hex_fixed::<20>("0x6fdfab408c56b6105a76eff5c0435d09fc6ed7a9"),
                gas_limit: 4658411424342975020,
                timestamp: 4663368873993027404,
                pubkey: hex_fixed::<48>(
                    "0x8f82597c919c056571a05dfe83e6a7d32acf9ad8931be04d11384e95468cd68b40129864ae12745f774654bbac09b057",
                ),
            },
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(
        sr,
        hex_fixed::<32>("0xe4d2b3dd1e23807b90af0b1768cc7de12d4353320adb486f1bdaeed6b67009ea")
    );

    // 10. DEPOSIT (zero GVR domain)
    let sr = compute_payload_signing_root(
        &SigningPayload::Deposit {
            deposit: DepositSigningData {
                pubkey: hex_fixed::<48>(
                    "0x8f82597c919c056571a05dfe83e6a7d32acf9ad8931be04d11384e95468cd68b40129864ae12745f774654bbac09b057",
                ),
                withdrawal_credentials: hex_fixed::<32>(
                    "0x39722cbbf8b91a4b9045c5e6175f1001eac32f7fcd5eccda5c6e62fc4e638508",
                ),
                amount: 32,
                genesis_fork_version: [0, 0, 0, 1],
            },
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(
        sr,
        hex_fixed::<32>("0x3a49cdd70862ee95fed10e7494a8caa16af1be2f53612fc74dad27260bb2d711")
    );
}

#[test]
fn ssz_rejects_malformed_bitlists_bitvectors_and_bounds() {
    assert_eq!(
        hash_tree_root_bitlist(&[], 2048),
        Err(SszError::InvalidBitlist)
    );
    assert_eq!(
        hash_tree_root_bitlist(&[0x01, 0x00], 2048),
        Err(SszError::InvalidBitlist)
    );
    // 2049 bits exceeds MAX_VALIDATORS_PER_COMMITTEE (2048)
    let mut too_big = vec![0u8; 257];
    too_big[256] = 0x02; // bit 2049 sentinel
    assert_eq!(
        hash_tree_root_bitlist(&too_big, 2048),
        Err(SszError::LimitExceeded)
    );
    // Unused trailing bits in Bitvector[4] must be 0
    assert_eq!(
        hash_tree_root_bitvector(&[0x10], 4),
        Err(SszError::InvalidBitvector)
    );
    assert!(hash_tree_root_bitvector(&[0x0F], 4).is_ok());
    // Empty BuilderRequestAuth.data rejected
    assert_eq!(
        hash_tree_root_builder_request_auth_gloas(&BuilderRequestAuthGloas {
            data: Vec::new(),
            slot: 1,
        }),
        Err(SszError::EmptyField)
    );
}

#[test]
fn bls_crypto_keygen_sign_verify_and_redaction() {
    assert_eq!(
        BlsSecretKey::from_bytes(&[0u8; 32]).unwrap_err(),
        CryptoError::InvalidSecretKey
    );
    assert_eq!(
        BlsSecretKey::from_bytes(&[0xFF; 32]).unwrap_err(),
        CryptoError::InvalidSecretKey
    );
    assert_eq!(
        BlsSecretKey::key_gen(&[1u8; 31]).unwrap_err(),
        CryptoError::InsufficientEntropy
    );

    let sk = BlsSecretKey::key_gen(&[0x42; 32]).unwrap();
    let dbg = format!("{:?}", sk);
    assert!(dbg.contains("REDACTED"));

    let pk = sk.public_key().unwrap();
    let msg = [0xAB; 32];
    let sig = sk.sign(&msg).unwrap();
    assert!(verify_signing_root(&pk, &msg, &sig));
    assert!(!verify_signing_root(&pk, &[0xAC; 32], &sig));
    assert!(eth_fast_aggregate_verify(&[], &msg, &G2_POINT_AT_INFINITY));
    assert!(eth_fast_aggregate_verify(&[pk], &msg, &sig));
    assert!(aggregate_verify(&[pk], &[&msg], &sig));
}

#[test]
fn slashing_db_records_batch_atomicity_and_tombstones() {
    let gvr = [0x77; 32];
    let pk1 = [0x01; 48];
    let pk2 = [0x02; 48];
    let mut db = SlashingDb::new(gvr);

    // Genesis (0, 0) allowed once, then refused
    assert!(db.check_and_record_attestation(pk1, 0, 0).is_ok());
    assert_eq!(
        db.check_and_record_attestation(pk1, 0, 0),
        Err(SlashingError::TargetEpochNotGreaterThanHighest)
    );
    // source == target > 0 rejected
    assert_eq!(
        db.check_and_record_attestation(pk2, 5, 5),
        Err(SlashingError::InvalidSourceTargetOrder)
    );
    // u64::MAX safety
    assert!(db.check_and_record_block(pk2, u64::MAX).is_ok());
    assert_eq!(
        db.check_and_record_block(pk2, u64::MAX),
        Err(SlashingError::BlockSlotNotGreaterThanHighest)
    );

    // Intra-batch conflict detection + partial-batch validity
    let duties = vec![
        Some(SlashableDuty::Attestation {
            pubkey: pk1,
            source_epoch: 1,
            target_epoch: 2,
        }),
        // Intra-batch double vote on same pk1!
        Some(SlashableDuty::Attestation {
            pubkey: pk1,
            source_epoch: 1,
            target_epoch: 2,
        }),
        // Intra-batch surround vote on pk1 (0 < 1, 3 > 2)!
        Some(SlashableDuty::Attestation {
            pubkey: pk1,
            source_epoch: 0,
            target_epoch: 3,
        }),
        // Valid duty for pk2 in the same batch!
        Some(SlashableDuty::Attestation {
            pubkey: pk2,
            source_epoch: 10,
            target_epoch: 11,
        }),
    ];
    let (outcomes, staged) = db.check_and_stage_batch(&duties);
    assert!(outcomes[0].is_ok());
    assert_eq!(
        outcomes[1],
        Err(SlashingError::TargetEpochNotGreaterThanHighest)
    );
    assert_eq!(outcomes[2], Err(SlashingError::SourceEpochLessThanHighest));
    assert!(outcomes[3].is_ok());

    // DB encoding with staged overlay round-trips cleanly
    let blob = db.encode_with_staged(Some(&staged));
    let decoded = SlashingDb::decode(&blob).unwrap();
    assert_eq!(decoded.get(&pk1).unwrap().highest_target_epoch, Some(2));
    assert_eq!(decoded.get(&pk2).unwrap().highest_target_epoch, Some(11));

    db.apply_staged(staged).unwrap();

    // Tombstone invariance: mark tombstone, re-activate, import lower interchange -> NEVER lowers!
    db.mark_tombstone(pk1).unwrap();
    assert_eq!(db.tombstone_count(), 1);
    assert_eq!(db.get(&pk1).unwrap().highest_target_epoch, Some(2));
    db.register_or_reactivate(pk1).unwrap();
    let lower_interchange = InterchangeData {
        format_version: 5,
        genesis_validators_root: gvr,
        data: vec![InterchangeValidatorData {
            pubkey: pk1,
            signed_blocks: vec![],
            signed_attestations: vec![InterchangeSignedAttestation {
                source_epoch: 0,
                target_epoch: 1,
                signing_root: None,
            }],
        }],
    };
    let import_res = db.import_interchange(&lower_interchange).unwrap();
    assert!(import_res.contains_slashable_data);
    assert_eq!(db.get(&pk1).unwrap().highest_target_epoch, Some(2));
}

#[test]
fn engine_end_to_end_admin_policy_tamper_tombstone_and_fail_closed_commit() {
    let gvr = hex_fixed::<32>("0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673");
    let admin_sk = SigningKey::from_bytes(&[0x33; 32]);
    let admin_pk = admin_sk.verifying_key().to_bytes();
    let allowed_fr = [0xAA; 20];
    let bad_fr = [0xBB; 20];

    let mut rng = DeterministicTestRng::new([0x99; 32]);
    let mut engine = SignerEngine::open(MemoryStorage::new()).unwrap();
    assert!(!engine.is_initialized());

    // 1. CMD_INIT succeeds once; second CMD_INIT rejected
    let init_req = InitRequest {
        genesis_validators_root: gvr,
        genesis_fork_version: [0, 0, 0, 1],
        admin_policy: AdminPolicy::single(admin_pk),
        initial_policy: PolicyConfig {
            preset: NetworkPreset::Mainnet,
            fee_recipient_allowlist: vec![allowed_fr],
            allow_any_fee_recipient: false,
            max_gas_limit: 36_000_000,
            allow_voluntary_exit: false,
            allow_deposit: false,
            capella_fork_version: Some([0x03, 0, 0, 0]),
        },
    };
    let init_resp = engine.handle_init(init_req.clone(), &mut rng).unwrap();
    assert_eq!(init_resp.admin_nonce, 0);
    assert_ne!(init_resp.import_pubkey, [0u8; 32]);
    assert_eq!(
        engine.handle_init(init_req, &mut rng),
        Err(TaErrorCode::AlreadyInitialized)
    );

    // 2. Unauthorized / bad-nonce CMD_ADMIN rejected
    let bad_nonce_env = sign_admin_cmd(&admin_sk, &gvr, 0, AdminAction::GenerateKey);
    assert_eq!(
        engine.handle_admin(bad_nonce_env, &mut rng),
        Err(TaErrorCode::InvalidAdminNonce)
    );
    let wrong_admin = SigningKey::from_bytes(&[0x44; 32]);
    let bad_sig_env = sign_admin_cmd(&wrong_admin, &gvr, 1, AdminAction::GenerateKey);
    assert_eq!(
        engine.handle_admin(bad_sig_env, &mut rng),
        Err(TaErrorCode::UnauthorizedAdmin)
    );

    // 3. Valid CMD_ADMIN(nonce=1): GenerateKey inside TA
    let gen_env = sign_admin_cmd(&admin_sk, &gvr, 1, AdminAction::GenerateKey);
    let pubkey = match engine.handle_admin(gen_env.clone(), &mut rng).unwrap() {
        AdminResponse::KeyGenerated { pubkey } => pubkey,
        other => panic!("unexpected response: {:?}", other),
    };
    // Replay of nonce=1 MUST be rejected
    assert_eq!(
        engine.handle_admin(gen_env, &mut rng),
        Err(TaErrorCode::InvalidAdminNonce)
    );
    assert_eq!(engine.handle_get_pubkeys().unwrap().pubkeys, vec![pubkey]);

    // 4. Signing batch: policy locks, GVR spoof, expected_signing_root tamper, and valid attestation
    let fi = ForkInfo {
        fork: Fork {
            previous_version: [0, 0, 0, 1],
            current_version: [0, 0, 0, 1],
            epoch: 1,
        },
        genesis_validators_root: gvr,
    };
    let bad_gvr_fi = ForkInfo {
        fork: fi.fork,
        genesis_validators_root: [0xFF; 32],
    };
    let att_payload = SigningPayload::Attestation {
        fork_info: fi,
        attestation: AttestationData {
            slot: 32,
            index: 0,
            beacon_block_root: [0x11; 32],
            source: Checkpoint {
                epoch: 1,
                root: [0x22; 32],
            },
            target: Checkpoint {
                epoch: 2,
                root: [0x33; 32],
            },
        },
    };
    let batch = SignBatchRequest {
        items: vec![
            // [0] Valid attestation
            SignRequestItem {
                pubkey,
                expected_signing_root: None,
                payload: att_payload.clone(),
            },
            // [1] Intra-batch conflicting attestation -> SlashingViolation
            SignRequestItem {
                pubkey,
                expected_signing_root: None,
                payload: att_payload.clone(),
            },
            // [2] Tampered expected_signing_root -> SigningRootMismatch
            SignRequestItem {
                pubkey,
                expected_signing_root: Some([0xDE; 32]),
                payload: SigningPayload::RandaoReveal {
                    fork_info: fi,
                    epoch: 5,
                },
            },
            // [3] Spoofed GVR -> GenesisValidatorsRootMismatch
            SignRequestItem {
                pubkey,
                expected_signing_root: None,
                payload: SigningPayload::RandaoReveal {
                    fork_info: bad_gvr_fi,
                    epoch: 5,
                },
            },
            // [4] Locked VOLUNTARY_EXIT -> PolicyViolation
            SignRequestItem {
                pubkey,
                expected_signing_root: None,
                payload: SigningPayload::VoluntaryExit {
                    fork_info: fi,
                    voluntary_exit: VoluntaryExit {
                        epoch: 10,
                        validator_index: 1,
                    },
                },
            },
            // [5] Disallowed fee_recipient on VALIDATOR_REGISTRATION -> PolicyViolation
            SignRequestItem {
                pubkey,
                expected_signing_root: None,
                payload: SigningPayload::ValidatorRegistration {
                    validator_registration: ValidatorRegistration {
                        fee_recipient: bad_fr,
                        gas_limit: 30_000_000,
                        timestamp: 100,
                        pubkey,
                    },
                },
            },
            // [6] Allowed fee_recipient & gas_limit on PROPOSER_PREFERENCES -> Signature
            SignRequestItem {
                pubkey,
                expected_signing_root: None,
                payload: SigningPayload::ProposerPreferences {
                    fork_info: fi,
                    version: ForkName::Gloas,
                    data: ProposerPreferencesGloas {
                        dependent_root: [0x44; 32],
                        proposal_slot: 64,
                        validator_index: 1,
                        fee_recipient: allowed_fr,
                        target_gas_limit: 36_000_000,
                    },
                },
            },
        ],
    };

    let resp = engine.handle_sign_batch(batch).unwrap();
    assert_eq!(resp.results.len(), 7);
    let sig0 = match resp.results[0] {
        SignItemResult::Signature(s) => s,
        other => panic!("expected sig0, got {:?}", other),
    };
    let expected_sr0 = compute_payload_signing_root(
        &att_payload,
        &SigningContext {
            preset: NetworkPreset::Mainnet,
            genesis_fork_version: [0, 0, 0, 1],
            capella_fork_version: Some([0x03, 0, 0, 0]),
        },
    )
    .unwrap();
    assert!(verify_signing_root(&pubkey, &expected_sr0, &sig0));
    assert_eq!(
        resp.results[1],
        SignItemResult::Error(SignErrorCode::SlashingTargetEpochTooLow)
    );
    assert_eq!(
        resp.results[2],
        SignItemResult::Error(SignErrorCode::SigningRootMismatch)
    );
    assert_eq!(
        resp.results[3],
        SignItemResult::Error(SignErrorCode::GenesisValidatorsRootMismatch)
    );
    assert_eq!(
        resp.results[4],
        SignItemResult::Error(SignErrorCode::PolicyVoluntaryExitDisabled)
    );
    assert_eq!(
        resp.results[5],
        SignItemResult::Error(SignErrorCode::PolicyFeeRecipientNotAllowed)
    );
    assert!(matches!(resp.results[6], SignItemResult::Signature(_)));

    // 5. Fail-closed write-ahead commit: if storage fails, ZERO signatures released and state unchanged!
    engine.storage_mut().fail_next_commit = true;
    let next_att = SignBatchRequest {
        items: vec![SignRequestItem {
            pubkey,
            expected_signing_root: None,
            payload: SigningPayload::Attestation {
                fork_info: fi,
                attestation: AttestationData {
                    slot: 64,
                    index: 0,
                    beacon_block_root: [0x55; 32],
                    source: Checkpoint {
                        epoch: 2,
                        root: [0x66; 32],
                    },
                    target: Checkpoint {
                        epoch: 3,
                        root: [0x77; 32],
                    },
                },
            },
        }],
    };
    assert_eq!(
        engine.handle_sign_batch(next_att.clone()),
        Err(TaErrorCode::StorageFailure)
    );
    // Retrying now that storage recovered MUST succeed (proves in-memory watermark wasn't advanced on failed commit!)
    let retry = engine.handle_sign_batch(next_att).unwrap();
    assert!(matches!(retry.results[0], SignItemResult::Signature(_)));

    // 6. Cold-restart persistence check: reload engine from storage and verify slashing persists
    let storage = engine.into_storage();
    let mut reloaded = SignerEngine::open(storage).unwrap();
    assert_eq!(reloaded.handle_get_pubkeys().unwrap().pubkeys, vec![pubkey]);
    let replay_att = reloaded
        .handle_sign_batch(SignBatchRequest {
            items: vec![SignRequestItem {
                pubkey,
                expected_signing_root: None,
                payload: att_payload,
            }],
        })
        .unwrap();
    assert_eq!(
        replay_att.results[0],
        SignItemResult::Error(SignErrorCode::SlashingSourceEpochTooLow)
    );

    // 7. Framed dispatch_command smoke check (`CMD_GET_STATUS`)
    let status_bytes = reloaded.dispatch_command(CMD_GET_STATUS, &[], &mut rng);
    let status = TaResult::<StatusResponse>::from_framed_bytes(&status_bytes).unwrap();
    match status {
        TaResult::Ok(s) => {
            assert!(s.initialized);
            assert_eq!(s.admin_nonce, 1);
            assert_eq!(s.active_key_count, 1);
        }
        other => panic!("unexpected status: {:?}", other),
    }
}

#[test]
fn audit_regression_a02_a03_a04_a05() {
    let gvr = [0x55; 32];

    // A-05: Weak / small-order torsion Ed25519 admin pubkey MUST be rejected at CMD_INIT
    let mut weak_engine = SignerEngine::open(MemoryStorage::new()).unwrap();
    let mut rng = DeterministicTestRng::new([0x11; 32]);
    let mut torsion_identity = [0u8; 32];
    torsion_identity[0] = 1; // canonical encoding of Ed25519 identity point (order 1, weak)
    let weak_init = InitRequest {
        genesis_validators_root: gvr,
        genesis_fork_version: [0, 0, 0, 1],
        admin_policy: AdminPolicy::single(torsion_identity),
        initial_policy: PolicyConfig::default(),
    };
    assert_eq!(
        weak_engine.handle_init(weak_init, &mut rng),
        Err(TaErrorCode::InvalidPolicy)
    );

    // A-03: Duplicate pubkey in persisted SlashingDb MUST be rejected on decode
    let rec = ValidatorSlashingRecord::empty([0xAA; 48]).encode_fixed();
    let mut dup_blob = Encoder::new();
    dup_blob.write_fixed(b"TZSL");
    dup_blob.write_u8(1);
    dup_blob.write_fixed(&gvr);
    dup_blob.write_u32(2);
    dup_blob.write_fixed(&rec);
    dup_blob.write_fixed(&rec);
    assert_eq!(
        SlashingDb::decode(&dup_blob.into_vec()),
        Err(SlashingError::CorruptedDatabase)
    );

    // A-03: MAX_SLASHING_RECORDS capacity enforced
    let mut cap_db = SlashingDb::new(gvr);
    for i in 0..MAX_SLASHING_RECORDS {
        let mut pk = [0u8; 48];
        pk[..8].copy_from_slice(&(i as u64).to_le_bytes());
        cap_db.register_or_reactivate(pk).unwrap();
    }
    let overflow_pk = [0xFF; 48];
    assert_eq!(
        cap_db.register_or_reactivate(overflow_pk),
        Err(SlashingError::CapacityExceeded)
    );

    // A-04: O(N log N) interchange import handles 4,096 entries quickly & detects subtle conflicts
    let mut perf_db = SlashingDb::new(gvr);
    let pk = [0x77; 48];
    let mut atts = Vec::with_capacity(4096);
    for i in 0..4096u64 {
        atts.push(InterchangeSignedAttestation {
            source_epoch: i,
            target_epoch: i + 1,
            signing_root: Some([0x11; 32]),
        });
    }
    let clean_res = perf_db
        .import_interchange(&InterchangeData {
            format_version: 5,
            genesis_validators_root: gvr,
            data: vec![InterchangeValidatorData {
                pubkey: pk,
                signed_blocks: Vec::new(),
                signed_attestations: atts,
            }],
        })
        .unwrap();
    assert!(!clean_res.contains_slashable_data);
    assert_eq!(perf_db.get(&pk).unwrap().highest_target_epoch, Some(4096));

    // A-04: Merged duplicate pubkey entries exceeding MAX_INTERCHANGE_ENTRIES_PER_VALIDATOR rejected
    let half = MAX_INTERCHANGE_ENTRIES_PER_VALIDATOR / 2 + 1;
    let oversized_interchange = InterchangeData {
        format_version: 5,
        genesis_validators_root: gvr,
        data: vec![
            InterchangeValidatorData {
                pubkey: [0x88; 48],
                signed_blocks: vec![
                    InterchangeSignedBlock {
                        slot: 1,
                        signing_root: Some([1; 32]),
                    };
                    half
                ],
                signed_attestations: Vec::new(),
            },
            InterchangeValidatorData {
                pubkey: [0x88; 48],
                signed_blocks: vec![
                    InterchangeSignedBlock {
                        slot: 2,
                        signing_root: Some([2; 32]),
                    };
                    half
                ],
                signed_attestations: Vec::new(),
            },
        ],
    };
    assert_eq!(
        perf_db.stage_import_interchange(&oversized_interchange),
        Err(SlashingError::InterchangeLimitExceeded)
    );
}

#[test]
fn red_team_rt01_encrypted_key_import_rt02_prehash_auth_and_rt03_split_rpmb_crash_recovery() {
    let gvr = [0xAA; 32];
    let admin_sk = SigningKey::from_bytes(&[0x51; 32]);
    let admin_pk = admin_sk.verifying_key().to_bytes();
    let mut rng = DeterministicTestRng::new([0x77; 32]);

    let mut engine = SignerEngine::open(MemoryStorage::new()).unwrap();
    let init_resp = engine
        .handle_init(
            InitRequest {
                genesis_validators_root: gvr,
                genesis_fork_version: [0, 0, 0, 1],
                admin_policy: AdminPolicy::single(admin_pk),
                initial_policy: PolicyConfig::default(),
            },
            &mut rng,
        )
        .unwrap();
    let ta_import_pk = init_resp.import_pubkey;
    assert_eq!(
        engine.handle_get_status().unwrap().import_pubkey,
        ta_import_pk
    );

    // RT-01: Encrypt a real BLS12-381 key to TA import_pubkey and import via CMD_ADMIN.
    let imported_bls = BlsSecretKey::key_gen(&[0xAB; 32]).unwrap();
    let imported_pk = imported_bls.public_key().unwrap();
    let raw_sk = imported_bls.to_secret_bytes();
    let (eph_pk, ciphertext) =
        encrypt_bls_key_for_import(&[0x22; 32], &ta_import_pk, &gvr, 1, &raw_sk).unwrap();
    let import_env = sign_admin_cmd(
        &admin_sk,
        &gvr,
        1,
        AdminAction::ImportEncryptedKey {
            ephemeral_pubkey: eph_pk,
            ciphertext,
        },
    );
    let framed_import = import_env.to_framed_bytes();
    // Plaintext BLS secret key bytes MUST NEVER appear in the wire payload!
    assert!(!framed_import.windows(32).any(|w| w == raw_sk.as_slice()));

    let resp_bytes = engine.dispatch_command(CMD_ADMIN, &framed_import, &mut rng);
    match TaResult::<AdminResponse>::from_framed_bytes(&resp_bytes).unwrap() {
        TaResult::Ok(AdminResponse::KeyImported { pubkey }) => assert_eq!(pubkey, imported_pk),
        other => panic!("expected KeyImported, got {:?}", other),
    }

    // RT-01 negative cases: tampered ciphertext, wrong nonce binding, low-order ephemeral pubkey.
    let mut bad_ct = ciphertext;
    bad_ct[0] ^= 0x01;
    let bad_ct_env = sign_admin_cmd(
        &admin_sk,
        &gvr,
        2,
        AdminAction::ImportEncryptedKey {
            ephemeral_pubkey: eph_pk,
            ciphertext: bad_ct,
        },
    );
    assert_eq!(
        engine.handle_admin(bad_ct_env, &mut rng),
        Err(TaErrorCode::InvalidKeyMaterial)
    );
    // Re-using nonce-1 ciphertext under nonce-2 fails AAD check!
    let wrong_aad_env = sign_admin_cmd(
        &admin_sk,
        &gvr,
        2,
        AdminAction::ImportEncryptedKey {
            ephemeral_pubkey: eph_pk,
            ciphertext,
        },
    );
    assert_eq!(
        engine.handle_admin(wrong_aad_env, &mut rng),
        Err(TaErrorCode::InvalidKeyMaterial)
    );
    // All-zero ephemeral pubkey fails contributory check!
    let zero_eph_env = sign_admin_cmd(
        &admin_sk,
        &gvr,
        2,
        AdminAction::ImportEncryptedKey {
            ephemeral_pubkey: [0u8; 32],
            ciphertext,
        },
    );
    assert_eq!(
        engine.handle_admin(zero_eph_env, &mut rng),
        Err(TaErrorCode::InvalidKeyMaterial)
    );

    // RT-02: Large (~1.8 MiB) forged CMD_ADMIN V3 with invalid action bytes MUST fail BEFORE decode
    // with UnauthorizedAdmin (not WireDecodeFailed and without OOM allocation).
    let mut forged = Vec::with_capacity(5 + 8 + 1 + 65 + 1_800_000);
    forged.extend_from_slice(&WIRE_MAGIC);
    forged.push(WIRE_VERSION);
    forged.extend_from_slice(&2u64.to_le_bytes()); // expected next nonce
    forged.push(1u8); // sig_count = 1
    forged.push(0u8); // signer_index = 0
    forged.extend_from_slice(&[0x99; 64]); // forged signature
    forged.resize(forged.len() + 1_800_000, 0xFF); // unparseable garbage action bytes
    let forged_resp = engine.dispatch_command(CMD_ADMIN, &forged, &mut rng);
    assert_eq!(
        TaResult::<AdminResponse>::from_framed_bytes(&forged_resp).unwrap(),
        TaResult::Err(TaErrorCode::UnauthorizedAdmin)
    );

    // RT-03: Verify hot-path CMD_SIGN_BATCH writes ONLY StorageSlot::SlashingWatermarks (0 vault/sdir writes!).
    let v_before = engine.storage().vault_commits;
    let d_before = engine.storage().sdir_commits;
    let w_before = engine.storage().swm_commits;
    let fi = ForkInfo {
        fork: Fork {
            previous_version: [0, 0, 0, 1],
            current_version: [0, 0, 0, 1],
            epoch: 1,
        },
        genesis_validators_root: gvr,
    };
    let sign_resp = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![SignRequestItem {
                pubkey: imported_pk,
                expected_signing_root: None,
                payload: SigningPayload::BlockV2 {
                    fork_info: fi,
                    version: ForkName::Gloas,
                    block: BlockV2Data::Header(BeaconBlockHeader {
                        slot: 100,
                        proposer_index: 1,
                        parent_root: [1; 32],
                        state_root: [2; 32],
                        body_root: [3; 32],
                    }),
                },
            }],
        })
        .unwrap();
    assert!(matches!(sign_resp.results[0], SignItemResult::Signature(_)));
    assert_eq!(engine.storage().vault_commits, v_before);
    assert_eq!(engine.storage().sdir_commits, d_before);
    assert_eq!(engine.storage().swm_commits, w_before + 1);

    // RT-03: Verify compact 25B/validator swm size @ 128 validators = 3,273 bytes (fits in 1x 4 KiB block).
    let mut db128 = SlashingDb::new(gvr);
    for i in 0..128u64 {
        let mut pk = [0u8; 48];
        pk[..8].copy_from_slice(&i.to_le_bytes());
        db128.register_or_reactivate(pk).unwrap();
    }
    let swm128 = db128.encode_watermarks_with_staged(None).unwrap();
    assert_eq!(swm128.len(), 41 + 128 * SLASHING_WATERMARK_SIZE + 32);
    assert_eq!(swm128.len(), 3273);

    // RT-03 Crash Recovery 1: Failure on Vault commit during GenerateKey (after sdir & swm wrote).
    engine.storage_mut().fail_next_slot = Some(StorageSlot::Vault);
    let gen_env = sign_admin_cmd(&admin_sk, &gvr, 2, AdminAction::GenerateKey);
    assert_eq!(
        engine.handle_admin(gen_env, &mut rng),
        Err(TaErrorCode::StorageFailure)
    );
    // Simulate cold reboot from crashed storage: open() MUST recover cleanly and preserve slot 100 watermark!
    let crashed_storage = engine.into_storage();
    let mut recovered = SignerEngine::open(crashed_storage).unwrap();
    assert_eq!(recovered.handle_get_status().unwrap().admin_nonce, 1);
    let conflict = recovered
        .handle_sign_batch(SignBatchRequest {
            items: vec![SignRequestItem {
                pubkey: imported_pk,
                expected_signing_root: None,
                payload: SigningPayload::BlockV2 {
                    fork_info: fi,
                    version: ForkName::Gloas,
                    block: BlockV2Data::Header(BeaconBlockHeader {
                        slot: 100,
                        proposer_index: 1,
                        parent_root: [9; 32],
                        state_root: [8; 32],
                        body_root: [7; 32],
                    }),
                },
            }],
        })
        .unwrap();
    assert_eq!(
        conflict.results[0],
        SignItemResult::Error(SignErrorCode::SlashingBlockSlotTooLow)
    );

    // RT-03 Crash Recovery 2: Missing Vault while non-empty watermarks exist in swm MUST fail closed!
    let mut wipe_attempt = recovered.into_storage();
    wipe_attempt.overwrite_slot_raw(StorageSlot::Vault, None);
    assert!(matches!(
        SignerEngine::open(wipe_attempt),
        Err(TaErrorCode::StorageFailure)
    ));
}

#[test]
fn red_team_rt2_01_partial_admin_commit_live_ta_sync_and_fail_closed() {
    let gvr = [0xCC; 32];
    let admin_sk = SigningKey::from_bytes(&[0x61; 32]);
    let admin_pk = admin_sk.verifying_key().to_bytes();
    let mut rng = DeterministicTestRng::new([0x88; 32]);

    let mut engine = SignerEngine::open(MemoryStorage::new()).unwrap();
    engine
        .handle_init(
            InitRequest {
                genesis_validators_root: gvr,
                genesis_fork_version: [0, 0, 0, 1],
                admin_policy: AdminPolicy::single(admin_pk),
                initial_policy: PolicyConfig::default(),
            },
            &mut rng,
        )
        .unwrap();

    // Generate validator key K (admin_nonce = 1).
    let pk = match engine
        .handle_admin(
            sign_admin_cmd(&admin_sk, &gvr, 1, AdminAction::GenerateKey),
            &mut rng,
        )
        .unwrap()
    {
        AdminResponse::KeyGenerated { pubkey } => pubkey,
        other => panic!("expected KeyGenerated, got {:?}", other),
    };

    let fi = ForkInfo {
        fork: Fork {
            previous_version: [0, 0, 0, 1],
            current_version: [0, 0, 0, 1],
            epoch: 1,
        },
        genesis_validators_root: gvr,
    };
    let make_att = |source_epoch: u64, target_epoch: u64| SignBatchRequest {
        items: vec![SignRequestItem {
            pubkey: pk,
            expected_signing_root: None,
            payload: SigningPayload::Attestation {
                fork_info: fi,
                attestation: AttestationData {
                    slot: target_epoch * 32,
                    index: 0,
                    beacon_block_root: [0x11; 32],
                    source: Checkpoint {
                        epoch: source_epoch,
                        root: [0x22; 32],
                    },
                    target: Checkpoint {
                        epoch: target_epoch,
                        root: [0x33; 32],
                    },
                },
            },
        }],
    };

    // Advance validator K to (source=99, target=100).
    let r0 = engine.handle_sign_batch(make_att(99, 100)).unwrap();
    assert!(matches!(r0.results[0], SignItemResult::Signature(_)));

    // RT2-01 Case 1: ImportSlashingInterchange raises K from 100 -> 500, commits swm, then Vault FAILS.
    // On the LIVE un-reopened TA, RAM state.slashing MUST already be at 500 and MUST reject 101
    // WITHOUT overwriting RPMB swm backward!
    let import_500 = AdminAction::ImportSlashingInterchange(InterchangeData {
        format_version: 5,
        genesis_validators_root: gvr,
        data: vec![InterchangeValidatorData {
            pubkey: pk,
            signed_blocks: Vec::new(),
            signed_attestations: vec![InterchangeSignedAttestation {
                source_epoch: 499,
                target_epoch: 500,
                signing_root: None,
            }],
        }],
    });
    engine.storage_mut().fail_next_slot = Some(StorageSlot::Vault);
    assert_eq!(
        engine.handle_admin(
            sign_admin_cmd(&admin_sk, &gvr, 2, import_500.clone()),
            &mut rng
        ),
        Err(TaErrorCode::StorageFailure)
    );
    assert_eq!(engine.handle_get_status().unwrap().admin_nonce, 1);

    let swm_commits_before = engine.storage().swm_commits;
    let slashable_101 = engine.handle_sign_batch(make_att(100, 101)).unwrap();
    assert_eq!(
        slashable_101.results[0],
        SignItemResult::Error(SignErrorCode::SlashingSourceEpochTooLow)
    );
    // ZERO backward swm writes allowed!
    assert_eq!(engine.storage().swm_commits, swm_commits_before);
    let durable_db = SlashingDb::decode_split(
        &engine
            .storage()
            .snapshot_slot(StorageSlot::SlashingDir)
            .unwrap(),
        &engine
            .storage()
            .snapshot_slot(StorageSlot::SlashingWatermarks)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(durable_db.get(&pk).unwrap().highest_target_epoch, Some(500));

    // Strictly advancing duty (500 -> 501) is allowed and advances swm cleanly.
    let ok_501 = engine.handle_sign_batch(make_att(500, 501)).unwrap();
    assert!(matches!(ok_501.results[0], SignItemResult::Signature(_)));

    // Retrying ImportSlashingInterchange with the same admin_nonce=2 succeeds idempotently
    // and keeps the higher 501 watermark intact.
    assert!(matches!(
        engine
            .handle_admin(sign_admin_cmd(&admin_sk, &gvr, 2, import_500), &mut rng)
            .unwrap(),
        AdminResponse::InterchangeImported { .. }
    ));
    assert_eq!(engine.handle_get_status().unwrap().admin_nonce, 2);

    // RT2-01 Case 2: GenerateKey commits sdir (new pubkey appended), then swm FAILS.
    // Live TA MUST reload (sdir, swm) cleanly so directory indices stay synced with RPMB sdir!
    engine.storage_mut().fail_next_slot = Some(StorageSlot::SlashingWatermarks);
    assert_eq!(
        engine.handle_admin(
            sign_admin_cmd(&admin_sk, &gvr, 3, AdminAction::GenerateKey),
            &mut rng
        ),
        Err(TaErrorCode::StorageFailure)
    );
    // Engine remains healthy and synced with extended sdir: signing next duty for K succeeds
    // and produces a valid split (sdir, swm) pair where swm.len() == sdir.len()!
    let ok_502 = engine.handle_sign_batch(make_att(501, 502)).unwrap();
    assert!(matches!(ok_502.results[0], SignItemResult::Signature(_)));
    let synced_db = SlashingDb::decode_split(
        &engine
            .storage()
            .snapshot_slot(StorageSlot::SlashingDir)
            .unwrap(),
        &engine
            .storage()
            .snapshot_slot(StorageSlot::SlashingWatermarks)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(synced_db.record_count(), 2);
    assert_eq!(synced_db.get(&pk).unwrap().highest_target_epoch, Some(502));

    // RT2-01 Case 3: DisableKey commits swm (tombstone = true), then Vault FAILS.
    // Live TA MUST immediately refuse signing for tombstoned K (even non-slashable RandaoReveal)
    // and omit K from CMD_GET_PUBKEYS!
    engine.storage_mut().fail_next_slot = Some(StorageSlot::Vault);
    assert_eq!(
        engine.handle_admin(
            sign_admin_cmd(&admin_sk, &gvr, 3, AdminAction::DisableKey { pubkey: pk }),
            &mut rng
        ),
        Err(TaErrorCode::StorageFailure)
    );
    assert!(engine.handle_get_pubkeys().unwrap().pubkeys.is_empty());
    assert_eq!(engine.handle_get_status().unwrap().active_key_count, 0);
    let randao_resp = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![SignRequestItem {
                pubkey: pk,
                expected_signing_root: None,
                payload: SigningPayload::RandaoReveal {
                    fork_info: fi,
                    epoch: 600,
                },
            }],
        })
        .unwrap();
    assert_eq!(
        randao_resp.results[0],
        SignItemResult::Error(SignErrorCode::UnknownPubkey)
    );
    // Retrying DisableKey with the same admin_nonce=3 succeeds and commits Vault.
    assert_eq!(
        engine
            .handle_admin(
                sign_admin_cmd(&admin_sk, &gvr, 3, AdminAction::DisableKey { pubkey: pk }),
                &mut rng
            )
            .unwrap(),
        AdminResponse::KeyDisabled { pubkey: pk }
    );

    // RT2-01 Case 4: If sdir commits, swm fails, AND reload fails (`fail_load = true`),
    // engine enters fail-closed Faulted state blocking ALL commands (including CMD_INIT!).
    engine.storage_mut().fail_next_slot = Some(StorageSlot::SlashingWatermarks);
    engine.storage_mut().fail_load = true;
    assert_eq!(
        engine.handle_admin(
            sign_admin_cmd(&admin_sk, &gvr, 4, AdminAction::GenerateKey),
            &mut rng
        ),
        Err(TaErrorCode::StorageFailure)
    );
    assert!(!engine.is_initialized());
    assert_eq!(engine.handle_get_status(), Err(TaErrorCode::StorageFailure));
    assert_eq!(
        engine.handle_get_pubkeys(),
        Err(TaErrorCode::StorageFailure)
    );
    assert_eq!(
        engine.handle_sign_batch(make_att(502, 503)),
        Err(TaErrorCode::StorageFailure)
    );
    // Crucial: Faulted state MUST NOT allow re-init to wipe RPMB!
    assert_eq!(
        engine.handle_init(
            InitRequest {
                genesis_validators_root: gvr,
                genesis_fork_version: [0, 0, 0, 1],
                admin_policy: AdminPolicy::single(admin_pk),
                initial_policy: PolicyConfig::default(),
            },
            &mut rng,
        ),
        Err(TaErrorCode::StorageFailure)
    );
}

#[test]
fn audit_360_lr03_lr09_rt4_02_05_06() {
    let gvr = [0xDD; 32];
    let gfv = [0x10, 0x00, 0x09, 0x10];
    let admin_sk_1 = SigningKey::from_bytes(&[0x71; 32]);
    let admin_pk_1 = admin_sk_1.verifying_key().to_bytes();
    let admin_sk_2 = SigningKey::from_bytes(&[0x72; 32]);
    let admin_pk_2 = admin_sk_2.verifying_key().to_bytes();
    let allowed_fr = [0xAA; 20];
    let mut rng = DeterministicTestRng::new([0x42; 32]);

    let mut engine = SignerEngine::open(MemoryStorage::new()).unwrap();
    let init_resp = engine
        .handle_init(
            InitRequest {
                genesis_validators_root: gvr,
                genesis_fork_version: gfv,
                admin_policy: AdminPolicy::single(admin_pk_1),
                initial_policy: PolicyConfig {
                    preset: NetworkPreset::Mainnet,
                    fee_recipient_allowlist: vec![allowed_fr],
                    allow_any_fee_recipient: false,
                    max_gas_limit: 60_000_000,
                    allow_voluntary_exit: false,
                    allow_deposit: false,
                    capella_fork_version: Some([0x40, 0x00, 0x09, 0x10]),
                },
            },
            &mut rng,
        )
        .unwrap();
    let old_import_pk = init_resp.import_pubkey;

    // Generate key K (nonce = 1).
    let pk = match engine
        .handle_admin(
            sign_admin_cmd(&admin_sk_1, &gvr, 1, AdminAction::GenerateKey),
            &mut rng,
        )
        .unwrap()
    {
        AdminResponse::KeyGenerated { pubkey } => pubkey,
        other => panic!("unexpected: {:?}", other),
    };

    // --- LR-03: DEPOSIT gated by allow_deposit + gfv + pubkey binding; VALIDATOR_REGISTRATION binds pubkey ---
    let deposit_valid = SigningPayload::Deposit {
        deposit: DepositSigningData {
            pubkey: pk,
            withdrawal_credentials: [0x01; 32],
            amount: 32_000_000_000,
            genesis_fork_version: gfv,
        },
    };
    let r_dep_locked = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![SignRequestItem {
                pubkey: pk,
                expected_signing_root: None,
                payload: deposit_valid.clone(),
            }],
        })
        .unwrap();
    assert_eq!(
        r_dep_locked.results[0],
        SignItemResult::Error(SignErrorCode::PolicyDepositDisabled)
    );

    // Mismatched ValidatorRegistration.pubkey MUST be rejected even with allowed fee_recipient!
    let r_vr_mismatch = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![SignRequestItem {
                pubkey: pk,
                expected_signing_root: None,
                payload: SigningPayload::ValidatorRegistration {
                    validator_registration: ValidatorRegistration {
                        fee_recipient: allowed_fr,
                        gas_limit: 30_000_000,
                        timestamp: 100,
                        pubkey: [0xEE; 48],
                    },
                },
            }],
        })
        .unwrap();
    assert_eq!(
        r_vr_mismatch.results[0],
        SignItemResult::Error(SignErrorCode::PolicyPayloadPubkeyMismatch)
    );

    // Enable allow_deposit = true (nonce = 2), then verify wrong gfv & wrong pubkey STILL fail while valid succeeds.
    engine
        .handle_admin(
            sign_admin_cmd(
                &admin_sk_1,
                &gvr,
                2,
                AdminAction::UpdatePolicy(PolicyConfig {
                    preset: NetworkPreset::Mainnet,
                    fee_recipient_allowlist: vec![allowed_fr],
                    allow_any_fee_recipient: false,
                    max_gas_limit: 60_000_000,
                    allow_voluntary_exit: false,
                    allow_deposit: true,
                    capella_fork_version: Some([0x40, 0x00, 0x09, 0x10]),
                }),
            ),
            &mut rng,
        )
        .unwrap();
    let r_dep_checks = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![
                // Wrong genesis_fork_version -> PolicyViolation
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: SigningPayload::Deposit {
                        deposit: DepositSigningData {
                            pubkey: pk,
                            withdrawal_credentials: [0x01; 32],
                            amount: 32_000_000_000,
                            genesis_fork_version: [0, 0, 0, 0],
                        },
                    },
                },
                // Wrong inner deposit.pubkey -> PolicyViolation
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: SigningPayload::Deposit {
                        deposit: DepositSigningData {
                            pubkey: [0xFF; 48],
                            withdrawal_credentials: [0x01; 32],
                            amount: 32_000_000_000,
                            genesis_fork_version: gfv,
                        },
                    },
                },
                // Matching gfv + matching pubkey + allow_deposit=true -> Signature
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: deposit_valid,
                },
            ],
        })
        .unwrap();
    assert_eq!(
        r_dep_checks.results[0],
        SignItemResult::Error(SignErrorCode::PolicyDepositForkVersionMismatch)
    );
    assert_eq!(
        r_dep_checks.results[1],
        SignItemResult::Error(SignErrorCode::PolicyPayloadPubkeyMismatch)
    );
    assert!(matches!(
        r_dep_checks.results[2],
        SignItemResult::Signature(_)
    ));

    // --- RT4-05: Strict preset enforcement on SyncAggregate & SyncCommitteeContribution ---
    let sa_minimal = SyncAggregate {
        sync_committee_bits: vec![0xFF; 4],
        sync_committee_signature: [0x11; 96],
    };
    assert_eq!(
        hash_tree_root_sync_aggregate(&sa_minimal, NetworkPreset::Mainnet),
        Err(SszError::InvalidBitvector)
    );
    assert!(hash_tree_root_sync_aggregate(&sa_minimal, NetworkPreset::Minimal).is_ok());

    let scc_minimal = SyncCommitteeContribution {
        slot: 10,
        beacon_block_root: [0x22; 32],
        subcommittee_index: 0,
        aggregation_bits: vec![0xFF; 1],
        signature: [0x33; 96],
    };
    assert_eq!(
        hash_tree_root_sync_committee_contribution(&scc_minimal, NetworkPreset::Mainnet),
        Err(SszError::InvalidBitvector)
    );
    assert!(
        hash_tree_root_sync_committee_contribution(&scc_minimal, NetworkPreset::Minimal).is_ok()
    );

    // --- LR-09: RotateAdminSet (rejects weak key, revokes old key) & RotateImportKey ---
    let mut weak_pk = [0u8; 32];
    weak_pk[0] = 1; // Ed25519 identity point (small-order weak key)
    assert_eq!(
        engine.handle_admin(
            sign_admin_cmd(
                &admin_sk_1,
                &gvr,
                3,
                AdminAction::RotateAdminSet(AdminPolicy::single(weak_pk)),
            ),
            &mut rng,
        ),
        Err(TaErrorCode::InvalidPolicy)
    );
    assert_eq!(engine.handle_get_status().unwrap().admin_nonce, 2);

    assert_eq!(
        engine
            .handle_admin(
                sign_admin_cmd(
                    &admin_sk_1,
                    &gvr,
                    3,
                    AdminAction::RotateAdminSet(AdminPolicy::single(admin_pk_2)),
                ),
                &mut rng,
            )
            .unwrap(),
        AdminResponse::AdminSetRotated(AdminPolicy::single(admin_pk_2))
    );
    // Old admin key is immediately revoked!
    assert_eq!(
        engine.handle_admin(
            sign_admin_cmd(&admin_sk_1, &gvr, 4, AdminAction::RotateImportKey),
            &mut rng,
        ),
        Err(TaErrorCode::UnauthorizedAdmin)
    );
    // New admin key rotates TA X25519 import key (nonce = 4).
    let new_import_pk = match engine
        .handle_admin(
            sign_admin_cmd(&admin_sk_2, &gvr, 4, AdminAction::RotateImportKey),
            &mut rng,
        )
        .unwrap()
    {
        AdminResponse::ImportKeyRotated { new_import_pubkey } => new_import_pubkey,
        other => panic!("unexpected: {:?}", other),
    };
    assert_ne!(new_import_pk, old_import_pk);
    assert_eq!(
        engine.handle_get_status().unwrap().import_pubkey,
        new_import_pk
    );
    // Ciphertext sealed to old import_pubkey MUST fail; sealed to new_import_pubkey MUST succeed!
    let imp_sk = BlsSecretKey::key_gen(&[0x5A; 32]).unwrap();
    let imp_pk = imp_sk.public_key().unwrap();
    let (eph_old, ct_old) = encrypt_bls_key_for_import(
        &[0x91; 32],
        &old_import_pk,
        &gvr,
        5,
        &imp_sk.to_secret_bytes(),
    )
    .unwrap();
    assert_eq!(
        engine.handle_admin(
            sign_admin_cmd(
                &admin_sk_2,
                &gvr,
                5,
                AdminAction::ImportEncryptedKey {
                    ephemeral_pubkey: eph_old,
                    ciphertext: ct_old,
                },
            ),
            &mut rng,
        ),
        Err(TaErrorCode::InvalidKeyMaterial)
    );
    let (eph_new, ct_new) = encrypt_bls_key_for_import(
        &[0x92; 32],
        &new_import_pk,
        &gvr,
        5,
        &imp_sk.to_secret_bytes(),
    )
    .unwrap();
    assert_eq!(
        engine
            .handle_admin(
                sign_admin_cmd(
                    &admin_sk_2,
                    &gvr,
                    5,
                    AdminAction::ImportEncryptedKey {
                        ephemeral_pubkey: eph_new,
                        ciphertext: ct_new,
                    },
                ),
                &mut rng,
            )
            .unwrap(),
        AdminResponse::KeyImported { pubkey: imp_pk }
    );

    // --- RT4-02: Pre-commit ShortBuffer checks perform ZERO storage mutations ---
    let fi = ForkInfo {
        fork: Fork {
            previous_version: gfv,
            current_version: gfv,
            epoch: 1,
        },
        genesis_validators_root: gvr,
    };
    let sign_req_framed = SignBatchRequest {
        items: vec![SignRequestItem {
            pubkey: pk,
            expected_signing_root: None,
            payload: SigningPayload::Attestation {
                fork_info: fi,
                attestation: AttestationData {
                    slot: 320,
                    index: 0,
                    beacon_block_root: [0x11; 32],
                    source: Checkpoint {
                        epoch: 9,
                        root: [0x22; 32],
                    },
                    target: Checkpoint {
                        epoch: 10,
                        root: [0x33; 32],
                    },
                },
            },
        }],
    }
    .to_framed_bytes();

    let commits_before = engine.storage().total_commits();
    assert_eq!(
        engine.dispatch_command_bounded(CMD_SIGN_BATCH, &sign_req_framed, 106, &mut rng),
        Err(107)
    );
    assert_eq!(engine.storage().total_commits(), commits_before);
    // Retrying with exact 107B succeeds cleanly (slot NOT burned)!
    let ok_sign = engine
        .dispatch_command_bounded(CMD_SIGN_BATCH, &sign_req_framed, 107, &mut rng)
        .unwrap();
    assert_eq!(ok_sign.len(), 107);
    assert!(matches!(
        TaResult::<SignBatchResponse>::from_framed_bytes(&ok_sign).unwrap(),
        TaResult::Ok(r) if matches!(r.results[0], SignItemResult::Signature(_))
    ));

    // ShortBuffer on CMD_ADMIN::GenerateKey -> 0 commits, admin_nonce unchanged.
    let gen_framed =
        sign_admin_cmd(&admin_sk_2, &gvr, 6, AdminAction::GenerateKey).to_framed_bytes();
    let commits_before = engine.storage().total_commits();
    assert_eq!(
        engine.dispatch_command_bounded(CMD_ADMIN, &gen_framed, 54, &mut rng),
        Err(55)
    );
    assert_eq!(engine.storage().total_commits(), commits_before);
    assert_eq!(engine.handle_get_status().unwrap().admin_nonce, 5);

    // ShortBuffer on CMD_ADMIN::ExportSlashingWatermarks -> exact pre-computed size, 0 commits!
    let exp_framed = sign_admin_cmd(&admin_sk_2, &gvr, 6, AdminAction::ExportSlashingWatermarks)
        .to_framed_bytes();
    let commits_before = engine.storage().total_commits();
    let needed = match engine.dispatch_command_bounded(CMD_ADMIN, &exp_framed, 100, &mut rng) {
        Err(n) => n,
        Ok(_) => panic!("expected ShortBuffer on ExportSlashingWatermarks"),
    };
    assert_eq!(engine.storage().total_commits(), commits_before);
    assert_eq!(engine.handle_get_status().unwrap().admin_nonce, 5);
    let ok_exp = engine
        .dispatch_command_bounded(CMD_ADMIN, &exp_framed, needed, &mut rng)
        .unwrap();
    assert_eq!(ok_exp.len(), needed);
    assert_eq!(engine.handle_get_status().unwrap().admin_nonce, 6);

    // --- RT4-06: Unretried partial DisableKey auto-prunes tombstoned key on next Vault commit ---
    engine.storage_mut().fail_next_slot = Some(StorageSlot::Vault);
    assert_eq!(
        engine.handle_admin(
            sign_admin_cmd(&admin_sk_2, &gvr, 7, AdminAction::DisableKey { pubkey: pk }),
            &mut rng,
        ),
        Err(TaErrorCode::StorageFailure)
    );
    // Instead of retrying DisableKey, operator runs UpdatePolicy at nonce 7:
    let vault_size_before = engine
        .storage()
        .snapshot_slot(StorageSlot::Vault)
        .unwrap()
        .len();
    engine
        .handle_admin(
            sign_admin_cmd(
                &admin_sk_2,
                &gvr,
                7,
                AdminAction::UpdatePolicy(PolicyConfig::default()),
            ),
            &mut rng,
        )
        .unwrap();
    // Tombstoned `pk` was automatically scrubbed from Vault (Vault shrank by >= 80B for the removed key)!
    let vault_size_after = engine
        .storage()
        .snapshot_slot(StorageSlot::Vault)
        .unwrap()
        .len();
    assert!(
        vault_size_after + 80 <= vault_size_before,
        "expected tombstoned key to be scrubbed from Vault: before={vault_size_before}, after={vault_size_after}"
    );
    // Retrying DisableKey for `pk` now returns KeyNotFound because it was already scrubbed!
    assert_eq!(
        engine.handle_admin(
            sign_admin_cmd(&admin_sk_2, &gvr, 8, AdminAction::DisableKey { pubkey: pk }),
            &mut rng,
        ),
        Err(TaErrorCode::KeyNotFound)
    );
    assert_eq!(engine.handle_get_pubkeys().unwrap().pubkeys, vec![imp_pk]);
}

#[test]
fn m_of_n_multisig_rotation_and_presigned_exit_e2e() {
    let gvr = [0x99; 32];
    let gfv = [0x10, 0x00, 0x09, 0x10];
    let capella_fv = [0x40, 0x00, 0x09, 0x10];
    let mut rng = DeterministicTestRng::new([0x55; 32]);

    let sks: Vec<SigningKey> = (1u8..=5)
        .map(|i| SigningKey::from_bytes(&[0xA0 + i; 32]))
        .collect();
    let pks: Vec<Bytes32> = sks.iter().map(|s| s.verifying_key().to_bytes()).collect();

    // Reject invalid AdminPolicy on CMD_INIT: threshold=0, threshold>len, len>7, duplicate pubkeys
    let mut bad_engine = SignerEngine::open(MemoryStorage::new()).unwrap();
    for bad_policy in [
        AdminPolicy {
            threshold: 0,
            signers: vec![pks[0]],
        },
        AdminPolicy {
            threshold: 3,
            signers: vec![pks[0], pks[1]],
        },
        AdminPolicy {
            threshold: 2,
            signers: vec![pks[0], pks[0]],
        },
        AdminPolicy {
            threshold: 1,
            signers: vec![pks[0]; 8],
        },
    ] {
        assert_eq!(
            bad_engine.handle_init(
                InitRequest {
                    genesis_validators_root: gvr,
                    genesis_fork_version: gfv,
                    admin_policy: bad_policy,
                    initial_policy: PolicyConfig::default(),
                },
                &mut rng,
            ),
            Err(TaErrorCode::InvalidPolicy)
        );
    }

    // Initialize 2-of-3 multisig with allow_voluntary_exit = false & Hoodi Capella pin!
    let mut engine = SignerEngine::open(MemoryStorage::new()).unwrap();
    let policy_2of3 = AdminPolicy {
        threshold: 2,
        signers: vec![pks[0], pks[1], pks[2]],
    };
    engine
        .handle_init(
            InitRequest {
                genesis_validators_root: gvr,
                genesis_fork_version: gfv,
                admin_policy: policy_2of3.clone(),
                initial_policy: PolicyConfig {
                    preset: NetworkPreset::Mainnet,
                    fee_recipient_allowlist: vec![[0xAA; 20]],
                    allow_any_fee_recipient: false,
                    max_gas_limit: 60_000_000,
                    allow_voluntary_exit: false,
                    allow_deposit: false,
                    capella_fork_version: Some(capella_fv),
                },
            },
            &mut rng,
        )
        .unwrap();
    let st = engine.handle_get_status().unwrap();
    assert_eq!(st.admin_threshold, 2);
    assert_eq!(st.admin_pubkeys, policy_2of3.signers);

    // 1-of-3 signature MUST be rejected (< threshold)
    assert_eq!(
        engine.handle_admin(
            sign_admin_cmd_multi(&[(0, &sks[0])], &gvr, 1, AdminAction::GenerateKey),
            &mut rng,
        ),
        Err(TaErrorCode::UnauthorizedAdmin)
    );
    // Duplicate signer_index (0, 0) MUST be rejected!
    assert_eq!(
        engine.handle_admin(
            sign_admin_cmd_multi(
                &[(0, &sks[0]), (0, &sks[0])],
                &gvr,
                1,
                AdminAction::GenerateKey
            ),
            &mut rng,
        ),
        Err(TaErrorCode::UnauthorizedAdmin)
    );
    // Out-of-bounds signer_index (3 >= len 3) MUST be rejected!
    assert_eq!(
        engine.handle_admin(
            sign_admin_cmd_multi(
                &[(0, &sks[0]), (3, &sks[3])],
                &gvr,
                1,
                AdminAction::GenerateKey
            ),
            &mut rng,
        ),
        Err(TaErrorCode::UnauthorizedAdmin)
    );
    // Wrong key for signer_index 1 (signing with sks[3] claiming index 1) MUST be rejected!
    assert_eq!(
        engine.handle_admin(
            sign_admin_cmd_multi(
                &[(0, &sks[0]), (1, &sks[3])],
                &gvr,
                1,
                AdminAction::GenerateKey
            ),
            &mut rng,
        ),
        Err(TaErrorCode::UnauthorizedAdmin)
    );

    // Valid 2-of-3 (signers 0 and 2) generates validator key K (nonce = 1)
    let pk = match engine
        .handle_admin(
            sign_admin_cmd_multi(
                &[(0, &sks[0]), (2, &sks[2])],
                &gvr,
                1,
                AdminAction::GenerateKey,
            ),
            &mut rng,
        )
        .unwrap()
    {
        AdminResponse::KeyGenerated { pubkey } => pubkey,
        other => panic!("unexpected: {:?}", other),
    };

    // Normal World HTTP VOLUNTARY_EXIT stays strictly locked (allow_voluntary_exit = false -> PolicyViolation)
    let exit_fi = ForkInfo {
        fork: Fork {
            previous_version: [0x60, 0x00, 0x09, 0x10],
            current_version: [0x70, 0x00, 0x09, 0x10],
            epoch: 2048,
        },
        genesis_validators_root: gvr,
    };
    let http_exit = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![SignRequestItem {
                pubkey: pk,
                expected_signing_root: None,
                payload: SigningPayload::VoluntaryExit {
                    fork_info: exit_fi,
                    voluntary_exit: VoluntaryExit {
                        epoch: 5000,
                        validator_index: 42,
                    },
                },
            }],
        })
        .unwrap();
    assert_eq!(
        http_exit.results[0],
        SignItemResult::Error(SignErrorCode::PolicyVoluntaryExitDisabled)
    );

    // AdminAction::SignPreSignedExit rejects wrong GVR and unknown pubkey
    assert_eq!(
        engine.handle_admin(
            sign_admin_cmd_multi(
                &[(1, &sks[1]), (2, &sks[2])],
                &gvr,
                2,
                AdminAction::SignPreSignedExit {
                    pubkey: pk,
                    epoch: 5000,
                    validator_index: 42,
                    fork_info: ForkInfo {
                        fork: exit_fi.fork,
                        genesis_validators_root: [0x11; 32],
                    },
                },
            ),
            &mut rng,
        ),
        Err(TaErrorCode::GenesisValidatorsRootMismatch)
    );
    assert_eq!(
        engine.handle_admin(
            sign_admin_cmd_multi(
                &[(1, &sks[1]), (2, &sks[2])],
                &gvr,
                2,
                AdminAction::SignPreSignedExit {
                    pubkey: [0xAB; 48],
                    epoch: 5000,
                    validator_index: 42,
                    fork_info: exit_fi,
                },
            ),
            &mut rng,
        ),
        Err(TaErrorCode::KeyNotFound)
    );

    // RT4-02: ShortBuffer on SignPreSignedExit performs ZERO Vault commits
    let pse_cmd = sign_admin_cmd_multi(
        &[(1, &sks[1]), (2, &sks[2])],
        &gvr,
        2,
        AdminAction::SignPreSignedExit {
            pubkey: pk,
            epoch: 5000,
            validator_index: 42,
            fork_info: exit_fi,
        },
    )
    .to_framed_bytes();
    let commits_before = engine.storage().total_commits();
    assert_eq!(
        engine.dispatch_command_bounded(
            CMD_ADMIN,
            &pse_cmd,
            MAX_PRESIGNED_EXIT_RESPONSE_FRAMED_LEN - 1,
            &mut rng,
        ),
        Err(MAX_PRESIGNED_EXIT_RESPONSE_FRAMED_LEN)
    );
    assert_eq!(engine.storage().total_commits(), commits_before);

    // Valid 2-of-3 SignPreSignedExit succeeds with EIP-7044 Capella fork pin while HTTP VOLUNTARY_EXIT stays locked!
    let pse_bytes = engine
        .dispatch_command_bounded(
            CMD_ADMIN,
            &pse_cmd,
            MAX_PRESIGNED_EXIT_RESPONSE_FRAMED_LEN,
            &mut rng,
        )
        .unwrap();
    assert_eq!(pse_bytes.len(), MAX_PRESIGNED_EXIT_RESPONSE_FRAMED_LEN);
    let (sr, sig) = match TaResult::<AdminResponse>::from_framed_bytes(&pse_bytes).unwrap() {
        TaResult::Ok(AdminResponse::PreSignedExit {
            pubkey,
            epoch,
            validator_index,
            signing_root,
            signature,
        }) => {
            assert_eq!(pubkey, pk);
            assert_eq!(epoch, 5000);
            assert_eq!(validator_index, 42);
            (signing_root, signature)
        }
        other => panic!("expected PreSignedExit, got {:?}", other),
    };
    let expected_sr = compute_payload_signing_root(
        &SigningPayload::VoluntaryExit {
            fork_info: exit_fi,
            voluntary_exit: VoluntaryExit {
                epoch: 5000,
                validator_index: 42,
            },
        },
        &SigningContext {
            preset: NetworkPreset::Mainnet,
            genesis_fork_version: gfv,
            capella_fork_version: Some(capella_fv),
        },
    )
    .unwrap();
    assert_eq!(sr, expected_sr);
    assert!(verify_signing_root(&pk, &sr, &sig));

    // Rotate 2-of-3 -> 3-of-5 (nonce = 3), then verify old 2-of-3 fails and new 3-of-5 succeeds across cold reboot!
    let policy_3of5 = AdminPolicy {
        threshold: 3,
        signers: pks.clone(),
    };
    assert_eq!(
        engine
            .handle_admin(
                sign_admin_cmd_multi(
                    &[(0, &sks[0]), (1, &sks[1])],
                    &gvr,
                    3,
                    AdminAction::RotateAdminSet(policy_3of5.clone()),
                ),
                &mut rng,
            )
            .unwrap(),
        AdminResponse::AdminSetRotated(policy_3of5.clone())
    );
    let mut rebooted = SignerEngine::open(engine.into_storage()).unwrap();
    let st2 = rebooted.handle_get_status().unwrap();
    assert_eq!(st2.admin_threshold, 3);
    assert_eq!(st2.admin_pubkeys, policy_3of5.signers);
    assert_eq!(
        rebooted.handle_admin(
            sign_admin_cmd_multi(
                &[(0, &sks[0]), (1, &sks[1])],
                &gvr,
                4,
                AdminAction::RotateImportKey
            ),
            &mut rng,
        ),
        Err(TaErrorCode::UnauthorizedAdmin)
    );
    assert!(matches!(
        rebooted
            .handle_admin(
                sign_admin_cmd_multi(
                    &[(0, &sks[0]), (2, &sks[2]), (4, &sks[4])],
                    &gvr,
                    4,
                    AdminAction::RotateImportKey,
                ),
                &mut rng,
            )
            .unwrap(),
        AdminResponse::ImportKeyRotated { .. }
    ));

    // LR-FW-02: SignPreSignedExit MUST fail closed with InvalidPolicy when capella_fork_version == None!
    let mut unpinned = SignerEngine::open(MemoryStorage::new()).unwrap();
    unpinned
        .handle_init(
            InitRequest {
                genesis_validators_root: gvr,
                genesis_fork_version: gfv,
                admin_policy: AdminPolicy::single(pks[0]),
                initial_policy: PolicyConfig {
                    capella_fork_version: None,
                    ..PolicyConfig::default()
                },
            },
            &mut rng,
        )
        .unwrap();
    let pk_unpinned = match unpinned
        .handle_admin(
            sign_admin_cmd(&sks[0], &gvr, 1, AdminAction::GenerateKey),
            &mut rng,
        )
        .unwrap()
    {
        AdminResponse::KeyGenerated { pubkey } => pubkey,
        other => panic!("unexpected: {:?}", other),
    };
    assert_eq!(
        unpinned.handle_admin(
            sign_admin_cmd(
                &sks[0],
                &gvr,
                2,
                AdminAction::SignPreSignedExit {
                    pubkey: pk_unpinned,
                    epoch: 5000,
                    validator_index: 42,
                    fork_info: exit_fi,
                },
            ),
            &mut rng,
        ),
        Err(TaErrorCode::InvalidPolicy)
    );
    assert_eq!(unpinned.handle_get_status().unwrap().admin_nonce, 1);
}

#[test]
fn code_review_cr1_04_05_09_regressions() {
    use crate::crypto::{CryptoError, X25519ImportSecretKey};
    use crate::policy::{PolicyError, PolicyState};
    use tz_signer_wire::{
        InterchangeData, InterchangeSignedAttestation, InterchangeValidatorData,
        MAX_FEE_RECIPIENT_ALLOWLIST,
    };

    // CR1-04: PolicyState::new & UpdatePolicy MUST reject > MAX_FEE_RECIPIENT_ALLOWLIST (64)
    // so an oversized PolicyConfig can never be committed to Vault and brick reboot decode.
    let gvr = [0x61; 32];
    let gfv = [0x10, 0x00, 0x09, 0x10];
    let admin_sk = ed25519_dalek::SigningKey::from_bytes(&[0x71; 32]);
    let admin_pk = admin_sk.verifying_key().to_bytes();
    let oversized_cfg = PolicyConfig {
        fee_recipient_allowlist: (0..=MAX_FEE_RECIPIENT_ALLOWLIST)
            .map(|i| [i as u8; 20])
            .collect(),
        ..PolicyConfig::default()
    };
    assert_eq!(
        PolicyState::new(
            gvr,
            gfv,
            AdminPolicy::single(admin_pk),
            oversized_cfg.clone()
        )
        .err(),
        Some(PolicyError::InvalidPolicyConfig)
    );

    let mut rng = DeterministicTestRng::new([0x33; 32]);
    let mut engine = SignerEngine::open(MemoryStorage::new()).unwrap();
    engine
        .handle_init(
            InitRequest {
                genesis_validators_root: gvr,
                genesis_fork_version: gfv,
                admin_policy: AdminPolicy::single(admin_pk),
                initial_policy: PolicyConfig::default(),
            },
            &mut rng,
        )
        .unwrap();
    assert_eq!(
        engine.handle_admin(
            sign_admin_cmd(&admin_sk, &gvr, 1, AdminAction::UpdatePolicy(oversized_cfg)),
            &mut rng,
        ),
        Err(TaErrorCode::InvalidPolicy)
    );
    assert_eq!(engine.handle_get_status().unwrap().admin_nonce, 0);

    // CR1-05: Constant-time all-zero rejection & zero-copy secret accessors.
    assert_eq!(
        X25519ImportSecretKey::from_bytes(&[0u8; 32]).err(),
        Some(CryptoError::InvalidKeyExchange)
    );
    let xk = X25519ImportSecretKey::from_bytes(&[0x22; 32]).unwrap();
    assert_eq!(xk.as_secret_bytes(), &*xk.to_secret_bytes());

    // CR1-09: Interchange same-target with identical signing_root but DIFFERENT source_epoch
    // MUST set contains_slashable_data = true.
    let mut db = SlashingDb::new(gvr);
    let pk = [0xAA; 48];
    let res = db
        .import_interchange(&InterchangeData {
            format_version: 5,
            genesis_validators_root: gvr,
            data: vec![InterchangeValidatorData {
                pubkey: pk,
                signed_blocks: vec![],
                signed_attestations: vec![
                    InterchangeSignedAttestation {
                        source_epoch: 5,
                        target_epoch: 10,
                        signing_root: Some([0x99; 32]),
                    },
                    InterchangeSignedAttestation {
                        source_epoch: 6,
                        target_epoch: 10,
                        signing_root: Some([0x99; 32]),
                    },
                ],
            }],
        })
        .unwrap();
    assert!(
        res.contains_slashable_data,
        "same target_epoch with mismatched source_epoch must be flagged slashable"
    );
}
