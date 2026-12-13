//! Suite 3: Adversarial Security & Invariant Verification Suite.
//!
//! Real end-to-end `SignerEngine<FileBackedStorage>` tests (zero mocks: real blst BLS12-381,
//! real ed25519-dalek strict signatures, real SSZ signing root, real EIP-3076 minimal DB,
//! real file-backed atomic persistence & I/O fault injection) proving:
//!  1. Host clock backwards / time-travel does not bypass slashing protection
//!  2. Tombstone invariance across key disable + re-import + stale/empty interchange + cold restart
//!  3. `genesis_validators_root` spoof rejection across signing & interchange import
//!  4. `expected_signing_root` tamper mismatch rejection + in-TA root derivation proof
//!  5. Unauthorized / bit-flipped / replayed / out-of-order `CMD_ADMIN` rejection
//!  6. Locked policy enforcement on VALIDATOR_REGISTRATION, PROPOSER_PREFERENCES,
//!     EXECUTION_PAYLOAD_BID, EXECUTION_PAYLOAD_ENVELOPE, and VOLUNTARY_EXIT (incl. EIP-7044)
//!  7. Intra-batch conflict detection in `CMD_SIGN_BATCH` (group commit) + fail-closed zero-signature
//!     release on storage `commit()` I/O error + corrupted persisted state blob rejection

use std::fs;

use tz_signer_core::{
    compute_admin_signing_digest, compute_domain, compute_payload_signing_root,
    compute_signing_root, encrypt_bls_key_for_import, verify_signing_root, BlsSecretKey,
    SignerEngine, SigningContext, StorageSlot, DOMAIN_VOLUNTARY_EXIT,
};
use tz_signer_tests::{
    build_encrypted_import_command, ed25519_keypair, sign_admin_command,
    sign_admin_command_multisig, DeterministicTestRng, FileBackedStorage,
};
use tz_signer_wire::*;

const GVR_LOCKED: Root = [0xAA; 32];
const GVR_SPOOF: Root = [0xBB; 32];
const GENESIS_FORK_VERSION: Version = [0x10, 0x00, 0x09, 0x10]; // Hoodi genesis fork version
const CAPELLA_FORK_VERSION: Version = [0x30, 0x00, 0x09, 0x10];
const ELECTRA_FORK_VERSION: Version = [0x60, 0x00, 0x09, 0x10];
const GLOAS_FORK_VERSION: Version = [0x80, 0x00, 0x09, 0x10];

const FEE_ALLOWED: Bytes20 = [0x11; 20];
const FEE_ATTACKER: Bytes20 = [0xDE; 20];

fn default_fork_info(gvr: Root) -> ForkInfo {
    ForkInfo {
        fork: Fork {
            previous_version: ELECTRA_FORK_VERSION,
            current_version: GLOAS_FORK_VERSION,
            epoch: 100,
        },
        genesis_validators_root: gvr,
    }
}

fn locked_policy() -> PolicyConfig {
    PolicyConfig {
        preset: NetworkPreset::Mainnet,
        fee_recipient_allowlist: vec![FEE_ALLOWED],
        allow_any_fee_recipient: false,
        max_gas_limit: 36_000_000,
        allow_voluntary_exit: false,
        allow_deposit: false,
        capella_fork_version: Some(CAPELLA_FORK_VERSION),
    }
}

fn make_attestation_payload(gvr: Root, slot: u64, src: u64, tgt: u64) -> SigningPayload {
    SigningPayload::Attestation {
        fork_info: default_fork_info(gvr),
        attestation: AttestationData {
            slot,
            index: 0,
            beacon_block_root: [0x22; 32],
            source: Checkpoint {
                epoch: src,
                root: [0x33; 32],
            },
            target: Checkpoint {
                epoch: tgt,
                root: [0x44; 32],
            },
        },
    }
}

fn make_block_v2_payload(gvr: Root, slot: u64) -> SigningPayload {
    SigningPayload::BlockV2 {
        fork_info: default_fork_info(gvr),
        version: ForkName::Gloas,
        block: BlockV2Data::Header(BeaconBlockHeader {
            slot,
            proposer_index: 42,
            parent_root: [0x51; 32],
            state_root: [0x52; 32],
            body_root: [0x53; 32],
        }),
    }
}

fn make_valid_secret_key(seed_byte: u8) -> Bytes32 {
    let mut ikm = [seed_byte; 64];
    ikm[0] ^= 0x5A;
    let sk = BlsSecretKey::key_gen(&ikm).expect("valid keygen");
    *sk.to_secret_bytes()
}

fn setup_engine(
    label: &str,
) -> (
    SignerEngine<FileBackedStorage>,
    ed25519_dalek::SigningKey,
    DeterministicTestRng,
    Bytes32,
) {
    let storage = FileBackedStorage::new_temp(label);
    let mut engine = SignerEngine::open(storage).expect("open empty storage");
    let (admin_sk, admin_pk) = ed25519_keypair([0x77; 32]);
    let mut rng = DeterministicTestRng::new([0x99; 32]);

    let init_resp = engine
        .handle_init(
            InitRequest {
                genesis_validators_root: GVR_LOCKED,
                genesis_fork_version: GENESIS_FORK_VERSION,
                admin_policy: AdminPolicy::single(admin_pk),
                initial_policy: locked_policy(),
            },
            &mut rng,
        )
        .expect("init succeeds");
    assert_eq!(init_resp.genesis_validators_root, GVR_LOCKED);
    assert_eq!(init_resp.admin_nonce, 0);
    assert_ne!(init_resp.import_pubkey, [0u8; 32]);

    (engine, admin_sk, rng, init_resp.import_pubkey)
}

#[test]
fn adversarial_host_clock_time_travel_cannot_bypass_slashing() {
    let (mut engine, admin_sk, mut rng, _import_pk) = setup_engine("clock_time_travel");

    // Generate key inside Secure World.
    let gen_env = sign_admin_command(&admin_sk, &GVR_LOCKED, 1, AdminAction::GenerateKey);
    let pk = match engine.handle_admin(gen_env, &mut rng).expect("keygen") {
        AdminResponse::KeyGenerated { pubkey } => pubkey,
        other => panic!("unexpected response: {other:?}"),
    };

    // 1. Genesis (0 -> 0) attestation and slot 0 block succeed once, then fail on repeat.
    let r0 = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_block_v2_payload(GVR_LOCKED, 0),
                },
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_LOCKED, 0, 0, 0),
                },
            ],
        })
        .expect("genesis duties succeed");
    assert!(matches!(r0.results[0], SignItemResult::Signature(_)));
    assert!(matches!(r0.results[1], SignItemResult::Signature(_)));

    // Repeat genesis 0->0 and slot 0 MUST fail.
    let r0_dup = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_block_v2_payload(GVR_LOCKED, 0),
                },
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_LOCKED, 0, 0, 0),
                },
            ],
        })
        .expect("batch returns per-item errors");
    assert_eq!(
        r0_dup.results[0],
        SignItemResult::Error(SignErrorCode::SlashingBlockSlotTooLow)
    );
    assert_eq!(
        r0_dup.results[1],
        SignItemResult::Error(SignErrorCode::SlashingTargetEpochTooLow)
    );

    // 2. Host sends far-future timestamp registration + slot 500 block + (50 -> 51) attestation.
    let r1 = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: SigningPayload::ValidatorRegistration {
                        validator_registration: ValidatorRegistration {
                            fee_recipient: FEE_ALLOWED,
                            gas_limit: 30_000_000,
                            timestamp: 2_500_000_000,
                            pubkey: pk,
                        },
                    },
                },
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_block_v2_payload(GVR_LOCKED, 500),
                },
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_LOCKED, 1632, 50, 51),
                },
            ],
        })
        .expect("forward duties succeed");
    assert!(matches!(r1.results[0], SignItemResult::Signature(_)));
    assert!(matches!(r1.results[1], SignItemResult::Signature(_)));
    assert!(matches!(r1.results[2], SignItemResult::Signature(_)));

    // 3. Compromised host rolls its wall-clock backwards by 30 years and attempts conflicting/past duties.
    let r_back = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![
                // Non-slashable registration with backwards timestamp (1970) still works (no wall-clock reliance).
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: SigningPayload::ValidatorRegistration {
                        validator_registration: ValidatorRegistration {
                            fee_recipient: FEE_ALLOWED,
                            gas_limit: 30_000_000,
                            timestamp: 1,
                            pubkey: pk,
                        },
                    },
                },
                // Same slot block -> SlashingViolation
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_block_v2_payload(GVR_LOCKED, 500),
                },
                // Past slot block -> SlashingViolation
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_block_v2_payload(GVR_LOCKED, 499),
                },
                // Surround vote (49 -> 52 surrounds 50 -> 51) -> SlashingViolation
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_LOCKED, 1664, 49, 52),
                },
                // Double vote (50 -> 51) -> SlashingViolation
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_LOCKED, 1632, 50, 51),
                },
                // Surrounded / lower target (50 -> 50 non-genesis) -> SlashingViolation
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_LOCKED, 1600, 50, 50),
                },
                // Source > target (55 -> 54) -> SlashingViolation
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_LOCKED, 1728, 55, 54),
                },
            ],
        })
        .expect("backwards batch handled cleanly");

    assert!(matches!(r_back.results[0], SignItemResult::Signature(_)));
    let expected_back_codes = [
        SignErrorCode::SlashingBlockSlotTooLow,
        SignErrorCode::SlashingBlockSlotTooLow,
        SignErrorCode::SlashingSourceEpochTooLow,
        SignErrorCode::SlashingTargetEpochTooLow,
        SignErrorCode::SlashingInvalidSourceTarget,
        SignErrorCode::SlashingInvalidSourceTarget,
    ];
    for (offset, expected) in expected_back_codes.into_iter().enumerate() {
        let i = offset + 1;
        assert!(expected.is_slashing_violation());
        assert_eq!(
            r_back.results[i],
            SignItemResult::Error(expected),
            "item {i} must be rejected despite host clock time-travel"
        );
    }
}

#[test]
fn adversarial_tombstone_invariance_across_delete_reimport_and_cold_reboot() {
    let (mut engine, admin_sk, mut rng, import_pk) = setup_engine("tombstone_invariance");
    let sk_bytes = make_valid_secret_key(0x42);

    // 1. Import key K via RT-01 encrypted transport (nonce=1).
    let pk = match engine
        .handle_admin(
            build_encrypted_import_command(
                &admin_sk,
                &GVR_LOCKED,
                1,
                &import_pk,
                &[0x31; 32],
                &sk_bytes,
            ),
            &mut rng,
        )
        .expect("encrypted import key")
    {
        AdminResponse::KeyImported { pubkey } => pubkey,
        other => panic!("unexpected {other:?}"),
    };

    // 2. Sign block slot 100 and attestation (10 -> 11).
    let sig_resp = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_block_v2_payload(GVR_LOCKED, 100),
                },
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_LOCKED, 352, 10, 11),
                },
            ],
        })
        .expect("initial signing succeeds");
    assert!(matches!(sig_resp.results[0], SignItemResult::Signature(_)));
    assert!(matches!(sig_resp.results[1], SignItemResult::Signature(_)));

    // 3. Disable/delete key K (nonce=2).
    let dis = engine
        .handle_admin(
            sign_admin_command(
                &admin_sk,
                &GVR_LOCKED,
                2,
                AdminAction::DisableKey { pubkey: pk },
            ),
            &mut rng,
        )
        .expect("disable key");
    assert_eq!(dis, AdminResponse::KeyDisabled { pubkey: pk });

    // Key is no longer active; status reports 1 tombstone; signing returns UnknownPubkey.
    assert!(engine.handle_get_pubkeys().unwrap().pubkeys.is_empty());
    let st = engine.handle_get_status().unwrap();
    assert_eq!(st.active_key_count, 0);
    assert_eq!(st.tombstone_count, 1);

    let denied_disabled = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![SignRequestItem {
                pubkey: pk,
                expected_signing_root: None,
                payload: make_block_v2_payload(GVR_LOCKED, 200),
            }],
        })
        .unwrap();
    assert_eq!(
        denied_disabled.results[0],
        SignItemResult::Error(SignErrorCode::UnknownPubkey)
    );

    // 4. Re-import the EXACT same key K via RT-01 encrypted transport (nonce=3, fresh ephemeral X25519 key).
    let reimp = engine
        .handle_admin(
            build_encrypted_import_command(
                &admin_sk,
                &GVR_LOCKED,
                3,
                &import_pk,
                &[0x32; 32],
                &sk_bytes,
            ),
            &mut rng,
        )
        .expect("encrypted re-import key");
    assert_eq!(reimp, AdminResponse::KeyImported { pubkey: pk });

    // 5. Attempt to wipe/lower watermarks via empty interchange (nonce=4) and stale interchange (nonce=5).
    engine
        .handle_admin(
            sign_admin_command(
                &admin_sk,
                &GVR_LOCKED,
                4,
                AdminAction::ImportSlashingInterchange(InterchangeData {
                    format_version: 5,
                    genesis_validators_root: GVR_LOCKED,
                    data: vec![InterchangeValidatorData {
                        pubkey: pk,
                        signed_blocks: vec![],
                        signed_attestations: vec![],
                    }],
                }),
            ),
            &mut rng,
        )
        .expect("empty interchange accepted without lowering watermarks");

    let stale_res = engine
        .handle_admin(
            sign_admin_command(
                &admin_sk,
                &GVR_LOCKED,
                5,
                AdminAction::ImportSlashingInterchange(InterchangeData {
                    format_version: 5,
                    genesis_validators_root: GVR_LOCKED,
                    data: vec![InterchangeValidatorData {
                        pubkey: pk,
                        signed_blocks: vec![InterchangeSignedBlock {
                            slot: 50,
                            signing_root: None,
                        }],
                        signed_attestations: vec![InterchangeSignedAttestation {
                            source_epoch: 4,
                            target_epoch: 5,
                            signing_root: None,
                        }],
                    }],
                }),
            ),
            &mut rng,
        )
        .expect("stale interchange merged monotonically");
    assert_eq!(
        stale_res,
        AdminResponse::InterchangeImported {
            contains_slashable_data: true
        }
    );

    // 6. Simulate a cold TA restart by dropping engine and reopening 3-object split from disk.
    engine.storage_mut().keep_on_drop();
    let storage_dir = engine.storage().dir();
    drop(engine);

    let mut rebooted = SignerEngine::open(FileBackedStorage::reopen_dir(storage_dir))
        .expect("reopen persisted 3-object state");
    assert_eq!(rebooted.handle_get_status().unwrap().admin_nonce, 5);
    assert_eq!(
        rebooted.handle_get_status().unwrap().import_pubkey,
        import_pk
    );
    assert_eq!(rebooted.handle_get_pubkeys().unwrap().pubkeys, vec![pk]);

    // 7. Old watermarks MUST STILL BE ENFORCED (slot 100, slot 51, att 10->11, att 9->12 MUST FAIL)!
    let attack_resp = rebooted
        .handle_sign_batch(SignBatchRequest {
            items: vec![
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_block_v2_payload(GVR_LOCKED, 100),
                },
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_block_v2_payload(GVR_LOCKED, 51),
                },
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_LOCKED, 352, 10, 11),
                },
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_LOCKED, 384, 9, 12),
                },
                // Valid strictly-advancing duties MUST succeed!
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_block_v2_payload(GVR_LOCKED, 101),
                },
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_LOCKED, 384, 10, 12),
                },
            ],
        })
        .expect("post-reboot batch");

    let expected_tombstone_codes = [
        SignErrorCode::SlashingBlockSlotTooLow,
        SignErrorCode::SlashingBlockSlotTooLow,
        SignErrorCode::SlashingTargetEpochTooLow,
        SignErrorCode::SlashingSourceEpochTooLow,
    ];
    for (i, expected) in expected_tombstone_codes.into_iter().enumerate() {
        assert_eq!(
            attack_resp.results[i],
            SignItemResult::Error(expected),
            "tombstone watermark bypass detected at index {i}!"
        );
    }
    assert!(matches!(
        attack_resp.results[4],
        SignItemResult::Signature(_)
    ));
    assert!(matches!(
        attack_resp.results[5],
        SignItemResult::Signature(_)
    ));
}

#[test]
fn adversarial_gvr_spoof_and_signing_root_tamper_rejected() {
    let (mut engine, admin_sk, mut rng, _import_pk) = setup_engine("gvr_and_root_tamper");

    let pk = match engine
        .handle_admin(
            sign_admin_command(&admin_sk, &GVR_LOCKED, 1, AdminAction::GenerateKey),
            &mut rng,
        )
        .unwrap()
    {
        AdminResponse::KeyGenerated { pubkey } => pubkey,
        _ => unreachable!(),
    };

    // 1. Spoofed GVR on multiple fork_info-bearing types MUST be rejected without updating watermarks.
    let gvr_spoof_resp = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_SPOOF, 64, 1, 2),
                },
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_block_v2_payload(GVR_SPOOF, 64),
                },
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: SigningPayload::RandaoReveal {
                        fork_info: default_fork_info(GVR_SPOOF),
                        epoch: 2,
                    },
                },
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: SigningPayload::ProposerPreferences {
                        fork_info: default_fork_info(GVR_SPOOF),
                        version: ForkName::Gloas,
                        data: ProposerPreferencesGloas {
                            dependent_root: [0x12; 32],
                            proposal_slot: 64,
                            validator_index: 1,
                            fee_recipient: FEE_ALLOWED,
                            target_gas_limit: 30_000_000,
                        },
                    },
                },
            ],
        })
        .unwrap();
    for (i, res) in gvr_spoof_resp.results.iter().enumerate() {
        assert_eq!(
            *res,
            SignItemResult::Error(SignErrorCode::GenesisValidatorsRootMismatch),
            "GVR spoof item {i} not rejected"
        );
    }

    // 2. Spoofed GVR on EIP-3076 interchange import MUST fail & preserve admin_nonce.
    let bad_ic = engine.handle_admin(
        sign_admin_command(
            &admin_sk,
            &GVR_LOCKED,
            2,
            AdminAction::ImportSlashingInterchange(InterchangeData {
                format_version: 5,
                genesis_validators_root: GVR_SPOOF,
                data: vec![],
            }),
        ),
        &mut rng,
    );
    assert_eq!(bad_ic, Err(TaErrorCode::GenesisValidatorsRootMismatch));
    assert_eq!(engine.handle_get_status().unwrap().admin_nonce, 1);

    // 3. `expected_signing_root` tamper mismatch (1 bit flipped) MUST fail & NOT burn slot/epoch watermark.
    let payload = make_attestation_payload(GVR_LOCKED, 64, 1, 2);
    let ctx = SigningContext {
        preset: NetworkPreset::Mainnet,
        genesis_fork_version: GENESIS_FORK_VERSION,
        capella_fork_version: Some(CAPELLA_FORK_VERSION),
    };
    let real_root = compute_payload_signing_root(&payload, &ctx).unwrap();
    let mut tampered_root = real_root;
    tampered_root[31] ^= 0x01;

    let tamper_resp = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![SignRequestItem {
                pubkey: pk,
                expected_signing_root: Some(tampered_root),
                payload: payload.clone(),
            }],
        })
        .unwrap();
    assert_eq!(
        tamper_resp.results[0],
        SignItemResult::Error(SignErrorCode::SigningRootMismatch)
    );

    // 4. Same duty with `expected_signing_root = None` STILL succeeds (wasn't burned)
    //    and signs the exact in-TA computed SSZ root!
    let ok_resp = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![SignRequestItem {
                pubkey: pk,
                expected_signing_root: None,
                payload,
            }],
        })
        .unwrap();
    match ok_resp.results[0] {
        SignItemResult::Signature(sig) => {
            assert!(
                verify_signing_root(&pk, &real_root, &sig),
                "signature must verify against real TA-computed SSZ signing root"
            );
            assert!(
                !verify_signing_root(&pk, &tampered_root, &sig),
                "signature must NOT verify against tampered root"
            );
        }
        other => panic!("expected Signature, got {other:?}"),
    }

    // 5. Next duty with exact matching `expected_signing_root = Some(real_root_2)` succeeds.
    let payload2 = make_attestation_payload(GVR_LOCKED, 96, 2, 3);
    let real_root_2 = compute_payload_signing_root(&payload2, &ctx).unwrap();
    let ok2 = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![SignRequestItem {
                pubkey: pk,
                expected_signing_root: Some(real_root_2),
                payload: payload2,
            }],
        })
        .unwrap();
    match ok2.results[0] {
        SignItemResult::Signature(sig) => assert!(verify_signing_root(&pk, &real_root_2, &sig)),
        other => panic!("expected Signature, got {other:?}"),
    }
}

#[test]
fn adversarial_unauthorized_and_replayed_cmd_admin_rejected() {
    // 0. Uninitialized TA rejects admin/sign/get_pubkeys.
    let uninit = SignerEngine::open(FileBackedStorage::new_temp("uninit")).unwrap();
    assert!(!uninit.is_initialized());
    assert_eq!(
        uninit.handle_get_pubkeys(),
        Err(TaErrorCode::NotInitialized)
    );

    let (mut engine, admin_sk, mut rng, _import_pk) = setup_engine("admin_auth");
    let (attacker_sk, _attacker_pk) = ed25519_keypair([0xEE; 32]);

    // 1. Double CMD_INIT MUST fail.
    assert_eq!(
        engine.handle_init(
            InitRequest {
                genesis_validators_root: GVR_SPOOF,
                genesis_fork_version: [0; 4],
                admin_policy: AdminPolicy::single(_attacker_pk),
                initial_policy: PolicyConfig::default(),
            },
            &mut rng,
        ),
        Err(TaErrorCode::AlreadyInitialized)
    );

    // 2. Wrong Ed25519 key -> UnauthorizedAdmin.
    let bad_key_env = sign_admin_command(&attacker_sk, &GVR_LOCKED, 1, AdminAction::GenerateKey);
    assert_eq!(
        engine.handle_admin(bad_key_env, &mut rng),
        Err(TaErrorCode::UnauthorizedAdmin)
    );

    // 3. Signature computed over wrong GVR -> UnauthorizedAdmin.
    let wrong_gvr_env = sign_admin_command(&admin_sk, &GVR_SPOOF, 1, AdminAction::GenerateKey);
    assert_eq!(
        engine.handle_admin(wrong_gvr_env, &mut rng),
        Err(TaErrorCode::UnauthorizedAdmin)
    );

    // 4. Bit-flipped valid signature -> UnauthorizedAdmin.
    let mut flipped = sign_admin_command(&admin_sk, &GVR_LOCKED, 1, AdminAction::GenerateKey);
    flipped.signatures[0].signature[0] ^= 0x80;
    assert_eq!(
        engine.handle_admin(flipped, &mut rng),
        Err(TaErrorCode::UnauthorizedAdmin)
    );

    // 5. Payload swapped after signing (action tampering) -> UnauthorizedAdmin.
    let mut tampered_action = sign_admin_command(
        &admin_sk,
        &GVR_LOCKED,
        1,
        AdminAction::UpdatePolicy(locked_policy()),
    );
    let mut evil_policy = locked_policy();
    evil_policy.allow_voluntary_exit = true;
    evil_policy.allow_any_fee_recipient = true;
    tampered_action.action = AdminAction::UpdatePolicy(evil_policy);
    assert_eq!(
        engine.handle_admin(tampered_action, &mut rng),
        Err(TaErrorCode::UnauthorizedAdmin)
    );

    // 6. Bad nonces: 0, 2 (skip), u64::MAX -> InvalidAdminNonce.
    for bad_nonce in [0u64, 2, u64::MAX] {
        let env = sign_admin_command(&admin_sk, &GVR_LOCKED, bad_nonce, AdminAction::GenerateKey);
        assert_eq!(
            engine.handle_admin(env, &mut rng),
            Err(TaErrorCode::InvalidAdminNonce),
            "nonce {bad_nonce} must be rejected"
        );
    }
    assert_eq!(engine.handle_get_status().unwrap().admin_nonce, 0);

    // 7. Legitimate nonce=1 succeeds, then exact replay of nonce=1 MUST fail!
    let valid_env = sign_admin_command(&admin_sk, &GVR_LOCKED, 1, AdminAction::GenerateKey);
    assert!(matches!(
        engine.handle_admin(valid_env.clone(), &mut rng),
        Ok(AdminResponse::KeyGenerated { .. })
    ));
    assert_eq!(engine.handle_get_status().unwrap().admin_nonce, 1);

    assert_eq!(
        engine.handle_admin(valid_env, &mut rng),
        Err(TaErrorCode::InvalidAdminNonce),
        "replaying already-executed CMD_ADMIN envelope must be rejected"
    );
}

#[test]
fn adversarial_policy_lock_enforcement_across_all_5_gated_types() {
    let (mut engine, admin_sk, mut rng, _import_pk) = setup_engine("policy_locks");
    let pk = match engine
        .handle_admin(
            sign_admin_command(&admin_sk, &GVR_LOCKED, 1, AdminAction::GenerateKey),
            &mut rng,
        )
        .unwrap()
    {
        AdminResponse::KeyGenerated { pubkey } => pubkey,
        _ => unreachable!(),
    };

    let ctx = SigningContext {
        preset: NetworkPreset::Mainnet,
        genesis_fork_version: GENESIS_FORK_VERSION,
        capella_fork_version: Some(CAPELLA_FORK_VERSION),
    };

    // Helper builders for all 5 policy-gated request types
    let make_vr = |fee: Bytes20, gas: u64| SigningPayload::ValidatorRegistration {
        validator_registration: ValidatorRegistration {
            fee_recipient: fee,
            gas_limit: gas,
            timestamp: 1_700_000_000,
            pubkey: pk,
        },
    };
    let make_prefs = |fee: Bytes20, gas: u64| SigningPayload::ProposerPreferences {
        fork_info: default_fork_info(GVR_LOCKED),
        version: ForkName::Gloas,
        data: ProposerPreferencesGloas {
            dependent_root: [0x12; 32],
            proposal_slot: 3200,
            validator_index: 7,
            fee_recipient: fee,
            target_gas_limit: gas,
        },
    };
    let make_bid = |fee: Bytes20, gas: u64| SigningPayload::ExecutionPayloadBid {
        fork_info: default_fork_info(GVR_LOCKED),
        version: ForkName::Gloas,
        data: Box::new(ExecutionPayloadBidGloas {
            parent_block_hash: [0x01; 32],
            parent_block_root: [0x02; 32],
            block_hash: [0x03; 32],
            prev_randao: [0x04; 32],
            fee_recipient: fee,
            gas_limit: gas,
            builder_index: 1,
            slot: 3201,
            value: 1_000_000,
            execution_payment: 0,
            blob_kzg_commitments: vec![],
            execution_requests_root: [0; 32],
        }),
    };
    let make_env = |fee: Bytes20, gas: u64| SigningPayload::ExecutionPayloadEnvelope {
        fork_info: default_fork_info(GVR_LOCKED),
        version: ForkName::Gloas,
        data: Box::new(ExecutionPayloadEnvelopeGloas {
            payload: ExecutionPayloadGloas {
                parent_hash: [0x01; 32],
                fee_recipient: fee,
                state_root: [0x02; 32],
                receipts_root: [0x03; 32],
                logs_bloom: [0; 256],
                prev_randao: [0x04; 32],
                block_number: 100,
                gas_limit: gas,
                gas_used: 21_000,
                timestamp: 1_700_000_012,
                extra_data: vec![],
                base_fee_per_gas: [
                    1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0,
                ],
                block_hash: [0x05; 32],
                transactions: vec![],
                withdrawals: vec![],
                blob_gas_used: 0,
                excess_blob_gas: 0,
                block_access_list: vec![],
                slot_number: 3201,
            },
            execution_requests: ExecutionRequestsGloas {
                deposits: vec![],
                withdrawals: vec![],
                consolidations: vec![],
                builder_deposits: vec![],
                builder_exits: vec![],
            },
            builder_index: 1,
            beacon_block_root: [0x06; 32],
            parent_beacon_block_root: [0x07; 32],
        }),
    };
    let make_exit = || SigningPayload::VoluntaryExit {
        fork_info: default_fork_info(GVR_LOCKED),
        voluntary_exit: VoluntaryExit {
            epoch: 200,
            validator_index: 7,
        },
    };

    // 1. All unauthorized fee_recipient, gas=0, gas > max_gas_limit, and VOLUNTARY_EXIT MUST fail with PolicyViolation.
    let bad_payloads = vec![
        make_vr(FEE_ATTACKER, 30_000_000),
        make_vr(FEE_ALLOWED, 0),
        make_vr(FEE_ALLOWED, 36_000_001),
        make_prefs(FEE_ATTACKER, 30_000_000),
        make_prefs(FEE_ALLOWED, 0),
        make_prefs(FEE_ALLOWED, 36_000_001),
        make_bid(FEE_ATTACKER, 30_000_000),
        make_bid(FEE_ALLOWED, 0),
        make_bid(FEE_ALLOWED, 36_000_001),
        make_env(FEE_ATTACKER, 30_000_000),
        make_env(FEE_ALLOWED, 0),
        make_env(FEE_ALLOWED, 36_000_001),
        make_exit(),
    ];

    let bad_resp = engine
        .handle_sign_batch(SignBatchRequest {
            items: bad_payloads
                .into_iter()
                .map(|p| SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: p,
                })
                .collect(),
        })
        .unwrap();
    let expected_policy_codes = [
        SignErrorCode::PolicyFeeRecipientNotAllowed,
        SignErrorCode::PolicyGasLimitExceeded,
        SignErrorCode::PolicyGasLimitExceeded,
        SignErrorCode::PolicyFeeRecipientNotAllowed,
        SignErrorCode::PolicyGasLimitExceeded,
        SignErrorCode::PolicyGasLimitExceeded,
        SignErrorCode::PolicyFeeRecipientNotAllowed,
        SignErrorCode::PolicyGasLimitExceeded,
        SignErrorCode::PolicyGasLimitExceeded,
        SignErrorCode::PolicyFeeRecipientNotAllowed,
        SignErrorCode::PolicyGasLimitExceeded,
        SignErrorCode::PolicyGasLimitExceeded,
        SignErrorCode::PolicyVoluntaryExitDisabled,
    ];
    for (i, (res, expected)) in bad_resp
        .results
        .iter()
        .zip(expected_policy_codes.into_iter())
        .enumerate()
    {
        assert!(expected.is_policy_violation());
        assert_eq!(
            *res,
            SignItemResult::Error(expected),
            "policy-violating payload[{i}] MUST be rejected"
        );
    }

    // 2. Policy-compliant VR, PROPOSER_PREFERENCES, BID, ENVELOPE MUST succeed and produce valid signatures.
    let good_payloads = [
        make_vr(FEE_ALLOWED, 36_000_000),
        make_prefs(FEE_ALLOWED, 36_000_000),
        make_bid(FEE_ALLOWED, 30_000_000),
        make_env(FEE_ALLOWED, 30_000_000),
    ];
    let good_resp = engine
        .handle_sign_batch(SignBatchRequest {
            items: good_payloads
                .iter()
                .cloned()
                .map(|p| SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: p,
                })
                .collect(),
        })
        .unwrap();
    for (i, (p, res)) in good_payloads
        .iter()
        .zip(good_resp.results.iter())
        .enumerate()
    {
        let root = compute_payload_signing_root(p, &ctx).unwrap();
        match res {
            SignItemResult::Signature(sig) => {
                assert!(
                    verify_signing_root(&pk, &root, sig),
                    "good payload[{i}] sig invalid"
                );
            }
            other => panic!("good payload[{i}] expected Signature, got {other:?}"),
        }
    }

    // 3. Unlock VOLUNTARY_EXIT via signed CMD_ADMIN(UpdatePolicy, nonce=2), verify EIP-7044 Capella fork pinning!
    let mut unlocked = locked_policy();
    unlocked.allow_voluntary_exit = true;
    let upd = engine
        .handle_admin(
            sign_admin_command(
                &admin_sk,
                &GVR_LOCKED,
                2,
                AdminAction::UpdatePolicy(unlocked),
            ),
            &mut rng,
        )
        .expect("admin UpdatePolicy succeeds");
    assert_eq!(upd, AdminResponse::PolicyUpdated);

    let exit_payload = make_exit();
    let exit_resp = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![SignRequestItem {
                pubkey: pk,
                expected_signing_root: None,
                payload: exit_payload,
            }],
        })
        .unwrap();
    let exit_sig = match exit_resp.results[0] {
        SignItemResult::Signature(sig) => sig,
        other => panic!("expected Signature for unlocked VOLUNTARY_EXIT, got {other:?}"),
    };

    // Independently verify EIP-7044: domain MUST use CAPELLA_FORK_VERSION, NOT GLOAS_FORK_VERSION!
    let ve_obj_root = tz_signer_core::ssz_root::hash_tree_root_voluntary_exit(&VoluntaryExit {
        epoch: 200,
        validator_index: 7,
    })
    .unwrap();
    let capella_root = compute_signing_root(
        ve_obj_root,
        compute_domain(DOMAIN_VOLUNTARY_EXIT, CAPELLA_FORK_VERSION, GVR_LOCKED),
    );
    let gloas_root = compute_signing_root(
        ve_obj_root,
        compute_domain(DOMAIN_VOLUNTARY_EXIT, GLOAS_FORK_VERSION, GVR_LOCKED),
    );
    assert!(
        verify_signing_root(&pk, &capella_root, &exit_sig),
        "VOLUNTARY_EXIT must be signed with EIP-7044 Capella fork version"
    );
    assert!(
        !verify_signing_root(&pk, &gloas_root, &exit_sig),
        "VOLUNTARY_EXIT must NOT use Gloas fork version when Capella version is pinned"
    );
}

#[test]
fn adversarial_batch_conflicts_and_fail_closed_storage_io_error() {
    let (mut engine, admin_sk, mut rng, _import_pk) = setup_engine("batch_and_io_fail");

    // Generate two distinct validator keys A and B.
    let pk_a = match engine
        .handle_admin(
            sign_admin_command(&admin_sk, &GVR_LOCKED, 1, AdminAction::GenerateKey),
            &mut rng,
        )
        .unwrap()
    {
        AdminResponse::KeyGenerated { pubkey } => pubkey,
        _ => unreachable!(),
    };
    let pk_b = match engine
        .handle_admin(
            sign_admin_command(&admin_sk, &GVR_LOCKED, 2, AdminAction::GenerateKey),
            &mut rng,
        )
        .unwrap()
    {
        AdminResponse::KeyGenerated { pubkey } => pubkey,
        _ => unreachable!(),
    };

    let ctx = SigningContext {
        preset: NetworkPreset::Mainnet,
        genesis_fork_version: GENESIS_FORK_VERSION,
        capella_fork_version: Some(CAPELLA_FORK_VERSION),
    };

    let swm_commits_before = engine.storage().swm_commits;
    let vault_commits_before = engine.storage().vault_commits;
    let sdir_commits_before = engine.storage().sdir_commits;

    // 1. Mixed batch with intra-batch duplicate proposals, intra-batch surround/double votes,
    //    independent valid validator B, non-slashable RANDAO, and unknown pubkey.
    let batch_items = vec![
        SignRequestItem {
            pubkey: pk_a,
            expected_signing_root: None,
            payload: make_block_v2_payload(GVR_LOCKED, 200), // [0] OK
        },
        SignRequestItem {
            pubkey: pk_a,
            expected_signing_root: None,
            payload: make_block_v2_payload(GVR_LOCKED, 200), // [1] intra-batch double proposal -> FAIL
        },
        SignRequestItem {
            pubkey: pk_a,
            expected_signing_root: None,
            payload: make_block_v2_payload(GVR_LOCKED, 199), // [2] intra-batch lower slot -> FAIL
        },
        SignRequestItem {
            pubkey: pk_a,
            expected_signing_root: None,
            payload: make_attestation_payload(GVR_LOCKED, 672, 20, 21), // [3] OK
        },
        SignRequestItem {
            pubkey: pk_a,
            expected_signing_root: None,
            payload: make_attestation_payload(GVR_LOCKED, 704, 19, 22), // [4] intra-batch surround -> FAIL
        },
        SignRequestItem {
            pubkey: pk_a,
            expected_signing_root: None,
            payload: make_attestation_payload(GVR_LOCKED, 672, 20, 21), // [5] intra-batch double vote -> FAIL
        },
        SignRequestItem {
            pubkey: pk_b,
            expected_signing_root: None,
            payload: make_attestation_payload(GVR_LOCKED, 672, 20, 21), // [6] independent validator B -> OK
        },
        SignRequestItem {
            pubkey: pk_a,
            expected_signing_root: None,
            payload: SigningPayload::RandaoReveal {
                fork_info: default_fork_info(GVR_LOCKED),
                epoch: 21,
            }, // [7] non-slashable -> OK
        },
        SignRequestItem {
            pubkey: [0x99; 48],
            expected_signing_root: None,
            payload: make_block_v2_payload(GVR_LOCKED, 500), // [8] unknown pubkey -> UnknownPubkey
        },
    ];

    let resp = engine
        .handle_sign_batch(SignBatchRequest {
            items: batch_items.clone(),
        })
        .expect("mixed batch succeeds with 1 atomic group commit");

    // Verify SINGLE atomic commit to ONLY `SlashingWatermarks` (ZERO vault/sdir writes on hot path)!
    assert_eq!(
        engine.storage().swm_commits,
        swm_commits_before + 1,
        "Group Commit must persist entire batch in exactly 1 swm storage commit"
    );
    assert_eq!(
        engine.storage().vault_commits,
        vault_commits_before,
        "Hot-path CMD_SIGN_BATCH must NEVER rewrite sealed vault!"
    );
    assert_eq!(
        engine.storage().sdir_commits,
        sdir_commits_before,
        "Hot-path CMD_SIGN_BATCH must NEVER rewrite append-only sdir!"
    );

    assert_eq!(resp.results.len(), 9);
    for ok_idx in [0usize, 3, 6, 7] {
        let expected_root =
            compute_payload_signing_root(&batch_items[ok_idx].payload, &ctx).unwrap();
        match resp.results[ok_idx] {
            SignItemResult::Signature(sig) => {
                assert!(
                    verify_signing_root(&batch_items[ok_idx].pubkey, &expected_root, &sig),
                    "batch[{ok_idx}] signature invalid"
                );
            }
            other => panic!("batch[{ok_idx}] expected Signature, got {other:?}"),
        }
    }
    for (slash_idx, expected) in [
        (1usize, SignErrorCode::SlashingBlockSlotTooLow),
        (2, SignErrorCode::SlashingBlockSlotTooLow),
        (4, SignErrorCode::SlashingSourceEpochTooLow),
        (5, SignErrorCode::SlashingTargetEpochTooLow),
    ] {
        assert_eq!(
            resp.results[slash_idx],
            SignItemResult::Error(expected),
            "batch[{slash_idx}] must fail with exact slashing error {expected:?}"
        );
    }
    assert_eq!(
        resp.results[8],
        SignItemResult::Error(SignErrorCode::UnknownPubkey)
    );

    // 2. FAIL-CLOSED ON STORAGE COMMIT I/O ERROR:
    //    Inject failure on next `commit_slot()` -> ZERO signatures released,
    //    AND in-memory watermarks MUST NOT be mutated!
    let swm_pre_fail = engine.storage().swm_commits;
    engine.storage_mut().fail_next_commit = true;

    let fail_batch = SignBatchRequest {
        items: vec![
            SignRequestItem {
                pubkey: pk_a,
                expected_signing_root: None,
                payload: make_attestation_payload(GVR_LOCKED, 704, 21, 22),
            },
            SignRequestItem {
                pubkey: pk_b,
                expected_signing_root: None,
                payload: SigningPayload::RandaoReveal {
                    fork_info: default_fork_info(GVR_LOCKED),
                    epoch: 22,
                },
            },
        ],
    };
    let io_err = engine.handle_sign_batch(fail_batch.clone());
    assert_eq!(
        io_err,
        Err(TaErrorCode::StorageFailure),
        "commit_slot() failure MUST fail closed and release ZERO signatures!"
    );
    assert_eq!(
        engine.storage().swm_commits,
        swm_pre_fail,
        "failed commit must not advance swm_commits"
    );

    // Retry the exact same batch once storage recovers: MUST succeed because failed commit
    // did not mutate in-memory watermarks!
    let recovery = engine
        .handle_sign_batch(fail_batch)
        .expect("retry after storage recovery must succeed");
    assert!(matches!(recovery.results[0], SignItemResult::Signature(_)));
    assert!(matches!(recovery.results[1], SignItemResult::Signature(_)));

    // 3. Corrupted storage blob on disk (any of the 3 split objects) MUST fail closed on TA open!
    engine.storage_mut().keep_on_drop();
    let dir = engine.storage().dir();
    let swm_path = engine.storage().slot_path(StorageSlot::SlashingWatermarks);
    drop(engine);

    let mut raw = fs::read(&swm_path).expect("read persisted swm blob");
    let mid = raw.len() / 2;
    raw[mid] ^= 0x01;
    fs::write(&swm_path, &raw).expect("write tampered swm blob");

    let tampered_open = SignerEngine::open(FileBackedStorage::reopen_dir(dir));
    assert!(
        matches!(tampered_open, Err(TaErrorCode::StorageFailure)),
        "corrupted/tampered swm blob MUST fail closed on open"
    );
}

#[test]
fn adversarial_framed_wire_dispatch_malformed_inputs_never_panic() {
    let (mut engine, _admin_sk, mut rng, import_pk) = setup_engine("wire_fuzz");

    // Truncated, garbage, wrong magic, oversized, and unknown command IDs MUST all cleanly
    // return `TaResult::Err(TaErrorCode::WireDecodeFailed)` with zero panics.
    let bad_buffers: &[&[u8]] = &[
        &[],
        &[0x00],
        &[0x54, 0x5A, 0x53, 0x57, 0x01],
        &[0xFF; 64],
        &[0x54, 0x5A, 0x53, 0x57, 0xFF, 0x00, 0x00, 0x00, 0x00],
    ];

    for cmd_id in [CMD_INIT, CMD_ADMIN, CMD_SIGN_BATCH, 0xDEAD_BEEF] {
        for buf in bad_buffers {
            let out = engine.dispatch_command(cmd_id, buf, &mut rng);
            let decoded: TaResult<InitResponse> =
                TaResult::from_framed_bytes(&out).expect("error frame must always be valid wire");
            assert_eq!(
                decoded,
                TaResult::Err(TaErrorCode::WireDecodeFailed),
                "cmd={cmd_id:#x} buf_len={} must return WireDecodeFailed",
                buf.len()
            );
        }
    }

    // Valid framed CMD_GET_STATUS roundtrip works cleanly.
    let status_out = engine.dispatch_command(CMD_GET_STATUS, &[], &mut rng);
    let status: TaResult<StatusResponse> = TaResult::from_framed_bytes(&status_out).unwrap();
    match status {
        TaResult::Ok(st) => {
            assert!(st.initialized);
            assert_eq!(st.genesis_validators_root, GVR_LOCKED);
            assert_eq!(st.genesis_fork_version, GENESIS_FORK_VERSION);
            assert_eq!(st.import_pubkey, import_pk);
        }
        other => panic!("expected Ok(StatusResponse), got {other:?}"),
    }
}

#[test]
fn adversarial_u64_max_bounds_malformed_ssz_and_admin_commit_failure() {
    let (mut engine, admin_sk, mut rng, import_pk) = setup_engine("bounds_and_edge_cases");

    // 1. Invalid BLS secret keys (zero, exact curve order r, and all-0xFF > r) encrypted via RT-01 MUST be rejected.
    let curve_order_r = tz_signer_tests::decode_fixed_hex::<32>(
        "0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001",
    )
    .unwrap();
    for (idx, bad_sk) in [[0u8; 32], curve_order_r, [0xFFu8; 32]].iter().enumerate() {
        let eph = [(0x50 + idx as u8); 32];
        let env =
            build_encrypted_import_command(&admin_sk, &GVR_LOCKED, 1, &import_pk, &eph, bad_sk);
        assert_eq!(
            engine.handle_admin(env, &mut rng),
            Err(TaErrorCode::InvalidKeyMaterial)
        );
        assert_eq!(engine.handle_get_status().unwrap().admin_nonce, 0);
    }

    // 2. CMD_ADMIN commit I/O failure MUST leave admin_nonce and active keys untouched!
    engine.storage_mut().fail_next_commit = true;
    let gen_env = sign_admin_command(&admin_sk, &GVR_LOCKED, 1, AdminAction::GenerateKey);
    assert_eq!(
        engine.handle_admin(gen_env.clone(), &mut rng),
        Err(TaErrorCode::StorageFailure)
    );
    assert_eq!(engine.handle_get_status().unwrap().admin_nonce, 0);
    assert!(engine.handle_get_pubkeys().unwrap().pubkeys.is_empty());

    // Now storage recovers -> same nonce=1 command succeeds!
    let pk = match engine.handle_admin(gen_env, &mut rng).unwrap() {
        AdminResponse::KeyGenerated { pubkey } => pubkey,
        _ => unreachable!(),
    };
    assert_eq!(engine.handle_get_status().unwrap().admin_nonce, 1);

    // 3. u64::MAX slot and epoch boundaries MUST NOT overflow and MUST lock subsequent proposals/attestations.
    let max_resp = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_block_v2_payload(GVR_LOCKED, u64::MAX),
                },
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_LOCKED, u64::MAX, u64::MAX - 1, u64::MAX),
                },
            ],
        })
        .unwrap();
    assert!(matches!(max_resp.results[0], SignItemResult::Signature(_)));
    assert!(matches!(max_resp.results[1], SignItemResult::Signature(_)));

    let post_max = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_block_v2_payload(GVR_LOCKED, u64::MAX),
                },
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_LOCKED, u64::MAX, u64::MAX, u64::MAX),
                },
            ],
        })
        .unwrap();
    assert_eq!(
        post_max.results[0],
        SignItemResult::Error(SignErrorCode::SlashingBlockSlotTooLow)
    );
    assert_eq!(
        post_max.results[1],
        SignItemResult::Error(SignErrorCode::SlashingInvalidSourceTarget)
    );

    // 4. Malformed SSZ bitlists, bitvectors, fork mismatches, and oversized BuilderRequestAuth -> InvalidRequest (never panic).
    let malformed = vec![
        // Empty aggregation_bits (missing sentinel bit)
        SigningPayload::AggregateAndProof {
            fork_info: default_fork_info(GVR_LOCKED),
            aggregate_and_proof: Box::new(AggregateAndProofPhase0 {
                aggregator_index: 1,
                aggregate: AttestationPhase0 {
                    aggregation_bits: vec![],
                    data: AttestationData {
                        slot: 1,
                        index: 0,
                        beacon_block_root: [0; 32],
                        source: Checkpoint {
                            epoch: 0,
                            root: [0; 32],
                        },
                        target: Checkpoint {
                            epoch: 1,
                            root: [0; 32],
                        },
                    },
                    signature: [0; 96],
                },
                selection_proof: [0; 96],
            }),
        },
        // Trailing zero byte in Bitlist (invalid sentinel encoding)
        SigningPayload::AggregateAndProof {
            fork_info: default_fork_info(GVR_LOCKED),
            aggregate_and_proof: Box::new(AggregateAndProofPhase0 {
                aggregator_index: 1,
                aggregate: AttestationPhase0 {
                    aggregation_bits: vec![0x01, 0x00],
                    data: AttestationData {
                        slot: 1,
                        index: 0,
                        beacon_block_root: [0; 32],
                        source: Checkpoint {
                            epoch: 0,
                            root: [0; 32],
                        },
                        target: Checkpoint {
                            epoch: 1,
                            root: [0; 32],
                        },
                    },
                    signature: [0; 96],
                },
                selection_proof: [0; 96],
            }),
        },
        // Oversized Phase0 Bitlist (> 2048 bits: 257 bytes with sentinel at bit 1 = 2049 bits)
        SigningPayload::AggregateAndProof {
            fork_info: default_fork_info(GVR_LOCKED),
            aggregate_and_proof: Box::new(AggregateAndProofPhase0 {
                aggregator_index: 1,
                aggregate: AttestationPhase0 {
                    aggregation_bits: {
                        let mut b = vec![0u8; 257];
                        b[256] = 0x02;
                        b
                    },
                    data: AttestationData {
                        slot: 1,
                        index: 0,
                        beacon_block_root: [0; 32],
                        source: Checkpoint {
                            epoch: 0,
                            root: [0; 32],
                        },
                        target: Checkpoint {
                            epoch: 1,
                            root: [0; 32],
                        },
                    },
                    signature: [0; 96],
                },
                selection_proof: [0; 96],
            }),
        },
        // Fork variant mismatch: BlockV2(Gloas) carrying Phase0 body
        SigningPayload::BlockV2 {
            fork_info: default_fork_info(GVR_LOCKED),
            version: ForkName::Gloas,
            block: BlockV2Data::Phase0(Box::new(BeaconBlockPhase0 {
                slot: 1,
                proposer_index: 0,
                parent_root: [0; 32],
                state_root: [0; 32],
                body: BeaconBlockBodyPhase0 {
                    randao_reveal: [0; 96],
                    eth1_data: Eth1Data {
                        deposit_root: [0; 32],
                        deposit_count: 0,
                        block_hash: [0; 32],
                    },
                    graffiti: [0; 32],
                    proposer_slashings: vec![],
                    attester_slashings: vec![],
                    attestations: vec![],
                    deposits: vec![],
                    voluntary_exits: vec![],
                },
            })),
        },
        // BuilderRequestAuth empty data (must be non-empty) & oversized > 4096 bytes
        SigningPayload::BuilderRequestAuth {
            version: ForkName::Gloas,
            data: BuilderRequestAuthGloas {
                data: vec![],
                slot: 1,
            },
        },
        SigningPayload::BuilderRequestAuth {
            version: ForkName::Gloas,
            data: BuilderRequestAuthGloas {
                data: vec![0x41; MAX_BUILDER_AUTH_DATA_SIZE + 1],
                slot: 1,
            },
        },
    ];

    let mal_resp = engine
        .handle_sign_batch(SignBatchRequest {
            items: malformed
                .into_iter()
                .map(|p| SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: p,
                })
                .collect(),
        })
        .unwrap();
    for (i, res) in mal_resp.results.iter().enumerate() {
        assert_eq!(
            *res,
            SignItemResult::Error(SignErrorCode::InvalidRequest),
            "malformed SSZ item[{i}] must return InvalidRequest"
        );
    }

    // 5. Debug redaction check on secret keys.
    let sk = BlsSecretKey::from_bytes(&make_valid_secret_key(0x11)).unwrap();
    assert_eq!(format!("{sk:?}"), "BlsSecretKey([REDACTED])");

    // 6. Audit A-05 regression: weak/small-order Ed25519 admin pubkey MUST be rejected at CMD_INIT.
    let mut weak_engine = SignerEngine::open(FileBackedStorage::new_temp("weak_ed25519")).unwrap();
    let identity_point_ed25519: Bytes32 = {
        let mut p = [0u8; 32];
        p[0] = 1; // Compressed Edwards25519 identity point (order 1, weak torsion point)
        p
    };
    assert_eq!(
        weak_engine.handle_init(
            InitRequest {
                genesis_validators_root: GVR_LOCKED,
                genesis_fork_version: GENESIS_FORK_VERSION,
                admin_policy: AdminPolicy::single(identity_point_ed25519),
                initial_policy: locked_policy(),
            },
            &mut rng,
        ),
        Err(TaErrorCode::InvalidPolicy)
    );
}

#[test]
fn adversarial_max_64_batch_group_commit_and_65_rejected() {
    let (mut engine, admin_sk, mut rng, _import_pk) = setup_engine("batch64");

    // Generate 64 distinct validator keys.
    let mut pubkeys = Vec::with_capacity(64);
    for nonce in 1..=64u64 {
        let env = sign_admin_command(&admin_sk, &GVR_LOCKED, nonce, AdminAction::GenerateKey);
        match engine.handle_admin(env, &mut rng).unwrap() {
            AdminResponse::KeyGenerated { pubkey } => pubkeys.push(pubkey),
            _ => unreachable!(),
        }
    }
    assert_eq!(engine.handle_get_pubkeys().unwrap().pubkeys.len(), 64);

    let swm_commits_before = engine.storage().swm_commits;
    let vault_commits_before = engine.storage().vault_commits;
    let items_64: Vec<SignRequestItem> = pubkeys
        .iter()
        .map(|&pk| SignRequestItem {
            pubkey: pk,
            expected_signing_root: None,
            payload: make_attestation_payload(GVR_LOCKED, 320, 9, 10),
        })
        .collect();

    let resp = engine
        .handle_sign_batch(SignBatchRequest {
            items: items_64.clone(),
        })
        .expect("64-item max batch succeeds");
    assert_eq!(resp.results.len(), 64);
    assert_eq!(
        engine.storage().swm_commits,
        swm_commits_before + 1,
        "64-validator attestation burst MUST complete in exactly 1 atomic swm storage commit"
    );
    assert_eq!(
        engine.storage().vault_commits,
        vault_commits_before,
        "64-validator attestation burst MUST perform ZERO vault writes"
    );

    let ctx = SigningContext {
        preset: NetworkPreset::Mainnet,
        genesis_fork_version: GENESIS_FORK_VERSION,
        capella_fork_version: Some(CAPELLA_FORK_VERSION),
    };
    let root = compute_payload_signing_root(&items_64[0].payload, &ctx).unwrap();
    for (pk, res) in pubkeys.iter().zip(resp.results.iter()) {
        match res {
            SignItemResult::Signature(sig) => assert!(verify_signing_root(pk, &root, sig)),
            other => panic!("expected Signature in 64-batch, got {other:?}"),
        }
    }

    // 65 items exceeds MAX_BATCH_SIZE -> MUST be rejected.
    let mut items_65 = items_64;
    items_65.push(SignRequestItem {
        pubkey: pubkeys[0],
        expected_signing_root: None,
        payload: make_attestation_payload(GVR_LOCKED, 352, 10, 11),
    });
    assert_eq!(
        engine.handle_sign_batch(SignBatchRequest { items: items_65 }),
        Err(TaErrorCode::WireDecodeFailed)
    );
}

#[test]
fn adversarial_rt01_encrypted_key_import_zero_plaintext_and_tamper_rejected() {
    let (mut engine, admin_sk, mut rng, import_pk) = setup_engine("rt01_encrypted_import");
    let st = engine.handle_get_status().unwrap();
    assert_eq!(st.import_pubkey, import_pk);
    assert_ne!(import_pk, [0u8; 32]);

    let sk_bytes = make_valid_secret_key(0x61);
    let expected_pk = BlsSecretKey::from_bytes(&sk_bytes)
        .unwrap()
        .public_key()
        .unwrap();

    // 1. Encrypt offline & assert ZERO plaintext secret key bytes appear anywhere on the wire!
    let valid_env = build_encrypted_import_command(
        &admin_sk,
        &GVR_LOCKED,
        1,
        &import_pk,
        &[0xA1; 32],
        &sk_bytes,
    );
    let framed = valid_env.to_framed_bytes();
    assert!(
        !framed.windows(32).any(|w| w == sk_bytes),
        "RT-01 VIOLATION: raw BLS secret key leaked in framed CMD_ADMIN wire buffer!"
    );

    // 2. 1-bit ciphertext tamper -> rejected with InvalidKeyMaterial, admin_nonce untouched.
    let (eph_pk, mut bad_ct) =
        encrypt_bls_key_for_import(&[0xA2; 32], &import_pk, &GVR_LOCKED, 1, &sk_bytes).unwrap();
    bad_ct[0] ^= 0x01;
    let bad_ct_env = sign_admin_command(
        &admin_sk,
        &GVR_LOCKED,
        1,
        AdminAction::ImportEncryptedKey {
            ephemeral_pubkey: eph_pk,
            ciphertext: bad_ct,
        },
    );
    assert_eq!(
        engine.handle_admin(bad_ct_env, &mut rng),
        Err(TaErrorCode::InvalidKeyMaterial)
    );
    assert_eq!(engine.handle_get_status().unwrap().admin_nonce, 0);

    // 3. AAD mismatch (encrypted for nonce=2, re-signed & submitted at nonce=1) -> rejected.
    let (eph_aad, ct_aad) =
        encrypt_bls_key_for_import(&[0xA3; 32], &import_pk, &GVR_LOCKED, 2, &sk_bytes).unwrap();
    let bad_aad_env = sign_admin_command(
        &admin_sk,
        &GVR_LOCKED,
        1,
        AdminAction::ImportEncryptedKey {
            ephemeral_pubkey: eph_aad,
            ciphertext: ct_aad,
        },
    );
    assert_eq!(
        engine.handle_admin(bad_aad_env, &mut rng),
        Err(TaErrorCode::InvalidKeyMaterial)
    );

    // 4. Wrong TA import pubkey -> rejected.
    let mut wrong_ta_pk = import_pk;
    wrong_ta_pk[0] ^= 0xFF;
    let (eph_wrong, ct_wrong) =
        encrypt_bls_key_for_import(&[0xA4; 32], &wrong_ta_pk, &GVR_LOCKED, 1, &sk_bytes).unwrap();
    let wrong_ta_env = sign_admin_command(
        &admin_sk,
        &GVR_LOCKED,
        1,
        AdminAction::ImportEncryptedKey {
            ephemeral_pubkey: eph_wrong,
            ciphertext: ct_wrong,
        },
    );
    assert_eq!(
        engine.handle_admin(wrong_ta_env, &mut rng),
        Err(TaErrorCode::InvalidKeyMaterial)
    );

    // 5. Low-order / all-zero Curve25519 ephemeral pubkeys -> rejected (contributory check).
    let mut low_order_1 = [0u8; 32];
    low_order_1[0] = 1;
    let low_order_e0 = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ];
    for weak_eph in [[0u8; 32], low_order_1, low_order_e0] {
        let weak_env = sign_admin_command(
            &admin_sk,
            &GVR_LOCKED,
            1,
            AdminAction::ImportEncryptedKey {
                ephemeral_pubkey: weak_eph,
                ciphertext: [0x55; 48],
            },
        );
        assert_eq!(
            engine.handle_admin(weak_env, &mut rng),
            Err(TaErrorCode::InvalidKeyMaterial),
            "weak/low-order X25519 ephemeral pubkey must be rejected"
        );
    }

    // 6. Legitimate encrypted import succeeds, yields exact pubkey, and produces verified BLS signature.
    let imported = engine
        .handle_admin(valid_env, &mut rng)
        .expect("valid encrypted key import succeeds");
    assert_eq!(
        imported,
        AdminResponse::KeyImported {
            pubkey: expected_pk
        }
    );

    let ctx = SigningContext {
        preset: NetworkPreset::Mainnet,
        genesis_fork_version: GENESIS_FORK_VERSION,
        capella_fork_version: Some(CAPELLA_FORK_VERSION),
    };
    let payload = make_attestation_payload(GVR_LOCKED, 128, 3, 4);
    let root = compute_payload_signing_root(&payload, &ctx).unwrap();
    let resp = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![SignRequestItem {
                pubkey: expected_pk,
                expected_signing_root: Some(root),
                payload,
            }],
        })
        .unwrap();
    match resp.results[0] {
        SignItemResult::Signature(sig) => assert!(verify_signing_root(&expected_pk, &root, &sig)),
        other => panic!("expected Signature after encrypted import, got {other:?}"),
    }
}

#[test]
fn adversarial_rt02_unauthenticated_large_cmd_admin_rejected_pre_decode() {
    use ed25519_dalek::Signer;

    let (mut engine, admin_sk, mut rng, _import_pk) = setup_engine("rt02_pre_decode_auth");

    // Helper building a V3 framed CMD_ADMIN packet with arbitrary raw action bytes (even un-decodable garbage!)
    // Framed layout: TZS1(4) || ver(1) || nonce(8) || sig_count(1) || [signer_index(1) || sig(64)] * sig_count || raw_action
    let build_raw_framed = |nonce: u64, raw_action: &[u8], sig: Bytes64| -> Vec<u8> {
        let mut enc = Encoder::with_header();
        enc.write_u64(nonce);
        enc.write_u8(1); // sig_count = 1
        enc.write_u8(0); // signer_index = 0
        enc.write_fixed(&sig);
        for &b in raw_action {
            enc.write_u8(b);
        }
        enc.into_vec()
    };

    // 1. Huge (~1.8 MiB) un-decodable garbage action payload + forged Ed25519 sig at expected nonce=1:
    //    MUST fail with `UnauthorizedAdmin` (NOT `WireDecodeFailed`!), proving RT-02 verifies the
    //    SHA-256 pre-hash + Ed25519 signature BEFORE allocating/decoding `AdminAction`!
    let huge_garbage = vec![0xFEu8; 1_800_000];
    let forged_large = build_raw_framed(1, &huge_garbage, [0xAA; 64]);
    let out_forged = engine.dispatch_command(CMD_ADMIN, &forged_large, &mut rng);
    let dec_forged: TaResult<AdminResponse> = TaResult::from_framed_bytes(&out_forged).unwrap();
    assert_eq!(
        dec_forged,
        TaResult::Err(TaErrorCode::UnauthorizedAdmin),
        "RT-02: forged large CMD_ADMIN must reject with UnauthorizedAdmin pre-decode!"
    );

    // 2. Stale/future nonce + garbage payload -> MUST reject with InvalidAdminNonce pre-decode!
    let stale_large = build_raw_framed(0, &huge_garbage, [0xBB; 64]);
    let out_stale = engine.dispatch_command(CMD_ADMIN, &stale_large, &mut rng);
    let dec_stale: TaResult<AdminResponse> = TaResult::from_framed_bytes(&out_stale).unwrap();
    assert_eq!(
        dec_stale,
        TaResult::Err(TaErrorCode::InvalidAdminNonce),
        "RT-02: stale nonce must reject with InvalidAdminNonce pre-decode!"
    );

    // 3. Valid Ed25519 signature (TZ-SIGNER-ADMIN-V2 SHA-256 pre-hash) over un-decodable action bytes:
    //    passes auth and THEN cleanly returns WireDecodeFailed without advancing admin_nonce!
    let bad_action_bytes = [0xFFu8; 128];
    let digest = compute_admin_signing_digest(&GVR_LOCKED, 1, &bad_action_bytes);
    let real_sig = admin_sk.sign(&digest).to_bytes();
    let authed_garbage = build_raw_framed(1, &bad_action_bytes, real_sig);
    let out_authed = engine.dispatch_command(CMD_ADMIN, &authed_garbage, &mut rng);
    let dec_authed: TaResult<AdminResponse> = TaResult::from_framed_bytes(&out_authed).unwrap();
    assert_eq!(dec_authed, TaResult::Err(TaErrorCode::WireDecodeFailed));
    assert_eq!(engine.handle_get_status().unwrap().admin_nonce, 0);
}

#[test]
fn adversarial_rt03_3_object_rpmb_split_zero_hot_vault_writes_and_crash_recovery() {
    let (mut engine, admin_sk, mut rng, import_pk) = setup_engine("rt03_split_rpmb");

    // 1. Import 16 encrypted validator keys and confirm secret bytes NEVER touch `sdir` or `swm`!
    let mut sks = Vec::with_capacity(16);
    let mut pks = Vec::with_capacity(16);
    for i in 1u64..=16 {
        let sk = make_valid_secret_key(i as u8);
        let eph = [i as u8; 32];
        let env = build_encrypted_import_command(&admin_sk, &GVR_LOCKED, i, &import_pk, &eph, &sk);
        match engine.handle_admin(env, &mut rng).unwrap() {
            AdminResponse::KeyImported { pubkey } => {
                sks.push(sk);
                pks.push(pubkey);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    // Check compact swm size == 41 + 16*25 + 32 = 473 bytes and ZERO secret key bytes in sdir/swm.
    let sdir_raw = fs::read(engine.storage().slot_path(StorageSlot::SlashingDir)).unwrap();
    let swm_raw = fs::read(engine.storage().slot_path(StorageSlot::SlashingWatermarks)).unwrap();
    assert_eq!(swm_raw.len(), 41 + 16 * 25 + 32);
    for sk in &sks {
        assert!(!sdir_raw.windows(32).any(|w| w == sk));
        assert!(!swm_raw.windows(32).any(|w| w == sk));
    }

    // 2. Run 5 consecutive Group-Commit signing rounds: ONLY `swm` is written; vault & sdir writes == 0!
    let vault_before = engine.storage().vault_commits;
    let sdir_before = engine.storage().sdir_commits;
    let swm_before = engine.storage().swm_commits;
    for round in 1u64..=5 {
        let items: Vec<SignRequestItem> = pks
            .iter()
            .map(|&pk| SignRequestItem {
                pubkey: pk,
                expected_signing_root: None,
                payload: make_attestation_payload(GVR_LOCKED, round * 32, round, round + 1),
            })
            .collect();
        let resp = engine
            .handle_sign_batch(SignBatchRequest { items })
            .expect("hot-path batch succeeds");
        assert!(resp
            .results
            .iter()
            .all(|r| matches!(r, SignItemResult::Signature(_))));
    }
    assert_eq!(engine.storage().swm_commits, swm_before + 5);
    assert_eq!(
        engine.storage().vault_commits,
        vault_before,
        "RT-03 VIOLATION: CMD_SIGN_BATCH wrote to cold Vault!"
    );
    assert_eq!(
        engine.storage().sdir_commits,
        sdir_before,
        "RT-03 VIOLATION: CMD_SIGN_BATCH wrote to cold SlashingDir!"
    );

    // 3. Mid-admin crash injection: fail Vault write AFTER sdir+swm wrote key #17!
    engine.storage_mut().fail_next_slot = Some(StorageSlot::Vault);
    let gen17 = sign_admin_command(&admin_sk, &GVR_LOCKED, 17, AdminAction::GenerateKey);
    assert_eq!(
        engine.handle_admin(gen17, &mut rng),
        Err(TaErrorCode::StorageFailure)
    );

    // Drop & cold-reopen from disk -> crash recovery MUST preserve all 16 keys, nonce=16, and watermarks!
    engine.storage_mut().keep_on_drop();
    let dir = engine.storage().dir();
    drop(engine);

    let mut recovered = SignerEngine::open(FileBackedStorage::reopen_dir(dir.clone()))
        .expect("RT-03 crash recovery after interrupted admin Vault commit must succeed");
    assert_eq!(recovered.handle_get_status().unwrap().admin_nonce, 16);
    assert_eq!(recovered.handle_get_pubkeys().unwrap().pubkeys.len(), 16);
    // Watermark (5 -> 6) MUST still block double vote!
    let dup = recovered
        .handle_sign_batch(SignBatchRequest {
            items: vec![SignRequestItem {
                pubkey: pks[0],
                expected_signing_root: None,
                payload: make_attestation_payload(GVR_LOCKED, 160, 5, 6),
            }],
        })
        .unwrap();
    assert_eq!(
        dup.results[0],
        SignItemResult::Error(SignErrorCode::SlashingTargetEpochTooLow)
    );

    // 4. Corrupt Vault -> open MUST fail closed; corrupt SlashingDir -> open MUST fail closed;
    //    delete Vault while swm has non-empty watermarks -> open MUST fail closed (cannot re-init!).
    recovered.storage_mut().keep_on_drop();
    let vault_path = recovered.storage().slot_path(StorageSlot::Vault);
    let sdir_path = recovered.storage().slot_path(StorageSlot::SlashingDir);
    drop(recovered);

    let vault_orig = fs::read(&vault_path).unwrap();
    let mut vault_corrupt = vault_orig.clone();
    vault_corrupt[10] ^= 0x01;
    fs::write(&vault_path, &vault_corrupt).unwrap();
    assert!(matches!(
        SignerEngine::open(FileBackedStorage::reopen_dir_keep(dir.clone())),
        Err(TaErrorCode::StorageFailure)
    ));
    fs::write(&vault_path, &vault_orig).unwrap();

    let sdir_orig = fs::read(&sdir_path).unwrap();
    let mut sdir_corrupt = sdir_orig.clone();
    sdir_corrupt[10] ^= 0x01;
    fs::write(&sdir_path, &sdir_corrupt).unwrap();
    assert!(matches!(
        SignerEngine::open(FileBackedStorage::reopen_dir_keep(dir.clone())),
        Err(TaErrorCode::StorageFailure)
    ));
    fs::write(&sdir_path, &sdir_orig).unwrap();

    // Deleting Vault while non-empty watermarks exist in swm MUST fail closed (never allow re-init wipe)!
    fs::remove_file(&vault_path).unwrap();
    assert!(
        matches!(
            SignerEngine::open(FileBackedStorage::reopen_dir(dir)),
            Err(TaErrorCode::StorageFailure)
        ),
        "RT-03: missing Vault with non-empty swm watermarks MUST fail closed!"
    );
}

#[test]
fn adversarial_rt06_export_import_over_1024_slashing_records() {
    let (mut engine, admin_sk, mut rng, import_pk) = setup_engine("rt06_over_1024_records");

    const N_RECORDS: usize = 1500;
    let target_sk = make_valid_secret_key(0x7E);
    let target_pk = BlsSecretKey::from_bytes(&target_sk)
        .unwrap()
        .public_key()
        .unwrap();

    let mut data = Vec::with_capacity(N_RECORDS);
    for i in 0..N_RECORDS {
        let pubkey = if i == 1499 {
            target_pk
        } else {
            let mut pk = [0u8; 48];
            pk[0..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            pk[47] = 0xAA;
            pk
        };
        data.push(InterchangeValidatorData {
            pubkey,
            signed_blocks: vec![InterchangeSignedBlock {
                slot: 1000 + i as u64,
                signing_root: None,
            }],
            signed_attestations: vec![InterchangeSignedAttestation {
                source_epoch: 100 + i as u64,
                target_epoch: 101 + i as u64,
                signing_root: None,
            }],
        });
    }

    // 1. Import 1,500 records (> old 1,024 limit) through framed `CMD_ADMIN` wire roundtrip.
    let imp_env = sign_admin_command(
        &admin_sk,
        &GVR_LOCKED,
        1,
        AdminAction::ImportSlashingInterchange(InterchangeData {
            format_version: 5,
            genesis_validators_root: GVR_LOCKED,
            data,
        }),
    );
    let imp_out = engine.dispatch_command(CMD_ADMIN, &imp_env.to_framed_bytes(), &mut rng);
    let imp_dec: TaResult<AdminResponse> = TaResult::from_framed_bytes(&imp_out).unwrap();
    assert_eq!(
        imp_dec,
        TaResult::Ok(AdminResponse::InterchangeImported {
            contains_slashable_data: false
        })
    );

    // 2. Export all 1,500 records through framed `CMD_ADMIN(ExportSlashingWatermarks)`.
    let exp_env = sign_admin_command(
        &admin_sk,
        &GVR_LOCKED,
        2,
        AdminAction::ExportSlashingWatermarks,
    );
    let exp_out = engine.dispatch_command(CMD_ADMIN, &exp_env.to_framed_bytes(), &mut rng);
    let exp_dec: TaResult<AdminResponse> = TaResult::from_framed_bytes(&exp_out).unwrap();
    let exported = match exp_dec {
        TaResult::Ok(AdminResponse::WatermarksExported(ic)) => ic,
        other => panic!("expected WatermarksExported, got {other:?}"),
    };
    assert_eq!(exported.format_version, 5);
    assert_eq!(exported.genesis_validators_root, GVR_LOCKED);
    assert_eq!(exported.data.len(), N_RECORDS);

    // 3. Re-import exported 1,500 records into a brand-new engine + import `target_sk` encrypted ->
    //    prove watermark enforcement on record #1499!
    let (mut fresh, fresh_admin_sk, mut fresh_rng, fresh_import_pk) =
        setup_engine("rt06_reimport_1500");
    let reimp_ic = sign_admin_command(
        &fresh_admin_sk,
        &GVR_LOCKED,
        1,
        AdminAction::ImportSlashingInterchange(exported),
    );
    assert_eq!(
        fresh.handle_admin(reimp_ic, &mut fresh_rng).unwrap(),
        AdminResponse::InterchangeImported {
            contains_slashable_data: false
        }
    );
    let reimp_key = build_encrypted_import_command(
        &fresh_admin_sk,
        &GVR_LOCKED,
        2,
        &fresh_import_pk,
        &[0xB1; 32],
        &target_sk,
    );
    assert_eq!(
        fresh.handle_admin(reimp_key, &mut fresh_rng).unwrap(),
        AdminResponse::KeyImported { pubkey: target_pk }
    );

    let check = fresh
        .handle_sign_batch(SignBatchRequest {
            items: vec![
                // Old slot 2499 & old att (1599 -> 1600) MUST fail with SlashingViolation!
                SignRequestItem {
                    pubkey: target_pk,
                    expected_signing_root: None,
                    payload: make_block_v2_payload(GVR_LOCKED, 1000 + 1499),
                },
                SignRequestItem {
                    pubkey: target_pk,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_LOCKED, 51_200, 100 + 1499, 101 + 1499),
                },
                // Strictly advancing slot 2500 & att (1599 -> 1601) MUST succeed!
                SignRequestItem {
                    pubkey: target_pk,
                    expected_signing_root: None,
                    payload: make_block_v2_payload(GVR_LOCKED, 1000 + 1500),
                },
                SignRequestItem {
                    pubkey: target_pk,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_LOCKED, 51_232, 100 + 1499, 102 + 1499),
                },
            ],
        })
        .unwrap();
    assert_eq!(
        check.results[0],
        SignItemResult::Error(SignErrorCode::SlashingBlockSlotTooLow)
    );
    assert_eq!(
        check.results[1],
        SignItemResult::Error(SignErrorCode::SlashingTargetEpochTooLow)
    );
    assert!(matches!(check.results[2], SignItemResult::Signature(_)));
    assert!(matches!(check.results[3], SignItemResult::Signature(_)));
    let _ = import_pk;
}

#[test]
fn adversarial_rt2_01_live_ta_partial_admin_commit_zero_slashing_desync() {
    let (mut engine, admin_sk, mut rng, _import_pk) = setup_engine("rt2_01_live_desync");

    // Generate two validator keys K1 and K2 (nonces 1 & 2).
    let pk1 = match engine
        .handle_admin(
            sign_admin_command(&admin_sk, &GVR_LOCKED, 1, AdminAction::GenerateKey),
            &mut rng,
        )
        .unwrap()
    {
        AdminResponse::KeyGenerated { pubkey } => pubkey,
        _ => unreachable!(),
    };
    let pk2 = match engine
        .handle_admin(
            sign_admin_command(&admin_sk, &GVR_LOCKED, 2, AdminAction::GenerateKey),
            &mut rng,
        )
        .unwrap()
    {
        AdminResponse::KeyGenerated { pubkey } => pubkey,
        _ => unreachable!(),
    };

    // Establish initial watermark on K1: attestation (10 -> 11), block slot 100.
    let init_sign = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![
                SignRequestItem {
                    pubkey: pk1,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_LOCKED, 352, 10, 11),
                },
                SignRequestItem {
                    pubkey: pk1,
                    expected_signing_root: None,
                    payload: make_block_v2_payload(GVR_LOCKED, 100),
                },
            ],
        })
        .unwrap();
    assert!(matches!(init_sign.results[0], SignItemResult::Signature(_)));
    assert!(matches!(init_sign.results[1], SignItemResult::Signature(_)));

    // --- Scenario A: ImportSlashingInterchange commits `swm` (target=500, slot=5000),
    //                 then `Vault` commit fails (`StorageFailure`)! ---
    engine.storage_mut().fail_next_slot = Some(StorageSlot::Vault);
    let ic_env = sign_admin_command(
        &admin_sk,
        &GVR_LOCKED,
        3,
        AdminAction::ImportSlashingInterchange(InterchangeData {
            format_version: 5,
            genesis_validators_root: GVR_LOCKED,
            data: vec![InterchangeValidatorData {
                pubkey: pk1,
                signed_blocks: vec![InterchangeSignedBlock {
                    slot: 5000,
                    signing_root: None,
                }],
                signed_attestations: vec![InterchangeSignedAttestation {
                    source_epoch: 499,
                    target_epoch: 500,
                    signing_root: None,
                }],
            }],
        }),
    );
    assert_eq!(
        engine.handle_admin(ic_env, &mut rng),
        Err(TaErrorCode::StorageFailure)
    );

    // CRITICAL RT2-01 PROOF (WITHOUT REOPENING LIVE ENGINE!):
    // In-memory `state.slashing` MUST reflect durable `swm` (slot=5000, att 499->500).
    // Submitting slashable slot 101 or att (11->101) MUST return SlashingViolation (NEVER sign & NEVER
    // regress durable `swm` backward from 500 -> 101!).
    let attack_live = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![
                SignRequestItem {
                    pubkey: pk1,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_LOCKED, 3232, 11, 101),
                },
                SignRequestItem {
                    pubkey: pk1,
                    expected_signing_root: None,
                    payload: make_block_v2_payload(GVR_LOCKED, 101),
                },
                // Strictly advancing beyond imported 5000 / (499->500) MUST still succeed!
                SignRequestItem {
                    pubkey: pk1,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_LOCKED, 16032, 499, 501),
                },
                SignRequestItem {
                    pubkey: pk1,
                    expected_signing_root: None,
                    payload: make_block_v2_payload(GVR_LOCKED, 5001),
                },
            ],
        })
        .unwrap();
    assert_eq!(
        attack_live.results[0],
        SignItemResult::Error(SignErrorCode::SlashingSourceEpochTooLow),
        "RT2-01 BLOCKER: live TA allowed slashable att 11->101 after partial ImportSlashingInterchange!"
    );
    assert_eq!(
        attack_live.results[1],
        SignItemResult::Error(SignErrorCode::SlashingBlockSlotTooLow),
        "RT2-01 BLOCKER: live TA allowed slashable block slot 101 after partial ImportSlashingInterchange!"
    );
    assert!(matches!(
        attack_live.results[2],
        SignItemResult::Signature(_)
    ));
    assert!(matches!(
        attack_live.results[3],
        SignItemResult::Signature(_)
    ));

    // --- Scenario B: DisableKey commits tombstone to `swm`, then `Vault` commit fails! ---
    // Live TA MUST immediately fail closed (UnknownPubkey) for tombstoned K2 without reboot!
    engine.storage_mut().fail_next_slot = Some(StorageSlot::Vault);
    let dis_env = sign_admin_command(
        &admin_sk,
        &GVR_LOCKED,
        3,
        AdminAction::DisableKey { pubkey: pk2 },
    );
    assert_eq!(
        engine.handle_admin(dis_env, &mut rng),
        Err(TaErrorCode::StorageFailure)
    );
    let post_dis_sign = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![SignRequestItem {
                pubkey: pk2,
                expected_signing_root: None,
                payload: make_attestation_payload(GVR_LOCKED, 64, 1, 2),
            }],
        })
        .unwrap();
    assert_eq!(
        post_dis_sign.results[0],
        SignItemResult::Error(SignErrorCode::UnknownPubkey),
        "RT2-01 BLOCKER: live TA signed with tombstoned key K2 after partial DisableKey!"
    );

    // --- Scenario C: GenerateKey commits `sdir`, then `swm` commit fails! ---
    // Live TA MUST reload `state.slashing` from `decode_split(sdir, swm)` so subsequent signing on K1
    // keeps `sdir` & `swm` aligned and survives cold reboot cleanly!
    engine.storage_mut().fail_next_slot = Some(StorageSlot::SlashingWatermarks);
    let gen3 = sign_admin_command(&admin_sk, &GVR_LOCKED, 3, AdminAction::GenerateKey);
    assert_eq!(
        engine.handle_admin(gen3, &mut rng),
        Err(TaErrorCode::StorageFailure)
    );
    let post_sdir_sign = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![SignRequestItem {
                pubkey: pk1,
                expected_signing_root: None,
                payload: make_block_v2_payload(GVR_LOCKED, 5002),
            }],
        })
        .unwrap();
    assert!(
        matches!(post_sdir_sign.results[0], SignItemResult::Signature(_)),
        "RT2-01: live TA must remain consistent after partial sdir commit"
    );

    // Cold reopen MUST succeed and preserve 5002 block watermark & K2 tombstone!
    engine.storage_mut().keep_on_drop();
    let dir = engine.storage().dir();
    drop(engine);
    let mut reopened = SignerEngine::open(FileBackedStorage::reopen_dir(dir))
        .expect("cold reopen after partial admin commits must succeed");
    let after_reopen = reopened
        .handle_sign_batch(SignBatchRequest {
            items: vec![
                SignRequestItem {
                    pubkey: pk1,
                    expected_signing_root: None,
                    payload: make_block_v2_payload(GVR_LOCKED, 5002),
                },
                SignRequestItem {
                    pubkey: pk2,
                    expected_signing_root: None,
                    payload: make_attestation_payload(GVR_LOCKED, 96, 2, 3),
                },
            ],
        })
        .unwrap();
    assert_eq!(
        after_reopen.results[0],
        SignItemResult::Error(SignErrorCode::SlashingBlockSlotTooLow)
    );
    assert_eq!(
        after_reopen.results[1],
        SignItemResult::Error(SignErrorCode::UnknownPubkey)
    );
}

#[test]
fn adversarial_360_lr03_deposit_and_vr_pubkey_policy_locks() {
    let (mut engine, admin_sk, mut rng, _import_pk) = setup_engine("lr03_deposit_vr_policy");

    let pk = match engine
        .handle_admin(
            sign_admin_command(&admin_sk, &GVR_LOCKED, 1, AdminAction::GenerateKey),
            &mut rng,
        )
        .unwrap()
    {
        AdminResponse::KeyGenerated { pubkey } => pubkey,
        _ => unreachable!(),
    };
    let other_pk = [0x99u8; 48];

    let make_deposit = |dep_pk: Bytes48, gfv: Version| SigningPayload::Deposit {
        deposit: DepositSigningData {
            pubkey: dep_pk,
            withdrawal_credentials: [0x01; 32],
            amount: 32_000_000_000,
            genesis_fork_version: gfv,
        },
    };
    let make_vr = |vr_pk: Bytes48| SigningPayload::ValidatorRegistration {
        validator_registration: ValidatorRegistration {
            fee_recipient: FEE_ALLOWED,
            gas_limit: 30_000_000,
            timestamp: 1_700_000_000,
            pubkey: vr_pk,
        },
    };

    // 1. Default fail-closed policy (`allow_deposit == false`) MUST reject DEPOSIT even with matching
    //    pubkey & genesis_fork_version, and MUST reject VALIDATOR_REGISTRATION with mismatched inner pubkey!
    let r_locked = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_deposit(pk, GENESIS_FORK_VERSION),
                },
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_vr(other_pk),
                },
            ],
        })
        .unwrap();
    assert_eq!(
        r_locked.results[0],
        SignItemResult::Error(SignErrorCode::PolicyDepositDisabled),
        "LR-03: DEPOSIT must be denied by default (allow_deposit == false)"
    );
    assert_eq!(
        r_locked.results[1],
        SignItemResult::Error(SignErrorCode::PolicyPayloadPubkeyMismatch),
        "LR-03: VALIDATOR_REGISTRATION with inner pubkey != signing pubkey must be rejected"
    );

    // 2. Unlock `allow_deposit = true` via signed CMD_ADMIN(UpdatePolicy).
    let mut unlocked = locked_policy();
    unlocked.allow_deposit = true;
    assert_eq!(
        engine
            .handle_admin(
                sign_admin_command(
                    &admin_sk,
                    &GVR_LOCKED,
                    2,
                    AdminAction::UpdatePolicy(unlocked)
                ),
                &mut rng,
            )
            .unwrap(),
        AdminResponse::PolicyUpdated
    );

    let ctx = SigningContext {
        preset: NetworkPreset::Mainnet,
        genesis_fork_version: GENESIS_FORK_VERSION,
        capella_fork_version: Some(CAPELLA_FORK_VERSION),
    };
    let valid_dep = make_deposit(pk, GENESIS_FORK_VERSION);
    let valid_dep_root = compute_payload_signing_root(&valid_dep, &ctx).unwrap();

    // 3. Even when `allow_deposit == true`, mismatched deposit.pubkey OR mismatched genesis_fork_version
    //    MUST fail closed, while exact matching deposit succeeds & verifies via blst!
    let r_unlocked = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_deposit(other_pk, GENESIS_FORK_VERSION),
                },
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: None,
                    payload: make_deposit(pk, [0x99, 0x99, 0x99, 0x99]),
                },
                SignRequestItem {
                    pubkey: pk,
                    expected_signing_root: Some(valid_dep_root),
                    payload: valid_dep,
                },
            ],
        })
        .unwrap();
    assert_eq!(
        r_unlocked.results[0],
        SignItemResult::Error(SignErrorCode::PolicyPayloadPubkeyMismatch),
        "LR-03: DEPOSIT with mismatched inner pubkey must be rejected"
    );
    assert_eq!(
        r_unlocked.results[1],
        SignItemResult::Error(SignErrorCode::PolicyDepositForkVersionMismatch),
        "LR-03: DEPOSIT with mismatched genesis_fork_version must be rejected"
    );
    match r_unlocked.results[2] {
        SignItemResult::Signature(sig) => assert!(verify_signing_root(&pk, &valid_dep_root, &sig)),
        other => panic!("expected valid DEPOSIT Signature, got {other:?}"),
    }
}

#[test]
fn adversarial_360_lr09_rotate_admin_and_import_keys() {
    let (mut engine, old_admin_sk, mut rng, old_import_pk) = setup_engine("lr09_key_rotation");
    let (new_admin_sk, new_admin_pk) = ed25519_keypair([0x88; 32]);

    // 1. RotateAdminSet MUST reject weak/small-order Ed25519 identity point without advancing nonce.
    let mut weak_pk = [0u8; 32];
    weak_pk[0] = 1;
    assert_eq!(
        engine.handle_admin(
            sign_admin_command(
                &old_admin_sk,
                &GVR_LOCKED,
                1,
                AdminAction::RotateAdminSet(AdminPolicy::single(weak_pk)),
            ),
            &mut rng,
        ),
        Err(TaErrorCode::InvalidPolicy)
    );
    assert_eq!(engine.handle_get_status().unwrap().admin_nonce, 0);

    // 2. RotateAdminSet to valid new Ed25519 pubkey succeeds (nonce=1).
    let rotated_policy = AdminPolicy::single(new_admin_pk);
    assert_eq!(
        engine
            .handle_admin(
                sign_admin_command(
                    &old_admin_sk,
                    &GVR_LOCKED,
                    1,
                    AdminAction::RotateAdminSet(rotated_policy.clone()),
                ),
                &mut rng,
            )
            .unwrap(),
        AdminResponse::AdminSetRotated(rotated_policy)
    );

    // 3. Old admin key MUST immediately be rejected; new admin key succeeds!
    assert_eq!(
        engine.handle_admin(
            sign_admin_command(&old_admin_sk, &GVR_LOCKED, 2, AdminAction::GenerateKey),
            &mut rng,
        ),
        Err(TaErrorCode::UnauthorizedAdmin)
    );

    // 4. RotateImportKey with new admin key (nonce=2) produces a fresh non-zero X25519 pubkey.
    let new_import_pk = match engine
        .handle_admin(
            sign_admin_command(&new_admin_sk, &GVR_LOCKED, 2, AdminAction::RotateImportKey),
            &mut rng,
        )
        .unwrap()
    {
        AdminResponse::ImportKeyRotated { new_import_pubkey } => new_import_pubkey,
        other => panic!("expected ImportKeyRotated, got {other:?}"),
    };
    assert_ne!(new_import_pk, [0u8; 32]);
    assert_ne!(new_import_pk, old_import_pk);
    assert_eq!(
        engine.handle_get_status().unwrap().import_pubkey,
        new_import_pk
    );

    // 5. Cold reboot persistence check for both rotated admin_pubkey & rotated import_pubkey!
    engine.storage_mut().keep_on_drop();
    let dir = engine.storage().dir();
    drop(engine);
    let mut rebooted = SignerEngine::open(FileBackedStorage::reopen_dir(dir)).unwrap();
    assert_eq!(
        rebooted.handle_get_status().unwrap().import_pubkey,
        new_import_pk
    );
    assert_eq!(
        rebooted.handle_admin(
            sign_admin_command(&old_admin_sk, &GVR_LOCKED, 3, AdminAction::GenerateKey),
            &mut rng,
        ),
        Err(TaErrorCode::UnauthorizedAdmin)
    );

    // 6. Encrypted key sealed to OLD import_pubkey MUST fail; sealed to NEW import_pubkey MUST succeed!
    let bls_sk = make_valid_secret_key(0x5C);
    assert_eq!(
        rebooted.handle_admin(
            build_encrypted_import_command(
                &new_admin_sk,
                &GVR_LOCKED,
                3,
                &old_import_pk,
                &[0x41; 32],
                &bls_sk,
            ),
            &mut rng,
        ),
        Err(TaErrorCode::InvalidKeyMaterial)
    );
    let imported = rebooted
        .handle_admin(
            build_encrypted_import_command(
                &new_admin_sk,
                &GVR_LOCKED,
                3,
                &new_import_pk,
                &[0x42; 32],
                &bls_sk,
            ),
            &mut rng,
        )
        .unwrap();
    let expected_pk = BlsSecretKey::from_bytes(&bls_sk)
        .unwrap()
        .public_key()
        .unwrap();
    assert_eq!(
        imported,
        AdminResponse::KeyImported {
            pubkey: expected_pk
        }
    );
}

#[test]
fn adversarial_360_rt4_01_02_05_06_vault_tail_short_buffer_preset_prune() {
    let (mut engine, admin_sk, mut rng, _import_pk) = setup_engine("rt4_01_02_05_06");

    // Generate 6 validator keys (nonces 1..=6).
    let mut pks = Vec::new();
    for nonce in 1..=6u64 {
        match engine
            .handle_admin(
                sign_admin_command(&admin_sk, &GVR_LOCKED, nonce, AdminAction::GenerateKey),
                &mut rng,
            )
            .unwrap()
        {
            AdminResponse::KeyGenerated { pubkey } => pks.push(pubkey),
            _ => unreachable!(),
        }
    }

    // --- RT4-02: Pre-commit `dispatch_command_bounded` ShortBuffer guard ---
    // 1. CMD_SIGN_BATCH with undersized output buffer (8 bytes) MUST fail BEFORE commit_slot!
    let swm_before = engine.storage().swm_commits;
    let sign_req = SignBatchRequest {
        items: vec![SignRequestItem {
            pubkey: pks[0],
            expected_signing_root: None,
            payload: make_attestation_payload(GVR_LOCKED, 320, 9, 10),
        }],
    };
    let short_sign =
        engine.dispatch_command_bounded(CMD_SIGN_BATCH, &sign_req.to_framed_bytes(), 8, &mut rng);
    assert!(
        short_sign.is_err(),
        "RT4-02: undersized buffer must return Err(required_len)"
    );
    assert_eq!(
        engine.storage().swm_commits,
        swm_before,
        "RT4-02: ShortBuffer must NOT commit slashing watermark to RPMB!"
    );
    // Exact same attestation with sufficient buffer MUST now succeed (watermark was NOT burned)!
    let ok_sign_bytes = engine
        .dispatch_command_bounded(
            CMD_SIGN_BATCH,
            &sign_req.to_framed_bytes(),
            MAX_SIGN_BATCH_RESPONSE_FRAMED_LEN,
            &mut rng,
        )
        .expect("sufficient buffer succeeds");
    let ok_sign: TaResult<SignBatchResponse> = TaResult::from_framed_bytes(&ok_sign_bytes).unwrap();
    assert!(matches!(
        ok_sign,
        TaResult::Ok(ref r) if matches!(r.results[0], SignItemResult::Signature(_))
    ));

    // 2. CMD_ADMIN(GenerateKey & ExportSlashingWatermarks) with tiny buffer MUST fail BEFORE vault commit!
    let vault_before = engine.storage().vault_commits;
    let gen_framed =
        sign_admin_command(&admin_sk, &GVR_LOCKED, 7, AdminAction::GenerateKey).to_framed_bytes();
    assert!(engine
        .dispatch_command_bounded(CMD_ADMIN, &gen_framed, 8, &mut rng)
        .is_err());
    let exp_framed = sign_admin_command(
        &admin_sk,
        &GVR_LOCKED,
        7,
        AdminAction::ExportSlashingWatermarks,
    )
    .to_framed_bytes();
    assert!(engine
        .dispatch_command_bounded(CMD_ADMIN, &exp_framed, 32, &mut rng)
        .is_err());
    assert_eq!(engine.storage().vault_commits, vault_before);
    assert_eq!(engine.handle_get_status().unwrap().admin_nonce, 6);

    // --- RT4-05: Strict locked `NetworkPreset` bitvector length enforcement ---
    let bad_sync_contrib = SigningPayload::SyncCommitteeContributionAndProof {
        fork_info: default_fork_info(GVR_LOCKED),
        contribution_and_proof: Box::new(ContributionAndProof {
            aggregator_index: 1,
            contribution: SyncCommitteeContribution {
                slot: 100,
                beacon_block_root: [0x11; 32],
                subcommittee_index: 0,
                aggregation_bits: vec![0x24], // 1 byte (Minimal) on Mainnet engine (expects 16 bytes)!
                signature: [0x22; 96],
            },
            selection_proof: [0x33; 96],
        }),
    };
    let bad_altair_blk = SigningPayload::BlockV2 {
        fork_info: default_fork_info(GVR_LOCKED),
        version: ForkName::Altair,
        block: BlockV2Data::Altair(Box::new(BeaconBlockAltair {
            slot: 200,
            proposer_index: 1,
            parent_root: [0; 32],
            state_root: [0; 32],
            body: BeaconBlockBodyAltair {
                base: BeaconBlockBodyPhase0 {
                    randao_reveal: [0; 96],
                    eth1_data: Eth1Data {
                        deposit_root: [0; 32],
                        deposit_count: 0,
                        block_hash: [0; 32],
                    },
                    graffiti: [0; 32],
                    proposer_slashings: vec![],
                    attester_slashings: vec![],
                    attestations: vec![],
                    deposits: vec![],
                    voluntary_exits: vec![],
                },
                sync_aggregate: SyncAggregate {
                    sync_committee_bits: vec![0xFF; 4], // 4 bytes (Minimal) on Mainnet (expects 64 bytes)!
                    sync_committee_signature: [0; 96],
                },
            },
        })),
    };
    let preset_resp = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![
                SignRequestItem {
                    pubkey: pks[0],
                    expected_signing_root: None,
                    payload: bad_sync_contrib,
                },
                SignRequestItem {
                    pubkey: pks[0],
                    expected_signing_root: None,
                    payload: bad_altair_blk,
                },
            ],
        })
        .unwrap();
    assert_eq!(
        preset_resp.results[0],
        SignItemResult::Error(SignErrorCode::InvalidRequest),
        "RT4-05: Minimal 1-byte SyncCommitteeContribution bitvector must fail on Mainnet"
    );
    assert_eq!(
        preset_resp.results[1],
        SignItemResult::Error(SignErrorCode::InvalidRequest),
        "RT4-05: Minimal 4-byte SyncAggregate bitvector must fail on Mainnet"
    );

    // --- RT4-06: Partial DisableKey orphaned key auto-pruned on next CMD_ADMIN ---
    engine.storage_mut().fail_next_slot = Some(StorageSlot::Vault);
    assert_eq!(
        engine.handle_admin(
            sign_admin_command(
                &admin_sk,
                &GVR_LOCKED,
                7,
                AdminAction::DisableKey { pubkey: pks[5] }
            ),
            &mut rng,
        ),
        Err(TaErrorCode::StorageFailure)
    );
    // Next successful admin op (UpdatePolicy at nonce=7) MUST auto-prune tombstoned pks[5] from vault!
    assert_eq!(
        engine
            .handle_admin(
                sign_admin_command(
                    &admin_sk,
                    &GVR_LOCKED,
                    7,
                    AdminAction::UpdatePolicy(locked_policy()),
                ),
                &mut rng,
            )
            .unwrap(),
        AdminResponse::PolicyUpdated
    );
    assert_eq!(engine.handle_get_pubkeys().unwrap().pubkeys.len(), 5);

    // --- RT4-01: Self-delimiting VaultState survives un-truncated trailing stale tail on disk ---
    // Disable 4 more keys (nonces 8..=11) so vault shrinks, then append 256 stale garbage bytes!
    for (idx, nonce) in (1..=4usize).zip(8..=11u64) {
        assert_eq!(
            engine
                .handle_admin(
                    sign_admin_command(
                        &admin_sk,
                        &GVR_LOCKED,
                        nonce,
                        AdminAction::DisableKey { pubkey: pks[idx] },
                    ),
                    &mut rng,
                )
                .unwrap(),
            AdminResponse::KeyDisabled { pubkey: pks[idx] }
        );
    }

    engine.storage_mut().keep_on_drop();
    let dir = engine.storage().dir();
    let vault_path = engine.storage().slot_path(StorageSlot::Vault);
    drop(engine);

    let vault_exact = fs::read(&vault_path).unwrap();
    let mut vault_with_tail = vault_exact.clone();
    vault_with_tail.extend_from_slice(&[0xDEu8; 256]);
    fs::write(&vault_path, &vault_with_tail).unwrap();

    // Must cleanly decode shrunk vault ignoring trailing un-truncated stale bytes!
    let reopened = SignerEngine::open(FileBackedStorage::reopen_dir_keep(dir.clone()))
        .expect("RT4-01: self-delimiting vault must ignore un-truncated stale tail bytes");
    assert_eq!(reopened.handle_get_pubkeys().unwrap().pubkeys, vec![pks[0]]);
    assert_eq!(reopened.handle_get_status().unwrap().tombstone_count, 5);
    drop(reopened);

    // Flipping 1 bit inside the actual payload MUST still fail closed!
    let mut vault_tampered = vault_with_tail;
    vault_tampered[12] ^= 0x01;
    fs::write(&vault_path, &vault_tampered).unwrap();
    assert!(matches!(
        SignerEngine::open(FileBackedStorage::reopen_dir(dir)),
        Err(TaErrorCode::StorageFailure)
    ));
}

#[test]
fn adversarial_m_of_n_multisig_2of3_3of5_and_rotate_admin_set() {
    use ed25519_dalek::Signer;

    let keys: Vec<(ed25519_dalek::SigningKey, Bytes32)> =
        (1u8..=8).map(|i| ed25519_keypair([i * 17; 32])).collect();
    let mut rng = DeterministicTestRng::new([0xC1; 32]);

    // 1. Invalid AdminPolicy configurations MUST all fail at CMD_INIT with InvalidPolicy.
    let mut weak_pk = [0u8; 32];
    weak_pk[0] = 1;
    let bad_policies = vec![
        AdminPolicy {
            threshold: 0,
            signers: vec![keys[0].1],
        },
        AdminPolicy {
            threshold: 2,
            signers: vec![keys[0].1],
        },
        AdminPolicy {
            threshold: 1,
            signers: vec![],
        },
        AdminPolicy {
            threshold: 4,
            signers: keys.iter().map(|k| k.1).collect(), // 8 > MAX_ADMIN_SIGNERS (7)
        },
        AdminPolicy {
            threshold: 2,
            signers: vec![keys[0].1, keys[0].1], // duplicate signer pubkey
        },
        AdminPolicy {
            threshold: 1,
            signers: vec![keys[0].1, weak_pk], // weak torsion key
        },
    ];
    for (i, bp) in bad_policies.into_iter().enumerate() {
        let mut eng =
            SignerEngine::open(FileBackedStorage::new_temp(&format!("bad_pol_{i}"))).expect("open");
        assert_eq!(
            eng.handle_init(
                InitRequest {
                    genesis_validators_root: GVR_LOCKED,
                    genesis_fork_version: GENESIS_FORK_VERSION,
                    admin_policy: bp,
                    initial_policy: locked_policy(),
                },
                &mut rng,
            ),
            Err(TaErrorCode::InvalidPolicy),
            "bad AdminPolicy[{i}] must be rejected"
        );
    }

    // 2. Initialize a real 2-of-3 multisig TA.
    let policy_2of3 = AdminPolicy {
        threshold: 2,
        signers: vec![keys[0].1, keys[1].1, keys[2].1],
    };
    let mut engine = SignerEngine::open(FileBackedStorage::new_temp("multisig_2of3")).unwrap();
    engine
        .handle_init(
            InitRequest {
                genesis_validators_root: GVR_LOCKED,
                genesis_fork_version: GENESIS_FORK_VERSION,
                admin_policy: policy_2of3.clone(),
                initial_policy: locked_policy(),
            },
            &mut rng,
        )
        .expect("2-of-3 init succeeds");
    let st = engine.handle_get_status().unwrap();
    assert_eq!(st.admin_threshold, 2);
    assert_eq!(st.admin_pubkeys, policy_2of3.signers);

    // 3. Below-threshold (1-of-3), duplicate signer_index ([0, 0]), OOB signer_index (3),
    //    and 1-valid + 1-forged MUST ALL fail with UnauthorizedAdmin without advancing nonce!
    let sig_1of3 =
        sign_admin_command_multisig(&[(0, &keys[0].0)], &GVR_LOCKED, 1, AdminAction::GenerateKey);
    assert_eq!(
        engine.handle_admin(sig_1of3, &mut rng),
        Err(TaErrorCode::UnauthorizedAdmin)
    );

    let sig_dup = sign_admin_command_multisig(
        &[(0, &keys[0].0), (0, &keys[0].0)],
        &GVR_LOCKED,
        1,
        AdminAction::GenerateKey,
    );
    assert_eq!(
        engine.handle_admin(sig_dup, &mut rng),
        Err(TaErrorCode::UnauthorizedAdmin),
        "duplicate signer_index must NEVER satisfy quorum!"
    );

    let sig_oob = sign_admin_command_multisig(
        &[(0, &keys[0].0), (3, &keys[3].0)],
        &GVR_LOCKED,
        1,
        AdminAction::GenerateKey,
    );
    assert_eq!(
        engine.handle_admin(sig_oob, &mut rng),
        Err(TaErrorCode::UnauthorizedAdmin)
    );

    let mut sig_partial_bad = sign_admin_command_multisig(
        &[(0, &keys[0].0), (1, &keys[1].0)],
        &GVR_LOCKED,
        1,
        AdminAction::GenerateKey,
    );
    sig_partial_bad.signatures[1].signature[0] ^= 0x01;
    assert_eq!(
        engine.handle_admin(sig_partial_bad, &mut rng),
        Err(TaErrorCode::UnauthorizedAdmin)
    );
    assert_eq!(engine.handle_get_status().unwrap().admin_nonce, 0);

    // 4. Pre-decode OOM bomb check on V3 M-of-N: 1.8 MiB garbage action with 1 valid + 1 forged sig ->
    //    MUST fail with UnauthorizedAdmin BEFORE AdminAction::decode!
    let huge_garbage = vec![0xFDu8; 1_800_000];
    let digest = compute_admin_signing_digest(&GVR_LOCKED, 1, &huge_garbage);
    let real_s0 = keys[0].0.sign(&digest).to_bytes();
    let mut raw_v3 = Encoder::with_header();
    raw_v3.write_u64(1);
    raw_v3.write_u8(2);
    raw_v3.write_u8(0);
    raw_v3.write_fixed(&real_s0);
    raw_v3.write_u8(1);
    raw_v3.write_fixed(&[0xEE; 64]);
    for &b in &huge_garbage {
        raw_v3.write_u8(b);
    }
    let out_bomb = engine.dispatch_command(CMD_ADMIN, &raw_v3.into_vec(), &mut rng);
    let dec_bomb: TaResult<AdminResponse> = TaResult::from_framed_bytes(&out_bomb).unwrap();
    assert_eq!(dec_bomb, TaResult::Err(TaErrorCode::UnauthorizedAdmin));

    // 5. Valid 2-of-3 quorums ([0, 2] and out-of-order [2, 1]) succeed!
    let ok1 = engine
        .handle_admin(
            sign_admin_command_multisig(
                &[(0, &keys[0].0), (2, &keys[2].0)],
                &GVR_LOCKED,
                1,
                AdminAction::GenerateKey,
            ),
            &mut rng,
        )
        .expect("2-of-3 [0,2] succeeds");
    assert!(matches!(ok1, AdminResponse::KeyGenerated { .. }));

    // 6. RotateAdminSet from 2-of-3 -> 3-of-5 (keys[3..8]) using [2, 1]!
    let policy_3of5 = AdminPolicy {
        threshold: 3,
        signers: vec![keys[3].1, keys[4].1, keys[5].1, keys[6].1, keys[7].1],
    };
    let rot = engine
        .handle_admin(
            sign_admin_command_multisig(
                &[(2, &keys[2].0), (1, &keys[1].0)],
                &GVR_LOCKED,
                2,
                AdminAction::RotateAdminSet(policy_3of5.clone()),
            ),
            &mut rng,
        )
        .expect("RotateAdminSet to 3-of-5 succeeds");
    assert_eq!(rot, AdminResponse::AdminSetRotated(policy_3of5.clone()));

    // 7. Cold reboot -> old 2-of-3 fails, 2-of-5 fails, 3-of-5 ([0, 2, 4] of new set = keys[3,5,7]) succeeds!
    engine.storage_mut().keep_on_drop();
    let dir = engine.storage().dir();
    drop(engine);
    let mut rebooted = SignerEngine::open(FileBackedStorage::reopen_dir(dir)).unwrap();
    let st_post = rebooted.handle_get_status().unwrap();
    assert_eq!(st_post.admin_threshold, 3);
    assert_eq!(st_post.admin_pubkeys, policy_3of5.signers);

    assert_eq!(
        rebooted.handle_admin(
            sign_admin_command_multisig(
                &[(0, &keys[0].0), (1, &keys[1].0), (2, &keys[2].0)],
                &GVR_LOCKED,
                3,
                AdminAction::GenerateKey,
            ),
            &mut rng,
        ),
        Err(TaErrorCode::UnauthorizedAdmin)
    );
    assert_eq!(
        rebooted.handle_admin(
            sign_admin_command_multisig(
                &[(0, &keys[3].0), (2, &keys[5].0)],
                &GVR_LOCKED,
                3,
                AdminAction::GenerateKey,
            ),
            &mut rng,
        ),
        Err(TaErrorCode::UnauthorizedAdmin)
    );
    let ok_3of5 = rebooted
        .handle_admin(
            sign_admin_command_multisig(
                &[(0, &keys[3].0), (2, &keys[5].0), (4, &keys[7].0)],
                &GVR_LOCKED,
                3,
                AdminAction::GenerateKey,
            ),
            &mut rng,
        )
        .expect("3-of-5 quorum succeeds after cold reboot");
    assert!(matches!(ok_3of5, AdminResponse::KeyGenerated { .. }));
}

#[test]
fn adversarial_sign_presigned_exit_eip7044_while_http_exit_locked() {
    let k0 = ed25519_keypair([0xA1; 32]);
    let k1 = ed25519_keypair([0xA2; 32]);
    let k2 = ed25519_keypair([0xA3; 32]);
    let mut rng = DeterministicTestRng::new([0xD2; 32]);

    let mut engine = SignerEngine::open(FileBackedStorage::new_temp("presigned_exit")).unwrap();
    engine
        .handle_init(
            InitRequest {
                genesis_validators_root: GVR_LOCKED,
                genesis_fork_version: GENESIS_FORK_VERSION,
                admin_policy: AdminPolicy {
                    threshold: 2,
                    signers: vec![k0.1, k1.1, k2.1],
                },
                initial_policy: locked_policy(), // allow_voluntary_exit = false, capella = CAPELLA_FORK_VERSION
            },
            &mut rng,
        )
        .unwrap();

    // Generate two keys (pk_active, pk_disabled) under 2-of-3 admin auth.
    let pk_active = match engine
        .handle_admin(
            sign_admin_command_multisig(
                &[(0, &k0.0), (1, &k1.0)],
                &GVR_LOCKED,
                1,
                AdminAction::GenerateKey,
            ),
            &mut rng,
        )
        .unwrap()
    {
        AdminResponse::KeyGenerated { pubkey } => pubkey,
        _ => unreachable!(),
    };
    let pk_disabled = match engine
        .handle_admin(
            sign_admin_command_multisig(
                &[(1, &k1.0), (2, &k2.0)],
                &GVR_LOCKED,
                2,
                AdminAction::GenerateKey,
            ),
            &mut rng,
        )
        .unwrap()
    {
        AdminResponse::KeyGenerated { pubkey } => pubkey,
        _ => unreachable!(),
    };
    engine
        .handle_admin(
            sign_admin_command_multisig(
                &[(0, &k0.0), (2, &k2.0)],
                &GVR_LOCKED,
                3,
                AdminAction::DisableKey {
                    pubkey: pk_disabled,
                },
            ),
            &mut rng,
        )
        .unwrap();

    // 1. Normal World CMD_SIGN_BATCH(VoluntaryExit) MUST fail with PolicyViolation (allow_voluntary_exit == false)!
    let http_exit = SignBatchRequest {
        items: vec![SignRequestItem {
            pubkey: pk_active,
            expected_signing_root: None,
            payload: SigningPayload::VoluntaryExit {
                fork_info: default_fork_info(GVR_LOCKED),
                voluntary_exit: VoluntaryExit {
                    epoch: 250,
                    validator_index: 42,
                },
            },
        }],
    };
    assert_eq!(
        engine.handle_sign_batch(http_exit.clone()).unwrap().results[0],
        SignItemResult::Error(SignErrorCode::PolicyVoluntaryExitDisabled)
    );

    // 2. SignPreSignedExit rejects: spoofed GVR, disabled/tombstoned key, unknown key, and undersized buffer!
    assert_eq!(
        engine.handle_admin(
            sign_admin_command_multisig(
                &[(0, &k0.0), (1, &k1.0)],
                &GVR_LOCKED,
                4,
                AdminAction::SignPreSignedExit {
                    pubkey: pk_active,
                    epoch: 250,
                    validator_index: 42,
                    fork_info: default_fork_info(GVR_SPOOF),
                },
            ),
            &mut rng,
        ),
        Err(TaErrorCode::GenesisValidatorsRootMismatch)
    );
    for bad_pk in [pk_disabled, [0x77; 48]] {
        assert_eq!(
            engine.handle_admin(
                sign_admin_command_multisig(
                    &[(0, &k0.0), (1, &k1.0)],
                    &GVR_LOCKED,
                    4,
                    AdminAction::SignPreSignedExit {
                        pubkey: bad_pk,
                        epoch: 250,
                        validator_index: 42,
                        fork_info: default_fork_info(GVR_LOCKED),
                    },
                ),
                &mut rng,
            ),
            Err(TaErrorCode::KeyNotFound)
        );
    }

    let valid_exit_env = sign_admin_command_multisig(
        &[(0, &k0.0), (2, &k2.0)],
        &GVR_LOCKED,
        4,
        AdminAction::SignPreSignedExit {
            pubkey: pk_active,
            epoch: 250,
            validator_index: 42,
            fork_info: default_fork_info(GVR_LOCKED),
        },
    );
    // RT4-02 ShortBuffer pre-commit check: tiny 16B buffer MUST reject BEFORE advancing admin_nonce!
    assert!(engine
        .dispatch_command_bounded(CMD_ADMIN, &valid_exit_env.to_framed_bytes(), 16, &mut rng)
        .is_err());
    assert_eq!(engine.handle_get_status().unwrap().admin_nonce, 3);

    // 3. Authorized 2-of-3 SignPreSignedExit succeeds with exact EIP-7044 Capella-pinned BLS signature!
    let out = engine
        .dispatch_command_bounded(
            CMD_ADMIN,
            &valid_exit_env.to_framed_bytes(),
            MAX_PRESIGNED_EXIT_RESPONSE_FRAMED_LEN,
            &mut rng,
        )
        .expect("SignPreSignedExit succeeds");
    let dec: TaResult<AdminResponse> = TaResult::from_framed_bytes(&out).unwrap();
    let (sr, sig) = match dec {
        TaResult::Ok(AdminResponse::PreSignedExit {
            pubkey,
            epoch,
            validator_index,
            signing_root,
            signature,
        }) => {
            assert_eq!(pubkey, pk_active);
            assert_eq!(epoch, 250);
            assert_eq!(validator_index, 42);
            (signing_root, signature)
        }
        other => panic!("expected PreSignedExit, got {other:?}"),
    };

    let ve_obj_root = tz_signer_core::ssz_root::hash_tree_root_voluntary_exit(&VoluntaryExit {
        epoch: 250,
        validator_index: 42,
    })
    .unwrap();
    let expected_capella_root = compute_signing_root(
        ve_obj_root,
        compute_domain(DOMAIN_VOLUNTARY_EXIT, CAPELLA_FORK_VERSION, GVR_LOCKED),
    );
    let wrong_gloas_root = compute_signing_root(
        ve_obj_root,
        compute_domain(DOMAIN_VOLUNTARY_EXIT, GLOAS_FORK_VERSION, GVR_LOCKED),
    );
    assert_eq!(sr, expected_capella_root);
    assert!(verify_signing_root(
        &pk_active,
        &expected_capella_root,
        &sig
    ));
    assert!(!verify_signing_root(&pk_active, &wrong_gloas_root, &sig));

    // 4. Normal World HTTP VOLUNTARY_EXIT MUST STILL be locked (PolicyViolation)!
    assert!(
        !engine
            .handle_get_status()
            .unwrap()
            .policy
            .allow_voluntary_exit
    );
    assert_eq!(
        engine.handle_sign_batch(http_exit).unwrap().results[0],
        SignItemResult::Error(SignErrorCode::PolicyVoluntaryExitDisabled)
    );
}
