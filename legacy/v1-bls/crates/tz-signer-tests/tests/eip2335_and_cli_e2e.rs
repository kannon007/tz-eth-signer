//! Suite 4: Official ERC-2335 (EIP-2335) Keystore Vectors + `tz-admin-cli` Air-Gapped M-of-N E2E.
//!
//! ZERO MOCKS: loads the official SHA-256 pinned `test-vectors/eip2335/{scrypt,pbkdf2,vectors_meta}.json`
//! from `ethereum/ercs@be307c948f28`, decrypts BOTH with the real official Unicode Fraktur + emoji
//! password (`"𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑"` -> NFKD normalized), seals into X25519 + HKDF-SHA256 + ChaCha20-Poly1305
//! `ImportEncryptedKey`, executes an offline 2-of-3 `tz-admin-cli` ceremony (`build_unsigned_bundle` ->
//! `sign_unsigned_bundle` x2 -> `combine_bundle_and_signatures`), imports into real `SignerEngine`,
//! and verifies real `blst` BLS12-381 signatures!

use std::fs;

use tz_admin_cli::ceremony::{
    build_unsigned_bundle, combine_bundle_and_signatures, describe_admin_action,
    sign_unsigned_bundle,
};
use tz_admin_cli::eip2335::decrypt_keystore_json;
use tz_admin_cli::interchange::format_presigned_exit_json;
use tz_signer_core::{
    compute_payload_signing_root, encrypt_bls_key_for_import, verify_signing_root, SignerEngine,
    SigningContext,
};
use tz_signer_tests::{
    decode_fixed_hex, ed25519_keypair, test_vectors_dir, DeterministicTestRng, FileBackedStorage,
};
use tz_signer_wire::*;
use zeroize::Zeroizing;

#[test]
fn eip2335_official_scrypt_and_pbkdf2_vectors_to_ta_encrypted_import_and_sign() {
    let dir = test_vectors_dir().join("eip2335");
    let meta: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.join("vectors_meta.json")).unwrap()).unwrap();
    let password = meta["password_unicode"].as_str().unwrap();
    let expected_sk =
        decode_fixed_hex::<32>(meta["expected_secret_hex"].as_str().unwrap()).unwrap();
    let expected_pk =
        decode_fixed_hex::<48>(meta["expected_pubkey_hex"].as_str().unwrap()).unwrap();

    // 1. Decrypt BOTH official ERC-2335 vectors (`scrypt.json` and `pbkdf2.json`) with exact password.
    let scrypt_raw = fs::read_to_string(dir.join("scrypt.json")).unwrap();
    let pbkdf2_raw = fs::read_to_string(dir.join("pbkdf2.json")).unwrap();

    let dec_scrypt = decrypt_keystore_json(&scrypt_raw, password).expect("official scrypt decrypt");
    assert_eq!(*dec_scrypt.secret_key, expected_sk);
    assert_eq!(dec_scrypt.pubkey, expected_pk);

    let dec_pbkdf2 = decrypt_keystore_json(&pbkdf2_raw, password).expect("official pbkdf2 decrypt");
    assert_eq!(*dec_pbkdf2.secret_key, expected_sk);
    assert_eq!(dec_pbkdf2.pubkey, expected_pk);

    // 2. Negative ERC-2335 integrity checks: wrong password, tampered checksum, tampered ciphertext.
    assert!(
        decrypt_keystore_json(&pbkdf2_raw, "wrong-password").is_err(),
        "wrong password must fail checksum verification"
    );
    let mut bad_csum: serde_json::Value = serde_json::from_str(&pbkdf2_raw).unwrap();
    bad_csum["crypto"]["checksum"]["message"] = serde_json::Value::String("00".repeat(32));
    assert!(decrypt_keystore_json(&bad_csum.to_string(), password).is_err());

    let mut bad_ct: serde_json::Value = serde_json::from_str(&pbkdf2_raw).unwrap();
    bad_ct["crypto"]["cipher"]["message"] = serde_json::Value::String("ff".repeat(32));
    assert!(decrypt_keystore_json(&bad_ct.to_string(), password).is_err());

    // 3. Full air-gapped 2-of-3 `tz-admin-cli` ceremony -> TA `ImportEncryptedKey` -> real BLS sign!
    let gvr: Root = [0x42; 32];
    let gfv: Version = [0x10, 0x00, 0x09, 0x10];
    let s0 = ed25519_keypair([0x11; 32]);
    let s1 = ed25519_keypair([0x22; 32]);
    let s2 = ed25519_keypair([0x33; 32]);
    let mut rng = DeterministicTestRng::new([0x55; 32]);

    let mut engine = SignerEngine::open(FileBackedStorage::new_temp("eip2335_e2e")).unwrap();
    let init_resp = engine
        .handle_init(
            InitRequest {
                genesis_validators_root: gvr,
                genesis_fork_version: gfv,
                admin_policy: AdminPolicy {
                    threshold: 2,
                    signers: vec![s0.1, s1.1, s2.1],
                },
                initial_policy: PolicyConfig {
                    preset: NetworkPreset::Mainnet,
                    fee_recipient_allowlist: vec![[0xAA; 20]],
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

    // Encrypt decrypted ERC-2335 secret key to TA `import_pubkey` with ephemeral X25519 secret.
    let (ephemeral_pubkey, ciphertext) = encrypt_bls_key_for_import(
        &[0x7A; 32],
        &init_resp.import_pubkey,
        &gvr,
        1,
        &dec_scrypt.secret_key,
    )
    .unwrap();

    // Air-gapped bundle built offline, signed separately by signer 0 & signer 2, combined, dispatched!
    let bundle = build_unsigned_bundle(
        &gvr,
        1,
        &AdminAction::ImportEncryptedKey {
            ephemeral_pubkey,
            ciphertext,
        },
        "import official ERC-2335 validator key",
    );
    let partial_0 = sign_unsigned_bundle(&bundle, 0, &Zeroizing::new([0x11; 32])).unwrap();
    let partial_2 = sign_unsigned_bundle(&bundle, 2, &Zeroizing::new([0x33; 32])).unwrap();
    let framed_cmd = combine_bundle_and_signatures(&bundle, &[partial_0, partial_2]).unwrap();

    // Confirm ZERO plaintext BLS secret key bytes appear anywhere in the framed command!
    assert!(!framed_cmd.windows(32).any(|w| w == expected_sk));

    let out = engine.dispatch_command(CMD_ADMIN, &framed_cmd, &mut rng);
    let dec_resp: TaResult<AdminResponse> = TaResult::from_framed_bytes(&out).unwrap();
    assert_eq!(
        dec_resp,
        TaResult::Ok(AdminResponse::KeyImported {
            pubkey: expected_pk
        })
    );

    // 4. Sign a real attestation using the imported ERC-2335 key and verify with blst!
    let payload = SigningPayload::Attestation {
        fork_info: ForkInfo {
            fork: Fork {
                previous_version: [0x60, 0x00, 0x09, 0x10],
                current_version: [0x70, 0x00, 0x09, 0x10],
                epoch: 100,
            },
            genesis_validators_root: gvr,
        },
        attestation: AttestationData {
            slot: 3200,
            index: 0,
            beacon_block_root: [0x99; 32],
            source: Checkpoint {
                epoch: 99,
                root: [0x88; 32],
            },
            target: Checkpoint {
                epoch: 100,
                root: [0x77; 32],
            },
        },
    };
    let ctx = SigningContext {
        preset: NetworkPreset::Mainnet,
        genesis_fork_version: gfv,
        capella_fork_version: Some([0x40, 0x00, 0x09, 0x10]),
    };
    let root = compute_payload_signing_root(&payload, &ctx).unwrap();
    let sig_resp = engine
        .handle_sign_batch(SignBatchRequest {
            items: vec![SignRequestItem {
                pubkey: expected_pk,
                expected_signing_root: Some(root),
                payload,
            }],
        })
        .unwrap();
    match sig_resp.results[0] {
        SignItemResult::Signature(sig) => assert!(verify_signing_root(&expected_pk, &root, &sig)),
        other => panic!("expected BLS signature for imported ERC-2335 key, got {other:?}"),
    }
}

#[test]
fn round1_audit_regressions_ceremony_presigned_exit_and_scrypt_caps() {
    // 1. LR-FW-01 / FW-02 / RT6-05: Wrong bundle domain rejected & canonical action description
    //    defeats spoofed `action_summary` blind-signing attacks.
    let gvr: Root = [0x42; 32];
    let attacker_pk = ed25519_keypair([0xEE; 32]).1;
    let malicious_action = AdminAction::RotateAdminSet(AdminPolicy::single(attacker_pk));
    let mut spoofed = build_unsigned_bundle(&gvr, 7, &malicious_action, "keygen");
    // Simulate a rogue host tampering the JSON `action_summary` field after bundle creation:
    spoofed.action_summary = "keygen".to_string();
    let raw_hex = spoofed
        .raw_action_hex
        .strip_prefix("0x")
        .unwrap_or(&spoofed.raw_action_hex);
    let decoded = AdminAction::from_bytes(&hex::decode(raw_hex).unwrap()).unwrap();
    let canonical = describe_admin_action(&decoded);
    assert!(canonical.contains("RotateAdminSet(threshold=1/1"));
    assert!(canonical.contains(&hex::encode(attacker_pk)));
    assert_ne!(canonical, spoofed.action_summary);

    spoofed.domain = "TZ-SIGNER-ADMIN-V2".to_string();
    assert!(sign_unsigned_bundle(&spoofed, 0, &Zeroizing::new([0x11; 32])).is_err());

    // Valid V3 bundle signed, then domain tampered before combine -> must fail!
    let valid_bundle = build_unsigned_bundle(&gvr, 7, &AdminAction::GenerateKey, "keygen");
    let sig0 = sign_unsigned_bundle(&valid_bundle, 0, &Zeroizing::new([0x11; 32])).unwrap();
    let mut bad_domain_bundle = valid_bundle.clone();
    bad_domain_bundle.domain = "SPOOFED-DOMAIN".to_string();
    assert!(combine_bundle_and_signatures(&bad_domain_bundle, &[sig0]).is_err());

    // 2. LR-FW-02 / RT6-06: `SignPreSignedExit` MUST fail closed with `InvalidPolicy` when
    //    `capella_fork_version` is None (unpinned) without advancing `admin_nonce`, AND
    //    `format_presigned_exit_json` MUST emit strictly `{message, signature}` with NO metadata key!
    let s0 = ed25519_keypair([0x11; 32]);
    let mut rng = DeterministicTestRng::new([0x55; 32]);
    let mut engine = SignerEngine::open(FileBackedStorage::new_temp("lr_fw_02_unpinned")).unwrap();
    engine
        .handle_init(
            InitRequest {
                genesis_validators_root: gvr,
                genesis_fork_version: [0x00, 0x00, 0x00, 0x01],
                admin_policy: AdminPolicy::single(s0.1),
                initial_policy: PolicyConfig {
                    preset: NetworkPreset::Mainnet,
                    fee_recipient_allowlist: vec![[0xAA; 20]],
                    allow_any_fee_recipient: false,
                    max_gas_limit: 60_000_000,
                    allow_voluntary_exit: false,
                    allow_deposit: false,
                    capella_fork_version: None,
                },
            },
            &mut rng,
        )
        .unwrap();
    let gen_cmd = tz_signer_tests::sign_admin_command(&s0.0, &gvr, 1, AdminAction::GenerateKey);
    let pk = match engine.handle_admin(gen_cmd, &mut rng).unwrap() {
        AdminResponse::KeyGenerated { pubkey } => pubkey,
        other => panic!("unexpected genkey resp: {other:?}"),
    };
    let exit_cmd = tz_signer_tests::sign_admin_command(
        &s0.0,
        &gvr,
        2,
        AdminAction::SignPreSignedExit {
            pubkey: pk,
            epoch: 256,
            validator_index: 42,
            fork_info: ForkInfo {
                fork: Fork {
                    previous_version: [0x03, 0x00, 0x00, 0x00],
                    current_version: [0x04, 0x00, 0x00, 0x00],
                    epoch: 100,
                },
                genesis_validators_root: gvr,
            },
        },
    );
    assert_eq!(
        engine.handle_admin(exit_cmd, &mut rng),
        Err(TaErrorCode::InvalidPolicy)
    );
    assert_eq!(
        engine.handle_get_status().unwrap().admin_nonce,
        1,
        "rejected unpinned SignPreSignedExit must NOT advance admin_nonce"
    );

    let exit_json_str = format_presigned_exit_json(256, 42, &[0xAB; 96]).unwrap();
    let exit_doc: serde_json::Value = serde_json::from_str(&exit_json_str).unwrap();
    let obj = exit_doc.as_object().unwrap();
    assert_eq!(
        obj.len(),
        2,
        "must contain ONLY message & signature: {obj:?}"
    );
    assert!(obj.contains_key("message") && obj.contains_key("signature"));
    assert!(!obj.contains_key("metadata"));
    assert_eq!(obj["message"]["epoch"], "256");
    assert_eq!(obj["message"]["validator_index"], "42");

    // 3. LR-FW-03 / FW-03 / RT6-01: Adversarial scrypt r/p/memory OOM bombs rejected immediately!
    let scrypt_raw = fs::read_to_string(test_vectors_dir().join("eip2335/scrypt.json")).unwrap();
    for (field, val) in [("r", 100_000u64), ("p", 100u64)] {
        let mut bomb: serde_json::Value = serde_json::from_str(&scrypt_raw).unwrap();
        bomb["crypto"]["kdf"]["params"][field] = serde_json::json!(val);
        assert!(
            decrypt_keystore_json(&bomb.to_string(), "pw").is_err(),
            "oversized scrypt {field}={val} must be rejected without OOM"
        );
    }
    // 128 * r(64) * N(131072) = 1 GiB > 512 MiB cap
    let mut ram_bomb: serde_json::Value = serde_json::from_str(&scrypt_raw).unwrap();
    ram_bomb["crypto"]["kdf"]["params"]["n"] = serde_json::json!(131072u64);
    ram_bomb["crypto"]["kdf"]["params"]["r"] = serde_json::json!(64u64);
    assert!(
        decrypt_keystore_json(&ram_bomb.to_string(), "pw").is_err(),
        "scrypt memory > 512 MiB must be rejected"
    );

    // 4. Fine-grained SignErrorCode wire round-trip (tags 1..=17) & admin_set_hash consistency.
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
        let item = SignItemResult::Error(code);
        let decoded = SignItemResult::from_bytes(&item.to_bytes()).unwrap();
        assert_eq!(decoded, item);
        assert!(
            !(code.is_policy_violation() && code.is_slashing_violation()),
            "{code:?} cannot be both policy and slashing violation"
        );
    }
    let expected_hash =
        tz_signer_core::policy::compute_admin_set_hash(&AdminPolicy::single(attacker_pk));
    assert!(
        canonical.contains(&format!("admin_set_hash=0x{}", hex::encode(expected_hash))),
        "RotateAdminSet canonical description must include exact admin_set_hash: {canonical}"
    );
}
