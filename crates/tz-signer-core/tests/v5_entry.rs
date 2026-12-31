//! F4 bidirectional refusal, production BLS V4.1 tests, and core crypto primitives
//! (BLS, Ed25519 admin auth, X25519/HKDF-pq_psk AEAD, and Keccak-256 sponge).

#[cfg(not(feature = "v25-dev-unlocked"))]
mod common;
#[cfg(not(feature = "v25-dev-unlocked"))]
use common::*;
use ed25519_dalek::{Signer as _, SigningKey};
use tz_signer_core::crypto::{admin_auth, bls, keccak_sponge};
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::ledger::{pcache_object_id, RawObjectState, V5_F4_PROBE_OBJECTS};
use tz_signer_core::SignerEngine;
use tz_signer_wire::*;

#[test]
fn core_crypto_bls_ed25519_x25519_hkdf_pq_psk_and_keccak_sponge() {
    // 1. Keccak-256 sponge NIST/Ethereum empty & streaming consistency vectors.
    let empty = keccak_sponge::hash(b"");
    assert_eq!(
        empty,
        [
            0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7,
            0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04,
            0x5d, 0x85, 0xa4, 0x70,
        ]
    );
    let mut streaming = keccak_sponge::Keccak256::new();
    let sample = b"leanXMSS validator registration proof of possession v1";
    for chunk in sample.chunks(7) {
        streaming.update(chunk);
    }
    assert_eq!(streaming.finalize(), keccak_sponge::hash(sample));
    assert_eq!(
        keccak_sponge::hash(sample),
        [
            0xb9, 0x05, 0x2f, 0xef, 0x9c, 0x1d, 0x7b, 0xf1, 0x81, 0xbb, 0x4b, 0x7c, 0xc0, 0x35,
            0x61, 0x19, 0x27, 0xd1, 0x63, 0x15, 0xc9, 0x8e, 0xfa, 0x9c, 0xb0, 0xab, 0x1b, 0x20,
            0xd9, 0xce, 0x53, 0x33,
        ]
    );

    // 2. Ed25519 admin auth succeeds, while legacy V4 xmss_pk/xmss_sig are rejected.
    let gvr = [0x99u8; 32];
    let chain_id = 1u64;
    let ed_sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let ed_pk = ed_sk.verifying_key().to_bytes();
    let policy = AdminPolicy {
        threshold: 1,
        signers: vec![AdminKey { ed25519_pk: ed_pk, xmss_pk: None }],
    };
    admin_auth::validate_admin_policy(&policy).unwrap();

    let bad_policy = AdminPolicy {
        threshold: 1,
        signers: vec![AdminKey { ed25519_pk: ed_pk, xmss_pk: Some([0x77; 32]) }],
    };
    assert!(admin_auth::validate_admin_policy(&bad_policy).is_err());

    let raw_action = b"test-admin-action";
    let nonce = 1u64;
    let digest = admin_auth::compute_admin_signing_digest(
        &gvr,
        chain_id,
        NetworkClass::Mainnet,
        nonce,
        raw_action,
    );
    let ed_sig = ed_sk.sign(&digest).to_bytes();
    let valid_sig = AdminSignature {
        signer_index: 0,
        ed25519_sig: ed_sig,
        xmss_sig: None,
    };
    assert_eq!(
        admin_auth::verify_admin_signatures(
            &policy,
            &gvr,
            chain_id,
            NetworkClass::Mainnet,
            0,
            &[None],
            nonce,
            raw_action,
            &[valid_sig.clone()],
        ),
        Ok((1, vec![None]))
    );
    let unexpected_xmss_sig = AdminSignature {
        signer_index: 0,
        ed25519_sig: ed_sig,
        xmss_sig: Some(vec![0xaa; 64]),
    };
    assert!(admin_auth::verify_admin_signatures(
        &policy,
        &gvr,
        chain_id,
        NetworkClass::Mainnet,
        0,
        &[None],
        nonce,
        raw_action,
        &[unexpected_xmss_sig],
    )
    .is_err());
    assert!(admin_auth::verify_admin_signatures(
        &policy,
        &gvr,
        chain_id,
        NetworkClass::Testnet,
        0,
        &[None],
        nonce,
        raw_action,
        &[valid_sig],
    )
    .is_err());

    // 3. Quantum-safe HKDF(X25519 || pq_psk) AEAD roundtrip + pq_psk / NetworkClass binding.
    let ta_x25519 = admin_auth::X25519SecretKey::from_bytes(&[0x33u8; 32]).unwrap();
    let ta_pk = ta_x25519.public_key();
    let pq_psk = [0x88u8; 32];
    let secret_payload = b"bls-secret-bundle";
    let (eph_pk, ct) = admin_auth::encrypt_pq_envelope(
        IMPORT_KEY_DOMAIN_PREFIX,
        &[0x22u8; 32],
        &ta_pk,
        &pq_psk,
        secret_payload,
        &gvr,
        chain_id,
        NetworkClass::Mainnet,
        nonce,
    )
    .unwrap();
    let pt = ta_x25519
        .decrypt_pq_envelope(
            IMPORT_KEY_DOMAIN_PREFIX,
            &pq_psk,
            &eph_pk,
            &ct,
            &gvr,
            chain_id,
            NetworkClass::Mainnet,
            nonce,
        )
        .unwrap();
    assert_eq!(pt.as_slice(), secret_payload);
    assert!(ta_x25519
        .decrypt_pq_envelope(
            IMPORT_KEY_DOMAIN_PREFIX,
            &[0x89u8; 32],
            &eph_pk,
            &ct,
            &gvr,
            chain_id,
            NetworkClass::Mainnet,
            nonce,
        )
        .is_err());
    assert!(ta_x25519
        .decrypt_pq_envelope(
            IMPORT_KEY_DOMAIN_PREFIX,
            &pq_psk,
            &eph_pk,
            &ct,
            &gvr,
            chain_id,
            NetworkClass::Testnet,
            nonce,
        )
        .is_err());

    // 4. BLS12-381 keygen, sign, and verify.
    let bls_sk = bls::BlsSecretKey::key_gen(&[0xab; 32]).unwrap();
    let bls_pk = bls_sk.public_key().unwrap();
    let bls_sig = bls_sk.sign(&gvr).unwrap();
    assert!(bls::verify_signing_root(&bls_pk, &gvr, &bls_sig));
    assert!(!bls::verify_signing_root(&bls_pk, &[0x98u8; 32], &bls_sig));
}

#[cfg(not(feature = "v25-dev-unlocked"))]
#[test]
fn f4_v4_builds_refuse_every_v5_and_legacy_object_and_gate_v25_commands() {
    for &obj_id in V5_F4_PROBE_OBJECTS {
        let mut st = MemoryStorage::new();
        st.overwrite_raw(obj_id, RawObjectState::Present(vec![1, 2, 3]));
        assert!(
            SignerEngine::open(st, DeterministicTestRng::new([1; 32]), TestMonotonicClock::new(0))
                .is_err(),
            "F4 failed to reject present object {:?}",
            core::str::from_utf8(obj_id)
        );
    }
    for slot in [0u8, 47u8] {
        let mut st = MemoryStorage::new();
        st.overwrite_raw(&pcache_object_id(slot), RawObjectState::Corrupt);
        assert!(
            SignerEngine::open(st, DeterministicTestRng::new([2; 32]), TestMonotonicClock::new(0))
                .is_err()
        );
    }

    let mut err_st = MemoryStorage::new();
    err_st.fail_next_raw_read = Some(b"tz_signer_v5_anchor".to_vec());
    assert!(
        SignerEngine::open(err_st, DeterministicTestRng::new([3; 32]), TestMonotonicClock::new(0))
            .is_err()
    );

    let expected_err = if cfg!(feature = "experimental-suites") {
        TaError::InvalidScheme
    } else {
        TaError::InvalidFrame
    };
    let key = SigningKey::from_bytes(&[0x44; 32]);
    let mut eng = init_engine(
        &key,
        NetworkClass::Mainnet,
        EpochLease { min_epoch: 0, max_epoch: 100 },
    );
    // Removed legacy V4 PQ commands (0x0005, 0x0006, 0x0008) MUST fail with InvalidFrame.
    for dead_cmd in [0x0005u32, 0x0006, 0x0008] {
        let reply = eng.dispatch_command(dead_cmd, &[0xFF, 0x00]);
        assert_eq!(
            decode_frame::<TaResult<()>>(&reply).unwrap(),
            TaResult::Err(TaError::InvalidFrame),
            "removed cmd 0x{dead_cmd:04x} must return InvalidFrame"
        );
    }
    for cmd_id in 0x0009u32..=0x0017u32 {
        let reply = eng.dispatch_command(cmd_id, &[0xFF, 0x00]);
        assert_eq!(
            decode_frame::<TaResult<()>>(&reply).unwrap(),
            TaResult::Err(expected_err),
            "cmd 0x{cmd_id:04x} expected {expected_err:?}"
        );
    }
}

#[cfg(not(feature = "v25-dev-unlocked"))]
#[test]
fn bls_only() {
    let mut bytes = [0; 32];
    getrandom::getrandom(&mut bytes).unwrap();
    let key = SigningKey::from_bytes(&bytes);
    let mut e = init_engine(
        &key,
        NetworkClass::Mainnet,
        EpochLease { min_epoch: 0, max_epoch: 500 },
    );
    let generate = |scheme_id| {
        make_admin_env(
            &key,
            1,
            NetworkClass::Mainnet,
            &AdminAction::GenerateKey {
                scheme_id,
                with_vrf: false,
                inline_finalize_top: false,
            },
        )
    };
    assert_eq!(
        e.handle_admin(&generate(0x0201)),
        Err(TaError::InvalidScheme)
    );
    assert_eq!(
        e.handle_admin(&generate(0x0101)),
        Err(TaError::InvalidScheme)
    );
    let AdminResponse::KeyGenerated(info) = e.handle_admin(&generate(SCHEME_BLS)).unwrap() else {
        panic!()
    };
    let pk = info.bls_pk.unwrap();
    let block = SignBatchItem::Bls {
        pubkey: pk,
        payload: SigningPayload::BlockV2 {
            fork_info: make_fork_info(GVR),
            version: ForkName::Electra,
            block: BlockV2Data::Header(BeaconBlockHeader {
                slot: 0,
                proposer_index: 1,
                parent_root: [0; 32],
                state_root: [0; 32],
                body_root: [0; 32],
            }),
        },
    };
    let before = e.storage().swm_commits;
    let req = SignBatchRequest { items: vec![block] };
    let frame = encode_frame(&req).unwrap();
    let result = e.dispatch_command(CMD_SIGN_BATCH, &frame);
    let TaResult::Ok(response) = decode_frame::<TaResult<SignBatchResponse>>(&result).unwrap()
    else {
        panic!()
    };
    let SignBatchItemResult::BlsSignature {
        signature,
        signing_root,
    } = response.results[0]
    else {
        panic!()
    };
    assert!(bls::verify_signing_root(&pk, &signing_root, &signature));
    assert_eq!(e.storage().swm_commits, before + 1);

    let conflicting = SignBatchRequest {
        items: vec![SignBatchItem::Bls {
            pubkey: pk,
            payload: SigningPayload::BlockV2 {
                fork_info: make_fork_info(GVR),
                version: ForkName::Electra,
                block: BlockV2Data::Header(BeaconBlockHeader {
                    slot: 0,
                    proposer_index: 1,
                    parent_root: [0; 32],
                    state_root: [0; 32],
                    body_root: [1; 32],
                }),
            },
        }],
    };
    let conflict_frame = encode_frame(&conflicting).unwrap();
    let conflict_reply = e.dispatch_command(CMD_SIGN_BATCH, &conflict_frame);
    let TaResult::Ok(conflict_batch) =
        decode_frame::<TaResult<SignBatchResponse>>(&conflict_reply).unwrap()
    else {
        panic!()
    };
    assert!(matches!(
        conflict_batch.results[0],
        SignBatchItemResult::Error(TaError::SlashingViolation)
    ));
    assert_eq!(e.storage().swm_commits, before + 1);

    let mut reopened = SignerEngine::open(
        e.storage().clone(),
        DeterministicTestRng::new(bytes),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let reply = reopened.dispatch_command(CMD_SIGN_BATCH, &frame);
    let TaResult::Ok(batch) = decode_frame::<TaResult<SignBatchResponse>>(&reply).unwrap() else {
        panic!()
    };
    assert!(matches!(batch.results[0], SignBatchItemResult::Error(_)));
}

#[test]
fn vote_shape_and_reserved_v4_compat_survive_codec() {
    use tz_signer_core::ledger::SlotLedgerRecord;
    for (source, target, ok) in [(0, 0, true), (7, 7, false), (8, 7, false), (3, 7, true)] {
        let mut row = SlotLedgerRecord::new(&LeafRegionBounds::default_regions(), true);
        row.reserved_v4_compat[0] = 0x42;
        row.reserved_v4_compat[55] = 0x99;
        assert_eq!(
            row.bls.check_and_update_attestation(source, target).is_ok(),
            ok
        );
        row.bls.highest_source_epoch = Some(source);
        row.bls.highest_target_epoch = Some(target);
        let decoded = SlotLedgerRecord::decode(&row.encode());
        assert_eq!(decoded.is_ok(), ok);
        if let Ok(d) = decoded {
            assert_eq!(d.reserved_v4_compat, row.reserved_v4_compat);
        }
    }
    let _ = (
        RawObjectState::Missing,
        pcache_object_id(0),
        V5_F4_PROBE_OBJECTS.len(),
        SignerEngine::<MemoryStorage, DeterministicTestRng, TestMonotonicClock>::open,
    );
}

#[cfg(not(feature = "v25-dev-unlocked"))]
#[test]
fn interchange_conflicts_never_commit() {
    let mut random = [0; 32];
    getrandom::getrandom(&mut random).unwrap();
    let key = SigningKey::from_bytes(&random);
    let mut e = init_engine(
        &key,
        NetworkClass::Mainnet,
        EpochLease { min_epoch: 0, max_epoch: 500 },
    );
    let action = AdminAction::GenerateKey {
        scheme_id: SCHEME_BLS,
        with_vrf: false,
        inline_finalize_top: false,
    };
    let AdminResponse::KeyGenerated(info) = e
        .handle_admin(&make_admin_env(&key, 1, NetworkClass::Mainnet, &action))
        .unwrap()
    else {
        panic!()
    };
    let pubkey = info.bls_pk.unwrap();
    let import = |nonce, items: &[(u64, u64, u8)], blocks: &[(u64, u8)]| {
        let data = InterchangeValidatorData {
            pubkey,
            signed_blocks: blocks
                .iter()
                .map(|&(slot, b)| InterchangeSignedBlock {
                    slot,
                    signing_root: Some([b; 32]),
                })
                .collect(),
            signed_attestations: items
                .iter()
                .map(|&(source_epoch, target_epoch, b)| InterchangeSignedAttestation {
                    source_epoch,
                    target_epoch,
                    signing_root: Some([b; 32]),
                })
                .collect(),
        };
        make_admin_env(
            &key,
            nonce,
            NetworkClass::Mainnet,
            &AdminAction::ImportSlashingInterchange {
                interchange: InterchangeData {
                    format_version: 5,
                    genesis_validators_root: GVR,
                    data: vec![data],
                },
            },
        )
    };
    let before = e.storage().swm_commits;
    for rows in [
        &[(7, 7, 1)][..],
        &[(8, 7, 1)],
        &[(3, 7, 1), (2, 8, 2)],
        &[(2, 8, 2), (3, 7, 1)],
        &[(2, 7, 1), (2, 7, 2)],
    ] {
        assert_eq!(
            e.handle_admin(&import(2, rows, &[])),
            Err(TaError::PolicyViolation)
        );
    }
    assert_eq!(
        e.handle_admin(&import(2, &[], &[(4, 1), (4, 2)])),
        Err(TaError::PolicyViolation)
    );
    assert_eq!(e.storage().swm_commits, before);
    e.handle_admin(&import(2, &[(3, 7, 1), (0, 0, 2), (3, 7, 1)], &[(4, 1)]))
        .unwrap();
    let mut reopened = SignerEngine::open(
        e.storage().clone(),
        DeterministicTestRng::new(random),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    for env in [
        import(3, &[(2, 8, 1)], &[]),
        import(3, &[(4, 7, 1)], &[]),
        import(3, &[], &[(4, 2)]),
    ] {
        assert_eq!(reopened.handle_admin(&env), Err(TaError::PolicyViolation));
    }
    reopened
        .handle_admin(&import(3, &[(4, 8, 2)], &[(5, 1)]))
        .unwrap();
}
