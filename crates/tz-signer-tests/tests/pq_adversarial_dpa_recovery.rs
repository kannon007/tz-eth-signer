#![cfg(feature = "legacy-v4-tests")]

//! Zero-Mock V4.1 Post-Quantum Adversarial Suite (Part 2: Invariant I5 DPA ordering,
//! 3-strike persistent lockout, crash recovery, import/disable hardening, and authenticated
//! `.tzwt` (`2,098,456 B`) / `.tzvr` (`4,194,412 B`) witness file tamper detection).

use std::time::Instant;

use tz_signer_core::crypto::admin_auth::encrypt_pq_envelope;
use tz_signer_core::crypto::bls::BlsSecretKey;
use tz_signer_core::{SignerEngine, StorageSlot};
use tz_signer_http::pq_witness::{
    VrfTreeFile, XmssTreeFile, VRF_TREE_FILE_LEN, XMSS_TREE_FILE_LEN,
};
use tz_signer_tests::{
    ed25519_keypair, sign_admin_v4, warm_top_and_bottom, warm_vrf_chunk, DeterministicTestRng,
    FileBackedStorage, TestMonotonicClock,
};
use tz_signer_wire::*;

const GVR: Root = [0xaa; 32];
const CHAIN_ID: u64 = 1;
const PQ_PSK: Bytes32 = [0x77; 32];
const ALLOWED_FEE: Bytes20 = [0xef; 20];

fn default_policy() -> PolicyConfig {
    PolicyConfig {
        preset: NetworkPreset::Mainnet,
        capella_fork_version: Some([0x03, 0, 0, 0]),
        allow_any_fee_recipient: false,
        fee_recipient_allowlist: vec![ALLOWED_FEE],
        max_gas_limit: 36_000_000,
        allow_voluntary_exit: false,
        allow_deposit: false,
        allow_builder_request_auth: false,
        genesis_time: None,
        pq_mode: PqConsensusMode::PqGasper8530,
    }
}

fn xmss_item(
    slot_id: ValidatorSlotId,
    duty: PqDutyPayload,
    witness: XmssWitness,
    c_offset: u32,
) -> SignBatchItem {
    SignBatchItem::Xmss(Box::new(SignBatchXmssItem {
        slot_id,
        duty,
        witness,
        c_offset,
        expected_leaf_index: None,
    }))
}

#[test]
fn v4_i5_dpa_ordering_3_strike_lockout_and_crash_recovery_import_hardening() {
    let (ed_sk, ed_pk) = ed25519_keypair([0x30; 32]);
    let mut storage = FileBackedStorage::new_temp("adv_dpa_crash");
    storage.keep_on_drop();
    let dir = storage.dir();
    let mut engine = SignerEngine::open(
        storage,
        DeterministicTestRng::new([0x31; 32]),
        TestMonotonicClock::new(10_000),
    )
    .unwrap();

    let init = engine
        .handle_init(&InitRequest {
            genesis_validators_root: GVR,
            genesis_fork_version: [0; 4],
            chain_id: CHAIN_ID,
            network_class: NetworkClass::Mainnet,
            admin_policy: AdminPolicy { threshold: 1, signers: vec![AdminKey { ed25519_pk: ed_pk, xmss_pk: None }] },
            policy: default_policy(),
            epoch_lease: EpochLease { min_epoch: 0, max_epoch: 100 },
            region_bounds: LeafRegionBounds::default_regions(),
            pq_psk: Some(PQ_PSK),
        })
        .unwrap();

    // 1. Power-cut during CMD_ADMIN(GenerateKey): fail Vault write AFTER sdir+swm wrote -> open() MUST recover cleanly!
    engine.storage_mut().fail_next_slot = Some(StorageSlot::Vault);
    let env_gen = sign_admin_v4(
        &[(0, &ed_sk, None)], &GVR, CHAIN_ID, NetworkClass::Mainnet, 1,
        &AdminAction::GenerateKey { scheme_id: SCHEME_DUAL_BLS_XMSS, with_vrf: true, inline_finalize_top: false },
    );
    assert_eq!(engine.handle_admin(&env_gen), Err(TaError::StorageError));
    drop(engine);

    let mut engine = SignerEngine::open(
        FileBackedStorage::reopen_dir(dir.clone(), false),
        DeterministicTestRng::new([0x32; 32]),
        TestMonotonicClock::new(20_000),
    )
    .expect("power-cut between sdir/swm and vault during GenerateKey must NOT brick SignerEngine::open");
    assert_eq!(engine.handle_get_status().unwrap().slot_count, 0);

    // 2. Generate live dual validator (slot 0) and warm Attestation tree + VRF chunk 0.
    let info = match engine.handle_admin(&env_gen).unwrap() {
        AdminResponse::KeyGenerated(i) => i,
        other => panic!("{other:?}"),
    };
    let slot_id = info.slot_id;
    let bls_pk = info.bls_pk.unwrap();
    let pp = info.xmss_public_param.unwrap();
    let bounds = LeafRegionBounds::default_regions();
    let att_tree_idx = (bounds[0].start >> 16) as u16;
    let (xmss_pk, _top_tree, att_tree) = warm_top_and_bottom(&mut engine, slot_id, &pp, att_tree_idx);
    let (vrf_root, vrf_heap) = warm_vrf_chunk(&mut engine, slot_id, 0);

    // 2b. Authenticated .tzwt (2,098,456 B) and .tzvr (4,194,412 B) roundtrip & 1-bit tamper detection.
    let auth_xmss = XmssTreeFile {
        gvr: GVR,
        expected_root: xmss_pk,
        tree_idx: u32::from(att_tree_idx),
        top_sig: att_tree.top_sig.as_ref().unwrap().to_bytes(),
        nodes: att_tree.nodes.clone(),
    };
    let mut xmss_raw = auth_xmss.to_bytes();
    assert_eq!(xmss_raw.len(), XMSS_TREE_FILE_LEN);
    assert_eq!(XMSS_TREE_FILE_LEN, 2_098_456);
    let parsed_x = XmssTreeFile::from_bytes(&xmss_raw).expect("valid .tzwt");
    parsed_x.verified_witness((u32::from(att_tree_idx) << 16) + 1, &GVR, &xmss_pk).expect("valid local Merkle");
    xmss_raw[500] ^= 0x01;
    assert!(XmssTreeFile::from_bytes(&xmss_raw).is_err(), "1-bit tamper in .tzwt must fail SHA-256");

    let auth_vrf = VrfTreeFile { gvr: GVR, expected_root: vrf_root, chunk_idx: 0, nodes: vrf_heap };
    let mut vrf_raw = auth_vrf.to_bytes();
    assert_eq!(vrf_raw.len(), VRF_TREE_FILE_LEN);
    assert_eq!(VRF_TREE_FILE_LEN, 4_194_412);
    let parsed_v = VrfTreeFile::from_bytes(&vrf_raw).expect("valid .tzvr");
    parsed_v.verified_witness(32, &GVR, &vrf_root).expect("valid local VRF Merkle");
    vrf_raw[500] ^= 0x80;
    assert!(VrfTreeFile::from_bytes(&vrf_raw).is_err(), "1-bit tamper in .tzvr must fail SHA-256");

    let fi = ForkInfo { fork: Fork { previous_version: [0; 4], current_version: [0x08, 0, 0, 0], epoch: 0 }, genesis_validators_root: GVR };
    let att_1 = PqDutyPayload::Attestation {
        fork_info: fi,
        attestation: AttestationData {
            slot: 32,
            index: 0,
            beacon_block_root: [0x99; 32],
            source: Checkpoint { epoch: 0, root: [0x98; 32] },
            target: Checkpoint { epoch: 1, root: [0x97; 32] },
        },
    };

    // 3. Invariant I5: bad top_sig -> 0 RPMB writes, 0 strikes!
    let mut bad_top = att_tree.witness_for(1);
    bad_top.top_signature.randomizer[0] ^= 0xff;
    let swm_pre = engine.storage().swm_commits;
    let r = engine.handle_sign_batch(&SignBatchRequest {
        items: vec![xmss_item(slot_id, att_1.clone(), bad_top, C_OFFSET_TA_FALLBACK)],
    }).unwrap();
    assert_eq!(r.results[0], SignBatchItemResult::Error(TaError::InvalidWitness));
    assert_eq!(engine.storage().swm_commits, swm_pre, "bad top_sig must perform 0 RPMB writes");

    // 4. Invariant I5: bad bottom_path WITH c_offset == u32::MAX must fail FAST & persist 3 strikes!
    let mut bad_bot = att_tree.witness_for(1);
    bad_bot.bottom_path[0][0] ^= 0x01;
    for strike in 1..=3 {
        let t0 = Instant::now();
        let r = engine.handle_sign_batch(&SignBatchRequest {
            items: vec![xmss_item(slot_id, att_1.clone(), bad_bot.clone(), C_OFFSET_TA_FALLBACK)],
        }).unwrap();
        assert_eq!(r.results[0], SignBatchItemResult::Error(TaError::InvalidWitness));
        assert!(t0.elapsed().as_millis() < 250, "strike {strike}: bad bottom_path must reject BEFORE in-TA least_trial!");
    }

    // Lockout MUST survive cold restart!
    drop(engine);
    let mut engine = SignerEngine::open(
        FileBackedStorage::reopen_dir(dir.clone(), false),
        DeterministicTestRng::new([0x33; 32]),
        TestMonotonicClock::new(30_000),
    )
    .unwrap();
    let locked_resp = engine.handle_sign_batch(&SignBatchRequest {
        items: vec![xmss_item(slot_id, att_1.clone(), att_tree.witness_for(1), 0)],
    }).unwrap();
    assert_eq!(locked_resp.results[0], SignBatchItemResult::Error(TaError::ValidatorLockedDpa));

    // M-of-N ResetDpaLockout unlocks slot & leaf 1 was NEVER burned -> still signs!
    let env_reset = sign_admin_v4(&[(0, &ed_sk, None)], &GVR, CHAIN_ID, NetworkClass::Mainnet, 2, &AdminAction::ResetDpaLockout { slot_id });
    engine.handle_admin(&env_reset).unwrap();

    // Fault-injected swm_v4 write failure releases ZERO signatures!
    engine.storage_mut().fail_next_slot = Some(StorageSlot::SlashingWatermarks);
    assert_eq!(
        engine.handle_sign_batch(&SignBatchRequest {
            items: vec![xmss_item(slot_id, att_1.clone(), att_tree.witness_for(1), C_OFFSET_TA_FALLBACK)],
        }),
        Err(TaError::StorageError)
    );

    // 5. ImportEncryptedKeys with fake xmss_pk & fake vrf_root MUST NOT trust unverified roots!
    let fake_secret = KeyImportSecret {
        bls_sk: Some(*BlsSecretKey::key_gen(&[0xab; 32]).unwrap().as_secret_bytes()),
        xmss_seed: Some([0xbc; 32]),
        xmss_pk: Some([0xde; 32]),
        vrf_seed: Some([0xcd; 32]),
        vrf_root: Some([0xfe; 32]),
        vrf_chunk_idx: 0,
    };
    let pt = postcard::to_allocvec(&fake_secret).unwrap();
    let (eph_pk, ct) = encrypt_pq_envelope(IMPORT_KEY_DOMAIN_PREFIX, &[0x71; 32], &init.import_x25519_pk, &PQ_PSK, &pt, &GVR, CHAIN_ID, NetworkClass::Mainnet, 3).unwrap();
    let env_imp = sign_admin_v4(&[(0, &ed_sk, None)], &GVR, CHAIN_ID, NetworkClass::Mainnet, 3, &AdminAction::ImportEncryptedKeys {
        bundles: vec![EncryptedKeyBundle { ephemeral_x25519_pk: eph_pk, scheme_id: SCHEME_DUAL_BLS_XMSS, ciphertext: ct }],
    });
    match engine.handle_admin(&env_imp).unwrap() {
        AdminResponse::KeysImported(v) => {
            assert_eq!(v[0].xmss_pk, None, "import must never trust caller-supplied xmss_pk without TA finalization");
            assert_eq!(v[0].vrf_roots, [None, None], "import must never trust caller-supplied vrf_root");
        }
        other => panic!("{other:?}"),
    }

    // 6. DisableKey tombstones slot 0 & slot 1 -> re-importing disabled key MUST FAIL!
    let env_dis = sign_admin_v4(&[(0, &ed_sk, None)], &GVR, CHAIN_ID, NetworkClass::Mainnet, 4, &AdminAction::DisableKey { slot_id });
    engine.handle_admin(&env_dis).unwrap();
    let env_dis1 = sign_admin_v4(&[(0, &ed_sk, None)], &GVR, CHAIN_ID, NetworkClass::Mainnet, 5, &AdminAction::DisableKey { slot_id: ValidatorSlotId(1) });
    engine.handle_admin(&env_dis1).unwrap();
    let (eph_pk2, ct2) = encrypt_pq_envelope(IMPORT_KEY_DOMAIN_PREFIX, &[0x72; 32], &init.import_x25519_pk, &PQ_PSK, &pt, &GVR, CHAIN_ID, NetworkClass::Mainnet, 6).unwrap();
    let env_reimp = sign_admin_v4(&[(0, &ed_sk, None)], &GVR, CHAIN_ID, NetworkClass::Mainnet, 6, &AdminAction::ImportEncryptedKeys {
        bundles: vec![EncryptedKeyBundle { ephemeral_x25519_pk: eph_pk2, scheme_id: SCHEME_DUAL_BLS_XMSS, ciphertext: ct2 }],
    });
    assert_eq!(engine.handle_admin(&env_reimp), Err(TaError::PolicyViolation));

    // Verify Testnet AAD isolation on encrypted import (Invariant I4).
    let (eph_t, ct_t) = encrypt_pq_envelope(IMPORT_KEY_DOMAIN_PREFIX, &[0x73; 32], &init.import_x25519_pk, &PQ_PSK, &pt, &GVR, CHAIN_ID, NetworkClass::Testnet, 6).unwrap();
    let env_t = sign_admin_v4(&[(0, &ed_sk, None)], &GVR, CHAIN_ID, NetworkClass::Mainnet, 6, &AdminAction::ImportEncryptedKeys {
        bundles: vec![EncryptedKeyBundle { ephemeral_x25519_pk: eph_t, scheme_id: SCHEME_BLS, ciphertext: ct_t }],
    });
    assert_eq!(engine.handle_admin(&env_t), Err(TaError::CryptoError));
    let _ = bls_pk;
    let _ = std::fs::remove_dir_all(&dir);
}
