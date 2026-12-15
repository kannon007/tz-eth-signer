//! Audit #197 & H5 Power-Cut Recovery Regression Tests (Zero Mocks).

mod common;
#[path = "common/trees.rs"]
mod trees;

use common::*;
use trees::*;
use ed25519_dalek::SigningKey;
use tz_signer_core::crypto::{admin_auth, bls};
use tz_signer_core::ledger::storage::test_harness::{DeterministicTestRng, TestMonotonicClock};
use tz_signer_core::ledger::{HotLedger, StorageSlot};
use tz_signer_core::SignerEngine;
use tz_signer_wire::*;

#[test]
fn audit_197_regression_import_i5_ffg_and_powercut_recovery() {
    let ed_sk = SigningKey::from_bytes(&[0x66; 32]);
    let mut eng = init_engine(&ed_sk, NetworkClass::Mainnet, EpochLease { min_epoch: 0, max_epoch: 500 });
    let status = eng.handle_get_status().unwrap();
    let mut nonce = 0u64;

    // 1a. Import encrypted Dual key carrying FAKE xmss_pk + FAKE vrf_root: TA MUST ignore them!
    let bls_sk = bls::BlsSecretKey::key_gen(&[0xab; 32]).unwrap();
    let secret = KeyImportSecret {
        bls_sk: Some(*bls_sk.as_secret_bytes()),
        xmss_seed: Some([0xcd; 32]),
        xmss_pk: Some([0xee; 32]),
        vrf_seed: Some([0xef; 32]),
        vrf_root: Some([0xdd; 32]),
        vrf_chunk_idx: 0,
    };
    let pt = postcard::to_allocvec(&secret).unwrap();
    nonce += 1;
    let (eph_pk, ct) = admin_auth::encrypt_pq_envelope(
        IMPORT_KEY_DOMAIN_PREFIX, &[0x21; 32], &status.import_x25519_pk, &PQ_PSK,
        &pt, &GVR, CHAIN_ID, NetworkClass::Mainnet, nonce,
    ).unwrap();
    let imp_info = match eng.handle_admin(&make_admin_env(
        &ed_sk, nonce, NetworkClass::Mainnet,
        &AdminAction::ImportEncryptedKeys {
            bundles: vec![EncryptedKeyBundle { ephemeral_x25519_pk: eph_pk, scheme_id: SCHEME_DUAL_BLS_XMSS, ciphertext: ct }],
        },
    )).unwrap() {
        AdminResponse::KeysImported(v) => v[0].clone(),
        _ => panic!("expected KeysImported"),
    };
    assert_eq!(imp_info.xmss_pk, None);
    assert!(!imp_info.xmss_root_finalized);
    assert_eq!(imp_info.vrf_roots, [None, None]);

    // 1b. DisableKey tombstones slot 0; re-importing the same key MUST be rejected (never un-tombstone!).
    nonce += 1;
    eng.handle_admin(&make_admin_env(&ed_sk, nonce, NetworkClass::Mainnet, &AdminAction::DisableKey { slot_id: imp_info.slot_id })).unwrap();
    nonce += 1;
    let (eph_pk2, ct2) = admin_auth::encrypt_pq_envelope(
        IMPORT_KEY_DOMAIN_PREFIX, &[0x22; 32], &status.import_x25519_pk, &PQ_PSK,
        &pt, &GVR, CHAIN_ID, NetworkClass::Mainnet, nonce,
    ).unwrap();
    assert_eq!(
        eng.handle_admin(&make_admin_env(
            &ed_sk, nonce, NetworkClass::Mainnet,
            &AdminAction::ImportEncryptedKeys {
                bundles: vec![EncryptedKeyBundle { ephemeral_x25519_pk: eph_pk2, scheme_id: SCHEME_DUAL_BLS_XMSS, ciphertext: ct2 }],
            },
        )),
        Err(TaError::PolicyViolation)
    );
    nonce -= 1;

    // 4a. Power-cut between sdir/swm commit and vault commit during GenerateKey -> open() recovers cleanly!
    nonce += 1;
    eng.storage_mut().fail_next_slot = Some(StorageSlot::Vault);
    assert_eq!(
        eng.handle_admin(&make_admin_env(
            &ed_sk, nonce, NetworkClass::Mainnet,
            &AdminAction::GenerateKey { scheme_id: SCHEME_BLS, with_vrf: false, inline_finalize_top: false },
        )),
        Err(TaError::StorageError)
    );
    let crashed = eng.storage().clone();
    let swm_raw = crashed.snapshot_slot(StorageSlot::SlashingWatermarks).unwrap();
    assert_eq!(HotLedger::decode(&swm_raw).unwrap().records.len(), 2);
    let recovered = SignerEngine::open(crashed.clone(), DeterministicTestRng::new([1; 32]), TestMonotonicClock::new(0)).unwrap();
    assert_eq!(recovered.handle_get_pubkeys().unwrap().validators.len(), 1);

    // 4b. Uncommitted active trailing swm record with consumed watermark MUST still fail closed!
    let mut poisoned = crashed;
    let mut tampered = HotLedger::decode(&swm_raw).unwrap();
    tampered.records[1].bls.check_and_update_block(10).unwrap();
    poisoned.overwrite_slot_raw(StorageSlot::SlashingWatermarks, Some(tampered.encode()));
    assert_eq!(
        SignerEngine::open(poisoned, DeterministicTestRng::new([1; 32]), TestMonotonicClock::new(0)).err(),
        Some(TaError::StorageError)
    );

    // 3 & 2. PQ Gasper FFG surround-vote guard + slot/epoch check + I5 ordering!
    let mut eng2 = init_engine(&ed_sk, NetworkClass::Mainnet, EpochLease { min_epoch: 0, max_epoch: 500 });
    let info2 = match eng2.handle_admin(&make_admin_env(
        &ed_sk, 1, NetworkClass::Mainnet,
        &AdminAction::GenerateKey { scheme_id: SCHEME_LEAN_XMSS, with_vrf: false, inline_finalize_top: false },
    )).unwrap() {
        AdminResponse::KeyGenerated(i) => i,
        _ => panic!("expected KeyGenerated"),
    };
    let s2 = info2.slot_id;
    let pp2 = info2.xmss_public_param.unwrap();
    let (th, tr, tm) = export_xmss_tree(&eng2, s2, LeafExportKind::Top, &pp2);
    eng2.handle_finalize_tree(&FinalizeTreeRequest {
        slot_id: s2,
        kind: FinalizeTreeKind::Top { chunk_roots: Box::new(tr), chunk_macs: Box::new(tm) },
    }).unwrap();
    let (bh1, br1, bm1) = export_xmss_tree(&eng2, s2, LeafExportKind::Bottom { tree_idx: 1 }, &pp2);
    let ts1 = match eng2.handle_finalize_tree(&FinalizeTreeRequest {
        slot_id: s2,
        kind: FinalizeTreeKind::Bottom { tree_idx: 1, chunk_roots: Box::new(br1), chunk_macs: Box::new(bm1), top_path: heap_path_16(&th, 1) },
    }).unwrap() {
        FinalizeTreeResponse::BottomSigned { top_signature, .. } => top_signature,
        _ => panic!("expected BottomSigned"),
    };

    let att_2_5 = AttestationData {
        slot: 5 * 32, index: 0, beacon_block_root: [0x11; 32],
        source: Checkpoint { epoch: 2, root: [0x22; 32] },
        target: Checkpoint { epoch: 5, root: [0x55; 32] },
    };
    let ctx = tz_signer_core::fork::SigningContext {
        preset: NetworkPreset::Mainnet, genesis_fork_version: FORK_VER, capella_fork_version: Some([3, 0, 0, 0]),
    };
    let r25 = tz_signer_core::fork::compute_payload_signing_root(
        &SigningPayload::Attestation { fork_info: make_fork_info(GVR), attestation: att_2_5 }, &ctx,
    ).unwrap();
    let r0 = match eng2.handle_derive_r0(&DeriveR0Request { items: vec![DeriveR0Item { slot_id: s2, leaf_index: 65_536 + 5, message: r25 }] }).unwrap().results[0] {
        TaResult::Ok(b) => b,
        TaResult::Err(e) => panic!("{e:?}"),
    };
    let c25 = host_grind_c(&pp2, 65_536 + 5, &r25, r0);
    let ok25 = eng2.handle_sign_batch(&SignBatchRequest {
        items: vec![xmss_batch_item(
            s2, PqDutyPayload::Attestation { fork_info: make_fork_info(GVR), attestation: att_2_5 },
            XmssWitness { bottom_root: bh1[1], top_signature: ts1.clone(), bottom_path: heap_path_16(&bh1, 5) },
            c25, None,
        )],
    }).unwrap();
    assert!(matches!(ok25.results[0], SignBatchItemResult::XmssSignature { leaf_index: 65_541, .. }));

    // Surround vote (1->6) rejected as SlashingViolation!
    eng2.clock().advance_ms(400_000);
    let att_1_6 = AttestationData {
        slot: 6 * 32, index: 0, beacon_block_root: [0x33; 32],
        source: Checkpoint { epoch: 1, root: [0x22; 32] },
        target: Checkpoint { epoch: 6, root: [0x66; 32] },
    };
    let surr = eng2.handle_sign_batch(&SignBatchRequest {
        items: vec![xmss_batch_item(
            s2, PqDutyPayload::Attestation { fork_info: make_fork_info(GVR), attestation: att_1_6 },
            XmssWitness { bottom_root: bh1[1], top_signature: ts1.clone(), bottom_path: heap_path_16(&bh1, 6) },
            C_OFFSET_TA_FALLBACK, None,
        )],
    }).unwrap();
    assert_eq!(surr.results[0], SignBatchItemResult::Error(TaError::SlashingViolation));

    // Slot/epoch mismatch (slot=0 with target=100) rejected as PolicyViolation!
    let mismatched_att = AttestationData {
        slot: 0, index: 0, beacon_block_root: [0x44; 32],
        source: Checkpoint { epoch: 5, root: [0x22; 32] },
        target: Checkpoint { epoch: 100, root: [0x77; 32] },
    };
    let mm_res = eng2.handle_sign_batch(&SignBatchRequest {
        items: vec![xmss_batch_item(
            s2, PqDutyPayload::Attestation { fork_info: make_fork_info(GVR), attestation: mismatched_att },
            XmssWitness { bottom_root: bh1[1], top_signature: ts1.clone(), bottom_path: heap_path_16(&bh1, 100) },
            C_OFFSET_TA_FALLBACK, None,
        )],
    }).unwrap();
    assert_eq!(mm_res.results[0], SignBatchItemResult::Error(TaError::PolicyViolation));

    // Consistent high slot (slot=100*32, target=100) hits BurstRateExceeded!
    let burst_att = AttestationData { slot: 100 * 32, ..mismatched_att };
    let burst_res = eng2.handle_sign_batch(&SignBatchRequest {
        items: vec![xmss_batch_item(
            s2, PqDutyPayload::Attestation { fork_info: make_fork_info(GVR), attestation: burst_att },
            XmssWitness { bottom_root: bh1[1], top_signature: ts1.clone(), bottom_path: heap_path_16(&bh1, 100) },
            C_OFFSET_TA_FALLBACK, None,
        )],
    }).unwrap();
    assert_eq!(burst_res.results[0], SignBatchItemResult::Error(TaError::BurstRateExceeded));

    // I5 ordering: c_offset == u32::MAX + valid top_sig + bad bottom_path trips DPA strike immediately!
    let mut bad_w = XmssWitness { bottom_root: bh1[1], top_signature: ts1, bottom_path: heap_path_16(&bh1, 6) };
    bad_w.bottom_path[0][0] ^= 0x80;
    let swm_pre = eng2.storage().swm_commits;
    let valid_6 = AttestationData {
        slot: 6 * 32, index: 0, beacon_block_root: [0x33; 32],
        source: Checkpoint { epoch: 5, root: [0x22; 32] },
        target: Checkpoint { epoch: 6, root: [0x66; 32] },
    };
    let dpa_res = eng2.handle_sign_batch(&SignBatchRequest {
        items: vec![xmss_batch_item(
            s2, PqDutyPayload::Attestation { fork_info: make_fork_info(GVR), attestation: valid_6 },
            bad_w, C_OFFSET_TA_FALLBACK, None,
        )],
    }).unwrap();
    assert_eq!(dpa_res.results[0], SignBatchItemResult::Error(TaError::InvalidWitness));
    assert_eq!(eng2.storage().swm_commits, swm_pre + 1);
}

#[test]
fn h5_interchange_import_powercut_recovers_tombstoned_bls_placeholders() {
    let ed_sk = SigningKey::from_bytes(&[0x67; 32]);
    let mut eng = init_engine(&ed_sk, NetworkClass::Mainnet, EpochLease { min_epoch: 0, max_epoch: 500 });
    let ext_sk = bls::BlsSecretKey::key_gen(&[0x91; 32]).unwrap();
    let ext_pk = ext_sk.public_key().unwrap();
    let ic = InterchangeData {
        format_version: 5,
        genesis_validators_root: GVR,
        data: vec![InterchangeValidatorData {
            pubkey: ext_pk,
            signed_blocks: vec![InterchangeSignedBlock { slot: 77, signing_root: None }],
            signed_attestations: vec![InterchangeSignedAttestation { source_epoch: 2, target_epoch: 5, signing_root: None }],
        }],
    };
    // Simulate power cut between SlashingWatermarks commit and Vault commit!
    eng.storage_mut().fail_next_slot = Some(StorageSlot::Vault);
    assert_eq!(
        eng.handle_admin(&make_admin_env(
            &ed_sk, 1, NetworkClass::Mainnet,
            &AdminAction::ImportSlashingInterchange { interchange: ic.clone() },
        )),
        Err(TaError::StorageError)
    );
    let crashed = eng.storage().clone();
    let swm_raw = crashed.snapshot_slot(StorageSlot::SlashingWatermarks).unwrap();
    let decoded_swm = HotLedger::decode(&swm_raw).unwrap();
    assert_eq!(decoded_swm.records.len(), 1);
    assert!(decoded_swm.records[0].tombstone);
    assert!(!decoded_swm.records[0].bls.is_empty());

    // H5: SignerEngine::open() MUST recover cleanly instead of permanently bricking!
    let mut recovered = SignerEngine::open(crashed.clone(), DeterministicTestRng::new([2; 32]), TestMonotonicClock::new(0)).unwrap();
    assert_eq!(recovered.handle_get_pubkeys().unwrap().validators.len(), 0);
    // Retrying ImportSlashingInterchange at unchanged admin_nonce=1 now succeeds cleanly!
    assert_eq!(
        recovered.handle_admin(&make_admin_env(
            &ed_sk, 1, NetworkClass::Mainnet,
            &AdminAction::ImportSlashingInterchange { interchange: ic },
        )).unwrap(),
        AdminResponse::InterchangeImported { contains_slashable_data: false }
    );
    assert_eq!(recovered.handle_get_pubkeys().unwrap().validators.len(), 1);

    // Still fail closed if the trailing placeholder has ANY PQ leaf or DPA strike!
    let mut bad_storage = crashed;
    let mut bad_swm = decoded_swm;
    bad_swm.records[0].witness_fail_strikes = 1;
    bad_storage.overwrite_slot_raw(StorageSlot::SlashingWatermarks, Some(bad_swm.encode()));
    assert_eq!(
        SignerEngine::open(bad_storage, DeterministicTestRng::new([3; 32]), TestMonotonicClock::new(0)).err(),
        Some(TaError::StorageError)
    );
}
