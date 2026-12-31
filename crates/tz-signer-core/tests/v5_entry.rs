//! F4 bidirectional refusal & V4 legacy BLS tests (default + experimental-locked builds).

#[cfg(not(feature = "v25-dev-unlocked"))]
mod common;
#[cfg(not(feature = "v25-dev-unlocked"))]
use common::*;
#[cfg(not(feature = "v25-dev-unlocked"))]
use ed25519_dalek::SigningKey;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::ledger::{pcache_object_id, RawObjectState, V5_F4_PROBE_OBJECTS};
use tz_signer_core::SignerEngine;
use tz_signer_wire::*;

#[cfg(not(feature = "v25-dev-unlocked"))]
#[test]
fn f4_v4_builds_refuse_every_v5_and_legacy_object_and_gate_v25_commands() {
    // Every V5 & legacy tz5/v25 fixed object plus pcache_00 and pcache_47 must trigger F4 hard stop.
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

    // Read error during V5 probe must also trigger F4 hard stop.
    let mut err_st = MemoryStorage::new();
    err_st.fail_next_raw_read = Some(b"tz_signer_v5_anchor".to_vec());
    assert!(
        SignerEngine::open(err_st, DeterministicTestRng::new([3; 32]), TestMonotonicClock::new(0))
            .is_err()
    );

    // Check command gating for all 15 CMD_*_V25 commands (0x0009..=0x0017):
    // - default build (no experimental-suites) -> InvalidFrame
    // - experimental-locked build (experimental-suites without v25-dev-unlocked) -> InvalidScheme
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
        e.handle_admin(&generate(SCHEME_DUAL_BLS_XMSS)),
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
    let pq = SignBatchItem::Vrf {
        slot_id: info.slot_id,
        fork_info: make_fork_info(GVR),
        slot: 0,
        witness: VrfWitness {
            chunk_idx: 0,
            path: [[0; 32]; VRF_TREE_HEIGHT],
        },
    };
    let before = e.storage().swm_commits;
    let mixed = SignBatchRequest {
        items: vec![block.clone(), pq],
    };
    let frame = encode_frame(&mixed).unwrap();
    let result = e.dispatch_command(CMD_SIGN_BATCH, &frame);
    assert!(matches!(
        decode_frame::<TaResult<SignBatchResponse>>(&result).unwrap(),
        TaResult::Err(TaError::InvalidScheme)
    ));
    assert_eq!(
        e.handle_derive_r0(&DeriveR0Request { items: vec![] }),
        Err(TaError::InvalidScheme)
    );
    assert_eq!(e.storage().swm_commits, before);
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
    assert!(tz_signer_core::crypto::bls::verify_signing_root(
        &pk,
        &signing_root,
        &signature
    ));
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
    let _ = xmss_batch_item;
}

#[test]
fn vote_shape_survives_codec() {
    use tz_signer_core::ledger::SlotLedgerRecord;
    for (source, target, ok) in [(0, 0, true), (7, 7, false), (8, 7, false), (3, 7, true)] {
        let mut row =
            SlotLedgerRecord::new(&LeafRegionBounds::default_regions(), true, false, false);
        assert_eq!(
            row.bls.check_and_update_attestation(source, target).is_ok(),
            ok
        );
        row.bls.highest_source_epoch = Some(source);
        row.bls.highest_target_epoch = Some(target);
        assert_eq!(SlotLedgerRecord::decode(&row.encode()).is_ok(), ok);
    }
    let _ = (RawObjectState::Missing, pcache_object_id(0), V5_F4_PROBE_OBJECTS.len(), SignerEngine::<MemoryStorage, DeterministicTestRng, TestMonotonicClock>::open);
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
        assert_eq!(e.handle_admin(&import(2, rows, &[])), Err(TaError::PolicyViolation));
    }
    assert_eq!(e.handle_admin(&import(2, &[], &[(4, 1), (4, 2)])), Err(TaError::PolicyViolation));
    assert_eq!(e.storage().swm_commits, before);
    e.handle_admin(&import(2, &[(3, 7, 1), (0, 0, 2), (3, 7, 1)], &[(4, 1)])).unwrap();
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
    reopened.handle_admin(&import(3, &[(4, 8, 2)], &[(5, 1)])).unwrap();
}
