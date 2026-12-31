#![cfg(feature = "experimental-suites")]

//! Regression tests for M1 audit remediation in `tz-signer-core`:
//! - P1-1: F3 cold-boot corrupt `TZF2` bundle zeroizes vault and retains zero `device_attest_sk`.
//! - P1-2: Orbit Builder `EmergencySkipAheadRecoverV25` enforces `max(1 + min_epoch, 2)` lower bound
//!   (`prefix_end = 1` rejected with 0 RPMB writes, `2` succeeds, source-bound `min_epoch = 0` rejected).
//! - P2-4: `active_slot_count` excludes tombstoned slots consistently across `CMD_STATUS_V25`,
//!   `CMD_GET_STATUS`, and `Eip8559FreezeBoard`.
//! - P2-3 & P2-6: All 15 `CMD_*_V25` (`0x0009..=0x0017`) capacity bounds, `0/1/31/32/48/49` &
//!   tombstoned directory boundaries, disabled/pruned rejections, and 48-slot UART log gate.

#[cfg(feature = "v25-dev-unlocked")]
#[path = "common/v25.rs"]
mod v25;
#[cfg(feature = "v25-dev-unlocked")]
#[path = "common/v25_handover.rs"]
mod v25_handover;

use tz_signer_core::v5_engine::{is_v25_cmd, min_output_capacity_v25};
#[cfg(feature = "v25-dev-unlocked")]
use tz_signer_core::v5_engine::V25_UART_LOG_MAX_BOARD_BYTES;
use tz_signer_wire::*;

#[test]
fn p2_6_all_15_v25_commands_capacity_and_slot_boundaries() {
    assert!(!is_v25_cmd(CMD_INIT_V25 - 1));
    assert!(!is_v25_cmd(CMD_EXPORT_VRF_LEVEL10_ROOTS_V25 + 1));
    assert_eq!(min_output_capacity_v25(CMD_GET_STATUS, &[], 0), None);

    let all_15: Vec<u32> = (CMD_INIT_V25..=CMD_EXPORT_VRF_LEVEL10_ROOTS_V25).collect();
    assert_eq!(all_15.len(), 15);
    for &cmd in &all_15 {
        assert!(is_v25_cmd(cmd), "0x{cmd:04x} must be recognized as V25 cmd");
        let cap = min_output_capacity_v25(cmd, &[], 0).expect("Some capacity");
        #[cfg(not(feature = "v25-dev-unlocked"))]
        assert_eq!(cap, 64, "locked build 0x{cmd:04x} must return 64");
        #[cfg(feature = "v25-dev-unlocked")]
        assert!(cap >= 64, "unlocked build 0x{cmd:04x} cap={cap}");
    }

    #[cfg(feature = "v25-dev-unlocked")]
    {
        use tz_signer_wire::pq_v25::{
            Erc8517Role, LeanXmssV25PublicKey, V5Mode, V5_ANCHOR_LEN, V5_MAX_CLOSED_INTERVALS,
        };
        use tz_signer_wire::pq_v25_ext::Eip8559IntervalV25;
        use tz_signer_wire::pq_v25_handover::{
            Eip8559BoardFreezeRequestV25, Eip8559BoardFreezeResponseV25, Eip8559BoardFrozenSlotV25,
        };
        let freeze_action = AdminActionV25::Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25 {
            target_device_pk: [0x11; 32],
            target_nonce: [0x22; 32],
        });
        let freeze_env = encode_frame(&AdminCommandEnvelopeV25 {
            nonce: 1,
            raw_action: postcard::to_allocvec(&freeze_action).unwrap(),
            signatures: Vec::new(),
        })
        .unwrap();

        for (slots, expected_board_cap) in [
            (0usize, 1536usize),
            (1, 1536),
            (31, 512 + 31 * 640),
            (32, 512 + 32 * 640),
            (48, 512 + 48 * 640),
            (49, 512 + 48 * 640), // clamped to V5_MAX_VALIDATORS_WIRE = 48
        ] {
            let cap_adm = min_output_capacity_v25(CMD_ADMIN_V25, &freeze_env, slots).unwrap();
            let cap_re = min_output_capacity_v25(CMD_GET_FROZEN_BUNDLE_V25, &[], slots).unwrap();
            assert_eq!(cap_adm, expected_board_cap, "ADMIN freeze cap for slots={slots}");
            assert_eq!(cap_re, expected_board_cap, "REEXPORT cap for slots={slots}");
            assert!(cap_adm <= V25_UART_LOG_MAX_BOARD_BYTES, "must stay <= 32 KiB UART log gate");
        }
        assert_eq!(min_output_capacity_v25(CMD_REVEAL_VRF_V25, &[], 0), Some(1536));
        assert_eq!(min_output_capacity_v25(CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, &[], 0), Some(1024));
        assert_eq!(min_output_capacity_v25(CMD_EXPORT_LEVEL10_ROOTS_V25, &[], 0), Some(512));
        assert_eq!(min_output_capacity_v25(CMD_STATUS_V25, &[], 48), Some(640 + 48 * 160));
        assert_eq!(min_output_capacity_v25(CMD_STATUS_V25, &[], 49), Some(640 + 48 * 160));
        assert_eq!(min_output_capacity_v25(CMD_GET_PUBKEYS_V25, &[], 48), Some(64 + 48 * 160));

        // Worst-case 48-slot frozen bundle (16 closed intervals per slot) MUST fit both
        // min_output_capacity_v25(..., 48) and the 32 KiB UART log gate!
        let max_intervals: Vec<Eip8559IntervalV25> = (0..V5_MAX_CLOSED_INTERVALS as u32)
            .map(|i| Eip8559IntervalV25 { first: i * 1000, last: i * 1000 + 500 })
            .collect();
        let worst_bundle = Eip8559BoardFreezeResponseV25 {
            format_version: 6,
            attest_schema_version: 1,
            genesis_validators_root: [0x4b; 32],
            source_init_id: [0x11; 32],
            source_device_pk: [0x22; 32],
            source_anchor_gen: u64::MAX,
            source_manifest_hash: [0x33; 32],
            target_device_pk: [0x44; 32],
            target_nonce: [0x55; 32],
            transfer_id: [0x66; 32],
            revocation_receipt: [0x77; V5_ANCHOR_LEN],
            slots: (0..48u8)
                .map(|sid| Eip8559BoardFrozenSlotV25 {
                    slot_id: sid,
                    role: Erc8517Role::Validator,
                    xmss_pk: LeanXmssV25PublicKey::from_bytes([sid; 40]),
                    mode: V5Mode::Orbit,
                    closed_intervals: max_intervals.clone(),
                    highest_block_slot: Some(u64::MAX),
                    highest_source_epoch: Some(u64::MAX - 1),
                    highest_target_epoch: Some(u64::MAX),
                    handover_digest: [0x88; 32],
                    handover_attestation_sig: [0x99; 64],
                })
                .collect(),
        };
        let framed = encode_frame(&TaResult::Ok(AdminResponseV25::Eip8559BoardFrozen(worst_bundle)))
            .unwrap();
        assert!(
            framed.len() <= min_output_capacity_v25(CMD_ADMIN_V25, &freeze_env, 48).unwrap(),
            "worst-case 48-slot framed size {} exceeds min_output_capacity_v25",
            framed.len()
        );
        assert!(
            framed.len() <= V25_UART_LOG_MAX_BOARD_BYTES,
            "worst-case 48-slot framed size {} exceeds 32 KiB UART gate",
            framed.len()
        );
    }
}

#[cfg(feature = "v25-dev-unlocked")]
mod unlocked_tests {
    use ed25519_dalek::SigningKey;
    use tz_signer_core::ledger::storage::test_harness::{
        DeterministicTestRng, MemoryStorage, TestMonotonicClock,
    };
    use tz_signer_core::ledger::storage::V5_OBJ_FREEZE_BUNDLE;
    use tz_signer_core::ledger::RawObjectState;
    use tz_signer_core::SignerEngine;
    use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25, InitStageV25};
    use tz_signer_wire::pq_v25::{Erc8517Role, ExportLevel10RootsRequestV25, V5Mode};
    use tz_signer_wire::pq_v25_ext::{
        BootStateV25, DisableValidatorV25, Eip8559IntervalV25, StorageFaultV25,
    };
    use tz_signer_wire::pq_v25_handover::{
        Eip8559BoardFreezeRequestV25, EmergencySkipAheadRecoverV25, SlotHandoverStateV25,
    };
    use tz_signer_wire::pq_v25_vrf::ExportVrfLevel10RootsRequestV25;
    use tz_signer_wire::{EpochLease, TaError};

    use super::v25::*;
    use super::v25_handover::build_import_cmd;

    #[test]
    fn p1_2_orbit_builder_recovery_prefix_lower_bound_and_source_bound_zero_epoch() {
        let admin = SigningKey::from_bytes(&[0x61; 32]);
        let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
        let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
        let ctx = board_ctx(&eng);

        // Slot 0: Unpinned Orbit Builder (expected_source_device_pk = None), cur_next = 0.
        eng.handle_admin_v25(&build_import_cmd(
            &eng, &admin, 1, 0, 6, V5Mode::Orbit, Erc8517Role::Builder, None, [0x41; 32], None, None,
        ))
        .unwrap();
        // Slot 1: Source-pinned Orbit Builder (expected_source_device_pk = Some(src_pk)).
        let src_pk = SigningKey::from_bytes(&[0x77; 32]).verifying_key().to_bytes();
        eng.handle_admin_v25(&build_import_cmd(
            &eng, &admin, 2, 1, 6, V5Mode::Orbit, Erc8517Role::Builder, Some(src_pk), [0x42; 32], None, None,
        ))
        .unwrap();

        // 1. Unpinned Builder with min_epoch = 0 and prefix_end = 1 ([0, 0]) -> PolicyViolation & 0 RPMB writes!
        let w0 = eng.storage().raw_write_counter;
        let bad_prefix1 = AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 {
            slot_id: 0,
            recovery_id: [0x11; 32],
            skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 0 }],
            new_lease: EpochLease { min_epoch: 0, max_epoch: 500 },
            min_block_slot: None,
            min_source_epoch: None,
            min_target_epoch: None,
        });
        assert_eq!(
            eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 3, &bad_prefix1)),
            Err(TaError::PolicyViolation)
        );
        assert_eq!(eng.storage().raw_write_counter, w0, "prefix_end=1 must perform 0 RPMB writes");

        // 2. Unpinned Builder with min_epoch = 0 and prefix_end = 2 ([0, 1]) -> succeeds!
        let ok_prefix2 = AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 {
            slot_id: 0,
            recovery_id: [0x12; 32],
            skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 1 }],
            new_lease: EpochLease { min_epoch: 0, max_epoch: 500 },
            min_block_slot: None,
            min_source_epoch: None,
            min_target_epoch: None,
        });
        eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 3, &ok_prefix2)).unwrap();
        assert_eq!(
            eng.handle_status_v25().unwrap().slots.iter().find(|s| s.slot_id == 0).unwrap().handover_state,
            SlotHandoverStateV25::UnlockedByEmergencySkip
        );

        // 3. Source-pinned Builder with min_epoch = 0 even with prefix_end = 2 -> PolicyViolation & 0 writes!
        let w1 = eng.storage().raw_write_counter;
        let pinned_zero_ep = AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 {
            slot_id: 1,
            recovery_id: [0x13; 32],
            skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 1 }],
            new_lease: EpochLease { min_epoch: 0, max_epoch: 500 },
            min_block_slot: None,
            min_source_epoch: None,
            min_target_epoch: None,
        });
        assert_eq!(
            eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 4, &pinned_zero_ep)),
            Err(TaError::PolicyViolation)
        );
        assert_eq!(eng.storage().raw_write_counter, w1);

        // Source-pinned Builder with min_epoch = 1 & prefix_end = 2 ([0, 1]) succeeds.
        let pinned_ep1 = AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 {
            slot_id: 1,
            recovery_id: [0x14; 32],
            skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 1 }],
            new_lease: EpochLease { min_epoch: 1, max_epoch: 500 },
            min_block_slot: None,
            min_source_epoch: None,
            min_target_epoch: None,
        });
        eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 4, &pinned_ep1)).unwrap();
    }

    #[test]
    fn p2_4_p1_1_p2_6_active_slot_count_tombstones_pruned_rejects_and_corrupt_f3_bundle() {
        let admin = SigningKey::from_bytes(&[0x62; 32]);
        let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
        let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
        let ctx = board_ctx(&eng);
        let mut nonce = 0u64;

        // Provision 3 pruned slots (0, 1, 2), then tombstone slot 1 -> active_slot_count MUST be 2!
        for sid in 0..3u8 {
            gen_pop_register_pruned(
                &mut eng, &admin, &mut nonce, sid, 4, V5Mode::Orbit, Erc8517Role::Validator, Some(u32::from(sid)), Some(0),
            );
        }
        assert_eq!(eng.handle_status_v25().unwrap().active_slot_count, 3);
        assert_eq!(eng.handle_get_status().unwrap().active_slot_count, 3);

        // P2-6: pruned slots reject CMD_EXPORT_LEVEL10_ROOTS_V25 & CMD_EXPORT_VRF_LEVEL10_ROOTS_V25.
        assert_eq!(
            eng.handle_export_level10_roots_v25(&ExportLevel10RootsRequestV25 {
                slot_id: 0, start_subtree: 0, count: 1,
            }),
            Err(TaError::PolicyViolation)
        );
        assert_eq!(
            eng.handle_export_vrf_level10_roots_v25(&ExportVrfLevel10RootsRequestV25 {
                slot_id: 0, start_subtree: 0, count: 1,
            }),
            Err(TaError::PolicyViolation)
        );

        // Tombstone slot 1.
        nonce += 1;
        eng.handle_admin_v25(&make_v5_admin_frame(
            ctx, &admin, nonce, &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 1 }),
        ))
        .unwrap();

        // P2-4: status_v25, compat status, and store.active_slot_count MUST all agree on 2 (not 3)!
        let st25 = eng.handle_status_v25().unwrap();
        let st_compat = eng.handle_get_status().unwrap();
        assert_eq!(st25.slots.len(), 3);
        assert_eq!(st25.active_slot_count, 2);
        assert_eq!(st_compat.slot_count, 3);
        assert_eq!(st_compat.active_slot_count, 2);
        assert_eq!(eng.v5_store().active_slot_count(), 2);

        // P2-6: disabled slot rejected on level-10 export.
        assert_eq!(
            eng.handle_export_level10_roots_v25(&ExportLevel10RootsRequestV25 {
                slot_id: 1, start_subtree: 0, count: 1,
            }),
            Err(TaError::PolicyViolation)
        );

        // Freeze board -> bundle contains exactly 2 active slots (matches active_slot_count == 2)!
        let mut eng_b = SignerEngine::open(
            MemoryStorage::new(), DeterministicTestRng::new([0x72; 32]), TestMonotonicClock::new(0),
        ).unwrap();
        eng_b.handle_init_v25(&make_v5_init_req_full(
            &admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::FullBootstrap, None,
        )).unwrap();
        let target_pk = board_ctx(&eng_b).0;

        nonce += 1;
        let AdminResponseV25::Eip8559BoardFrozen(bundle) = eng
            .handle_admin_v25(&make_v5_admin_frame(
                ctx, &admin, nonce,
                &AdminActionV25::Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25 {
                    target_device_pk: target_pk, target_nonce: [0x55; 32],
                }),
            ))
            .unwrap()
        else { panic!("expected Eip8559BoardFrozen") };
        assert_eq!(bundle.slots.len(), 2);
        assert!(!bundle.slots.iter().any(|s| s.slot_id == 1));

        // P1-1 & P2-6: corrupt V5_OBJ_FREEZE_BUNDLE on disk -> cold boot enters F3(RevokedTombstone)
        // with vault=None AND revoked_device_attest_sk=None AND CMD_GET_FROZEN_BUNDLE_V25=StorageError!
        let mut corrupt_st = eng.storage().clone();
        let mut bad_bundle = corrupt_st.snapshot_raw(V5_OBJ_FREEZE_BUNDLE).unwrap();
        bad_bundle[10] ^= 0xFF;
        corrupt_st.overwrite_raw(V5_OBJ_FREEZE_BUNDLE, RawObjectState::Present(bad_bundle));
        let reopen_corrupt = SignerEngine::open(
            corrupt_st, DeterministicTestRng::new([0x73; 32]), TestMonotonicClock::new(0),
        ).unwrap();
        let st_c = reopen_corrupt.handle_status_v25().unwrap();
        assert_eq!(st_c.boot_state, BootStateV25::F3);
        assert_eq!(st_c.storage_fault, Some(StorageFaultV25::RevokedTombstone));
        assert!(reopen_corrupt.v5_store().vault.is_none());
        assert!(reopen_corrupt.v5_store().sdir.is_none());
        assert!(reopen_corrupt.v5_store().revoked_freeze_bundle.is_none());
        assert!(reopen_corrupt.v5_store().revoked_device_attest_sk.is_none());
        assert_eq!(reopen_corrupt.handle_get_frozen_bundle_v25(), Err(TaError::StorageError));
    }

    #[test]
    fn p2_4_admin_xmss_leaf_watermark_isolated_without_double_signing() {
        use ed25519_dalek::Signer;
        use tz_signer_core::crypto::admin_auth_v25::{
            compute_admin_signing_digest_v6, verify_admin_signatures_v25,
        };
        use tz_signer_core::crypto::xmss_v25;
        use tz_signer_core::crypto::CryptoError;
        use tz_signer_wire::admin_auth_v25::{AdminKeyV25, AdminSignatureV25};
        use tz_signer_wire::NetworkClass;

        let admin = SigningKey::from_bytes(&[0x65; 32]);
        let seed = [0x39; 32];
        let (pk_raw, cache) = lean_xmss_v25::generate_from_seed_log_lifetime(&seed, 4).unwrap();
        let pk = tz_signer_wire::pq_v25::LeanXmssV25PublicKey::from_bytes(pk_raw.to_bytes());
        let signers = [AdminKeyV25 {
            ed25519_pk: admin.verifying_key().to_bytes(),
            xmss: Some(pk.clone()),
        }];
        let (dev_pk, init_id, gvr, nonce) = ([0x11; 32], [0x22; 32], [0x4b; 32], 2u64);
        let raw_action = b"isolated-watermark-check";
        let digest = compute_admin_signing_digest_v6(
            &dev_pk, &init_id, &gvr, CHAIN_ID, NetworkClass::Mainnet, nonce, raw_action,
        );
        let mut msg = [0u8; 40];
        msg[..32].copy_from_slice(&digest);
        msg[32..].copy_from_slice(&nonce.to_be_bytes());
        // Single XMSS signature ever produced on leaf 2 (zero double-signing on any leaf!).
        let sig_leaf2 = xmss_v25::sign_from_seed_cache(&seed, &pk, &cache, &msg, 2).unwrap();
        let sigs = [AdminSignatureV25 {
            signer_index: 0,
            ed25519_sig: admin.sign(&digest).to_bytes(),
            xmss_sig: Some(sig_leaf2),
        }];

        // Positive control: with watermark Some(1), the EXACT envelope verifies 100% valid!
        let (n_ok, leaves_ok) = verify_admin_signatures_v25(
            &signers, 1, &dev_pk, &init_id, &gvr, CHAIN_ID, NetworkClass::Mainnet,
            1, &[Some(1)], nonce, raw_action, &sigs,
        ).unwrap();
        assert_eq!((n_ok, leaves_ok), (2, vec![Some(2)]));

        // Falsifiable watermark isolation: EXACT same valid envelope & message rejected ONLY
        // because last_xmss_leaves is >= 2 (equal leaf 2 and higher leaf 3).
        assert_eq!(
            verify_admin_signatures_v25(
                &signers, 1, &dev_pk, &init_id, &gvr, CHAIN_ID, NetworkClass::Mainnet,
                1, &[Some(2)], nonce, raw_action, &sigs,
            ),
            Err(CryptoError::UnauthorizedAdmin),
            "leaf == prev_watermark must fail watermark guard even when XMSS signature is valid"
        );
        assert_eq!(
            verify_admin_signatures_v25(
                &signers, 1, &dev_pk, &init_id, &gvr, CHAIN_ID, NetworkClass::Mainnet,
                1, &[Some(3)], nonce, raw_action, &sigs,
            ),
            Err(CryptoError::UnauthorizedAdmin),
            "leaf < prev_watermark must fail watermark guard even when XMSS signature is valid"
        );
    }
}
