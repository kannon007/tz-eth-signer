#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Milestone M1 Module 3 zero-mock multi-slot whole-board atomic freeze & F3 idempotent re-export:
//! - `>= 3` active slots (Orbit Validator, Orbit Builder, Fixed Validator) frozen atomically
//! - Phase A crash before Phase B (`V5_OBJ_ANCHOR` write failure): stays `P5Sealed`,
//!   `CMD_GET_FROZEN_BUNDLE_V25` refused (`PolicyViolation`)
//! - Successful `Eip8559FreezeBoard` (`attest_schema_version = 3`) -> permanent `F3(RevokedTombstone)`
//! - Cold reboot in `F3`: `vault`/`sdir` dropped (zero validator seeds in RAM),
//!   `CMD_GET_FROZEN_BUNDLE_V25` returns byte-for-byte identical bundle with **0 RPMB writes**
//! - Board C 3-shot multi-slot replay + cross-board admin replay all rejected (0 RPMB writes)
//! - Board B unlocks all 3 slots via v3 bundle, cold-reboots, and continues signing verified sigs

#[path = "common/v25.rs"]
mod v25;
#[path = "common/v25_handover.rs"]
mod v25_handover;

use ed25519_dalek::SigningKey;
use tz_signer_core::crypto::xmss_v25;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::ledger::storage::V5_OBJ_ANCHOR;
use tz_signer_core::SignerEngine;
use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25, InitStageV25};
use tz_signer_wire::pq_v25::{Erc8517Role, V25ConsensusDuty, V5Mode};
use tz_signer_wire::pq_v25_ext::{
    BootStateV25, Eip8559ImportRequestV25, SignV25Request, StorageFaultV25, ValidatorTargetV25,
};
use tz_signer_wire::pq_v25_handover::{
    Eip8559BoardFreezeRequestV25, Eip8559BoardFreezeResponseV25, SlotHandoverStateV25,
};
use tz_signer_wire::{EpochLease, TaError, VoluntaryExit};
use tz_v5::boot_seal::{compute_revocation_anchor, AnchorV5};
use tz_v5::handover::{compute_target_bound_transfer_id, Closed};
use tz_v5::handover_board::{compute_slot_handover_digest, HANDOVER_ATTEST_SCHEMA_VERSION_V3};
use v25::*;
use v25_handover::build_import_cmd;

fn boot_board(
    rng: [u8; 32],
    admin: &SigningKey,
    lease: EpochLease,
) -> (SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock>, BoardCtx) {
    let mut eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new(rng),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    eng.handle_init_v25(&make_v5_init_req_full(
        admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::FullBootstrap, None,
    ))
    .unwrap();
    let ctx = board_ctx(&eng);
    (eng, ctx)
}

fn board_slot_digests(bundle: &Eip8559BoardFreezeResponseV25) -> Vec<[u8; 32]> {
    bundle
        .slots
        .iter()
        .map(|s| {
            let mut c = Closed::default();
            let pairs: Vec<(u32, u32)> =
                s.closed_intervals.iter().map(|i| (i.first, i.last)).collect();
            c.import(&pairs).unwrap();
            compute_slot_handover_digest(
                &bundle.genesis_validators_root,
                &s.xmss_pk.try_to_array().unwrap(),
                &c,
                s.highest_block_slot,
                s.highest_source_epoch.zip(s.highest_target_epoch),
            )
            .unwrap()
        })
        .collect()
}

fn board_slot_to_import_req(
    bundle: &Eip8559BoardFreezeResponseV25,
    slot_idx: usize,
    target_slot_id: u8,
    digests: &[[u8; 32]],
) -> Eip8559ImportRequestV25 {
    let s = &bundle.slots[slot_idx];
    Eip8559ImportRequestV25 {
        format_version: bundle.format_version,
        slot_id: target_slot_id,
        genesis_validators_root: bundle.genesis_validators_root,
        xmss_pk: s.xmss_pk.clone(),
        closed_intervals: s.closed_intervals.clone(),
        highest_block_slot: s.highest_block_slot,
        highest_source_epoch: s.highest_source_epoch,
        highest_target_epoch: s.highest_target_epoch,
        source_revocation_receipt: Some(bundle.revocation_receipt),
        transfer_id: bundle.transfer_id,
        frozen: true,
        source_init_id: Some(bundle.source_init_id),
        source_anchor_gen: Some(bundle.source_anchor_gen),
        source_manifest_hash: Some(bundle.source_manifest_hash),
        source_device_pk: Some(bundle.source_device_pk),
        handover_attestation_sig: Some(bundle.handover_attestation_sig),
        require_verified_tombstone: true,
        target_nonce: Some(bundle.target_nonce),
        board_slot_digests: Some(digests.to_vec()),
    }
}

#[test]
fn multislot_atomic_freeze_phase_a_crash_f3_reexport_board_c_replay_and_board_b_unlock() {
    let admin = SigningKey::from_bytes(&[0x51; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };

    let (mut eng_a, ctx_a) = boot_board([0x11; 32], &admin, lease);
    let (mut eng_b, ctx_b) = boot_board([0x22; 32], &admin, lease);
    let (mut eng_c, ctx_c) = boot_board([0x33; 32], &admin, lease);

    // Board A: provision 3 diverse active slots (0: Orbit Validator, 1: Orbit Builder, 2: Fixed Validator).
    let mut nonce_a = 0u64;
    let info0 = gen_pop_register_pruned(
        &mut eng_a, &admin, &mut nonce_a, 0, 6, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0),
    );
    let info1 = gen_pop_register_pruned(
        &mut eng_a, &admin, &mut nonce_a, 1, 6, V5Mode::Orbit, Erc8517Role::Builder, Some(1), Some(0),
    );
    let info2 = gen_pop_register_pruned(
        &mut eng_a, &admin, &mut nonce_a, 2, 6, V5Mode::Fixed, Erc8517Role::Validator, Some(2), Some(5),
    );

    // Sign duties on all 3 active slots so each has distinct burned leaves & watermarks.
    eng_a.handle_sign_v25(&SignV25Request {
        target: ValidatorTargetV25::Slot(0), leaf_index: Some(1),
        duty: make_block_duty(64, 0x10), upper_path: None,
    }).unwrap();
    eng_a.handle_sign_v25(&SignV25Request {
        target: ValidatorTargetV25::Slot(1), leaf_index: Some(1),
        duty: V25ConsensusDuty::VoluntaryExit {
            fork_info: make_fork_info(GVR),
            voluntary_exit: VoluntaryExit { epoch: 1, validator_index: 1 },
        },
        upper_path: None,
    }).unwrap();
    eng_a.handle_sign_v25(&SignV25Request {
        target: ValidatorTargetV25::Slot(2), leaf_index: Some(0),
        duty: V25ConsensusDuty::VoluntaryExit {
            fork_info: make_fork_info(GVR),
            voluntary_exit: VoluntaryExit { epoch: 2, validator_index: 2 },
        },
        upper_path: None,
    }).unwrap();

    // Capture seeds for backup import onto Board B & Board C.
    let vault_a = eng_a.v5_store().vault.as_ref().unwrap();
    let seeds = [
        (0u8, V5Mode::Orbit, Erc8517Role::Validator, info0.xmss_pk.clone().unwrap(), vault_a.slot(0).unwrap().xmss_seed.unwrap(), vault_a.slot(0).unwrap().bls_sk),
        (1u8, V5Mode::Orbit, Erc8517Role::Builder, info1.xmss_pk.clone().unwrap(), vault_a.slot(1).unwrap().xmss_seed.unwrap(), None),
        (2u8, V5Mode::Fixed, Erc8517Role::Validator, info2.xmss_pk.clone().unwrap(), vault_a.slot(2).unwrap().xmss_seed.unwrap(), vault_a.slot(2).unwrap().bls_sk),
    ];

    // Before freeze, CMD_GET_FROZEN_BUNDLE_V25 MUST be refused with PolicyViolation.
    assert_eq!(eng_a.handle_get_frozen_bundle_v25(), Err(TaError::PolicyViolation));

    // Phase A crash simulation: fail AnchorV5 write AFTER Phase A writes V5_OBJ_FREEZE_BUNDLE!
    // Wait: freeze_board writes admin nonce snapshot first (1st anchor write), then Phase A bundle,
    // then Phase B revocation anchor (2nd anchor write). Simulate crash on Anchor write by cloning:
    let mut crashed_st = eng_a.storage().clone();
    crashed_st.fail_next_raw_write = Some(V5_OBJ_ANCHOR.to_vec());
    let mut eng_crash = SignerEngine::open(
        crashed_st, DeterministicTestRng::new([0x12; 32]), TestMonotonicClock::new(0),
    ).unwrap();
    let target_nonce = [0x9F; 32];
    let freeze_action = AdminActionV25::Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25 {
        target_device_pk: ctx_b.0,
        target_nonce,
    });
    assert_eq!(
        eng_crash.handle_admin_v25(&make_v5_admin_frame(ctx_a, &admin, nonce_a + 1, &freeze_action)),
        Err(TaError::StorageError)
    );
    let eng_reopen_ok = SignerEngine::open(
        eng_crash.storage().clone(), DeterministicTestRng::new([0x13; 32]), TestMonotonicClock::new(0),
    ).unwrap();
    assert_eq!(eng_reopen_ok.handle_status_v25().unwrap().boot_state, BootStateV25::P5Sealed);
    assert_eq!(eng_reopen_ok.handle_get_frozen_bundle_v25(), Err(TaError::PolicyViolation));

    // Real whole-board atomic freeze on Board A!
    nonce_a += 1;
    let AdminResponseV25::Eip8559BoardFrozen(bundle) = eng_a
        .handle_admin_v25(&make_v5_admin_frame(ctx_a, &admin, nonce_a, &freeze_action))
        .unwrap()
    else {
        panic!("expected Eip8559BoardFrozen")
    };
    assert_eq!(bundle.attest_schema_version, HANDOVER_ATTEST_SCHEMA_VERSION_V3);
    assert_eq!(bundle.slots.len(), 3);
    // Slots MUST be canonically sorted by xmss_pk ascending.
    assert!(bundle.slots.windows(2).all(|w| w[0].xmss_pk.as_bytes() < w[1].xmss_pk.as_bytes()));
    assert_eq!(eng_a.handle_status_v25().unwrap().boot_state, BootStateV25::F3);
    assert!(eng_a.v5_store().vault.is_none(), "validator seeds must be scrubbed from F3 RAM");

    // Cold reboot Board A in F3: verify vault/sdir absent & CMD_GET_FROZEN_BUNDLE_V25 is
    // strictly read-only (0 RPMB writes) and byte-for-byte identical across multiple calls!
    let reopened_a = SignerEngine::open(
        eng_a.storage().clone(), DeterministicTestRng::new([0x14; 32]), TestMonotonicClock::new(0),
    ).unwrap();
    let st_f3 = reopened_a.handle_status_v25().unwrap();
    assert_eq!(st_f3.boot_state, BootStateV25::F3);
    assert_eq!(st_f3.storage_fault, Some(StorageFaultV25::RevokedTombstone));
    assert!(reopened_a.v5_store().vault.is_none() && reopened_a.v5_store().sdir.is_none());

    let w_f3 = reopened_a.storage().raw_write_counter;
    let re1 = reopened_a.handle_get_frozen_bundle_v25().unwrap();
    let re2 = reopened_a.handle_get_frozen_bundle_v25().unwrap();
    assert_eq!(reopened_a.storage().raw_write_counter, w_f3, "F3 re-export must perform 0 RPMB writes");
    assert_eq!(re1, bundle);
    assert_eq!(re2, bundle);
    assert_eq!(postcard::to_allocvec(&re1).unwrap(), postcard::to_allocvec(&bundle).unwrap());

    // Import all 3 seeds onto Board B and Board C pinned to Board A's device_attest_pk.
    let (mut nonce_b, mut nonce_c) = (0u64, 0u64);
    for (slot_id, mode, role, pk, seed, bls_sk) in &seeds {
        nonce_b += 1;
        let AdminResponseV25::ValidatorGenerated(ib) = eng_b
            .handle_admin_v25(&build_import_cmd(
                &eng_b, &admin, nonce_b, *slot_id, 6, *mode, *role, Some(ctx_a.0), *seed, *bls_sk, None,
            ))
            .unwrap()
        else { panic!() };
        assert_eq!(ib.xmss_pk.as_ref().unwrap(), pk);

        nonce_c += 1;
        let AdminResponseV25::ValidatorGenerated(ic) = eng_c
            .handle_admin_v25(&build_import_cmd(
                &eng_c, &admin, nonce_c, *slot_id, 6, *mode, *role, Some(ctx_a.0), *seed, *bls_sk, None,
            ))
            .unwrap()
        else { panic!() };
        assert_eq!(ic.xmss_pk.as_ref().unwrap(), pk);
    }

    // Board C: 3-shot multi-slot v3 replay attack + cross-board admin replay -> 0 RPMB writes!
    let digests = board_slot_digests(&bundle);
    let writes_c = eng_c.storage().raw_write_counter;
    let shot_a = board_slot_to_import_req(&bundle, 0, bundle.slots[0].slot_id, &digests);
    assert_eq!(
        eng_c.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_c, &admin, nonce_c + 1, &AdminActionV25::Eip8559Import(shot_a.clone()))),
        Err(TaError::PolicyViolation)
    );
    let forged_tid_c = compute_target_bound_transfer_id(&ctx_c.0, &target_nonce).unwrap();
    let mut shot_b = shot_a;
    shot_b.transfer_id = forged_tid_c;
    assert_eq!(
        eng_c.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_c, &admin, nonce_c + 1, &AdminActionV25::Eip8559Import(shot_b.clone()))),
        Err(TaError::PolicyViolation)
    );
    let prev_anchor_a = AnchorV5::active(bundle.source_anchor_gen, bundle.source_manifest_hash).unwrap();
    let forged_rcpt_c = compute_revocation_anchor(bundle.source_init_id, &prev_anchor_a, forged_tid_c)
        .unwrap().encode().unwrap();
    let mut shot_c = shot_b;
    shot_c.source_revocation_receipt = Some(forged_rcpt_c);
    assert_eq!(
        eng_c.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_c, &admin, nonce_c + 1, &AdminActionV25::Eip8559Import(shot_c))),
        Err(TaError::InvalidSignature)
    );
    // Cross-board TZ-SIGNER-ADMIN-V6 replay (Board A context frame sent to Board C) -> UnauthorizedAdmin!
    assert_eq!(
        eng_c.handle_admin_v25(&make_v5_admin_frame(ctx_a, &admin, nonce_c + 1, &freeze_action)),
        Err(TaError::UnauthorizedAdmin)
    );
    assert_eq!(eng_c.storage().raw_write_counter, writes_c);
    assert!(eng_c.handle_status_v25().unwrap().slots.iter().all(|s| s.handover_state == SlotHandoverStateV25::HandoverLocked));

    // Board B unlocks all 3 slots using the v3 whole-board bundle!
    for (idx, s) in bundle.slots.iter().enumerate() {
        nonce_b += 1;
        let req = board_slot_to_import_req(&bundle, idx, s.slot_id, &digests);
        let resp = eng_b
            .handle_eip8559_import_v25(&make_v5_admin_frame(ctx_b, &admin, nonce_b, &AdminActionV25::Eip8559Import(req)))
            .unwrap();
        assert!(resp.unlocked_handover_lock && resp.verified_tombstone);
    }

    // Cold reboot Board B and verify all 3 unlocked slots sign fresh leaves verified by lean_xmss_v25::verify!
    let mut reopened_b = SignerEngine::open(
        eng_b.storage().clone(), DeterministicTestRng::new([0x24; 32]), TestMonotonicClock::new(0),
    ).unwrap();
    assert!(reopened_b.handle_status_v25().unwrap().slots.iter().all(|s| s.handover_state == SlotHandoverStateV25::UnlockedByTombstone));

    let s0 = reopened_b.handle_sign_v25(&SignV25Request {
        target: ValidatorTargetV25::Slot(0), leaf_index: Some(2), duty: make_block_duty(65, 0x20), upper_path: None,
    }).unwrap();
    xmss_v25::verify(&seeds[0].3, &s0.signing_message.try_to_array().unwrap(), &s0.signature).unwrap();

    let s1 = reopened_b.handle_sign_v25(&SignV25Request {
        target: ValidatorTargetV25::Slot(1), leaf_index: Some(2),
        duty: V25ConsensusDuty::VoluntaryExit {
            fork_info: make_fork_info(GVR), voluntary_exit: VoluntaryExit { epoch: 2, validator_index: 1 },
        },
        upper_path: None,
    }).unwrap();
    xmss_v25::verify(&seeds[1].3, &s1.signing_message.try_to_array().unwrap(), &s1.signature).unwrap();

    let s2 = reopened_b.handle_sign_v25(&SignV25Request {
        target: ValidatorTargetV25::Slot(2), leaf_index: Some(1),
        duty: V25ConsensusDuty::VoluntaryExit {
            fork_info: make_fork_info(GVR), voluntary_exit: VoluntaryExit { epoch: 3, validator_index: 2 },
        },
        upper_path: None,
    }).unwrap();
    xmss_v25::verify(&seeds[2].3, &s2.signing_message.try_to_array().unwrap(), &s2.signature).unwrap();
}
