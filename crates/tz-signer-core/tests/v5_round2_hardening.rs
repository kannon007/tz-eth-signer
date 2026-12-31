#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Round 2 Wave 1 zero-mock hardening suite:
//! - P1-1: Fail-closed `V5_OBJ_ANCHOR` write/readback failure synchronization (`F3`)
//! - P1-2: Single-active-slot `--freeze-for-handover` guard (0 RPMB writes on refusal)
//! - P1-3: `Mode::Fixed` cursor advancement past imported closed intervals & `ATT` exhaustion
//! - P1-4: Global `epoch_lease` strict monotonicity & per-slot burst reset in `EmergencySkipAheadRecoverV25`
//! - P1-6: Builder duty isolation, empty watermarks, and hardware active-slot export gate

#[path = "common/v25.rs"]
mod v25;
#[path = "common/v25_handover.rs"]
mod v25_handover;

use ed25519_dalek::SigningKey;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::ledger::storage::{RawObjectState, SecureStorage, StorageSlot, V5_OBJ_ANCHOR};
use tz_signer_core::SignerEngine;
use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25};
use tz_signer_wire::pq_v25::{
    Erc8517Role, SignBatchItemV25, SignBatchRequestV25, V25ConsensusDuty, V5Mode,
};
use tz_signer_wire::pq_v25_ext::{
    BootStateV25, DisableValidatorV25, Eip8559ExportRequestV25, Eip8559ImportRequestV25,
    Eip8559IntervalV25, ResetDpaLockoutV25, SignV25Request, StorageFaultV25, ValidatorTargetV25,
};
use tz_signer_wire::pq_v25_handover::EmergencySkipAheadRecoverV25;
use tz_signer_wire::{EpochLease, TaError, ValidatorSlotId, VoluntaryExit};
use tz_v5::policy::ATT;
use v25::*;
use v25_handover::build_import_cmd;

#[derive(Clone, Copy)]
enum AnchorFaultMode { FailWrite, FailReadbackIo, FailReadbackTampered }

#[derive(Clone)]
struct AnchorFaultStorage {
    inner: MemoryStorage,
    mode: AnchorFaultMode,
    skip_anchor_writes: usize,
    armed: bool,
    tripped_readback: bool,
}

impl AnchorFaultStorage {
    fn new(inner: MemoryStorage, mode: AnchorFaultMode, skip_anchor_writes: usize) -> Self {
        Self { inner, mode, skip_anchor_writes, armed: true, tripped_readback: false }
    }
}

impl SecureStorage for AnchorFaultStorage {
    type Error = ();
    fn load_slot(&self, slot: StorageSlot) -> Result<Option<Vec<u8>>, ()> {
        self.inner.load_slot(slot).map_err(|_| ())
    }
    fn commit_slot(&mut self, slot: StorageSlot, data: &[u8]) -> Result<(), ()> {
        self.inner.commit_slot(slot, data).map_err(|_| ())
    }
    fn read_raw_object(&self, id: &[u8]) -> Result<RawObjectState, ()> {
        if self.tripped_readback && id == V5_OBJ_ANCHOR {
            return match self.mode {
                AnchorFaultMode::FailReadbackIo => Err(()),
                AnchorFaultMode::FailReadbackTampered => {
                    let RawObjectState::Present(mut b) = self.inner.read_raw_object(id).map_err(|_| ())? else {
                        return Err(());
                    };
                    b[0] ^= 0xFF;
                    Ok(RawObjectState::Present(b))
                }
                AnchorFaultMode::FailWrite => self.inner.read_raw_object(id).map_err(|_| ()),
            };
        }
        self.inner.read_raw_object(id).map_err(|_| ())
    }
    fn write_raw_object(&mut self, id: &[u8], data: &[u8]) -> Option<Result<(), ()>> {
        if self.armed && id == V5_OBJ_ANCHOR {
            if self.skip_anchor_writes > 0 {
                self.skip_anchor_writes -= 1;
                return self.inner.write_raw_object(id, data).map(|r| r.map_err(|_| ()));
            }
            self.armed = false;
            return match self.mode {
                AnchorFaultMode::FailWrite => Some(Err(())),
                AnchorFaultMode::FailReadbackIo | AnchorFaultMode::FailReadbackTampered => {
                    let res = self.inner.write_raw_object(id, data).map(|r| r.map_err(|_| ()));
                    self.tripped_readback = true;
                    res
                }
            };
        }
        self.inner.write_raw_object(id, data).map(|r| r.map_err(|_| ()))
    }
    fn estimated_rpmb_payload_frames(&self) -> Option<u64> {
        self.inner.estimated_rpmb_payload_frames()
    }
}

fn exit_req(slot_id: u8, leaf_index: Option<u32>, epoch: u64) -> SignV25Request {
    SignV25Request {
        target: ValidatorTargetV25::Slot(slot_id),
        leaf_index,
        duty: V25ConsensusDuty::VoluntaryExit {
            fork_info: make_fork_info(GVR),
            voluntary_exit: VoluntaryExit { epoch, validator_index: 0 },
        },
        upper_path: None,
    }
}

fn plain_import(
    slot_id: u8,
    xmss_pk: tz_signer_wire::LeanXmssV25PublicKey,
    closed_intervals: Vec<Eip8559IntervalV25>,
    blk: Option<u64>,
    src: Option<u64>,
    tgt: Option<u64>,
    transfer_id: [u8; 32],
) -> Eip8559ImportRequestV25 {
    Eip8559ImportRequestV25 {
        format_version: 6, slot_id, genesis_validators_root: GVR, xmss_pk, closed_intervals,
        highest_block_slot: blk, highest_source_epoch: src, highest_target_epoch: tgt,
        source_revocation_receipt: None, transfer_id, frozen: false,
        source_init_id: None, source_anchor_gen: None, source_manifest_hash: None,
        source_device_pk: None, handover_attestation_sig: None, require_verified_tombstone: false,
        target_nonce: None, signed_blocks: Vec::new(), signed_attestations: Vec::new(),
    }
}

fn assert_all_ops_refused_f3<S: SecureStorage>(
    eng: &mut SignerEngine<S, DeterministicTestRng, TestMonotonicClock>,
    ctx: BoardCtx,
    admin: &SigningKey,
    nonce: u64,
    expected_fault: StorageFaultV25,
) {
    let st = eng.handle_status_v25().unwrap();
    assert_eq!((st.boot_state, st.storage_fault), (BootStateV25::F3, Some(expected_fault)));
    assert_eq!(
        eng.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0), leaf_index: None,
            duty: make_block_duty(10, 0x01), upper_path: None,
        }),
        Err(TaError::StorageError)
    );
    assert_eq!(
        eng.handle_sign_batch_v25(&SignBatchRequestV25 {
            items: vec![SignBatchItemV25 {
                slot_id: ValidatorSlotId(0), leaf_index: 1,
                duty: make_block_duty(11, 0x02), upper_path: None,
            }],
        }),
        Err(TaError::StorageError)
    );
    let f = make_v5_admin_frame(
        ctx, admin, nonce + 1, &AdminActionV25::ResetDpaLockout(ResetDpaLockoutV25 { slot_id: 0 }),
    );
    assert_eq!(eng.handle_admin_v25(&f), Err(TaError::StorageError));
}

#[test]
fn p1_1_anchor_write_and_readback_failures_poison_f3_immediately() {
    let admin = SigningKey::from_bytes(&[0xA1; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };

    for (mode, expected_fault, expect_cold_revoked) in [
        (AnchorFaultMode::FailReadbackIo, StorageFaultV25::RevokedTombstone, true),
        (AnchorFaultMode::FailReadbackTampered, StorageFaultV25::RevokedTombstone, true),
        (AnchorFaultMode::FailWrite, StorageFaultV25::PostSealCorruptOrRollback, false),
    ] {
        let mut base = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
        let ctx = board_ctx(&base);
        let mut nonce = 0u64;
        gen_pop_register_pruned(
            &mut base, &admin, &mut nonce, 0, 4, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0),
        );
        // Skip the 1st V5_OBJ_ANCHOR write (admin_nonce snapshot) so fault hits commit_revocation_anchor!
        let mut eng = SignerEngine::open(
            AnchorFaultStorage::new(base.storage().clone(), mode, 1),
            DeterministicTestRng::new([0xA2; 32]),
            TestMonotonicClock::new(0),
        ).unwrap();
        let target_pk = SigningKey::from_bytes(&[0xD2; 32]).verifying_key().to_bytes();
        let freeze_f = make_v5_admin_frame(
            ctx, &admin, nonce + 1,
            &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
                slot_id: 0, freeze_for_handover: true,
                target_device_pk: Some(target_pk), target_nonce: Some([0xD1; 32]),
            }),
        );
        assert_eq!(eng.handle_eip8559_export_v25(&freeze_f), Err(TaError::StorageError));
        assert_all_ops_refused_f3(&mut eng, ctx, &admin, nonce + 1, expected_fault);

        let reopened = SignerEngine::open(
            eng.storage().inner.clone(), DeterministicTestRng::new([0xA3; 32]), TestMonotonicClock::new(0),
        ).unwrap();
        let st_re = reopened.handle_status_v25().unwrap();
        if expect_cold_revoked {
            assert_eq!((st_re.boot_state, st_re.storage_fault), (BootStateV25::F3, Some(StorageFaultV25::RevokedTombstone)));
        } else {
            assert_eq!(st_re.boot_state, BootStateV25::P5Sealed);
        }
    }
}

#[test]
fn p1_2_multi_active_slot_freeze_rejected_until_others_disabled() {
    let admin = SigningKey::from_bytes(&[0xB1; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let ctx = board_ctx(&eng);
    let mut nonce = 0u64;
    for slot in [0u8, 1u8] {
        gen_pop_register_pruned(
            &mut eng, &admin, &mut nonce, slot, 4, V5Mode::Orbit, Erc8517Role::Validator, Some(u32::from(slot)), Some(0),
        );
    }

    let target_pk = SigningKey::from_bytes(&[0x79; 32]).verifying_key().to_bytes();
    let w0 = eng.storage().raw_write_counter;
    let bad = make_v5_admin_frame(
        ctx, &admin, nonce + 1,
        &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
            slot_id: 0, freeze_for_handover: true,
            target_device_pk: Some(target_pk), target_nonce: Some([0x77; 32]),
        }),
    );
    assert_eq!(eng.handle_eip8559_export_v25(&bad), Err(TaError::PolicyViolation));
    assert_eq!(eng.storage().raw_write_counter, w0);
    assert_eq!(eng.handle_status_v25().unwrap().boot_state, BootStateV25::P5Sealed);

    nonce += 1;
    eng.handle_admin_v25(&make_v5_admin_frame(
        ctx, &admin, nonce, &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 1 }),
    )).unwrap();
    nonce += 1;
    let ok = eng.handle_eip8559_export_v25(&make_v5_admin_frame(
        ctx, &admin, nonce,
        &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
            slot_id: 0, freeze_for_handover: true,
            target_device_pk: Some(target_pk), target_nonce: Some([0x78; 32]),
        }),
    )).unwrap();
    assert!(ok.frozen);
    assert_eq!(eng.handle_status_v25().unwrap().boot_state, BootStateV25::F3);
}

#[test]
fn p1_3_mode_fixed_cursor_advances_past_imported_closed_and_att_exhaustion() {
    let admin = SigningKey::from_bytes(&[0xC1; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };

    // 1. [0, 0] -> Exit leaf 1 (leaf 0 -> LeafReuseViolation); then [0, 5] -> Exit leaf 6!
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Fixed, lease);
    let ctx1 = board_ctx(&eng);
    let mut nonce = 0u64;
    let pk = gen_pop_register_pruned(
        &mut eng, &admin, &mut nonce, 0, 16, V5Mode::Fixed, Erc8517Role::Validator, Some(0), Some(15),
    ).xmss_pk.unwrap();

    nonce += 1;
    eng.handle_eip8559_import_v25(&make_v5_admin_frame(
        ctx1, &admin, nonce,
        &AdminActionV25::Eip8559Import(plain_import(
            0, pk.clone(), vec![Eip8559IntervalV25 { first: 0, last: 0 }], None, None, None, [0x01; 32],
        )),
    )).unwrap();
    assert_eq!(eng.handle_sign_v25(&exit_req(0, Some(0), 1)), Err(TaError::LeafReuseViolation));
    assert_eq!(eng.handle_sign_v25(&exit_req(0, None, 1)).unwrap().leaf_index, 1);

    nonce += 1;
    eng.handle_eip8559_import_v25(&make_v5_admin_frame(
        ctx1, &admin, nonce,
        &AdminActionV25::Eip8559Import(plain_import(
            0, pk, vec![Eip8559IntervalV25 { first: 0, last: 5 }], None, None, None, [0x02; 32],
        )),
    )).unwrap();
    eng.clock().advance_ms(400_000);
    assert_eq!(eng.handle_sign_v25(&exit_req(0, None, 2)).unwrap().leaf_index, 6);

    // 2. Sparse [0, 0], [2, 3] -> consecutive Exits sign leaf 1, then skip [2, 3] -> leaf 4!
    let mut eng2 = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Fixed, lease);
    let ctx2 = board_ctx(&eng2);
    let mut n2 = 0u64;
    let pk2 = gen_pop_register_pruned(
        &mut eng2, &admin, &mut n2, 0, 16, V5Mode::Fixed, Erc8517Role::Validator, Some(0), Some(15),
    ).xmss_pk.unwrap();
    n2 += 1;
    eng2.handle_eip8559_import_v25(&make_v5_admin_frame(
        ctx2, &admin, n2,
        &AdminActionV25::Eip8559Import(plain_import(
            0, pk2.clone(),
            vec![Eip8559IntervalV25 { first: 0, last: 0 }, Eip8559IntervalV25 { first: 2, last: 3 }],
            None, None, None, [0x03; 32],
        )),
    )).unwrap();
    let l1 = eng2.handle_sign_v25(&exit_req(0, None, 1)).unwrap().leaf_index;
    eng2.clock().advance_ms(400_000);
    let l2 = eng2.handle_sign_v25(&exit_req(0, None, 2)).unwrap().leaf_index;
    assert_eq!((l1, l2), (1, 4));

    // 3. Exhausted [0, 32767] (0..ATT) -> general == ATT survives cold reboot; next Exit -> LeafReuseViolation!
    n2 += 1;
    eng2.handle_eip8559_import_v25(&make_v5_admin_frame(
        ctx2, &admin, n2,
        &AdminActionV25::Eip8559Import(plain_import(
            0, pk2, vec![Eip8559IntervalV25 { first: 0, last: (ATT - 1) as u32 }], None, None, None, [0x04; 32],
        )),
    )).unwrap();
    let mut reopened = SignerEngine::open(
        eng2.storage().clone(), DeterministicTestRng::new([0xC2; 32]), TestMonotonicClock::new(0),
    ).unwrap();
    assert_eq!(reopened.handle_status_v25().unwrap().slots[0].next_leaf, ATT);
    assert_eq!(reopened.handle_sign_v25(&exit_req(0, None, 3)), Err(TaError::LeafReuseViolation));
}

#[test]
fn p1_4_emergency_recover_monotonic_lease_and_per_slot_burst_reset() {
    let admin = SigningKey::from_bytes(&[0xD1; 32]);
    let init_lease = EpochLease { min_epoch: 10, max_epoch: 500 };
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, init_lease);
    let ctx = board_ctx(&eng);
    let mut nonce = 0u64;
    gen_pop_register_pruned(
        &mut eng, &admin, &mut nonce, 0, 6, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0),
    );
    assert_eq!(
        eng.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0), leaf_index: Some(1),
            duty: make_block_duty(320, 0x10), upper_path: None,
        }).unwrap().leaf_index,
        1
    );

    let src_dev = SigningKey::from_bytes(&[0x88; 32]).verifying_key().to_bytes();
    nonce += 1;
    eng.handle_admin_v25(&build_import_cmd(
        &eng, &admin, nonce, 1, 6, V5Mode::Orbit, Erc8517Role::Validator, Some(src_dev), [0xE1; 32], None, None,
    )).unwrap();

    for bad_lease in [
        EpochLease { min_epoch: 5, max_epoch: 500 },
        EpochLease { min_epoch: 10, max_epoch: 200 },
    ] {
        let req = EmergencySkipAheadRecoverV25 {
            slot_id: 1, recovery_id: [0x11; 32],
            skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 12 }],
            new_lease: bad_lease, min_block_slot: Some(320), min_source_epoch: Some(8), min_target_epoch: Some(9),
        };
        assert_eq!(
            eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce + 1, &AdminActionV25::EmergencySkipAheadRecover(req))),
            Err(TaError::PolicyViolation)
        );
        assert_eq!(eng.v5_store().vault.as_ref().unwrap().epoch_lease, init_lease);
    }

    nonce += 1;
    let ok_req = EmergencySkipAheadRecoverV25 {
        slot_id: 1, recovery_id: [0x12; 32],
        skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 12 }],
        new_lease: EpochLease { min_epoch: 12, max_epoch: 500 },
        min_block_slot: Some(383), min_source_epoch: Some(10), min_target_epoch: Some(11),
    };
    assert!(matches!(
        eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce, &AdminActionV25::EmergencySkipAheadRecover(ok_req))).unwrap(),
        AdminResponseV25::EmergencyRecovered { slot_id: 1, .. }
    ));

    // Slot 0 burst anchor MUST remain intact -> immediate overspeed jump blocked by BurstRateExceeded!
    assert_eq!(
        eng.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0), leaf_index: Some(2),
            duty: make_block_duty(400, 0x20), upper_path: None,
        }),
        Err(TaError::BurstRateExceeded)
    );
}

#[test]
fn p1_6_builder_duty_isolation_and_empty_watermarks_on_import_and_recover() {
    let admin = SigningKey::from_bytes(&[0xE1; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let ctx = board_ctx(&eng);
    let mut nonce = 0u64;
    let pk = gen_pop_register_pruned(
        &mut eng, &admin, &mut nonce, 0, 4, V5Mode::Orbit, Erc8517Role::Builder, Some(0), Some(0),
    ).xmss_pk.unwrap();

    for duty in [make_block_duty(10, 0x11), make_attestation_duty(32, 0, 1)] {
        assert_eq!(
            eng.handle_sign_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(0), leaf_index: Some(1), duty, upper_path: None,
            }),
            Err(TaError::PolicyViolation)
        );
    }
    assert_eq!(eng.handle_status_v25().unwrap().slots[0].next_leaf, 1);
    assert_eq!(eng.handle_sign_v25(&exit_req(0, Some(1), 1)).unwrap().leaf_index, 1);

    let w0 = eng.storage().raw_write_counter;
    for (blk, src, tgt) in [(Some(10), None, None), (None, Some(0), Some(1))] {
        let f = make_v5_admin_frame(
            ctx, &admin, nonce + 1,
            &AdminActionV25::Eip8559Import(plain_import(
                0, pk.clone(), vec![Eip8559IntervalV25 { first: 0, last: 1 }], blk, src, tgt, [0x55; 32],
            )),
        );
        assert_eq!(eng.handle_eip8559_import_v25(&f), Err(TaError::PolicyViolation));
    }
    assert_eq!(eng.storage().raw_write_counter, w0);

    let src_dev = SigningKey::from_bytes(&[0x89; 32]).verifying_key().to_bytes();
    nonce += 1;
    eng.handle_admin_v25(&build_import_cmd(
        &eng, &admin, nonce, 1, 4, V5Mode::Orbit, Erc8517Role::Builder, Some(src_dev), [0xF1; 32], None, None,
    )).unwrap();
    let w1 = eng.storage().raw_write_counter;
    let bad_rec = EmergencySkipAheadRecoverV25 {
        slot_id: 1, recovery_id: [0x22; 32],
        skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 2 }],
        new_lease: EpochLease { min_epoch: 1, max_epoch: 500 },
        min_block_slot: Some(31), min_source_epoch: None, min_target_epoch: None,
    };
    assert_eq!(
        eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce + 1, &AdminActionV25::EmergencySkipAheadRecover(bad_rec))),
        Err(TaError::PolicyViolation)
    );
    assert_eq!(eng.storage().raw_write_counter, w1);
}
