#![cfg(feature = "experimental-suites")]

use tz_v5::boot_seal::{AnchorV5, BOOT_SEAL_LEN};
use tz_v5::handover::*;
use tz_v5::policy::*;
use tz_v5::storage::*;
use tz_v5::V5_MAX_VALIDATORS;

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    let s = s.strip_prefix("0x").unwrap_or(s);
    assert_eq!(s.len(), N * 2);
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

#[test]
fn swm_table_48_slots_exact_4105_bytes_and_canonical_validation() {
    assert_eq!(V5_MAX_VALIDATORS, 48);
    assert_eq!(SWM_V5_HEADER_LEN, 73);
    assert_eq!(SWM_V5_TABLE_LEN, 4_105);
    assert_eq!(SWM_V5_RPMB_FRAMES, 17);
    assert_eq!(BOOT_SEAL_LEN, 88);

    let init_id = hash(b"swm-48-init-id");
    let mut table = SwmTableV5::new_empty(1, init_id, 0).unwrap();
    assert!(table.is_initial_empty());
    let empty_bytes = table.encode().unwrap();
    assert_eq!(empty_bytes.len(), 4_105);
    assert_eq!(SwmTableV5::decode(&empty_bytes).unwrap(), table);

    table.gen = 7;
    table.directory_gen = 48;
    for slot_id in 0..(V5_MAX_VALIDATORS as u8) {
        if slot_id % 2 == 0 {
            let base = State { bid: BID, ..Default::default() };
            let (s1, _) = base
                .plan(Mode::Fixed, Duty::Block(u64::from(slot_id) + 10), &[(0, END)], &[])
                .unwrap();
            let (s2, _) = s1
                .plan(Mode::Fixed, Duty::Vote(1, u64::from(slot_id) + 2), &[(0, END)], &[])
                .unwrap();
            table.set_slot(slot_id, Mode::Fixed, s2).unwrap();
        } else {
            let base = State { next: u64::from(slot_id) * 100, ..Default::default() };
            let (s1, _) = base.plan(Mode::Orbit, Duty::Exit, &[(0, END)], &[]).unwrap();
            table.set_slot(slot_id, Mode::Orbit, s1).unwrap();
        }
    }
    assert_eq!(table.active_count(), 48);
    let encoded = table.encode().unwrap();
    assert_eq!(SwmTableV5::decode(&encoded).unwrap(), table);

    let mut bad_magic = encoded;
    bad_magic[5] = b'A';
    assert!(SwmTableV5::decode(&bad_magic).is_none());
    let mut bad_reserved = encoded;
    bad_reserved[70] = 1;
    assert!(SwmTableV5::decode(&bad_reserved).is_none());
    let mut bad_count = encoded;
    bad_count[66] = 47;
    assert!(SwmTableV5::decode(&bad_count).is_none());
}

#[test]
fn handover_closed_coalescing_canonical_ranges_and_anti_rollback() {
    let mut c = Closed::default();
    c.import(&[(1081, 1081), (10, 20), (15, 25), (26, 30), (u32::MAX, u32::MAX)])
        .unwrap();
    assert_eq!(c.as_slice(), &[(10, 31), (1081, 1082), (END - 1, END)]);
    let (exported, len) = c.export_inclusive();
    assert_eq!(&exported[..len], &[(10, 30), (1081, 1081), (u32::MAX, u32::MAX)]);
    assert!(verify_canonical_used_leaf_ranges(&exported[..len]).is_ok());

    assert_eq!(
        verify_canonical_used_leaf_ranges(&[(0, 4), (5, 9)]),
        Err(HandoverError::NonCanonicalAdjacent)
    );
    assert_eq!(
        verify_canonical_used_leaf_ranges(&[(10, 12), (0, 4)]),
        Err(HandoverError::NonCanonicalRangeOrder)
    );
    assert_eq!(
        verify_canonical_used_leaf_ranges(&[(0, 5), (4, 9)]),
        Err(HandoverError::NonCanonicalOverlap)
    );
    assert_eq!(
        verify_canonical_used_leaf_ranges(&[(u32::MAX, u32::MAX), (u32::MAX, u32::MAX)]),
        Err(HandoverError::TrailingRangeAfterMax)
    );
    assert_eq!(
        verify_canonical_used_leaf_ranges(&[(5, 3)]),
        Err(HandoverError::InvalidInterval)
    );

    let cold = c.encode();
    assert_eq!(Closed::decode(&cold), Some(c.clone()));
    assert!(c.import(&[(5, 6), (9, 8)]).is_none());
}

#[test]
fn eip8559_13059_pos_02_exact_byte_match() {
    // Official EIP-8559 #13059 pos_02_canonical_frozen_optee_target_bound.json vector
    let gvr = unhex::<32>("0x212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f");
    let pk = unhex::<40>("0x273db884195319c334d26c3ba66bf13e5e5ff38790a392ea9bdc1606e82e5cb825754d8e34746014");
    let src_dev = unhex::<32>("0xcd0741beeabb0887d26bb04ce183c854e588090c86f5876628578a6e92906f31");
    let tgt_pk = unhex::<32>("0xb075b5912421691a3896bf831fb8410f5c39d360f2207f31d579cea46fbd026c");
    let tgt_nonce = unhex::<32>("0xc310537c2c5767dc2679988b022552d78cb4ceb14939fad15fcadbbab5d7d476");
    let exp_tid = unhex::<32>("0x4e44311dfb3f59647babcab8ae079a2012cb5186bc440ba467a8caa8bfc23861");
    let src_init = unhex::<32>("0x54937ae64cfbda73ec027b4a43ce636ea2d92186447f60c0afd65a1d73cc723a");
    let src_mf = unhex::<32>("0x812556b5dfe55e4dbb5672c55438fe5952522516e0f875278d6dd950d37d2dc0");
    let exp_receipt = unhex::<48>("0x545a414e0000000000000000ed796d844d08862b566db58c45a1ffaf2c2f0d7c8f91cc592550429b6fdcab5901000000");
    let exp_h = unhex::<32>("0x895bb5eb97594db8f0c1e6c02ad8283588048b81c4aae28f41fb37da0f6534f4");
    let blk_root = unhex::<32>("0x08a4012ba209cdb2d4c37c9ba74a37ffd761f098466121af9be02bcb952d47fc");
    let att_root = unhex::<32>("0xce9c339ae622480a1583455d31963aa2f39f78b1636962f08c7d27e4603071cd");

    let tid = compute_target_bound_transfer_id(&tgt_pk, &tgt_nonce).unwrap();
    assert_eq!(tid, exp_tid);

    let prev_anchor = AnchorV5::active(9, src_mf).unwrap();
    let rec = revocation_receipt(src_init, &prev_anchor, tid).unwrap().encode().unwrap();
    assert_eq!(rec, exp_receipt);

    let mut closed = Closed::default();
    closed.import(&[(0, 4), (10, 12)]).unwrap();
    let blocks = [(64u64, Some(blk_root))];
    let atts = [(1u64, 2u64, Some(att_root))];

    let h = compute_handover_attestation_digest(&HandoverAttestationInput {
        profile: OPTEE_RPMB_V5_PROFILE,
        genesis_validators_root: gvr,
        xmss_pk: pk,
        closed: &closed,
        signed_blocks: &blocks,
        signed_attestations: &atts,
        source_device_pk: src_dev,
        transfer_id: Some(tid),
        revocation_receipt: rec,
    })
    .unwrap();
    assert_eq!(h, exp_h);

    // Stripping target_binding (transfer_id = None) changes H_handover (neg_09b).
    let h_unbound = compute_handover_attestation_digest(&HandoverAttestationInput {
        profile: OPTEE_RPMB_V5_PROFILE,
        genesis_validators_root: gvr,
        xmss_pk: pk,
        closed: &closed,
        signed_blocks: &blocks,
        signed_attestations: &atts,
        source_device_pk: src_dev,
        transfer_id: None,
        revocation_receipt: rec,
    })
    .unwrap();
    assert_ne!(h_unbound, exp_h);
}

#[test]
fn target_bound_transfer_id_sensitivity_and_zero_rejections() {
    use sha2::{Digest, Sha256};

    assert_eq!(HANDOVER_TARGET_TRANSFER_ID_DOMAIN, b"EIP-8559-TARGET-BIND-V1");
    assert_eq!(HANDOVER_ATTEST_DOMAIN, b"EIP-8559-HANDOVER-V1");
    assert_eq!(ATTEST_SCHEMA_VERSION_V1, 1);

    let pk = [0x3Au8; 32];
    let nonce = [0xC5u8; 32];
    let tid = compute_target_bound_transfer_id(&pk, &nonce).unwrap();

    // Exact 91-byte preimage SHA-256 verification.
    let mut preimage = [0u8; 91];
    preimage[..23].copy_from_slice(b"EIP-8559-TARGET-BIND-V1");
    preimage[23..25].copy_from_slice(&32u16.to_be_bytes());
    preimage[25..57].copy_from_slice(&pk);
    preimage[57..59].copy_from_slice(&32u16.to_be_bytes());
    preimage[59..91].copy_from_slice(&nonce);
    let manual: [u8; 32] = Sha256::digest(preimage).into();
    assert_eq!(tid, manual);

    assert_eq!(
        compute_target_bound_transfer_id(&[0u8; 32], &nonce),
        Err(HandoverError::InvalidAttestationInput)
    );
    assert_eq!(
        compute_target_bound_transfer_id(&pk, &[0u8; 32]),
        Err(HandoverError::InvalidAttestationInput)
    );
}

#[test]
fn handover_digest_dedups_and_sorts_blocks_and_attestations() {
    let active = AnchorV5::active(7, [0x22; 32]).unwrap();
    let rec = revocation_receipt([0x11; 32], &active, [0x44; 32]).unwrap().encode().unwrap();
    let mut closed = Closed::default();
    closed.import(&[(0, 5), (10, 20)]).unwrap();

    let b1 = [(64, None), (32, Some([0xaa; 32])), (64, None)];
    let b2 = [(32, Some([0xaa; 32])), (64, None)];
    let a1 = [(2, 3, None), (1, 2, Some([0xbb; 32])), (2, 3, None)];
    let a2 = [(1, 2, Some([0xbb; 32])), (2, 3, None)];

    let d1 = compute_handover_attestation_digest(&HandoverAttestationInput {
        profile: OPTEE_RPMB_V5_PROFILE,
        genesis_validators_root: [0x55; 32],
        xmss_pk: [0x66; 40],
        closed: &closed,
        signed_blocks: &b1,
        signed_attestations: &a1,
        source_device_pk: [0x33; 32],
        transfer_id: Some([0x44; 32]),
        revocation_receipt: rec,
    })
    .unwrap();
    let d2 = compute_handover_attestation_digest(&HandoverAttestationInput {
        profile: OPTEE_RPMB_V5_PROFILE,
        genesis_validators_root: [0x55; 32],
        xmss_pk: [0x66; 40],
        closed: &closed,
        signed_blocks: &b2,
        signed_attestations: &a2,
        source_device_pk: [0x33; 32],
        transfer_id: Some([0x44; 32]),
        revocation_receipt: rec,
    })
    .unwrap();
    assert_eq!(d1, d2);
}
