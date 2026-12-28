#![cfg(feature = "experimental-suites")]

use tz_v5::boot_seal::{AnchorV5, BOOT_SEAL_LEN};
use tz_v5::handover::*;
use tz_v5::policy::*;
use tz_v5::storage::*;
use tz_v5::V5_MAX_VALIDATORS;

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

    // Populate all 48 slots alternating Fixed and Orbit with realistic duties.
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
            let (s1, _) = base
                .plan(Mode::Orbit, Duty::Exit, &[(0, END)], &[])
                .unwrap();
            table.set_slot(slot_id, Mode::Orbit, s1).unwrap();
        }
    }
    assert_eq!(table.active_count(), 48);
    assert!(!table.is_initial_empty());

    let encoded = table.encode().unwrap();
    assert_eq!(encoded.len(), 4_105);
    let decoded = SwmTableV5::decode(&encoded).unwrap();
    assert_eq!(decoded, table);

    // Corrupt magic -> rejected.
    let mut bad_magic = encoded;
    bad_magic[5] = b'A';
    assert!(SwmTableV5::decode(&bad_magic).is_none());

    // Corrupt reserved header byte -> rejected.
    let mut bad_reserved = encoded;
    bad_reserved[70] = 1;
    assert!(SwmTableV5::decode(&bad_reserved).is_none());

    // Corrupt slot_count mismatch -> rejected.
    let mut bad_count = encoded;
    bad_count[66] = 47;
    assert!(SwmTableV5::decode(&bad_count).is_none());

    // Inactive slot with non-zero byte -> rejected.
    let mut partial = SwmTableV5::new_empty(2, init_id, 1).unwrap();
    partial.set_slot(0, Mode::Orbit, State { next: 5, ..Default::default() }).unwrap();
    let mut bad_inactive = partial.encode().unwrap();
    bad_inactive[SWM_V5_HEADER_LEN + SWM_V5_PAGE_LEN + 10] = 0x55;
    assert!(SwmTableV5::decode(&bad_inactive).is_none());

    // Inactive slot with orbit bit set -> rejected.
    let mut bad_mode_bit = partial.encode().unwrap();
    bad_mode_bit[60] |= 1 << 1;
    assert!(SwmTableV5::decode(&bad_mode_bit).is_none());
}

#[test]
fn handover_closed_coalescing_cap_expansion_and_anti_rollback() {
    let mut c = Closed::default();
    // Unsorted, overlapping, adjacent, and u32::MAX intervals normalize cleanly.
    c.import(&[(1081, 1081), (10, 20), (15, 25), (26, 30), (u32::MAX, u32::MAX)])
        .unwrap();
    assert_eq!(c.as_slice(), &[(10, 31), (1081, 1082), (END - 1, END)]);
    assert!(c.contains(10));
    assert!(c.contains(30));
    assert!(!c.contains(31));
    assert!(c.contains(u32::MAX));

    // Export inclusive and roundtrip decode via Cold.
    let (exported, len) = c.export_inclusive();
    assert_eq!(len, 3);
    assert_eq!(&exported[..len], &[(10, 30), (1081, 1081), (u32::MAX, u32::MAX)]);
    let cold = c.encode();
    assert_eq!(Closed::decode(&cold), Some(c.clone()));

    // Invalid interval (first > last) fails atomically without mutating state.
    let snapshot = c.clone();
    assert!(c.import(&[(5, 6), (9, 8)]).is_none());
    assert_eq!(c, snapshot);

    // 16-segment cap enforced strictly.
    let mut capped = Closed::default();
    for i in 0..MAX_CLOSED_SEGMENTS {
        let base = (i as u64) * 10;
        capped.insert(base, base + 2).unwrap();
    }
    assert_eq!(capped.len(), 16);
    assert!(capped.insert(1000, 1002).is_none());
    // Coalescing into an existing segment still succeeds.
    capped.insert(2, 4).unwrap();
    assert_eq!(capped.len(), 16);

    // Fixed & Orbit state expansion includes all hot occupied prefixes + base.
    let fixed_state = State {
        general: 3,
        att: Some(ATT + 5),
        bid: BID + 2,
        slot: Some(10),
        mask: 0b10,
        ..Default::default()
    };
    let expanded = Closed::expand_from_state(fixed_state, Mode::Fixed, &Closed::default()).unwrap();
    assert!(expanded.contains(0));
    assert!(expanded.contains(2));
    assert!(!expanded.contains(3));
    assert!(expanded.contains((ATT + 5) as u32));
    assert!(expanded.contains((BID + 1) as u32));
    assert!(expanded.contains((SLOT + 8 * 10 + 1) as u32));
    assert!(!expanded.contains((SLOT + 8 * 10) as u32));
}

#[test]
fn handover_bundle_validation_merge_and_revocation_receipt() {
    let gvr = hash(b"gvr-mainnet");
    let pk = [0x42u8; 40];
    let mut current = Closed::default();
    current.import(&[(10, 20)]).unwrap();

    let mut incoming = Closed::default();
    incoming.import(&[(18, 30), (100, 100)]).unwrap();

    let bundle = HandoverBundle {
        version: EIP8559_VERSION,
        gvr,
        xmss_pk: pk,
        closed: incoming,
        highest_block_slot: Some(500),
        highest_vote: Some((10, 12)),
    };

    let (merged, blk, vote) = bundle
        .merge_anti_rollback(&gvr, &pk, &current, Some(450), Some((9, 13)))
        .unwrap();
    assert_eq!(merged.as_slice(), &[(10, 31), (100, 101)]);
    assert!(merged.is_superset_of(&current));
    assert_eq!(blk, Some(500));
    assert_eq!(vote, Some((10, 13)));

    // Rejects wrong GVR, wrong pubkey, wrong version, and malformed FFG (7,7) / (8,7).
    assert_eq!(
        bundle.validate(&hash(b"wrong-gvr"), &pk),
        Err(HandoverError::GvrMismatch)
    );
    assert_eq!(
        bundle.validate(&gvr, &[0x99u8; 40]),
        Err(HandoverError::PubkeyMismatch)
    );
    let mut bad_ver = bundle.clone();
    bad_ver.version = 5;
    assert_eq!(bad_ver.validate(&gvr, &pk), Err(HandoverError::UnsupportedVersion));

    for bad_ffg in [(7, 7), (8, 7)] {
        let mut bad = bundle.clone();
        bad.highest_vote = Some(bad_ffg);
        assert_eq!(bad.validate(&gvr, &pk), Err(HandoverError::MalformedFfg));
    }

    // Revocation receipt produces permanent gen==0 48B anchor.
    let active = AnchorV5::active(9, hash(b"manifest-9")).unwrap();
    let receipt = revocation_receipt(hash(b"init-1"), &active, hash(b"tx-1")).unwrap();
    assert!(receipt.is_revoked());
    assert_eq!(receipt.gen, 0);
}

fn sample_attestation_input<'a>(
    closed: &'a Closed,
    receipt: [u8; 48],
) -> HandoverAttestationInput<'a> {
    HandoverAttestationInput {
        frozen: true,
        source_init_id: [0x11; 32],
        source_anchor_gen: 7,
        source_manifest_hash: [0x22; 32],
        source_device_pk: [0x33; 32],
        transfer_id: [0x44; 32],
        genesis_validators_root: [0x55; 32],
        xmss_pk: [0x66; 40],
        closed,
        highest_block_slot: Some(128),
        highest_vote: Some((3, 5)),
        revocation_receipt: receipt,
    }
}

#[test]
fn handover_attestation_digest_determinism_sensitivity_canonical_and_rejections() {
    assert_eq!(HANDOVER_ATTEST_DOMAIN, b"TZ-EIP8559-HANDOVER-V5");
    assert_eq!(HANDOVER_ATTEST_DOMAIN.len(), 22);
    assert_eq!(HANDOVER_ATTEST_SCHEMA_VERSION, 2);
    assert_eq!(EIP8559_VERSION, 6);
    assert_eq!(tz_v5::boot_seal::V5_FORMAT_VERSION, 5);

    let active = AnchorV5::active(7, [0x22; 32]).unwrap();
    let receipt = revocation_receipt([0x11; 32], &active, [0x44; 32])
        .unwrap()
        .encode()
        .unwrap();

    let mut c1 = Closed::default();
    c1.import(&[(0, 5), (10, 20)]).unwrap();
    let base_in = sample_attestation_input(&c1, receipt);
    let base_digest = compute_handover_attestation_digest(&base_in).unwrap();
    assert_eq!(compute_handover_attestation_digest(&base_in).unwrap(), base_digest);

    // Canonical interval equivalence: unsorted/adjacent/overlapping produce identical digest.
    let mut c2 = Closed::default();
    c2.import(&[(15, 20), (3, 5), (0, 2), (10, 16)]).unwrap();
    assert_eq!(c1, c2);
    let eq_in = HandoverAttestationInput { closed: &c2, ..base_in.clone() };
    assert_eq!(compute_handover_attestation_digest(&eq_in).unwrap(), base_digest);

    // None vs Some(0) block watermark and None vs Some((0, 0)) vote watermark are distinct.
    let mut blk_none = base_in.clone();
    blk_none.highest_block_slot = None;
    let mut blk_zero = base_in.clone();
    blk_zero.highest_block_slot = Some(0);
    assert_ne!(
        compute_handover_attestation_digest(&blk_none).unwrap(),
        compute_handover_attestation_digest(&blk_zero).unwrap()
    );

    let mut vote_none = base_in.clone();
    vote_none.highest_vote = None;
    let mut vote_zero = base_in.clone();
    vote_zero.highest_vote = Some((0, 0));
    assert_ne!(
        compute_handover_attestation_digest(&vote_none).unwrap(),
        compute_handover_attestation_digest(&vote_zero).unwrap()
    );

    // Per-field single-byte sensitivity across every byte of every array field.
    for i in 0..32 {
        let mut x = base_in.clone();
        x.source_init_id[i] ^= 0x01;
        assert_ne!(compute_handover_attestation_digest(&x).unwrap(), base_digest);

        let mut x = base_in.clone();
        x.source_manifest_hash[i] ^= 0x01;
        assert_ne!(compute_handover_attestation_digest(&x).unwrap(), base_digest);

        let mut x = base_in.clone();
        x.source_device_pk[i] ^= 0x01;
        assert_ne!(compute_handover_attestation_digest(&x).unwrap(), base_digest);

        let mut x = base_in.clone();
        x.transfer_id[i] ^= 0x01;
        assert_ne!(compute_handover_attestation_digest(&x).unwrap(), base_digest);

        let mut x = base_in.clone();
        x.genesis_validators_root[i] ^= 0x01;
        assert_ne!(compute_handover_attestation_digest(&x).unwrap(), base_digest);
    }
    for i in 0..40 {
        let mut x = base_in.clone();
        x.xmss_pk[i] ^= 0x01;
        assert_ne!(compute_handover_attestation_digest(&x).unwrap(), base_digest);
    }
    for i in 0..48 {
        let mut x = base_in.clone();
        x.revocation_receipt[i] ^= 0x01;
        assert_ne!(compute_handover_attestation_digest(&x).unwrap(), base_digest);
    }
    for shift in 0..8u32 {
        let mut x = base_in.clone();
        x.source_anchor_gen ^= 1u64 << (shift * 8);
        assert_ne!(compute_handover_attestation_digest(&x).unwrap(), base_digest);

        let mut x = base_in.clone();
        x.highest_block_slot = Some(128 ^ (1u64 << (shift * 8)));
        assert_ne!(compute_handover_attestation_digest(&x).unwrap(), base_digest);
    }
    let mut vote_diff = base_in.clone();
    vote_diff.highest_vote = Some((4, 5));
    assert_ne!(compute_handover_attestation_digest(&vote_diff).unwrap(), base_digest);
    let mut vote_diff2 = base_in.clone();
    vote_diff2.highest_vote = Some((3, 6));
    assert_ne!(compute_handover_attestation_digest(&vote_diff2).unwrap(), base_digest);

    let mut c3 = Closed::default();
    c3.import(&[(0, 5), (10, 21)]).unwrap();
    let iv_diff = HandoverAttestationInput { closed: &c3, ..base_in.clone() };
    assert_ne!(compute_handover_attestation_digest(&iv_diff).unwrap(), base_digest);

    // Zero / invalid invariant rejections.
    let mut bad = base_in.clone();
    bad.frozen = false;
    assert_eq!(compute_handover_attestation_digest(&bad), Err(HandoverError::InvalidAttestationInput));

    let mut bad = base_in.clone();
    bad.source_init_id = [0u8; 32];
    assert_eq!(compute_handover_attestation_digest(&bad), Err(HandoverError::InvalidAttestationInput));

    let mut bad = base_in.clone();
    bad.source_anchor_gen = 0;
    assert_eq!(compute_handover_attestation_digest(&bad), Err(HandoverError::InvalidAttestationInput));

    let mut bad = base_in.clone();
    bad.source_manifest_hash = [0u8; 32];
    assert_eq!(compute_handover_attestation_digest(&bad), Err(HandoverError::InvalidAttestationInput));

    let mut bad = base_in.clone();
    bad.transfer_id = [0u8; 32];
    assert_eq!(compute_handover_attestation_digest(&bad), Err(HandoverError::InvalidAttestationInput));

    let mut bad = base_in.clone();
    bad.genesis_validators_root = [0u8; 32];
    assert_eq!(compute_handover_attestation_digest(&bad), Err(HandoverError::GvrMismatch));

    let mut bad = base_in.clone();
    bad.highest_vote = Some((5, 5));
    assert_eq!(compute_handover_attestation_digest(&bad), Err(HandoverError::MalformedFfg));
}

#[test]
fn target_bound_transfer_id_determinism_preimage_sensitivity_and_zero_rejections() {
    use sha2::{Digest, Sha256};

    assert_eq!(HANDOVER_TARGET_TRANSFER_ID_DOMAIN, b"TZ-EIP8559-TARGET-V5");
    assert_eq!(HANDOVER_TARGET_TRANSFER_ID_DOMAIN.len(), 20);

    let pk = [0x3Au8; 32];
    let nonce = [0xC5u8; 32];
    let tid = compute_target_bound_transfer_id(&pk, &nonce).unwrap();
    assert_eq!(compute_target_bound_transfer_id(&pk, &nonce).unwrap(), tid);
    assert_ne!(tid, [0u8; 32]);

    // Exact 84-byte preimage SHA-256 verification.
    let mut preimage = [0u8; 84];
    preimage[..20].copy_from_slice(b"TZ-EIP8559-TARGET-V5");
    preimage[20..52].copy_from_slice(&pk);
    preimage[52..84].copy_from_slice(&nonce);
    let manual: [u8; 32] = Sha256::digest(preimage).into();
    assert_eq!(tid, manual);

    // Every single bit across all 64 input bytes (32B pk + 32B nonce) alters transfer_id.
    for i in 0..32 {
        for bit in 0..8 {
            let mut pk_mut = pk;
            pk_mut[i] ^= 1u8 << bit;
            assert_ne!(compute_target_bound_transfer_id(&pk_mut, &nonce).unwrap(), tid);

            let mut nonce_mut = nonce;
            nonce_mut[i] ^= 1u8 << bit;
            assert_ne!(compute_target_bound_transfer_id(&pk, &nonce_mut).unwrap(), tid);
        }
    }

    // All-zero pk or all-zero nonce rejected.
    assert_eq!(
        compute_target_bound_transfer_id(&[0u8; 32], &nonce),
        Err(HandoverError::InvalidAttestationInput)
    );
    assert_eq!(
        compute_target_bound_transfer_id(&pk, &[0u8; 32]),
        Err(HandoverError::InvalidAttestationInput)
    );
    assert_eq!(
        compute_target_bound_transfer_id(&[0u8; 32], &[0u8; 32]),
        Err(HandoverError::InvalidAttestationInput)
    );
}

#[test]
fn handover_attestation_digest_matches_manual_v2_and_differs_from_legacy_v1() {
    use sha2::{Digest, Sha256};

    let active = AnchorV5::active(7, [0x22; 32]).unwrap();
    let receipt = revocation_receipt([0x11; 32], &active, [0x44; 32])
        .unwrap()
        .encode()
        .unwrap();
    let mut c = Closed::default();
    c.import(&[(0, 5), (10, 20)]).unwrap();
    let input = sample_attestation_input(&c, receipt);

    let manual = |schema_ver: u8| -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"TZ-EIP8559-HANDOVER-V5");
        h.update([schema_ver, 6u8, 1u8]);
        h.update(input.source_init_id);
        h.update(input.source_anchor_gen.to_be_bytes());
        h.update(input.source_manifest_hash);
        h.update(input.source_device_pk);
        h.update(input.transfer_id);
        h.update(input.genesis_validators_root);
        h.update(input.xmss_pk);
        h.update(2u16.to_be_bytes());
        h.update(0u32.to_be_bytes());
        h.update(5u32.to_be_bytes());
        h.update(10u32.to_be_bytes());
        h.update(20u32.to_be_bytes());
        h.update([1u8]);
        h.update(128u64.to_be_bytes());
        h.update([1u8]);
        h.update(3u64.to_be_bytes());
        h.update(5u64.to_be_bytes());
        h.update(receipt);
        h.finalize().into()
    };

    let actual = compute_handover_attestation_digest(&input).unwrap();
    let manual_v2 = manual(2);
    let manual_v1 = manual(1);
    assert_eq!(actual, manual_v2);
    assert_ne!(actual, manual_v1);
}
