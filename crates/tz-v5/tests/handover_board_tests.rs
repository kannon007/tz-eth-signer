#![cfg(feature = "experimental-suites")]

use tz_v5::boot_seal::AnchorV5;
use tz_v5::handover::{revocation_receipt, Closed, HandoverError};
use tz_v5::handover_board::{
    compute_board_handover_attestation_digest, compute_board_slots_hash,
    compute_slot_handover_digest, BoardHandoverAttestationInput, HANDOVER_ATTEST_SCHEMA_VERSION_V3,
};

#[test]
fn board_handover_v3_digests_deterministic_sensitive_and_fail_closed() {
    assert_eq!(HANDOVER_ATTEST_SCHEMA_VERSION_V3, 3);
    let gvr = [0x11; 32];
    let mut c0 = Closed::default();
    c0.import(&[(0, 2)]).unwrap();
    let mut c1 = Closed::default();
    c1.import(&[(0, 4), (10, 12)]).unwrap();

    let d0 = compute_slot_handover_digest(&gvr, &[0x22; 40], &c0, Some(32), Some((0, 1))).unwrap();
    let d1 = compute_slot_handover_digest(&gvr, &[0x33; 40], &c1, None, None).unwrap();
    assert_ne!(d0, d1);
    assert_eq!(
        d0,
        compute_slot_handover_digest(&gvr, &[0x22; 40], &c0, Some(32), Some((0, 1))).unwrap()
    );
    // Malformed FFG rejected.
    assert_eq!(
        compute_slot_handover_digest(&gvr, &[0x22; 40], &c0, None, Some((5, 5))),
        Err(HandoverError::MalformedFfg)
    );
    // Board slots hash sensitive to count & order.
    assert_eq!(compute_board_slots_hash(&[]), Err(HandoverError::InvalidAttestationInput));
    let bh = compute_board_slots_hash(&[d0, d1]).unwrap();
    let bh_swapped = compute_board_slots_hash(&[d1, d0]).unwrap();
    assert_ne!(bh, bh_swapped);

    let active = AnchorV5::active(9, [0x44; 32]).unwrap();
    let receipt = revocation_receipt([0x12; 32], &active, [0x55; 32])
        .unwrap()
        .encode()
        .unwrap();
    let input = BoardHandoverAttestationInput {
        source_init_id: [0x12; 32],
        source_anchor_gen: 9,
        source_manifest_hash: [0x44; 32],
        source_device_pk: [0x66; 32],
        transfer_id: [0x55; 32],
        genesis_validators_root: gvr,
        slot_count: 2,
        board_slots_hash: bh,
        revocation_receipt: receipt,
    };
    let att = compute_board_handover_attestation_digest(&input).unwrap();
    assert_eq!(att, compute_board_handover_attestation_digest(&input).unwrap());

    let mut bad_zero = input.clone();
    bad_zero.slot_count = 0;
    assert_eq!(
        compute_board_handover_attestation_digest(&bad_zero),
        Err(HandoverError::InvalidAttestationInput)
    );
    let mut bad_pk = input.clone();
    bad_pk.source_device_pk = [0u8; 32];
    assert_eq!(
        compute_board_handover_attestation_digest(&bad_pk),
        Err(HandoverError::InvalidAttestationInput)
    );
    let mut diff_hash = input;
    diff_hash.board_slots_hash = bh_swapped;
    assert_ne!(compute_board_handover_attestation_digest(&diff_hash).unwrap(), att);
}
