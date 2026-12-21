//! P2-2 adversarial negative tests for `tz-signer-wire` codec & bounded `Vec` deserializers.
//!
//! Proves that huge length prefixes (`u32::MAX`, `u64::MAX`, `MAX_WIRE_MESSAGE_SIZE + 1`,
//! `max_elements + 1`, and lengths exceeding remaining input bytes) return `Err(WireError::CodecError)`
//! immediately with zero OOM and zero panic.

use serde::{Deserialize, Serialize};
use tz_signer_wire::codec::vec_fixed_bytes::max_elements_for_fixed_len;
use tz_signer_wire::{
    decode_frame, encode_frame, AdminCommandEnvelope, Bytes48, InterchangeData, PolicyConfig,
    SignBatchRequest, WireError, MAX_WIRE_MESSAGE_SIZE, WIRE_MAGIC, WIRE_VERSION,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FixedBytesList48 {
    #[serde(with = "tz_signer_wire::codec::vec_fixed_bytes")]
    items: Vec<Bytes48>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FixedBytesList0 {
    #[serde(with = "tz_signer_wire::codec::vec_fixed_bytes")]
    items: Vec<[u8; 0]>,
}

fn encode_varint_u64(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
    out
}

fn frame_with_body(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + body.len());
    out.extend_from_slice(&WIRE_MAGIC);
    out.push(WIRE_VERSION);
    out.extend_from_slice(body);
    out
}

#[test]
fn p2_2_vec_fixed_bytes_roundtrip_and_adversarial_huge_lengths() {
    for count in [0usize, 1, 3] {
        let list = FixedBytesList48 {
            items: (0..count).map(|i| [i as u8; 48]).collect(),
        };
        let frame = encode_frame(&list).unwrap();
        assert_eq!(decode_frame::<FixedBytesList48>(&frame).unwrap(), list);
    }

    let max_48 = max_elements_for_fixed_len(48) as u64;
    assert_eq!(max_48, (MAX_WIRE_MESSAGE_SIZE / 48) as u64);

    // Every adversarial length prefix MUST fail immediately with CodecError (zero OOM / zero panic).
    let adversarial_lengths: &[u64] = &[
        1,                               // larger than remaining 0 bytes
        10_000,                          // within hard bound, larger than remaining bytes
        max_48 + 1,                      // 1 over hard bound for [u8; 48]
        (MAX_WIRE_MESSAGE_SIZE + 1) as u64,
        u32::MAX as u64,
        u64::MAX,
    ];
    for &len in adversarial_lengths {
        let body = encode_varint_u64(len);
        let frame = frame_with_body(&body);
        assert_eq!(
            decode_frame::<FixedBytesList48>(&frame),
            Err(WireError::CodecError),
            "vec_fixed_bytes must reject forged length {len} via decode_frame"
        );
        // Also verify direct postcard::from_bytes (bypassing decode_frame) fails safely!
        assert!(
            postcard::from_bytes::<FixedBytesList48>(&body).is_err(),
            "vec_fixed_bytes must reject forged length {len} via direct postcard::from_bytes"
        );
    }

    // Partial trailing bytes (less than 1 full 48-byte element) with spoofed length = 5000.
    let mut partial = encode_varint_u64(5_000);
    partial.extend_from_slice(&[0xaa; 17]);
    assert_eq!(
        decode_frame::<FixedBytesList48>(&frame_with_body(&partial)),
        Err(WireError::CodecError)
    );

    // Zero-sized [u8; 0] element edge case: empty allowed, any non-zero length MUST be rejected.
    let empty_zero = FixedBytesList0 { items: Vec::new() };
    assert_eq!(
        decode_frame::<FixedBytesList0>(&encode_frame(&empty_zero).unwrap()).unwrap(),
        empty_zero
    );
    for &len in &[1u64, 100, u32::MAX as u64, u64::MAX] {
        let body = encode_varint_u64(len);
        assert_eq!(
            decode_frame::<FixedBytesList0>(&frame_with_body(&body)),
            Err(WireError::CodecError)
        );
        assert!(postcard::from_bytes::<FixedBytesList0>(&body).is_err());
    }
}

#[test]
fn p2_2_decode_frame_rejects_huge_and_truncated_sequence_lengths() {
    let huge_lengths: &[u64] = &[
        1,
        16,
        1_000_000,
        (MAX_WIRE_MESSAGE_SIZE + 1) as u64,
        u32::MAX as u64,
        u64::MAX,
    ];

    for &len in huge_lengths {
        // Top-level Vec<u8> with 0 bytes remaining after varint length prefix.
        let body = encode_varint_u64(len);
        let frame = frame_with_body(&body);
        assert_eq!(
            decode_frame::<Vec<u8>>(&frame),
            Err(WireError::CodecError),
            "decode_frame::<Vec<u8>> must reject forged length {len}"
        );

        // Top-level Vec<u64> with 0 bytes remaining.
        assert_eq!(
            decode_frame::<Vec<u64>>(&frame),
            Err(WireError::CodecError),
            "decode_frame::<Vec<u64>> must reject forged length {len}"
        );

        // SignBatchRequest (first field is `items: Vec<SignBatchItem>`).
        assert_eq!(
            decode_frame::<SignBatchRequest>(&frame),
            Err(WireError::CodecError),
            "SignBatchRequest must reject forged length {len}"
        );

        // AdminCommandEnvelope: nonce(varint 1) || raw_action(forged length).
        let mut admin_body = encode_varint_u64(1);
        admin_body.extend_from_slice(&encode_varint_u64(len));
        assert_eq!(
            decode_frame::<AdminCommandEnvelope>(&frame_with_body(&admin_body)),
            Err(WireError::CodecError),
            "AdminCommandEnvelope.raw_action must reject forged length {len}"
        );

        // InterchangeData: format_version(5) || gvr(32B) || data(forged length).
        let mut ic_body = encode_varint_u64(5);
        ic_body.extend_from_slice(&[0u8; 32]);
        ic_body.extend_from_slice(&encode_varint_u64(len));
        assert_eq!(
            decode_frame::<InterchangeData>(&frame_with_body(&ic_body)),
            Err(WireError::CodecError),
            "InterchangeData.data must reject forged length {len}"
        );

        // PolicyConfig: preset(0) || capella(None=0) || allow_any(0) || allowlist(forged length).
        let mut pol_body = vec![0u8, 0u8, 0u8];
        pol_body.extend_from_slice(&encode_varint_u64(len));
        assert_eq!(
            decode_frame::<PolicyConfig>(&frame_with_body(&pol_body)),
            Err(WireError::CodecError),
            "PolicyConfig.fee_recipient_allowlist must reject forged length {len}"
        );
    }

    // Valid top-level Vec<u8> roundtrips cleanly.
    let valid_vec = vec![0x11u8, 0x22, 0x33, 0x44];
    let frame = encode_frame(&valid_vec).unwrap();
    assert_eq!(decode_frame::<Vec<u8>>(&frame).unwrap(), valid_vec);
}
