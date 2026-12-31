//! EIP-8483 (12/29 latest) Post-Quantum Validator & Builder Registration Proof-of-Possession (PoP),
//! predeploy addresses, raw length-dispatched calldata encoders, and Verifier canonical ABI encoder.
//! Preserves legacy V4 `compute_eip8483_pop_digest` for default BLS-only builds.

#[cfg(feature = "experimental-suites")]
use alloc::vec::Vec;
use tz_signer_wire::{
    Bytes48, LeafRegionBounds, LeafRegionId, Root, EIP8483_POP_DOMAIN,
};
#[cfg(feature = "experimental-suites")]
use tz_signer_wire::pq_v25::{Erc8517Role, V25_PUBLIC_KEY_LEN, V25_SIGNATURE_LEN};
#[cfg(feature = "experimental-suites")]
use tz_signer_wire::TaError;

use crate::crypto::keccak_sponge::Keccak256;

/// `keccak256("leanXMSS validator registration proof of possession v1")`
#[cfg(feature = "experimental-suites")]
pub const EIP8483_VALIDATOR_POP_DOMAIN: [u8; 32] = [
    0xb9, 0x05, 0x2f, 0xef, 0x9c, 0x1d, 0x7b, 0xf1, 0x81, 0xbb, 0x4b, 0x7c, 0xc0, 0x35, 0x61, 0x19,
    0x27, 0xd1, 0x63, 0x15, 0xc9, 0x8e, 0xfa, 0x9c, 0xb0, 0xab, 0x1b, 0x20, 0xd9, 0xce, 0x53, 0x33,
];

/// `keccak256("leanXMSS builder registration proof of possession v1")`
#[cfg(feature = "experimental-suites")]
pub const EIP8483_BUILDER_POP_DOMAIN: [u8; 32] = [
    0x56, 0x54, 0xfd, 0xeb, 0xb5, 0x9e, 0xf4, 0x35, 0x75, 0x14, 0xdd, 0xa7, 0x15, 0xe6, 0x1c, 0x6b,
    0x23, 0x4b, 0x1e, 0xb4, 0x50, 0x90, 0xe0, 0x15, 0xc2, 0xc2, 0xb3, 0xd0, 0xd7, 0xba, 0xc8, 0x73,
];

/// EIP-8483 (12/29) Validator registration predeploy (`0x8b60B223EedAaffD3d87794C0233a8cB540a8483`).
#[cfg(feature = "experimental-suites")]
pub const EIP8483_VALIDATOR_CONTRACT: [u8; 20] = [
    0x8b, 0x60, 0xb2, 0x23, 0xee, 0xda, 0xaf, 0xfd, 0x3d, 0x87, 0x79, 0x4c, 0x02, 0x33, 0xa8, 0xcb,
    0x54, 0x0a, 0x84, 0x83,
];

/// EIP-8483 (12/29) Builder registration predeploy (`0xfdA7E1f25B9142e1E4E3e2B01cF8Be40620b8483`).
#[cfg(feature = "experimental-suites")]
pub const EIP8483_BUILDER_CONTRACT: [u8; 20] = [
    0xfd, 0xa7, 0xe1, 0xf2, 0x5b, 0x91, 0x42, 0xe1, 0xe4, 0xe3, 0xe2, 0xb0, 0x1c, 0xf8, 0xbe, 0x40,
    0x62, 0x0b, 0x84, 0x83,
];

/// EIP-8483 (12/29) Standalone leanXMSS Verifier predeploy (`0xF6CC809047689a1aDf3cee4F53D6F1aA980c8483`).
#[cfg(feature = "experimental-suites")]
pub const EIP8483_VERIFIER_CONTRACT: [u8; 20] = [
    0xf6, 0xcc, 0x80, 0x90, 0x47, 0x68, 0x9a, 0x1a, 0xdf, 0x3c, 0xee, 0x4f, 0x53, 0xd6, 0xf1, 0xaa,
    0x98, 0x0c, 0x84, 0x83,
];

/// Verifier `verify(bytes,bytes,bytes)` selector (`0xde8f50a1`).
#[cfg(feature = "experimental-suites")]
pub const EIP8483_VERIFIER_SELECTOR: [u8; 4] = [0xde, 0x8f, 0x50, 0xa1];

#[cfg(feature = "experimental-suites")]
pub const EIP8483_MIN_SWEEP_THRESHOLD: u16 = 32;
#[cfg(feature = "experimental-suites")]
pub const EIP8483_MAX_SWEEP_THRESHOLD: u16 = 8192;
#[cfg(feature = "experimental-suites")]
pub const EIP8483_DEFAULT_SWEEP_THRESHOLD: u16 = 2048;

#[cfg(feature = "experimental-suites")]
pub const EIP8483_VALIDATOR_REG_CALLDATA_LEN: usize = 2394;
#[cfg(feature = "experimental-suites")]
pub const EIP8483_VALIDATOR_CONSOLIDATION_CALLDATA_LEN: usize = 128;
#[cfg(feature = "experimental-suites")]
pub const EIP8483_BUILDER_REG_CALLDATA_LEN: usize = 2352;
#[cfg(feature = "experimental-suites")]
pub const EIP8483_VERIFIER_CALLDATA_LEN: usize = 2596;

#[cfg(feature = "experimental-suites")]
pub const fn eip8483_pop_domain_for_role(role: Erc8517Role) -> [u8; 32] {
    match role {
        Erc8517Role::Validator => EIP8483_VALIDATOR_POP_DOMAIN,
        Erc8517Role::Builder => EIP8483_BUILDER_POP_DOMAIN,
    }
}

/// Computes the exact EIP-8483 (12/29) 40-byte PoP message:
/// `preimage (152 B) = pop_domain(32) || u256_be(chain_id)(32) || bls_pubkey(48) || xmss_pubkey(40)`
/// `message  ( 40 B) = keccak256(preimage)(32) || 0x00 * 8`.
#[cfg(feature = "experimental-suites")]
pub fn compute_eip8483_pop_message(
    role: Erc8517Role,
    chain_id: u64,
    bls_pubkey: &Bytes48,
    xmss_pubkey: &[u8; V25_PUBLIC_KEY_LEN],
) -> [u8; 40] {
    let domain = eip8483_pop_domain_for_role(role);
    let mut chain_id_u256 = [0u8; 32];
    chain_id_u256[24..32].copy_from_slice(&chain_id.to_be_bytes());
    let mut h = Keccak256::new();
    h.update(&domain)
        .update(&chain_id_u256)
        .update(bls_pubkey)
        .update(xmss_pubkey);
    let digest = h.finalize();
    let mut out = [0u8; 40];
    out[..32].copy_from_slice(&digest);
    out
}

/// Encodes EIP-8483 (12/29) Validator registration calldata (`2,394 B`, no 4-byte selector):
/// `bls_pk(48) || pq_data(80 = xmss_pk(40) || vrf_root(40)) || sweep_threshold_be(2) || sig(2264)`.
/// Rejects zero `vrf_root` or `sweep_threshold` outside `32..=8192`.
#[cfg(feature = "experimental-suites")]
pub fn encode_validator_registration_calldata(
    bls_pk: &Bytes48,
    pq_data: &[u8; 80],
    sweep_threshold: u16,
    sig: &[u8; V25_SIGNATURE_LEN],
) -> Result<Vec<u8>, TaError> {
    if pq_data[40..80] == [0u8; 40]
        || !(EIP8483_MIN_SWEEP_THRESHOLD..=EIP8483_MAX_SWEEP_THRESHOLD).contains(&sweep_threshold)
    {
        return Err(TaError::PolicyViolation);
    }
    let mut out = Vec::with_capacity(EIP8483_VALIDATOR_REG_CALLDATA_LEN);
    out.extend_from_slice(bls_pk);
    out.extend_from_slice(pq_data);
    out.extend_from_slice(&sweep_threshold.to_be_bytes());
    out.extend_from_slice(sig);
    Ok(out)
}

/// Encodes EIP-8483 (12/29) Validator consolidation calldata (`128 B`):
/// `src_bls_pk(48) || 0x00 * 32 || dst_bls_pk(48)`.
#[cfg(feature = "experimental-suites")]
pub fn encode_validator_consolidation_calldata(
    src_bls_pk: &Bytes48,
    dst_bls_pk: &Bytes48,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(EIP8483_VALIDATOR_CONSOLIDATION_CALLDATA_LEN);
    out.extend_from_slice(src_bls_pk);
    out.extend_from_slice(&[0u8; 32]);
    out.extend_from_slice(dst_bls_pk);
    out
}

/// Encodes EIP-8483 (12/29) Builder registration calldata (`2,352 B`, no 4-byte selector):
/// `builder_bls_pk(48) || pq_data(40 = xmss_pk(40)) || sig(2264)`.
#[cfg(feature = "experimental-suites")]
pub fn encode_builder_registration_calldata(
    builder_bls_pk: &Bytes48,
    pq_data: &[u8; 40],
    sig: &[u8; V25_SIGNATURE_LEN],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(EIP8483_BUILDER_REG_CALLDATA_LEN);
    out.extend_from_slice(builder_bls_pk);
    out.extend_from_slice(pq_data);
    out.extend_from_slice(sig);
    out
}

/// Encodes EIP-8483 (12/29) Verifier `verify(bytes,bytes,bytes)` canonical ABI calldata (`2,596 B`):
/// selector `0xde8f50a1`, offsets `0x60 / 0xc0 / 0x120`, lengths `40 / 40 / 2264`, zero padding.
#[cfg(feature = "experimental-suites")]
pub fn encode_verifier_calldata(
    xmss_pk: &[u8; V25_PUBLIC_KEY_LEN],
    message: &[u8; 40],
    sig: &[u8; V25_SIGNATURE_LEN],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(EIP8483_VERIFIER_CALLDATA_LEN);
    let push_u64 = |buf: &mut Vec<u8>, v: u64| {
        buf.extend_from_slice(&[0u8; 24]);
        buf.extend_from_slice(&v.to_be_bytes());
    };
    out.extend_from_slice(&EIP8483_VERIFIER_SELECTOR);
    push_u64(&mut out, 0x60);
    push_u64(&mut out, 0xc0);
    push_u64(&mut out, 0x120);
    push_u64(&mut out, 40);
    out.extend_from_slice(xmss_pk);
    out.extend_from_slice(&[0u8; 24]);
    push_u64(&mut out, 40);
    out.extend_from_slice(message);
    out.extend_from_slice(&[0u8; 24]);
    push_u64(&mut out, V25_SIGNATURE_LEN as u64);
    out.extend_from_slice(sig);
    out.extend_from_slice(&[0u8; 8]);
    out
}

/// Computes the deterministic 32-byte V4 EIP-8483 PoP digest binding classical BLS and PQ pubkeys.
pub fn compute_eip8483_pop_digest(
    gvr: &Root,
    chain_id: u64,
    bls_pubkey: Option<&Bytes48>,
    xmss_pubkey: &[u8; 32],
) -> Root {
    let mut h = Keccak256::new();
    h.update(EIP8483_POP_DOMAIN)
        .update(gvr)
        .update(&chain_id.to_le_bytes());
    match bls_pubkey {
        Some(bpk) => {
            h.update(&[1u8]).update(bpk);
        }
        None => {
            h.update(&[0u8]);
        }
    }
    h.update(xmss_pubkey);
    h.finalize()
}

/// Returns the reserved General-region leaf index (`relative leaf 0`) dedicated to V4 EIP-8483 PoP.
#[inline]
pub const fn eip8483_pop_leaf_index(bounds: &[LeafRegionBounds; 4]) -> u32 {
    bounds[LeafRegionId::General as usize].start
}

#[cfg(all(test, feature = "experimental-suites"))]
mod v25_tests {
    use super::*;

    #[test]
    fn domains_match_keccak256_and_calldata_lengths_match_12_29_spec() {
        let v_dom = keccak256_v25::hash(b"leanXMSS validator registration proof of possession v1");
        let b_dom = keccak256_v25::hash(b"leanXMSS builder registration proof of possession v1");
        assert_eq!(v_dom, EIP8483_VALIDATOR_POP_DOMAIN);
        assert_eq!(b_dom, EIP8483_BUILDER_POP_DOMAIN);

        let bls = [0x11u8; 48];
        let mut pq80 = [0x22u8; 80];
        let sig = [0x33u8; V25_SIGNATURE_LEN];
        let val_cd = encode_validator_registration_calldata(&bls, &pq80, 2048, &sig).unwrap();
        assert_eq!(val_cd.len(), 2394);
        assert_eq!(&val_cd[128..130], &2048u16.to_be_bytes());

        // Reject zero vrf_root and out-of-range sweep thresholds.
        pq80[40..80].fill(0);
        assert_eq!(
            encode_validator_registration_calldata(&bls, &pq80, 2048, &sig),
            Err(TaError::PolicyViolation)
        );
        pq80[40..80].fill(0x55);
        assert_eq!(
            encode_validator_registration_calldata(&bls, &pq80, 31, &sig),
            Err(TaError::PolicyViolation)
        );
        assert_eq!(
            encode_validator_registration_calldata(&bls, &pq80, 8193, &sig),
            Err(TaError::PolicyViolation)
        );

        let cons = encode_validator_consolidation_calldata(&bls, &[0x44; 48]);
        assert_eq!(cons.len(), 128);
        assert_eq!(&cons[48..80], &[0u8; 32]);

        let pq40 = [0x22u8; 40];
        let bld_cd = encode_builder_registration_calldata(&bls, &pq40, &sig);
        assert_eq!(bld_cd.len(), 2352);

        let msg = compute_eip8483_pop_message(Erc8517Role::Validator, 1, &bls, &pq40);
        assert_eq!(&msg[32..40], &[0u8; 8]);
        let ver_cd = encode_verifier_calldata(&pq40, &msg, &sig);
        assert_eq!(ver_cd.len(), 2596);
        assert_eq!(&ver_cd[..4], &EIP8483_VERIFIER_SELECTOR);
    }
}
