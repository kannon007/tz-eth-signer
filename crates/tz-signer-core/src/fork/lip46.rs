//! Lido `LIP-46` (`registerPQMaterial(uint256,(uint256,bytes,bytes)[])`) ABI encoder/decoder
//! and 9 custom error selector decoder (`#![no_std]` + `alloc`).

use alloc::vec::Vec;
use tz_signer_wire::pq_v25::V25_SIGNATURE_LEN;
use tz_signer_wire::TaError;

/// `keccak256("registerPQMaterial(uint256,(uint256,bytes,bytes)[])")[..4]` = `0x8ea88df2`.
pub const LIP46_REGISTER_SELECTOR: [u8; 4] = [0x8e, 0xa8, 0x8d, 0xf2];

/// Bytes per `(uint256 keyIndex, bytes pqData(80B), bytes signature(2264B))` tuple in ABI encoding:
/// 32 (offset slot) + 32 (keyIndex) + 32 (off_pqData) + 32 (off_sig) + 32 (len 80) + 96 (pqData)
/// + 32 (len 2264) + 2272 (sig) = `2,560` bytes (`total = 100 + 2560 * N`).
pub const LIP46_HEADER_LEN: usize = 100;
pub const LIP46_TUPLE_BODY_LEN: usize = 2528;
pub const LIP46_BYTES_PER_REG: usize = 2560;

/// One LIP-46 PQ registration entry `(keyIndex, pqData(80 B), signature(2264 B))`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Lip46Registration {
    pub key_index: u64,
    pub pq_data: [u8; 80],
    pub signature: [u8; V25_SIGNATURE_LEN],
}

/// Decoded generic LIP-46 `registerPQMaterial` call (allowing non-canonical lengths for diagnostics).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedLip46Call {
    pub node_operator_id: u64,
    pub registrations: Vec<(u64, Vec<u8>, Vec<u8>)>,
}

fn push_u64_word(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&[0u8; 24]);
    out.extend_from_slice(&v.to_be_bytes());
}

fn read_u64_word(bytes: &[u8], off: usize) -> Option<u64> {
    let word = bytes.get(off..off + 32)?;
    if word[..24] != [0u8; 24] {
        return None;
    }
    Some(u64::from_be_bytes(word[24..32].try_into().ok()?))
}

/// Encodes canonical `registerPQMaterial(uint256,(uint256,bytes,bytes)[])` calldata (`100 + 2560*N` B).
/// Enforces non-empty registrations, strictly ascending `key_index`, and non-zero 40-byte `vrf_root`.
pub fn encode_lip46_register_pq_material(
    node_operator_id: u64,
    registrations: &[Lip46Registration],
) -> Result<Vec<u8>, TaError> {
    if registrations.is_empty() {
        return Err(TaError::PolicyViolation);
    }
    let mut prev_idx: Option<u64> = None;
    for r in registrations {
        if prev_idx.is_some_and(|p| r.key_index <= p) {
            return Err(TaError::PolicyViolation);
        }
        if r.pq_data[40..80] == [0u8; 40] {
            return Err(TaError::PolicyViolation);
        }
        prev_idx = Some(r.key_index);
    }

    let n = registrations.len();
    let total = LIP46_HEADER_LEN + LIP46_BYTES_PER_REG * n;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&LIP46_REGISTER_SELECTOR);
    push_u64_word(&mut out, node_operator_id);
    push_u64_word(&mut out, 0x40);
    push_u64_word(&mut out, n as u64);

    let head_table_bytes = (n as u64) * 32;
    for i in 0..n {
        push_u64_word(&mut out, head_table_bytes + (i as u64) * (LIP46_TUPLE_BODY_LEN as u64));
    }

    for r in registrations {
        push_u64_word(&mut out, r.key_index);
        push_u64_word(&mut out, 0x60);
        push_u64_word(&mut out, 0xe0);
        push_u64_word(&mut out, 80);
        out.extend_from_slice(&r.pq_data);
        out.extend_from_slice(&[0u8; 16]);
        push_u64_word(&mut out, V25_SIGNATURE_LEN as u64);
        out.extend_from_slice(&r.signature);
        out.extend_from_slice(&[0u8; 8]);
    }
    Ok(out)
}

/// Decodes `registerPQMaterial(uint256,(uint256,bytes,bytes)[])` ABI calldata safely.
pub fn decode_lip46_register_pq_material(calldata: &[u8]) -> Option<DecodedLip46Call> {
    if calldata.len() < LIP46_HEADER_LEN || calldata[..4] != LIP46_REGISTER_SELECTOR {
        return None;
    }
    let body = &calldata[4..];
    let node_operator_id = read_u64_word(body, 0)?;
    let arr_off = read_u64_word(body, 32)? as usize;
    let arr_len = read_u64_word(body, arr_off)? as usize;
    let elem_base = arr_off.checked_add(32)?;
    let mut registrations = Vec::with_capacity(arr_len);
    for i in 0..arr_len {
        let rel = read_u64_word(body, elem_base.checked_add(i.checked_mul(32)?)?)? as usize;
        let tup = elem_base.checked_add(rel)?;
        let key_index = read_u64_word(body, tup)?;
        let pq_rel = read_u64_word(body, tup.checked_add(32)?)? as usize;
        let sig_rel = read_u64_word(body, tup.checked_add(64)?)? as usize;

        let pq_pos = tup.checked_add(pq_rel)?;
        let pq_len = read_u64_word(body, pq_pos)? as usize;
        let pq_data = body.get(pq_pos.checked_add(32)?..pq_pos.checked_add(32)?.checked_add(pq_len)?)?;

        let sig_pos = tup.checked_add(sig_rel)?;
        let sig_len = read_u64_word(body, sig_pos)? as usize;
        let sig_data = body.get(sig_pos.checked_add(32)?..sig_pos.checked_add(32)?.checked_add(sig_len)?)?;

        registrations.push((key_index, pq_data.to_vec(), sig_data.to_vec()));
    }
    Some(DecodedLip46Call { node_operator_id, registrations })
}

/// Decodes all 9 LIP-46 custom error selectors into their canonical Solidity signatures.
pub const fn decode_lip46_error_selector(selector: [u8; 4]) -> Option<&'static str> {
    match selector {
        [0xda, 0xba, 0x90, 0x6a] => Some("EmptyPQRegistrations()"),
        [0x64, 0xc7, 0xae, 0xf5] => Some("InvalidKeyIndicesSortOrder()"),
        [0xcd, 0xe2, 0xf4, 0x3b] => Some("KeyNotDeposited(uint256,uint256)"),
        [0xe8, 0x74, 0x7e, 0xf2] => Some("SenderIsNotEligible()"),
        [0xfb, 0x62, 0x4f, 0x6c] => Some("NodeOperatorDoesNotExist()"),
        [0x14, 0x37, 0x83, 0x98] => Some("ResumedExpected()"),
        [0xdd, 0xc5, 0xf7, 0x58] => Some("InvalidPQDataLength(bytes)"),
        [0x4d, 0x45, 0x61, 0x40] => Some("InvalidPQSignatureLength(bytes)"),
        [0xef, 0x36, 0x22, 0x8e] => Some("RequestAdditionFailed(bytes)"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lip46_selector_and_all_9_custom_errors_match_keccak256() {
        let fn_sel = keccak256_v25::hash(b"registerPQMaterial(uint256,(uint256,bytes,bytes)[])");
        assert_eq!(&fn_sel[..4], &LIP46_REGISTER_SELECTOR);

        let expected = [
            ([0xda, 0xba, 0x90, 0x6a], "EmptyPQRegistrations()"),
            ([0x64, 0xc7, 0xae, 0xf5], "InvalidKeyIndicesSortOrder()"),
            ([0xcd, 0xe2, 0xf4, 0x3b], "KeyNotDeposited(uint256,uint256)"),
            ([0xe8, 0x74, 0x7e, 0xf2], "SenderIsNotEligible()"),
            ([0xfb, 0x62, 0x4f, 0x6c], "NodeOperatorDoesNotExist()"),
            ([0x14, 0x37, 0x83, 0x98], "ResumedExpected()"),
            ([0xdd, 0xc5, 0xf7, 0x58], "InvalidPQDataLength(bytes)"),
            ([0x4d, 0x45, 0x61, 0x40], "InvalidPQSignatureLength(bytes)"),
            ([0xef, 0x36, 0x22, 0x8e], "RequestAdditionFailed(bytes)"),
        ];
        for (sel, sig) in expected {
            let hash = keccak256_v25::hash(sig.as_bytes());
            assert_eq!(&hash[..4], &sel, "selector mismatch for {sig}");
            assert_eq!(decode_lip46_error_selector(sel), Some(sig));
        }
        assert_eq!(decode_lip46_error_selector([0, 0, 0, 0]), None);
    }

    #[test]
    fn lip46_encode_decode_roundtrip_and_guards() {
        let regs = [
            Lip46Registration { key_index: 0, pq_data: [0x11; 80], signature: [0x22; V25_SIGNATURE_LEN] },
            Lip46Registration { key_index: 3, pq_data: [0x33; 80], signature: [0x44; V25_SIGNATURE_LEN] },
        ];
        let cd = encode_lip46_register_pq_material(900001, &regs).unwrap();
        assert_eq!(cd.len(), 100 + 2560 * 2);
        let dec = decode_lip46_register_pq_material(&cd).unwrap();
        assert_eq!(dec.node_operator_id, 900001);
        assert_eq!(dec.registrations.len(), 2);
        assert_eq!(dec.registrations[0].0, 0);
        assert_eq!(dec.registrations[0].1.as_slice(), &regs[0].pq_data);
        assert_eq!(dec.registrations[1].0, 3);
        assert_eq!(dec.registrations[1].2.as_slice(), &regs[1].signature);

        assert_eq!(encode_lip46_register_pq_material(1, &[]), Err(TaError::PolicyViolation));
        let bad_order = [regs[1].clone(), regs[0].clone()];
        assert_eq!(encode_lip46_register_pq_material(1, &bad_order), Err(TaError::PolicyViolation));
        let mut zero_vrf = regs[0].clone();
        zero_vrf.pq_data[40..80].fill(0);
        assert_eq!(encode_lip46_register_pq_material(1, &[zero_vrf]), Err(TaError::PolicyViolation));
    }
}
