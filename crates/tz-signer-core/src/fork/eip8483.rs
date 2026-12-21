//! EIP-8483 Post-Quantum Validator & Builder Registration Proof-of-Possession (PoP).
//! Supports V4 General leaf 0 and V5 Validator (`80 B` `pq_data`) / Builder (`40 B` `pq_data`).

use tz_signer_wire::{
    Bytes32, Bytes48, LeafRegionBounds, LeafRegionId, Root, EIP8483_POP_DOMAIN,
};

use crate::crypto::keccak_sponge::Keccak256;

#[cfg(feature = "experimental-suites")]
pub const EIP8483_V25_POP_DOMAIN: [u8; 32] = [
    0x2f, 0xe1, 0x99, 0xf0, 0x48, 0x4c, 0x92, 0x00, 0x4a, 0x71, 0x43, 0x68, 0x2f, 0xc0, 0xa7, 0xd7,
    0x61, 0x26, 0x31, 0xeb, 0x85, 0x9e, 0x12, 0x45, 0xf6, 0xdb, 0x46, 0xfe, 0xd8, 0x58, 0x94, 0x97,
];

/// Computes the 40-byte domain-bound EIP-8483 v25 PoP message (legacy compact helper).
#[cfg(feature = "experimental-suites")]
pub fn compute_eip8483_v25_pop_message(
    gvr: &Root,
    chain_id: u64,
    slot_id: tz_signer_wire::ValidatorSlotId,
    bls_pubkey: Option<&Bytes48>,
    xmss_pubkey: &[u8; 40],
) -> [u8; 40] {
    let mut chain_id_u256 = [0u8; 32];
    chain_id_u256[24..32].copy_from_slice(&chain_id.to_be_bytes());
    let mut h = Keccak256::new();
    h.update(&EIP8483_V25_POP_DOMAIN)
        .update(gvr)
        .update(&chain_id_u256)
        .update(&slot_id.0.to_be_bytes());
    match bls_pubkey {
        Some(bpk) => {
            h.update(&[1u8]).update(bpk);
        }
        None => {
            h.update(&[0u8]);
        }
    }
    h.update(xmss_pubkey);
    let digest = h.finalize();
    let mut out = [0u8; 40];
    out[..32].copy_from_slice(&digest);
    out
}

/// Computes the full V5 EIP-8483 domain-bound 40-byte registration digest (`EIP-8483-V25-POP-V1`)
/// binding `contract_domain`, `gvr`, `chain_id` (u256 BE), `slot_id`, `role`, `pq_data`
/// (`80 B` Validator / `40 B` Builder), optional `bls_pubkey`, and optional `erc8517_account`.
#[cfg(feature = "experimental-suites")]
#[allow(clippy::too_many_arguments)]
pub fn compute_eip8483_v5_pop_message(
    gvr: &Root,
    chain_id: u64,
    contract_domain: &Bytes32,
    slot_id: u8,
    role: tz_signer_wire::pq_v25::Erc8517Role,
    pq_data: &[u8],
    bls_pubkey: Option<&Bytes48>,
    erc8517_account: Option<u32>,
) -> [u8; 40] {
    let mut chain_id_u256 = [0u8; 32];
    chain_id_u256[24..32].copy_from_slice(&chain_id.to_be_bytes());
    let mut h = Keccak256::new();
    h.update(tz_signer_wire::EIP8483_V25_POP_DOMAIN)
        .update(&EIP8483_V25_POP_DOMAIN)
        .update(contract_domain)
        .update(gvr)
        .update(&chain_id_u256)
        .update(&[slot_id, role as u8])
        .update(&(pq_data.len() as u16).to_be_bytes())
        .update(pq_data);
    match bls_pubkey {
        Some(bpk) => {
            h.update(&[1u8]).update(bpk);
        }
        None => {
            h.update(&[0u8]);
        }
    }
    match erc8517_account {
        Some(acct) => {
            h.update(&[1u8]).update(&acct.to_be_bytes());
        }
        None => {
            h.update(&[0u8]);
        }
    }
    let digest = h.finalize();
    let mut out = [0u8; 40];
    out[..32].copy_from_slice(&digest);
    out[32..40].copy_from_slice(&chain_id.to_be_bytes());
    out
}

/// Computes the deterministic 32-byte V4 EIP-8483 PoP digest binding classical BLS and PQ pubkeys.
pub fn compute_eip8483_pop_digest(
    gvr: &Root,
    chain_id: u64,
    bls_pubkey: Option<&Bytes48>,
    xmss_pubkey: &Bytes32,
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
    use tz_signer_wire::pq_v25::Erc8517Role;

    #[test]
    fn v5_pop_message_binds_role_pq_data_domain_and_erc8517() {
        let gvr = [0x11; 32];
        let domain = [0x22; 32];
        let bls = [0x33; 48];
        let val_pq = [0x44; 80];
        let bld_pq = [0x44; 40];

        let m_val = compute_eip8483_v5_pop_message(
            &gvr, 1, &domain, 0, Erc8517Role::Validator, &val_pq, Some(&bls), Some(5),
        );
        let m_bld = compute_eip8483_v5_pop_message(
            &gvr, 1, &domain, 0, Erc8517Role::Builder, &bld_pq, None, Some(5),
        );
        assert_ne!(m_val, m_bld);
        assert_ne!(
            m_val,
            compute_eip8483_v5_pop_message(
                &gvr, 2, &domain, 0, Erc8517Role::Validator, &val_pq, Some(&bls), Some(5),
            )
        );
        assert_ne!(
            m_val,
            compute_eip8483_v5_pop_message(
                &gvr, 1, &[0x23; 32], 0, Erc8517Role::Validator, &val_pq, Some(&bls), Some(5),
            )
        );
        assert_ne!(
            m_val,
            compute_eip8483_v5_pop_message(
                &gvr, 1, &domain, 0, Erc8517Role::Validator, &val_pq, Some(&bls), Some(6),
            )
        );
    }
}
