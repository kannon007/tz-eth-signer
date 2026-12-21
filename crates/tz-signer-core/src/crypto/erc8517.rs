//! ERC-8517 Hardened Post-Quantum Key Derivation (`m/5326'/3600'/chain_id'/role'/account'`)
//! backed by HKDF-SHA256 (`#![no_std]`, zero heap, automatic `Zeroizing` scrub on drop).

use hkdf::Hkdf;
use sha2::Sha256;
use tz_signer_wire::pq_v25::Erc8517Role;
use zeroize::Zeroizing;

pub const ERC8517_PURPOSE: u32 = 5326;
pub const ERC8517_COIN_TYPE: u32 = 3600;
const HARDENED_BIT_U32: u32 = 0x8000_0000;
const HARDENED_BIT_U64: u64 = 0x8000_0000_0000_0000;

const ERC8517_ROOT_SALT: &[u8] = b"TZ-ERC8517-MASTER-V5";
const ERC8517_STEP_INFO: &[u8] = b"ERC8517-HARDENED-STEP-V1";
const ERC8517_LEAF_INFO: &[u8] = b"TZ-ERC8517-XMSS-SEED-V5";

/// Canonical 24-byte big-endian representation of hardened path
/// `m / 5326' / 3600' / chain_id' / role' / account'`.
pub fn canonical_erc8517_path_bytes(chain_id: u64, role: Erc8517Role, account: u32) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[0..4].copy_from_slice(&(ERC8517_PURPOSE | HARDENED_BIT_U32).to_be_bytes());
    out[4..8].copy_from_slice(&(ERC8517_COIN_TYPE | HARDENED_BIT_U32).to_be_bytes());
    out[8..16].copy_from_slice(&(chain_id | HARDENED_BIT_U64).to_be_bytes());
    out[16..20].copy_from_slice(&((role as u32) | HARDENED_BIT_U32).to_be_bytes());
    out[20..24].copy_from_slice(&(account | HARDENED_BIT_U32).to_be_bytes());
    out
}

fn hkdf_step(parent_key: &[u8; 32], parent_chain: &[u8; 32], component: &[u8]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut ikm = Zeroizing::new([0u8; 40]);
    ikm[..32].copy_from_slice(parent_key);
    let copy_len = component.len().min(8);
    ikm[32..32 + copy_len].copy_from_slice(&component[..copy_len]);
    let hk = Hkdf::<Sha256>::new(Some(parent_chain), &ikm[..32 + copy_len]);
    let mut okm = Zeroizing::new([0u8; 64]);
    let _ = hk.expand(ERC8517_STEP_INFO, okm.as_mut_slice());
    let mut next_key = Zeroizing::new([0u8; 32]);
    let mut next_chain = Zeroizing::new([0u8; 32]);
    next_key.copy_from_slice(&okm[..32]);
    next_chain.copy_from_slice(&okm[32..64]);
    (next_key, next_chain)
}

/// Derives a 32-byte `leanXMSS` v0.25 seed along the hardened ERC-8517 path
/// `m/5326'/3600'/chain_id'/role'/account'` using chained HKDF-SHA256.
pub fn derive_erc8517_xmss_seed(
    master_seed: &[u8; 32],
    chain_id: u64,
    role: Erc8517Role,
    account: u32,
) -> Zeroizing<[u8; 32]> {
    let hk_root = Hkdf::<Sha256>::new(Some(ERC8517_ROOT_SALT), master_seed);
    let mut root_okm = Zeroizing::new([0u8; 64]);
    let _ = hk_root.expand(ERC8517_STEP_INFO, root_okm.as_mut_slice());
    let mut key = Zeroizing::new([0u8; 32]);
    let mut chain = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&root_okm[..32]);
    chain.copy_from_slice(&root_okm[32..64]);

    let purpose = (ERC8517_PURPOSE | HARDENED_BIT_U32).to_be_bytes();
    let coin = (ERC8517_COIN_TYPE | HARDENED_BIT_U32).to_be_bytes();
    let chain_be = (chain_id | HARDENED_BIT_U64).to_be_bytes();
    let role_be = ((role as u32) | HARDENED_BIT_U32).to_be_bytes();
    let acct_be = (account | HARDENED_BIT_U32).to_be_bytes();

    let (k1, c1) = hkdf_step(&key, &chain, &purpose);
    let (k2, c2) = hkdf_step(&k1, &c1, &coin);
    let (k3, c3) = hkdf_step(&k2, &c2, &chain_be);
    let (k4, c4) = hkdf_step(&k3, &c3, &role_be);
    let (k5, c5) = hkdf_step(&k4, &c4, &acct_be);

    let path = canonical_erc8517_path_bytes(chain_id, role, account);
    let hk_final = Hkdf::<Sha256>::new(Some(c5.as_slice()), k5.as_slice());
    let mut info = [0u8; 47];
    info[..23].copy_from_slice(ERC8517_LEAF_INFO);
    info[23..47].copy_from_slice(&path);
    let mut out = Zeroizing::new([0u8; 32]);
    let _ = hk_final.expand(&info, out.as_mut_slice());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn erc8517_derivation_is_deterministic_and_isolated_per_segment() {
        let master = [0x42u8; 32];
        let a = derive_erc8517_xmss_seed(&master, 1, Erc8517Role::Validator, 0);
        let a_again = derive_erc8517_xmss_seed(&master, 1, Erc8517Role::Validator, 0);
        assert_eq!(*a, *a_again);
        assert_ne!(*a, [0u8; 32]);

        let diff_master = derive_erc8517_xmss_seed(&[0x43u8; 32], 1, Erc8517Role::Validator, 0);
        let diff_chain = derive_erc8517_xmss_seed(&master, 17000, Erc8517Role::Validator, 0);
        let diff_role = derive_erc8517_xmss_seed(&master, 1, Erc8517Role::Builder, 0);
        let diff_acct = derive_erc8517_xmss_seed(&master, 1, Erc8517Role::Validator, 1);

        assert_ne!(*a, *diff_master);
        assert_ne!(*a, *diff_chain);
        assert_ne!(*a, *diff_role);
        assert_ne!(*a, *diff_acct);
        assert_ne!(*diff_chain, *diff_role);
        assert_ne!(*diff_role, *diff_acct);
    }

    #[test]
    fn canonical_path_marks_all_five_levels_hardened() {
        let p = canonical_erc8517_path_bytes(1, Erc8517Role::Builder, 7);
        assert_eq!(u32::from_be_bytes(p[0..4].try_into().unwrap()), 5326 | HARDENED_BIT_U32);
        assert_eq!(u32::from_be_bytes(p[4..8].try_into().unwrap()), 3600 | HARDENED_BIT_U32);
        assert_eq!(u64::from_be_bytes(p[8..16].try_into().unwrap()), 1 | HARDENED_BIT_U64);
        assert_eq!(u32::from_be_bytes(p[16..20].try_into().unwrap()), 2 | HARDENED_BIT_U32);
        assert_eq!(u32::from_be_bytes(p[20..24].try_into().unwrap()), 7 | HARDENED_BIT_U32);
    }
}
