//! ERC-8517 Post-Quantum Validator & Builder Seed Derivation (`#![no_std]`, zero heap):
//! - SLIP-0010 hardened HMAC-SHA512 master node `HMAC-SHA512(b"Ethereum PQ seed", master)`
//! - Hardened path `m / 5326' / 3600' / chain_id' / role' / account'` (`Validator -> 0`, `Builder -> 1`)
//! - HKDF-SHA256-Expand (1 block = HMAC-SHA256):
//!   - `xmss_seed = HMAC-SHA256(account_seed, b"leanXMSS key\x01")`
//!   - `vrf_seed  = HMAC-SHA256(account_seed, b"VRF key\x01")`

use sha2::{Digest, Sha256, Sha512};
use tz_signer_wire::pq_v25::Erc8517Role;
use zeroize::Zeroizing;

pub const ERC8517_PURPOSE: u32 = 5326;
pub const ERC8517_COIN_TYPE: u32 = 3600;
pub const ERC8517_HARDENED_OFFSET: u32 = 0x8000_0000;
pub const ERC8517_ROLE_VALIDATOR: u32 = 0;
pub const ERC8517_ROLE_BUILDER: u32 = 1;

const MASTER_KEY_DOMAIN: &[u8] = b"Ethereum PQ seed";
const XMSS_SEED_INFO_CTR1: &[u8] = b"leanXMSS key\x01";
const VRF_SEED_INFO_CTR1: &[u8] = b"VRF key\x01";

#[inline]
pub const fn erc8517_role_index(role: Erc8517Role) -> u32 {
    match role {
        Erc8517Role::Validator => ERC8517_ROLE_VALIDATOR,
        Erc8517Role::Builder => ERC8517_ROLE_BUILDER,
    }
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut k_block = Zeroizing::new([0u8; 128]);
    if key.len() > 128 {
        let d = Sha512::digest(key);
        k_block[..64].copy_from_slice(&d);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Zeroizing::new([0x36u8; 128]);
    let mut opad = Zeroizing::new([0x5cu8; 128]);
    for i in 0..128 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha512::new();
    inner.update(ipad.as_slice());
    inner.update(data);
    let mut inner_hash = Zeroizing::new([0u8; 64]);
    inner_hash.copy_from_slice(&inner.finalize());

    let mut outer = Sha512::new();
    outer.update(opad.as_slice());
    outer.update(inner_hash.as_slice());
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&outer.finalize());
    out
}

fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad.as_slice());
    inner.update(data);
    let mut inner_hash = Zeroizing::new([0u8; 32]);
    inner_hash.copy_from_slice(&inner.finalize());

    let mut outer = Sha256::new();
    outer.update(opad.as_slice());
    outer.update(inner_hash.as_slice());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&outer.finalize());
    out
}

fn slip0010_child(
    key: &[u8; 32],
    chain_code: &[u8; 32],
    index: u32,
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut msg = Zeroizing::new([0u8; 37]);
    msg[0] = 0x00;
    msg[1..33].copy_from_slice(key);
    msg[33..37].copy_from_slice(&(index | ERC8517_HARDENED_OFFSET).to_be_bytes());
    let i = hmac_sha512(chain_code, msg.as_slice());
    let mut next_key = Zeroizing::new([0u8; 32]);
    let mut next_cc = Zeroizing::new([0u8; 32]);
    next_key.copy_from_slice(&i[..32]);
    next_cc.copy_from_slice(&i[32..64]);
    (next_key, next_cc)
}

/// Canonical 20-byte big-endian representation of hardened path
/// `m / 5326' / 3600' / chain_id' / role' / account'`.
pub fn canonical_erc8517_path_bytes(chain_id: u32, role: Erc8517Role, account: u32) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&(ERC8517_PURPOSE | ERC8517_HARDENED_OFFSET).to_be_bytes());
    out[4..8].copy_from_slice(&(ERC8517_COIN_TYPE | ERC8517_HARDENED_OFFSET).to_be_bytes());
    out[8..12].copy_from_slice(&(chain_id | ERC8517_HARDENED_OFFSET).to_be_bytes());
    out[12..16].copy_from_slice(&(erc8517_role_index(role) | ERC8517_HARDENED_OFFSET).to_be_bytes());
    out[16..20].copy_from_slice(&(account | ERC8517_HARDENED_OFFSET).to_be_bytes());
    out
}

/// Derives the 32-byte ERC-8517 `account_seed` at `m/5326'/3600'/chain_id'/role'/account'`
/// from a 16..=64-byte master seed (`1 <= chain_id < 2^31`, `account < 2^31`).
pub fn derive_erc8517_account_seed(
    master_seed: &[u8],
    chain_id: u64,
    role: Erc8517Role,
    account: u32,
) -> Option<Zeroizing<[u8; 32]>> {
    if !(16..=64).contains(&master_seed.len())
        || chain_id == 0
        || chain_id >= u64::from(ERC8517_HARDENED_OFFSET)
        || account >= ERC8517_HARDENED_OFFSET
    {
        return None;
    }
    let root = hmac_sha512(MASTER_KEY_DOMAIN, master_seed);
    let mut key = Zeroizing::new([0u8; 32]);
    let mut cc = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&root[..32]);
    cc.copy_from_slice(&root[32..64]);

    let indices = [
        ERC8517_PURPOSE,
        ERC8517_COIN_TYPE,
        chain_id as u32,
        erc8517_role_index(role),
        account,
    ];
    for idx in indices {
        let (nk, ncc) = slip0010_child(&key, &cc, idx);
        key = nk;
        cc = ncc;
    }
    Some(key)
}

/// Derives `xmss_seed = HMAC-SHA256(account_seed, "leanXMSS key\x01")` from `account_seed`.
pub fn expand_erc8517_xmss_seed(account_seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    hmac_sha256(account_seed, XMSS_SEED_INFO_CTR1)
}

/// Derives `vrf_seed = HMAC-SHA256(account_seed, "VRF key\x01")` from `account_seed`.
pub fn expand_erc8517_vrf_seed(account_seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    hmac_sha256(account_seed, VRF_SEED_INFO_CTR1)
}

/// Derives the 32-byte `leanXMSS` seed along `m/5326'/3600'/chain_id'/role'/account'`.
pub fn derive_erc8517_xmss_seed(
    master_seed: &[u8; 32],
    chain_id: u64,
    role: Erc8517Role,
    account: u32,
) -> Option<Zeroizing<[u8; 32]>> {
    let acct = derive_erc8517_account_seed(master_seed, chain_id, role, account)?;
    Some(expand_erc8517_xmss_seed(&acct))
}

/// Derived `(xmss_seed, Option<vrf_seed>)` pair for an ERC-8517 account.
pub type Erc8517DerivedSeeds = (Zeroizing<[u8; 32]>, Option<Zeroizing<[u8; 32]>>);

/// Derives `(xmss_seed, Option<vrf_seed>)` along `m/5326'/3600'/chain_id'/role'/account'`.
/// Returns `Some(vrf_seed)` for `Validator` and `None` for `Builder`.
pub fn derive_erc8517_seeds(
    master_seed: &[u8; 32],
    chain_id: u64,
    role: Erc8517Role,
    account: u32,
) -> Option<Erc8517DerivedSeeds> {
    let acct = derive_erc8517_account_seed(master_seed, chain_id, role, account)?;
    let xmss = expand_erc8517_xmss_seed(&acct);
    let vrf = match role {
        Erc8517Role::Validator => Some(expand_erc8517_vrf_seed(&acct)),
        Erc8517Role::Builder => None,
    };
    Some((xmss, vrf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn erc8517_matches_official_slip0010_test_vectors() {
        // Official ERC-8517 (c431c06599b6) Test Case 0: BIP-39 seed ("abandon...about", "TREZOR")
        let bip39_seed = unhex(
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553\
             1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
        );
        let acct0 = derive_erc8517_account_seed(&bip39_seed, 1, Erc8517Role::Validator, 0).unwrap();
        assert_eq!(
            acct0.as_slice(),
            unhex("78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1").as_slice()
        );
        assert_eq!(
            expand_erc8517_xmss_seed(&acct0).as_slice(),
            unhex("aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e").as_slice()
        );
        assert_eq!(
            expand_erc8517_vrf_seed(&acct0).as_slice(),
            unhex("e5048c4e07939596458c5b78ce63143c8ba44d228254ab5d8e8325349d740b42").as_slice()
        );

        let acct1 = derive_erc8517_account_seed(&bip39_seed, 1, Erc8517Role::Validator, 1).unwrap();
        assert_eq!(
            acct1.as_slice(),
            unhex("6f2f82f43e691d722ec3b2c3c6acd4e27e171089c32147e5b9287d18be9c34c1").as_slice()
        );
    }

    #[test]
    fn erc8517_rejects_out_of_range_and_isolates_segments() {
        let master = [0x42u8; 32];
        assert!(derive_erc8517_seeds(&master, 0, Erc8517Role::Validator, 0).is_none());
        assert!(derive_erc8517_seeds(&master, 1u64 << 31, Erc8517Role::Validator, 0).is_none());
        assert!(derive_erc8517_seeds(&master, 1, Erc8517Role::Validator, 1u32 << 31).is_none());

        let (xv, vv) = derive_erc8517_seeds(&master, 1, Erc8517Role::Validator, 0).unwrap();
        let (xb, vb) = derive_erc8517_seeds(&master, 1, Erc8517Role::Builder, 0).unwrap();
        assert!(vv.is_some());
        assert!(vb.is_none());
        assert_ne!(*xv, *vv.unwrap());
        assert_ne!(*xv, *xb);
    }
}
