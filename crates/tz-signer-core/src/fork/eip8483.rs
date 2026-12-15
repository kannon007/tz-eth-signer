//! EIP-8483 Post-Quantum Validator Registration Proof-of-Possession (PoP) adapter.
//! Binds `(genesis_validators_root, chain_id, bls_pubkey, xmss_pubkey)` and consumes relative
//! leaf `0` (`bounds[LeafRegionId::General].start`) of the General `LeafRegion`.

use tz_signer_wire::{
    Bytes32, Bytes48, LeafRegionBounds, LeafRegionId, Root, EIP8483_POP_DOMAIN,
};

use crate::crypto::keccak_sponge::Keccak256;

/// Computes the deterministic 32-byte EIP-8483 PoP digest binding classical BLS and PQ `leanXMSS` pubkeys.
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

/// Returns the reserved General-region leaf index (`relative leaf 0`) dedicated to EIP-8483 PoP.
#[inline]
pub const fn eip8483_pop_leaf_index(bounds: &[LeafRegionBounds; 4]) -> u32 {
    bounds[LeafRegionId::General as usize].start
}
