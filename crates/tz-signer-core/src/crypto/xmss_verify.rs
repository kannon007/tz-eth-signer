//! Zero-heap-allocation `leanXMSS` signature encoding, verification, and 32-byte chunk MACs.

use subtle::ConstantTimeEq;
use tz_signer_wire::{
    Bytes32, XmssLayerSig, XMSS_LAYER_SIG_LEN, XMSS_N, XMSS_SIG_LEN, XMSS_V,
};
use zeroize::Zeroizing;

use crate::crypto::keccak_sponge::Keccak256;
use crate::crypto::xmss::{
    chain, codeword, layer_index, message_digest, split_pubkey, verify_merkle_path, wots_leaf_hash,
    Digest, PublicParam, CHAIN_LEN,
};

const CHUNK_MAC_KEY_DOMAIN: &[u8] = b"TZ-CHUNK-MAC-KEY-V4";
const CHUNK_MAC_DOMAIN: &[u8] = b"TZ-CHUNK-MAC-V4";

pub const CHUNK_KIND_TOP: u8 = 0;
pub const CHUNK_KIND_BOTTOM: u8 = 1;
pub const CHUNK_KIND_VRF: u8 = 2;

/// Recovers the Merkle root reached by one layer's signature (0 heap alloc).
pub fn layer_root(
    pp: &PublicParam,
    layer: usize,
    e: u32,
    message: &[u8],
    sig: &XmssLayerSig,
) -> Option<Digest> {
    let digits = codeword(&message_digest(pp, layer, e, &sig.randomizer, message))?;
    let mut ends = [[0u8; XMSS_N]; XMSS_V];
    for i in 0..XMSS_V {
        let start = digits[i] as usize;
        ends[i] = chain(pp, layer, e, i, start, CHAIN_LEN - 1 - start, sig.chain_values[i]);
    }
    let leaf = wots_leaf_hash(pp, layer, e, &ends);
    Some(verify_merkle_path(pp, layer, e, leaf, &sig.path))
}

/// Encodes a full 2-layer `leanXMSS` signature (`2,404` bytes, bit-identical to upstream `lean_xmss`).
pub fn encode_full_signature(
    leaf_index: u32,
    bottom: &XmssLayerSig,
    top: &XmssLayerSig,
) -> [u8; XMSS_SIG_LEN] {
    let mut out = [0u8; XMSS_SIG_LEN];
    out[..4].copy_from_slice(&leaf_index.to_le_bytes());
    out[4..4 + XMSS_LAYER_SIG_LEN].copy_from_slice(&bottom.to_bytes());
    out[4 + XMSS_LAYER_SIG_LEN..XMSS_SIG_LEN].copy_from_slice(&top.to_bytes());
    out
}

/// Verifies a full `2,404`-byte `leanXMSS` signature against a 32-byte public key (0 heap alloc).
pub fn verify_signature(pk: &Bytes32, message: &Bytes32, sig_bytes: &[u8; XMSS_SIG_LEN]) -> bool {
    let (merkle_root, pp) = split_pubkey(pk);
    let leaf_index = u32::from_le_bytes([sig_bytes[0], sig_bytes[1], sig_bytes[2], sig_bytes[3]]);

    let mut bot_raw = [0u8; XMSS_LAYER_SIG_LEN];
    bot_raw.copy_from_slice(&sig_bytes[4..4 + XMSS_LAYER_SIG_LEN]);
    let bottom = XmssLayerSig::from_bytes(&bot_raw);

    let mut top_raw = [0u8; XMSS_LAYER_SIG_LEN];
    top_raw.copy_from_slice(&sig_bytes[4 + XMSS_LAYER_SIG_LEN..XMSS_SIG_LEN]);
    let top = XmssLayerSig::from_bytes(&top_raw);

    let Some(bottom_root) = layer_root(&pp, 0, layer_index(leaf_index, 0), message, &bottom) else {
        return false;
    };
    let Some(top_root) = layer_root(&pp, 1, layer_index(leaf_index, 1), &bottom_root, &top) else {
        return false;
    };
    bool::from(top_root.ct_eq(&merkle_root))
}

/// Derives a dedicated domain-separated `chunk_mac` subkey from `key_seed` so attacker-chosen
/// chunk metadata (`tree_idx`, `chunk_idx`, `chunk_root`) NEVER shares a Keccak permutation
/// with raw `xmss_seed` / `vrf_seed` (C3 DPA hardening).
fn derive_chunk_mac_key(
    key_seed: &Bytes32,
    gvr: &Bytes32,
    slot_id: u16,
    kind_tag: u8,
) -> Zeroizing<Bytes32> {
    let mut h = Keccak256::new();
    h.update(CHUNK_MAC_KEY_DOMAIN)
        .update(key_seed)
        .update(gvr)
        .update(&slot_id.to_le_bytes())
        .update(&[kind_tag]);
    Zeroizing::new(h.finalize())
}

/// Full 32-byte TA chunk authentication MAC keyed on the derived `chunk_mac` subkey and binding
/// `(gvr, slot_id, kind_tag, tree_idx, chunk_idx, chunk_root.len(), chunk_root)`.
pub fn compute_chunk_mac(
    key_seed: &Bytes32,
    gvr: &Bytes32,
    slot_id: u16,
    kind_tag: u8,
    tree_idx: u64,
    chunk_idx: u32,
    chunk_root: &[u8],
) -> Bytes32 {
    let mac_key = derive_chunk_mac_key(key_seed, gvr, slot_id, kind_tag);
    let mut h = Keccak256::new();
    h.update(CHUNK_MAC_DOMAIN)
        .update(mac_key.as_slice())
        .update(gvr)
        .update(&slot_id.to_le_bytes())
        .update(&[kind_tag])
        .update(&tree_idx.to_le_bytes())
        .update(&chunk_idx.to_le_bytes())
        .update(&[chunk_root.len() as u8])
        .update(chunk_root);
    h.finalize()
}

/// Constant-time verification of a 32-byte chunk MAC.
#[allow(clippy::too_many_arguments)]
pub fn verify_chunk_mac(
    key_seed: &Bytes32,
    gvr: &Bytes32,
    slot_id: u16,
    kind_tag: u8,
    tree_idx: u64,
    chunk_idx: u32,
    chunk_root: &[u8],
    claimed_mac: &Bytes32,
) -> bool {
    let expected =
        compute_chunk_mac(key_seed, gvr, slot_id, kind_tag, tree_idx, chunk_idx, chunk_root);
    bool::from(expected.ct_eq(claimed_mac))
}
