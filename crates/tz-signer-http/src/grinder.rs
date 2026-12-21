//! Striped wave-parallel & batch-parallel `rayon` layer-0 randomizer grinder using upstream
//! EF `keccak256::digest_halves_from` SIMD, guaranteed to find the exact minimum `c_offset < 2^24`
//! bit-for-bit identical to upstream `lean_xmss::sign()`.

use std::sync::atomic::{AtomicU32, Ordering};

use rayon::prelude::*;
use tz_signer_core::crypto::xmss;
use tz_signer_wire::{Bytes32, C_OFFSET_TA_FALLBACK, MAX_HOST_C_OFFSET, XMSS_N, XMSS_PP_LEN};

const GRIND_CHUNK: u32 = 64;
const GRIND_STRIPE: u32 = 4096;

#[derive(Debug, Clone, Copy)]
pub struct GrindItem {
    pub pp: [u8; XMSS_PP_LEN],
    pub leaf_index: u32,
    pub message: Bytes32,
    pub r0_base: [u8; XMSS_N],
}

fn build_msg_template(pp: &[u8; XMSS_PP_LEN], leaf_index: u32, message: &Bytes32) -> [u64; 25] {
    let mut addr = [0u8; 16];
    addr[..4].copy_from_slice(&leaf_index.to_le_bytes());
    addr[7] = 12; // TWEAK_MSG, layer 0, step 0
    let mut input = [0u8; 80];
    input[0..16].copy_from_slice(pp);
    input[16..32].copy_from_slice(&addr);
    input[32..64].copy_from_slice(message);
    tz_signer_core::crypto::keccak_sponge::final_state(&input)
}

fn grind_range(
    template: &[u64; 25],
    base: u128,
    start: u32,
    end: u32,
    best: Option<&AtomicU32>,
) -> Option<u32> {
    let mut values = [0u128; GRIND_CHUNK as usize];
    let mut digests = [0u128; GRIND_CHUNK as usize];
    let mut pos = start;
    while pos < end {
        if best.is_some_and(|b| pos >= b.load(Ordering::Relaxed)) {
            return None;
        }
        let n = (end - pos).min(GRIND_CHUNK) as usize;
        for (i, v) in values[..n].iter_mut().enumerate() {
            *v = base.wrapping_add(u128::from(pos + i as u32));
        }
        for i in 0..n { digests[i] = tz_signer_core::crypto::keccak_sponge::digest_128_from_final(template, 8, values[i]); }
        if let Some(hit) = digests[..n].iter().position(|&d| xmss::is_codeword(d)) {
            return Some(pos + hit as u32);
        }
        pos = pos.saturating_add(GRIND_CHUNK);
    }
    None
}

/// Finds the exact minimum valid `c_offset < 2^24` sequentially (or `C_OFFSET_TA_FALLBACK`).
pub fn grind_single_sequential(
    pp: &[u8; XMSS_PP_LEN],
    leaf_index: u32,
    message: &Bytes32,
    r0_base: [u8; XMSS_N],
) -> u32 {
    let template = build_msg_template(pp, leaf_index, message);
    grind_range(&template, u128::from_le_bytes(r0_base), 0, MAX_HOST_C_OFFSET, None)
        .unwrap_or(C_OFFSET_TA_FALLBACK)
}

/// Wave-parallel striped multi-core `least_trial` grinder: accelerates `batch_size == 1`
/// linearly with core count while guaranteeing the exact minimum `c_offset` (upstream parity).
pub fn grind_single_striped(
    pp: &[u8; XMSS_PP_LEN],
    leaf_index: u32,
    message: &Bytes32,
    r0_base: [u8; XMSS_N],
) -> u32 {
    let template = build_msg_template(pp, leaf_index, message);
    let base = u128::from_le_bytes(r0_base);
    let threads = rayon::current_num_threads().max(1) as u32;
    if threads == 1 {
        return grind_range(&template, base, 0, MAX_HOST_C_OFFSET, None)
            .unwrap_or(C_OFFSET_TA_FALLBACK);
    }
    let wave_span = threads.saturating_mul(GRIND_STRIPE);
    let mut wave_start = 0u32;
    while wave_start < MAX_HOST_C_OFFSET {
        let best = AtomicU32::new(MAX_HOST_C_OFFSET);
        let active = (MAX_HOST_C_OFFSET - wave_start).div_ceil(GRIND_STRIPE).min(threads);
        (0..active).into_par_iter().for_each(|t| {
            let s = wave_start + t * GRIND_STRIPE;
            let e = s.saturating_add(GRIND_STRIPE).min(MAX_HOST_C_OFFSET);
            if let Some(hit) = grind_range(&template, base, s, e, Some(&best)) {
                best.fetch_min(hit, Ordering::Relaxed);
            }
        });
        let winner = best.load(Ordering::Relaxed);
        if winner < MAX_HOST_C_OFFSET {
            return winner;
        }
        wave_start = wave_start.saturating_add(wave_span);
    }
    C_OFFSET_TA_FALLBACK
}

/// Grinds `1..=64` layer-0 randomizers in parallel (striped for small batches, per-item for large).
pub fn grind_batch(items: &[GrindItem]) -> Vec<u32> {
    match items.len() {
        0 => Vec::new(),
        1 => vec![grind_single_striped(
            &items[0].pp,
            items[0].leaf_index,
            &items[0].message,
            items[0].r0_base,
        )],
        n if n < rayon::current_num_threads().max(1) => items
            .par_iter()
            .map(|it| grind_single_striped(&it.pp, it.leaf_index, &it.message, it.r0_base))
            .collect(),
        _ => items
            .par_iter()
            .map(|it| grind_single_sequential(&it.pp, it.leaf_index, &it.message, it.r0_base))
            .collect(),
    }
}
