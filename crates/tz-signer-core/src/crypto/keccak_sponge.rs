//! Pure safe `#![no_std]` Ethereum Keccak-256 sponge over RustCrypto `keccak::f1600`.
//! Zero heap allocation, zero `unsafe`, byte-for-byte identical to `leanVM/crates/keccak256`.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Sponge rate in bytes (`1600 - 2 * 256` bits).
pub const RATE: usize = 136;
/// Sponge rate in 64-bit lanes.
pub const RATE_LANES: usize = RATE / 8;
/// Total lanes in Keccak-f[1600] state.
pub const STATE_LANES: usize = 25;
/// First byte of original Ethereum Keccak padding (`0x01`, distinct from SHA-3 `0x06`).
const PAD_FIRST: u8 = 0x01;
/// Last bit of Keccak `10*1` padding in the rate's final byte.
const PAD_LAST: u8 = 0x80;

#[inline]
fn absorb_bytes(state: &mut [u64; STATE_LANES], block: &[u8; RATE]) {
    for (i, lane) in state[..RATE_LANES].iter_mut().enumerate() {
        let mut word = [0u8; 8];
        word.copy_from_slice(&block[8 * i..8 * i + 8]);
        *lane ^= u64::from_le_bytes(word);
    }
    keccak::f1600(state);
}

#[inline]
fn pad_final_block(tail: &[u8]) -> [u8; RATE] {
    debug_assert!(tail.len() < RATE);
    let mut block = [0u8; RATE];
    block[..tail.len()].copy_from_slice(tail);
    block[tail.len()] ^= PAD_FIRST;
    block[RATE - 1] ^= PAD_LAST;
    block
}

#[inline]
pub fn digest_of(state: &[u64; STATE_LANES]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, &lane) in state[..4].iter().enumerate() {
        out[8 * i..8 * i + 8].copy_from_slice(&lane.to_le_bytes());
    }
    out
}

/// Zero-allocation streaming Keccak-256 hasher (scrubs absorbed key/seed material on drop).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Keccak256 {
    state: [u64; STATE_LANES],
    buf: [u8; RATE],
    buf_len: usize,
}

impl Keccak256 {
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: [0u64; STATE_LANES],
            buf: [0u8; RATE],
            buf_len: 0,
        }
    }

    #[inline]
    pub fn update(&mut self, mut data: &[u8]) -> &mut Self {
        while !data.is_empty() {
            let take = (RATE - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == RATE {
                absorb_bytes(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        self
    }

    #[inline]
    pub fn finalize(&self) -> [u8; 32] {
        let mut state = Zeroizing::new(self.state);
        let tail = &self.buf[..self.buf_len];
        let full_words = tail.len() / 8;
        for i in 0..full_words {
            let mut word = [0u8; 8];
            word.copy_from_slice(&tail[8 * i..8 * i + 8]);
            state[i] ^= u64::from_le_bytes(word);
        }
        let rem = &tail[full_words * 8..];
        let mut last = [0u8; 8];
        last[..rem.len()].copy_from_slice(rem);
        last[rem.len()] ^= PAD_FIRST;
        state[full_words] ^= u64::from_le_bytes(last);
        state[RATE_LANES - 1] ^= u64::from(PAD_LAST) << 56;
        keccak::f1600(&mut state);
        digest_of(&state)
    }
}

impl Default for Keccak256 {
    fn default() -> Self {
        Self::new()
    }
}

/// One-shot Keccak-256 digest.
#[inline]
pub fn hash(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(data);
    h.finalize()
}

/// Absorbs all full blocks of `data` and XORs the padded final block WITHOUT running the final
/// permutation. Used by in-TA `least_trial` so each candidate randomizer costs 1 permutation.
pub fn final_state(data: &[u8]) -> [u64; STATE_LANES] {
    let mut state = [0u64; STATE_LANES];
    let mut offset = 0;
    while data.len() - offset >= RATE {
        let mut blk = [0u8; RATE];
        blk.copy_from_slice(&data[offset..offset + RATE]);
        absorb_bytes(&mut state, &blk);
        offset += RATE;
    }
    let final_blk = pad_final_block(&data[offset..]);
    for (i, lane) in state[..RATE_LANES].iter_mut().enumerate() {
        let mut word = [0u8; 8];
        word.copy_from_slice(&final_blk[8 * i..8 * i + 8]);
        *lane ^= u64::from_le_bytes(word);
    }
    state
}

/// XORs `value` (16 bytes LE) into lanes `at_lane` and `at_lane + 1` of `template`,
/// permutes once, and returns the low 128 bits of the digest as `u128` LE.
#[inline]
pub fn digest_128_from_final(template: &[u64; STATE_LANES], at_lane: usize, value: u128) -> u128 {
    debug_assert!(at_lane + 2 < RATE_LANES);
    let mut state = *template;
    state[at_lane] ^= value as u64;
    state[at_lane + 1] ^= (value >> 64) as u64;
    keccak::f1600(&mut state);
    u128::from(state[0]) | (u128::from(state[1]) << 64)
}
