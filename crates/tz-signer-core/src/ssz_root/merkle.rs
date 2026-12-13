use core::fmt;

use sha2::{Digest, Sha256};
use tz_signer_wire::{Bytes20, Bytes256, Bytes48, Bytes96, Root, Version};

pub const ZERO_ROOT: Root = [0u8; 32];

/// Maximum binary Merkle tree depth supported by `StreamingMerkleizer` (2^31 chunks = 64 GiB, 1024B stack).
const MAX_MERKLE_DEPTH: usize = 32;

/// Errors encountered during deterministic SSZ validation and Merkleization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SszError {
    /// A list, bitlist, or byte slice exceeded its SSZ schema bound.
    LimitExceeded,
    /// A required non-empty field (e.g. `BuilderRequestAuth.data` or `Bitlist`) was empty.
    EmptyField,
    /// A `Bitlist` was missing its sentinel bit or had a trailing zero byte.
    InvalidBitlist,
    /// A `Bitvector` had wrong byte length or non-zero unused trailing bits.
    InvalidBitvector,
    /// Fork name did not match the attached payload variant.
    ForkVariantMismatch,
    /// Invalid `ProgressiveContainer` active-fields width (`0` or `> 256`).
    InvalidActiveFields,
    /// Arithmetic overflow during chunk count or bit length calculation.
    Overflow,
}

impl fmt::Display for SszError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SszError::LimitExceeded => write!(f, "SSZ limit exceeded"),
            SszError::EmptyField => write!(f, "SSZ required field is empty"),
            SszError::InvalidBitlist => write!(f, "invalid SSZ Bitlist encoding"),
            SszError::InvalidBitvector => write!(f, "invalid SSZ Bitvector encoding"),
            SszError::ForkVariantMismatch => {
                write!(f, "SSZ fork version / payload variant mismatch")
            }
            SszError::InvalidActiveFields => {
                write!(f, "invalid ProgressiveContainer active_fields")
            }
            SszError::Overflow => write!(f, "arithmetic overflow in SSZ calculation"),
        }
    }
}

/// Computes `SHA256(a || b)`.
/// Marked `#[inline(never)]` so `Sha256` block buffers never multiply inside caller stack frames on S-EL0.
#[inline(never)]
pub fn sha256_pair(a: &Root, b: &Root) -> Root {
    let mut hasher = Sha256::new();
    hasher.update(a);
    hasher.update(b);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[inline]
pub fn u64_chunk(v: u64) -> Root {
    let mut chunk = [0u8; 32];
    chunk[..8].copy_from_slice(&v.to_le_bytes());
    chunk
}

#[inline]
pub fn bool_chunk(v: bool) -> Root {
    let mut chunk = [0u8; 32];
    chunk[0] = if v { 1 } else { 0 };
    chunk
}

#[inline]
pub fn bytes4_chunk(v: &Version) -> Root {
    let mut chunk = [0u8; 32];
    chunk[..4].copy_from_slice(v);
    chunk
}

#[inline]
pub fn bytes20_chunk(v: &Bytes20) -> Root {
    let mut chunk = [0u8; 32];
    chunk[..20].copy_from_slice(v);
    chunk
}

fn next_power_of_two(n: usize) -> Result<usize, SszError> {
    if n <= 1 {
        return Ok(1);
    }
    n.checked_next_power_of_two().ok_or(SszError::Overflow)
}

/// Streaming O(log N) stack-only binary Merkleizer (ZERO heap allocations).
pub(crate) struct StreamingMerkleizer {
    stack: [Root; MAX_MERKLE_DEPTH],
    count: usize,
}

impl StreamingMerkleizer {
    pub(crate) fn new() -> Self {
        Self {
            stack: [ZERO_ROOT; MAX_MERKLE_DEPTH],
            count: 0,
        }
    }

    pub(crate) fn push(&mut self, chunk: Root) -> Result<(), SszError> {
        let mut node = chunk;
        let mut idx = self.count;
        let mut depth = 0usize;
        while (idx & 1) == 1 {
            if depth + 1 >= MAX_MERKLE_DEPTH {
                return Err(SszError::Overflow);
            }
            node = sha256_pair(&self.stack[depth], &node);
            idx >>= 1;
            depth += 1;
        }
        self.stack[depth] = node;
        self.count = self.count.checked_add(1).ok_or(SszError::Overflow)?;
        Ok(())
    }

    pub(crate) fn push_bytes(&mut self, data: &[u8]) -> Result<(), SszError> {
        for slice in data.chunks(32) {
            let mut c = [0u8; 32];
            c[..slice.len()].copy_from_slice(slice);
            self.push(c)?;
        }
        Ok(())
    }

    pub(crate) fn push_u64s(&mut self, values: &[u64]) -> Result<(), SszError> {
        for group in values.chunks(4) {
            let mut c = [0u8; 32];
            for (i, &val) in group.iter().enumerate() {
                let off = i * 8;
                c[off..off + 8].copy_from_slice(&val.to_le_bytes());
            }
            self.push(c)?;
        }
        Ok(())
    }

    #[inline(never)]
    pub(crate) fn finish(self, limit: Option<usize>) -> Result<Root, SszError> {
        let target_leaves = match limit {
            Some(lim) => {
                if self.count > lim {
                    return Err(SszError::LimitExceeded);
                }
                next_power_of_two(lim)?
            }
            None => next_power_of_two(self.count)?,
        };

        let depth = target_leaves.trailing_zeros() as usize;
        if depth >= MAX_MERKLE_DEPTH {
            return Err(SszError::Overflow);
        }

        let mut zero = ZERO_ROOT;
        if self.count == 0 {
            for _ in 0..depth {
                zero = sha256_pair(&zero, &zero);
            }
            return Ok(zero);
        }

        if self.count == target_leaves {
            return Ok(self.stack[depth]);
        }

        let mut acc: Option<Root> = None;
        for d in 0..depth {
            let has_left = ((self.count >> d) & 1) == 1;
            acc = match (has_left, acc) {
                (false, None) => None,
                (true, None) => Some(sha256_pair(&self.stack[d], &zero)),
                (false, Some(cur)) => Some(sha256_pair(&cur, &zero)),
                (true, Some(cur)) => Some(sha256_pair(&self.stack[d], &cur)),
            };
            zero = sha256_pair(&zero, &zero);
        }

        Ok(acc.unwrap_or(self.stack[0]))
    }
}

/// Streaming EIP-7916 progressive Merkleizer (ZERO heap allocations, stack-only).
/// 16 progressive levels (`1, 4, 16, ...`) cover >1.4 billion chunks (>45 GB).
pub(crate) struct ProgressiveMerkleizer {
    subtrees: [Root; 16],
    subtree_count: usize,
    current: StreamingMerkleizer,
    current_cap: usize,
}

impl ProgressiveMerkleizer {
    pub(crate) fn new() -> Self {
        Self {
            subtrees: [ZERO_ROOT; 16],
            subtree_count: 0,
            current: StreamingMerkleizer::new(),
            current_cap: 1,
        }
    }

    pub(crate) fn push(&mut self, chunk: Root) -> Result<(), SszError> {
        self.current.push(chunk)?;
        if self.current.count == self.current_cap {
            if self.subtree_count >= 16 {
                return Err(SszError::Overflow);
            }
            let finished = core::mem::replace(&mut self.current, StreamingMerkleizer::new());
            self.subtrees[self.subtree_count] = finished.finish(Some(self.current_cap))?;
            self.subtree_count += 1;
            self.current_cap = self.current_cap.checked_mul(4).ok_or(SszError::Overflow)?;
        }
        Ok(())
    }

    pub(crate) fn push_bytes(&mut self, data: &[u8]) -> Result<(), SszError> {
        for slice in data.chunks(32) {
            let mut c = [0u8; 32];
            c[..slice.len()].copy_from_slice(slice);
            self.push(c)?;
        }
        Ok(())
    }

    #[inline(never)]
    pub(crate) fn finish(mut self) -> Result<Root, SszError> {
        if self.current.count > 0 {
            if self.subtree_count >= 16 {
                return Err(SszError::Overflow);
            }
            self.subtrees[self.subtree_count] = self.current.finish(Some(self.current_cap))?;
            self.subtree_count += 1;
        }
        let mut acc = ZERO_ROOT;
        for i in (0..self.subtree_count).rev() {
            acc = sha256_pair(&self.subtrees[i], &acc);
        }
        Ok(acc)
    }
}

/// Stack-lean binary Merkleization for small slices (`<= 16` chunks, no limit),
/// avoiding the 1 KiB `StreamingMerkleizer` buffer for SSZ containers on S-EL0.
#[inline(never)]
fn merkleize_small_fixed(chunks: &[Root]) -> Root {
    let n = chunks.len();
    if n == 0 {
        return ZERO_ROOT;
    }
    if n == 1 {
        return chunks[0];
    }
    let mut buf = [ZERO_ROOT; 16];
    buf[..n].copy_from_slice(chunks);
    let mut width = n.next_power_of_two();
    while width > 1 {
        let half = width / 2;
        for i in 0..half {
            buf[i] = sha256_pair(&buf[2 * i], &buf[2 * i + 1]);
        }
        width = half;
    }
    buf[0]
}

/// Standard SSZ `merkleize(chunks, limit=None)` (zero heap allocations, zero recursion).
#[inline(never)]
pub fn merkleize(chunks: &[Root], limit: Option<usize>) -> Result<Root, SszError> {
    if let Some(lim) = limit {
        if chunks.len() > lim {
            return Err(SszError::LimitExceeded);
        }
    } else if chunks.len() <= 16 {
        return Ok(merkleize_small_fixed(chunks));
    }
    let mut m = StreamingMerkleizer::new();
    for &c in chunks {
        m.push(c)?;
    }
    m.finish(limit)
}

/// EIP-7916 `merkleize_progressive(chunks, num_leaves=1)` (zero heap allocations, zero recursion).
#[inline(never)]
pub fn merkleize_progressive(chunks: &[Root]) -> Result<Root, SszError> {
    let mut pm = ProgressiveMerkleizer::new();
    for &c in chunks {
        pm.push(c)?;
    }
    pm.finish()
}

/// Standard SSZ `mix_in_length(root, length)`.
#[inline]
pub fn mix_in_length(root: Root, length: usize) -> Result<Root, SszError> {
    let len_u64 = u64::try_from(length).map_err(|_| SszError::Overflow)?;
    Ok(sha256_pair(&root, &u64_chunk(len_u64)))
}

/// EIP-7495 `mix_in_active_fields(root, active_fields(width))` where all `width` fields are active.
pub fn mix_in_active_fields(root: Root, width: usize) -> Result<Root, SszError> {
    if width == 0 || width > 256 {
        return Err(SszError::InvalidActiveFields);
    }
    let mut packed = [0u8; 32];
    for i in 0..width {
        packed[i / 8] |= 1u8 << (i % 8);
    }
    Ok(sha256_pair(&root, &packed))
}

fn parse_bitlist_meta(
    ssz_bytes: &[u8],
    max_bits: Option<usize>,
) -> Result<(usize, usize, u8), SszError> {
    let &last = ssz_bytes.last().ok_or(SszError::InvalidBitlist)?;
    if last == 0 {
        return Err(SszError::InvalidBitlist);
    }
    let sentinel_bit_pos = 7usize
        .checked_sub(last.leading_zeros() as usize)
        .ok_or(SszError::InvalidBitlist)?;
    let bit_len = (ssz_bytes.len() - 1)
        .checked_mul(8)
        .and_then(|b| b.checked_add(sentinel_bit_pos))
        .ok_or(SszError::Overflow)?;
    if let Some(limit) = max_bits {
        if bit_len > limit {
            return Err(SszError::LimitExceeded);
        }
    }
    let payload_byte_len = bit_len.div_ceil(8);
    let sentinel_mask = if payload_byte_len == ssz_bytes.len() {
        !(1u8 << sentinel_bit_pos)
    } else {
        0xFF
    };
    Ok((bit_len, payload_byte_len, sentinel_mask))
}

fn push_bitlist_chunks<F>(
    ssz_bytes: &[u8],
    payload_byte_len: usize,
    sentinel_mask: u8,
    mut push: F,
) -> Result<(), SszError>
where
    F: FnMut(Root) -> Result<(), SszError>,
{
    if payload_byte_len == 0 {
        return Ok(());
    }
    let payload = &ssz_bytes[..payload_byte_len];
    let total_chunks = payload_byte_len.div_ceil(32);
    for (ci, slice) in payload.chunks(32).enumerate() {
        let mut c = [0u8; 32];
        c[..slice.len()].copy_from_slice(slice);
        if ci + 1 == total_chunks {
            c[slice.len() - 1] &= sentinel_mask;
        }
        push(c)?;
    }
    Ok(())
}

/// `hash_tree_root` for SSZ `Bitlist[max_bits]` (zero heap allocation).
#[inline(never)]
pub fn hash_tree_root_bitlist(ssz_bytes: &[u8], max_bits: usize) -> Result<Root, SszError> {
    let (bit_len, payload_byte_len, sentinel_mask) = parse_bitlist_meta(ssz_bytes, Some(max_bits))?;
    let mut m = StreamingMerkleizer::new();
    push_bitlist_chunks(ssz_bytes, payload_byte_len, sentinel_mask, |c| m.push(c))?;
    let chunk_limit = max_bits.div_ceil(256);
    let root = m.finish(Some(chunk_limit))?;
    mix_in_length(root, bit_len)
}

/// `hash_tree_root` for EIP-7916 `ProgressiveBitlist` with optional upper bound (zero heap allocation).
#[inline(never)]
pub fn hash_tree_root_progressive_bitlist(
    ssz_bytes: &[u8],
    max_bits: Option<usize>,
) -> Result<Root, SszError> {
    let (bit_len, payload_byte_len, sentinel_mask) = parse_bitlist_meta(ssz_bytes, max_bits)?;
    let mut pm = ProgressiveMerkleizer::new();
    push_bitlist_chunks(ssz_bytes, payload_byte_len, sentinel_mask, |c| pm.push(c))?;
    let root = pm.finish()?;
    mix_in_length(root, bit_len)
}

/// `hash_tree_root` for SSZ `Bitvector[bit_len]` (zero heap allocation).
#[inline(never)]
pub fn hash_tree_root_bitvector(ssz_bytes: &[u8], bit_len: usize) -> Result<Root, SszError> {
    let expected_bytes = bit_len.div_ceil(8);
    if ssz_bytes.len() != expected_bytes {
        return Err(SszError::InvalidBitvector);
    }
    let rem_bits = bit_len % 8;
    if rem_bits != 0 {
        if let Some(&last) = ssz_bytes.last() {
            let mask = !((1u8 << rem_bits) - 1);
            if (last & mask) != 0 {
                return Err(SszError::InvalidBitvector);
            }
        }
    }
    let mut m = StreamingMerkleizer::new();
    m.push_bytes(ssz_bytes)?;
    let chunk_count = bit_len.div_ceil(256);
    m.finish(Some(chunk_count))
}

/// `hash_tree_root` for fixed-length `Bytes48` (`BLSPubkey`, `KZGCommitment`).
#[inline(never)]
pub fn hash_tree_root_bytes48(bytes: &Bytes48) -> Result<Root, SszError> {
    let mut c0 = ZERO_ROOT;
    c0.copy_from_slice(&bytes[0..32]);
    let mut c1 = ZERO_ROOT;
    c1[..16].copy_from_slice(&bytes[32..48]);
    Ok(sha256_pair(&c0, &c1))
}

/// `hash_tree_root` for fixed-length `Bytes96` (`BLSSignature`).
#[inline(never)]
pub fn hash_tree_root_bytes96(bytes: &Bytes96) -> Result<Root, SszError> {
    let mut c0 = ZERO_ROOT;
    let mut c1 = ZERO_ROOT;
    let mut c2 = ZERO_ROOT;
    c0.copy_from_slice(&bytes[0..32]);
    c1.copy_from_slice(&bytes[32..64]);
    c2.copy_from_slice(&bytes[64..96]);
    let left = sha256_pair(&c0, &c1);
    let right = sha256_pair(&c2, &ZERO_ROOT);
    Ok(sha256_pair(&left, &right))
}

/// `hash_tree_root` for fixed-length `Bytes256` (`LogsBloom`).
#[inline(never)]
pub fn hash_tree_root_bytes256(bytes: &Bytes256) -> Result<Root, SszError> {
    let mut chunks = [ZERO_ROOT; 8];
    for (i, dst) in chunks.iter_mut().enumerate() {
        dst.copy_from_slice(&bytes[i * 32..(i + 1) * 32]);
    }
    Ok(merkleize_small_fixed(&chunks))
}

/// `hash_tree_root` for standard SSZ `ByteList[max_len]` (zero heap allocation).
#[inline(never)]
pub fn hash_tree_root_byte_list(bytes: &[u8], max_len: usize) -> Result<Root, SszError> {
    if bytes.len() > max_len {
        return Err(SszError::LimitExceeded);
    }
    let mut m = StreamingMerkleizer::new();
    m.push_bytes(bytes)?;
    let chunk_limit = max_len.div_ceil(32);
    let root = m.finish(Some(chunk_limit))?;
    mix_in_length(root, bytes.len())
}

/// `hash_tree_root` for EIP-7916 `ProgressiveList[Byte]` (`ProgressiveByteList`, zero heap allocation).
#[inline(never)]
pub fn hash_tree_root_progressive_byte_list(bytes: &[u8]) -> Result<Root, SszError> {
    let mut pm = ProgressiveMerkleizer::new();
    pm.push_bytes(bytes)?;
    let root = pm.finish()?;
    mix_in_length(root, bytes.len())
}

/// Uses a function pointer `fn(&T)` + `#[inline(never)]` so nested item hashers
/// never inline their stack frames into the Merkleizer frame on S-EL0.
#[inline(never)]
pub(crate) fn hash_tree_root_list_composite<T>(
    items: &[T],
    max_len: usize,
    htr_item: fn(&T) -> Result<Root, SszError>,
) -> Result<Root, SszError> {
    if items.len() > max_len {
        return Err(SszError::LimitExceeded);
    }
    let mut m = StreamingMerkleizer::new();
    for item in items {
        m.push(htr_item(item)?)?;
    }
    let merkle = m.finish(Some(max_len))?;
    mix_in_length(merkle, items.len())
}

/// Uses a function pointer `fn(&T)` + `#[inline(never)]` so nested item hashers
/// never inline their stack frames into the progressive Merkleizer frame on S-EL0.
#[inline(never)]
pub(crate) fn hash_tree_root_progressive_list_composite<T>(
    items: &[T],
    max_len: Option<usize>,
    htr_item: fn(&T) -> Result<Root, SszError>,
) -> Result<Root, SszError> {
    if let Some(lim) = max_len {
        if items.len() > lim {
            return Err(SszError::LimitExceeded);
        }
    }
    let mut pm = ProgressiveMerkleizer::new();
    for item in items {
        pm.push(htr_item(item)?)?;
    }
    let merkle = pm.finish()?;
    mix_in_length(merkle, items.len())
}
