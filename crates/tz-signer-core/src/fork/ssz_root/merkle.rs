use core::fmt;

use sha2::{Digest, Sha256};
use tz_signer_wire::{Bytes20, Bytes256, Bytes48, Bytes96, Root, Version};

pub const ZERO_ROOT: Root = [0u8; 32];
const MAX_MERKLE_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SszError {
    LimitExceeded,
    EmptyField,
    InvalidBitlist,
    InvalidBitvector,
    ForkVariantMismatch,
    InvalidActiveFields,
    Overflow,
}

impl fmt::Display for SszError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SszError::LimitExceeded => write!(f, "SSZ limit exceeded"),
            SszError::EmptyField => write!(f, "SSZ required field is empty"),
            SszError::InvalidBitlist => write!(f, "invalid SSZ Bitlist encoding"),
            SszError::InvalidBitvector => write!(f, "invalid SSZ Bitvector encoding"),
            SszError::ForkVariantMismatch => write!(f, "SSZ fork version / payload variant mismatch"),
            SszError::InvalidActiveFields => write!(f, "invalid ProgressiveContainer active_fields"),
            SszError::Overflow => write!(f, "arithmetic overflow in SSZ calculation"),
        }
    }
}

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
    chunk[0] = u8::from(v);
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

/// Streaming O(log N) stack-only binary Merkleizer (0 heap alloc).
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
                c[i * 8..i * 8 + 8].copy_from_slice(&val.to_le_bytes());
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

/// Streaming EIP-7916 progressive Merkleizer (0 heap alloc, stack-only).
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

#[inline(never)]
pub fn merkleize_progressive(chunks: &[Root]) -> Result<Root, SszError> {
    let mut pm = ProgressiveMerkleizer::new();
    for &c in chunks {
        pm.push(c)?;
    }
    pm.finish()
}

#[inline]
pub fn mix_in_length(root: Root, length: usize) -> Result<Root, SszError> {
    let len_u64 = u64::try_from(length).map_err(|_| SszError::Overflow)?;
    Ok(sha256_pair(&root, &u64_chunk(len_u64)))
}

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

#[inline(never)]
pub fn hash_tree_root_bytes48(bytes: &Bytes48) -> Result<Root, SszError> {
    let mut c0 = ZERO_ROOT;
    c0.copy_from_slice(&bytes[0..32]);
    let mut c1 = ZERO_ROOT;
    c1[..16].copy_from_slice(&bytes[32..48]);
    Ok(sha256_pair(&c0, &c1))
}

#[inline(never)]
pub fn hash_tree_root_bytes96(bytes: &Bytes96) -> Result<Root, SszError> {
    let mut c0 = ZERO_ROOT;
    let mut c1 = ZERO_ROOT;
    let mut c2 = ZERO_ROOT;
    c0.copy_from_slice(&bytes[0..32]);
    c1.copy_from_slice(&bytes[32..64]);
    c2.copy_from_slice(&bytes[64..96]);
    Ok(sha256_pair(&sha256_pair(&c0, &c1), &sha256_pair(&c2, &ZERO_ROOT)))
}

#[inline(never)]
pub fn hash_tree_root_bytes256(bytes: &Bytes256) -> Result<Root, SszError> {
    let mut chunks = [ZERO_ROOT; 8];
    for (i, dst) in chunks.iter_mut().enumerate() {
        dst.copy_from_slice(&bytes[i * 32..(i + 1) * 32]);
    }
    Ok(merkleize_small_fixed(&chunks))
}

#[inline(never)]
pub fn hash_tree_root_byte_list(bytes: &[u8], max_len: usize) -> Result<Root, SszError> {
    if bytes.len() > max_len {
        return Err(SszError::LimitExceeded);
    }
    let mut m = StreamingMerkleizer::new();
    m.push_bytes(bytes)?;
    let root = m.finish(Some(max_len.div_ceil(32)))?;
    mix_in_length(root, bytes.len())
}

#[inline(never)]
pub fn hash_tree_root_progressive_byte_list(bytes: &[u8]) -> Result<Root, SszError> {
    let mut pm = ProgressiveMerkleizer::new();
    pm.push_bytes(bytes)?;
    mix_in_length(pm.finish()?, bytes.len())
}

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
    mix_in_length(m.finish(Some(max_len))?, items.len())
}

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
    mix_in_length(pm.finish()?, items.len())
}
