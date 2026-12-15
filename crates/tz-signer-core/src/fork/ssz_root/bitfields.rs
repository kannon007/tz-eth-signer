use tz_signer_wire::Root;

use crate::fork::ssz_root::merkle::{
    mix_in_length, ProgressiveMerkleizer, SszError, StreamingMerkleizer,
};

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

#[inline(never)]
pub fn hash_tree_root_bitlist(ssz_bytes: &[u8], max_bits: usize) -> Result<Root, SszError> {
    let (bit_len, payload_byte_len, sentinel_mask) = parse_bitlist_meta(ssz_bytes, Some(max_bits))?;
    let mut m = StreamingMerkleizer::new();
    push_bitlist_chunks(ssz_bytes, payload_byte_len, sentinel_mask, |c| m.push(c))?;
    let root = m.finish(Some(max_bits.div_ceil(256)))?;
    mix_in_length(root, bit_len)
}

#[inline(never)]
pub fn hash_tree_root_progressive_bitlist(
    ssz_bytes: &[u8],
    max_bits: Option<usize>,
) -> Result<Root, SszError> {
    let (bit_len, payload_byte_len, sentinel_mask) = parse_bitlist_meta(ssz_bytes, max_bits)?;
    let mut pm = ProgressiveMerkleizer::new();
    push_bitlist_chunks(ssz_bytes, payload_byte_len, sentinel_mask, |c| pm.push(c))?;
    mix_in_length(pm.finish()?, bit_len)
}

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
    m.finish(Some(bit_len.div_ceil(256)))
}
