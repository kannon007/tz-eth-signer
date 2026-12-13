use alloc::vec::Vec;
use core::fmt;

/// Wire magic bytes (`"TZS1"`).
pub const WIRE_MAGIC: [u8; 4] = *b"TZS1";
/// Current canonical binary wire protocol version.
pub const WIRE_VERSION: u8 = 1;
/// Hard ceiling on any single wire payload accepted into Secure World (4 MiB).
pub const MAX_WIRE_MESSAGE_SIZE: usize = 4 * 1024 * 1024;
/// Cumulative in-memory heap allocation ceiling while decoding a single wire message (2 MiB).
/// Prevents OOM amplification attacks (e.g. millions of 0-byte items) inside OP-TEE S-EL0.
pub const MAX_DECODE_ALLOC_BYTES: usize = 2 * 1024 * 1024;

/// Errors returned while decoding canonical binary wire messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// Input buffer ended before the expected field could be read.
    UnexpectedEof,
    /// Input buffer contained trailing unparsed bytes after the message.
    TrailingBytes,
    /// Message header magic did not match `WIRE_MAGIC`.
    InvalidMagic,
    /// Wire protocol version is unsupported.
    UnsupportedVersion(u8),
    /// Enum discriminant / tag byte is invalid.
    InvalidTag(u8),
    /// Boolean byte was neither `0` nor `1`.
    InvalidBool(u8),
    /// A length prefix exceeded its protocol or security ceiling, or was below its minimum.
    LimitExceeded,
    /// A required field (e.g. non-empty bytes or batch items) was empty.
    EmptyRequiredField,
    /// Fork version / variant tag mismatch (e.g. Gloas-only variant with non-Gloas version).
    InvalidForkVariant,
    /// Arithmetic overflow during length or offset calculation.
    Overflow,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::UnexpectedEof => write!(f, "unexpected end of wire buffer"),
            WireError::TrailingBytes => write!(f, "trailing unparsed bytes in wire buffer"),
            WireError::InvalidMagic => write!(f, "invalid wire magic header"),
            WireError::UnsupportedVersion(v) => write!(f, "unsupported wire version: {}", v),
            WireError::InvalidTag(t) => write!(f, "invalid enum tag: {}", t),
            WireError::InvalidBool(b) => write!(f, "invalid boolean byte: {}", b),
            WireError::LimitExceeded => write!(f, "wire length/size limit exceeded"),
            WireError::EmptyRequiredField => write!(f, "required wire field is empty"),
            WireError::InvalidForkVariant => write!(f, "invalid fork/variant combination"),
            WireError::Overflow => write!(f, "integer overflow while decoding wire buffer"),
        }
    }
}

/// Trait implemented by all canonical wire-encodable types.
pub trait WireEncode {
    fn encode(&self, enc: &mut Encoder);

    fn to_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::new();
        self.encode(&mut enc);
        enc.into_vec()
    }

    fn to_framed_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_header();
        self.encode(&mut enc);
        enc.into_vec()
    }
}

/// Trait implemented by all canonical wire-decodable types.
pub trait WireDecode: Sized {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError>;

    fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() > MAX_WIRE_MESSAGE_SIZE {
            return Err(WireError::LimitExceeded);
        }
        let mut dec = Decoder::new(bytes);
        let value = Self::decode(&mut dec)?;
        dec.finish()?;
        Ok(value)
    }

    fn from_framed_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() > MAX_WIRE_MESSAGE_SIZE {
            return Err(WireError::LimitExceeded);
        }
        let mut dec = Decoder::new(bytes);
        dec.read_header()?;
        let value = Self::decode(&mut dec)?;
        dec.finish()?;
        Ok(value)
    }
}

/// Canonical little-endian binary encoder.
#[derive(Debug, Default)]
pub struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn with_header() -> Self {
        let mut enc = Self::with_capacity(64);
        enc.write_fixed(&WIRE_MAGIC);
        enc.write_u8(WIRE_VERSION);
        enc
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(if v { 1 } else { 0 });
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_fixed<const N: usize>(&mut self, bytes: &[u8; N]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Writes a length-prefixed byte slice (`u32` LE length followed by raw bytes).
    /// Saturates to `u32::MAX` only in impossible >4GiB cases; wire messages are bounded by `MAX_WIRE_MESSAGE_SIZE`.
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        self.write_u32(len);
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_option<T: WireEncode>(&mut self, opt: &Option<T>) {
        match opt {
            None => self.write_u8(0),
            Some(v) => {
                self.write_u8(1);
                v.encode(self);
            }
        }
    }

    pub fn write_vec<T: WireEncode>(&mut self, items: &[T]) {
        let len = u32::try_from(items.len()).unwrap_or(u32::MAX);
        self.write_u32(len);
        for item in items {
            item.encode(self);
        }
    }
}

/// Bounds-checked, panic-free canonical little-endian binary decoder with cumulative heap budget.
pub struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
    alloc_used: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            alloc_used: 0,
        }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Charges `bytes` against the per-message heap allocation ceiling BEFORE allocating.
    pub fn reserve_alloc(&mut self, bytes: usize) -> Result<(), WireError> {
        let next = self
            .alloc_used
            .checked_add(bytes)
            .ok_or(WireError::Overflow)?;
        if next > MAX_DECODE_ALLOC_BYTES {
            return Err(WireError::LimitExceeded);
        }
        self.alloc_used = next;
        Ok(())
    }

    pub fn read_header(&mut self) -> Result<(), WireError> {
        let magic = self.read_fixed::<4>()?;
        if magic != WIRE_MAGIC {
            return Err(WireError::InvalidMagic);
        }
        let ver = self.read_u8()?;
        if ver != WIRE_VERSION {
            return Err(WireError::UnsupportedVersion(ver));
        }
        Ok(())
    }

    pub fn finish(&self) -> Result<(), WireError> {
        if self.pos != self.buf.len() {
            return Err(WireError::TrailingBytes);
        }
        Ok(())
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(n).ok_or(WireError::Overflow)?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(WireError::UnexpectedEof)?;
        self.pos = end;
        Ok(slice)
    }

    pub fn read_u8(&mut self) -> Result<u8, WireError> {
        let s = self.take(1)?;
        Ok(s[0])
    }

    pub fn read_bool(&mut self) -> Result<bool, WireError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(WireError::InvalidBool(b)),
        }
    }

    pub fn read_u32(&mut self) -> Result<u32, WireError> {
        let s = self.take(4)?;
        let mut arr = [0u8; 4];
        arr.copy_from_slice(s);
        Ok(u32::from_le_bytes(arr))
    }

    pub fn read_u64(&mut self) -> Result<u64, WireError> {
        let s = self.take(8)?;
        let mut arr = [0u8; 8];
        arr.copy_from_slice(s);
        Ok(u64::from_le_bytes(arr))
    }

    pub fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let s = self.take(N)?;
        let mut arr = [0u8; N];
        arr.copy_from_slice(s);
        Ok(arr)
    }

    /// Borrows a fixed-size `[u8; N]` directly from the underlying input buffer without
    /// copying onto the stack (`CR1-05`: avoids unzeroized stack copies of secret keys).
    pub fn read_fixed_ref<const N: usize>(&mut self) -> Result<&'a [u8; N], WireError> {
        let s = self.take(N)?;
        s.try_into().map_err(|_| WireError::UnexpectedEof)
    }

    /// Reads a length-prefixed byte vector with explicit `[min_len, max_len]` bounds.
    /// Verifies remaining bytes AND cumulative heap budget BEFORE allocating.
    pub fn read_bytes(&mut self, min_len: usize, max_len: usize) -> Result<Vec<u8>, WireError> {
        let len_u32 = self.read_u32()?;
        let len = usize::try_from(len_u32).map_err(|_| WireError::Overflow)?;
        if len < min_len {
            return Err(if min_len >= 1 && len == 0 {
                WireError::EmptyRequiredField
            } else {
                WireError::LimitExceeded
            });
        }
        if len > max_len {
            return Err(WireError::LimitExceeded);
        }
        let s = self.take(len)?;
        self.reserve_alloc(len)?;
        let mut out = Vec::with_capacity(len);
        out.extend_from_slice(s);
        Ok(out)
    }

    pub fn read_option<T: WireDecode>(&mut self) -> Result<Option<T>, WireError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(T::decode(self)?)),
            tag => Err(WireError::InvalidTag(tag)),
        }
    }

    /// Reads a length-prefixed vector of items with explicit `[min_items, max_items]` bounds,
    /// minimum encoded byte size per item, AND cumulative in-memory heap budget BEFORE allocating.
    pub fn read_vec<T, F>(
        &mut self,
        min_items: usize,
        max_items: usize,
        min_item_bytes: usize,
        mut decode_item: F,
    ) -> Result<Vec<T>, WireError>
    where
        F: FnMut(&mut Decoder<'a>) -> Result<T, WireError>,
    {
        let count_u32 = self.read_u32()?;
        let count = usize::try_from(count_u32).map_err(|_| WireError::Overflow)?;
        if count < min_items {
            return Err(if min_items >= 1 && count == 0 {
                WireError::EmptyRequiredField
            } else {
                WireError::LimitExceeded
            });
        }
        if count > max_items {
            return Err(WireError::LimitExceeded);
        }
        let min_total_bytes = count
            .checked_mul(min_item_bytes)
            .ok_or(WireError::Overflow)?;
        if self.remaining() < min_total_bytes {
            return Err(WireError::UnexpectedEof);
        }
        let alloc_bytes = count
            .checked_mul(core::mem::size_of::<T>())
            .ok_or(WireError::Overflow)?;
        self.reserve_alloc(alloc_bytes)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(decode_item(self)?);
        }
        Ok(out)
    }
}

impl<const N: usize> WireEncode for [u8; N] {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(self);
    }
}

impl<const N: usize> WireDecode for [u8; N] {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        dec.read_fixed::<N>()
    }
}

impl WireEncode for u64 {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u64(*self);
    }
}

impl WireDecode for u64 {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        dec.read_u64()
    }
}
