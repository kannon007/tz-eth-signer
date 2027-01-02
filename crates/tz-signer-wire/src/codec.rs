use alloc::vec::Vec;
use core::cell::Cell;
use core::fmt;
use serde::de::{DeserializeOwned, MapAccess, SeqAccess, Visitor};
use serde::{Deserializer, Serialize};

/// Canonical V4 wire frame magic (`b"TZV4"`).
pub const WIRE_MAGIC: [u8; 4] = *b"TZV4";
/// Canonical V4 wire protocol version.
pub const WIRE_VERSION: u8 = 4;
/// Hard 2 MiB upper bound on any SMC wire message frame.
pub const MAX_WIRE_MESSAGE_SIZE: usize = 2 * 1024 * 1024;
/// Fixed header length (`magic(4) || version(1)`).
pub const FRAME_HEADER_LEN: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    TooShort,
    TooLarge,
    BadMagic,
    UnsupportedVersion(u8),
    TrailingBytes,
    CodecError,
    LimitExceeded,
    InvalidTag(u8),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::TooShort => write!(f, "wire frame truncated"),
            WireError::TooLarge => write!(f, "wire frame exceeds 2 MiB limit"),
            WireError::BadMagic => write!(f, "invalid TZV4 frame magic"),
            WireError::UnsupportedVersion(v) => write!(f, "unsupported wire version {v}"),
            WireError::TrailingBytes => write!(f, "trailing bytes after canonical postcard frame"),
            WireError::CodecError => write!(f, "postcard serialization/deserialization error"),
            WireError::LimitExceeded => write!(f, "wire collection limit exceeded"),
            WireError::InvalidTag(t) => write!(f, "invalid wire tag {t}"),
        }
    }
}

/// Encodes any `Serialize` value into a canonical `TZV4 || ver(4) || postcard` frame,
/// rejecting payloads exceeding `MAX_WIRE_MESSAGE_SIZE`.
pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, WireError> {
    let body = postcard::to_allocvec(value).map_err(|_| WireError::CodecError)?;
    let total = FRAME_HEADER_LEN
        .checked_add(body.len())
        .ok_or(WireError::TooLarge)?;
    if total > MAX_WIRE_MESSAGE_SIZE {
        return Err(WireError::TooLarge);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&WIRE_MAGIC);
    out.push(WIRE_VERSION);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Slice flavor tracking exact remaining unread input bytes without `unsafe`.
struct CountingSlice<'de> {
    buf: &'de [u8],
    remaining: &'de Cell<usize>,
}

impl<'de> postcard::de_flavors::Flavor<'de> for CountingSlice<'de> {
    type Remainder = &'de [u8];
    type Source = &'de [u8];

    fn pop(&mut self) -> postcard::Result<u8> {
        let (&first, rest) = self
            .buf
            .split_first()
            .ok_or(postcard::Error::DeserializeUnexpectedEnd)?;
        self.buf = rest;
        self.remaining.set(rest.len());
        Ok(first)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.buf.len())
    }

    fn try_take_n(&mut self, ct: usize) -> postcard::Result<&'de [u8]> {
        if ct > self.buf.len() {
            return Err(postcard::Error::DeserializeUnexpectedEnd);
        }
        let (head, rest) = self.buf.split_at(ct);
        self.buf = rest;
        self.remaining.set(rest.len());
        Ok(head)
    }

    fn finalize(self) -> postcard::Result<Self::Remainder> {
        Ok(self.buf)
    }
}

struct RemainingCheckedVisitor<'a, V> {
    inner: V,
    remaining: &'a Cell<usize>,
}

impl<'de, 'a, V: Visitor<'de>> Visitor<'de> for RemainingCheckedVisitor<'a, V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.expecting(f)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        if let Some(len) = seq.size_hint() {
            if len > MAX_WIRE_MESSAGE_SIZE || len > self.remaining.get() {
                return Err(serde::de::Error::custom(
                    "wire sequence length exceeds remaining frame bytes",
                ));
            }
        }
        self.inner.visit_seq(seq)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        if let Some(len) = map.size_hint() {
            if len > MAX_WIRE_MESSAGE_SIZE || len > self.remaining.get() {
                return Err(serde::de::Error::custom(
                    "wire map length exceeds remaining frame bytes",
                ));
            }
        }
        self.inner.visit_map(map)
    }
}

struct BoundedPostcardDe<'de, 'b> {
    inner: &'b mut postcard::Deserializer<'de, CountingSlice<'de>>,
    remaining: &'de Cell<usize>,
}

macro_rules! delegate_de {
    ($($method:ident),* $(,)?) => {
        $(
            fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
                self.inner.$method(visitor)
            }
        )*
    };
}

impl<'de, 'b> Deserializer<'de> for BoundedPostcardDe<'de, 'b> {
    type Error = postcard::Error;

    delegate_de!(
        deserialize_any,
        deserialize_bool,
        deserialize_i8,
        deserialize_i16,
        deserialize_i32,
        deserialize_i64,
        deserialize_i128,
        deserialize_u8,
        deserialize_u16,
        deserialize_u32,
        deserialize_u64,
        deserialize_u128,
        deserialize_f32,
        deserialize_f64,
        deserialize_char,
        deserialize_str,
        deserialize_string,
        deserialize_bytes,
        deserialize_byte_buf,
        deserialize_option,
        deserialize_unit,
        deserialize_identifier,
        deserialize_ignored_any,
    );

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_unit_struct(name, visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_newtype_struct(name, visitor)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_seq(RemainingCheckedVisitor {
            inner: visitor,
            remaining: self.remaining,
        })
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_tuple(len, visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_tuple_struct(name, len, visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_map(RemainingCheckedVisitor {
            inner: visitor,
            remaining: self.remaining,
        })
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_struct(name, fields, visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_enum(name, variants, visitor)
    }

    fn is_human_readable(&self) -> bool {
        false
    }
}

/// Decodes a canonical `TZV4 || ver(4) || postcard` frame with strict <= 2 MiB cap,
/// remaining-byte sequence length guards, and zero trailing bytes.
pub fn decode_frame<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, WireError> {
    if bytes.len() > MAX_WIRE_MESSAGE_SIZE {
        return Err(WireError::TooLarge);
    }
    if bytes.len() < FRAME_HEADER_LEN {
        return Err(WireError::TooShort);
    }
    if bytes[..4] != WIRE_MAGIC {
        return Err(WireError::BadMagic);
    }
    if bytes[4] != WIRE_VERSION {
        return Err(WireError::UnsupportedVersion(bytes[4]));
    }
    let payload = &bytes[FRAME_HEADER_LEN..];
    let remaining = Cell::new(payload.len());
    let flavor = CountingSlice { buf: payload, remaining: &remaining };
    let mut de = postcard::Deserializer::from_flavor(flavor);
    let val = T::deserialize(BoundedPostcardDe { inner: &mut de, remaining: &remaining })
        .map_err(|_| WireError::CodecError)?;
    let rest = de.finalize().map_err(|_| WireError::CodecError)?;
    if !rest.is_empty() {
        return Err(WireError::TrailingBytes);
    }
    Ok(val)
}

/// Serde adapter for fixed-size arrays `[T; N]` larger than 32 elements (`no_std`, zero length tag).
pub mod fixed_array {
    use core::fmt;
    use core::marker::PhantomData;
    use serde::de::{Error, SeqAccess, Visitor};
    use serde::ser::SerializeTuple;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S, T, const N: usize>(arr: &[T; N], ser: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        T: Serialize,
    {
        let mut tup = ser.serialize_tuple(N)?;
        for elem in arr {
            tup.serialize_element(elem)?;
        }
        tup.end()
    }

    pub fn deserialize<'de, D, T, const N: usize>(de: D) -> Result<[T; N], D::Error>
    where
        D: Deserializer<'de>,
        T: Deserialize<'de> + Copy + Default,
    {
        struct ArrayVisitor<T, const N: usize>(PhantomData<T>);

        impl<'de, T, const N: usize> Visitor<'de> for ArrayVisitor<T, N>
        where
            T: Deserialize<'de> + Copy + Default,
        {
            type Value = [T; N];

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "fixed array of length {N}")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = [T::default(); N];
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| Error::invalid_length(i, &self))?;
                }
                Ok(out)
            }
        }

        de.deserialize_tuple(N, ArrayVisitor::<T, N>(PhantomData))
    }
}

/// Serde adapter for `Option<[u8; N]>` where `N > 32`.
pub mod opt_fixed_bytes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    #[serde(transparent)]
    struct Wrapper<const N: usize>(#[serde(with = "super::fixed_array")] [u8; N]);

    pub fn serialize<S, const N: usize>(val: &Option<[u8; N]>, ser: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        val.map(Wrapper).serialize(ser)
    }

    pub fn deserialize<'de, D, const N: usize>(de: D) -> Result<Option<[u8; N]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<Wrapper<N>>::deserialize(de).map(|opt| opt.map(|w| w.0))
    }
}

/// Bounded serde adapter for `Vec<[u8; N]>` where `N > 32`.
///
/// Enforces a hard upper bound (`MAX_WIRE_MESSAGE_SIZE / N`, or `0` for `N == 0`) BEFORE any
/// heap allocation and grows incrementally via `try_reserve(1)` only after each element decodes.
pub mod vec_fixed_bytes {
    use alloc::vec::Vec;
    use core::fmt;
    use serde::de::{Error, SeqAccess, Visitor};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::MAX_WIRE_MESSAGE_SIZE;

    #[derive(Serialize, Deserialize)]
    #[serde(transparent)]
    struct Wrapper<const N: usize>(#[serde(with = "super::fixed_array")] [u8; N]);

    #[inline]
    pub const fn max_elements_for_fixed_len(n: usize) -> usize {
        match MAX_WIRE_MESSAGE_SIZE.checked_div(n) {
            Some(v) => v,
            None => 0,
        }
    }

    pub fn serialize<S, const N: usize>(val: &[[u8; N]], ser: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use serde::ser::SerializeSeq;
        let mut seq = ser.serialize_seq(Some(val.len()))?;
        for item in val {
            seq.serialize_element(&Wrapper(*item))?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D, const N: usize>(de: D) -> Result<Vec<[u8; N]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BoundedFixedVecVisitor<const N: usize>;

        impl<'de, const N: usize> Visitor<'de> for BoundedFixedVecVisitor<N> {
            type Value = Vec<[u8; N]>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    "sequence of at most {} fixed {N}-byte arrays",
                    max_elements_for_fixed_len(N)
                )
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let max_elems = max_elements_for_fixed_len(N);
                if let Some(hint) = seq.size_hint() {
                    if hint > max_elems {
                        return Err(Error::custom("wire fixed-byte sequence exceeds maximum bound"));
                    }
                }
                let mut out = Vec::new();
                while let Some(elem) = seq.next_element::<Wrapper<N>>()? {
                    if out.len() >= max_elems {
                        return Err(Error::custom("wire fixed-byte sequence exceeds maximum bound"));
                    }
                    out.try_reserve(1)
                        .map_err(|_| Error::custom("wire allocation limit exceeded"))?;
                    out.push(elem.0);
                }
                Ok(out)
            }
        }

        de.deserialize_seq(BoundedFixedVecVisitor::<N>)
    }
}
