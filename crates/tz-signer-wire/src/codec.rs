use alloc::vec::Vec;
use core::fmt;
use serde::de::DeserializeOwned;
use serde::Serialize;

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

/// Decodes a canonical `TZV4 || ver(4) || postcard` frame with strict <= 2 MiB cap
/// and zero trailing bytes.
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
    let (val, rest) =
        postcard::take_from_bytes::<T>(&bytes[FRAME_HEADER_LEN..]).map_err(|_| WireError::CodecError)?;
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

/// Serde adapter for `Vec<[u8; N]>` where `N > 32`.
pub mod vec_fixed_bytes {
    use alloc::vec::Vec;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    #[serde(transparent)]
    struct Wrapper<const N: usize>(#[serde(with = "super::fixed_array")] [u8; N]);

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
        Vec::<Wrapper<N>>::deserialize(de).map(|v| v.into_iter().map(|w| w.0).collect())
    }
}
