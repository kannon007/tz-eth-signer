//! Bounded `serde::Deserialize` visitors preventing wire-to-heap amplification OOM inside
//! the `12 MiB` S-EL0 TA heap (`MAX_WIRE_MESSAGE_SIZE = 2 MiB`).

use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;
use serde::de::{Error, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::batch_wire::SignBatchItem;
use crate::pq::{MAX_BATCH_SIZE, MAX_VALIDATOR_SLOTS};
use crate::types::{
    InterchangeValidatorData, SigningPayload, MAX_TOTAL_INTERCHANGE_ENTRIES,
    MAX_WIRE_TRANSACTIONS_PER_PAYLOAD,
};

const MAX_PREALLOC_BYTES: usize = 64 * 1024;

#[inline]
fn safe_initial_capacity<T>(hint: Option<usize>, max_len: usize) -> usize {
    let elem = core::mem::size_of::<T>().max(1);
    let cap_by_bytes = (MAX_PREALLOC_BYTES / elem).max(1);
    hint.unwrap_or(0).min(max_len).min(cap_by_bytes)
}

/// Deserializes `Vec<T>` enforcing `len <= MAX` and fallible capacity reservation.
pub fn deserialize_vec<'de, D, T, const MAX: usize>(de: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct BoundedVecVisitor<T, const MAX: usize>(PhantomData<T>);

    impl<'de, T, const MAX: usize> Visitor<'de> for BoundedVecVisitor<T, MAX>
    where
        T: Deserialize<'de>,
    {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "sequence of at most {MAX} elements")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let hint = seq.size_hint();
            if hint.is_some_and(|h| h > MAX) {
                return Err(Error::custom("wire sequence exceeds maximum bound"));
            }
            let mut out = Vec::new();
            out.try_reserve(safe_initial_capacity::<T>(hint, MAX))
                .map_err(|_| Error::custom("wire allocation limit exceeded"))?;
            while let Some(elem) = seq.next_element()? {
                if out.len() >= MAX {
                    return Err(Error::custom("wire sequence exceeds maximum bound"));
                }
                out.push(elem);
            }
            Ok(out)
        }
    }

    de.deserialize_seq(BoundedVecVisitor::<T, MAX>(PhantomData))
}

/// Deserializes `Option<Vec<T>>` enforcing inner `len <= MAX`.
pub fn deserialize_opt_vec<'de, D, T, const MAX: usize>(de: D) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct BoundedVecWrap<T, const MAX: usize>(Vec<T>);

    impl<'de, T, const MAX: usize> Deserialize<'de> for BoundedVecWrap<T, MAX>
    where
        T: Deserialize<'de>,
    {
        fn deserialize<D2: Deserializer<'de>>(d: D2) -> Result<Self, D2::Error> {
            deserialize_vec::<D2, T, MAX>(d).map(Self)
        }
    }

    Option::<BoundedVecWrap<T, MAX>>::deserialize(de).map(|opt| opt.map(|w| w.0))
}

/// Deserializes `Option<(u32, Vec<u8>)>` enforcing inner `Vec<u8>` length `<= MAX`.
pub fn deserialize_opt_u32_bytes<'de, D, const MAX: usize>(
    de: D,
) -> Result<Option<(u32, Vec<u8>)>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct Pair<const MAX: usize>(
        u32,
        #[serde(deserialize_with = "deserialize_vec::<_, _, MAX>")] Vec<u8>,
    );

    Option::<Pair<MAX>>::deserialize(de).map(|opt| opt.map(|p| (p.0, p.1)))
}

/// Deserializes `Vec<Vec<u8>>` enforcing outer `<= MAX_ITEMS` and each inner `<= MAX_ITEM_LEN`.
pub fn deserialize_vec_of_bytes<'de, D, const MAX_ITEMS: usize, const MAX_ITEM_LEN: usize>(
    de: D,
) -> Result<Vec<Vec<u8>>, D::Error>
where
    D: Deserializer<'de>,
{
    struct InnerBytes<const MAX_ITEM_LEN: usize>(Vec<u8>);

    impl<'de, const MAX_ITEM_LEN: usize> Deserialize<'de> for InnerBytes<MAX_ITEM_LEN> {
        fn deserialize<D2: Deserializer<'de>>(d: D2) -> Result<Self, D2::Error> {
            deserialize_vec::<D2, u8, MAX_ITEM_LEN>(d).map(Self)
        }
    }

    let wrapped: Vec<InnerBytes<MAX_ITEM_LEN>> = deserialize_vec::<D, _, MAX_ITEMS>(de)?;
    Ok(wrapped.into_iter().map(|w| w.0).collect())
}

/// Deserializes `Vec<[u8; N]>` (for `N > 32`) enforcing `len <= MAX`.
pub fn deserialize_vec_fixed_bytes<'de, D, const N: usize, const MAX: usize>(
    de: D,
) -> Result<Vec<[u8; N]>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(transparent)]
    struct FixedWrap<const N: usize>(#[serde(with = "crate::codec::fixed_array")] [u8; N]);

    let wrapped: Vec<FixedWrap<N>> = deserialize_vec::<D, _, MAX>(de)?;
    Ok(wrapped.into_iter().map(|w| w.0).collect())
}

/// Deserializes `SignBatchRequest.items` enforcing `items <= MAX_BATCH_SIZE` AND cumulative
/// `ExecutionPayloadGloas.transactions` count `<= MAX_WIRE_TRANSACTIONS_PER_PAYLOAD`.
pub fn deserialize_sign_batch_items<'de, D>(de: D) -> Result<Vec<SignBatchItem>, D::Error>
where
    D: Deserializer<'de>,
{
    struct BatchItemsVisitor;

    impl<'de> Visitor<'de> for BatchItemsVisitor {
        type Value = Vec<SignBatchItem>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "at most {MAX_BATCH_SIZE} SignBatchItem elements")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let hint = seq.size_hint();
            if hint.is_some_and(|h| h > MAX_BATCH_SIZE) {
                return Err(Error::custom("batch exceeds MAX_BATCH_SIZE"));
            }
            let mut out = Vec::new();
            out.try_reserve(safe_initial_capacity::<SignBatchItem>(hint, MAX_BATCH_SIZE))
                .map_err(|_| Error::custom("batch allocation limit exceeded"))?;
            let mut total_txs: usize = 0;
            while let Some(item) = seq.next_element::<SignBatchItem>()? {
                if out.len() >= MAX_BATCH_SIZE {
                    return Err(Error::custom("batch exceeds MAX_BATCH_SIZE"));
                }
                if let SignBatchItem::Bls {
                    payload: SigningPayload::ExecutionPayloadEnvelope { data, .. },
                    ..
                } = &item
                {
                    total_txs = total_txs.saturating_add(data.payload.transactions.len());
                    if total_txs > MAX_WIRE_TRANSACTIONS_PER_PAYLOAD {
                        return Err(Error::custom("batch transaction count exceeds wire limit"));
                    }
                }
                out.push(item);
            }
            Ok(out)
        }
    }

    de.deserialize_seq(BatchItemsVisitor)
}

/// Deserializes `InterchangeData.data` enforcing `validators <= MAX_VALIDATOR_SLOTS` AND
/// cumulative `(signed_blocks + signed_attestations) <= MAX_TOTAL_INTERCHANGE_ENTRIES`.
pub fn deserialize_interchange_validators<'de, D>(
    de: D,
) -> Result<Vec<InterchangeValidatorData>, D::Error>
where
    D: Deserializer<'de>,
{
    struct InterchangeVisitor;

    impl<'de> Visitor<'de> for InterchangeVisitor {
        type Value = Vec<InterchangeValidatorData>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "at most {MAX_VALIDATOR_SLOTS} InterchangeValidatorData elements")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let hint = seq.size_hint();
            if hint.is_some_and(|h| h > MAX_VALIDATOR_SLOTS) {
                return Err(Error::custom("interchange exceeds MAX_VALIDATOR_SLOTS"));
            }
            let mut out = Vec::new();
            out.try_reserve(safe_initial_capacity::<InterchangeValidatorData>(
                hint,
                MAX_VALIDATOR_SLOTS,
            ))
            .map_err(|_| Error::custom("interchange allocation limit exceeded"))?;
            let mut total_entries: usize = 0;
            while let Some(v) = seq.next_element::<InterchangeValidatorData>()? {
                if out.len() >= MAX_VALIDATOR_SLOTS {
                    return Err(Error::custom("interchange exceeds MAX_VALIDATOR_SLOTS"));
                }
                total_entries = total_entries
                    .saturating_add(v.signed_blocks.len())
                    .saturating_add(v.signed_attestations.len());
                if total_entries > MAX_TOTAL_INTERCHANGE_ENTRIES {
                    return Err(Error::custom("interchange total entries exceed wire limit"));
                }
                out.push(v);
            }
            Ok(out)
        }
    }

    de.deserialize_seq(InterchangeVisitor)
}
