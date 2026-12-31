//! Panic-free V5 `leanVRF` (`eth-xmss-vrf v0.7.0`) wire types for `CMD_REVEAL_VRF_V25` (`0x0016`)
//! and `CMD_EXPORT_VRF_LEVEL10_ROOTS_V25` (`0x0017`). Zero panicking assertions or indexing.

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::codec::WireError;
use crate::pq_v25::{exact, V25_MAX_EXPORT_LEVEL10_ROOTS, V5_MAX_VALIDATORS_WIRE};
use crate::pq_v25_ext::ValidatorTargetV25;
use crate::TaError;

pub const V25_VRF_ROOT_LEN: usize = 40;
pub const V25_VRF_OUTPUT_LEN: usize = 40;
pub const V25_VRF_PROOF_LEN: usize = 1320;
pub const V25_VRF_UPPER_PATH_LEN: usize = 22;

pub(crate) mod opt_vrf_upper_path {
    use alloc::vec::Vec;
    use serde::de::Error as DeError;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::{V25_VRF_ROOT_LEN, V25_VRF_UPPER_PATH_LEN};

    #[derive(Serialize)]
    #[serde(transparent)]
    struct FixedRef<'a>(#[serde(with = "crate::codec::fixed_array")] &'a [u8; V25_VRF_ROOT_LEN]);

    pub fn serialize<S: Serializer>(
        val: &Option<Vec<[u8; V25_VRF_ROOT_LEN]>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match val {
            None => s.serialize_none(),
            Some(items) => {
                let refs: Vec<FixedRef<'_>> = items.iter().map(FixedRef).collect();
                s.serialize_some(&refs)
            }
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        de: D,
    ) -> Result<Option<Vec<[u8; V25_VRF_ROOT_LEN]>>, D::Error> {
        struct BoundedPath(Vec<[u8; V25_VRF_ROOT_LEN]>);
        impl<'de> Deserialize<'de> for BoundedPath {
            fn deserialize<D2: Deserializer<'de>>(d: D2) -> Result<Self, D2::Error> {
                let nodes = crate::bounded::deserialize_vec_fixed_bytes::<
                    D2,
                    V25_VRF_ROOT_LEN,
                    V25_VRF_UPPER_PATH_LEN,
                >(d)?;
                if nodes.len() != V25_VRF_UPPER_PATH_LEN {
                    return Err(D2::Error::custom("expected exactly 22 VRF upper path nodes"));
                }
                Ok(Self(nodes))
            }
        }
        Option::<BoundedPath>::deserialize(de).map(|opt| opt.map(|p| p.0))
    }
}

pub(crate) mod opt_u32_bytes40 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::V25_VRF_ROOT_LEN;

    pub fn serialize<S: Serializer>(
        val: &Option<(u32, [u8; V25_VRF_ROOT_LEN])>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Pair<'a>(
            u32,
            #[serde(with = "crate::codec::fixed_array")] &'a [u8; V25_VRF_ROOT_LEN],
        );
        match val {
            None => s.serialize_none(),
            Some((idx, root)) => s.serialize_some(&Pair(*idx, root)),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        de: D,
    ) -> Result<Option<(u32, [u8; V25_VRF_ROOT_LEN])>, D::Error> {
        #[derive(Deserialize)]
        struct Pair(
            u32,
            #[serde(with = "crate::codec::fixed_array")] [u8; V25_VRF_ROOT_LEN],
        );
        Option::<Pair>::deserialize(de).map(|opt| opt.map(|p| (p.0, p.1)))
    }
}

pub(crate) mod vec_u32_bytes40 {
    use alloc::vec::Vec;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::V25_VRF_ROOT_LEN;
    use crate::pq_v25::V25_MAX_EXPORT_LEVEL10_ROOTS;

    pub fn serialize<S: Serializer>(
        val: &[(u32, [u8; V25_VRF_ROOT_LEN])],
        s: S,
    ) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Pair<'a>(
            u32,
            #[serde(with = "crate::codec::fixed_array")] &'a [u8; V25_VRF_ROOT_LEN],
        );
        let items: Vec<Pair<'_>> = val.iter().map(|(i, r)| Pair(*i, r)).collect();
        items.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        de: D,
    ) -> Result<Vec<(u32, [u8; V25_VRF_ROOT_LEN])>, D::Error> {
        #[derive(Deserialize)]
        struct Pair(
            u32,
            #[serde(with = "crate::codec::fixed_array")] [u8; V25_VRF_ROOT_LEN],
        );
        let items: Vec<Pair> =
            crate::bounded::deserialize_vec::<D, Pair, V25_MAX_EXPORT_LEVEL10_ROOTS>(de)?;
        Ok(items.into_iter().map(|p| (p.0, p.1)).collect())
    }
}

/// Exact 1,320-byte `leanVRF` proof (`s_slot(40) || 32 × 40-byte siblings`) with private storage.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VrfProofV25(#[serde(deserialize_with = "exact::<_, V25_VRF_PROOF_LEN>")] Vec<u8>);

impl VrfProofV25 {
    pub fn from_bytes(bytes: [u8; V25_VRF_PROOF_LEN]) -> Self {
        Self(bytes.to_vec())
    }

    pub fn try_from_slice(slice: &[u8]) -> Result<Self, WireError> {
        if slice.len() != V25_VRF_PROOF_LEN {
            return Err(WireError::CodecError);
        }
        Ok(Self(slice.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    pub fn try_to_array(&self) -> Result<[u8; V25_VRF_PROOF_LEN], WireError> {
        self.0.as_slice().try_into().map_err(|_| WireError::CodecError)
    }

    pub fn try_output(&self) -> Result<[u8; V25_VRF_OUTPUT_LEN], WireError> {
        let head = self.0.get(..V25_VRF_OUTPUT_LEN).ok_or(WireError::CodecError)?;
        head.try_into().map_err(|_| WireError::CodecError)
    }
}

/// Strictly read-only request for `CMD_REVEAL_VRF_V25` (`0x0016`, 0 RPMB writes, 0 XMSS leaf burn).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RevealVrfRequestV25 {
    pub target: ValidatorTargetV25,
    pub slot: u64,
    #[serde(with = "opt_vrf_upper_path")]
    pub upper_path: Option<Vec<[u8; V25_VRF_ROOT_LEN]>>,
}

/// Response from `CMD_REVEAL_VRF_V25` (`0x0016`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RevealVrfResponseV25 {
    pub slot_id: u8,
    pub slot: u64,
    #[serde(with = "crate::codec::fixed_array")]
    pub output: [u8; V25_VRF_OUTPUT_LEN],
    pub proof: VrfProofV25,
}

/// Strictly read-only request for `1..=16` public height-10 VRF subtree roots (`CMD_EXPORT_VRF_LEVEL10_ROOTS_V25`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExportVrfLevel10RootsRequestV25 {
    pub slot_id: u8,
    pub start_subtree: u32,
    pub count: u16,
}

impl ExportVrfLevel10RootsRequestV25 {
    pub const fn validate_shape(&self) -> Result<(), TaError> {
        if (self.slot_id as usize) >= V5_MAX_VALIDATORS_WIRE
            || self.count == 0
            || (self.count as usize) > V25_MAX_EXPORT_LEVEL10_ROOTS
        {
            return Err(TaError::PolicyViolation);
        }
        let max_subtrees = 1u64 << 22;
        if (self.start_subtree as u64).saturating_add(self.count as u64) > max_subtrees {
            return Err(TaError::PolicyViolation);
        }
        Ok(())
    }
}

/// Public height-10 VRF subtree roots returned by `CMD_EXPORT_VRF_LEVEL10_ROOTS_V25` (`0x0017`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExportVrfLevel10RootsResponseV25 {
    pub slot_id: u8,
    pub start_subtree: u32,
    #[serde(
        serialize_with = "crate::codec::vec_fixed_bytes::serialize",
        deserialize_with = "crate::bounded::deserialize_vec_fixed_bytes::<_, V25_VRF_ROOT_LEN, V25_MAX_EXPORT_LEVEL10_ROOTS>"
    )]
    pub roots: Vec<[u8; V25_VRF_ROOT_LEN]>,
}
