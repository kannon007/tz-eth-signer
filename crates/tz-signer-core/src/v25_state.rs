//! Crash-resumable `2^32`-leaf `leanXMSS` + `leanVRF` streaming ceremony frontier.
//!
//! Uses constant-size `O(log N)` Merkle frontiers (`12 × 20 B` subchunk + `12 × 20 B` chunk for
//! XMSS, plus optional `22 × 40 B` level-10 VRF frontier for Validator slots).

use alloc::vec::Vec;
use core::fmt;
use serde::{Deserialize, Serialize};
use tz_signer_wire::pq_v25::{Erc8517Role, LeanXmssV25PublicKey, V5Mode, V5_MAX_VALIDATORS_WIRE};
use tz_signer_wire::{TaError, ValidatorSlotId};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::lean_vrf::{
    vrf_level10_root, vrf_push_level10_frontier, VRF_UPPER_PATH_LEN, VRF_VALUE_LEN,
};
use crate::v5_types::opt_bytes40;

pub const V25_CEREMONY_VERSION: u8 = 7;
pub const V25_PRODUCTION_CHUNK_LEAVES: u32 = 1 << 20;
pub const V25_PRODUCTION_CHUNKS: u32 = 4096;
pub const V25_SUBCHUNKS_PER_CHUNK: u16 = 4096;
pub const V25_DPA_MAX_STRIKES: u8 = 3;
pub const V25_PCACHE_MAX_LEN: usize = 2048;

mod vrf_frontier_serde {
    use alloc::vec::Vec;
    use serde::{Deserializer, Serialize, Serializer};

    use super::{VRF_UPPER_PATH_LEN, VRF_VALUE_LEN};

    #[derive(Serialize)]
    #[serde(transparent)]
    struct ItemRef<'a>(#[serde(with = "tz_signer_wire::codec::fixed_array")] &'a [u8; VRF_VALUE_LEN]);

    pub fn serialize<S: Serializer>(
        val: &[[u8; VRF_VALUE_LEN]; VRF_UPPER_PATH_LEN],
        s: S,
    ) -> Result<S::Ok, S::Error> {
        let refs: Vec<ItemRef<'_>> = val.iter().map(ItemRef).collect();
        refs.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        de: D,
    ) -> Result<[[u8; VRF_VALUE_LEN]; VRF_UPPER_PATH_LEN], D::Error> {
        let vec = tz_signer_wire::bounded::deserialize_vec_fixed_bytes::<
            D,
            VRF_VALUE_LEN,
            VRF_UPPER_PATH_LEN,
        >(de)?;
        vec.try_into()
            .map_err(|_| serde::de::Error::custom("expected 22 VRF frontier nodes"))
    }
}

/// Synchronized `b = 32` `leanVRF` streaming ceremony state (Validator role only).
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VrfCeremonyState {
    pub vrf_seed: [u8; 32],
    #[zeroize(skip)]
    pub next_batch: u32,
    #[zeroize(skip)]
    #[serde(with = "vrf_frontier_serde")]
    pub frontier: [[u8; VRF_VALUE_LEN]; VRF_UPPER_PATH_LEN],
    #[zeroize(skip)]
    #[serde(with = "opt_bytes40")]
    pub final_root: Option<[u8; VRF_VALUE_LEN]>,
}

impl VrfCeremonyState {
    pub fn new(vrf_seed: [u8; 32]) -> Self {
        Self {
            vrf_seed,
            next_batch: 0,
            frontier: [[0u8; VRF_VALUE_LEN]; VRF_UPPER_PATH_LEN],
            final_root: None,
        }
    }

    pub fn step_batch(&mut self, batch_idx: u32) -> Result<(u32, [u8; VRF_VALUE_LEN]), TaError> {
        if batch_idx != self.next_batch || self.final_root.is_some() {
            return Err(TaError::CursorMismatch);
        }
        let l10 = vrf_level10_root(&self.vrf_seed, batch_idx);
        if let Some(root) = vrf_push_level10_frontier(&mut self.frontier, batch_idx, l10) {
            self.final_root = Some(root);
        }
        self.next_batch = self.next_batch.saturating_add(1);
        Ok((batch_idx, l10))
    }
}

/// Result of advancing a single `b = 32` ceremony subchunk.
pub struct SubchunkStepResult {
    pub chunk_or_final_root: Option<[u8; 20]>,
    pub xmss_level10: Option<(u32, [u8; 20])>,
    pub vrf_level10: Option<(u32, [u8; VRF_VALUE_LEN])>,
}

/// Constant-size `O(log N)` streaming Merkle frontier for `b = 32` (`2^32`-leaf) ceremonies.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct V25ProductionCeremony {
    pub version: u8,
    pub gen: u64,
    #[zeroize(skip)]
    pub slot_id: ValidatorSlotId,
    #[zeroize(skip)]
    pub mode: V5Mode,
    #[zeroize(skip)]
    pub role: Erc8517Role,
    #[zeroize(skip)]
    pub erc8517_account: Option<u32>,
    pub seed: [u8; 32],
    pub next_chunk: u32,
    pub next_subchunk: u16,
    pub subchunk_frontier: [[u8; 20]; 12],
    pub chunk_frontier: [[u8; 20]; 12],
    pub final_root: Option<[u8; 20]>,
    pub vrf: Option<VrfCeremonyState>,
    pub promoted: bool,
    #[zeroize(skip)]
    pub handover_locked: bool,
    #[zeroize(skip)]
    pub expected_source_device_pk: Option<[u8; 32]>,
    pub imported_bls_sk: Option<[u8; 32]>,
}

impl fmt::Debug for V25ProductionCeremony {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("V25ProductionCeremony")
            .field("version", &self.version)
            .field("gen", &self.gen)
            .field("slot_id", &self.slot_id)
            .field("mode", &self.mode)
            .field("role", &self.role)
            .field("erc8517_account", &self.erc8517_account)
            .field("seed", &"[REDACTED]")
            .field("next_chunk", &self.next_chunk)
            .field("next_subchunk", &self.next_subchunk)
            .field("final_root", &self.final_root)
            .field("has_vrf", &self.vrf.is_some())
            .field("vrf_final_root", &self.vrf.as_ref().and_then(|v| v.final_root))
            .field("promoted", &self.promoted)
            .field("handover_locked", &self.handover_locked)
            .field("expected_source_device_pk", &self.expected_source_device_pk)
            .field("has_imported_bls_sk", &self.imported_bls_sk.is_some())
            .finish()
    }
}

impl V25ProductionCeremony {
    pub fn new(
        slot_id: u8,
        mode: V5Mode,
        role: Erc8517Role,
        erc8517_account: Option<u32>,
        seed: [u8; 32],
        vrf_seed: Option<[u8; 32]>,
    ) -> Self {
        Self {
            version: V25_CEREMONY_VERSION,
            gen: 1,
            slot_id: ValidatorSlotId(u16::from(slot_id)),
            mode,
            role,
            erc8517_account,
            seed,
            next_chunk: 0,
            next_subchunk: 0,
            subchunk_frontier: [[0u8; 20]; 12],
            chunk_frontier: [[0u8; 20]; 12],
            final_root: None,
            vrf: vrf_seed.map(VrfCeremonyState::new),
            promoted: false,
            handover_locked: false,
            expected_source_device_pk: None,
            imported_bls_sk: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_imported(
        slot_id: u8,
        mode: V5Mode,
        role: Erc8517Role,
        erc8517_account: Option<u32>,
        seed: [u8; 32],
        vrf_seed: Option<[u8; 32]>,
        expected_source_device_pk: Option<[u8; 32]>,
        imported_bls_sk: Option<[u8; 32]>,
    ) -> Self {
        let mut s = Self::new(slot_id, mode, role, erc8517_account, seed, vrf_seed);
        s.handover_locked = true;
        s.expected_source_device_pk = expected_source_device_pk;
        s.imported_bls_sk = imported_bls_sk;
        s
    }

    pub fn slot_u8(&self) -> u8 {
        self.slot_id.0 as u8
    }

    pub fn public_param(&self) -> [u8; 20] {
        lean_xmss_v25::production_public_param(&self.seed)
    }

    pub fn apply_subchunk(&mut self, chunk: u32, subchunk: u16) -> Result<SubchunkStepResult, TaError> {
        if self.final_root.is_some()
            || self.promoted
            || chunk != self.next_chunk
            || chunk >= V25_PRODUCTION_CHUNKS
            || subchunk != self.next_subchunk
            || subchunk >= V25_SUBCHUNKS_PER_CHUNK
        {
            return Err(TaError::CursorMismatch);
        }
        let micro_root = lean_xmss_v25::production_micro_root(&self.seed, chunk, subchunk)
            .ok_or(TaError::CryptoError)?;
        let pp = lean_xmss_v25::production_public_param(&self.seed);
        let global_base_index = chunk << 12;
        let (maybe_chunk, captured_l10) = lean_xmss_v25::push_frontier_node_capture_level(
            &pp,
            &mut self.subchunk_frontier,
            8,
            global_base_index,
            subchunk,
            micro_root,
            2,
        );
        let batch_idx = (chunk << 10) | (u32::from(subchunk) >> 2);
        let xmss_level10 = captured_l10.map(|r| (batch_idx, r));
        let vrf_level10 = if (subchunk & 3) == 3 {
            match self.vrf.as_mut() {
                Some(vrf) => Some(vrf.step_batch(batch_idx)?),
                None => None,
            }
        } else {
            None
        };

        if let Some(chunk_root) = maybe_chunk {
            self.subchunk_frontier = [[0u8; 20]; 12];
            self.next_subchunk = 0;
            let maybe_final = lean_xmss_v25::push_frontier_node(
                &pp,
                &mut self.chunk_frontier,
                20,
                0,
                chunk as u16,
                chunk_root,
            );
            self.next_chunk += 1;
            let root_out = if let Some(final_root) = maybe_final {
                self.final_root = Some(final_root);
                Some(final_root)
            } else {
                Some(chunk_root)
            };
            Ok(SubchunkStepResult { chunk_or_final_root: root_out, xmss_level10, vrf_level10 })
        } else {
            self.next_subchunk += 1;
            Ok(SubchunkStepResult { chunk_or_final_root: None, xmss_level10, vrf_level10 })
        }
    }

    pub fn apply_chunk(&mut self, chunk: u32) -> Result<Option<[u8; 20]>, TaError> {
        if self.final_root.is_some()
            || self.promoted
            || self.next_subchunk != 0
            || chunk != self.next_chunk
            || chunk >= V25_PRODUCTION_CHUNKS
        {
            return Err(TaError::CursorMismatch);
        }
        let chunk_root =
            lean_xmss_v25::production_chunk_root(&self.seed, chunk).ok_or(TaError::CryptoError)?;
        if let Some(vrf) = self.vrf.as_mut() {
            let base = chunk << 10;
            for offset in 0..1024u32 {
                let _ = vrf.step_batch(base + offset)?;
            }
        }
        let pp = lean_xmss_v25::production_public_param(&self.seed);
        let maybe_final = lean_xmss_v25::push_frontier_node(
            &pp,
            &mut self.chunk_frontier,
            20,
            0,
            chunk as u16,
            chunk_root,
        );
        self.next_chunk += 1;
        if let Some(final_root) = maybe_final {
            self.final_root = Some(final_root);
            return Ok(Some(final_root));
        }
        Ok(Some(chunk_root))
    }

    pub fn public_key(&self) -> Option<LeanXmssV25PublicKey> {
        if self.promoted {
            return None;
        }
        let root = self.final_root?;
        let pp = lean_xmss_v25::production_public_param(&self.seed);
        let mut bytes = [0u8; 40];
        bytes[..20].copy_from_slice(&pp);
        bytes[20..].copy_from_slice(&root);
        Some(LeanXmssV25PublicKey::from_bytes(bytes))
    }

    pub fn wipe_secrets_after_promotion(&mut self) {
        self.seed.zeroize();
        if let Some(ref mut v) = self.vrf {
            v.vrf_seed.zeroize();
        }
        self.imported_bls_sk.zeroize();
        self.imported_bls_sk = None;
        self.promoted = true;
    }

    pub fn encode(&self) -> Result<Vec<u8>, TaError> {
        postcard::to_allocvec(self).map_err(|_| TaError::StorageError)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, TaError> {
        let (s, rest) =
            postcard::take_from_bytes::<Self>(bytes).map_err(|_| TaError::StorageError)?;
        if !rest.is_empty()
            || s.version != V25_CEREMONY_VERSION
            || s.gen == 0
            || usize::from(s.slot_id.0) >= V5_MAX_VALIDATORS_WIRE
            || s.next_chunk > V25_PRODUCTION_CHUNKS
            || s.next_subchunk >= V25_SUBCHUNKS_PER_CHUNK
            || (s.next_chunk == V25_PRODUCTION_CHUNKS && s.next_subchunk != 0)
            || (s.final_root.is_some() != (s.next_chunk == V25_PRODUCTION_CHUNKS))
            || (s.promoted && s.final_root.is_none())
            || (!s.handover_locked && (s.expected_source_device_pk.is_some() || s.imported_bls_sk.is_some()))
            || (s.role == Erc8517Role::Validator && s.vrf.is_none())
            || (s.role == Erc8517Role::Builder && s.vrf.is_some())
        {
            return Err(TaError::StorageError);
        }
        if let Some(ref vrf) = s.vrf {
            let expected_batches = (s.next_chunk << 10) + u32::from(s.next_subchunk >> 2);
            if vrf.next_batch != expected_batches || (vrf.final_root.is_some() != s.final_root.is_some()) {
                return Err(TaError::StorageError);
            }
        }
        if let Some(pk) = s.expected_source_device_pk {
            crate::crypto::admin_auth::validate_ed25519_pk(&pk)
                .map_err(|_| TaError::StorageError)?;
        }
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ceremony_v7_roundtrip_and_vrf_invariants() {
        let c = V25ProductionCeremony::new(
            2,
            V5Mode::Orbit,
            Erc8517Role::Validator,
            Some(7),
            [3; 32],
            Some([5; 32]),
        );
        let enc = c.encode().unwrap();
        assert!(enc.len() <= 1600, "ceremony len {} > 1600", enc.len());
        assert_eq!(V25ProductionCeremony::decode(&enc).unwrap(), c);

        let bld = V25ProductionCeremony::new(
            3,
            V5Mode::Orbit,
            Erc8517Role::Builder,
            Some(1),
            [4; 32],
            None,
        );
        let benc = bld.encode().unwrap();
        assert_eq!(V25ProductionCeremony::decode(&benc).unwrap(), bld);
    }
}
