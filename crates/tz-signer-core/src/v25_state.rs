//! Crash-resumable `2^32`-leaf `leanXMSS` streaming ceremony frontier (`<= 580 B` serialized).
//!
//! Uses constant-size `O(log N)` Merkle frontiers (`12 × 20 B` subchunk + `12 × 20 B` chunk)
//! so each batched ceremony commit fits in `<= 3` RPMB 256-byte data frames.

use alloc::vec::Vec;
use core::fmt;
use serde::{Deserialize, Serialize};
use tz_signer_wire::pq_v25::{Erc8517Role, LeanXmssV25PublicKey, V5Mode, V5_MAX_VALIDATORS_WIRE};
use tz_signer_wire::{TaError, ValidatorSlotId};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const V25_CEREMONY_VERSION: u8 = 6;
pub const V25_PRODUCTION_CHUNK_LEAVES: u32 = 1 << 20;
pub const V25_PRODUCTION_CHUNKS: u32 = 4096;
pub const V25_SUBCHUNKS_PER_CHUNK: u16 = 4096;
pub const V25_DPA_MAX_STRIKES: u8 = 3;
pub const V25_PCACHE_MAX_LEN: usize = 2048;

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
            promoted: false,
            handover_locked: false,
            expected_source_device_pk: None,
            imported_bls_sk: None,
        }
    }

    pub fn new_imported(
        slot_id: u8,
        mode: V5Mode,
        role: Erc8517Role,
        erc8517_account: Option<u32>,
        seed: [u8; 32],
        expected_source_device_pk: Option<[u8; 32]>,
        imported_bls_sk: Option<[u8; 32]>,
    ) -> Self {
        Self {
            handover_locked: true,
            expected_source_device_pk,
            imported_bls_sk,
            ..Self::new(slot_id, mode, role, erc8517_account, seed)
        }
    }

    pub fn slot_u8(&self) -> u8 {
        self.slot_id.0 as u8
    }

    pub fn public_param(&self) -> [u8; 20] {
        lean_xmss_v25::production_public_param(&self.seed)
    }

    pub fn apply_subchunk(
        &mut self,
        chunk: u32,
        subchunk: u16,
    ) -> Result<(Option<[u8; 20]>, Option<(u32, [u8; 20])>), TaError> {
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
        let level10 = captured_l10.map(|r| ((chunk << 10) | (u32::from(subchunk) >> 2), r));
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
            if let Some(final_root) = maybe_final {
                self.final_root = Some(final_root);
                return Ok((Some(final_root), level10));
            }
            Ok((Some(chunk_root), level10))
        } else {
            self.next_subchunk += 1;
            Ok((None, level10))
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
        {
            return Err(TaError::StorageError);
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
    fn ceremony_encode_stays_under_640_bytes_and_validates_invariants() {
        let c = V25ProductionCeremony::new(2, V5Mode::Orbit, Erc8517Role::Validator, Some(7), [3; 32]);
        let enc = c.encode().unwrap();
        assert!(enc.len() <= 640, "ceremony len {} > 640", enc.len());
        assert_eq!(V25ProductionCeremony::decode(&enc).unwrap(), c);

        let mut trailing = enc;
        trailing.push(0);
        assert_eq!(V25ProductionCeremony::decode(&trailing), Err(TaError::StorageError));

        let dev_pk = ed25519_dalek::SigningKey::from_bytes(&[9; 32])
            .verifying_key()
            .to_bytes();
        let mut imp = V25ProductionCeremony::new_imported(
            2,
            V5Mode::Orbit,
            Erc8517Role::Validator,
            Some(7),
            [3; 32],
            Some(dev_pk),
            Some([4; 32]),
        );
        imp.next_chunk = 4096;
        imp.final_root = Some([0xAA; 20]);
        imp.next_subchunk = 0;
        let final_enc = imp.encode().unwrap();
        assert!(final_enc.len() <= 640, "final ceremony len {} > 640", final_enc.len());
        assert_eq!(V25ProductionCeremony::decode(&final_enc).unwrap(), imp);
    }
}
