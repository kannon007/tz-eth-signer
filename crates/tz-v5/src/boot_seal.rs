//! V5 Clean-Slate BootSeal (88 B), ManifestV5 (208 B), AnchorV5 (48 B), and
//! fail-closed `open()` disk state classifier (`B0`, `P1..P5`, `T1..T5`, `F1..F4`).
//!
//! ## Exact Fixed Byte Layouts (all integers little-endian)
//!
//! ### `BootSeal` (88 bytes)
//! - `[0..4)`   magic: `b"TZBS"`
//! - `[4..5)`   version: `5u8`
//! - `[5..6)`   state: `1 = Preparing (A)`, `2 = Sealed (B)`
//! - `[6..8)`   reserved: `[0u8; 2]` (must be zero)
//! - `[8..16)`  gen: `u64` LE (`1` for Preparing A, `2` for Sealed B)
//! - `[16..48)` init_id: `[u8; 32]` (`TZ-INIT-ID-V5` digest, non-zero)
//! - `[48..56)` flags: `u64` LE (must be zero)
//! - `[56..88)` integrity: `SHA-256(b"TZ-BOOT-SEAL-V5" || bytes[0..56])`
//!
//! ### `ManifestV5` (208 bytes)
//! - `[0..4)`     magic: `b"TZMF"`
//! - `[4..5)`     version: `5u8`
//! - `[5..6)`     active_sides_mask: `u8` (bits `0..5` = active side 0=A/1=B for
//!                Vault, SDir, SWM, Cold, BootSeal; bits `5..8` must be zero)
//! - `[6..8)`     reserved: `[0u8; 2]` (must be zero)
//! - `[8..16)`    gen: `u64` LE (`>= 1`)
//! - `[16..48)`   init_id: `[u8; 32]` (non-zero)
//! - `[48..80)`   vault_hash: `[u8; 32]` (`SHA-256(Vault_v5)`)
//! - `[80..112)`  sdir_hash: `[u8; 32]` (`SHA-256(SDir_v5)`)
//! - `[112..144)` swm_hash: `[u8; 32]` (`SHA-256(SWM_v5)`)
//! - `[144..176)` cold_hash: `[u8; 32]` (`SHA-256(Cold_v5)`)
//! - `[176..208)` boot_seal_b_hash: `[u8; 32]` (`SHA-256(BootSeal_B)`)
//!
//! ### `AnchorV5` (48 bytes)
//! - `[0..4)`   magic: `b"TZAN"`
//! - `[4..12)`  gen: `u64` LE (`0` = permanent revocation tombstone; `>= 1` = active)
//! - `[12..44)` manifest_hash: `[u8; 32]` (`SHA-256(ManifestV5)` or revocation digest)
//! - `[44..48)` flags: `u32` LE (`0` when active; `ANCHOR_FLAG_REVOKED = 1` when `gen == 0`)

use crate::storage::Hash;
pub use crate::boot_classify::{
    classify_disk, DiskClassification, DiskProbe, ObjProbe, ObjectMeta, P3ResumeStep, P4ResumeStep,
    PostSealFault, SlotProbe,
};
use sha2::{Digest, Sha256};

pub const BOOT_SEAL_MAGIC: [u8; 4] = *b"TZBS";
pub const MANIFEST_V5_MAGIC: [u8; 4] = *b"TZMF";
pub const ANCHOR_V5_MAGIC: [u8; 4] = *b"TZAN";
pub const V5_FORMAT_VERSION: u8 = 5;

pub const BOOT_SEAL_LEN: usize = 88;
pub const MANIFEST_V5_LEN: usize = 208;
pub const ANCHOR_V5_LEN: usize = 48;

pub const BOOT_SEAL_INTEGRITY_DOMAIN: &[u8] = b"TZ-BOOT-SEAL-V5";
pub const INIT_ID_V5_DOMAIN: &[u8] = b"TZ-INIT-ID-V5";
pub const REVOKE_V5_DOMAIN: &[u8] = b"TZ-REVOKE-V5";

pub const ACTIVE_SIDE_VAULT_BIT: u8 = 1 << 0;
pub const ACTIVE_SIDE_SDIR_BIT: u8 = 1 << 1;
pub const ACTIVE_SIDE_SWM_BIT: u8 = 1 << 2;
pub const ACTIVE_SIDE_COLD_BIT: u8 = 1 << 3;
pub const ACTIVE_SIDE_BOOT_SEAL_BIT: u8 = 1 << 4;
pub const ACTIVE_SIDES_VALID_MASK: u8 = 0x1f;

pub const ANCHOR_FLAG_NONE: u32 = 0;
pub const ANCHOR_FLAG_REVOKED: u32 = 1;

/// Six legacy V4 RPMB object names probed before V5 open (F4 mutual exclusion).
pub const V4_PROBE_OBJECTS: [&[u8]; 6] = [
    b"tz_signer_vault_v4_a",
    b"tz_signer_vault_v4_b",
    b"tz_signer_sdir_v4_a",
    b"tz_signer_sdir_v4_b",
    b"tz_signer_swm_v4_a",
    b"tz_signer_swm_v4_b",
];

pub const BOOT_SEAL_A_ID: &[u8] = b"tz_signer_boot_seal_a";
pub const BOOT_SEAL_B_ID: &[u8] = b"tz_signer_boot_seal_b";
pub const VAULT_V5_A_ID: &[u8] = b"tz_signer_vault_v5_a";
pub const VAULT_V5_B_ID: &[u8] = b"tz_signer_vault_v5_b";
pub const SDIR_V5_A_ID: &[u8] = b"tz_signer_sdir_v5_a";
pub const SDIR_V5_B_ID: &[u8] = b"tz_signer_sdir_v5_b";
pub const SWM_V5_A_ID: &[u8] = b"tz_signer_swm_v5_a";
pub const SWM_V5_B_ID: &[u8] = b"tz_signer_swm_v5_b";
pub const COLD_V5_A_ID: &[u8] = b"tz_signer_cold_v5_a";
pub const COLD_V5_B_ID: &[u8] = b"tz_signer_cold_v5_b";
pub const MANIFEST_V5_A_ID: &[u8] = b"tz_signer_manifest_v5_a";
pub const MANIFEST_V5_B_ID: &[u8] = b"tz_signer_manifest_v5_b";
pub const ANCHOR_V5_ID: &[u8] = b"tz_signer_anchor_v5";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootSealError {
    BadLength,
    BadMagic,
    BadVersion,
    InvalidState,
    NonZeroReserved,
    InvalidGeneration,
    ZeroDigest,
    BadIntegrity,
    InvalidMaskOrFlags,
    SnapshotMismatch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BootSealState {
    Preparing = 1,
    Sealed = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootSeal {
    pub state: BootSealState,
    pub gen: u64,
    pub init_id: Hash,
    pub flags: u64,
}

impl BootSeal {
    pub fn preparing(init_id: Hash) -> Result<Self, BootSealError> {
        if init_id == [0u8; 32] {
            return Err(BootSealError::ZeroDigest);
        }
        Ok(Self { state: BootSealState::Preparing, gen: 1, init_id, flags: 0 })
    }

    pub fn sealed(init_id: Hash) -> Result<Self, BootSealError> {
        if init_id == [0u8; 32] {
            return Err(BootSealError::ZeroDigest);
        }
        Ok(Self { state: BootSealState::Sealed, gen: 2, init_id, flags: 0 })
    }

    pub fn encode(&self) -> Result<[u8; BOOT_SEAL_LEN], BootSealError> {
        self.validate()?;
        let mut out = [0u8; BOOT_SEAL_LEN];
        out[..4].copy_from_slice(&BOOT_SEAL_MAGIC);
        out[4] = V5_FORMAT_VERSION;
        out[5] = self.state as u8;
        out[8..16].copy_from_slice(&self.gen.to_le_bytes());
        out[16..48].copy_from_slice(&self.init_id);
        out[48..56].copy_from_slice(&self.flags.to_le_bytes());
        let tag = boot_seal_integrity(&out[..56]);
        out[56..88].copy_from_slice(&tag);
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, BootSealError> {
        if raw.len() != BOOT_SEAL_LEN {
            return Err(BootSealError::BadLength);
        }
        if raw[..4] != BOOT_SEAL_MAGIC {
            return Err(BootSealError::BadMagic);
        }
        if raw[4] != V5_FORMAT_VERSION {
            return Err(BootSealError::BadVersion);
        }
        let state = match raw[5] {
            1 => BootSealState::Preparing,
            2 => BootSealState::Sealed,
            _ => return Err(BootSealError::InvalidState),
        };
        if raw[6] != 0 || raw[7] != 0 {
            return Err(BootSealError::NonZeroReserved);
        }
        let gen = u64::from_le_bytes(raw[8..16].try_into().map_err(|_| BootSealError::BadLength)?);
        let mut init_id = [0u8; 32];
        init_id.copy_from_slice(&raw[16..48]);
        let flags =
            u64::from_le_bytes(raw[48..56].try_into().map_err(|_| BootSealError::BadLength)?);
        let seal = Self { state, gen, init_id, flags };
        seal.validate()?;
        let expected = boot_seal_integrity(&raw[..56]);
        if raw[56..88] != expected {
            return Err(BootSealError::BadIntegrity);
        }
        Ok(seal)
    }

    fn validate(&self) -> Result<(), BootSealError> {
        if self.init_id == [0u8; 32] {
            return Err(BootSealError::ZeroDigest);
        }
        if self.flags != 0 {
            return Err(BootSealError::InvalidMaskOrFlags);
        }
        let expected_gen = match self.state {
            BootSealState::Preparing => 1,
            BootSealState::Sealed => 2,
        };
        if self.gen != expected_gen {
            return Err(BootSealError::InvalidGeneration);
        }
        Ok(())
    }

    pub fn hash(&self) -> Result<Hash, BootSealError> {
        Ok(Sha256::digest(self.encode()?).into())
    }
}

fn boot_seal_integrity(prefix: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update(BOOT_SEAL_INTEGRITY_DOMAIN);
    h.update(prefix);
    h.finalize().into()
}

/// Computes `TZ-INIT-ID-V5` digest binding canonical initial config bytes and proposed M-of-N admin keys.
pub fn compute_init_id_v5(config_bytes: &[u8], admin_pubkeys_bytes: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update(INIT_ID_V5_DOMAIN);
    h.update((config_bytes.len() as u64).to_be_bytes());
    h.update(config_bytes);
    h.update((admin_pubkeys_bytes.len() as u64).to_be_bytes());
    h.update(admin_pubkeys_bytes);
    h.finalize().into()
}

/// 5 object SHA-256 digests authenticated by `ManifestV5`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotHashes {
    pub vault_hash: Hash,
    pub sdir_hash: Hash,
    pub swm_hash: Hash,
    pub cold_hash: Hash,
    pub boot_seal_b_hash: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestV5 {
    pub gen: u64,
    pub init_id: Hash,
    pub active_sides_mask: u8,
    pub hashes: SnapshotHashes,
}

impl ManifestV5 {
    pub fn encode(&self) -> Result<[u8; MANIFEST_V5_LEN], BootSealError> {
        self.validate()?;
        let mut out = [0u8; MANIFEST_V5_LEN];
        out[..4].copy_from_slice(&MANIFEST_V5_MAGIC);
        out[4] = V5_FORMAT_VERSION;
        out[5] = self.active_sides_mask;
        out[8..16].copy_from_slice(&self.gen.to_le_bytes());
        out[16..48].copy_from_slice(&self.init_id);
        out[48..80].copy_from_slice(&self.hashes.vault_hash);
        out[80..112].copy_from_slice(&self.hashes.sdir_hash);
        out[112..144].copy_from_slice(&self.hashes.swm_hash);
        out[144..176].copy_from_slice(&self.hashes.cold_hash);
        out[176..208].copy_from_slice(&self.hashes.boot_seal_b_hash);
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, BootSealError> {
        if raw.len() != MANIFEST_V5_LEN {
            return Err(BootSealError::BadLength);
        }
        if raw[..4] != MANIFEST_V5_MAGIC {
            return Err(BootSealError::BadMagic);
        }
        if raw[4] != V5_FORMAT_VERSION {
            return Err(BootSealError::BadVersion);
        }
        let active_sides_mask = raw[5];
        if raw[6] != 0 || raw[7] != 0 {
            return Err(BootSealError::NonZeroReserved);
        }
        let gen = u64::from_le_bytes(raw[8..16].try_into().map_err(|_| BootSealError::BadLength)?);
        let mut init_id = [0u8; 32];
        init_id.copy_from_slice(&raw[16..48]);
        let hashes = SnapshotHashes {
            vault_hash: copy32(&raw[48..80])?,
            sdir_hash: copy32(&raw[80..112])?,
            swm_hash: copy32(&raw[112..144])?,
            cold_hash: copy32(&raw[144..176])?,
            boot_seal_b_hash: copy32(&raw[176..208])?,
        };
        let manifest = Self { gen, init_id, active_sides_mask, hashes };
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn hash(&self) -> Result<Hash, BootSealError> {
        Ok(Sha256::digest(self.encode()?).into())
    }

    pub fn active_side_is_b(&self, bit: u8) -> bool {
        (self.active_sides_mask & bit) != 0
    }

    fn validate(&self) -> Result<(), BootSealError> {
        if self.gen == 0 {
            return Err(BootSealError::InvalidGeneration);
        }
        if (self.active_sides_mask & !ACTIVE_SIDES_VALID_MASK) != 0 {
            return Err(BootSealError::InvalidMaskOrFlags);
        }
        if self.init_id == [0u8; 32]
            || self.hashes.vault_hash == [0u8; 32]
            || self.hashes.sdir_hash == [0u8; 32]
            || self.hashes.swm_hash == [0u8; 32]
            || self.hashes.cold_hash == [0u8; 32]
            || self.hashes.boot_seal_b_hash == [0u8; 32]
        {
            return Err(BootSealError::ZeroDigest);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorV5 {
    pub gen: u64,
    pub manifest_hash: Hash,
    pub flags: u32,
}

impl AnchorV5 {
    pub fn active(gen: u64, manifest_hash: Hash) -> Result<Self, BootSealError> {
        if gen == 0 {
            return Err(BootSealError::InvalidGeneration);
        }
        if manifest_hash == [0u8; 32] {
            return Err(BootSealError::ZeroDigest);
        }
        Ok(Self { gen, manifest_hash, flags: ANCHOR_FLAG_NONE })
    }

    /// Permanent `gen == 0` revocation tombstone used during handover freeze.
    pub fn revoked(tombstone_digest: Hash) -> Result<Self, BootSealError> {
        if tombstone_digest == [0u8; 32] {
            return Err(BootSealError::ZeroDigest);
        }
        Ok(Self { gen: 0, manifest_hash: tombstone_digest, flags: ANCHOR_FLAG_REVOKED })
    }

    pub const fn is_revoked(&self) -> bool {
        self.gen == 0
    }

    pub fn encode(&self) -> Result<[u8; ANCHOR_V5_LEN], BootSealError> {
        self.validate()?;
        let mut out = [0u8; ANCHOR_V5_LEN];
        out[..4].copy_from_slice(&ANCHOR_V5_MAGIC);
        out[4..12].copy_from_slice(&self.gen.to_le_bytes());
        out[12..44].copy_from_slice(&self.manifest_hash);
        out[44..48].copy_from_slice(&self.flags.to_le_bytes());
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, BootSealError> {
        if raw.len() != ANCHOR_V5_LEN {
            return Err(BootSealError::BadLength);
        }
        if raw[..4] != ANCHOR_V5_MAGIC {
            return Err(BootSealError::BadMagic);
        }
        let gen = u64::from_le_bytes(raw[4..12].try_into().map_err(|_| BootSealError::BadLength)?);
        let manifest_hash = copy32(&raw[12..44])?;
        let flags =
            u32::from_le_bytes(raw[44..48].try_into().map_err(|_| BootSealError::BadLength)?);
        let anchor = Self { gen, manifest_hash, flags };
        anchor.validate()?;
        Ok(anchor)
    }

    fn validate(&self) -> Result<(), BootSealError> {
        if self.manifest_hash == [0u8; 32] {
            return Err(BootSealError::ZeroDigest);
        }
        if self.gen == 0 {
            if self.flags != ANCHOR_FLAG_NONE && self.flags != ANCHOR_FLAG_REVOKED {
                return Err(BootSealError::InvalidMaskOrFlags);
            }
        } else if self.flags != ANCHOR_FLAG_NONE {
            return Err(BootSealError::InvalidMaskOrFlags);
        }
        Ok(())
    }
}

/// Verifies that an active `AnchorV5`, `ManifestV5`, and all 5 active-side object digests
/// match exactly, with zero fallback to stale pages.
pub fn verify_active_snapshot(
    anchor: &AnchorV5,
    manifest: &ManifestV5,
    observed: &SnapshotHashes,
    expected_init_id: Option<Hash>,
) -> Result<(), BootSealError> {
    if anchor.is_revoked() || anchor.gen != manifest.gen {
        return Err(BootSealError::InvalidGeneration);
    }
    if manifest.hash()? != anchor.manifest_hash {
        return Err(BootSealError::SnapshotMismatch);
    }
    if let Some(id) = expected_init_id {
        if manifest.init_id != id {
            return Err(BootSealError::SnapshotMismatch);
        }
    }
    if manifest.hashes != *observed {
        return Err(BootSealError::SnapshotMismatch);
    }
    Ok(())
}

/// Builds a permanent `gen == 0` `AnchorV5` revocation tombstone bound to the previous anchor.
pub fn compute_revocation_anchor(
    init_id: Hash,
    prev_anchor: &AnchorV5,
    transfer_id: Hash,
) -> Result<AnchorV5, BootSealError> {
    if init_id == [0u8; 32] || transfer_id == [0u8; 32] || prev_anchor.is_revoked() {
        return Err(BootSealError::InvalidGeneration);
    }
    let prev_bytes = prev_anchor.encode()?;
    let mut h = Sha256::new();
    h.update(REVOKE_V5_DOMAIN);
    h.update(init_id);
    h.update(prev_bytes);
    h.update(transfer_id);
    AnchorV5::revoked(h.finalize().into())
}

fn copy32(slice: &[u8]) -> Result<Hash, BootSealError> {
    slice.try_into().map_err(|_| BootSealError::BadLength)
}
