//! Fail-closed `open()` disk state classifier for V5 Clean-Slate RPMB storage.
//!
//! Classifies all combinations of legacy V4 6-object probes and V5 BootSeal /
//! Vault / SDir / SWM / Cold / Manifest / Anchor probes into:
//! - `B0`: factory empty (eligible for `CMD_INIT_V25` S1..S5)
//! - `P1..P4`: valid clean progress prefixes (same-`init_id` resumption ONLY;
//!   signing and routine admin operations MUST be refused)
//! - `P5`: sealed & anchor-verified operational state (idempotent reopen)
//! - `T1..T5`: torn/corrupt initialization artifacts (hard stop)
//! - `F1..F4`: fatal storage/ordering/identity/legacy-V4 faults (hard stop)

use crate::boot_seal::{
    verify_active_snapshot, AnchorV5, BootSeal, BootSealState, ManifestV5, SnapshotHashes,
};
use crate::storage::Hash;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotProbe {
    Missing,
    PresentValid,
    CorruptOrReadError,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjProbe<T> {
    Missing,
    Valid(T),
    Corrupt,
}

/// Authenticated metadata extracted from a valid V5 Vault / SDir / SWM / Cold object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectMeta {
    pub init_id: Hash,
    pub gen: u64,
    pub is_initial_state: bool,
    pub hash: Hash,
}

impl ObjectMeta {
    pub const fn is_clean_gen1(&self) -> bool {
        self.gen == 1 && self.is_initial_state
    }
}

/// Complete disk probe snapshot evaluated on every TA `open()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskProbe {
    pub v4_objects: [SlotProbe; 6],
    pub boot_seal_a: ObjProbe<BootSeal>,
    pub boot_seal_b: ObjProbe<BootSeal>,
    pub vault: ObjProbe<ObjectMeta>,
    pub sdir: ObjProbe<ObjectMeta>,
    pub swm: ObjProbe<ObjectMeta>,
    pub cold: ObjProbe<ObjectMeta>,
    pub manifest: ObjProbe<ManifestV5>,
    pub anchor: ObjProbe<AnchorV5>,
}

impl DiskProbe {
    pub const fn empty() -> Self {
        Self {
            v4_objects: [SlotProbe::Missing; 6],
            boot_seal_a: ObjProbe::Missing,
            boot_seal_b: ObjProbe::Missing,
            vault: ObjProbe::Missing,
            sdir: ObjProbe::Missing,
            swm: ObjProbe::Missing,
            cold: ObjProbe::Missing,
            manifest: ObjProbe::Missing,
            anchor: ObjProbe::Missing,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum P3ResumeStep {
    WriteSwmAndCold,
    WriteEmptyColdOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum P4ResumeStep {
    WriteBootSealB,
    WriteManifest,
    CommitAnchor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostSealFault {
    CorruptAnchor,
    RevokedTombstone,
    MissingOrCorruptObject,
    SnapshotOrRollbackMismatch,
    NonInitialWithoutAnchor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskClassification {
    B0,
    P1 { init_id: Hash },
    P2 { init_id: Hash },
    P3 { init_id: Hash, step: P3ResumeStep },
    P4 { init_id: Hash, step: P4ResumeStep },
    P5 { init_id: Hash, gen: u64 },
    T1,
    T2,
    T3,
    T4,
    T5,
    F1,
    F2,
    F3(PostSealFault),
    F4,
}

impl DiskClassification {
    pub const fn is_operational(&self) -> bool {
        matches!(self, Self::P5 { .. })
    }

    pub const fn can_begin_fresh_init(&self) -> bool {
        matches!(self, Self::B0)
    }

    pub fn can_resume_init(&self, expected_init_id: Hash) -> bool {
        match *self {
            Self::P1 { init_id }
            | Self::P2 { init_id }
            | Self::P3 { init_id, .. }
            | Self::P4 { init_id, .. } => init_id == expected_init_id,
            _ => false,
        }
    }

    pub const fn is_hard_stop(&self) -> bool {
        matches!(
            self,
            Self::T1
                | Self::T2
                | Self::T3
                | Self::T4
                | Self::T5
                | Self::F1
                | Self::F2
                | Self::F3(_)
                | Self::F4
        )
    }

    pub const fn init_id(&self) -> Option<Hash> {
        match *self {
            Self::P1 { init_id }
            | Self::P2 { init_id }
            | Self::P3 { init_id, .. }
            | Self::P4 { init_id, .. }
            | Self::P5 { init_id, .. } => Some(init_id),
            _ => None,
        }
    }
}

/// Deterministic, fail-closed `open()` disk state classifier.
pub fn classify_disk(probe: &DiskProbe) -> DiskClassification {
    // 1. V4 6-object mutual exclusion (F4) always takes highest precedence.
    if probe.v4_objects.iter().any(|&s| s != SlotProbe::Missing) {
        return DiskClassification::F4;
    }

    // 2. Clean factory empty check (B0).
    if matches!(probe.boot_seal_a, ObjProbe::Missing)
        && matches!(probe.boot_seal_b, ObjProbe::Missing)
        && matches!(probe.vault, ObjProbe::Missing)
        && matches!(probe.sdir, ObjProbe::Missing)
        && matches!(probe.swm, ObjProbe::Missing)
        && matches!(probe.cold, ObjProbe::Missing)
        && matches!(probe.manifest, ObjProbe::Missing)
        && matches!(probe.anchor, ObjProbe::Missing)
    {
        return DiskClassification::B0;
    }

    // 3. Post-seal classification when Anchor is present or corrupt.
    match probe.anchor {
        ObjProbe::Corrupt => return DiskClassification::F3(PostSealFault::CorruptAnchor),
        ObjProbe::Valid(anchor) => return classify_with_anchor(probe, anchor),
        ObjProbe::Missing => {}
    }

    // 4. Pre-seal classification (Anchor is Missing).
    classify_pre_seal(probe)
}

fn classify_with_anchor(probe: &DiskProbe, anchor: AnchorV5) -> DiskClassification {
    if anchor.is_revoked() {
        return DiskClassification::F3(PostSealFault::RevokedTombstone);
    }
    let (
        ObjProbe::Valid(manifest),
        ObjProbe::Valid(bsb),
        ObjProbe::Valid(vault),
        ObjProbe::Valid(sdir),
        ObjProbe::Valid(swm),
        ObjProbe::Valid(cold),
    ) = (
        probe.manifest,
        probe.boot_seal_b,
        probe.vault,
        probe.sdir,
        probe.swm,
        probe.cold,
    )
    else {
        return DiskClassification::F3(PostSealFault::MissingOrCorruptObject);
    };

    if bsb.state != BootSealState::Sealed {
        return DiskClassification::F3(PostSealFault::MissingOrCorruptObject);
    }

    let id = manifest.init_id;
    let boot_a_conflict = matches!(probe.boot_seal_a, ObjProbe::Valid(bsa) if bsa.init_id != id);
    if boot_a_conflict
        || bsb.init_id != id
        || vault.init_id != id
        || sdir.init_id != id
        || swm.init_id != id
        || cold.init_id != id
    {
        return DiskClassification::F2;
    }

    let Ok(bsb_hash) = bsb.hash() else {
        return DiskClassification::F3(PostSealFault::MissingOrCorruptObject);
    };
    let observed = SnapshotHashes {
        vault_hash: vault.hash,
        sdir_hash: sdir.hash,
        swm_hash: swm.hash,
        cold_hash: cold.hash,
        boot_seal_b_hash: bsb_hash,
    };
    if verify_active_snapshot(&anchor, &manifest, &observed, Some(id)).is_err() {
        return DiskClassification::F3(PostSealFault::SnapshotOrRollbackMismatch);
    }
    DiskClassification::P5 { init_id: id, gen: anchor.gen }
}

fn has_identity_conflict(probe: &DiskProbe, expected_id: Hash) -> bool {
    let mismatch_meta = |p: ObjProbe<ObjectMeta>| matches!(p, ObjProbe::Valid(m) if m.init_id != expected_id);
    mismatch_meta(probe.vault)
        || mismatch_meta(probe.sdir)
        || mismatch_meta(probe.swm)
        || mismatch_meta(probe.cold)
        || matches!(probe.boot_seal_b, ObjProbe::Valid(b) if b.init_id != expected_id)
        || matches!(probe.manifest, ObjProbe::Valid(m) if m.init_id != expected_id)
}

fn classify_pre_seal(probe: &DiskProbe) -> DiskClassification {
    let bsa = match probe.boot_seal_a {
        ObjProbe::Corrupt => {
            let later_empty = matches!(probe.vault, ObjProbe::Missing)
                && matches!(probe.sdir, ObjProbe::Missing)
                && matches!(probe.swm, ObjProbe::Missing)
                && matches!(probe.cold, ObjProbe::Missing)
                && matches!(probe.boot_seal_b, ObjProbe::Missing)
                && matches!(probe.manifest, ObjProbe::Missing);
            return if later_empty { DiskClassification::T1 } else { DiskClassification::F1 };
        }
        ObjProbe::Missing => return DiskClassification::F1,
        ObjProbe::Valid(b) if b.state != BootSealState::Preparing => return DiskClassification::F1,
        ObjProbe::Valid(b) => b,
    };

    let init_id = bsa.init_id;
    if has_identity_conflict(probe, init_id) {
        return DiskClassification::F2;
    }

    use ObjProbe::{Corrupt, Missing, Valid};
    match (probe.vault, probe.sdir, probe.swm, probe.cold, probe.boot_seal_b, probe.manifest) {
        (Missing, Missing, Missing, Missing, Missing, Missing) => {
            DiskClassification::P1 { init_id }
        }
        (Corrupt, Missing, Missing, Missing, Missing, Missing) => DiskClassification::T2,
        (Valid(v), Missing, Missing, Missing, Missing, Missing) => {
            if !v.is_clean_gen1() {
                DiskClassification::F3(PostSealFault::NonInitialWithoutAnchor)
            } else {
                DiskClassification::P2 { init_id }
            }
        }
        (Valid(v), Corrupt, Missing, Missing, Missing, Missing) if v.is_clean_gen1() => {
            DiskClassification::T3
        }
        (Valid(v), Valid(sd), Missing, Missing, Missing, Missing) => {
            if !v.is_clean_gen1() || !sd.is_clean_gen1() {
                DiskClassification::F3(PostSealFault::NonInitialWithoutAnchor)
            } else {
                DiskClassification::P3 { init_id, step: P3ResumeStep::WriteSwmAndCold }
            }
        }
        (Valid(v), Valid(sd), Corrupt, Missing, Missing, Missing)
            if v.is_clean_gen1() && sd.is_clean_gen1() =>
        {
            DiskClassification::T4
        }
        (Valid(v), Valid(sd), Valid(sw), Corrupt, Missing, Missing)
            if v.is_clean_gen1() && sd.is_clean_gen1() && sw.is_clean_gen1() =>
        {
            DiskClassification::T4
        }
        // S4 explicit boundary: SWM complete, Cold missing -> P3 substate (write empty Cold only).
        (Valid(v), Valid(sd), Valid(sw), Missing, Missing, Missing) => {
            if !v.is_clean_gen1() || !sd.is_clean_gen1() || !sw.is_clean_gen1() {
                DiskClassification::F3(PostSealFault::NonInitialWithoutAnchor)
            } else {
                DiskClassification::P3 { init_id, step: P3ResumeStep::WriteEmptyColdOnly }
            }
        }
        (Valid(v), Valid(sd), Valid(sw), Valid(co), Missing, Missing) => {
            if !v.is_clean_gen1() || !sd.is_clean_gen1() || !sw.is_clean_gen1() || !co.is_clean_gen1() {
                DiskClassification::F3(PostSealFault::NonInitialWithoutAnchor)
            } else {
                DiskClassification::P4 { init_id, step: P4ResumeStep::WriteBootSealB }
            }
        }
        (Valid(v), Valid(sd), Valid(sw), Valid(co), Corrupt, Missing)
            if v.is_clean_gen1() && sd.is_clean_gen1() && sw.is_clean_gen1() && co.is_clean_gen1() =>
        {
            DiskClassification::T5
        }
        (Valid(v), Valid(sd), Valid(sw), Valid(co), Valid(bsb), Corrupt)
            if v.is_clean_gen1()
                && sd.is_clean_gen1()
                && sw.is_clean_gen1()
                && co.is_clean_gen1()
                && bsb.state == BootSealState::Sealed =>
        {
            DiskClassification::T5
        }
        // S5 boundary 1: Sealed B complete, Manifest missing -> P4 substate (write Manifest).
        (Valid(v), Valid(sd), Valid(sw), Valid(co), Valid(bsb), Missing) => {
            if !v.is_clean_gen1()
                || !sd.is_clean_gen1()
                || !sw.is_clean_gen1()
                || !co.is_clean_gen1()
                || bsb.state != BootSealState::Sealed
            {
                DiskClassification::F3(PostSealFault::NonInitialWithoutAnchor)
            } else {
                DiskClassification::P4 { init_id, step: P4ResumeStep::WriteManifest }
            }
        }
        // S5 boundary 2: Sealed B + Manifest complete, Anchor missing -> verify hashes then commit Anchor.
        (Valid(v), Valid(sd), Valid(sw), Valid(co), Valid(bsb), Valid(m)) => {
            if !v.is_clean_gen1()
                || !sd.is_clean_gen1()
                || !sw.is_clean_gen1()
                || !co.is_clean_gen1()
                || bsb.state != BootSealState::Sealed
                || m.gen != 1
            {
                return DiskClassification::F3(PostSealFault::NonInitialWithoutAnchor);
            }
            let Ok(bsb_hash) = bsb.hash() else {
                return DiskClassification::F3(PostSealFault::SnapshotOrRollbackMismatch);
            };
            let observed = SnapshotHashes {
                vault_hash: v.hash,
                sdir_hash: sd.hash,
                swm_hash: sw.hash,
                cold_hash: co.hash,
                boot_seal_b_hash: bsb_hash,
            };
            if m.hashes != observed {
                DiskClassification::F3(PostSealFault::SnapshotOrRollbackMismatch)
            } else {
                DiskClassification::P4 { init_id, step: P4ResumeStep::CommitAnchor }
            }
        }
        _ => DiskClassification::F1,
    }
}
