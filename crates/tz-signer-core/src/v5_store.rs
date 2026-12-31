//! V5 Clean-Slate RPMB Store: fail-closed `open()` disk classifier (`B0 / P1..P5 / T1..T5 / F1..F4`).

use tz_signer_wire::pq_v25_ext::{BootStateV25, StorageFaultV25};
use tz_signer_wire::TaError;
use tz_v5::boot_classify::{
    classify_disk, DiskClassification, DiskProbe, ObjProbe, ObjectMeta, P3ResumeStep, P4ResumeStep,
    PostSealFault, SlotProbe,
};
use tz_v5::boot_seal::{
    AnchorV5, BootSeal, ManifestV5, ACTIVE_SIDE_COLD_BIT, ACTIVE_SIDE_SDIR_BIT,
    ACTIVE_SIDE_SWM_BIT, ACTIVE_SIDE_VAULT_BIT, V4_PROBE_OBJECTS,
};
use tz_v5::swm_table::SwmTableV5;
use zeroize::Zeroizing;

use crate::fork::pq_consensus::IntraBootBurstGuard;
use crate::ledger::storage::{
    RawObjectState, SecureStorage, StorageSlot, V5_OBJ_ANCHOR, V5_OBJ_BOOT_SEAL_A,
    V5_OBJ_BOOT_SEAL_B, V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B, V5_OBJ_COLD_A, V5_OBJ_COLD_B,
    V5_OBJ_MANIFEST_A, V5_OBJ_MANIFEST_B, V5_OBJ_SDIR_A, V5_OBJ_SDIR_B, V5_OBJ_SWM_A,
    V5_OBJ_SWM_B, V5_OBJ_VAULT_A, V5_OBJ_VAULT_B,
};
use crate::v25_state::V25ProductionCeremony;
use crate::v5_handover_freeze::{load_verified_revoked_freeze_bundle, FreezeBundleRecordV5};
use crate::v5_types::{sha256_bytes, ColdV5, SDirV5, VaultV5};

const LEGACY_PRE_CLEAN_V5_OBJECTS: &[&[u8]] = &[
    b"tz5_anchor",
    b"tz5_permit",
    b"tz5_directory",
    b"tz5_manifest_a",
    b"tz5_manifest_b",
    b"tz5_hot_a",
    b"tz5_hot_b",
    b"tz5_cold_a",
    b"tz5_cold_b",
    b"tz_signer_v25_policy",
    b"tz_signer_v25_policy_a",
    b"tz_signer_v25_policy_b",
    b"tz_signer_v25_registry",
    b"tz_signer_v25_registry_a",
    b"tz_signer_v25_registry_b",
    b"tz_signer_v25_state",
    b"tz_signer_v25_state_a",
    b"tz_signer_v25_state_b",
    b"tz_signer_v25_ceremony",
    b"tz_signer_v25_ceremony_a",
    b"tz_signer_v25_ceremony_b",
];

pub fn classification_to_wire(c: DiskClassification) -> (BootStateV25, Option<StorageFaultV25>) {
    match c {
        DiskClassification::B0 => (BootStateV25::B0, None),
        DiskClassification::P1 { .. } => (BootStateV25::P1, None),
        DiskClassification::P2 { .. } => (BootStateV25::P2, None),
        DiskClassification::P3 { step: P3ResumeStep::WriteSwmAndCold, .. } => {
            (BootStateV25::P3SwmPending, None)
        }
        DiskClassification::P3 { step: P3ResumeStep::WriteEmptyColdOnly, .. } => {
            (BootStateV25::P3ColdPending, None)
        }
        DiskClassification::P4 { step: P4ResumeStep::WriteBootSealB, .. } => {
            (BootStateV25::P4BootSealBPending, None)
        }
        DiskClassification::P4 { step: P4ResumeStep::WriteManifest, .. } => {
            (BootStateV25::P4ManifestPending, None)
        }
        DiskClassification::P4 { step: P4ResumeStep::CommitAnchor, .. } => {
            (BootStateV25::P4AnchorPending, None)
        }
        DiskClassification::P5 { .. } => (BootStateV25::P5Sealed, None),
        DiskClassification::T1 => (BootStateV25::T1, Some(StorageFaultV25::TornPreparing)),
        DiskClassification::T2 => (BootStateV25::T2, Some(StorageFaultV25::TornVault)),
        DiskClassification::T3 => (BootStateV25::T3, Some(StorageFaultV25::TornDirectory)),
        DiskClassification::T4 => (BootStateV25::T4, Some(StorageFaultV25::TornSwmOrCold)),
        DiskClassification::T5 => (BootStateV25::T5, Some(StorageFaultV25::TornSealOrManifest)),
        DiskClassification::F1 => (BootStateV25::F1, Some(StorageFaultV25::MissingPrefix)),
        DiskClassification::F2 => (BootStateV25::F2, Some(StorageFaultV25::IdentityConflict)),
        DiskClassification::F3(PostSealFault::RevokedTombstone) => {
            (BootStateV25::F3, Some(StorageFaultV25::RevokedTombstone))
        }
        DiskClassification::F3(_) => {
            (BootStateV25::F3, Some(StorageFaultV25::PostSealCorruptOrRollback))
        }
        DiskClassification::F4 => (BootStateV25::F4, Some(StorageFaultV25::MixedLegacyV4)),
    }
}

pub fn write_and_verify_raw<S: SecureStorage>(
    storage: &mut S,
    object_id: &[u8],
    data: &[u8],
) -> Result<(), TaError> {
    storage
        .write_raw_object(object_id, data)
        .ok_or(TaError::StorageError)?
        .map_err(|_| TaError::StorageError)?;
    match storage.read_raw_object(object_id) {
        Ok(RawObjectState::Present(read_back)) if read_back.as_slice() == data => Ok(()),
        _ => Err(TaError::StorageError),
    }
}

fn read_probe<S: SecureStorage, T>(
    storage: &S,
    id: &[u8],
    decode: impl FnOnce(&[u8]) -> Option<T>,
) -> ObjProbe<T> {
    match storage.read_raw_object(id) {
        Ok(RawObjectState::Missing) => ObjProbe::Missing,
        Ok(RawObjectState::Present(raw)) => match decode(&zeroize::Zeroizing::new(raw)) {
            Some(v) => ObjProbe::Valid(v),
            None => ObjProbe::Corrupt,
        },
        Ok(RawObjectState::Corrupt) | Err(_) => ObjProbe::Corrupt,
    }
}

fn is_raw_missing<S: SecureStorage>(storage: &S, id: &[u8]) -> bool {
    matches!(storage.read_raw_object(id), Ok(RawObjectState::Missing))
}

fn decode_swm_meta(raw: &[u8]) -> Option<(SwmTableV5, ObjectMeta)> {
    let swm = SwmTableV5::decode(raw)?;
    let meta = ObjectMeta {
        init_id: swm.init_id,
        gen: swm.gen,
        is_initial_state: swm.is_initial_empty(),
        hash: sha256_bytes(raw),
    };
    Some((swm, meta))
}

fn load_latest_ceremony<S: SecureStorage>(storage: &S) -> (Option<V25ProductionCeremony>, bool) {
    let ca = match storage.read_raw_object(V5_OBJ_CEREMONY_A) {
        Ok(RawObjectState::Present(b)) => V25ProductionCeremony::decode(&zeroize::Zeroizing::new(b)).ok(),
        _ => None,
    };
    let cb = match storage.read_raw_object(V5_OBJ_CEREMONY_B) {
        Ok(RawObjectState::Present(b)) => V25ProductionCeremony::decode(&zeroize::Zeroizing::new(b)).ok(),
        _ => None,
    };
    match (ca, cb) {
        (Some(a), Some(b)) => if b.gen > a.gen { (Some(b), true) } else { (Some(a), false) },
        (Some(a), None) => (Some(a), false),
        (None, Some(b)) => (Some(b), true),
        (None, None) => (None, false),
    }
}

/// Complete V5 Clean-Slate operational & pre-seal store inside `SignerEngine`.
pub struct V5CleanSlateStore {
    pub classification: DiskClassification,
    pub boot_state: BootStateV25,
    pub storage_fault: Option<StorageFaultV25>,
    pub init_id: Option<[u8; 32]>,
    pub anchor: Option<AnchorV5>,
    pub manifest: Option<ManifestV5>,
    pub manifest_side_is_b: bool,
    pub boot_seal_b_hash: Option<[u8; 32]>,
    pub vault: Option<VaultV5>,
    pub vault_hash: Option<[u8; 32]>,
    pub sdir: Option<SDirV5>,
    pub sdir_hash: Option<[u8; 32]>,
    pub swm: Option<SwmTableV5>,
    pub swm_hash: Option<[u8; 32]>,
    pub cold: Option<ColdV5>,
    pub cold_hash: Option<[u8; 32]>,
    pub ceremony: Option<V25ProductionCeremony>,
    pub ceremony_side_is_b: bool,
    pub revoked_freeze_bundle: Option<FreezeBundleRecordV5>,
    pub revoked_device_attest_sk: Option<Zeroizing<[u8; 32]>>,
    pub burst: IntraBootBurstGuard,
    pub last_batch_est_rpmb_payload_frames: u64,
}

impl V5CleanSlateStore {
    fn from_fault(c: DiskClassification) -> Self {
        let (boot_state, storage_fault) = classification_to_wire(c);
        Self {
            classification: c,
            boot_state,
            storage_fault,
            init_id: c.init_id(),
            anchor: None,
            manifest: None,
            manifest_side_is_b: false,
            boot_seal_b_hash: None,
            vault: None,
            vault_hash: None,
            sdir: None,
            sdir_hash: None,
            swm: None,
            swm_hash: None,
            cold: None,
            cold_hash: None,
            ceremony: None,
            ceremony_side_is_b: false,
            revoked_freeze_bundle: None,
            revoked_device_attest_sk: None,
            burst: IntraBootBurstGuard::new(),
            last_batch_est_rpmb_payload_frames: 0,
        }
    }

    pub fn open<S: SecureStorage>(storage: &S) -> Self {
        let mut probe = DiskProbe::empty();
        for (i, &id) in V4_PROBE_OBJECTS.iter().enumerate() {
            probe.v4_objects[i] = match storage.read_raw_object(id) {
                Ok(RawObjectState::Missing) => SlotProbe::Missing,
                Ok(RawObjectState::Present(_)) => SlotProbe::PresentValid,
                Ok(RawObjectState::Corrupt) | Err(_) => SlotProbe::CorruptOrReadError,
            };
        }
        for (idx, slot) in [
            StorageSlot::Vault,
            StorageSlot::SlashingDir,
            StorageSlot::SlashingWatermarks,
        ]
        .into_iter()
        .enumerate()
        {
            match storage.load_slot(slot) {
                Ok(None) => {}
                Ok(Some(_)) => probe.v4_objects[idx * 2] = SlotProbe::PresentValid,
                Err(_) => probe.v4_objects[idx * 2] = SlotProbe::CorruptOrReadError,
            }
        }
        if LEGACY_PRE_CLEAN_V5_OBJECTS.iter().any(|&id| !is_raw_missing(storage, id)) {
            probe.v4_objects[0] = SlotProbe::PresentValid;
        }
        if probe.v4_objects.iter().any(|&s| s != SlotProbe::Missing) {
            return Self::from_fault(classify_disk(&probe));
        }

        probe.boot_seal_a = read_probe(storage, V5_OBJ_BOOT_SEAL_A, |b| BootSeal::decode(b).ok());
        probe.boot_seal_b = read_probe(storage, V5_OBJ_BOOT_SEAL_B, |b| BootSeal::decode(b).ok());
        probe.anchor = read_probe(storage, V5_OBJ_ANCHOR, |b| AnchorV5::decode(b).ok());

        match probe.anchor {
            ObjProbe::Corrupt => Self::from_fault(classify_disk(&probe)),
            ObjProbe::Valid(anchor) if anchor.is_revoked() => {
                let mut s = Self::from_fault(classify_disk(&probe));
                s.anchor = Some(anchor);
                if let Some((bundle, sk)) = load_verified_revoked_freeze_bundle(storage, &anchor) {
                    s.init_id = Some(bundle.source_init_id);
                    s.revoked_freeze_bundle = Some(bundle);
                    s.revoked_device_attest_sk = Some(sk);
                }
                s
            }
            ObjProbe::Valid(anchor) => Self::open_with_active_anchor(storage, probe, anchor),
            ObjProbe::Missing => Self::open_pre_seal(storage, probe),
        }
    }

    fn open_with_active_anchor<S: SecureStorage>(
        storage: &S,
        mut probe: DiskProbe,
        anchor: AnchorV5,
    ) -> Self {
        let ma = read_probe(storage, V5_OBJ_MANIFEST_A, |b| ManifestV5::decode(b).ok());
        let mb = read_probe(storage, V5_OBJ_MANIFEST_B, |b| ManifestV5::decode(b).ok());
        let chosen = match (ma, mb) {
            (ObjProbe::Valid(a), _)
                if a.gen == anchor.gen && a.hash().ok() == Some(anchor.manifest_hash) =>
            {
                Some((a, false))
            }
            (_, ObjProbe::Valid(b))
                if b.gen == anchor.gen && b.hash().ok() == Some(anchor.manifest_hash) =>
            {
                Some((b, true))
            }
            _ => None,
        };
        let Some((manifest, manifest_side_is_b)) = chosen else {
            return Self::from_fault(DiskClassification::F3(
                PostSealFault::SnapshotOrRollbackMismatch,
            ));
        };
        probe.manifest = ObjProbe::Valid(manifest);

        let vault_id = if manifest.active_side_is_b(ACTIVE_SIDE_VAULT_BIT) { V5_OBJ_VAULT_B } else { V5_OBJ_VAULT_A };
        let sdir_id = if manifest.active_side_is_b(ACTIVE_SIDE_SDIR_BIT) { V5_OBJ_SDIR_B } else { V5_OBJ_SDIR_A };
        let swm_id = if manifest.active_side_is_b(ACTIVE_SIDE_SWM_BIT) { V5_OBJ_SWM_B } else { V5_OBJ_SWM_A };
        let cold_id = if manifest.active_side_is_b(ACTIVE_SIDE_COLD_BIT) { V5_OBJ_COLD_B } else { V5_OBJ_COLD_A };

        let (mut vault_opt, mut sdir_opt, mut swm_opt, mut cold_opt) = (None, None, None, None);
        probe.vault = read_probe(storage, vault_id, |b| {
            let (v, m) = VaultV5::decode(b).ok()?;
            vault_opt = Some(v);
            Some(m)
        });
        probe.sdir = read_probe(storage, sdir_id, |b| {
            let (s, m) = SDirV5::decode(b).ok()?;
            sdir_opt = Some(s);
            Some(m)
        });
        probe.swm = read_probe(storage, swm_id, |b| {
            let (s, m) = decode_swm_meta(b)?;
            swm_opt = Some(s);
            Some(m)
        });
        probe.cold = read_probe(storage, cold_id, |b| {
            let (c, m) = ColdV5::decode(b).ok()?;
            cold_opt = Some(c);
            Some(m)
        });

        let c = classify_disk(&probe);
        if !c.is_operational() {
            return Self::from_fault(c);
        }
        let (Some(vault), Some(sdir), Some(swm), Some(cold)) =
            (vault_opt, sdir_opt, swm_opt, cold_opt)
        else {
            return Self::from_fault(DiskClassification::F3(PostSealFault::MissingOrCorruptObject));
        };
        if sdir.directory_gen != swm.directory_gen
            || vault.genesis_validators_root != sdir.gvr
            || vault.chain_id != sdir.chain_id
            || vault.slots.len() != sdir.entries.len()
        {
            return Self::from_fault(DiskClassification::F3(
                PostSealFault::SnapshotOrRollbackMismatch,
            ));
        }
        let (ceremony, ceremony_side_is_b) = load_latest_ceremony(storage);
        let (boot_state, storage_fault) = classification_to_wire(c);
        Self {
            classification: c,
            boot_state,
            storage_fault,
            init_id: Some(manifest.init_id),
            anchor: Some(anchor),
            manifest: Some(manifest),
            manifest_side_is_b,
            boot_seal_b_hash: Some(manifest.hashes.boot_seal_b_hash),
            vault: Some(vault),
            vault_hash: Some(manifest.hashes.vault_hash),
            sdir: Some(sdir),
            sdir_hash: Some(manifest.hashes.sdir_hash),
            swm: Some(swm),
            swm_hash: Some(manifest.hashes.swm_hash),
            cold: Some(cold),
            cold_hash: Some(manifest.hashes.cold_hash),
            ceremony,
            ceremony_side_is_b,
            revoked_freeze_bundle: None,
            revoked_device_attest_sk: None,
            burst: IntraBootBurstGuard::new(),
            last_batch_est_rpmb_payload_frames: 0,
        }
    }

    fn open_pre_seal<S: SecureStorage>(storage: &S, mut probe: DiskProbe) -> Self {
        let (mut vault_opt, mut vault_hash) = (None, None);
        probe.vault = if !is_raw_missing(storage, V5_OBJ_VAULT_B) {
            ObjProbe::Corrupt
        } else {
            read_probe(storage, V5_OBJ_VAULT_A, |b| {
                let (v, m) = VaultV5::decode(b).ok()?;
                vault_hash = Some(m.hash);
                vault_opt = Some(v);
                Some(m)
            })
        };
        let (mut sdir_opt, mut sdir_hash) = (None, None);
        probe.sdir = if !is_raw_missing(storage, V5_OBJ_SDIR_B) {
            ObjProbe::Corrupt
        } else {
            read_probe(storage, V5_OBJ_SDIR_A, |b| {
                let (s, m) = SDirV5::decode(b).ok()?;
                sdir_hash = Some(m.hash);
                sdir_opt = Some(s);
                Some(m)
            })
        };
        let (mut swm_opt, mut swm_hash) = (None, None);
        probe.swm = if !is_raw_missing(storage, V5_OBJ_SWM_B) {
            ObjProbe::Corrupt
        } else {
            read_probe(storage, V5_OBJ_SWM_A, |b| {
                let (s, m) = decode_swm_meta(b)?;
                swm_hash = Some(m.hash);
                swm_opt = Some(s);
                Some(m)
            })
        };
        let (mut cold_opt, mut cold_hash) = (None, None);
        probe.cold = if !is_raw_missing(storage, V5_OBJ_COLD_B) {
            ObjProbe::Corrupt
        } else {
            read_probe(storage, V5_OBJ_COLD_A, |b| {
                let (c, m) = ColdV5::decode(b).ok()?;
                cold_hash = Some(m.hash);
                cold_opt = Some(c);
                Some(m)
            })
        };
        probe.manifest = if !is_raw_missing(storage, V5_OBJ_MANIFEST_B) {
            ObjProbe::Corrupt
        } else {
            read_probe(storage, V5_OBJ_MANIFEST_A, |b| ManifestV5::decode(b).ok())
        };

        let c = classify_disk(&probe);
        if c.is_hard_stop() {
            return Self::from_fault(c);
        }
        let (boot_state, storage_fault) = classification_to_wire(c);
        Self {
            classification: c,
            boot_state,
            storage_fault,
            init_id: c.init_id(),
            anchor: None,
            manifest: match probe.manifest { ObjProbe::Valid(m) => Some(m), _ => None },
            manifest_side_is_b: false,
            boot_seal_b_hash: match probe.boot_seal_b { ObjProbe::Valid(b) => b.hash().ok(), _ => None },
            vault: vault_opt,
            vault_hash,
            sdir: sdir_opt,
            sdir_hash,
            swm: swm_opt,
            swm_hash,
            cold: cold_opt,
            cold_hash,
            ceremony: None,
            ceremony_side_is_b: false,
            revoked_freeze_bundle: None,
            revoked_device_attest_sk: None,
            burst: IntraBootBurstGuard::new(),
            last_batch_est_rpmb_payload_frames: 0,
        }
    }

    pub fn require_operational(&self) -> Result<(), TaError> {
        if self.classification.is_hard_stop() {
            return Err(TaError::StorageError);
        }
        if !self.classification.is_operational() {
            return Err(TaError::NotInitialized);
        }
        Ok(())
    }
}
