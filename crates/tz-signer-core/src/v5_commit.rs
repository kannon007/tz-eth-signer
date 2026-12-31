//! Single-anchor A/B snapshot commits, on-demand `Zeroizing` pcache I/O, ceremony A/B writes,
//! and `CMD_STATUS_V25` response assembly for `V5CleanSlateStore`.

use alloc::vec::Vec;
use tz_signer_wire::pq_v25::{CeremonyStatusV25, LeanXmssV25PublicKey};
use tz_signer_wire::pq_v25_ext::{StatusResponseV25, TaTelemetryV25, ValidatorSlotSummaryV25};
use tz_signer_wire::pq_v25_handover::SlotHandoverStateV25;
use tz_signer_wire::TaError;
use tz_v5::boot_classify::{DiskClassification, PostSealFault};
use tz_v5::boot_seal::{
    AnchorV5, ManifestV5, ACTIVE_SIDE_BOOT_SEAL_BIT, ACTIVE_SIDE_COLD_BIT, ACTIVE_SIDE_SDIR_BIT,
    ACTIVE_SIDE_SWM_BIT, ACTIVE_SIDE_VAULT_BIT,
};
use tz_v5::handover::Closed;
use tz_v5::policy::{Mode, State, ATT, BID, SLOT};
use tz_v5::swm_table::SwmTableV5;
use zeroize::Zeroizing;

use crate::ledger::storage::{
    RawObjectState, SecureStorage, V5_OBJ_ANCHOR, V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B,
    V5_OBJ_COLD_A, V5_OBJ_COLD_B, V5_OBJ_MANIFEST_A, V5_OBJ_MANIFEST_B, V5_OBJ_SDIR_A,
    V5_OBJ_SDIR_B, V5_OBJ_SWM_A, V5_OBJ_SWM_B, V5_OBJ_VAULT_A, V5_OBJ_VAULT_B,
};
use crate::v25_state::V25ProductionCeremony;
use crate::v5_store::{classification_to_wire, write_and_verify_raw, V5CleanSlateStore};
use crate::v5_types::{sha256_bytes, ColdV5, SDirV5, VaultV5};

/// Advances sequential hot-state cursors past any closed intervals covering them,
/// maintaining `general <= ATT` and `BID <= bid <= SLOT` for `Mode::Fixed`.
pub(crate) fn advance_cursors_past_closed(mode: Mode, state: &mut State, closed: &Closed) {
    match mode {
        Mode::Orbit => {
            while let Some(&(_, b)) = closed
                .as_slice()
                .iter()
                .find(|&&(a, b)| a <= state.next && state.next < b)
            {
                state.next = b;
            }
        }
        Mode::Fixed => {
            while state.general < ATT {
                let Some(&(_, b)) = closed
                    .as_slice()
                    .iter()
                    .find(|&&(a, b)| a <= state.general && state.general < b)
                else {
                    break;
                };
                state.general = b.min(ATT);
            }
            if state.bid < BID {
                state.bid = BID;
            }
            while state.bid < SLOT {
                let Some(&(_, b)) = closed
                    .as_slice()
                    .iter()
                    .find(|&&(a, b)| a <= state.bid && state.bid < b)
                else {
                    break;
                };
                state.bid = b.min(SLOT);
            }
        }
    }
}

impl V5CleanSlateStore {
    /// Returns `true` iff the directory entry is active (non-tombstoned in both SDir and Cold).
    pub fn is_slot_active(&self, entry: &crate::v5_types::V5SdirEntry) -> bool {
        !entry.tombstoned
            && self
                .cold
                .as_ref()
                .and_then(|c| c.slot(entry.slot_id))
                .is_none_or(|cs| !cs.tombstoned)
    }

    /// Canonical count of active (non-tombstoned) validator/builder slots.
    pub fn active_slot_count(&self) -> usize {
        self.sdir
            .as_ref()
            .map_or(0, |sd| sd.entries.iter().filter(|e| self.is_slot_active(e)).count())
    }

    /// Fail-closed in-memory F3 synchronization on uncertain/revoked anchor commits.
    /// Unconditionally clears and zeroizes operational secrets/state (`vault`, `sdir`, `swm`,
    /// `cold`, `ceremony`, and any prior `revoked_*` cache) so early `?` returns can never leave
    /// validator seeds resident in RAM.
    pub(crate) fn poison_f3(&mut self, fault: PostSealFault, anchor: Option<AnchorV5>) {
        let c = DiskClassification::F3(fault);
        let (bs, sf) = classification_to_wire(c);
        self.classification = c;
        self.boot_state = bs;
        self.storage_fault = sf;
        self.vault = None;
        self.sdir = None;
        self.swm = None;
        self.cold = None;
        self.ceremony = None;
        self.revoked_freeze_bundle = None;
        self.revoked_device_attest_sk = None;
        if let Some(a) = anchor {
            self.anchor = Some(a);
        }
    }

    /// Writes the permanent `gen == 0` revocation tombstone to `V5_OBJ_ANCHOR` and
    /// immediately locks in-memory state into `F3(RevokedTombstone)` BEFORE readback
    /// verification so a subsequent readback failure can never leave memory unlocked.
    pub(crate) fn commit_revocation_anchor<S: SecureStorage>(
        &mut self,
        storage: &mut S,
        tombstone: AnchorV5,
        raw: &[u8],
    ) -> Result<(), TaError> {
        let write_ok = matches!(storage.write_raw_object(V5_OBJ_ANCHOR, raw), Some(Ok(())));
        if !write_ok {
            self.poison_f3(PostSealFault::SnapshotOrRollbackMismatch, None);
            return Err(TaError::StorageError);
        }
        self.poison_f3(PostSealFault::RevokedTombstone, Some(tombstone));
        match storage.read_raw_object(V5_OBJ_ANCHOR) {
            Ok(RawObjectState::Present(rb)) if rb.as_slice() == raw => Ok(()),
            _ => Err(TaError::StorageError),
        }
    }
    /// Single-anchor atomic commit: writes ONLY changed inactive A/B objects + inactive `ManifestV5`
    /// with read-back verification, then commits `AnchorV5` in one write, then updates RAM.
    pub fn commit_snapshot<S: SecureStorage>(
        &mut self,
        storage: &mut S,
        next_vault: Option<VaultV5>,
        next_sdir: Option<SDirV5>,
        next_swm: Option<SwmTableV5>,
        next_cold: Option<ColdV5>,
    ) -> Result<u64, TaError> {
        self.require_operational()?;
        let cur_manifest = self.manifest.ok_or(TaError::StorageError)?;
        let init_id = cur_manifest.init_id;
        let next_gen = cur_manifest.gen.checked_add(1).ok_or(TaError::StorageError)?;
        let before_writes = storage.estimated_rpmb_payload_frames();

        let mut next_mask = cur_manifest.active_sides_mask | ACTIVE_SIDE_BOOT_SEAL_BIT;
        let mut next_hashes = cur_manifest.hashes;

        let staged_vault = if let Some(mut v) = next_vault {
            v.gen = next_gen;
            let raw = v.encode()?;
            let to_b = !cur_manifest.active_side_is_b(ACTIVE_SIDE_VAULT_BIT);
            write_and_verify_raw(storage, if to_b { V5_OBJ_VAULT_B } else { V5_OBJ_VAULT_A }, &raw)?;
            next_mask ^= ACTIVE_SIDE_VAULT_BIT;
            next_hashes.vault_hash = sha256_bytes(&raw);
            Some(v)
        } else {
            None
        };

        let staged_sdir = if let Some(mut sd) = next_sdir {
            sd.gen = next_gen;
            let raw = sd.encode()?;
            let to_b = !cur_manifest.active_side_is_b(ACTIVE_SIDE_SDIR_BIT);
            write_and_verify_raw(storage, if to_b { V5_OBJ_SDIR_B } else { V5_OBJ_SDIR_A }, &raw)?;
            next_mask ^= ACTIVE_SIDE_SDIR_BIT;
            next_hashes.sdir_hash = sha256_bytes(&raw);
            Some(sd)
        } else {
            None
        };

        let staged_swm = if let Some(mut sw) = next_swm {
            sw.gen = next_gen;
            if let Some(ref sd) = staged_sdir {
                sw.directory_gen = sd.directory_gen;
            }
            let raw = sw.encode().ok_or(TaError::StorageError)?;
            let to_b = !cur_manifest.active_side_is_b(ACTIVE_SIDE_SWM_BIT);
            write_and_verify_raw(storage, if to_b { V5_OBJ_SWM_B } else { V5_OBJ_SWM_A }, &raw)?;
            next_mask ^= ACTIVE_SIDE_SWM_BIT;
            next_hashes.swm_hash = sha256_bytes(&raw);
            Some(sw)
        } else {
            None
        };

        let staged_cold = if let Some(mut co) = next_cold {
            co.gen = next_gen;
            let raw = co.encode()?;
            let to_b = !cur_manifest.active_side_is_b(ACTIVE_SIDE_COLD_BIT);
            write_and_verify_raw(storage, if to_b { V5_OBJ_COLD_B } else { V5_OBJ_COLD_A }, &raw)?;
            next_mask ^= ACTIVE_SIDE_COLD_BIT;
            next_hashes.cold_hash = sha256_bytes(&raw);
            Some(co)
        } else {
            None
        };

        let next_manifest = ManifestV5 {
            gen: next_gen,
            init_id,
            active_sides_mask: next_mask,
            hashes: next_hashes,
        };
        let manifest_raw = next_manifest.encode().map_err(|_| TaError::StorageError)?;
        let next_manifest_b = !self.manifest_side_is_b;
        write_and_verify_raw(
            storage,
            if next_manifest_b { V5_OBJ_MANIFEST_B } else { V5_OBJ_MANIFEST_A },
            &manifest_raw,
        )?;

        let next_anchor = AnchorV5::active(next_gen, sha256_bytes(&manifest_raw))
            .map_err(|_| TaError::StorageError)?;
        let anchor_raw = next_anchor.encode().map_err(|_| TaError::StorageError)?;
        if let Err(e) = write_and_verify_raw(storage, V5_OBJ_ANCHOR, &anchor_raw) {
            self.poison_f3(PostSealFault::SnapshotOrRollbackMismatch, None);
            return Err(e);
        }

        if let (Some(b), Some(a)) = (before_writes, storage.estimated_rpmb_payload_frames()) {
            self.last_batch_est_rpmb_payload_frames = a.saturating_sub(b);
        }
        if let Some(v) = staged_vault {
            self.vault = Some(v);
            self.vault_hash = Some(next_hashes.vault_hash);
        }
        if let Some(sd) = staged_sdir {
            self.sdir = Some(sd);
            self.sdir_hash = Some(next_hashes.sdir_hash);
        }
        if let Some(sw) = staged_swm {
            self.swm = Some(sw);
            self.swm_hash = Some(next_hashes.swm_hash);
        }
        if let Some(co) = staged_cold {
            self.cold = Some(co);
            self.cold_hash = Some(next_hashes.cold_hash);
        }
        self.manifest = Some(next_manifest);
        self.manifest_side_is_b = next_manifest_b;
        self.anchor = Some(next_anchor);
        self.classification = DiskClassification::P5 { init_id, gen: next_gen };
        Ok(next_gen)
    }

    pub fn load_pcache<S: SecureStorage>(storage: &S, slot_id: u8) -> Result<Zeroizing<Vec<u8>>, TaError> {
        crate::v5_cache::load_pcache(storage, slot_id)
    }

    pub fn write_pcache<S: SecureStorage>(
        storage: &mut S,
        slot_id: u8,
        cache: &[u8],
    ) -> Result<(), TaError> {
        crate::v5_cache::write_pcache(storage, slot_id, cache)
    }

    pub fn save_ceremony<S: SecureStorage>(
        &mut self,
        storage: &mut S,
        mut ceremony: V25ProductionCeremony,
    ) -> Result<(), TaError> {
        ceremony.gen = self.ceremony.as_ref().map_or(1, |c| c.gen.saturating_add(1));
        let raw = ceremony.encode()?;
        let next_b = !self.ceremony_side_is_b;
        let id = if next_b { V5_OBJ_CEREMONY_B } else { V5_OBJ_CEREMONY_A };
        write_and_verify_raw(storage, id, &raw)?;
        self.ceremony = Some(ceremony);
        self.ceremony_side_is_b = next_b;
        Ok(())
    }

    pub fn wipe_ceremony_both_sides<S: SecureStorage>(
        &mut self,
        storage: &mut S,
        mut wiped: V25ProductionCeremony,
    ) -> Result<(), TaError> {
        wiped.gen = self.ceremony.as_ref().map_or(1, |c| c.gen.saturating_add(1));
        let raw = wiped.encode()?;
        write_and_verify_raw(storage, V5_OBJ_CEREMONY_A, &raw)?;
        write_and_verify_raw(storage, V5_OBJ_CEREMONY_B, &raw)?;
        self.ceremony = Some(wiped);
        Ok(())
    }

    pub fn status_response(&self) -> StatusResponseV25 {
        let mut slots = Vec::new();
        if let (Some(sdir), Some(swm), Some(cold)) = (&self.sdir, &self.swm, &self.cold) {
            for entry in &sdir.entries {
                let cold_slot = cold.slot(entry.slot_id);
                let dpa_strikes = cold_slot.map_or(0, |c| c.dpa_strikes);
                let handover_state = cold_slot
                    .map_or(SlotHandoverStateV25::NativeFresh, |c| c.handover_state.to_wire());
                let expected_source_device_pk =
                    cold_slot.and_then(|c| c.expected_source_device_pk);
                let next_leaf = swm.slot(entry.slot_id).map_or(0, |(mode, st)| match mode {
                    tz_v5::policy::Mode::Orbit => st.next,
                    tz_v5::policy::Mode::Fixed => st.general,
                });
                let xmss_pk = entry
                    .xmss_pk
                    .and_then(|arr| LeanXmssV25PublicKey::try_from_slice(&arr).ok());
                slots.push(ValidatorSlotSummaryV25 {
                    slot_id: entry.slot_id,
                    mode: entry.mode,
                    role: entry.role,
                    erc8517_account: entry.erc8517_account,
                    xmss_pk,
                    vrf_root: entry.vrf_root,
                    finalized: entry.xmss_finalized,
                    tombstoned: entry.tombstoned,
                    dpa_strikes,
                    next_leaf,
                    handover_state,
                    expected_source_device_pk,
                });
            }
        }
        let active_ceremony = self.ceremony.as_ref().map(|c| {
            let xmss_pk = if c.promoted {
                self.sdir
                    .as_ref()
                    .and_then(|sd| sd.entry(c.slot_u8()))
                    .and_then(|e| e.xmss_pk)
                    .map(LeanXmssV25PublicKey::from_bytes)
            } else {
                c.public_key()
            };
            CeremonyStatusV25 {
                slot_id: c.slot_id,
                next_chunk: c.next_chunk,
                subchunk_count: c.next_subchunk,
                chunk_count: c.next_chunk,
                finalized: c.final_root.is_some(),
                final_root: c.final_root,
                xmss_pk,
                promoted: c.promoted,
            }
        });
        let telemetry = Some(TaTelemetryV25 {
            resident_heap_bytes: 0,
            peak_heap_bytes: 0,
            peak_stack_bytes: 0,
            last_batch_est_rpmb_payload_frames: self.last_batch_est_rpmb_payload_frames,
        });
        StatusResponseV25 {
            boot_state: self.boot_state,
            storage_fault: self.storage_fault,
            init_id: self.init_id,
            manifest_gen: self.manifest.map_or(0, |m| m.gen),
            v25_admin_nonce: self.vault.as_ref().map_or(0, |v| v.admin_nonce),
            admin_xmss_last_leaves: self
                .vault
                .as_ref()
                .map_or_else(Vec::new, |v| v.admin_xmss_last_leaves.clone()),
            active_slot_count: self.active_slot_count() as u8,
            slots,
            active_ceremony,
            telemetry,
            device_attest_pk: self.vault.as_ref().map(VaultV5::device_attest_pk),
            import_x25519_pk: self.vault.as_ref().map(VaultV5::import_x25519_pk),
            has_import_pq_psk: self.vault.as_ref().is_some_and(|v| v.import_pq_psk.is_some()),
        }
    }
}
