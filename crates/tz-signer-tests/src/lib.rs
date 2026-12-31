//! Shared zero-mock test & benchmark harness utilities for `tz-eth-signer` V4.

pub mod bench_report;
#[cfg(feature = "legacy-v4-bench")]
pub mod bench_runners;
pub mod pq_helpers;
pub mod yaml_parsers;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ed25519_dalek::{Signer, SigningKey};
use tz_signer_core::crypto::admin_auth;
use tz_signer_core::{RawObjectState, SecureStorage, StorageSlot};
use tz_signer_wire::{
    AdminAction, AdminCommandEnvelope, AdminSignature, Bytes32, Bytes64, NetworkClass, Root,
};

pub use pq_helpers::{
    grind_least_c_single, grind_least_c_striped, vrf_witness_from_heap, warm_top_and_bottom,
    warm_tree_setup_parallel, warm_vrf_chunk, AtomicClock, FlatXmssTree,
};
pub use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};

/// Returns `<repo>/test-vectors`.
pub fn test_vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .join("test-vectors")
}

/// Returns `<repo>/test-vectors/<rel>`, failing hard if vectors are missing.
pub fn require_test_vector(rel: &str) -> PathBuf {
    let path = test_vectors_dir().join(rel);
    assert!(
        path.exists(),
        "missing official test vectors at '{}' — run `python3 scripts/fetch_vectors.py`",
        path.display()
    );
    path
}

pub fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let stripped = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    hex::decode(stripped).map_err(|e| format!("invalid hex '{s}': {e}"))
}

pub fn decode_fixed_hex<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let bytes = decode_hex(s)?;
    if bytes.len() != N {
        return Err(format!("expected {N} bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn parse_u256_le(dec: &str) -> Result<[u8; 32], String> {
    let s = dec.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid decimal u256: '{dec}'"));
    }
    let mut val = [0u8; 32];
    for b in s.bytes() {
        let mut carry = (b - b'0') as u16;
        for byte in &mut val {
            let acc = (*byte as u16) * 10 + carry;
            *byte = (acc & 0xff) as u8;
            carry = acc >> 8;
        }
        if carry != 0 {
            return Err(format!("u256 overflow for '{dec}'"));
        }
    }
    Ok(val)
}

/// Real 3-object disk-backed `SecureStorage` persisting `tz_signer_{vault,sdir,swm}_v4.bin`
/// via atomic temp+rename writes with per-slot commit counters and crash fault injection.
#[derive(Debug)]
pub struct FileBackedStorage {
    dir: PathBuf,
    pub vault_commits: u64,
    pub sdir_commits: u64,
    pub swm_commits: u64,
    pub raw_write_counter: u64,
    pub fail_next_commit: bool,
    pub fail_next_slot: Option<StorageSlot>,
    cleanup_on_drop: bool,
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

impl FileBackedStorage {
    pub fn new_temp(label: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("tz_v4_{label}_{}_{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp storage dir");
        Self {
            dir,
            vault_commits: 0,
            sdir_commits: 0,
            swm_commits: 0,
            raw_write_counter: 0,
            fail_next_commit: false,
            fail_next_slot: None,
            cleanup_on_drop: true,
        }
    }

    pub fn reopen_dir(dir: PathBuf, cleanup_on_drop: bool) -> Self {
        Self {
            dir,
            vault_commits: 0,
            sdir_commits: 0,
            swm_commits: 0,
            raw_write_counter: 0,
            fail_next_commit: false,
            fail_next_slot: None,
            cleanup_on_drop,
        }
    }

    pub fn dir(&self) -> PathBuf {
        self.dir.clone()
    }

    pub fn keep_on_drop(&mut self) {
        self.cleanup_on_drop = false;
    }

    pub fn slot_path(&self, slot: StorageSlot) -> PathBuf {
        let name = core::str::from_utf8(slot.object_id()).expect("utf8 object id");
        self.dir.join(format!("{name}.bin"))
    }

    pub fn raw_object_path(&self, object_id: &[u8]) -> PathBuf {
        let name = core::str::from_utf8(object_id).expect("utf8 raw object id");
        self.dir.join(format!("{name}.raw"))
    }
}

impl Drop for FileBackedStorage {
    fn drop(&mut self) {
        if self.cleanup_on_drop {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

impl SecureStorage for FileBackedStorage {
    type Error = std::io::Error;

    fn load_slot(&self, slot: StorageSlot) -> Result<Option<Vec<u8>>, Self::Error> {
        match fs::read(self.slot_path(slot)) {
            Ok(d) => Ok(Some(d)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn commit_slot(&mut self, slot: StorageSlot, data: &[u8]) -> Result<(), Self::Error> {
        if self.fail_next_commit {
            self.fail_next_commit = false;
            return Err(std::io::Error::other("injected commit failure"));
        }
        if self.fail_next_slot == Some(slot) {
            self.fail_next_slot = None;
            return Err(std::io::Error::other(format!("injected {slot:?} failure")));
        }
        let path = self.slot_path(slot);
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, data)?;
        if path.exists() {
            fs::remove_file(&path)?;
        }
        fs::rename(&tmp, &path)?;
        match slot {
            StorageSlot::Vault => self.vault_commits += 1,
            StorageSlot::SlashingDir => self.sdir_commits += 1,
            StorageSlot::SlashingWatermarks => self.swm_commits += 1,
        }
        self.raw_write_counter += 1;
        Ok(())
    }

    fn read_raw_object(&self, object_id: &[u8]) -> Result<RawObjectState, Self::Error> {
        match fs::read(self.raw_object_path(object_id)) {
            Ok(d) => Ok(RawObjectState::Present(d)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(RawObjectState::Missing),
            Err(e) => Err(e),
        }
    }

    fn write_raw_object(
        &mut self,
        object_id: &[u8],
        data: &[u8],
    ) -> Option<Result<(), Self::Error>> {
        if self.fail_next_commit {
            self.fail_next_commit = false;
            return Some(Err(std::io::Error::other("injected commit failure")));
        }
        let path = self.raw_object_path(object_id);
        let tmp = path.with_extension("tmp");
        let res = (|| -> Result<(), std::io::Error> {
            fs::write(&tmp, data)?;
            if path.exists() {
                fs::remove_file(&path)?;
            }
            fs::rename(&tmp, &path)?;
            self.raw_write_counter += 1;
            Ok(())
        })();
        Some(res)
    }

    fn delete_raw_object(&mut self, object_id: &[u8]) -> Option<Result<(), Self::Error>> {
        let path = self.raw_object_path(object_id);
        match fs::remove_file(&path) {
            Ok(()) => {
                self.raw_write_counter += 1;
                Some(Ok(()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(Ok(())),
            Err(e) => Some(Err(e)),
        }
    }

    fn estimated_rpmb_payload_frames(&self) -> Option<u64> {
        Some(self.raw_write_counter)
    }
}

pub fn ed25519_keypair(seed: Bytes32) -> (SigningKey, Bytes32) {
    let sk = SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key().to_bytes();
    (sk, pk)
}

pub type LegacySigner = dyn Fn(&Bytes32, u32) -> Vec<u8>;

/// Builds a real V4 M-of-N `AdminCommandEnvelope` (Ed25519 or Hybrid `Ed25519 + leanXMSS(leaf=nonce)`).
pub fn sign_admin_v4(
    signers: &[(u8, &SigningKey, Option<&LegacySigner>)],
    gvr: &Root,
    chain_id: u64,
    network_class: NetworkClass,
    nonce: u64,
    action: &AdminAction,
) -> AdminCommandEnvelope {
    let raw_action = postcard::to_allocvec(action).expect("encode AdminAction");
    let digest = admin_auth::compute_admin_signing_digest(gvr, chain_id, network_class, nonce, &raw_action);
    let signatures = signers
        .iter()
        .map(|&(signer_index, ed_sk, xmss_sk)| {
            let ed25519_sig: Bytes64 = ed_sk.sign(&digest).to_bytes();
            let xmss_sig = xmss_sk.map(|sk| {
                sk(&digest, u32::try_from(nonce).expect("u32 nonce"))
            });
            AdminSignature {
                signer_index,
                ed25519_sig,
                xmss_sig,
            }
        })
        .collect();
    AdminCommandEnvelope {
        nonce,
        raw_action,
        signatures,
    }
}
