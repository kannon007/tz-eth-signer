use ed25519_dalek::Signer as _;
use serde::{Deserialize, Serialize};
use tz_signer_core::crypto::admin_auth_v25::{
    compute_admin_signing_digest_v6, compute_init_id_v5_for_request, init_v25_xmss_message,
};
use tz_signer_wire::admin_auth_v25::{
    AdminActionV25, AdminCommandEnvelopeV25, AdminPolicyV25, AdminSignatureV25, InitRequestV25,
    InitStageV25,
};
use tz_signer_wire::pq_v25::{LeanXmssV25Signature, V5Mode, V25_PUBLIC_KEY_LEN};
use tz_signer_wire::{EpochLease, NetworkClass};

use crate::tee::{CHAIN_ID, FORK_VER, GVR};
use crate::v25_accept_v5_helpers::HybridAdmin;
use crate::v25_harness::{default_v25_policy, hex_prefixed};

/// Deterministic unique admin XMSS signature counts enforced at every QEMU acceptance phase.
pub const EXPECTED_F4_PROBE_SIGS: usize = 4;
pub const EXPECTED_BOARD_B_PREINIT_SIGS: usize = 2;
pub const EXPECTED_BOOT1_SIGS: usize = 37;
pub const EXPECTED_BOOT2_SIGS: usize = 69;
pub const EXPECTED_BOOT3_REVOKED_SIGS: usize = 71;
pub const EXPECTED_BOARD_C_REPLAY_SIGS: usize = 81;
pub const EXPECTED_HANDOVER_SIGS: usize = 105;
pub const EXPECTED_REBOOT_SIGS: usize = EXPECTED_HANDOVER_SIGS;

/// One recorded admin/init XMSS signature `(admin_xmss_pk, leaf, msg_digest)`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminSigLedgerEntry {
    pub admin_xmss_pk: Vec<u8>,
    pub leaf: u32,
    pub msg_digest: [u8; 32],
}

/// Cross-phase, cross-board admin XMSS signature uniqueness ledger.
///
/// Permits idempotent replay of the exact same `msg_digest` on the same `(admin_xmss_pk, leaf)`
/// (such as resumable `CMD_INIT_V25` S1..S5), and immediately panics if the same
/// `(admin_xmss_pk, leaf)` is ever used to sign a different `msg_digest`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AdminSigLedger {
    pub entries: Vec<AdminSigLedgerEntry>,
}

impl AdminSigLedger {
    pub fn digest_msg40(msg40: &[u8; 40]) -> [u8; 32] {
        keccak256_v25::hash(msg40)
    }

    pub fn try_record(
        &mut self,
        admin_xmss_pk: &[u8; V25_PUBLIC_KEY_LEN],
        leaf: u32,
        msg_digest: [u8; 32],
    ) -> Result<bool, String> {
        if let Some(existing) = self
            .entries
            .iter()
            .find(|e| e.admin_xmss_pk.as_slice() == admin_xmss_pk && e.leaf == leaf)
        {
            if existing.msg_digest != msg_digest {
                return Err(format!(
                    "XMSS ADMIN LEAF REUSE VIOLATION: pk={} leaf={} already signed msg_digest={} and attempted different msg_digest={}",
                    hex_prefixed(admin_xmss_pk),
                    leaf,
                    hex_prefixed(&existing.msg_digest),
                    hex_prefixed(&msg_digest),
                ));
            }
            return Ok(false);
        }
        self.entries.push(AdminSigLedgerEntry {
            admin_xmss_pk: admin_xmss_pk.to_vec(),
            leaf,
            msg_digest,
        });
        Ok(true)
    }

    pub fn record(&mut self, admin_xmss_pk: &[u8; V25_PUBLIC_KEY_LEN], leaf: u32, msg_digest: [u8; 32]) {
        if let Err(err) = self.try_record(admin_xmss_pk, leaf, msg_digest) {
            panic!("{err}");
        }
    }

    pub fn merge_from(&mut self, other: &AdminSigLedger) {
        other.verify_all_unique().unwrap_or_else(|e| {
            panic!("FATAL invalid source AdminSigLedger in merge_from: {e}")
        });
        for e in &other.entries {
            let pk: [u8; V25_PUBLIC_KEY_LEN] = e
                .admin_xmss_pk
                .as_slice()
                .try_into()
                .expect("40B admin xmss pk in merge_from");
            let inserted = self.try_record(&pk, e.leaf, e.msg_digest).unwrap_or_else(|err| {
                panic!("FATAL cross-board AdminSigLedger merge collision: {err}")
            });
            assert!(
                inserted,
                "FATAL duplicate entry during cross-board AdminSigLedger merge for leaf {}",
                e.leaf
            );
        }
    }

    pub fn verify_all_unique(&self) -> Result<(), String> {
        let mut checked = AdminSigLedger::default();
        for (idx, e) in self.entries.iter().enumerate() {
            let pk: [u8; V25_PUBLIC_KEY_LEN] = e.admin_xmss_pk.as_slice().try_into().map_err(|_| {
                format!(
                    "ledger entry[{idx}] has invalid admin_xmss_pk length {} (expected {V25_PUBLIC_KEY_LEN})",
                    e.admin_xmss_pk.len()
                )
            })?;
            let inserted = checked.try_record(&pk, e.leaf, e.msg_digest)?;
            if !inserted {
                return Err(format!(
                    "duplicate ledger entry[{idx}] for pk={} leaf={} inflating ledger count",
                    hex_prefixed(&pk),
                    e.leaf
                ));
            }
        }
        Ok(())
    }

    pub fn verify_phase_exact(&self, phase: &str, expected: usize) -> Result<usize, String> {
        self.verify_all_unique()
            .map_err(|e| format!("{phase}: {e}"))?;
        let actual = self.entries.len();
        if actual != expected {
            return Err(format!(
                "{phase}: expected exactly {expected} unique admin XMSS signatures, got {actual}"
            ));
        }
        Ok(actual)
    }
}

/// Fatal hard-stop assertion verifying uniqueness and exact signature count for a QEMU phase.
pub fn assert_phase_ledger(ledger: &AdminSigLedger, phase: &str, expected: usize) -> usize {
    ledger
        .verify_phase_exact(phase, expected)
        .unwrap_or_else(|e| panic!("FATAL admin XMSS signature ledger verification failed: {e}"))
}

/// Merges `phase_ledger` into the cumulative cross-phase global ledger persisted alongside
/// `state_path` (`v5-global-admin-ledger.json`), panicking immediately if ANY `(admin_xmss_pk, leaf)`
/// across phases 3a..3g ever signed two different `msg_digest` values.
pub fn merge_into_global_ledger(
    state_path: &str,
    phase: &str,
    phase_ledger: &AdminSigLedger,
) -> usize {
    use std::fs;
    use std::path::Path;
    phase_ledger
        .verify_all_unique()
        .unwrap_or_else(|e| panic!("FATAL {phase} invalid phase ledger: {e}"));
    let path = Path::new(state_path)
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("v5-global-admin-ledger.json");
    let mut global = match fs::read(&path) {
        Ok(raw) => serde_json::from_slice::<AdminSigLedger>(&raw)
            .unwrap_or_else(|e| panic!("FATAL corrupt global admin ledger '{}': {e}", path.display())),
        Err(_) => AdminSigLedger::default(),
    };
    global
        .verify_all_unique()
        .unwrap_or_else(|e| panic!("FATAL corrupt prior global admin ledger: {e}"));
    for e in &phase_ledger.entries {
        let pk: [u8; V25_PUBLIC_KEY_LEN] = e
            .admin_xmss_pk
            .as_slice()
            .try_into()
            .expect("40B admin xmss pk");
        global
            .try_record(&pk, e.leaf, e.msg_digest)
            .unwrap_or_else(|err| panic!("FATAL global cross-phase XMSS leaf collision in {phase}: {err}"));
    }
    global
        .verify_all_unique()
        .unwrap_or_else(|e| panic!("FATAL global admin ledger post-merge verify ({phase}): {e}"));
    fs::write(&path, serde_json::to_vec(&global).unwrap())
        .unwrap_or_else(|e| panic!("FATAL write global admin ledger '{}': {e}", path.display()));
    global.entries.len()
}

/// Domain-separated admin identities for Phase 3a F4 refusal probe (never shared with Board A/B).
pub fn make_f4_probe_admins() -> Vec<HybridAdmin> {
    vec![
        HybridAdmin::generate([0x51; 32], [0x81; 32]),
        HybridAdmin::generate([0x52; 32], [0x82; 32]),
        HybridAdmin::generate([0x53; 32], [0x83; 32]),
    ]
}

/// Domain-separated admin identities for Board A (`v5-boot1`, `v5-boot2`, `v5-boot3-revoked`).
pub fn make_board_a_admins() -> Vec<HybridAdmin> {
    vec![
        HybridAdmin::generate([0x61; 32], [0x71; 32]),
        HybridAdmin::generate([0x62; 32], [0x72; 32]),
        HybridAdmin::generate([0x63; 32], [0x73; 32]),
    ]
}

/// Domain-separated admin identities for replacement Board B (`v5-board-b-preinit`, `v5-boot4-handover*`).
pub fn make_board_b_admins() -> Vec<HybridAdmin> {
    vec![
        HybridAdmin::generate([0xB1; 32], [0xC1; 32]),
        HybridAdmin::generate([0xB2; 32], [0xC2; 32]),
        HybridAdmin::generate([0xB3; 32], [0xC3; 32]),
    ]
}

/// Domain-separated admin identities for third Board C replay probe (`v5-board-c-replay`).
pub fn make_board_c_admins() -> Vec<HybridAdmin> {
    vec![
        HybridAdmin::generate([0xD1; 32], [0xE1; 32]),
        HybridAdmin::generate([0xD2; 32], [0xE2; 32]),
        HybridAdmin::generate([0xD3; 32], [0xE3; 32]),
    ]
}

/// Asserts every admin Ed25519 and leanXMSS public key in `b_admins` is distinct from all
/// keys in Board A (`a_ed_pks`, `a_xmss_pks`).
pub fn assert_disjoint_admin_sets(
    label_a: &str,
    a_ed_pks: &[[u8; 32]],
    a_xmss_pks: &[Vec<u8>],
    label_b: &str,
    b_admins: &[HybridAdmin],
) {
    assert!(!a_ed_pks.is_empty() && a_ed_pks.len() == a_xmss_pks.len());
    assert!(!b_admins.is_empty());
    for (bi, b) in b_admins.iter().enumerate() {
        let b_ed = b.ed_signing_key().verifying_key().to_bytes();
        for (ai, a_ed) in a_ed_pks.iter().enumerate() {
            assert_ne!(
                &b_ed, a_ed,
                "{label_b} admin[{bi}] Ed25519 pk collides with {label_a} admin[{ai}]"
            );
        }
        for (ai, a_xmss) in a_xmss_pks.iter().enumerate() {
            assert_ne!(
                &b.xmss_pk, a_xmss,
                "{label_b} admin[{bi}] XMSS pk collides with {label_a} admin[{ai}]"
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn make_hybrid_init_v25_req(
    admins: &mut [HybridAdmin],
    quorum_indices: &[usize],
    mode: V5Mode,
    max_epoch: u64,
    stage: InitStageV25,
    expected_init_id: Option<[u8; 32]>,
    advance_leaves: bool,
    ledger: &mut AdminSigLedger,
) -> InitRequestV25 {
    let admin_policy = AdminPolicyV25 {
        threshold: quorum_indices.len() as u8,
        signers: admins.iter().map(HybridAdmin::to_admin_key).collect(),
    };
    let mut req = InitRequestV25 {
        genesis_validators_root: GVR,
        genesis_fork_version: FORK_VER,
        chain_id: CHAIN_ID,
        network_class: NetworkClass::Mainnet,
        slots_per_epoch: 32,
        mode,
        epoch_lease: EpochLease { min_epoch: 0, max_epoch },
        admin_policy,
        policy: default_v25_policy(),
        stage,
        expected_init_id,
        admin_signatures: Vec::new(),
        pq_psk: None,
    };
    let init_id = compute_init_id_v5_for_request(&req).expect("compute TZ-INIT-ID-V5");
    let xmss_msg = init_v25_xmss_message(&init_id);
    for &idx in quorum_indices {
        let leaf = admins[idx].next_leaf;
        let ed_sig = admins[idx].ed_signing_key().sign(&init_id).to_bytes();
        let xmss_sig = admins[idx].sign_xmss_at(&xmss_msg, leaf, ledger);
        req.admin_signatures.push(AdminSignatureV25 {
            signer_index: idx as u8,
            ed25519_sig: ed_sig,
            xmss_sig: Some(xmss_sig),
        });
        if advance_leaves {
            admins[idx].next_leaf = leaf + 1;
        }
    }
    req
}

#[allow(clippy::too_many_arguments)]
pub fn make_hybrid_admin_env_v25(
    dev_pk: &[u8; 32],
    init_id: &[u8; 32],
    admins: &mut [HybridAdmin],
    quorum_indices: &[usize],
    nonce: u64,
    action: &AdminActionV25,
    ledger: &mut AdminSigLedger,
) -> AdminCommandEnvelopeV25 {
    let raw_action = postcard::to_allocvec(action).expect("encode v25 admin action");
    let digest = compute_admin_signing_digest_v6(
        dev_pk,
        init_id,
        &GVR,
        CHAIN_ID,
        NetworkClass::Mainnet,
        nonce,
        &raw_action,
    );
    let mut msg40 = [0u8; 40];
    msg40[..32].copy_from_slice(&digest);
    msg40[32..].copy_from_slice(&nonce.to_be_bytes());
    let mut signatures = Vec::with_capacity(quorum_indices.len());
    for &idx in quorum_indices {
        let leaf = admins[idx].next_leaf;
        let ed_sig = admins[idx].ed_signing_key().sign(&digest).to_bytes();
        let xmss_sig = admins[idx].sign_xmss_at(&msg40, leaf, ledger);
        signatures.push(AdminSignatureV25 {
            signer_index: idx as u8,
            ed25519_sig: ed_sig,
            xmss_sig: Some(xmss_sig),
        });
        admins[idx].next_leaf = leaf + 1;
    }
    AdminCommandEnvelopeV25 { nonce, raw_action, signatures }
}

/// Negative admin leaf-replay envelope: `replay_signer` attaches a previously-issued XMSS sig
/// (never double-signing a leaf!) while `fresh_signer` signs normally and records in `ledger`.
#[allow(clippy::too_many_arguments)]
pub fn make_replayed_xmss_admin_env_v25(
    dev_pk: &[u8; 32],
    init_id: &[u8; 32],
    admins: &mut [HybridAdmin],
    replay_signer: usize,
    reused_xmss_sig: LeanXmssV25Signature,
    fresh_signer: usize,
    nonce: u64,
    action: &AdminActionV25,
    ledger: &mut AdminSigLedger,
) -> AdminCommandEnvelopeV25 {
    let raw_action = postcard::to_allocvec(action).expect("encode v25 admin action");
    let digest = compute_admin_signing_digest_v6(
        dev_pk,
        init_id,
        &GVR,
        CHAIN_ID,
        NetworkClass::Mainnet,
        nonce,
        &raw_action,
    );
    let mut msg40 = [0u8; 40];
    msg40[..32].copy_from_slice(&digest);
    msg40[32..].copy_from_slice(&nonce.to_be_bytes());
    let ed_replay = admins[replay_signer].ed_signing_key().sign(&digest).to_bytes();
    let fresh_leaf = admins[fresh_signer].next_leaf;
    let ed_fresh = admins[fresh_signer].ed_signing_key().sign(&digest).to_bytes();
    let xmss_fresh = admins[fresh_signer].sign_xmss_at(&msg40, fresh_leaf, ledger);
    admins[fresh_signer].next_leaf = fresh_leaf + 1;
    AdminCommandEnvelopeV25 {
        nonce,
        raw_action,
        signatures: vec![
            AdminSignatureV25 {
                signer_index: replay_signer as u8,
                ed25519_sig: ed_replay,
                xmss_sig: Some(reused_xmss_sig),
            },
            AdminSignatureV25 {
                signer_index: fresh_signer as u8,
                ed25519_sig: ed_fresh,
                xmss_sig: Some(xmss_fresh),
            },
        ],
    }
}
