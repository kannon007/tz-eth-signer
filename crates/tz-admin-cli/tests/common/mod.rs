#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]
#![allow(dead_code)]

//! Shared zero-mock fixtures for `tz-admin-cli` V5 integration tests.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use clap::Parser;
use serde_json::{json, Value};
use tz_admin_cli::cli::{AdminAuthArgs, Cli, Command, TransportArgs};
use tz_admin_cli::cli_v25::{V25ExportEip8559Args, V25ImportEip8559Args, V25InitArgs, V25PqPskArgs};
use tz_admin_cli::client::write_private_file_atomic;
use tz_admin_cli::commands::execute;
use tz_admin_cli::v25_admin_signer::generate_v25_admin_keyfile;
use tz_signer_core::crypto::xmss_v25;
use tz_signer_core::offline_v5::handover::{
    compute_handover_attestation_digest, compute_target_bound_transfer_id, Closed,
    HandoverAttestationInput,
};
use tz_signer_core::SignerEngine;
use tz_signer_http::api_types::{encode_hex_0x, parse_hex_fixed};
use tz_signer_http::transport::{InProcessTransport, TeeError, TeeTransport, DEFAULT_TA_UUID};
use tz_signer_wire::pq_v25::{LeanXmssV25PublicKey, V25ConsensusDuty};
use tz_signer_wire::pq_v25_ext::{SignV25Request, ValidatorTargetV25};
use tz_signer_wire::{
    BeaconBlockHeader, Fork, ForkInfo, CMD_ADMIN_V25, CMD_EIP8559_EXPORT_V25,
    CMD_EIP8559_IMPORT_V25, CMD_STATUS_V25,
};
use tz_test_support::{DeterministicTestRng, MemoryStorage, TestMonotonicClock};

pub const GVR_BYTES: [u8; 32] = [0x4b; 32];
pub const GVR_HEX: &str = "0x4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b";
pub const GFV_HEX: &str = "0x00000000";
pub const CAPELLA_FV_HEX: &str = "0x03000000";
pub const FEE_RECIP: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

pub fn dummy_targs() -> TransportArgs {
    TransportArgs {
        http_url: None, ca_cert: None, client_cert: None, client_key: None,
        tee: false, ta_uuid: DEFAULT_TA_UUID.into(),
    }
}

pub fn run_cli(tr: Option<&dyn TeeTransport>, args: &[&str]) -> Result<Value, String> {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push("tz-admin-cli");
    argv.extend_from_slice(args);
    let parsed = Cli::try_parse_from(&argv)
        .unwrap_or_else(|e| panic!("clap parse failed for {argv:?}: {e}"));
    execute(parsed.command, tr)
}

pub struct CountingTransport {
    pub inner: InProcessTransport<MemoryStorage, DeterministicTestRng, TestMonotonicClock>,
    pub total_calls: AtomicUsize,
    pub status_calls: AtomicUsize,
    pub admin_calls: AtomicUsize,
    pub export_calls: AtomicUsize,
    pub import_calls: AtomicUsize,
    pub fail_import_on_call: AtomicUsize,
    pub sabotage_out_dir_after_export: Mutex<Option<PathBuf>>,
}

impl CountingTransport {
    pub fn new(seed: [u8; 32]) -> Self {
        let eng = SignerEngine::open(
            MemoryStorage::new(),
            DeterministicTestRng::new(seed),
            TestMonotonicClock::new(100_000),
        )
        .unwrap();
        Self {
            inner: InProcessTransport::new(eng),
            total_calls: AtomicUsize::new(0),
            status_calls: AtomicUsize::new(0),
            admin_calls: AtomicUsize::new(0),
            export_calls: AtomicUsize::new(0),
            import_calls: AtomicUsize::new(0),
            fail_import_on_call: AtomicUsize::new(0),
            sabotage_out_dir_after_export: Mutex::new(None),
        }
    }

    pub fn reset(&self) {
        self.total_calls.store(0, Ordering::SeqCst);
        self.status_calls.store(0, Ordering::SeqCst);
        self.admin_calls.store(0, Ordering::SeqCst);
        self.export_calls.store(0, Ordering::SeqCst);
        self.import_calls.store(0, Ordering::SeqCst);
    }

    pub fn counts(&self) -> (usize, usize, usize, usize) {
        (
            self.total_calls.load(Ordering::SeqCst),
            self.status_calls.load(Ordering::SeqCst),
            self.export_calls.load(Ordering::SeqCst),
            self.import_calls.load(Ordering::SeqCst),
        )
    }
}

impl TeeTransport for CountingTransport {
    fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
        self.total_calls.fetch_add(1, Ordering::SeqCst);
        match cmd_id {
            CMD_STATUS_V25 => { self.status_calls.fetch_add(1, Ordering::SeqCst); }
            CMD_ADMIN_V25 => { self.admin_calls.fetch_add(1, Ordering::SeqCst); }
            CMD_EIP8559_EXPORT_V25 => { self.export_calls.fetch_add(1, Ordering::SeqCst); }
            CMD_EIP8559_IMPORT_V25 => {
                let n = self.import_calls.fetch_add(1, Ordering::SeqCst) + 1;
                let fail_at = self.fail_import_on_call.load(Ordering::SeqCst);
                if fail_at != 0 && n == fail_at {
                    return Err(TeeError("simulated transport drop on 2nd slot".into()));
                }
            }
            _ => {}
        }
        let resp = self.inner.invoke(cmd_id, input_frame)?;
        if cmd_id == CMD_EIP8559_EXPORT_V25 {
            if let Some(dir_path) = self.sabotage_out_dir_after_export.lock().unwrap().take() {
                fs::create_dir_all(&dir_path).unwrap();
            }
        }
        Ok(resp)
    }
}

pub fn init_board_opts(
    dir: &Path, name: &str, pq: bool, log_h: u8, rng: [u8; 32], max_epoch: u64, allow_exit: bool,
) -> (CountingTransport, AdminAuthArgs, String, Value) {
    let kpath = dir.join(name);
    let key = generate_v25_admin_keyfile(&kpath, pq, log_h, false).unwrap();
    let signer = format!("0:file:{}", kpath.display());
    let auth = AdminAuthArgs {
        signers: vec![signer.clone()], nonce: None, confirm_xmss_leaf_jump: Vec::new(),
    };
    let tr = CountingTransport::new(rng);
    execute(
        Command::V25Init(V25InitArgs {
            gvr: GVR_HEX.into(), gfv: GFV_HEX.into(), chain_id: 1, network: "mainnet".into(),
            preset: "mainnet".into(), mode: "orbit".into(), threshold: 1,
            v25_admin_keys: vec![key["admin_key_spec"].as_str().unwrap().into()],
            min_epoch: 0, max_epoch, fee_recipients: vec![FEE_RECIP.into()],
            allow_any_fee_recipient: false, max_gas_limit: 36_000_000,
            capella_fork_version: Some(CAPELLA_FV_HEX.into()), allow_voluntary_exit: allow_exit,
            allow_deposit: false, allow_builder_request_auth: false, genesis_time: None,
            stage: "full".into(), expected_init_id: None,
            pq_psk_args: V25PqPskArgs { pq_psk_file: None, pq_psk_stdin: false },
            auth: auth.clone(), transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    let st = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr)).unwrap();
    (tr, auth, signer, st)
}

pub fn init_pq_board(dir: &Path, name: &str, rng: [u8; 32]) -> (CountingTransport, AdminAuthArgs, String, Value) {
    init_board_opts(dir, name, true, 6, rng, 500, true)
}

pub fn init_default_board(dir: &Path, name: &str, log_h: u8, rng: [u8; 32]) -> (CountingTransport, String, Value) {
    let kpath = dir.join(name);
    let key = generate_v25_admin_keyfile(&kpath, true, log_h, false).unwrap();
    let kspec = key["admin_key_spec"].as_str().unwrap().to_string();
    let signer = format!("0:file:{}", kpath.display());
    let tr = CountingTransport::new(rng);
    let init = run_cli(Some(&tr), &[
        "v25-init", "--gvr", GVR_HEX, "--v25-admin-key", &kspec,
        "--fee-recipient", FEE_RECIP, "--signer", &signer, "--tee",
    ]).unwrap();
    assert_eq!(init["boot_state"], "P5Sealed");
    let st = run_cli(Some(&tr), &["v25-status", "--tee"]).unwrap();
    (tr, signer, st)
}

pub fn admin_last_leaf(tr: &CountingTransport) -> Option<u64> {
    execute(Command::V25Status { transport: dummy_targs() }, Some(tr))
        .unwrap()["admin_xmss_last_leaves"][0]
        .as_u64()
}

pub fn save_slot_seeds(tr: &CountingTransport, dir: &Path, slot_id: u8) -> (PathBuf, Option<PathBuf>) {
    let (seed, vrf) = tr.inner.with_engine(|e| {
        let s = e.v5_store().vault.as_ref().unwrap().slot(slot_id).unwrap();
        (s.xmss_seed.unwrap(), s.vrf_seed)
    });
    let sp = dir.join(format!("slot{slot_id}_seed.hex"));
    write_private_file_atomic(&sp, encode_hex_0x(&seed).as_bytes()).unwrap();
    let vp = vrf.map(|vs| {
        let p = dir.join(format!("slot{slot_id}_vrf.hex"));
        write_private_file_atomic(&p, encode_hex_0x(&vs).as_bytes()).unwrap();
        p
    });
    (sp, vp)
}

pub fn export_args(
    slot_id: Option<u8>, freeze: bool, tpk: Option<String>, tsf: Option<PathBuf>,
    tnonce: Option<String>, out: Option<PathBuf>, auth: &AdminAuthArgs,
) -> V25ExportEip8559Args {
    V25ExportEip8559Args {
        slot_id, freeze_for_handover: freeze, all_active_slots: false, reexport_frozen: false,
        target_device_pk: tpk, target_status_file: tsf, target_nonce: tnonce, out,
        signers: auth.signers.clone(), nonce: auth.nonce,
        confirm_xmss_leaf_jump: auth.confirm_xmss_leaf_jump.clone(), transport: dummy_targs(),
    }
}

pub fn import_args(file: PathBuf, slot_id: Option<u8>, auth: &AdminAuthArgs) -> V25ImportEip8559Args {
    V25ImportEip8559Args {
        file, slot_id, all_slots: false, transfer_id: None, expected_source_device_pk: None,
        allow_unfrozen_merge: false, require_tombstone: true, confirm_signer_stopped: false,
        expect_all_locked_unlocked: false, auth: auth.clone(), transport: dummy_targs(),
    }
}

pub fn block_sign_req(slot_id: u8, leaf: u32, block_slot: u64, root_byte: u8) -> SignV25Request {
    SignV25Request {
        target: ValidatorTargetV25::Slot(slot_id),
        leaf_index: Some(leaf),
        duty: V25ConsensusDuty::BlockProposal {
            fork_info: ForkInfo {
                fork: Fork { previous_version: [0; 4], current_version: [0; 4], epoch: 0 },
                genesis_validators_root: GVR_BYTES,
            },
            header: BeaconBlockHeader {
                slot: block_slot, proposer_index: 0, parent_root: [0x11; 32],
                state_root: [0x22; 32], body_root: [root_byte; 32],
            },
        },
        upper_path: None,
    }
}

pub fn sign_and_verify_block(
    tr: &CountingTransport, pk_hex: &str, slot_id: u8, leaf: u32, block_slot: u64, root_byte: u8,
) {
    let pk = LeanXmssV25PublicKey::try_from_slice(&hex::decode(pk_hex.trim_start_matches("0x")).unwrap()).unwrap();
    let resp = tr.inner.with_engine(|e| e.handle_sign_v25(&block_sign_req(slot_id, leaf, block_slot, root_byte))).unwrap();
    assert_eq!(resp.leaf_index, leaf);
    xmss_v25::verify(&pk, &resp.signing_message.try_to_array().unwrap(), &resp.signature).expect("real leanXMSS v0.25 verify");
}

pub fn build_handover_doc(schema_val: Option<Value>, src_pk: [u8; 32], tgt_pk: [u8; 32]) -> Value {
    let nonce = [0x33u8; 32];
    let tid = compute_target_bound_transfer_id(&tgt_pk, &nonce).unwrap();
    let gvr = parse_hex_fixed::<32>(GVR_HEX, "gvr").unwrap();
    let mut closed = Closed::default();
    closed.import(&[(0, 1)]).unwrap();
    let receipt = [0x77; 48];
    let h_digest = compute_handover_attestation_digest(&HandoverAttestationInput {
        profile: "optee-rpmb-v5", genesis_validators_root: gvr, xmss_pk: [0x44; 40],
        closed: &closed, signed_blocks: &[], signed_attestations: &[],
        source_device_pk: src_pk, transfer_id: Some(tid), revocation_receipt: receipt,
    }).unwrap();
    let mut att = serde_json::Map::new();
    if let Some(v) = schema_val { att.insert("attest_schema_version".into(), v); }
    att.insert("profile".into(), json!("optee-rpmb-v5"));
    att.insert("source_device_id".into(), json!(encode_hex_0x(&src_pk)));
    att.insert("target_binding".into(), json!({
        "target_device_pk": encode_hex_0x(&tgt_pk),
        "target_nonce": encode_hex_0x(&nonce),
        "transfer_id": encode_hex_0x(&tid),
    }));
    att.insert("revocation_receipt".into(), json!(encode_hex_0x(&receipt)));
    att.insert("evidence".into(), json!({
        "source_init_id": encode_hex_0x(&[0x55; 32]), "source_anchor_gen": "5",
        "source_manifest_hash": encode_hex_0x(&[0x66; 32]),
        "handover_digest": encode_hex_0x(&h_digest), "signature": encode_hex_0x(&[0x88; 64]),
    }));
    json!({
        "metadata": { "interchange_format_version": "6", "genesis_validators_root": GVR_HEX },
        "data": [{
            "pubkey": encode_hex_0x(&[0x44; 40]),
            "used_leaf_ranges": [{"first": "0", "last": "1"}],
            "signed_blocks": [], "signed_attestations": [],
            "source_frozen": true, "handover_attestation": Value::Object(att),
        }]
    })
}

pub struct FailOnWrite;
impl Write for FailOnWrite {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "simulated stderr EPIPE"))
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

pub struct FailOnFlush { pub buf: Vec<u8> }
impl Write for FailOnFlush {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> { self.buf.extend_from_slice(data); Ok(data.len()) }
    fn flush(&mut self) -> io::Result<()> { Err(io::Error::other("simulated stderr flush I/O error")) }
}
