#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Round 2 Wave 1 CLI hardening tests:
//! - P1-2: Mandatory `--out` on `--freeze-for-handover` (0 SMC), unwritable/dir precheck (0 SMC),
//!   atomic write + post-freeze write error complete JSON stderr fallback
//! - P1-6: Builder empty-watermark export/import enforcement, active non-frozen export CLI gate,
//!   and `--confirm-signer-stopped` gate on active unlocked slots

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use ed25519_dalek::SigningKey;
use serde_json::json;
use tz_admin_cli::cli::{AdminAuthArgs, Command, TransportArgs};
use tz_admin_cli::cli_v25::{
    V25ExportEip8559Args, V25GenerateArgs, V25ImportEip8559Args, V25InitArgs, V25SlotAdminArgs,
};
use tz_admin_cli::commands::execute;
use tz_admin_cli::eip8559_v6_json::{
    parse_eip8559_v6_json, persist_eip8559_export_output, FROZEN_HANDOVER_STDERR_BEGIN,
    FROZEN_HANDOVER_STDERR_END,
};
use tz_admin_cli::v25_admin_signer::generate_v25_admin_keyfile;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::SignerEngine;
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::{InProcessTransport, TeeError, TeeTransport, DEFAULT_TA_UUID};
use tz_signer_wire::{CMD_EIP8559_EXPORT_V25, CMD_EIP8559_IMPORT_V25};

const GVR_HEX: &str = "0x4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b";

fn dummy_targs() -> TransportArgs {
    TransportArgs {
        http_url: None,
        ca_cert: None,
        client_cert: None,
        client_key: None,
        tee: false,
        ta_uuid: DEFAULT_TA_UUID.into(),
    }
}

struct CountingTransport<T: TeeTransport> {
    inner: T,
    total_calls: AtomicUsize,
    export_calls: AtomicUsize,
    import_calls: AtomicUsize,
    sabotage_out_dir_after_export: Mutex<Option<PathBuf>>,
}

impl<T: TeeTransport> CountingTransport<T> {
    fn new(inner: T) -> Self {
        Self {
            inner,
            total_calls: AtomicUsize::new(0),
            export_calls: AtomicUsize::new(0),
            import_calls: AtomicUsize::new(0),
            sabotage_out_dir_after_export: Mutex::new(None),
        }
    }
    fn reset_counts(&self) {
        self.total_calls.store(0, Ordering::SeqCst);
        self.export_calls.store(0, Ordering::SeqCst);
        self.import_calls.store(0, Ordering::SeqCst);
    }
}

impl<T: TeeTransport> TeeTransport for CountingTransport<T> {
    fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
        self.total_calls.fetch_add(1, Ordering::SeqCst);
        if cmd_id == CMD_EIP8559_EXPORT_V25 {
            self.export_calls.fetch_add(1, Ordering::SeqCst);
        } else if cmd_id == CMD_EIP8559_IMPORT_V25 {
            self.import_calls.fetch_add(1, Ordering::SeqCst);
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

fn setup_v5_cli(
    tmp: &tempfile::TempDir,
) -> (
    CountingTransport<InProcessTransport<MemoryStorage, DeterministicTestRng, TestMonotonicClock>>,
    AdminAuthArgs,
) {
    let k0_path = tmp.path().join("admin0.json");
    let k0 = generate_v25_admin_keyfile(&k0_path, false, 4, false).unwrap();
    let auth = AdminAuthArgs {
        signers: vec![format!("0:file:{}", k0_path.display())],
        nonce: None,
    };
    let eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([0xC1; 32]),
        TestMonotonicClock::new(100_000),
    )
    .unwrap();
    let tr = CountingTransport::new(InProcessTransport::new(eng));
    execute(
        Command::V25Init(V25InitArgs {
            gvr: GVR_HEX.into(),
            gfv: "0x00000000".into(),
            chain_id: 1,
            network: "mainnet".into(),
            preset: "mainnet".into(),
            mode: "orbit".into(),
            threshold: 1,
            v25_admin_keys: vec![k0["admin_key_spec"].as_str().unwrap().into()],
            min_epoch: 0,
            max_epoch: 500,
            fee_recipients: vec!["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()],
            allow_any_fee_recipient: false,
            max_gas_limit: 36_000_000,
            capella_fork_version: Some("0x03000000".into()),
            allow_voluntary_exit: true,
            allow_deposit: false,
            allow_builder_request_auth: false,
            genesis_time: None,
            stage: "full".into(),
            expected_init_id: None,
            pq_psk_file: None,
            pq_psk_stdin: false,
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    (tr, auth)
}

#[test]
fn p1_2_freeze_requires_out_prechecks_writability_and_falls_back_to_stderr() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr, auth) = setup_v5_cli(&tmp);

    execute(
        Command::V25Generate(V25GenerateArgs {
            slot_id: 0,
            log_lifetime: 4,
            mode: "orbit".into(),
            role: "validator".into(),
            erc8517_account: Some(0),
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();

    let target_pk = encode_hex_0x(&SigningKey::from_bytes(&[0xD2; 32]).verifying_key().to_bytes());
    // 1. --freeze-for-handover without --out -> 0 SMC sent!
    tr.reset_counts();
    let err = execute(
        Command::V25ExportEip8559(V25ExportEip8559Args {
            slot_id: 0,
            freeze_for_handover: true,
            target_device_pk: Some(target_pk.clone()), target_status_file: None,
            target_nonce: None,
            out: None,
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap_err();
    assert!(err.contains("--out"), "unexpected err: {err}");
    assert_eq!(tr.total_calls.load(Ordering::SeqCst), 0);

    // 2. --out pointing to existing directory OR nonexistent parent directory -> 0 SMC sent!
    for bad_out in [
        tmp.path().to_path_buf(),
        tmp.path().join("no_such_subdir").join("frozen.json"),
    ] {
        tr.reset_counts();
        assert!(execute(
            Command::V25ExportEip8559(V25ExportEip8559Args {
                slot_id: 0,
                freeze_for_handover: true,
                target_device_pk: Some(target_pk.clone()), target_status_file: None,
                target_nonce: None,
                out: Some(bad_out),
                auth: auth.clone(),
                transport: dummy_targs(),
            }),
            Some(&tr),
        )
        .is_err());
        assert_eq!(tr.total_calls.load(Ordering::SeqCst), 0);
    }

    // 3. Direct unit check of persist_eip8559_export_output stderr fallback markers & JSON integrity.
    let sample_json = json!({
        "metadata": {
            "interchange_format_version": "6",
            "genesis_validators_root": GVR_HEX
        },
        "data": [{
            "pubkey": format!("0x{}", "11".repeat(40)),
            "used_leaf_ranges": [{"first": "0", "last": "0"}],
            "signed_blocks": [],
            "signed_attestations": []
        }]
    })
    .to_string();
    let mut captured_err = Vec::new();
    let fb_err = persist_eip8559_export_output(
        &tmp.path().join("frozen.json"),
        &sample_json,
        true,
        |_p, _d| Err("simulated ENOSPC".into()),
        &mut captured_err,
    )
    .unwrap_err();
    assert!(fb_err.contains("already frozen"));
    let stderr_text = String::from_utf8(captured_err).unwrap();
    let start_idx = stderr_text.find(FROZEN_HANDOVER_STDERR_BEGIN).unwrap()
        + FROZEN_HANDOVER_STDERR_BEGIN.len();
    let end_idx = stderr_text.find(FROZEN_HANDOVER_STDERR_END).unwrap();
    let extracted = stderr_text[start_idx..end_idx].trim();
    assert_eq!(extracted, sample_json);
    assert!(parse_eip8559_v6_json(extracted).is_ok());

    // 4. End-to-end post-freeze disk write failure: precheck passes, TA freezes to F3, target path
    //    turns into a directory right after SMC so real write_private_file_atomic fails cleanly!
    let doomed_out = tmp.path().join("becomes_dir_after_freeze.json");
    *tr.sabotage_out_dir_after_export.lock().unwrap() = Some(doomed_out.clone());
    let post_err = execute(
        Command::V25ExportEip8559(V25ExportEip8559Args {
            slot_id: 0,
            freeze_for_handover: true,
            target_device_pk: Some(target_pk), target_status_file: None,
            target_nonce: None,
            out: Some(doomed_out),
            auth,
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap_err();
    assert!(post_err.contains("already frozen"), "unexpected err: {post_err}");
    let st = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr)).unwrap();
    assert_eq!(st["boot_state"], "F3");
    assert_eq!(st["storage_fault"], "RevokedTombstone");
}

#[test]
fn p1_6_cli_builder_watermarks_active_export_and_confirm_signer_stopped_gates() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr, auth) = setup_v5_cli(&tmp);

    let gen_v = execute(
        Command::V25Generate(V25GenerateArgs {
            slot_id: 0,
            log_lifetime: 4,
            mode: "orbit".into(),
            role: "validator".into(),
            erc8517_account: Some(0),
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    let pk_v = gen_v["xmss_pk"].as_str().unwrap().to_string();

    let gen_b = execute(
        Command::V25Generate(V25GenerateArgs {
            slot_id: 1,
            log_lifetime: 4,
            mode: "orbit".into(),
            role: "builder".into(),
            erc8517_account: Some(1),
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    let pk_b = gen_b["xmss_pk"].as_str().unwrap().to_string();

    // 1. Active non-frozen export rejected by CLI precheck BEFORE sending CMD_EIP8559_EXPORT_V25!
    tr.reset_counts();
    assert!(execute(
        Command::V25ExportEip8559(V25ExportEip8559Args {
            slot_id: 0,
            freeze_for_handover: false,
            target_device_pk: None, target_status_file: None,
            target_nonce: None,
            out: Some(tmp.path().join("active_v.json")),
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .is_err());
    assert_eq!(tr.export_calls.load(Ordering::SeqCst), 0);

    // 2. Active unlocked Validator slot refuses import without --confirm-signer-stopped (0 import SMC).
    let val_file = tmp.path().join("val_merge.json");
    fs::write(
        &val_file,
        serde_json::to_string_pretty(&json!({
            "metadata": { "interchange_format_version": "6", "genesis_validators_root": GVR_HEX },
            "data": [{
                "pubkey": pk_v,
                "used_leaf_ranges": [{"first": "0", "last": "1"}],
                "signed_blocks": [{"slot": "10"}],
                "signed_attestations": []
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    tr.reset_counts();
    let err_stop = execute(
        Command::V25ImportEip8559(V25ImportEip8559Args {
            file: val_file.clone(),
            slot_id: Some(0),
            transfer_id: None,
            expected_source_device_pk: None,
            allow_unfrozen_merge: true,
            require_tombstone: false,
            confirm_signer_stopped: false,
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap_err();
    assert!(err_stop.contains("--confirm-signer-stopped"));
    assert_eq!(tr.import_calls.load(Ordering::SeqCst), 0);

    // Succeeds once --confirm-signer-stopped is passed!
    let imp_ok = execute(
        Command::V25ImportEip8559(V25ImportEip8559Args {
            file: val_file,
            slot_id: Some(0),
            transfer_id: None,
            expected_source_device_pk: None,
            allow_unfrozen_merge: true,
            require_tombstone: false,
            confirm_signer_stopped: true,
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    assert_eq!(imp_ok["slot_id"], 0);

    // 3. Builder slot rejects non-empty signed_blocks or signed_attestations on import (0 import SMC).
    for (label, blk, att) in [
        ("blk", json!([{"slot": "5"}]), json!([])),
        ("att", json!([]), json!([{"source_epoch": "0", "target_epoch": "1"}])),
    ] {
        let p = tmp.path().join(format!("builder_bad_{label}.json"));
        fs::write(
            &p,
            serde_json::to_string_pretty(&json!({
                "metadata": { "interchange_format_version": "6", "genesis_validators_root": GVR_HEX },
                "data": [{
                    "pubkey": pk_b,
                    "used_leaf_ranges": [{"first": "0", "last": "0"}],
                    "signed_blocks": blk,
                    "signed_attestations": att
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        tr.reset_counts();
        let e = execute(
            Command::V25ImportEip8559(V25ImportEip8559Args {
                file: p,
                slot_id: Some(1),
                transfer_id: None,
                expected_source_device_pk: None,
                allow_unfrozen_merge: true,
                require_tombstone: false,
                confirm_signer_stopped: true,
                auth: auth.clone(),
                transport: dummy_targs(),
            }),
            Some(&tr),
        )
        .unwrap_err();
        assert!(e.contains("Builder"), "unexpected err: {e}");
        assert_eq!(tr.import_calls.load(Ordering::SeqCst), 0);
    }

    // 4. Disable Builder slot 1 -> export succeeds with empty signed_blocks & signed_attestations!
    execute(
        Command::V25Disable(V25SlotAdminArgs {
            slot_id: 1,
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    let b_out = tmp.path().join("builder_stopped.json");
    execute(
        Command::V25ExportEip8559(V25ExportEip8559Args {
            slot_id: 1,
            freeze_for_handover: false,
            target_device_pk: None, target_status_file: None,
            target_nonce: None,
            out: Some(b_out.clone()),
            auth,
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    let parsed_b = parse_eip8559_v6_json(&fs::read_to_string(&b_out).unwrap()).unwrap();
    assert!(parsed_b.entries[0].signed_blocks.is_empty());
    assert!(parsed_b.entries[0].signed_attestations.is_empty());
}
