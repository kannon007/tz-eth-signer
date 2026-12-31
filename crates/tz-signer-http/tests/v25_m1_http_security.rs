#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Milestone M1 HTTP security & dual-tier listener regression suite:
//! - Module 1.1: `upper_path` without `level10_root`/`leaf_index` -> 400 (0 SMC, 0 DPA);
//!   bad `upper_path` fold -> 400 (0 SMC, 0 DPA); `level10_root` without `upper_path` -> 400 (0 SMC);
//!   mismatched/missing `slot_id` vs URL `{pubkey}` -> 400 (0 `CMD_SIGN_V25` SMC);
//!   raw `block_root`/`block_slot` without 5-field `block_header` -> 400 (0 SMC).
//! - Module 2 & 3: `/api/v1/tz/v25/export-level10-roots` & `/api/v1/tz/v25/eip8559/frozen-bundle`
//!   return `404` on `--bind` and `200` on `--admin-bind`.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use common::v25::{make_v5_init_request, make_v5_pq_data, sign_v5_admin};
use common::{
    build_client_tls_from_pems, fork_info_json, generate_dual_tier_mtls_fixture, mtls_request_h1,
    CHAIN_ID, GVR,
};
use ed25519_dalek::SigningKey;
use hyper::{Method, StatusCode};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::SignerEngine;
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::pq_witness::WitnessCache;
use tz_signer_http::scheduler::GroupCommitScheduler;
use tz_signer_http::server::{build_admin_router, build_router, serve_listener, HttpServerConfig};
use tz_signer_http::tls::build_server_config_from_pem;
use tz_signer_http::transport::{decode_ta_result, InProcessTransport, TeeError, TeeTransport};
use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25};
use tz_signer_wire::pq_v25::{
    Erc8517Role, ExportLevel10RootsRequestV25, ExportLevel10RootsResponseV25,
    GenerateValidatorRequestV25, V5Mode, V25_UPPER_PATH_LEN,
};
use tz_signer_wire::pq_v25_ext::SignEip8483PopV25;
use tz_signer_wire::pq_v25_handover::{
    Eip8559BoardFreezeRequestV25, Eip8559BoardFreezeResponseV25,
};
use tz_signer_wire::{encode_frame, CMD_SIGN_V25};

struct CountingTransport {
    inner: Arc<InProcessTransport<MemoryStorage, DeterministicTestRng, TestMonotonicClock>>,
    total_calls: Arc<AtomicUsize>,
    sign_v25_calls: Arc<AtomicUsize>,
}

impl TeeTransport for CountingTransport {
    fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
        self.total_calls.fetch_add(1, Ordering::SeqCst);
        if cmd_id == CMD_SIGN_V25 {
            self.sign_v25_calls.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.invoke(cmd_id, input_frame)
    }
}

#[tokio::test]
async fn m1_http_anti_dos_prechecks_slot_id_anti_override_and_admin_only_routes() {
    let admin = SigningKey::from_bytes(&[0x71; 32]);
    let mut eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([0x72; 32]),
        TestMonotonicClock::new(100_000),
    )
    .unwrap();
    let (init_id, init_req) = make_v5_init_request(&admin);
    let dev_pk = eng.handle_init_v25(&init_req).unwrap().device_attest_pk.unwrap();

    // Provision two pruned validators on slots 0 and 1.
    let mut pks = Vec::new();
    let mut nonce = 0u64;
    for slot in [0u8, 1u8] {
        nonce += 1;
        let gen_f = sign_v5_admin(
            &dev_pk, &init_id, &admin, nonce,
            &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                slot_id: slot, log_lifetime: 4, mode: V5Mode::Orbit,
                role: Erc8517Role::Validator, erc8517_account: Some(u32::from(slot)),
            }),
        );
        let AdminResponseV25::ValidatorGenerated(vinfo) = eng.handle_admin_v25(&gen_f).unwrap()
        else { panic!() };
        let pk = vinfo.xmss_pk.clone().unwrap();
        nonce += 1;
        let pop_f = sign_v5_admin(
            &dev_pk, &init_id, &admin, nonce,
            &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
                slot_id: slot, role: Erc8517Role::Validator,
                pq_data: make_v5_pq_data(Erc8517Role::Validator, &pk),
                pop_leaf: Some(0), chain_id: CHAIN_ID, genesis_validators_root: GVR,
                contract_domain: [0x5A; 32], bls_pk: vinfo.bls_pk,
                erc8517_account: Some(u32::from(slot)), upper_path: None,
            }),
        );
        let AdminResponseV25::Eip8483PopSigned { signature, .. } = eng.handle_admin_v25(&pop_f).unwrap()
        else { panic!() };
        nonce += 1;
        let reg_f = sign_v5_admin(
            &dev_pk, &init_id, &admin, nonce,
            &AdminActionV25::RegisterValidator { validator: vinfo, proof_of_possession: signature },
        );
        eng.handle_admin_v25(&reg_f).unwrap();
        pks.push(pk);
    }

    // Also initialize a b=32 ceremony on slot 2 so export-level10-roots can serve subtree 0.
    nonce += 1;
    let cer_f = sign_v5_admin(
        &dev_pk, &init_id, &admin, nonce,
        &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id: 2, log_lifetime: 32, mode: V5Mode::Orbit,
            role: Erc8517Role::Validator, erc8517_account: Some(2),
        }),
    );
    eng.handle_admin_v25(&cer_f).unwrap();

    let inner_tr = Arc::new(InProcessTransport::new(eng));
    let total_calls = Arc::new(AtomicUsize::new(0));
    let sign_calls = Arc::new(AtomicUsize::new(0));
    let tr: Arc<dyn TeeTransport> = Arc::new(CountingTransport {
        inner: Arc::clone(&inner_tr),
        total_calls: Arc::clone(&total_calls),
        sign_v25_calls: Arc::clone(&sign_calls),
    });

    let fix = generate_dual_tier_mtls_fixture();
    let cons_srv = build_server_config_from_pem(
        &fix.server_cert_pem, &fix.server_key_pem, Some(&fix.consensus_ca_pem),
    ).unwrap();
    let admin_srv = build_server_config_from_pem(
        &fix.server_cert_pem, &fix.server_key_pem, Some(&fix.admin_ca_pem),
    ).unwrap();
    let cons_cli = build_client_tls_from_pems(
        &fix.server_ca_pem, &fix.consensus_client_cert_pem, &fix.consensus_client_key_pem,
        vec![b"http/1.1".to_vec()],
    );
    let admin_cli = build_client_tls_from_pems(
        &fix.server_ca_pem, &fix.admin_client_cert_pem, &fix.admin_client_key_pem,
        vec![b"http/1.1".to_vec()],
    );
    let tmp = tempfile::tempdir().unwrap();
    let sched = GroupCommitScheduler::spawn(tr, Arc::new(WitnessCache::new(tmp.path()).unwrap()), Duration::ZERO);
    let cfg = HttpServerConfig {
        enable_admin_http: true,
        enable_metrics: false,
        tls_server_config: Some(Arc::clone(&cons_srv)),
        enable_v25_dev_routes: true,
    };
    let (cons_r, admin_r) = (build_router(Arc::clone(&sched), &cfg), build_admin_router(sched, &cfg));
    let cons_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cons_addr = cons_l.local_addr().unwrap();
    let admin_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_l.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    let rx2 = rx.clone();
    tokio::spawn(async move { let _ = serve_listener(cons_l, cons_r, Some(cons_srv), rx).await; });
    tokio::spawn(async move { let _ = serve_listener(admin_l, admin_r, Some(admin_srv), rx2).await; });

    let sign_url0 = format!("/api/v1/v25/sign/{}", encode_hex_0x(pks[0].as_bytes()));
    let hdr = json!({
        "slot": "10", "proposer_index": "0",
        "parent_root": encode_hex_0x(&[0x11; 32]),
        "state_root": encode_hex_0x(&[0x22; 32]),
        "body_root": encode_hex_0x(&[0xAA; 32]),
    });
    let bad_path: Vec<String> = (0..V25_UPPER_PATH_LEN).map(|i| encode_hex_0x(&[i as u8; 20])).collect();
    let l10 = encode_hex_0x(&[0x55; 20]);

    // 1. All 0-SMC HTTP 400 rejections:
    let zero_smc_cases = vec![
        ("raw_block_root_blind_sign", json!({
            "type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(),
            "block_slot": "10", "block_root": encode_hex_0x(&[0xAA; 32]), "leaf_index": 1
        })),
        ("upper_path_missing_level10_root", json!({
            "type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(),
            "block_header": hdr, "leaf_index": 1, "upper_path": bad_path
        })),
        ("upper_path_missing_leaf_index", json!({
            "type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(),
            "block_header": hdr, "level10_root": l10, "upper_path": bad_path
        })),
        ("upper_path_bad_fold", json!({
            "type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(),
            "block_header": hdr, "leaf_index": 1, "level10_root": l10, "upper_path": bad_path
        })),
        ("level10_root_without_upper_path", json!({
            "type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(),
            "block_header": hdr, "leaf_index": 1, "level10_root": l10
        })),
    ];
    for (label, body_val) in zero_smc_cases {
        let before = total_calls.load(Ordering::SeqCst);
        let (st, _) = mtls_request_h1(
            cons_addr, Arc::clone(&cons_cli), Method::POST, &sign_url0,
            serde_json::to_vec(&body_val).unwrap(), "application/json",
        ).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{label}: must return 400");
        assert_eq!(total_calls.load(Ordering::SeqCst), before, "{label}: 0 SMC allowed");
    }

    // 2. Mismatched / non-existent slot_id MUST return 400 with 0 CMD_SIGN_V25 SMC!
    for bad_slot in [1u8, 40u8] {
        let before_sign = sign_calls.load(Ordering::SeqCst);
        let body = serde_json::to_vec(&json!({
            "type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(),
            "block_header": hdr, "leaf_index": 1, "slot_id": bad_slot
        })).unwrap();
        let (st, _) = mtls_request_h1(
            cons_addr, Arc::clone(&cons_cli), Method::POST, &sign_url0, body, "application/json",
        ).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "mismatched slot_id {bad_slot} must return 400");
        assert_eq!(sign_calls.load(Ordering::SeqCst), before_sign, "0 CMD_SIGN_V25 SMC allowed");
    }
    // Matching slot_id=0 succeeds!
    let ok_body = serde_json::to_vec(&json!({
        "type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(),
        "block_header": hdr, "leaf_index": 1, "slot_id": 0
    })).unwrap();
    let (st, _) = mtls_request_h1(
        cons_addr, Arc::clone(&cons_cli), Method::POST, &sign_url0, ok_body, "application/json",
    ).await;
    assert_eq!(st, StatusCode::OK);

    // 3. New M2 & M3 routes MUST return 404 on --bind and work on --admin-bind!
    let l10_frame = encode_frame(&ExportLevel10RootsRequestV25 {
        slot_id: 2, start_subtree: 0, count: 1,
    }).unwrap();
    let (st_404_a, _) = mtls_request_h1(
        cons_addr, Arc::clone(&cons_cli), Method::POST, "/api/v1/tz/v25/export-level10-roots",
        l10_frame.clone(), "application/octet-stream",
    ).await;
    assert_eq!(st_404_a, StatusCode::NOT_FOUND);
    let (st_404_b, _) = mtls_request_h1(
        cons_addr, Arc::clone(&cons_cli), Method::GET, "/api/v1/tz/v25/eip8559/frozen-bundle",
        vec![], "application/octet-stream",
    ).await;
    assert_eq!(st_404_b, StatusCode::NOT_FOUND);

    let (st_ok_l10, raw_l10) = mtls_request_h1(
        admin_addr, Arc::clone(&admin_cli), Method::POST, "/api/v1/tz/v25/export-level10-roots",
        l10_frame, "application/octet-stream",
    ).await;
    assert_eq!(st_ok_l10, StatusCode::OK);
    assert_eq!(decode_ta_result::<ExportLevel10RootsResponseV25>(&raw_l10).unwrap().unwrap().roots.len(), 1);

    // Freeze board via --admin-bind and fetch via GET /api/v1/tz/v25/eip8559/frozen-bundle!
    nonce += 1;
    let target_pk = SigningKey::from_bytes(&[0x91; 32]).verifying_key().to_bytes();
    let freeze_f = sign_v5_admin(
        &dev_pk, &init_id, &admin, nonce,
        &AdminActionV25::Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25 {
            target_device_pk: target_pk, target_nonce: [0x92; 32],
        }),
    );
    // Disable/ignore slot 2 ceremony? Wait: unpromoted ceremony rejects freeze! Let's test freeze on a
    // clean board OR confirm PolicyViolation on unpromoted ceremony and test GET frozen-bundle returns err.
    let (st_frz, raw_frz) = mtls_request_h1(
        admin_addr, Arc::clone(&admin_cli), Method::POST, "/api/v1/tz/v25/admin",
        freeze_f, "application/octet-stream",
    ).await;
    assert_eq!(st_frz, StatusCode::OK);
    // Unpromoted b=32 ceremony on slot 2 -> PolicyViolation as required by Module 3!
    assert_eq!(
        decode_ta_result::<AdminResponseV25>(&raw_frz).unwrap(),
        Err(tz_signer_wire::TaError::PolicyViolation)
    );
    // And GET frozen-bundle while still P5Sealed returns TaError::PolicyViolation over 200 OK frame!
    let (st_fb, raw_fb) = mtls_request_h1(
        admin_addr, admin_cli, Method::GET, "/api/v1/tz/v25/eip8559/frozen-bundle",
        vec![], "application/octet-stream",
    ).await;
    assert_eq!(st_fb, StatusCode::OK);
    assert_eq!(
        decode_ta_result::<Eip8559BoardFreezeResponseV25>(&raw_fb).unwrap(),
        Err(tz_signer_wire::TaError::PolicyViolation)
    );

    let _ = tx.send(true);
}
