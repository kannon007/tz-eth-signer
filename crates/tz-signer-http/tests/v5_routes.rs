//! V5 / V25 route gating, transport contracts, and dual-tier JSON/Admin integration tests.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{build_client_tls, generate_mtls_fixture, mtls_request_h1};
use hyper::{Method, StatusCode};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tz_signer_core::SignerEngine;
use tz_signer_http::pq_witness::WitnessCache;
use tz_signer_http::scheduler::GroupCommitScheduler;
use tz_signer_http::server::{build_admin_router, build_router, serve_listener, HttpServerConfig};
use tz_signer_http::tls::build_server_config_from_pem;
use tz_signer_http::transport::{InProcessTransport, TeeTransport};
use tz_test_support::{DeterministicTestRng, MemoryStorage, TestMonotonicClock};

#[tokio::test]
async fn closed_routes_by_default_on_consensus_and_admin_listeners() {
    let fix = generate_mtls_fixture();
    let srv_tls = build_server_config_from_pem(&fix.server_cert_pem, &fix.server_key_pem, Some(&fix.ca_pem)).unwrap();
    let h1_tls = build_client_tls(&fix, true, vec![b"http/1.1".to_vec()]);
    let mut seed = [0; 32];
    getrandom::getrandom(&mut seed).unwrap();
    let eng = SignerEngine::open(MemoryStorage::new(), DeterministicTestRng::new(seed), TestMonotonicClock::new(0)).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let sched = GroupCommitScheduler::spawn(
        Arc::new(InProcessTransport::new(eng)) as Arc<dyn TeeTransport>,
        Arc::new(WitnessCache::new(tmp.path()).unwrap()),
        Duration::ZERO,
    );
    #[allow(clippy::needless_update)]
    let cfg = HttpServerConfig { enable_admin_http: true, enable_metrics: false, tls_server_config: Some(Arc::clone(&srv_tls)), ..HttpServerConfig::default() };
    let (cons_r, admin_r) = (build_router(Arc::clone(&sched), &cfg), build_admin_router(sched, &cfg));
    let (cons_l, admin_l) = (TcpListener::bind("127.0.0.1:0").await.unwrap(), TcpListener::bind("127.0.0.1:0").await.unwrap());
    let (cons_addr, admin_addr) = (cons_l.local_addr().unwrap(), admin_l.local_addr().unwrap());
    let (tx, rx) = watch::channel(false);
    let (rx2, tls2) = (rx.clone(), Arc::clone(&srv_tls));
    tokio::spawn(async move { let _ = serve_listener(cons_l, cons_r, Some(srv_tls), rx).await; });
    tokio::spawn(async move { let _ = serve_listener(admin_l, admin_r, Some(tls2), rx2).await; });

    for (method, url) in [
        (Method::POST, "/api/v1/pq/sign/x"), (Method::POST, "/api/v1/pq/vrf/x"), (Method::POST, "/api/v1/pq/pop"),
        (Method::GET, "/api/v1/tz/status"), (Method::POST, "/api/v1/tz/admin"), (Method::POST, "/api/v1/tz/derive-r0"),
        (Method::POST, "/api/v1/tz/export-leaves"), (Method::POST, "/api/v1/tz/finalize-tree"), (Method::POST, "/api/v1/tz/warm/0"),
        (Method::GET, "/api/v1/v25/status"), (Method::GET, "/api/v1/v25/pubkeys"), (Method::POST, "/api/v1/v25/sign/0x00"),
        (Method::POST, "/api/v1/v25/vrf/0x00"), (Method::GET, "/api/v1/tz/v25/status"), (Method::GET, "/api/v1/tz/v25/pubkeys"),
        (Method::POST, "/api/v1/tz/v25/init"), (Method::POST, "/api/v1/tz/v25/admin"), (Method::POST, "/api/v1/tz/v25/generate"),
        (Method::POST, "/api/v1/tz/v25/finalize-tree"), (Method::POST, "/api/v1/tz/v25/finalize-batch"),
        (Method::POST, "/api/v1/tz/v25/sign-batch"), (Method::POST, "/api/v1/tz/v25/sign"),
        (Method::POST, "/api/v1/tz/v25/eip8559/export"), (Method::POST, "/api/v1/tz/v25/eip8559/import"),
        (Method::POST, "/api/v1/tz/v25/export-level10-roots"), (Method::POST, "/api/v1/tz/v25/export-vrf-level10-roots"),
        (Method::GET, "/api/v1/tz/v25/eip8559/frozen-bundle"),
    ] {
        assert_eq!(mtls_request_h1(cons_addr, h1_tls.clone(), method, url, vec![], "application/json").await.0, StatusCode::NOT_FOUND, "consensus {url}");
    }
    for (method, url) in [
        (Method::GET, "/api/v1/tz/v25/status"), (Method::GET, "/api/v1/tz/v25/pubkeys"), (Method::POST, "/api/v1/tz/v25/init"),
        (Method::POST, "/api/v1/tz/v25/sign"), (Method::POST, "/api/v1/tz/v25/eip8559/export"), (Method::POST, "/api/v1/tz/v25/eip8559/import"),
        (Method::POST, "/api/v1/tz/v25/export-level10-roots"), (Method::POST, "/api/v1/tz/v25/export-vrf-level10-roots"),
        (Method::GET, "/api/v1/tz/v25/eip8559/frozen-bundle"),
    ] {
        assert_eq!(mtls_request_h1(admin_addr, h1_tls.clone(), method, url, vec![], "application/octet-stream").await.0, StatusCode::NOT_FOUND, "admin {url}");
    }
    assert_ne!(mtls_request_h1(cons_addr, h1_tls, Method::POST, "/api/v1/eth2/sign/x", vec![], "application/json").await.0, StatusCode::NOT_FOUND);
    let _ = tx.send(true);
}

#[tokio::test]
async fn metrics_endpoint_exposes_real_witness_counters() {
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let tmp = tempfile::tempdir().unwrap();
    let wc = Arc::new(WitnessCache::new(tmp.path()).unwrap());
    #[cfg(feature = "experimental-suites")]
    {
        use std::sync::atomic::Ordering;
        wc.v25().mem_hits.store(3, Ordering::Relaxed);
        wc.v25().disk_cold_loads.store(2, Ordering::Relaxed);
        wc.v25().evictions.store(1, Ordering::Relaxed);
        wc.v25_vrf().mem_hits.store(4, Ordering::Relaxed);
        wc.v25_vrf().disk_cold_loads.store(5, Ordering::Relaxed);
        wc.v25_vrf().evictions.store(6, Ordering::Relaxed);
    }
    let eng = SignerEngine::open(MemoryStorage::new(), DeterministicTestRng::new([0x11; 32]), TestMonotonicClock::new(0)).unwrap();
    let sched = GroupCommitScheduler::spawn(Arc::new(InProcessTransport::new(eng)) as Arc<dyn TeeTransport>, wc, Duration::ZERO);
    let resp = build_router(sched, &HttpServerConfig::default())
        .oneshot(Request::builder().uri("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let text = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    #[cfg(feature = "experimental-suites")]
    for line in [
        "tz_signer_witness_mem_hits_total 7\n", "tz_signer_witness_cold_loads_total 7\n",
        "tz_signer_v25_xmss_witness_mem_hits_total 3\n", "tz_signer_v25_xmss_witness_cold_loads_total 2\n",
        "tz_signer_v25_xmss_witness_evictions_total 1\n", "tz_signer_v25_vrf_witness_mem_hits_total 4\n",
        "tz_signer_v25_vrf_witness_cold_loads_total 5\n", "tz_signer_v25_vrf_witness_evictions_total 6\n",
    ] { assert!(text.contains(line), "missing {line} in:\n{text}"); }
    #[cfg(not(feature = "experimental-suites"))]
    {
        assert!(text.contains("tz_signer_witness_mem_hits_total 0\n"));
        assert!(text.contains("tz_signer_witness_cold_loads_total 0\n"));
        assert!(!text.contains("tz_signer_v25_"));
    }
}

#[cfg(feature = "experimental-suites")]
#[test]
fn transport_v25_read_only_and_capacity_contracts() {
    use tz_signer_http::transport::{is_read_only_cmd, output_capacity_for_cmd};
    use tz_signer_wire::*;

    let cases = [
        (CMD_INIT_V25, false, 8 * 1024),
        (CMD_ADMIN_V25, false, 64 * 1024),
        (CMD_GET_PUBKEYS_V25, true, MAX_WIRE_MESSAGE_SIZE),
        (CMD_STATUS_V25, true, 16 * 1024),
        (CMD_GENERATE_VALIDATOR_V25, false, 16 * 1024),
        (CMD_FINALIZE_TREE_V25, false, 16 * 1024),
        (CMD_FINALIZE_BATCH_V25, false, 16 * 1024),
        (CMD_SIGN_BATCH_V25, false, 256 * 1024),
        (CMD_SIGN_V25, false, 16 * 1024),
        (CMD_EIP8559_EXPORT_V25, false, 16 * 1024),
        (CMD_EIP8559_IMPORT_V25, false, 8 * 1024),
        (CMD_EXPORT_LEVEL10_ROOTS_V25, true, 4 * 1024),
        (CMD_GET_FROZEN_BUNDLE_V25, true, 64 * 1024),
        (CMD_REVEAL_VRF_V25, true, 4 * 1024),
        (CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, true, 4 * 1024),
    ];
    assert_eq!(cases.len(), 15);
    for (cmd, ro, cap) in cases {
        assert_eq!((is_read_only_cmd(cmd), output_capacity_for_cmd(cmd)), (ro, cap), "0x{cmd:04x}");
    }
}

#[cfg(feature = "experimental-suites")]
#[tokio::test]
async fn deprecated_v25_parallel_routes_return_404_when_dev_routes_enabled() {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    let tmp = tempfile::tempdir().unwrap();
    let eng = SignerEngine::open(MemoryStorage::new(), DeterministicTestRng::new([0x21; 32]), TestMonotonicClock::new(0)).unwrap();
    let sched = GroupCommitScheduler::spawn(
        Arc::new(InProcessTransport::new(eng)) as Arc<dyn TeeTransport>,
        Arc::new(WitnessCache::new(tmp.path()).unwrap()),
        Duration::ZERO,
    );
    let cfg = HttpServerConfig { enable_v25_dev_routes: true, ..HttpServerConfig::default() };
    let app = build_router(sched, &cfg);
    let dummy_pk = format!("0x{}", "ab".repeat(40));

    let status_resp = app
        .clone()
        .oneshot(Request::builder().method(Method::GET).uri("/api/v1/v25/status").body(Body::empty()).unwrap())
        .await
        .unwrap();
    #[cfg(feature = "v25-dev-unlocked")]
    assert_eq!(status_resp.status(), StatusCode::OK);
    #[cfg(not(feature = "v25-dev-unlocked"))]
    assert_ne!(status_resp.status(), StatusCode::NOT_FOUND);

    for (method, uri) in [
        (Method::GET, "/api/v1/v25/pubkeys".to_string()),
        (Method::POST, format!("/api/v1/v25/sign/{dummy_pk}")),
        (Method::POST, format!("/api/v1/v25/vrf/{dummy_pk}")),
    ] {
        let resp = app
            .clone()
            .oneshot(Request::builder().method(method).uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "deprecated route {uri} must return 404");
    }
}

#[cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]
mod v25_unlocked_routes {
    use super::*;
    use common::v25::{make_v5_init_request, sign_v5_admin, spawn_dual_tier_v25_servers};
    use common::{fork_info_json, CAPELLA_FV, CHAIN_ID, GFV, GVR};
    use ed25519_dalek::SigningKey;
    use serde_json::{json, Value};
    use tz_signer_core::crypto::xmss_v25;
    use tz_signer_http::api_types::{encode_hex_0x, parse_hex_vec};
    use tz_signer_http::transport::decode_ta_result;
    use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25, InitResponseV25};
    use tz_signer_wire::pq_v25::{
        Erc8517Role, GenerateValidatorRequestV25, GetPubkeysResponseV25, LeanXmssV25Signature,
        V25ConsensusDuty, V5Mode,
    };
    use tz_signer_wire::pq_v25_ext::{
        BootStateV25, DisableValidatorV25, Eip8559ExportRequestV25, Eip8559ExportResponseV25,
        Eip8559ImportRequestV25, Eip8559ImportResponseV25, Eip8559IntervalV25, SignEip8483PopV25,
        SignV25Request, SignV25Response, StatusResponseV25, ValidatorTargetV25,
    };
    use tz_signer_wire::{encode_frame, BeaconBlockHeader, Fork, ForkInfo};

    #[tokio::test]
    async fn v25_dual_tier_dev_routes_status_pubkeys_pruned_sign_and_eip8559_proxy() {
        let eng = SignerEngine::open(MemoryStorage::new(), DeterministicTestRng::new([0x33; 32]), TestMonotonicClock::new(100_000)).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let (cons_addr, admin_addr, cons_cli, admin_cli, tx) = spawn_dual_tier_v25_servers(
            Arc::new(InProcessTransport::new(eng)) as Arc<dyn TeeTransport>,
            Arc::new(WitnessCache::new(tmp.path()).unwrap()),
            false, true,
        ).await;

        // 1. Clean-slate CMD_INIT_V25: 404 on --bind, 200 on --admin-bind.
        let admin = SigningKey::from_bytes(&[0x52; 32]);
        let (init_id, init_req) = make_v5_init_request(&admin);
        let init_frame = encode_frame(&init_req).unwrap();
        assert_eq!(mtls_request_h1(cons_addr, Arc::clone(&cons_cli), Method::POST, "/api/v1/tz/v25/init", init_frame.clone(), "application/octet-stream").await.0, StatusCode::NOT_FOUND);
        let (st, raw) = mtls_request_h1(admin_addr, Arc::clone(&admin_cli), Method::POST, "/api/v1/tz/v25/init", init_frame, "application/octet-stream").await;
        assert_eq!(st, StatusCode::OK);
        let init_resp = decode_ta_result::<InitResponseV25>(&raw).unwrap().unwrap();
        assert_eq!(init_resp.boot_state, BootStateV25::P5Sealed);
        let dev_pk = init_resp.device_attest_pk.unwrap();

        // 2. Generate, PoP, register slot 0 via --admin-bind.
        let gen_f = sign_v5_admin(&dev_pk, &init_id, &admin, 1, &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id: 0, log_lifetime: 4, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: Some(0),
        }));
        let (st, raw) = mtls_request_h1(admin_addr, Arc::clone(&admin_cli), Method::POST, "/api/v1/tz/v25/generate", gen_f, "application/octet-stream").await;
        assert_eq!(st, StatusCode::OK);
        let AdminResponseV25::ValidatorGenerated(vinfo) = decode_ta_result::<AdminResponseV25>(&raw).unwrap().unwrap() else { panic!() };
        let pk = vinfo.xmss_pk.clone().unwrap();

        let pop_f = sign_v5_admin(&dev_pk, &init_id, &admin, 2, &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
            slot_id: 0, bls_pk: vinfo.bls_pk.unwrap(), pop_leaf: Some(0), chain_id: CHAIN_ID, genesis_validators_root: GVR, upper_path: None,
        }));
        let (st, raw) = mtls_request_h1(admin_addr, Arc::clone(&admin_cli), Method::POST, "/api/v1/tz/v25/admin", pop_f, "application/octet-stream").await;
        assert_eq!(st, StatusCode::OK);
        let AdminResponseV25::Eip8483PopSigned { signature: pop_sig, .. } = decode_ta_result::<AdminResponseV25>(&raw).unwrap().unwrap() else { panic!() };

        let reg_f = sign_v5_admin(&dev_pk, &init_id, &admin, 3, &AdminActionV25::RegisterValidator { validator: vinfo, proof_of_possession: pop_sig });
        let (st, raw) = mtls_request_h1(admin_addr, Arc::clone(&admin_cli), Method::POST, "/api/v1/tz/v25/admin", reg_f, "application/octet-stream").await;
        assert_eq!((st, decode_ta_result::<AdminResponseV25>(&raw).unwrap()), (StatusCode::OK, Ok(AdminResponseV25::ValidatorRegistered { slot_id: 0, pop_leaf: 0 })));

        // 3. Status & pubkeys JSON (--bind) + binary (--admin-bind).
        let (st, body) = mtls_request_h1(cons_addr, Arc::clone(&cons_cli), Method::GET, "/api/v1/v25/status", vec![], "application/json").await;
        assert_eq!(st, StatusCode::OK);
        let sj: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            (sj["boot_state"].as_str(), sj["storage_fault"].is_null(), sj["init_id"].as_str(), sj["v25_admin_nonce"].as_u64(), sj["active_slot_count"].as_u64()),
            (Some("P5Sealed"), true, Some(encode_hex_0x(&init_id).as_str()), Some(3), Some(1))
        );
        assert_eq!((sj["slots"][0]["xmss_pk"].as_str(), sj["slots"][0]["handover_state"].as_str(), sj["has_import_pq_psk"].as_bool()), (Some(encode_hex_0x(pk.as_bytes()).as_str()), Some("NativeFresh"), Some(false)));
        assert!(sj["device_attest_pk"].as_str().unwrap().len() == 66 && sj["import_x25519_pk"].as_str().unwrap().len() == 66 && sj["telemetry"].is_object());

        let (st, body) = mtls_request_h1(cons_addr, Arc::clone(&cons_cli), Method::GET, "/api/v1/eth2/publicKeys?scheme=leanxmss", vec![], "application/json").await;
        assert_eq!((st, serde_json::from_slice::<Value>(&body).unwrap()[0].as_str()), (StatusCode::OK, Some(encode_hex_0x(pk.as_bytes()).as_str())));

        let pk_hex = encode_hex_0x(pk.as_bytes());
        for (method, url) in [
            (Method::GET, "/api/v1/v25/pubkeys".to_string()),
            (Method::POST, format!("/api/v1/v25/sign/{pk_hex}")),
            (Method::POST, format!("/api/v1/v25/vrf/{pk_hex}")),
        ] {
            assert_eq!(mtls_request_h1(cons_addr, Arc::clone(&cons_cli), method, &url, vec![], "application/json").await.0, StatusCode::NOT_FOUND, "retired {url}");
        }

        let (st, raw) = mtls_request_h1(admin_addr, Arc::clone(&admin_cli), Method::GET, "/api/v1/tz/v25/status", vec![], "application/octet-stream").await;
        assert_eq!((st, decode_ta_result::<StatusResponseV25>(&raw).unwrap().unwrap().active_slot_count), (StatusCode::OK, 1));
        let (st, raw) = mtls_request_h1(admin_addr, Arc::clone(&admin_cli), Method::GET, "/api/v1/tz/v25/pubkeys", vec![], "application/octet-stream").await;
        assert_eq!((st, decode_ta_result::<GetPubkeysResponseV25>(&raw).unwrap().unwrap().validators.len()), (StatusCode::OK, 1));

        // 4. Standard JSON sign on --bind + binary proxy sign/import/disable/export on --admin-bind.
        let sign_json = serde_json::to_vec(&json!({
            "type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(), "leaf_index": 1,
            "block_header": { "slot": "10", "proposer_index": "0", "parent_root": encode_hex_0x(&[0x11; 32]), "state_root": encode_hex_0x(&[0x22; 32]), "body_root": encode_hex_0x(&[0xAB; 32]) }
        })).unwrap();
        let (st, body) = mtls_request_h1(cons_addr, cons_cli, Method::POST, &format!("/api/v1/eth2/sign/{pk_hex}"), sign_json, "application/json").await;
        assert_eq!(st, StatusCode::OK);
        let rj: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(rj["leaf_index"], 1);
        let sig = LeanXmssV25Signature::try_from_slice(&parse_hex_vec(rj["signature"].as_str().unwrap(), "sig").unwrap()).unwrap();
        let msg: [u8; 40] = parse_hex_vec(rj["signing_message"].as_str().unwrap(), "msg").unwrap().try_into().unwrap();
        xmss_v25::verify(&pk, &msg, &sig).unwrap();

        let bin_sign = SignV25Request {
            target: ValidatorTargetV25::Slot(0), leaf_index: Some(2), upper_path: None,
            duty: V25ConsensusDuty::BlockProposal {
                fork_info: ForkInfo { fork: Fork { previous_version: GFV, current_version: CAPELLA_FV, epoch: 0 }, genesis_validators_root: GVR },
                header: BeaconBlockHeader { slot: 11, proposer_index: 0, parent_root: [0x11; 32], state_root: [0x22; 32], body_root: [0xAC; 32] },
            },
        };
        let (st, raw) = mtls_request_h1(admin_addr, Arc::clone(&admin_cli), Method::POST, "/api/v1/tz/v25/sign", encode_frame(&bin_sign).unwrap(), "application/octet-stream").await;
        assert_eq!((st, decode_ta_result::<SignV25Response>(&raw).unwrap().unwrap().leaf_index), (StatusCode::OK, 2));

        let imp_f = sign_v5_admin(&dev_pk, &init_id, &admin, 4, &AdminActionV25::Eip8559Import(Eip8559ImportRequestV25 {
            format_version: 6, slot_id: 0, genesis_validators_root: GVR, xmss_pk: pk.clone(),
            closed_intervals: vec![Eip8559IntervalV25 { first: 3, last: 4 }],
            highest_block_slot: None, highest_source_epoch: None, highest_target_epoch: None,
            source_revocation_receipt: None, transfer_id: [0x99; 32], frozen: false,
            source_init_id: None, source_anchor_gen: None, source_manifest_hash: None,
            source_device_pk: None, handover_attestation_sig: None, require_verified_tombstone: false,
            target_nonce: None, signed_blocks: Vec::new(), signed_attestations: Vec::new(),
        }));
        let (st, raw) = mtls_request_h1(admin_addr, Arc::clone(&admin_cli), Method::POST, "/api/v1/tz/v25/eip8559/import", imp_f, "application/octet-stream").await;
        assert_eq!((st, decode_ta_result::<Eip8559ImportResponseV25>(&raw).unwrap().unwrap().slot_id), (StatusCode::OK, 0));

        let dis_f = sign_v5_admin(&dev_pk, &init_id, &admin, 5, &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }));
        let (st, raw) = mtls_request_h1(admin_addr, Arc::clone(&admin_cli), Method::POST, "/api/v1/tz/v25/admin", dis_f, "application/octet-stream").await;
        assert_eq!((st, decode_ta_result::<AdminResponseV25>(&raw).unwrap()), (StatusCode::OK, Ok(AdminResponseV25::ValidatorDisabled { slot_id: 0 })));

        let exp_f = sign_v5_admin(&dev_pk, &init_id, &admin, 6, &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
            slot_id: 0, freeze_for_handover: false, target_device_pk: None, target_nonce: None,
        }));
        let (st, raw) = mtls_request_h1(admin_addr, admin_cli, Method::POST, "/api/v1/tz/v25/eip8559/export", exp_f, "application/octet-stream").await;
        assert_eq!((st, decode_ta_result::<Eip8559ExportResponseV25>(&raw).unwrap().unwrap().xmss_pk), (StatusCode::OK, pk));
        let _ = tx.send(true);
    }
}
