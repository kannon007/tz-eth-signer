#![cfg(feature = "legacy-v4-tests")]

//! Security regression tests for `tz-signer-http`:
//! - C4: Authenticated `.tzwt`/`.tzvr` headers, pre-SMC Merkle verification, zero DPA strikes & bounded self-healing
//! - H7: Pre-auth TLS handshake semaphore isolation + graceful shutdown drain
//! - H8: `output_capacity_for_cmd(CMD_GET_PUBKEYS) == MAX_WIRE_MESSAGE_SIZE`
//! - H13: `clap` 4 bool flags (`--enable-metrics=false`, `--enable-admin-http=false`, bare flags)
//! - M11/M12/M15: Abandoned request filtering, `WarmReq` cap, `TaError::InvalidSignature => 500`

mod common;

use std::fs;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use clap::Parser;
use hyper::{Method, StatusCode};
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify};
use tz_signer_core::crypto::vrf;
use tz_signer_http::api_types::{encode_hex_0x, parse_hex_fixed, parse_hex_vec, ta_error_http_status};
use tz_signer_http::cli::HttpDaemonArgs;
use tz_signer_http::pq_witness::WitnessCache;
use tz_signer_http::scheduler::GroupCommitScheduler;
use tz_signer_http::server::{
    build_router, serve_listener, serve_listener_with_limits, HttpServerConfig, ServerLimits,
    MAX_WARM_TARGETS_PER_REQ,
};
use tz_signer_http::tls::build_server_config_from_pem;
use tz_signer_http::transport::{is_read_only_cmd, output_capacity_for_cmd, TeeError, TeeTransport};
use tz_signer_wire::*;

use common::{
    att_json, build_client_tls, fork_info_json, generate_mtls_fixture, make_initialized_transport,
    mtls_request_h1, mtls_request_h2, HybridAdmin, GVR,
};

#[tokio::test]
async fn c4_corrupt_tzwt_and_tzvr_detected_pre_smc_zero_dpa_strikes_and_self_heals() {
    let fix = generate_mtls_fixture();
    let srv_tls = build_server_config_from_pem(&fix.server_cert_pem, &fix.server_key_pem, Some(&fix.ca_pem)).unwrap();
    let h2_tls = build_client_tls(&fix, true, vec![b"h2".to_vec()]);
    let admin = HybridAdmin::new([0x31; 32], [0x32; 32]);
    let tr = make_initialized_transport(&admin);
    let tmp = tempfile::tempdir().unwrap();

    // Generate Dual + VRF key and warm Top + Bottom(1) + VRF(0).
    let kg = admin.sign_envelope(1, &AdminAction::GenerateKey {
        scheme_id: SCHEME_DUAL_BLS_XMSS, with_vrf: true, inline_finalize_top: false,
    });
    let _ = tr.invoke(CMD_ADMIN, &kg).unwrap();

    let witness1 = Arc::new(WitnessCache::new(tmp.path()).unwrap());
    let sched1 = GroupCommitScheduler::spawn(Arc::clone(&tr) as Arc<dyn TeeTransport>, Arc::clone(&witness1), Duration::ZERO);
    sched1.warm_validator_trees(ValidatorSlotId(0), &[1], &[0]).await.unwrap();
    let pks = sched1.get_pubkeys().await.unwrap();
    let xmss_pk = pks[0].xmss_pk.unwrap();
    let vrf_root = pks[0].vrf_roots[0].unwrap().1;
    let upstream_pk = lean_xmss::LeanXmssPublicKey::from_bytes(&xmss_pk);

    // Corrupt a single bit deep inside nodes[] of BOTH .tzwt and .tzvr on disk!
    let bot_path = witness1.bottom_path(ValidatorSlotId(0), 1);
    let mut bot_bytes = fs::read(&bot_path).unwrap();
    let bot_idx = bot_bytes.len() - 64;
    bot_bytes[bot_idx] ^= 0x80;
    fs::write(&bot_path, &bot_bytes).unwrap();

    let vrf_path = witness1.vrf_path(ValidatorSlotId(0), 0);
    let mut vrf_bytes = fs::read(&vrf_path).unwrap();
    let vrf_idx = vrf_bytes.len() - 64;
    vrf_bytes[vrf_idx] ^= 0x01;
    fs::write(&vrf_path, &vrf_bytes).unwrap();

    // Fresh WitnessCache (cold RAM) MUST catch corrupt files BEFORE SMC (0 DPA strikes!),
    // unlink them, auto-rewarm once, and succeed!
    let witness2 = Arc::new(WitnessCache::new(tmp.path()).unwrap());
    let sched2 = GroupCommitScheduler::spawn(Arc::clone(&tr) as Arc<dyn TeeTransport>, Arc::clone(&witness2), Duration::ZERO);
    let router = build_router(Arc::clone(&sched2), &HttpServerConfig {
        enable_admin_http: true, enable_metrics: true, tls_server_config: Some(Arc::clone(&srv_tls)), ..HttpServerConfig::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move { let _ = serve_listener(listener, router, Some(srv_tls), rx).await; });

    let pq_path = format!("/api/v1/pq/sign/{}", encode_hex_0x(&xmss_pk));
    let (st, b) = mtls_request_h2(addr, Arc::clone(&h2_tls), Method::POST, &pq_path, att_json(320, 9, 10, 0xaa)).await;
    assert_eq!(st, StatusCode::OK, "self-heal should recover corrupt .tzwt with 200 OK");
    let j: Value = serde_json::from_slice(&b).unwrap();
    let sr: Root = parse_hex_fixed(j["signing_root"].as_str().unwrap(), "sr").unwrap();
    let sig = parse_hex_vec(j["signature"].as_str().unwrap(), "sig").unwrap();
    assert!(lean_xmss::verify(&upstream_pk, &sr, &lean_xmss::LeanXmssSignature::from_bytes(&sig.try_into().unwrap())));

    let vrf_path_url = format!("/api/v1/pq/vrf/{}", encode_hex_0x(&xmss_pk));
    let vrf_body = serde_json::to_vec(&json!({ "fork_info": fork_info_json(), "slot": "55" })).unwrap();
    let (st, b) = mtls_request_h2(addr, Arc::clone(&h2_tls), Method::POST, &vrf_path_url, vrf_body).await;
    assert_eq!(st, StatusCode::OK, "self-heal should recover corrupt .tzvr with 200 OK");
    let vj: Value = serde_json::from_slice(&b).unwrap();
    let secret: Bytes32 = parse_hex_fixed(vj["secret"].as_str().unwrap(), "s").unwrap();
    let w_vrf = witness2.get_vrf_witness(ValidatorSlotId(0), 55, &GVR, &vrf_root).unwrap();
    assert!(vrf::verify_vrf_branch(0, 55, vrf::vrf_leaf(55, &secret), &w_vrf.path, &vrf_root));

    // Verify ZERO DPA strikes were recorded in Secure World!
    let status = sched2.get_status().await.unwrap();
    assert_eq!(status.locked_dpa_count, 0);
    assert!(!sched2.get_pubkeys().await.unwrap()[0].dpa_locked);

    // Corrupt top_tree & bottom_tree again and verify `/api/v1/tz/warm/0` repairs instead of `.exists()` skip!
    let mut corrupt_top = fs::read(witness2.top_path(ValidatorSlotId(0))).unwrap();
    corrupt_top[120] ^= 0xff;
    fs::write(witness2.top_path(ValidatorSlotId(0)), &corrupt_top).unwrap();
    let mut corrupt_bot = fs::read(&bot_path).unwrap();
    corrupt_bot[120] ^= 0xff;
    fs::write(&bot_path, &corrupt_bot).unwrap();

    let warm_req = serde_json::to_vec(&json!({ "bottom_trees": [1], "vrf_chunks": [] })).unwrap();
    let (st_w, _) = mtls_request_h2(addr, h2_tls, Method::POST, "/api/v1/tz/warm/0", warm_req).await;
    assert_eq!(st_w, StatusCode::OK);
    assert!(witness2.verify_top_on_disk(ValidatorSlotId(0), &GVR, &xmss_pk).is_ok());
    assert!(witness2.verify_bottom_on_disk(ValidatorSlotId(0), 1, &GVR, &xmss_pk).is_ok());

    let _ = tx.send(true);
}

struct GateAdminReplyTransport {
    inner: Arc<dyn TeeTransport>,
    committed: Arc<Notify>,
    release: Arc<(Mutex<bool>, Condvar)>,
}

impl TeeTransport for GateAdminReplyTransport {
    fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
        let out = self.inner.invoke(cmd_id, input_frame);
        if cmd_id == CMD_ADMIN {
            self.committed.notify_one();
            let (lock, cvar) = &*self.release;
            let mut released = lock.lock().unwrap_or_else(|e| e.into_inner());
            while !*released {
                released = cvar.wait(released).unwrap_or_else(|e| e.into_inner());
            }
        }
        out
    }
}

#[tokio::test]
async fn h7_pre_auth_tls_flood_cannot_starve_authenticated_and_graceful_shutdown_drains() {
    let fix = generate_mtls_fixture();
    let srv_tls = build_server_config_from_pem(&fix.server_cert_pem, &fix.server_key_pem, Some(&fix.ca_pem)).unwrap();
    let h1_tls = build_client_tls(&fix, true, vec![b"http/1.1".to_vec()]);
    let admin = HybridAdmin::new([0x51; 32], [0x52; 32]);
    let committed = Arc::new(Notify::new());
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let tr: Arc<dyn TeeTransport> = Arc::new(GateAdminReplyTransport {
        inner: make_initialized_transport(&admin) as Arc<dyn TeeTransport>,
        committed: Arc::clone(&committed),
        release: Arc::clone(&release),
    });
    let tmp = tempfile::tempdir().unwrap();
    let sched = GroupCommitScheduler::spawn(tr, Arc::new(WitnessCache::new(tmp.path()).unwrap()), Duration::ZERO);
    let router = build_router(sched, &HttpServerConfig {
        enable_admin_http: true, enable_metrics: true, tls_server_config: Some(Arc::clone(&srv_tls)), ..HttpServerConfig::default()
    });

    // Separate pre-auth handshake semaphore (4) vs active authenticated conn semaphore (2):
    // Hold 3 raw stalled TCP connections (never send TLS ClientHello) -> authenticated clients MUST NOT starve!
    let limits = ServerLimits {
        max_conns: 2,
        max_tls_handshakes: 4,
        tls_handshake_timeout: Duration::from_millis(600),
        graceful_drain_timeout: Duration::from_secs(5),
        ..ServerLimits::default()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    let srv_handle = tokio::spawn(async move {
        serve_listener_with_limits(listener, router, Some(srv_tls), rx, limits).await
    });

    let _stalled_1 = TcpStream::connect(addr).await.unwrap();
    let _stalled_2 = TcpStream::connect(addr).await.unwrap();
    let _stalled_3 = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Even though 3 raw TCP sockets > max_conns (2) are stalling pre-auth TLS, authenticated mTLS succeeds immediately!
    let (st, body) = mtls_request_h1(addr, Arc::clone(&h1_tls), Method::GET, "/upcheck", vec![], "text/plain").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"OK");

    // Verify M12 WarmReq length cap -> 400 Bad Request!
    let huge_warm = serde_json::to_vec(&json!({
        "bottom_trees": (0..=(MAX_WARM_TARGETS_PER_REQ as u16)).collect::<Vec<_>>(),
        "vrf_chunks": []
    })).unwrap();
    let (st_warm, _) = mtls_request_h1(addr, Arc::clone(&h1_tls), Method::POST, "/api/v1/tz/warm/0", huge_warm, "application/json").await;
    assert_eq!(st_warm, StatusCode::BAD_REQUEST);

    // Trigger graceful shutdown deterministically AFTER real CMD_ADMIN commits while HTTP reply is still in-flight!
    let kg_env = admin.sign_envelope(1, &AdminAction::GenerateKey {
        scheme_id: SCHEME_BLS, with_vrf: false, inline_finalize_top: false,
    });
    let inflight = tokio::spawn(mtls_request_h1(
        addr, h1_tls, Method::POST, "/api/v1/tz/admin", kg_env, "application/octet-stream",
    ));
    committed.notified().await;
    let _ = tx.send(true);
    tokio::time::sleep(Duration::from_millis(20)).await;
    {
        let (lock, cvar) = &*release;
        *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
        cvar.notify_all();
    }
    let (st_inflight, _) = inflight.await.unwrap();
    assert_eq!(st_inflight, StatusCode::OK, "graceful drain MUST finish in-flight committed reply");
    srv_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn m11_abandoned_request_does_not_burn_xmss_leaf() {
    let admin = HybridAdmin::new([0x61; 32], [0x62; 32]);
    let tr = make_initialized_transport(&admin);
    let kg = admin.sign_envelope(1, &AdminAction::GenerateKey {
        scheme_id: SCHEME_LEAN_XMSS, with_vrf: false, inline_finalize_top: false,
    });
    let _ = tr.invoke(CMD_ADMIN, &kg).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let witness = Arc::new(WitnessCache::new(tmp.path()).unwrap());
    // 150ms coalesce window so we can enqueue and drop before CMD_SIGN_BATCH runs.
    let sched = GroupCommitScheduler::spawn(Arc::clone(&tr) as Arc<dyn TeeTransport>, witness, Duration::from_millis(150));
    sched.warm_validator_trees(ValidatorSlotId(0), &[1], &[]).await.unwrap();
    let xmss_pk = sched.get_pubkeys().await.unwrap()[0].xmss_pk.unwrap();

    let duty = PqDutyPayload::Attestation {
        fork_info: ForkInfo { fork: Fork { previous_version: [0; 4], current_version: [3, 0, 0, 0], epoch: 0 }, genesis_validators_root: GVR },
        attestation: AttestationData {
            slot: 320, index: 0, beacon_block_root: [0xaa; 32],
            source: Checkpoint { epoch: 9, root: [0x11; 32] },
            target: Checkpoint { epoch: 10, root: [0x22; 32] },
        },
    };
    let s1 = Arc::clone(&sched);
    let d1 = duty.clone();
    let abandoned = tokio::spawn(async move { s1.sign_xmss(xmss_pk, d1, None).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    abandoned.abort();
    tokio::time::sleep(Duration::from_millis(220)).await;

    // Because abandoned request was dropped before SMC commit, epoch 10 MUST still be unburned!
    let res = sched.sign_xmss(xmss_pk, duty, None).await;
    assert!(res.is_ok(), "abandoned request must NOT have burned leaf for epoch 10: {res:?}");
}

#[test]
fn h8_h13_m15_capacity_cli_bool_flags_and_status_codes() {
    assert_eq!(output_capacity_for_cmd(CMD_GET_PUBKEYS), MAX_WIRE_MESSAGE_SIZE);
    assert!(is_read_only_cmd(CMD_GET_PUBKEYS));
    assert!(is_read_only_cmd(CMD_GET_STATUS));
    assert!(!is_read_only_cmd(CMD_SIGN_BATCH));
    assert!(!is_read_only_cmd(CMD_ADMIN));
    assert!(!is_read_only_cmd(CMD_INIT));

    assert_eq!(ta_error_http_status(TaError::InvalidSignature), 500);
    assert_eq!(ta_error_http_status(TaError::ValidatorHandoverLocked), 403);

    let d0 = HttpDaemonArgs::try_parse_from(["tz-signer-http"]).unwrap();
    assert!(d0.enable_metrics);
    assert!(!d0.enable_admin_http);

    let d1 = HttpDaemonArgs::try_parse_from(["tz-signer-http", "--enable-metrics=false", "--enable-admin-http=false"]).unwrap();
    assert!(!d1.enable_metrics);
    assert!(!d1.enable_admin_http);

    let d2 = HttpDaemonArgs::try_parse_from(["tz-signer-http", "--enable-metrics", "--enable-admin-http"]).unwrap();
    assert!(d2.enable_metrics);
    assert!(d2.enable_admin_http);

    let d3 = HttpDaemonArgs::try_parse_from(["tz-signer-http", "--enable-metrics=true", "--enable-admin-http=true"]).unwrap();
    assert!(d3.enable_metrics);
    assert!(d3.enable_admin_http);
}

#[tokio::test]
async fn c6_cursor_skew_retries_with_zero_dpa_strikes_and_by_xmss_miss_refreshes_and_upcheck_503() {
    let admin = HybridAdmin::new([0x71; 32], [0x72; 32]);
    let tr = make_initialized_transport(&admin);
    let kg0 = admin.sign_envelope(1, &AdminAction::GenerateKey {
        scheme_id: SCHEME_LEAN_XMSS, with_vrf: false, inline_finalize_top: false,
    });
    let _ = tr.invoke(CMD_ADMIN, &kg0).unwrap();

    // Enable voluntary exit in policy so General-region VoluntaryExit exercises sequential cursor!
    let mut pol = PolicyConfig {
        preset: NetworkPreset::Mainnet,
        capella_fork_version: Some([0x03, 0, 0, 0]),
        allow_any_fee_recipient: true,
        fee_recipient_allowlist: vec![],
        max_gas_limit: 36_000_000,
        allow_voluntary_exit: true,
        allow_deposit: false,
        allow_builder_request_auth: false,
        genesis_time: None,
        pq_mode: PqConsensusMode::PqGasper8530,
    };
    let upd = admin.sign_envelope(2, &AdminAction::UpdatePolicy { policy: pol.clone() });
    let _ = tr.invoke(CMD_ADMIN, &upd).unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let witness = Arc::new(WitnessCache::new(tmp.path()).unwrap());
    let sched = GroupCommitScheduler::spawn(Arc::clone(&tr) as Arc<dyn TeeTransport>, Arc::clone(&witness), Duration::ZERO);
    // Warm General bottom tree (0) and Attestation bottom tree (1); scheduler caches gen_next_leaf == 0!
    sched.warm_validator_trees(ValidatorSlotId(0), &[0, 1], &[]).await.unwrap();
    let xmss_pk0 = sched.get_pubkeys().await.unwrap()[0].xmss_pk.unwrap();

    // Simulate out-of-band `/dev/tee0` CLI advancing General cursor (0 -> 1) WITHOUT telling scheduler!
    let pop_w = witness.get_xmss_witness(ValidatorSlotId(0), 0, &GVR, &xmss_pk0).unwrap();
    let pop_env = admin.sign_envelope(3, &AdminAction::SignEip8483Pop {
        slot_id: ValidatorSlotId(0), witness: pop_w, c_offset: C_OFFSET_TA_FALLBACK,
    });
    let pop_out = tr.invoke(CMD_ADMIN, &pop_env).unwrap();
    assert!(matches!(decode_frame::<TaResult<AdminResponse>>(&pop_out).unwrap(), TaResult::Ok(_)));

    // Scheduler STILL has stale cached gen_next_leaf == 0 -> CMD_DERIVE_R0 or CursorMismatch ->
    // MUST refresh metadata, re-map to leaf 1, and succeed with ZERO DPA strikes!
    let exit_duty = PqDutyPayload::VoluntaryExit {
        fork_info: ForkInfo { fork: Fork { previous_version: [0; 4], current_version: [3, 0, 0, 0], epoch: 0 }, genesis_validators_root: GVR },
        voluntary_exit: VoluntaryExit { epoch: 10, validator_index: 5 },
    };
    let res = sched.sign_xmss(xmss_pk0, exit_duty, None).await.unwrap();
    let tz_signer_http::scheduler::SignOutcome::Xmss { leaf_index, .. } = res else { panic!("expected Xmss") };
    assert_eq!(leaf_index, 1, "cursor skew must retry cleanly on fresh cursor leaf 1");
    assert_eq!(sched.get_status().await.unwrap().locked_dpa_count, 0);
    assert!(!sched.get_pubkeys().await.unwrap()[0].dpa_locked);

    // Add a BRAND NEW validator slot 1 directly on transport (simulating `--tee`), warm it directly,
    // and sign via scheduler WITHOUT manually calling refresh_metadata -> by_xmss miss MUST auto-refresh!
    pol.allow_voluntary_exit = false;
    let kg1 = admin.sign_envelope(4, &AdminAction::GenerateKey {
        scheme_id: SCHEME_LEAN_XMSS, with_vrf: false, inline_finalize_top: false,
    });
    let out1 = tr.invoke(CMD_ADMIN, &kg1).unwrap();
    let TaResult::Ok(AdminResponse::KeyGenerated(info1)) = decode_frame(&out1).unwrap() else { panic!("kg1") };
    let pp1 = info1.xmss_public_param.unwrap();
    let xmss_pk1 = witness.warm_top_tree(tr.as_ref(), info1.slot_id, &GVR, &pp1, None).unwrap();
    witness.warm_bottom_tree(tr.as_ref(), info1.slot_id, 1, &GVR, &xmss_pk1, None).unwrap();

    let att1 = PqDutyPayload::Attestation {
        fork_info: ForkInfo { fork: Fork { previous_version: [0; 4], current_version: [3, 0, 0, 0], epoch: 0 }, genesis_validators_root: GVR },
        attestation: AttestationData {
            slot: 320, index: 0, beacon_block_root: [0x11; 32],
            source: Checkpoint { epoch: 9, root: [0x22; 32] },
            target: Checkpoint { epoch: 10, root: [0x33; 32] },
        },
    };
    assert!(sched.sign_xmss(xmss_pk1, att1, None).await.is_ok(), "by_xmss miss must auto-refresh metadata");

    // M15: `/upcheck` MUST return 503 Service Unavailable once scheduler stops!
    let router = build_router(Arc::clone(&sched), &HttpServerConfig::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move { let _ = serve_listener(listener, router, None, rx).await; });
    sched.shutdown();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(sched.is_closed());
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, h1) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move { let _ = h1.await; });
    let req = hyper::Request::builder().uri("/upcheck").header("host", "localhost")
        .body(http_body_util::Full::new(hyper::body::Bytes::new())).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let _ = tx.send(true);
}
