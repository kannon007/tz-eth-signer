#![cfg(feature = "legacy-v4-tests")]

//! Round-2 HTTP Security Regression Tests (`#255` MEDIUM #3, LOW #4):
//! - MEDIUM #3: `--enable-admin-http=true --enable-metrics=false` returns `404` on `/metrics`.
//! - LOW #4: Co-batched XMSS & VRF duties hitting a corrupt `.tzwt`/`.tzvr` file both defer and
//!   succeed after a single in-batch self-healing re-warm (zero `503 MissingTree`, zero DPA strikes).

mod common;

use std::fs;
use std::sync::Arc;
use std::time::Duration;

use hyper::{Method, StatusCode};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tz_signer_http::pq_witness::WitnessCache;
use tz_signer_http::scheduler::{GroupCommitScheduler, SignOutcome};
use tz_signer_http::server::{build_router, serve_listener, HttpServerConfig};
use tz_signer_http::tls::build_server_config_from_pem;
use tz_signer_http::transport::TeeTransport;
use tz_signer_wire::*;

use common::{
    build_client_tls, generate_mtls_fixture, make_initialized_transport, mtls_request_h1,
    HybridAdmin, GVR,
};

#[tokio::test]
async fn r2_m3_enable_metrics_false_returns_404_even_when_admin_http_is_enabled() {
    let fix = generate_mtls_fixture();
    let srv_tls =
        build_server_config_from_pem(&fix.server_cert_pem, &fix.server_key_pem, Some(&fix.ca_pem))
            .unwrap();
    let h1_tls = build_client_tls(&fix, true, vec![b"http/1.1".to_vec()]);
    let admin = HybridAdmin::new([0x81; 32], [0x82; 32]);
    let tr = make_initialized_transport(&admin);
    let tmp = tempfile::tempdir().unwrap();
    let witness = Arc::new(WitnessCache::new(tmp.path()).unwrap());
    let sched = GroupCommitScheduler::spawn(tr as Arc<dyn TeeTransport>, witness, Duration::ZERO);

    let router = build_router(
        sched,
        &HttpServerConfig {
            enable_admin_http: true,
            enable_metrics: false,
            tls_server_config: Some(Arc::clone(&srv_tls)),
            ..HttpServerConfig::default()
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_listener(listener, router, Some(srv_tls), rx).await;
    });

    // Admin HTTP is enabled -> /api/v1/tz/status returns 200 OK.
    let (st_admin, _) =
        mtls_request_h1(addr, Arc::clone(&h1_tls), Method::GET, "/api/v1/tz/status", vec![], "application/octet-stream")
            .await;
    assert_eq!(st_admin, StatusCode::OK);

    // `--enable-metrics=false` MUST strictly return 404 even though `--enable-admin-http=true`!
    let (st_metrics, _) =
        mtls_request_h1(addr, h1_tls, Method::GET, "/metrics", vec![], "text/plain").await;
    assert_eq!(st_metrics, StatusCode::NOT_FOUND);

    let _ = tx.send(true);
}

#[tokio::test]
async fn r2_l4_cobatched_corrupt_tzwt_and_tzvr_both_defer_and_self_heal() {
    let admin = HybridAdmin::new([0x83; 32], [0x84; 32]);
    let tr = make_initialized_transport(&admin);
    let kg = admin.sign_envelope(
        1,
        &AdminAction::GenerateKey {
            scheme_id: SCHEME_DUAL_BLS_XMSS,
            with_vrf: true,
            inline_finalize_top: false,
        },
    );
    let _ = tr.invoke(CMD_ADMIN, &kg).unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let bounds = LeafRegionBounds::default_regions();
    let slot_tree_idx = (bounds[1].start >> XMSS_LAYER_HEIGHT) as u16;

    // Warm Top + SlotDuty bottom tree + VRF chunk 0 using cache1.
    let witness1 = Arc::new(WitnessCache::new(tmp.path()).unwrap());
    let sched1 = GroupCommitScheduler::spawn(
        Arc::clone(&tr) as Arc<dyn TeeTransport>,
        Arc::clone(&witness1),
        Duration::ZERO,
    );
    sched1.warm_validator_trees(ValidatorSlotId(0), &[slot_tree_idx], &[0]).await.unwrap();
    let xmss_pk = sched1.get_pubkeys().await.unwrap()[0].xmss_pk.unwrap();
    sched1.shutdown();

    // Corrupt BOTH the SlotDuty `.tzwt` and VRF `.tzvr` files on disk!
    let bot_path = witness1.bottom_path(ValidatorSlotId(0), slot_tree_idx);
    let mut bot_bytes = fs::read(&bot_path).unwrap();
    let last_bot = bot_bytes.len() - 48;
    bot_bytes[last_bot] ^= 0x5a;
    fs::write(&bot_path, &bot_bytes).unwrap();

    let vrf_path = witness1.vrf_path(ValidatorSlotId(0), 0);
    let mut vrf_bytes = fs::read(&vrf_path).unwrap();
    let last_vrf = vrf_bytes.len() - 48;
    vrf_bytes[last_vrf] ^= 0xa5;
    fs::write(&vrf_path, &vrf_bytes).unwrap();

    // Fresh WitnessCache (cold RAM) + 40ms coalesce window so both concurrent requests enter ONE batch!
    let witness2 = Arc::new(WitnessCache::new(tmp.path()).unwrap());
    let sched2 = GroupCommitScheduler::spawn(
        Arc::clone(&tr) as Arc<dyn TeeTransport>,
        Arc::clone(&witness2),
        Duration::from_millis(40),
    );
    // Pre-populate metadata so both tasks submit straight into the same coalesce window.
    let _ = sched2.get_pubkeys().await.unwrap();

    let fork_info = ForkInfo {
        fork: Fork { previous_version: [0; 4], current_version: [3, 0, 0, 0], epoch: 0 },
        genesis_validators_root: GVR,
    };
    let duty_blk = PqDutyPayload::BlockProposal {
        fork_info: fork_info.clone(),
        header: BeaconBlockHeader {
            slot: 32,
            proposer_index: 1,
            parent_root: [0x11; 32],
            state_root: [0x22; 32],
            body_root: [0x33; 32],
        },
    };
    let duty_sc = PqDutyPayload::SyncCommittee {
        fork_info: fork_info.clone(),
        data: SyncCommitteeMessageData { beacon_block_root: [0x44; 32], slot: 32 },
    };

    // Co-batch 2 same-tree XMSS duties (BlockProposal + SyncCommittee at slot 32) AND 2 same-chunk VRF duties!
    let (r_blk, r_sc, r_vrf1, r_vrf2) = tokio::join!(
        sched2.sign_xmss(xmss_pk, duty_blk, None),
        sched2.sign_xmss(xmss_pk, duty_sc, None),
        sched2.reveal_vrf(xmss_pk, fork_info.clone(), 32),
        sched2.reveal_vrf(xmss_pk, fork_info, 33),
    );
    assert!(
        matches!(r_blk, Ok(SignOutcome::Xmss { .. })),
        "co-batched XMSS item 1 must self-heal and succeed: {r_blk:?}"
    );
    assert!(
        matches!(r_sc, Ok(SignOutcome::Xmss { .. })),
        "co-batched XMSS item 2 must piggyback deferral and succeed (no 503 MissingTree): {r_sc:?}"
    );
    assert!(
        matches!(r_vrf1, Ok(SignOutcome::Vrf { slot: 32, .. })),
        "co-batched VRF item 1 must self-heal and succeed: {r_vrf1:?}"
    );
    assert!(
        matches!(r_vrf2, Ok(SignOutcome::Vrf { slot: 33, .. })),
        "co-batched VRF item 2 must piggyback deferral and succeed (no 503 MissingTree): {r_vrf2:?}"
    );

    // Zero DPA strikes recorded!
    let status = sched2.get_status().await.unwrap();
    assert_eq!(status.locked_dpa_count, 0);
    sched2.shutdown();
}
