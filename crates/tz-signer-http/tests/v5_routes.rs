//! V5 / V25 route gating, transport contracts, and dual-tier JSON/Admin integration tests.

mod common;

use std::sync::Arc;
use std::time::Duration;

use hyper::{Method, StatusCode};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::SignerEngine;
use tz_signer_http::pq_witness::WitnessCache;
use tz_signer_http::scheduler::GroupCommitScheduler;
use tz_signer_http::server::{
    build_admin_router, build_router, serve_listener, HttpServerConfig,
};
use tz_signer_http::tls::build_server_config_from_pem;
use tz_signer_http::transport::{InProcessTransport, TeeTransport};

use common::{build_client_tls, generate_mtls_fixture, mtls_request_h1};

#[tokio::test]
async fn closed_routes_by_default_on_consensus_and_admin_listeners() {
    let fix = generate_mtls_fixture();
    let srv_tls = build_server_config_from_pem(
        &fix.server_cert_pem,
        &fix.server_key_pem,
        Some(&fix.ca_pem),
    )
    .unwrap();
    let h1_tls = build_client_tls(&fix, true, vec![b"http/1.1".to_vec()]);
    let mut seed = [0; 32];
    getrandom::getrandom(&mut seed).unwrap();
    let engine = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new(seed),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let tr = Arc::new(InProcessTransport::new(engine));
    let tmp = tempfile::tempdir().unwrap();
    let witness = Arc::new(WitnessCache::new(tmp.path()).unwrap());
    let sched = GroupCommitScheduler::spawn(tr as Arc<dyn TeeTransport>, witness, Duration::ZERO);

    let cfg = HttpServerConfig {
        enable_admin_http: true,
        enable_metrics: false,
        tls_server_config: Some(Arc::clone(&srv_tls)),
        ..HttpServerConfig::default()
    };
    let cons_router = build_router(Arc::clone(&sched), &cfg);
    let admin_router = build_admin_router(sched, &cfg);

    let cons_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cons_addr = cons_listener.local_addr().unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    let (rx2, tls2) = (rx.clone(), Arc::clone(&srv_tls));
    tokio::spawn(async move {
        let _ = serve_listener(cons_listener, cons_router, Some(srv_tls), rx).await;
    });
    tokio::spawn(async move {
        let _ = serve_listener(admin_listener, admin_router, Some(tls2), rx2).await;
    });

    for (method, url) in [
        (Method::POST, "/api/v1/pq/sign/x"),
        (Method::POST, "/api/v1/pq/vrf/x"),
        (Method::POST, "/api/v1/pq/pop"),
        (Method::GET, "/api/v1/tz/status"),
        (Method::POST, "/api/v1/tz/admin"),
        (Method::POST, "/api/v1/tz/derive-r0"),
        (Method::POST, "/api/v1/tz/export-leaves"),
        (Method::POST, "/api/v1/tz/finalize-tree"),
        (Method::POST, "/api/v1/tz/warm/0"),
        (Method::GET, "/api/v1/v25/status"),
        (Method::GET, "/api/v1/v25/pubkeys"),
        (Method::POST, "/api/v1/v25/sign/0x00"),
        (Method::POST, "/api/v1/v25/vrf/0x00"),
        (Method::GET, "/api/v1/tz/v25/status"),
        (Method::GET, "/api/v1/tz/v25/pubkeys"),
        (Method::POST, "/api/v1/tz/v25/init"),
        (Method::POST, "/api/v1/tz/v25/admin"),
        (Method::POST, "/api/v1/tz/v25/generate"),
        (Method::POST, "/api/v1/tz/v25/finalize-tree"),
        (Method::POST, "/api/v1/tz/v25/finalize-batch"),
        (Method::POST, "/api/v1/tz/v25/sign-batch"),
        (Method::POST, "/api/v1/tz/v25/sign"),
        (Method::POST, "/api/v1/tz/v25/eip8559/export"),
        (Method::POST, "/api/v1/tz/v25/eip8559/import"),
        (Method::POST, "/api/v1/tz/v25/export-level10-roots"),
        (Method::POST, "/api/v1/tz/v25/export-vrf-level10-roots"),
        (Method::GET, "/api/v1/tz/v25/eip8559/frozen-bundle"),
    ] {
        let (st, _) =
            mtls_request_h1(cons_addr, h1_tls.clone(), method, url, vec![], "application/json")
                .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "consensus {url}");
    }

    for (method, url) in [
        (Method::GET, "/api/v1/tz/v25/status"),
        (Method::GET, "/api/v1/tz/v25/pubkeys"),
        (Method::POST, "/api/v1/tz/v25/init"),
        (Method::POST, "/api/v1/tz/v25/sign"),
        (Method::POST, "/api/v1/tz/v25/eip8559/export"),
        (Method::POST, "/api/v1/tz/v25/eip8559/import"),
        (Method::POST, "/api/v1/tz/v25/export-level10-roots"),
        (Method::POST, "/api/v1/tz/v25/export-vrf-level10-roots"),
        (Method::GET, "/api/v1/tz/v25/eip8559/frozen-bundle"),
    ] {
        let (st, _) = mtls_request_h1(
            admin_addr,
            h1_tls.clone(),
            method,
            url,
            vec![],
            "application/octet-stream",
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "admin {url}");
    }

    let (st, _) = mtls_request_h1(
        cons_addr,
        h1_tls,
        Method::POST,
        "/api/v1/eth2/sign/x",
        vec![],
        "application/json",
    )
    .await;
    assert_ne!(st, StatusCode::NOT_FOUND);
    let _ = tx.send(true);
}

#[cfg(feature = "experimental-suites")]
#[test]
fn transport_v25_read_only_and_capacity_contracts() {
    use tz_signer_http::transport::{is_read_only_cmd, output_capacity_for_cmd};
    use tz_signer_wire::{
        CMD_ADMIN_V25, CMD_EIP8559_EXPORT_V25, CMD_EIP8559_IMPORT_V25,
        CMD_EXPORT_LEVEL10_ROOTS_V25, CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, CMD_FINALIZE_BATCH_V25,
        CMD_FINALIZE_TREE_V25, CMD_GENERATE_VALIDATOR_V25, CMD_GET_FROZEN_BUNDLE_V25,
        CMD_GET_PUBKEYS_V25, CMD_INIT_V25, CMD_REVEAL_VRF_V25, CMD_SIGN_BATCH_V25, CMD_SIGN_V25,
        CMD_STATUS_V25, MAX_WIRE_MESSAGE_SIZE,
    };

    let ro_cmds = [
        CMD_STATUS_V25,
        CMD_GET_PUBKEYS_V25,
        CMD_EXPORT_LEVEL10_ROOTS_V25,
        CMD_GET_FROZEN_BUNDLE_V25,
        CMD_REVEAL_VRF_V25,
        CMD_EXPORT_VRF_LEVEL10_ROOTS_V25,
    ];
    let rw_cmds = [
        CMD_INIT_V25,
        CMD_ADMIN_V25,
        CMD_GENERATE_VALIDATOR_V25,
        CMD_FINALIZE_TREE_V25,
        CMD_FINALIZE_BATCH_V25,
        CMD_SIGN_BATCH_V25,
        CMD_SIGN_V25,
        CMD_EIP8559_EXPORT_V25,
        CMD_EIP8559_IMPORT_V25,
    ];
    assert_eq!(ro_cmds.len() + rw_cmds.len(), 15);
    for cmd in ro_cmds {
        assert!(is_read_only_cmd(cmd), "0x{cmd:04x} must be read-only");
    }
    for cmd in rw_cmds {
        assert!(!is_read_only_cmd(cmd), "0x{cmd:04x} must not be read-only");
    }
    assert_eq!(output_capacity_for_cmd(CMD_INIT_V25), 8 * 1024);
    assert_eq!(output_capacity_for_cmd(CMD_ADMIN_V25), 64 * 1024);
    assert_eq!(output_capacity_for_cmd(CMD_GET_PUBKEYS_V25), MAX_WIRE_MESSAGE_SIZE);
    assert_eq!(output_capacity_for_cmd(CMD_STATUS_V25), 16 * 1024);
    assert_eq!(output_capacity_for_cmd(CMD_GENERATE_VALIDATOR_V25), 16 * 1024);
    assert_eq!(output_capacity_for_cmd(CMD_FINALIZE_TREE_V25), 16 * 1024);
    assert_eq!(output_capacity_for_cmd(CMD_FINALIZE_BATCH_V25), 16 * 1024);
    assert_eq!(output_capacity_for_cmd(CMD_SIGN_BATCH_V25), 256 * 1024);
    assert_eq!(output_capacity_for_cmd(CMD_SIGN_V25), 16 * 1024);
    assert_eq!(output_capacity_for_cmd(CMD_EIP8559_EXPORT_V25), 16 * 1024);
    assert_eq!(output_capacity_for_cmd(CMD_EIP8559_IMPORT_V25), 8 * 1024);
    assert_eq!(output_capacity_for_cmd(CMD_EXPORT_LEVEL10_ROOTS_V25), 4 * 1024);
    assert_eq!(output_capacity_for_cmd(CMD_GET_FROZEN_BUNDLE_V25), 64 * 1024);
    assert_eq!(output_capacity_for_cmd(CMD_REVEAL_VRF_V25), 4 * 1024);
    assert_eq!(output_capacity_for_cmd(CMD_EXPORT_VRF_LEVEL10_ROOTS_V25), 4 * 1024);
}

#[cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]
mod v25_unlocked_routes {
    use super::*;
    use common::v25::{make_v5_init_request, sign_v5_admin};
    use common::{
        build_client_tls_from_pems, fork_info_json, generate_dual_tier_mtls_fixture, CAPELLA_FV,
        CHAIN_ID, GFV, GVR,
    };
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
        let fix = generate_dual_tier_mtls_fixture();
        let cons_srv_tls = build_server_config_from_pem(
            &fix.server_cert_pem, &fix.server_key_pem, Some(&fix.consensus_ca_pem),
        ).unwrap();
        let admin_srv_tls = build_server_config_from_pem(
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

        let engine = SignerEngine::open(
            MemoryStorage::new(),
            DeterministicTestRng::new([0x33; 32]),
            TestMonotonicClock::new(100_000),
        ).unwrap();
        let tr = Arc::new(InProcessTransport::new(engine));
        let tmp = tempfile::tempdir().unwrap();
        let sched = GroupCommitScheduler::spawn(
            Arc::clone(&tr) as Arc<dyn TeeTransport>,
            Arc::new(WitnessCache::new(tmp.path()).unwrap()),
            Duration::ZERO,
        );
        let cfg = HttpServerConfig {
            enable_admin_http: true,
            enable_metrics: false,
            tls_server_config: Some(Arc::clone(&cons_srv_tls)),
            enable_v25_dev_routes: true,
        };
        let (cons_router, admin_router) = (build_router(Arc::clone(&sched), &cfg), build_admin_router(sched, &cfg));
        let cons_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cons_addr = cons_l.local_addr().unwrap();
        let admin_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let admin_addr = admin_l.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let rx2 = rx.clone();
        tokio::spawn(async move { let _ = serve_listener(cons_l, cons_router, Some(cons_srv_tls), rx).await; });
        tokio::spawn(async move { let _ = serve_listener(admin_l, admin_router, Some(admin_srv_tls), rx2).await; });

        // 1. Clean-slate CMD_INIT_V25 via --admin-bind (and confirm --bind returns 404).
        let admin = SigningKey::from_bytes(&[0x52; 32]);
        let (init_id, init_req) = make_v5_init_request(&admin);
        let init_frame = encode_frame(&init_req).unwrap();
        let (st_404, _) = mtls_request_h1(
            cons_addr, Arc::clone(&cons_cli), Method::POST, "/api/v1/tz/v25/init",
            init_frame.clone(), "application/octet-stream",
        ).await;
        assert_eq!(st_404, StatusCode::NOT_FOUND);

        let (st, raw) = mtls_request_h1(
            admin_addr, Arc::clone(&admin_cli), Method::POST, "/api/v1/tz/v25/init",
            init_frame, "application/octet-stream",
        ).await;
        assert_eq!(st, StatusCode::OK);
        let init_resp = decode_ta_result::<InitResponseV25>(&raw).unwrap().unwrap();
        assert_eq!(init_resp.boot_state, BootStateV25::P5Sealed);
        let dev_pk = init_resp.device_attest_pk.unwrap();

        // 2. Generate pruned b=4 validator via --admin-bind, sign PoP, and register.
        let gen_f = sign_v5_admin(&dev_pk, &init_id, &admin, 1, &AdminActionV25::GenerateValidator(
            GenerateValidatorRequestV25 {
                slot_id: 0, log_lifetime: 4, mode: V5Mode::Orbit,
                role: Erc8517Role::Validator, erc8517_account: Some(0),
            },
        ));
        let (st, raw) = mtls_request_h1(
            admin_addr, Arc::clone(&admin_cli), Method::POST, "/api/v1/tz/v25/generate",
            gen_f, "application/octet-stream",
        ).await;
        assert_eq!(st, StatusCode::OK);
        let AdminResponseV25::ValidatorGenerated(vinfo) =
            decode_ta_result::<AdminResponseV25>(&raw).unwrap().unwrap()
        else { panic!("expected ValidatorGenerated") };
        let pk = vinfo.xmss_pk.clone().unwrap();

        let pop_f = sign_v5_admin(&dev_pk, &init_id, &admin, 2, &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
            slot_id: 0, bls_pk: vinfo.bls_pk.unwrap(), pop_leaf: Some(0),
            chain_id: CHAIN_ID, genesis_validators_root: GVR, upper_path: None,
        }));
        let (st, raw) = mtls_request_h1(
            admin_addr, Arc::clone(&admin_cli), Method::POST, "/api/v1/tz/v25/admin",
            pop_f, "application/octet-stream",
        ).await;
        assert_eq!(st, StatusCode::OK);
        let AdminResponseV25::Eip8483PopSigned { signature: pop_sig, .. } =
            decode_ta_result::<AdminResponseV25>(&raw).unwrap().unwrap()
        else { panic!("expected Eip8483PopSigned") };

        let reg_f = sign_v5_admin(&dev_pk, &init_id, &admin, 3, &AdminActionV25::RegisterValidator {
            validator: vinfo, proof_of_possession: pop_sig,
        });
        let (st, raw) = mtls_request_h1(
            admin_addr, Arc::clone(&admin_cli), Method::POST, "/api/v1/tz/v25/admin",
            reg_f, "application/octet-stream",
        ).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            decode_ta_result::<AdminResponseV25>(&raw).unwrap(),
            Ok(AdminResponseV25::ValidatorRegistered { slot_id: 0, pop_leaf: 0 }),
        );

        // 3. GET /api/v1/v25/status & pubkeys JSON on --bind, plus raw binary on --admin-bind.
        let (st, body) = mtls_request_h1(
            cons_addr, Arc::clone(&cons_cli), Method::GET, "/api/v1/v25/status", vec![], "application/json",
        ).await;
        assert_eq!(st, StatusCode::OK);
        let sj: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(sj["boot_state"], "P5Sealed");
        assert!(sj["storage_fault"].is_null());
        assert_eq!(sj["init_id"], encode_hex_0x(&init_id));
        assert_eq!(sj["v25_admin_nonce"], 3);
        assert_eq!(sj["active_slot_count"], 1);
        assert_eq!(sj["slots"][0]["xmss_pk"], encode_hex_0x(pk.as_bytes()));
        assert_eq!(sj["slots"][0]["handover_state"], "NativeFresh");
        assert!(sj["slots"][0]["expected_source_device_pk"].is_null());
        assert_eq!(sj["device_attest_pk"].as_str().unwrap().len(), 66);
        assert_eq!(sj["import_x25519_pk"].as_str().unwrap().len(), 66);
        assert_eq!(sj["has_import_pq_psk"], false);
        assert!(sj["telemetry"].is_object());

        let (st, body) = mtls_request_h1(
            cons_addr, Arc::clone(&cons_cli), Method::GET, "/api/v1/v25/pubkeys", vec![], "application/json",
        ).await;
        assert_eq!(st, StatusCode::OK);
        let pks: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(pks[0]["xmss_pk"], encode_hex_0x(pk.as_bytes()));

        let (st, raw) = mtls_request_h1(
            admin_addr, Arc::clone(&admin_cli), Method::GET, "/api/v1/tz/v25/status", vec![], "application/octet-stream",
        ).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(decode_ta_result::<StatusResponseV25>(&raw).unwrap().unwrap().active_slot_count, 1);
        let (st, raw) = mtls_request_h1(
            admin_addr, Arc::clone(&admin_cli), Method::GET, "/api/v1/tz/v25/pubkeys", vec![], "application/octet-stream",
        ).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(decode_ta_result::<GetPubkeysResponseV25>(&raw).unwrap().unwrap().validators.len(), 1);

        // 4. POST /api/v1/v25/sign/{pubkey} on --bind (pruned b=4 BlockProposal at leaf 1).
        let sign_json = serde_json::to_vec(&json!({
            "type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(),
            "block_header": {
                "slot": "10", "proposer_index": "0",
                "parent_root": encode_hex_0x(&[0x11; 32]),
                "state_root": encode_hex_0x(&[0x22; 32]),
                "body_root": encode_hex_0x(&[0xAB; 32]),
            },
            "leaf_index": 1
        })).unwrap();
        let (st, body) = mtls_request_h1(
            cons_addr, Arc::clone(&cons_cli), Method::POST,
            &format!("/api/v1/v25/sign/{}", encode_hex_0x(pk.as_bytes())),
            sign_json, "application/json",
        ).await;
        assert_eq!(st, StatusCode::OK);
        let rj: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(rj["leaf_index"], 1);
        let sig = LeanXmssV25Signature::try_from_slice(
            &parse_hex_vec(rj["signature"].as_str().unwrap(), "sig").unwrap(),
        ).unwrap();
        let msg: [u8; 40] = parse_hex_vec(rj["signing_message"].as_str().unwrap(), "msg").unwrap().try_into().unwrap();
        assert!(xmss_v25::verify(&pk, &msg, &sig).is_ok());

        // 5. WP-2C aligned binary proxy routes on --admin-bind: /sign, /eip8559/import, /eip8559/export.
        let bin_sign = SignV25Request {
            target: ValidatorTargetV25::Slot(0), leaf_index: Some(2), upper_path: None,
            duty: V25ConsensusDuty::BlockProposal {
                fork_info: ForkInfo { fork: Fork { previous_version: GFV, current_version: CAPELLA_FV, epoch: 0 }, genesis_validators_root: GVR },
                header: BeaconBlockHeader {
                    slot: 11, proposer_index: 0, parent_root: [0x11; 32], state_root: [0x22; 32], body_root: [0xAC; 32],
                },
            },
        };
        let (st, raw) = mtls_request_h1(
            admin_addr, Arc::clone(&admin_cli), Method::POST, "/api/v1/tz/v25/sign",
            encode_frame(&bin_sign).unwrap(), "application/octet-stream",
        ).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(decode_ta_result::<SignV25Response>(&raw).unwrap().unwrap().leaf_index, 2);

        let imp_f = sign_v5_admin(&dev_pk, &init_id, &admin, 4, &AdminActionV25::Eip8559Import(Eip8559ImportRequestV25 {
            format_version: 6, slot_id: 0, genesis_validators_root: GVR, xmss_pk: pk.clone(),
            closed_intervals: vec![Eip8559IntervalV25 { first: 3, last: 4 }],
            highest_block_slot: None, highest_source_epoch: None, highest_target_epoch: None,
            source_revocation_receipt: None, transfer_id: [0x99; 32],
            frozen: false, source_init_id: None, source_anchor_gen: None,
            source_manifest_hash: None, source_device_pk: None,
            handover_attestation_sig: None, require_verified_tombstone: false, target_nonce: None,
            signed_blocks: Vec::new(), signed_attestations: Vec::new(),
        }));
        let (st, raw) = mtls_request_h1(
            admin_addr, Arc::clone(&admin_cli), Method::POST, "/api/v1/tz/v25/eip8559/import",
            imp_f, "application/octet-stream",
        ).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(decode_ta_result::<Eip8559ImportResponseV25>(&raw).unwrap().unwrap().slot_id, 0);

        let dis_f = sign_v5_admin(&dev_pk, &init_id, &admin, 5, &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }));
        let (st, raw) = mtls_request_h1(
            admin_addr, Arc::clone(&admin_cli), Method::POST, "/api/v1/tz/v25/admin",
            dis_f, "application/octet-stream",
        ).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            decode_ta_result::<AdminResponseV25>(&raw).unwrap(),
            Ok(AdminResponseV25::ValidatorDisabled { slot_id: 0 }),
        );

        let exp_f = sign_v5_admin(&dev_pk, &init_id, &admin, 6, &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
            slot_id: 0, freeze_for_handover: false, target_device_pk: None, target_nonce: None,
        }));
        let (st, raw) = mtls_request_h1(
            admin_addr, admin_cli, Method::POST, "/api/v1/tz/v25/eip8559/export",
            exp_f, "application/octet-stream",
        ).await;
        assert_eq!(st, StatusCode::OK);
        let exp = decode_ta_result::<Eip8559ExportResponseV25>(&raw).unwrap().unwrap();
        assert_eq!(exp.xmss_pk, pk);

        let _ = tx.send(true);
    }
}
