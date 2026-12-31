#![cfg(feature = "experimental-suites")]

//! Merged V5 HTTP security, dual-tier listener, and `.tzw5` witness E2E tests.

mod common;

#[cfg(feature = "v25-dev-unlocked")]
mod m1_http_security {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use super::common::v25::{make_v5_init_request, sign_v5_admin};
    use super::common::{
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
                    slot_id: slot, bls_pk: vinfo.bls_pk.unwrap(), pop_leaf: Some(0),
                    chain_id: CHAIN_ID, genesis_validators_root: GVR, upper_path: None,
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
}

mod witness_e2e {
    use std::fs;
    use std::sync::atomic::Ordering;

    use sha2::{Digest, Sha256};
    use tz_signer_http::v25_witness::{
        fold_v25_upper_path, Tzw5WitnessFile, V25WitnessCache, TZW5_BODY_LEN, TZW5_FILE_LEN,
    };
    use tz_signer_wire::pq_v25::{LeanXmssV25PublicKey, V25_UPPER_PATH_LEN};

    #[test]
    fn tzw5_codec_integrity_and_eviction_on_corruption() {
        let pp = [0x17u8; 20];
        let level10_root = [0x29u8; 20];
        let mut upper_path = [[0u8; 20]; V25_UPPER_PATH_LEN];
        for (i, node) in upper_path.iter_mut().enumerate() {
            node[0] = (i as u8).wrapping_add(1);
            node[19] = 0xEE;
        }
        let leaf_index = (7u32 << 10) + 42;
        let root = fold_v25_upper_path(&pp, leaf_index, level10_root, &upper_path);
        let mut pk_bytes = [0u8; 40];
        pk_bytes[..20].copy_from_slice(&pp);
        pk_bytes[20..].copy_from_slice(&root);
        let pk = LeanXmssV25PublicKey::from_bytes(pk_bytes);

        let file = Tzw5WitnessFile::new(&pk, leaf_index, level10_root, upper_path).unwrap();
        let encoded = file.to_bytes();
        assert_eq!(encoded.len(), TZW5_FILE_LEN);
        let decoded = Tzw5WitnessFile::from_bytes(&encoded).unwrap();
        assert_eq!(decoded, file);
        assert!(decoded.verify_for(&pk, leaf_index).is_ok());

        assert!(Tzw5WitnessFile::from_bytes(&encoded[..TZW5_FILE_LEN - 1]).is_err());

        let mut flipped = encoded.clone();
        flipped[100] ^= 0x01;
        assert!(Tzw5WitnessFile::from_bytes(&flipped).is_err());

        let mut bad_merkle = encoded.clone();
        bad_merkle[72] ^= 0x80;
        let new_sha: [u8; 32] = Sha256::digest(&bad_merkle[..TZW5_BODY_LEN]).into();
        bad_merkle[TZW5_BODY_LEN..].copy_from_slice(&new_sha);
        let parsed_bad = Tzw5WitnessFile::from_bytes(&bad_merkle).unwrap();
        assert!(parsed_bad.verify_for(&pk, leaf_index).is_err());

        let tmp = tempfile::tempdir().unwrap();
        let cache1 = V25WitnessCache::new(tmp.path()).unwrap();
        let path = cache1.store(file).unwrap();
        assert!(path.exists());
        // Canonical two-level sharded layout: <pk_hex>/<b0>/<b1>/<subtree:07>.tzw5
        let rel = path.strip_prefix(tmp.path()).unwrap();
        assert_eq!(rel.components().count(), 4);

        let cache2 = V25WitnessCache::new(tmp.path()).unwrap();
        let loaded = cache2.load_verified_upper_path(&pk, leaf_index).unwrap();
        assert_eq!(loaded.as_slice(), &upper_path);
        assert_eq!(cache2.disk_cold_loads.load(Ordering::Relaxed), 1);

        // Read-only legacy flat fallback works when sharded file is absent.
        fs::remove_file(&path).unwrap();
        let legacy_path = cache2.legacy_flat_file_path(&pk.try_to_array().unwrap(), leaf_index);
        fs::write(&legacy_path, &encoded).unwrap();
        let cache_leg = V25WitnessCache::new(tmp.path()).unwrap();
        assert_eq!(cache_leg.load_verified_upper_path(&pk, leaf_index).unwrap().as_slice(), &upper_path);
        cache_leg.evict(&pk.try_to_array().unwrap(), leaf_index);
        assert!(!legacy_path.exists());

        fs::write(&path, &bad_merkle).unwrap();
        let cache3 = V25WitnessCache::new(tmp.path()).unwrap();
        assert!(cache3.load_verified_upper_path(&pk, leaf_index).is_err());
        assert!(!path.exists(), "corrupt .tzw5 file must be evicted/unlinked from disk");
        assert_eq!(cache3.evictions.load(Ordering::Relaxed), 1);
    }

    #[cfg(feature = "v25-dev-unlocked")]
    mod b32_http_e2e {
        use super::*;
        use std::sync::atomic::AtomicUsize;
        use std::sync::Arc;
        use std::time::Duration;

        use super::super::common::v25::{make_v5_init_request, sign_v5_admin};
        use super::super::common::{
            build_client_tls, fork_info_json, generate_mtls_fixture, mtls_request_h1, CHAIN_ID, GVR,
        };
        use ed25519_dalek::SigningKey;
        use hyper::{Method, StatusCode};
        use serde_json::{json, Value};
        use tokio::net::TcpListener;
        use tokio::sync::watch;
        use tz_signer_core::crypto::xmss_v25;
        use tz_signer_core::ledger::storage::test_harness::{
            DeterministicTestRng, MemoryStorage, TestMonotonicClock,
        };
        use tz_signer_core::ledger::{RawObjectState, V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B};
        use tz_signer_core::v25_state::V25ProductionCeremony;
        use tz_signer_core::SignerEngine;
        use tz_signer_http::api_types::{encode_hex_0x, parse_hex_vec};
        use tz_signer_http::pq_witness::WitnessCache;
        use tz_signer_http::scheduler::GroupCommitScheduler;
        use tz_signer_http::server::{build_router, serve_listener, HttpServerConfig};
        use tz_signer_http::tls::build_server_config_from_pem;
        use tz_signer_http::transport::{InProcessTransport, TeeError, TeeTransport};
        use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25};
        use tz_signer_wire::pq_v25::{
            Erc8517Role, GenerateValidatorRequestV25, LeanXmssV25Signature, V5Mode,
        };
        use tz_signer_wire::pq_v25_ext::{PromoteProductionCeremonyV25, SignEip8483PopV25};

        struct CountingTransport {
            inner: Arc<InProcessTransport<MemoryStorage, DeterministicTestRng, TestMonotonicClock>>,
            calls: Arc<AtomicUsize>,
        }

        impl TeeTransport for CountingTransport {
            fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.inner.invoke(cmd_id, input_frame)
            }
        }

        fn build_real_b32_subtree0_ceremony(
            slot_id: u8,
            seed: [u8; 32],
        ) -> (V25ProductionCeremony, [u8; 20], [[u8; 20]; V25_UPPER_PATH_LEN]) {
            let mut cer = V25ProductionCeremony::new(
                slot_id, V5Mode::Orbit, Erc8517Role::Validator, None, seed, Some([0x77; 32]),
            );
            for s in 0..4u16 {
                assert!(cer.apply_subchunk(0, s).unwrap().chunk_or_final_root.is_none());
            }
            let level10_root = cer.subchunk_frontier[2];
            cer.final_root = Some([0u8; 20]);
            let pp = cer.public_key().unwrap().try_public_param().unwrap();
            cer.final_root = None;

            let mut upper_path = [[0u8; 20]; V25_UPPER_PATH_LEN];
            for (k, slot) in upper_path.iter_mut().enumerate() {
                slot[0] = 0xA0 + (k as u8);
                slot[19] = (k as u8).wrapping_mul(7).wrapping_add(1);
            }
            let final_root = fold_v25_upper_path(&pp, 0, level10_root, &upper_path);
            cer.next_chunk = 4096;
            cer.next_subchunk = 0;
            cer.final_root = Some(final_root);
            if let Some(ref mut vrf) = cer.vrf {
                vrf.next_batch = 1 << 22;
                vrf.final_root = Some([0x88; 40]);
            }
            cer.gen = 100;
            (cer, level10_root, upper_path)
        }

        #[tokio::test]
        async fn b32_tzw5_valid_sign_and_corrupt_witness_zero_smc_zero_dpa_strikes() {
            let admin = SigningKey::from_bytes(&[0x61; 32]);
            let mut eng = SignerEngine::open(
                MemoryStorage::new(),
                DeterministicTestRng::new([0x44; 32]),
                TestMonotonicClock::new(100_000),
            )
            .unwrap();
            let (init_id, init_req) = make_v5_init_request(&admin);
            let dev_pk = eng.handle_init_v25(&init_req).unwrap().device_attest_pk.unwrap();

            let gen_f = sign_v5_admin(&dev_pk, &init_id, &admin, 1, &AdminActionV25::GenerateValidator(
                GenerateValidatorRequestV25 {
                    slot_id: 0, log_lifetime: 32, mode: V5Mode::Orbit,
                    role: Erc8517Role::Validator, erc8517_account: None,
                },
            ));
            assert_eq!(
                eng.handle_admin_v25(&gen_f).unwrap(),
                AdminResponseV25::CeremonyInitialized { slot_id: 0 }
            );
            let raw_cer = eng
                .storage()
                .snapshot_raw(V5_OBJ_CEREMONY_A)
                .or_else(|| eng.storage().snapshot_raw(V5_OBJ_CEREMONY_B))
                .unwrap();
            let seed = V25ProductionCeremony::decode(&raw_cer).unwrap().seed;
            let (final_cer, level10_root, upper_path) = build_real_b32_subtree0_ceremony(0, seed);
            eng.storage_mut().overwrite_raw(
                V5_OBJ_CEREMONY_A,
                RawObjectState::Present(final_cer.encode().unwrap()),
            );
            let mut eng = SignerEngine::open(
                eng.storage().clone(),
                DeterministicTestRng::new([0x45; 32]),
                TestMonotonicClock::new(100_000),
            )
            .unwrap();

            let prom_f = sign_v5_admin(
                &dev_pk,
                &init_id,
                &admin,
                2,
                &AdminActionV25::PromoteProductionCeremony(PromoteProductionCeremonyV25 { slot_id: 0 }),
            );
            let AdminResponseV25::ValidatorGenerated(vinfo) = eng.handle_admin_v25(&prom_f).unwrap()
            else { panic!("expected ValidatorGenerated") };
            let pk = vinfo.xmss_pk.clone().unwrap();

            let pop_f = sign_v5_admin(&dev_pk, &init_id, &admin, 3, &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
                slot_id: 0,
                bls_pk: vinfo.bls_pk.unwrap(),
                pop_leaf: Some(0),
                chain_id: CHAIN_ID,
                genesis_validators_root: GVR,
                upper_path: Some(upper_path.to_vec()),
            }));
            let AdminResponseV25::Eip8483PopSigned { signature: pop_sig, .. } =
                eng.handle_admin_v25(&pop_f).unwrap()
            else { panic!("expected Eip8483PopSigned") };
            let reg_f = sign_v5_admin(&dev_pk, &init_id, &admin, 4, &AdminActionV25::RegisterValidator {
                validator: vinfo,
                proof_of_possession: pop_sig,
            });
            assert_eq!(
                eng.handle_admin_v25(&reg_f).unwrap(),
                AdminResponseV25::ValidatorRegistered { slot_id: 0, pop_leaf: 0 }
            );

            let inner_tr = Arc::new(InProcessTransport::new(eng));
            let smc_calls = Arc::new(AtomicUsize::new(0));
            let counting_tr: Arc<dyn TeeTransport> = Arc::new(CountingTransport {
                inner: Arc::clone(&inner_tr),
                calls: Arc::clone(&smc_calls),
            });

            let tmp = tempfile::tempdir().unwrap();
            let witness = Arc::new(WitnessCache::new(tmp.path()).unwrap());
            let tzw5 = Tzw5WitnessFile::new(&pk, 1, level10_root, upper_path).unwrap();
            let tzw5_path = witness.v25().store(tzw5.clone()).unwrap();

            let fix = generate_mtls_fixture();
            let srv_tls = build_server_config_from_pem(
                &fix.server_cert_pem, &fix.server_key_pem, Some(&fix.ca_pem),
            ).unwrap();
            let h1_tls = build_client_tls(&fix, true, vec![b"http/1.1".to_vec()]);
            let sched = GroupCommitScheduler::spawn(counting_tr, Arc::clone(&witness), Duration::ZERO);
            let router = build_router(sched, &HttpServerConfig {
                enable_admin_http: false,
                enable_metrics: false,
                tls_server_config: Some(Arc::clone(&srv_tls)),
                enable_v25_dev_routes: true,
            });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = watch::channel(false);
            tokio::spawn(async move { let _ = serve_listener(listener, router, Some(srv_tls), rx).await; });

            let sign_url = format!("/api/v1/v25/sign/{}", encode_hex_0x(pk.as_bytes()));

            // 1. Valid b=32 signing using .tzw5 local witness cache (leaf 1).
            let mk_hdr = |slot: &str, body_b: u8| json!({
                "slot": slot, "proposer_index": "0",
                "parent_root": encode_hex_0x(&[0x11; 32]),
                "state_root": encode_hex_0x(&[0x22; 32]),
                "body_root": encode_hex_0x(&[body_b; 32]),
            });
            let req1 = serde_json::to_vec(&json!({
                "type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(),
                "block_header": mk_hdr("10", 0x55), "leaf_index": 1
            })).unwrap();
            let (st, body) = mtls_request_h1(
                addr, Arc::clone(&h1_tls), Method::POST, &sign_url, req1, "application/json",
            ).await;
            assert_eq!(st, StatusCode::OK, "valid b=32 .tzw5 sign failed: {}", String::from_utf8_lossy(&body));
            let rj: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(rj["leaf_index"], 1);
            let sig = LeanXmssV25Signature::try_from_slice(
                &parse_hex_vec(rj["signature"].as_str().unwrap(), "sig").unwrap(),
            ).unwrap();
            let msg: [u8; 40] = parse_hex_vec(rj["signing_message"].as_str().unwrap(), "msg")
                .unwrap()
                .try_into()
                .unwrap();
            assert!(xmss_v25::verify(&pk, &msg, &sig).is_ok());
            assert_eq!(smc_calls.load(Ordering::SeqCst), 1);

            // 2. Corrupt .tzw5 (flipped byte, tampered SHA-256, bad Merkle sibling with valid SHA-256):
            //    Each intercepted locally -> evicted from disk -> 503 -> 0 SMC calls & 0 DPA strikes!
            let valid_bytes = tzw5.to_bytes();
            let pk_arr = pk.try_to_array().unwrap();
            let corruptions: Vec<(&str, Vec<u8>)> = vec![
                ("flipped_byte", { let mut b = valid_bytes.clone(); b[120] ^= 0x04; b }),
                ("tampered_sha256", { let mut b = valid_bytes.clone(); b[TZW5_FILE_LEN - 1] ^= 0xFF; b }),
                ("bad_merkle_sibling_rehashed", {
                    let mut b = valid_bytes.clone();
                    b[72] ^= 0x40;
                    let sha: [u8; 32] = Sha256::digest(&b[..TZW5_BODY_LEN]).into();
                    b[TZW5_BODY_LEN..].copy_from_slice(&sha);
                    b
                }),
            ];

            let req2 = serde_json::to_vec(&json!({
                "type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(),
                "block_header": mk_hdr("11", 0x66), "leaf_index": 2
            })).unwrap();

            for (label, bad_bytes) in corruptions {
                witness.v25().evict(&pk_arr, 2);
                fs::write(&tzw5_path, &bad_bytes).unwrap();
                let calls_before = smc_calls.load(Ordering::SeqCst);
                let evicts_before = witness.v25().evictions.load(Ordering::Relaxed);

                let (st_err, _) = mtls_request_h1(
                    addr, Arc::clone(&h1_tls), Method::POST, &sign_url, req2.clone(), "application/json",
                ).await;
                assert_eq!(st_err, StatusCode::SERVICE_UNAVAILABLE, "{label}: must fail locally with 503");
                assert_eq!(smc_calls.load(Ordering::SeqCst), calls_before, "{label}: 0 SMC calls allowed");
                assert!(!tzw5_path.exists(), "{label}: corrupt .tzw5 must be evicted/unlinked");
                assert!(witness.v25().evictions.load(Ordering::Relaxed) > evicts_before);
            }

            let dpa_strikes = inner_tr.with_engine(|e| e.handle_status_v25().unwrap().slots[0].dpa_strikes);
            assert_eq!(dpa_strikes, 0, "corrupt .tzw5 must cause ZERO DPA strikes");
            let _ = tx.send(true);
        }
    }
}
