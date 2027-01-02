#![cfg(feature = "experimental-suites")]

//! V5 HTTP anti-DoS prechecks, Defect-3 VRF `slot_id` enforcement, dual-tier listener isolation,
//! `.tzw5`/`.tzvr5` witness integrity/eviction, and real `/metrics` counter tests.

mod common;

#[cfg(feature = "v25-dev-unlocked")]
mod m1_http_security {
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    use super::common::v25::{
        make_v5_init_request, provision_pruned_validator, sign_v5_admin,
        spawn_dual_tier_v25_servers, CountingTransport,
    };
    use super::common::{fork_info_json, mtls_request_h1};
    use ed25519_dalek::SigningKey;
    use hyper::{Method, StatusCode};
    use serde_json::json;
    use tz_signer_core::SignerEngine;
    use tz_signer_http::api_types::encode_hex_0x;
    use tz_signer_http::pq_witness::WitnessCache;
    use tz_signer_http::transport::{decode_ta_result, InProcessTransport, TeeTransport};
    use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25};
    use tz_signer_wire::pq_v25::{
        Erc8517Role, ExportLevel10RootsRequestV25, ExportLevel10RootsResponseV25,
        GenerateValidatorRequestV25, V5Mode, V25_UPPER_PATH_LEN,
    };
    use tz_signer_wire::pq_v25_handover::{
        Eip8559BoardFreezeRequestV25, Eip8559BoardFreezeResponseV25,
    };
    use tz_signer_wire::encode_frame;
    use tz_test_support::{DeterministicTestRng, MemoryStorage, TestMonotonicClock};

    #[tokio::test]
    async fn m1_http_anti_dos_prechecks_slot_id_anti_override_vrf_slot_id_and_admin_routes() {
        let admin = SigningKey::from_bytes(&[0x71; 32]);
        let mut eng = SignerEngine::open(MemoryStorage::new(), DeterministicTestRng::new([0x72; 32]), TestMonotonicClock::new(100_000)).unwrap();
        let (init_id, init_req) = make_v5_init_request(&admin);
        let dev_pk = eng.handle_init_v25(&init_req).unwrap().device_attest_pk.unwrap();

        let mut nonce = 0u64;
        let pk0 = provision_pruned_validator(&mut eng, &dev_pk, &init_id, &admin, &mut nonce, 0).xmss_pk.unwrap();
        let _pk1 = provision_pruned_validator(&mut eng, &dev_pk, &init_id, &admin, &mut nonce, 1).xmss_pk.unwrap();
        nonce += 1;
        eng.handle_admin_v25(&sign_v5_admin(&dev_pk, &init_id, &admin, nonce, &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id: 2, log_lifetime: 32, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: Some(2),
        }))).unwrap();

        let counting = Arc::new(CountingTransport::new(Arc::new(InProcessTransport::new(eng))));
        let tmp = tempfile::tempdir().unwrap();
        let (cons_addr, admin_addr, cons_cli, admin_cli, tx) = spawn_dual_tier_v25_servers(
            Arc::clone(&counting) as Arc<dyn TeeTransport>,
            Arc::new(WitnessCache::new(tmp.path()).unwrap()),
            false, true,
        ).await;

        let pk0_hex = encode_hex_0x(pk0.as_bytes());
        let sign_url0 = format!("/api/v1/v25/sign/{pk0_hex}");
        let eth2_url0 = format!("/api/v1/eth2/sign/{pk0_hex}");
        let vrf_url0 = format!("/api/v1/v25/vrf/{pk0_hex}");
        let hdr = json!({
            "slot": "10", "proposer_index": "0",
            "parent_root": encode_hex_0x(&[0x11; 32]), "state_root": encode_hex_0x(&[0x22; 32]),
            "body_root": encode_hex_0x(&[0xAA; 32]),
        });
        let bad_path: Vec<String> = (0..V25_UPPER_PATH_LEN).map(|i| encode_hex_0x(&[i as u8; 20])).collect();
        let l10 = encode_hex_0x(&[0x55; 20]);

        // 1. All 0-SMC HTTP 400 rejections.
        for (label, body) in [
            ("raw_block_root_blind_sign", json!({"type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(), "block_slot": "10", "block_root": encode_hex_0x(&[0xAA; 32]), "leaf_index": 1})),
            ("upper_path_missing_level10_root", json!({"type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(), "block_header": hdr, "leaf_index": 1, "upper_path": bad_path})),
            ("upper_path_missing_leaf_index", json!({"type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(), "block_header": hdr, "level10_root": l10, "upper_path": bad_path})),
            ("upper_path_bad_fold", json!({"type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(), "block_header": hdr, "leaf_index": 1, "level10_root": l10, "upper_path": bad_path})),
            ("level10_root_without_upper_path", json!({"type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(), "block_header": hdr, "leaf_index": 1, "level10_root": l10})),
        ] {
            let before = counting.total_calls.load(Ordering::SeqCst);
            let (st, _) = mtls_request_h1(cons_addr, Arc::clone(&cons_cli), Method::POST, &sign_url0, serde_json::to_vec(&body).unwrap(), "application/json").await;
            assert_eq!((st, counting.total_calls.load(Ordering::SeqCst)), (StatusCode::BAD_REQUEST, before), "{label}");
        }

        // 2. Sign slot_id anti-override: mismatched -> 400 (0 CMD_SIGN_V25 SMC); matching -> 200.
        for bad_slot in [1u8, 40u8] {
            let before = counting.sign_v25_calls.load(Ordering::SeqCst);
            let body = serde_json::to_vec(&json!({"type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(), "block_header": hdr, "leaf_index": 1, "slot_id": bad_slot})).unwrap();
            let (st, _) = mtls_request_h1(cons_addr, Arc::clone(&cons_cli), Method::POST, &sign_url0, body, "application/json").await;
            assert_eq!((st, counting.sign_v25_calls.load(Ordering::SeqCst)), (StatusCode::BAD_REQUEST, before));
        }
        let ok_sign = serde_json::to_vec(&json!({"type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(), "block_header": hdr, "leaf_index": 1, "slot_id": 0})).unwrap();
        assert_eq!(mtls_request_h1(cons_addr, Arc::clone(&cons_cli), Method::POST, &sign_url0, ok_sign, "application/json").await.0, StatusCode::OK);

        // 2b. Defect 3: PQ_VRF_PROOF slot_id anti-override on BOTH /api/v1/eth2/sign/{pk} & /api/v1/v25/vrf/{pk}!
        for (url, base_req) in [
            (&eth2_url0, json!({"type": "PQ_VRF_PROOF", "slot": "5"})),
            (&vrf_url0, json!({"slot": "5"})),
        ] {
            for bad_slot in [1u8, 40u8] {
                let before = counting.reveal_vrf_calls.load(Ordering::SeqCst);
                let mut req = base_req.clone();
                req["slot_id"] = json!(bad_slot);
                let (st, body) = mtls_request_h1(cons_addr, Arc::clone(&cons_cli), Method::POST, url, serde_json::to_vec(&req).unwrap(), "application/json").await;
                assert_eq!((st, counting.reveal_vrf_calls.load(Ordering::SeqCst)), (StatusCode::BAD_REQUEST, before), "VRF mismatch {url} slot {bad_slot}");
                assert!(String::from_utf8_lossy(&body).contains(&format!("slot_id {bad_slot} does not match URL pubkey")));
            }
            let mut ok_req = base_req.clone();
            ok_req["slot_id"] = json!(0);
            let (st, _) = mtls_request_h1(cons_addr, Arc::clone(&cons_cli), Method::POST, url, serde_json::to_vec(&ok_req).unwrap(), "application/json").await;
            assert_eq!(st, StatusCode::OK, "VRF matching slot_id=0 on {url}");
        }

        // 3. M2 & M3 admin routes: 404 on --bind, operational on --admin-bind!
        let l10_frame = encode_frame(&ExportLevel10RootsRequestV25 { slot_id: 2, start_subtree: 0, count: 1 }).unwrap();
        assert_eq!(mtls_request_h1(cons_addr, Arc::clone(&cons_cli), Method::POST, "/api/v1/tz/v25/export-level10-roots", l10_frame.clone(), "application/octet-stream").await.0, StatusCode::NOT_FOUND);
        assert_eq!(mtls_request_h1(cons_addr, cons_cli, Method::GET, "/api/v1/tz/v25/eip8559/frozen-bundle", vec![], "application/octet-stream").await.0, StatusCode::NOT_FOUND);

        let (st_l10, raw_l10) = mtls_request_h1(admin_addr, Arc::clone(&admin_cli), Method::POST, "/api/v1/tz/v25/export-level10-roots", l10_frame, "application/octet-stream").await;
        assert_eq!(st_l10, StatusCode::OK);
        assert_eq!(decode_ta_result::<ExportLevel10RootsResponseV25>(&raw_l10).unwrap().unwrap().roots.len(), 1);

        nonce += 1;
        let freeze_f = sign_v5_admin(&dev_pk, &init_id, &admin, nonce, &AdminActionV25::Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25 {
            target_device_pk: SigningKey::from_bytes(&[0x91; 32]).verifying_key().to_bytes(), target_nonce: [0x92; 32],
        }));
        let (st_frz, raw_frz) = mtls_request_h1(admin_addr, Arc::clone(&admin_cli), Method::POST, "/api/v1/tz/v25/admin", freeze_f, "application/octet-stream").await;
        assert_eq!((st_frz, decode_ta_result::<AdminResponseV25>(&raw_frz).unwrap()), (StatusCode::OK, Err(tz_signer_wire::TaError::PolicyViolation)));

        let (st_fb, raw_fb) = mtls_request_h1(admin_addr, admin_cli, Method::GET, "/api/v1/tz/v25/eip8559/frozen-bundle", vec![], "application/octet-stream").await;
        assert_eq!((st_fb, decode_ta_result::<Eip8559BoardFreezeResponseV25>(&raw_fb).unwrap()), (StatusCode::OK, Err(tz_signer_wire::TaError::PolicyViolation)));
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
        let (pp, level10_root) = ([0x17u8; 20], [0x29u8; 20]);
        let mut upper_path = [[0u8; 20]; V25_UPPER_PATH_LEN];
        for (i, node) in upper_path.iter_mut().enumerate() { node[0] = (i as u8) + 1; node[19] = 0xEE; }
        let leaf_index = (7u32 << 10) + 42;
        let mut pk_bytes = [0u8; 40];
        pk_bytes[..20].copy_from_slice(&pp);
        pk_bytes[20..].copy_from_slice(&fold_v25_upper_path(&pp, leaf_index, level10_root, &upper_path));
        let pk = LeanXmssV25PublicKey::from_bytes(pk_bytes);

        let file = Tzw5WitnessFile::new(&pk, leaf_index, level10_root, upper_path).unwrap();
        let encoded = file.to_bytes();
        assert_eq!(encoded.len(), TZW5_FILE_LEN);
        let decoded = Tzw5WitnessFile::from_bytes(&encoded).unwrap();
        assert!(decoded == file && decoded.verify_for(&pk, leaf_index).is_ok());
        assert!(Tzw5WitnessFile::from_bytes(&encoded[..TZW5_FILE_LEN - 1]).is_err());

        let mut flipped = encoded.clone();
        flipped[100] ^= 0x01;
        assert!(Tzw5WitnessFile::from_bytes(&flipped).is_err());

        let mut bad_merkle = encoded.clone();
        bad_merkle[72] ^= 0x80;
        let sha: [u8; 32] = Sha256::digest(&bad_merkle[..TZW5_BODY_LEN]).into();
        bad_merkle[TZW5_BODY_LEN..].copy_from_slice(&sha);
        assert!(Tzw5WitnessFile::from_bytes(&bad_merkle).unwrap().verify_for(&pk, leaf_index).is_err());

        let tmp = tempfile::tempdir().unwrap();
        let path = V25WitnessCache::new(tmp.path()).unwrap().store(file).unwrap();
        assert_eq!(path.strip_prefix(tmp.path()).unwrap().components().count(), 4);

        let cache2 = V25WitnessCache::new(tmp.path()).unwrap();
        assert_eq!(cache2.load_verified_upper_path(&pk, leaf_index).unwrap().as_slice(), &upper_path);
        assert_eq!(cache2.disk_cold_loads.load(Ordering::Relaxed), 1);

        // Read-only legacy flat fallback + corruption eviction.
        fs::remove_file(&path).unwrap();
        let legacy_path = cache2.legacy_flat_file_path(&pk_bytes, leaf_index);
        fs::write(&legacy_path, &encoded).unwrap();
        let cache_leg = V25WitnessCache::new(tmp.path()).unwrap();
        assert_eq!(cache_leg.load_verified_upper_path(&pk, leaf_index).unwrap().as_slice(), &upper_path);
        cache_leg.evict(&pk_bytes, leaf_index);
        assert!(!legacy_path.exists());

        fs::write(&path, &bad_merkle).unwrap();
        let cache3 = V25WitnessCache::new(tmp.path()).unwrap();
        assert!(cache3.load_verified_upper_path(&pk, leaf_index).is_err());
        assert!(!path.exists() && cache3.evictions.load(Ordering::Relaxed) == 1);

        // Unified WitnessCache (.tzvr5 1,004 B): roundtrip, 2^32 range reject, RAM hit, cold load, NO legacy flat fallback.
        use tz_signer_http::pq_witness::{WitnessCache, WitnessError};
        use tz_signer_http::v25_witness::{fold_vrf_upper_path, Tzvr5WitnessFile, TZVR5_BODY_LEN, TZVR5_FILE_LEN};
        use tz_signer_wire::pq_v25_vrf::V25_VRF_UPPER_PATH_LEN;
        assert_eq!((TZW5_BODY_LEN, TZW5_FILE_LEN, TZVR5_BODY_LEN, TZVR5_FILE_LEN), (512, 544, 972, 1004));
        let wtmp = tempfile::tempdir().unwrap();
        let wc = WitnessCache::new(wtmp.path()).unwrap();
        let (l10_v, up_v, slot) = ([0x44u8; 40], [[0x55u8; 40]; V25_VRF_UPPER_PATH_LEN], (3u64 << 10) + 9);
        let vrf_root = fold_vrf_upper_path(slot, l10_v, &up_v);
        let vf = Tzvr5WitnessFile::new(vrf_root, slot, l10_v, up_v).unwrap();
        assert_eq!(Tzvr5WitnessFile::from_bytes(&vf.to_bytes()).unwrap(), vf);
        assert!(Tzvr5WitnessFile::new(vrf_root, 1u64 << 32, l10_v, up_v).is_err());
        let vp = wc.v25_vrf().store(vf.clone()).unwrap();
        assert_eq!(wc.v25_vrf().load_verified_upper_path(&vrf_root, slot).unwrap().as_slice(), &up_v);
        assert_eq!(wc.mem_hits(), 1);
        let wc2 = WitnessCache::new(wtmp.path()).unwrap();
        assert_eq!(wc2.v25_vrf().load_verified_upper_path(&vrf_root, slot).unwrap().as_slice(), &up_v);
        assert_eq!((wc2.disk_cold_loads(), wc2.mem_hits()), (1, 0));
        fs::remove_file(&vp).unwrap();
        fs::write(wc2.v25_vrf().legacy_flat_file_path(&vrf_root, slot), vf.to_bytes()).unwrap();
        assert!(matches!(WitnessCache::new(wtmp.path()).unwrap().v25_vrf().load_verified_upper_path(&vrf_root, slot), Err(WitnessError::MissingTree(_))));
        // Corrupt .tzvr5 (flipped byte) -> CorruptFile + immediate eviction from disk.
        let mut bad_v = vf.to_bytes();
        bad_v[120] ^= 0xFF;
        fs::write(&vp, &bad_v).unwrap();
        let wc_bad_v = WitnessCache::new(wtmp.path()).unwrap();
        assert!(matches!(wc_bad_v.v25_vrf().load_verified_upper_path(&vrf_root, slot), Err(WitnessError::CorruptFile(_))));
        assert!(!vp.exists() && wc_bad_v.v25_vrf().evictions.load(Ordering::Relaxed) == 1);
    }

    #[cfg(feature = "v25-dev-unlocked")]
    mod b32_http_e2e {
        use super::*;
        use std::sync::Arc;

        use super::super::common::v25::{
            build_real_b32_subtree0_ceremony, make_v5_init_request, sign_v5_admin,
            spawn_dual_tier_v25_servers, CountingTransport,
        };
        use super::super::common::{fork_info_json, mtls_request_h1, CHAIN_ID, GVR};
        use ed25519_dalek::SigningKey;
        use hyper::{Method, StatusCode};
        use serde_json::{json, Value};
        use tz_signer_core::crypto::xmss_v25;
        use tz_signer_core::ledger::{RawObjectState, V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B};
        use tz_signer_core::v25_state::V25ProductionCeremony;
        use tz_signer_core::SignerEngine;
        use tz_signer_http::api_types::{encode_hex_0x, parse_hex_vec};
        use tz_signer_http::pq_witness::WitnessCache;
        use tz_signer_http::transport::{InProcessTransport, TeeTransport};
        use tz_signer_http::v25_witness::Tzvr5WitnessFile;
        use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25};
        use tz_signer_wire::pq_v25::{
            Erc8517Role, GenerateValidatorRequestV25, LeanXmssV25Signature, V5Mode,
        };
        use tz_signer_wire::pq_v25_ext::{PromoteProductionCeremonyV25, SignEip8483PopV25};
        use tz_test_support::{DeterministicTestRng, MemoryStorage, TestMonotonicClock};

        fn parse_metric(text: &str, name: &str) -> u64 {
            text.lines()
                .find_map(|l| l.strip_prefix(name)?.trim().parse::<u64>().ok())
                .unwrap_or_else(|| panic!("missing metric '{name}' in:\n{text}"))
        }

        #[tokio::test]
        async fn b32_tzw5_tzvr5_valid_sign_real_metrics_and_corrupt_witness_zero_smc_zero_dpa() {
            let admin = SigningKey::from_bytes(&[0x61; 32]);
            let mut eng = SignerEngine::open(MemoryStorage::new(), DeterministicTestRng::new([0x44; 32]), TestMonotonicClock::new(100_000)).unwrap();
            let (init_id, init_req) = make_v5_init_request(&admin);
            let dev_pk = eng.handle_init_v25(&init_req).unwrap().device_attest_pk.unwrap();

            assert_eq!(
                eng.handle_admin_v25(&sign_v5_admin(&dev_pk, &init_id, &admin, 1, &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                    slot_id: 0, log_lifetime: 32, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: None,
                }))).unwrap(),
                AdminResponseV25::CeremonyInitialized { slot_id: 0 }
            );
            let raw_cer = eng.storage().snapshot_raw(V5_OBJ_CEREMONY_A).or_else(|| eng.storage().snapshot_raw(V5_OBJ_CEREMONY_B)).unwrap();
            let c0 = V25ProductionCeremony::decode(&raw_cer).unwrap();
            let b32 = build_real_b32_subtree0_ceremony(0, c0.seed, c0.vrf.as_ref().unwrap().vrf_seed);
            let enc_cer = b32.ceremony.encode().unwrap();
            eng.storage_mut().overwrite_raw(V5_OBJ_CEREMONY_A, RawObjectState::Present(enc_cer.clone()));
            eng.storage_mut().overwrite_raw(V5_OBJ_CEREMONY_B, RawObjectState::Present(enc_cer));
            let mut eng = SignerEngine::open(eng.storage().clone(), DeterministicTestRng::new([0x45; 32]), TestMonotonicClock::new(100_000)).unwrap();

            let AdminResponseV25::ValidatorGenerated(vinfo) = eng.handle_admin_v25(&sign_v5_admin(&dev_pk, &init_id, &admin, 2, &AdminActionV25::PromoteProductionCeremony(PromoteProductionCeremonyV25 { slot_id: 0 }))).unwrap() else { panic!() };
            let pk = vinfo.xmss_pk.clone().unwrap();
            let AdminResponseV25::Eip8483PopSigned { signature: pop_sig, .. } = eng.handle_admin_v25(&sign_v5_admin(&dev_pk, &init_id, &admin, 3, &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
                slot_id: 0, bls_pk: vinfo.bls_pk.unwrap(), pop_leaf: Some(0), chain_id: CHAIN_ID,
                genesis_validators_root: GVR, upper_path: Some(b32.upper_xmss.to_vec()),
            }))).unwrap() else { panic!() };
            assert_eq!(
                eng.handle_admin_v25(&sign_v5_admin(&dev_pk, &init_id, &admin, 4, &AdminActionV25::RegisterValidator { validator: vinfo, proof_of_possession: pop_sig })).unwrap(),
                AdminResponseV25::ValidatorRegistered { slot_id: 0, pop_leaf: 0 }
            );

            let inner_tr = Arc::new(InProcessTransport::new(eng));
            let counting = Arc::new(CountingTransport::new(Arc::clone(&inner_tr)));
            let tmp = tempfile::tempdir().unwrap();
            let seed_cache = WitnessCache::new(tmp.path()).unwrap();
            let tzw5 = Tzw5WitnessFile::new(&pk, 1, b32.level10_xmss, b32.upper_xmss).unwrap();
            let tzw5_path = seed_cache.v25().store(tzw5.clone()).unwrap();
            let tzvr5 = Tzvr5WitnessFile::new(b32.final_vrf_root, 5, b32.level10_vrf, b32.upper_vrf).unwrap();
            seed_cache.v25_vrf().store(tzvr5).unwrap();
            // Fresh WitnessCache on the same dir so 1st request does real disk cold load, 2nd hits RAM!
            let witness = Arc::new(WitnessCache::new(tmp.path()).unwrap());
            let pk_arr = pk.try_to_array().unwrap();

            let (cons_addr, _admin_addr, cons_cli, _admin_cli, tx) = spawn_dual_tier_v25_servers(
                Arc::clone(&counting) as Arc<dyn TeeTransport>, Arc::clone(&witness), true, true,
            ).await;

            let pk_hex = encode_hex_0x(pk.as_bytes());
            let sign_url = format!("/api/v1/v25/sign/{pk_hex}");
            let vrf_url = format!("/api/v1/v25/vrf/{pk_hex}");
            let mk_req = |slot: &str, body_b: u8, leaf: u32| serde_json::to_vec(&json!({
                "type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(), "leaf_index": leaf,
                "block_header": {
                    "slot": slot, "proposer_index": "0",
                    "parent_root": encode_hex_0x(&[0x11; 32]), "state_root": encode_hex_0x(&[0x22; 32]),
                    "body_root": encode_hex_0x(&[body_b; 32]),
                }
            })).unwrap();

            // 1. Cold load (leaf 1) + hot hit (leaf 2) on .tzw5 AND cold load + hot hit on .tzvr5!
            for (slot, b, leaf) in [("10", 0x55, 1u32), ("11", 0x56, 2u32)] {
                let (st, body) = mtls_request_h1(cons_addr, Arc::clone(&cons_cli), Method::POST, &sign_url, mk_req(slot, b, leaf), "application/json").await;
                assert_eq!(st, StatusCode::OK, "leaf {leaf}: {}", String::from_utf8_lossy(&body));
                let rj: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(rj["leaf_index"], leaf);
                let sig = LeanXmssV25Signature::try_from_slice(&parse_hex_vec(rj["signature"].as_str().unwrap(), "sig").unwrap()).unwrap();
                let msg: [u8; 40] = parse_hex_vec(rj["signing_message"].as_str().unwrap(), "msg").unwrap().try_into().unwrap();
                xmss_v25::verify(&pk, &msg, &sig).unwrap();
            }
            for slot in ["5", "6"] {
                let (st, body) = mtls_request_h1(cons_addr, Arc::clone(&cons_cli), Method::POST, &vrf_url, format!(r#"{{"slot":"{slot}"}}"#).into_bytes(), "application/json").await;
                assert_eq!(st, StatusCode::OK, "vrf slot {slot}: {}", String::from_utf8_lossy(&body));
            }

            // Verify GET /metrics reports real non-zero cold loads & mem hits for XMSS, VRF, and aggregate!
            let (st_m, body_m) = mtls_request_h1(cons_addr, Arc::clone(&cons_cli), Method::GET, "/metrics", vec![], "text/plain").await;
            assert_eq!(st_m, StatusCode::OK);
            let mtext = String::from_utf8(body_m).unwrap();
            for metric in [
                "tz_signer_witness_mem_hits_total",
                "tz_signer_witness_cold_loads_total",
                "tz_signer_v25_xmss_witness_mem_hits_total",
                "tz_signer_v25_xmss_witness_cold_loads_total",
                "tz_signer_v25_vrf_witness_mem_hits_total",
                "tz_signer_v25_vrf_witness_cold_loads_total",
            ] {
                assert!(parse_metric(&mtext, metric) > 0, "expected {metric} > 0 in:\n{mtext}");
            }

            // 2. Corrupt .tzw5 (flipped byte, tampered SHA-256, bad Merkle sibling rehashed) -> 503, 0 SMC, 0 DPA!
            let valid_bytes = tzw5.to_bytes();
            let req3 = mk_req("12", 0x66, 3);
            for (label, bad_bytes) in [
                ("flipped_byte", { let mut b = valid_bytes.clone(); b[120] ^= 0x04; b }),
                ("tampered_sha256", { let mut b = valid_bytes.clone(); b[TZW5_FILE_LEN - 1] ^= 0xFF; b }),
                ("bad_merkle_rehashed", {
                    let mut b = valid_bytes.clone();
                    b[72] ^= 0x40;
                    let sha: [u8; 32] = Sha256::digest(&b[..TZW5_BODY_LEN]).into();
                    b[TZW5_BODY_LEN..].copy_from_slice(&sha);
                    b
                }),
            ] {
                witness.v25().evict(&pk_arr, 3);
                fs::write(&tzw5_path, &bad_bytes).unwrap();
                let (c0, e0) = (counting.total_calls.load(Ordering::SeqCst), witness.v25().evictions.load(Ordering::Relaxed));
                let (st_err, _) = mtls_request_h1(cons_addr, Arc::clone(&cons_cli), Method::POST, &sign_url, req3.clone(), "application/json").await;
                assert_eq!((st_err, counting.total_calls.load(Ordering::SeqCst)), (StatusCode::SERVICE_UNAVAILABLE, c0), "{label}");
                assert!(!tzw5_path.exists() && witness.v25().evictions.load(Ordering::Relaxed) > e0, "{label}");
            }
            assert_eq!(inner_tr.with_engine(|e| e.handle_status_v25().unwrap().slots[0].dpa_strikes), 0);
            let _ = tx.send(true);
        }
    }
}
