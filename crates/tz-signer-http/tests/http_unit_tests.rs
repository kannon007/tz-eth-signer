use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use tz_signer_http::http_server::{
    handle_http_request, handle_http_request_with_config, normalize_request_path,
    run_listener_with_config, HttpRequest, HttpServerConfig,
};
use tz_signer_http::json_api::{
    encode_hex_prefixed, parse_sign_request_json, parse_u256_decimal_le, parse_u64_val,
    prefers_explicit_json, prefers_text_plain,
};
use tz_signer_http::scheduler::{GroupCommitScheduler, ScheduleError};
use tz_signer_http::tls::{build_server_config_from_pem, validate_bind_policy};
use tz_signer_http::transport::{
    output_capacity_for_cmd, TeeError, TeeTransport, MAX_ADMIN_RESP_WIRE_BYTES,
    MAX_GET_PUBKEYS_RESP_WIRE_BYTES, MAX_INIT_RESP_WIRE_BYTES, MAX_SIGN_BATCH_RESP_WIRE_BYTES,
    MAX_STATUS_RESP_WIRE_BYTES,
};
use tz_signer_wire::{
    GetPubkeysResponse, NetworkPreset, PolicyConfig, SignBatchRequest, SignBatchResponse,
    SignErrorCode, SignItemResult, SignRequestItem, SigningPayload, StatusResponse, TaResult,
    WireDecode, WireEncode, CMD_ADMIN, CMD_GET_PUBKEYS, CMD_GET_STATUS, CMD_INIT, CMD_SIGN_BATCH,
};

struct CorrelatingTestTransport {
    delay_ms: u64,
    calls: AtomicUsize,
    fail_status: AtomicBool,
    panic_on_sign: AtomicBool,
}

impl CorrelatingTestTransport {
    fn new(delay_ms: u64) -> Self {
        Self {
            delay_ms,
            calls: AtomicUsize::new(0),
            fail_status: AtomicBool::new(false),
            panic_on_sign: AtomicBool::new(false),
        }
    }
}

impl TeeTransport for CorrelatingTestTransport {
    fn invoke(&self, cmd_id: u32, input: &[u8]) -> Result<Vec<u8>, TeeError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if cmd_id == CMD_GET_STATUS {
            if self.fail_status.load(Ordering::SeqCst) {
                return Err(TeeError("simulated TA session disconnect".to_string()));
            }
            let st = StatusResponse {
                initialized: true,
                genesis_validators_root: [0x11; 32],
                genesis_fork_version: [0, 0, 0, 1],
                import_pubkey: [0x22; 32],
                admin_nonce: 1,
                admin_threshold: 1,
                admin_pubkeys: vec![[0x33; 32]],
                active_key_count: 1,
                tombstone_count: 0,
                policy: PolicyConfig {
                    preset: NetworkPreset::Mainnet,
                    fee_recipient_allowlist: Vec::new(),
                    allow_any_fee_recipient: false,
                    max_gas_limit: 60_000_000,
                    allow_voluntary_exit: false,
                    allow_deposit: false,
                    capella_fork_version: None,
                },
            };
            return Ok(TaResult::Ok(st).to_framed_bytes());
        }
        if cmd_id == CMD_GET_PUBKEYS {
            return Ok(TaResult::Ok(GetPubkeysResponse {
                pubkeys: vec![[0x01; 48]],
            })
            .to_framed_bytes());
        }
        if cmd_id == CMD_INIT || cmd_id == CMD_ADMIN {
            return Ok(input.to_vec());
        }
        assert_eq!(cmd_id, CMD_SIGN_BATCH);
        if self.panic_on_sign.load(Ordering::SeqCst) {
            panic!("simulated dispatcher transport panic");
        }
        if self.delay_ms > 0 {
            thread::sleep(Duration::from_millis(self.delay_ms));
        }
        let req = SignBatchRequest::from_framed_bytes(input)
            .map_err(|e| TeeError(format!("decode: {e}")))?;
        let mut results = Vec::with_capacity(req.items.len());
        for item in req.items {
            // Deterministic tag embedding item.pubkey[0..48] twice into the 96-byte signature
            // so the test proves strict 1:1 correlation across 100 concurrent validator threads.
            if item.pubkey[0] == 0xEE {
                results.push(SignItemResult::Error(SignErrorCode::SlashingViolation));
            } else if item.pubkey[0] == 0xDD {
                results.push(SignItemResult::Error(SignErrorCode::UnknownPubkey));
            } else if item.pubkey[0] == 0xCC {
                results.push(SignItemResult::Error(SignErrorCode::PolicyViolation));
            } else {
                let mut sig = [0u8; 96];
                sig[..48].copy_from_slice(&item.pubkey);
                sig[48..].copy_from_slice(&item.pubkey);
                results.push(SignItemResult::Signature(sig));
            }
        }
        Ok(TaResult::Ok(SignBatchResponse { results }).to_framed_bytes())
    }
}

#[test]
fn test_accept_header_negotiation() {
    // Signing endpoint defaults to application/json (prefers_text_plain == false)
    assert!(!prefers_text_plain(None));
    assert!(!prefers_text_plain(Some("*/*")));
    assert!(!prefers_text_plain(Some("application/json")));
    assert!(!prefers_text_plain(Some(
        "application/json, text/plain;q=0.9"
    )));
    assert!(prefers_text_plain(Some("text/plain")));
    assert!(prefers_text_plain(Some("text/plain; charset=utf-8")));
    assert!(prefers_text_plain(Some("text/plain, */*;q=0.8")));
    assert!(prefers_text_plain(Some("text/plain, */*")));
    assert!(prefers_text_plain(Some(
        "text/plain;q=0.9, application/json;q=0.8"
    )));
    assert!(!prefers_text_plain(Some("text/plain;q=0")));

    // /upcheck defaults to text/plain unless application/json is explicitly preferred (RT-04)
    assert!(!prefers_explicit_json(None));
    assert!(!prefers_explicit_json(Some("*/*")));
    assert!(!prefers_explicit_json(Some("text/plain")));
    assert!(!prefers_explicit_json(Some(
        "text/plain, application/json;q=0.5"
    )));
    assert!(!prefers_explicit_json(Some("text/plain, application/json")));
    assert!(prefers_explicit_json(Some("application/json")));
    assert!(prefers_explicit_json(Some(
        "application/json, text/plain;q=0.5"
    )));
}

#[test]
fn test_u256_decimal_le_conversion() {
    let zero = parse_u256_decimal_le(&serde_json::json!("0"), "x").unwrap();
    assert_eq!(zero, [0u8; 32]);

    let one = parse_u256_decimal_le(&serde_json::json!("1"), "x").unwrap();
    let mut exp = [0u8; 32];
    exp[0] = 1;
    assert_eq!(one, exp);

    // 2^64 = 18446744073709551616
    let two64 = parse_u256_decimal_le(&serde_json::json!("18446744073709551616"), "x").unwrap();
    let mut exp64 = [0u8; 32];
    exp64[8] = 1;
    assert_eq!(two64, exp64);

    // Overflow (> 2^256 - 1) must fail
    let too_big = "115792089237316195423570985008687907853269984665640564039457584007913129639936";
    assert!(parse_u256_decimal_le(&serde_json::json!(too_big), "x").is_err());
}

#[test]
fn test_parse_all_18_remote_signing_api_v1_4_0_types() {
    let pk = [0x11u8; 48];
    let r32 = "0x".to_string() + &"22".repeat(32);
    let b20 = "0x".to_string() + &"33".repeat(20);
    let b48 = "0x".to_string() + &"44".repeat(48);
    let b96 = "0x".to_string() + &"55".repeat(96);
    let b256 = "0x".to_string() + &"00".repeat(256);
    let fi = serde_json::json!({
        "fork": {
            "previous_version": "0x00000001",
            "current_version": "0x00000002",
            "epoch": "1"
        },
        "genesis_validators_root": r32
    });

    let cases: Vec<serde_json::Value> = vec![
        // 1. AGGREGATION_SLOT (also test camelCase fork fields per sign.yaml)
        serde_json::json!({
            "type": "AGGREGATION_SLOT",
            "fork_info": {
                "fork": { "previousVersion": "0x00000001", "currentVersion": "0x00000001", "epoch": "1" },
                "genesis_validators_root": r32
            },
            "aggregation_slot": { "slot": "119" }
        }),
        // 2. AGGREGATE_AND_PROOF
        serde_json::json!({
            "type": "AGGREGATE_AND_PROOF",
            "fork_info": fi,
            "aggregate_and_proof": {
                "aggregator_index": "1",
                "aggregate": {
                    "aggregation_bits": "0x03",
                    "data": { "slot": "1", "index": "0", "beacon_block_root": r32, "source": { "epoch": "0", "root": r32 }, "target": { "epoch": "1", "root": r32 } },
                    "signature": b96
                },
                "selection_proof": b96
            }
        }),
        // 3. AGGREGATE_AND_PROOF_V2 (GLOAS)
        serde_json::json!({
            "type": "AGGREGATE_AND_PROOF_V2",
            "fork_info": fi,
            "aggregate_and_proof": {
                "version": "GLOAS",
                "data": {
                    "aggregator_index": "1",
                    "aggregate": {
                        "aggregation_bits": "0x0101",
                        "data": { "slot": "1", "index": "0", "beacon_block_root": r32, "source": { "epoch": "0", "root": r32 }, "target": { "epoch": "1", "root": r32 } },
                        "signature": b96,
                        "committee_bits": "0x0000000000000001"
                    },
                    "selection_proof": b96
                }
            }
        }),
        // 4. ATTESTATION
        serde_json::json!({
            "type": "ATTESTATION",
            "fork_info": fi,
            "attestation": { "slot": "32", "index": "0", "beacon_block_root": r32, "source": { "epoch": "0", "root": r32 }, "target": { "epoch": "1", "root": r32 } }
        }),
        // 5. BLOCK (deprecated camelCase)
        serde_json::json!({
            "type": "BLOCK",
            "fork_info": fi,
            "block": {
                "slot": "0",
                "proposerIndex": "5",
                "parentRoot": r32,
                "stateRoot": r32,
                "body": {
                    "randaoReveal": b96,
                    "eth1Data": { "depositRoot": r32, "depositCount": 8, "blockHash": r32 },
                    "graffiti": r32,
                    "proposerSlashings": [],
                    "attesterSlashings": [],
                    "attestations": [],
                    "deposits": [],
                    "voluntaryExits": []
                }
            }
        }),
        // 6. BLOCK_V2 (GLOAS)
        serde_json::json!({
            "type": "BLOCK_V2",
            "fork_info": fi,
            "beacon_block": {
                "version": "GLOAS",
                "block_header": { "slot": "10", "proposer_index": "1", "parent_root": r32, "state_root": r32, "body_root": r32 }
            }
        }),
        // 7. DEPOSIT
        serde_json::json!({
            "type": "DEPOSIT",
            "deposit": { "pubkey": b48, "withdrawal_credentials": r32, "amount": "32000000000", "genesis_fork_version": "0x00000001" }
        }),
        // 8. RANDAO_REVEAL
        serde_json::json!({ "type": "RANDAO_REVEAL", "fork_info": fi, "randao_reveal": { "epoch": "3" } }),
        // 9. VOLUNTARY_EXIT
        serde_json::json!({ "type": "VOLUNTARY_EXIT", "fork_info": fi, "voluntary_exit": { "epoch": "119", "validator_index": "0" } }),
        // 10. SYNC_COMMITTEE_MESSAGE
        serde_json::json!({ "type": "SYNC_COMMITTEE_MESSAGE", "fork_info": fi, "sync_committee_message": { "beacon_block_root": r32, "slot": "0" } }),
        // 11. SYNC_COMMITTEE_SELECTION_PROOF
        serde_json::json!({ "type": "SYNC_COMMITTEE_SELECTION_PROOF", "fork_info": fi, "sync_aggregator_selection_data": { "slot": "0", "subcommittee_index": "0" } }),
        // 12. SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF
        serde_json::json!({
            "type": "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF",
            "fork_info": fi,
            "contribution_and_proof": {
                "aggregator_index": "11",
                "selection_proof": b96,
                "contribution": { "slot": "0", "beacon_block_root": r32, "subcommittee_index": "1", "aggregation_bits": "0x24", "signature": b96 }
            }
        }),
        // 13. VALIDATOR_REGISTRATION
        serde_json::json!({
            "type": "VALIDATOR_REGISTRATION",
            "validator_registration": { "fee_recipient": b20, "gas_limit": "30000000", "timestamp": "1234", "pubkey": b48 }
        }),
        // 14. EXECUTION_PAYLOAD_BID
        serde_json::json!({
            "type": "EXECUTION_PAYLOAD_BID",
            "fork_info": fi,
            "execution_payload_bid": {
                "version": "GLOAS",
                "data": {
                    "parent_block_hash": r32, "parent_block_root": r32, "block_hash": r32, "prev_randao": r32,
                    "fee_recipient": b20, "gas_limit": "30000000", "builder_index": "1", "slot": "1",
                    "value": "1000000000", "execution_payment": "0", "blob_kzg_commitments": [], "execution_requests_root": r32
                }
            }
        }),
        // 15. EXECUTION_PAYLOAD_ENVELOPE
        serde_json::json!({
            "type": "EXECUTION_PAYLOAD_ENVELOPE",
            "fork_info": fi,
            "execution_payload_envelope": {
                "version": "GLOAS",
                "data": {
                    "payload": {
                        "parent_hash": r32, "fee_recipient": b20, "state_root": r32, "receipts_root": r32,
                        "logs_bloom": b256, "prev_randao": r32, "block_number": "1", "gas_limit": "30000000",
                        "gas_used": "0", "timestamp": "1", "extra_data": "0x", "base_fee_per_gas": "1000000000",
                        "block_hash": r32, "transactions": [], "withdrawals": [], "blob_gas_used": "0",
                        "excess_blob_gas": "0", "block_access_list": "0x", "slot_number": "1"
                    },
                    "execution_requests": { "deposits": [], "withdrawals": [], "consolidations": [], "builder_deposits": [], "builder_exits": [] },
                    "builder_index": "1", "beacon_block_root": r32, "parent_beacon_block_root": r32
                }
            }
        }),
        // 16. PAYLOAD_ATTESTATION_MESSAGE
        serde_json::json!({
            "type": "PAYLOAD_ATTESTATION_MESSAGE",
            "fork_info": fi,
            "payload_attestation_message": {
                "version": "GLOAS",
                "data": { "beacon_block_root": r32, "slot": "1", "payload_present": true, "blob_data_available": true }
            }
        }),
        // 17. PROPOSER_PREFERENCES
        serde_json::json!({
            "type": "PROPOSER_PREFERENCES",
            "fork_info": fi,
            "proposer_preferences": {
                "version": "GLOAS",
                "data": { "dependent_root": r32, "proposal_slot": "32", "validator_index": "1", "fee_recipient": b20, "target_gas_limit": "60000000" }
            }
        }),
        // 18. BUILDER_REQUEST_AUTH
        serde_json::json!({
            "type": "BUILDER_REQUEST_AUTH",
            "builder_request_auth": {
                "version": "GLOAS",
                "data": { "data": "0x6275696c646572", "slot": "32" }
            }
        }),
    ];

    assert_eq!(cases.len(), 18);
    for (idx, val) in cases.iter().enumerate() {
        let bytes = serde_json::to_vec(val).unwrap();
        let item = parse_sign_request_json(pk, &bytes)
            .unwrap_or_else(|e| panic!("failed to parse case {}: {}", idx + 1, e));
        // Wire encode/decode roundtrip check
        let batch = SignBatchRequest { items: vec![item] };
        let framed = batch.to_framed_bytes();
        let decoded = SignBatchRequest::from_framed_bytes(&framed)
            .unwrap_or_else(|e| panic!("wire roundtrip failed on case {}: {}", idx + 1, e));
        assert_eq!(decoded.items.len(), 1);
    }
}

#[test]
fn test_group_commit_batching_and_1_to_1_correlation() {
    let scheduler = Arc::new(GroupCommitScheduler::new(
        CorrelatingTestTransport::new(25),
        64,
        256,
    ));

    let num_threads = 100usize;
    let barrier = Arc::new(Barrier::new(num_threads));
    let mut handles = Vec::with_capacity(num_threads);

    for tid in 0..num_threads {
        let sched = Arc::clone(&scheduler);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut pk = [0u8; 48];
            pk[0] = 0x01; // valid marker
            pk[1] = tid as u8;
            pk[47] = (tid as u8).wrapping_mul(7);
            let item = SignRequestItem {
                pubkey: pk,
                expected_signing_root: None,
                payload: SigningPayload::RandaoReveal {
                    fork_info: tz_signer_wire::ForkInfo {
                        fork: tz_signer_wire::Fork {
                            previous_version: [0, 0, 0, 1],
                            current_version: [0, 0, 0, 1],
                            epoch: 0,
                        },
                        genesis_validators_root: [0xAA; 32],
                    },
                    epoch: tid as u64,
                },
            };
            bar.wait();
            let res = sched.sign(item).expect("sign must succeed");
            match res {
                SignItemResult::Signature(sig) => {
                    assert_eq!(&sig[..48], &pk, "cross-validator response misrouting!");
                    assert_eq!(&sig[48..], &pk, "cross-validator response misrouting!");
                }
                other => panic!("unexpected result: {other:?}"),
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    let stats = scheduler.stats();
    assert_eq!(stats.total_signed_items, num_threads as u64);
    assert!(
        stats.total_batches < 20,
        "expected self-clocking batching (<20 batches for 100 concurrent requests), got {}",
        stats.total_batches
    );
    assert!(stats.multi_item_batches >= 1);
    assert!(stats.max_batch_observed <= 64);
}

#[test]
fn test_http_status_codes_and_content_negotiation() {
    let scheduler = GroupCommitScheduler::new(CorrelatingTestTransport::new(0), 64, 64);

    // RT-04: /upcheck defaults to 200 OK text/plain; charset=utf-8 body "OK"
    let up = handle_http_request(
        &HttpRequest {
            method: "GET".into(),
            path: "/upcheck".into(),
            version: "HTTP/1.1".into(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
        &scheduler,
    );
    assert_eq!(up.status, 200);
    assert_eq!(up.content_type, "text/plain; charset=utf-8");
    assert_eq!(up.body, b"OK");

    // RT-04: HEAD /upcheck suppresses body while preserving headers/status
    let up_head = handle_http_request(
        &HttpRequest {
            method: "HEAD".into(),
            path: "/upcheck".into(),
            version: "HTTP/1.1".into(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
        &scheduler,
    );
    assert_eq!(up_head.status, 200);
    assert_eq!(up_head.content_type, "text/plain; charset=utf-8");
    assert!(up_head.suppress_body);

    // RT-04: explicit Accept: application/json returns {"status":"OK"}
    let up_json = handle_http_request(
        &HttpRequest {
            method: "GET".into(),
            path: "/upcheck".into(),
            version: "HTTP/1.1".into(),
            headers: HashMap::from([("accept".into(), "application/json".into())]),
            body: Vec::new(),
        },
        &scheduler,
    );
    assert_eq!(up_json.status, 200);
    assert_eq!(up_json.content_type, "application/json");
    assert_eq!(up_json.body, br#"{"status":"OK"}"#);

    let body = serde_json::to_vec(&serde_json::json!({
        "type": "RANDAO_REVEAL",
        "fork_info": {
            "fork": { "previous_version": "0x00000001", "current_version": "0x00000001", "epoch": "0" },
            "genesis_validators_root": format!("0x{}", "11".repeat(32))
        },
        "randao_reveal": { "epoch": "5" }
    }))
    .unwrap();

    // 200 application/json with Content-Type: application/json; charset=utf-8 (RT-15)
    let ok_pk = encode_hex_prefixed(&[0x01; 48]);
    let r_json = handle_http_request(
        &HttpRequest {
            method: "POST".into(),
            path: format!("/api/v1/eth2/sign/{ok_pk}"),
            version: "HTTP/1.1".into(),
            headers: HashMap::from([
                ("accept".into(), "application/json".into()),
                (
                    "content-type".into(),
                    "application/json; charset=utf-8".into(),
                ),
            ]),
            body: body.clone(),
        },
        &scheduler,
    );
    assert_eq!(r_json.status, 200);
    assert_eq!(r_json.content_type, "application/json");

    // RT-15: Uppercase 0X... and unprefixed 96-hex pubkey URL identifiers must both work
    let upper_pk = format!("0X{}", hex::encode_upper([0x01u8; 48]));
    let r_upper = handle_http_request(
        &HttpRequest {
            method: "POST".into(),
            path: format!("/api/v1/eth2/sign/{upper_pk}"),
            version: "HTTP/1.1".into(),
            headers: HashMap::from([("accept".into(), "*/*".into())]),
            body: body.clone(),
        },
        &scheduler,
    );
    assert_eq!(r_upper.status, 200);
    assert_eq!(r_upper.content_type, "application/json");

    let unprefixed_pk = hex::encode([0x01u8; 48]);
    let r_unpref = handle_http_request(
        &HttpRequest {
            method: "POST".into(),
            path: format!("/api/v1/eth2/sign/{unprefixed_pk}"),
            version: "HTTP/1.1".into(),
            headers: HashMap::from([("accept".into(), "text/plain".into())]),
            body: body.clone(),
        },
        &scheduler,
    );
    assert_eq!(r_unpref.status, 200);
    assert_eq!(r_unpref.content_type, "text/plain");
    assert!(std::str::from_utf8(&r_unpref.body)
        .unwrap()
        .starts_with("0x"));

    // 412 slashing rejection
    let slash_pk = encode_hex_prefixed(&[0xEE; 48]);
    let r_412 = handle_http_request(
        &HttpRequest {
            method: "POST".into(),
            path: format!("/api/v1/eth2/sign/{slash_pk}"),
            version: "HTTP/1.1".into(),
            headers: HashMap::new(),
            body: body.clone(),
        },
        &scheduler,
    );
    assert_eq!(r_412.status, 412);

    // 404 unknown pubkey
    let unknown_pk = encode_hex_prefixed(&[0xDD; 48]);
    let r_404 = handle_http_request(
        &HttpRequest {
            method: "POST".into(),
            path: format!("/api/v1/eth2/sign/{unknown_pk}"),
            version: "HTTP/1.1".into(),
            headers: HashMap::new(),
            body: body.clone(),
        },
        &scheduler,
    );
    assert_eq!(r_404.status, 404);

    // 403 policy violation
    let policy_pk = encode_hex_prefixed(&[0xCC; 48]);
    let r_403 = handle_http_request(
        &HttpRequest {
            method: "POST".into(),
            path: format!("/api/v1/eth2/sign/{policy_pk}"),
            version: "HTTP/1.1".into(),
            headers: HashMap::new(),
            body,
        },
        &scheduler,
    );
    assert_eq!(r_403.status, 403);

    // Ensure ScheduleError::QueueFull variant is exercised cleanly
    let _ = ScheduleError::QueueFull;
}

#[test]
fn test_rt04_and_rt07_upcheck_failure_admin_gating_and_405() {
    let transport = CorrelatingTestTransport::new(0);
    transport.fail_status.store(true, Ordering::SeqCst);
    let scheduler = GroupCommitScheduler::new(transport, 64, 64);

    // RT-04: /upcheck MUST return 500 when TA health check fails!
    let up_fail = handle_http_request(
        &HttpRequest {
            method: "GET".into(),
            path: "/upcheck".into(),
            version: "HTTP/1.1".into(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
        &scheduler,
    );
    assert_eq!(up_fail.status, 500);

    // RT-07 / LR-04: /api/v1/tz/{init,admin,status,stats} return 404 when admin HTTP is disabled (default)
    for (method, path) in [
        ("POST", "/api/v1/tz/init"),
        ("POST", "/api/v1/tz/admin"),
        ("GET", "/api/v1/tz/status"),
        ("GET", "/api/v1/tz/stats"),
    ] {
        let disabled = handle_http_request(
            &HttpRequest {
                method: method.into(),
                path: path.into(),
                version: "HTTP/1.1".into(),
                headers: HashMap::new(),
                body: vec![1, 2, 3],
            },
            &scheduler,
        );
        assert_eq!(
            disabled.status, 404,
            "{method} {path} must return 404 when admin HTTP disabled"
        );
    }

    let enabled_cfg = HttpServerConfig {
        enable_admin_http: true,
        ..HttpServerConfig::default()
    };
    for path in ["/api/v1/tz/init", "/api/v1/tz/admin"] {
        let enabled = handle_http_request_with_config(
            &HttpRequest {
                method: "POST".into(),
                path: path.into(),
                version: "HTTP/1.1".into(),
                headers: HashMap::new(),
                body: vec![1, 2, 3],
            },
            &scheduler,
            &enabled_cfg,
        );
        assert_eq!(enabled.status, 200);
        assert_eq!(enabled.body, vec![1, 2, 3]);

        let wrong_method = handle_http_request_with_config(
            &HttpRequest {
                method: "GET".into(),
                path: path.into(),
                version: "HTTP/1.1".into(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
            &scheduler,
            &enabled_cfg,
        );
        assert_eq!(wrong_method.status, 405);
        assert_eq!(wrong_method.allow, Some("POST"));
    }

    // RT-07 / RT-15: Wrong methods on known endpoints yield 405 Method Not Allowed
    let ok_pk = encode_hex_prefixed(&[0x01; 48]);
    for (method, path, expected_allow) in [
        ("POST", "/upcheck", "GET, HEAD"),
        ("POST", "/healthcheck", "GET, HEAD"),
        ("DELETE", "/api/v1/eth2/publicKeys", "GET"),
        ("GET", &format!("/api/v1/eth2/sign/{ok_pk}") as &str, "POST"),
    ] {
        let resp = handle_http_request(
            &HttpRequest {
                method: method.into(),
                path: path.into(),
                version: "HTTP/1.1".into(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
            &scheduler,
        );
        assert_eq!(resp.status, 405, "{method} {path} must return 405");
        assert_eq!(resp.allow, Some(expected_allow));
    }

    // With admin HTTP enabled, wrong methods on /api/v1/tz/{status,stats} yield 405
    for path in ["/api/v1/tz/status", "/api/v1/tz/stats"] {
        let resp = handle_http_request_with_config(
            &HttpRequest {
                method: "POST".into(),
                path: path.into(),
                version: "HTTP/1.1".into(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
            &scheduler,
            &enabled_cfg,
        );
        assert_eq!(
            resp.status, 405,
            "POST {path} must return 405 when admin enabled"
        );
        assert_eq!(resp.allow, Some("GET"));
    }
}

#[test]
fn test_rt07_dispatcher_panic_unblocks_and_reply_timeout() {
    // 1. Dispatcher panic must mark stopped=true and immediately unblock caller (no deadlock)
    let panic_transport = CorrelatingTestTransport::new(0);
    panic_transport.panic_on_sign.store(true, Ordering::SeqCst);
    let panic_sched =
        GroupCommitScheduler::with_reply_timeout(panic_transport, 64, 64, Duration::from_secs(2));
    let item = SignRequestItem {
        pubkey: [0x01; 48],
        expected_signing_root: None,
        payload: SigningPayload::RandaoReveal {
            fork_info: tz_signer_wire::ForkInfo {
                fork: tz_signer_wire::Fork {
                    previous_version: [0, 0, 0, 1],
                    current_version: [0, 0, 0, 1],
                    epoch: 0,
                },
                genesis_validators_root: [0x11; 32],
            },
            epoch: 1,
        },
    };
    let err = panic_sched.sign(item.clone()).unwrap_err();
    assert!(
        matches!(err, ScheduleError::Shutdown),
        "expected Shutdown after dispatcher panic, got {err:?}"
    );
    assert!(panic_sched.is_stopped());

    // And /upcheck must immediately return 500 when dispatcher stopped!
    let up = handle_http_request(
        &HttpRequest {
            method: "GET".into(),
            path: "/upcheck".into(),
            version: "HTTP/1.1".into(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
        &panic_sched,
    );
    assert_eq!(up.status, 500);

    // 2. Bounded reply_rx.recv_timeout returns ScheduleError::TimedOut (HTTP 504)
    let slow_sched = GroupCommitScheduler::with_reply_timeout(
        CorrelatingTestTransport::new(250),
        64,
        64,
        Duration::from_millis(60),
    );
    let err_to = slow_sched.sign(item).unwrap_err();
    assert!(
        matches!(err_to, ScheduleError::TimedOut),
        "expected TimedOut, got {err_to:?}"
    );
}

#[test]
fn test_b02_malformed_item_rejected_before_batch_and_byte_budget_splits() {
    let scheduler = Arc::new(GroupCommitScheduler::new(
        CorrelatingTestTransport::new(20),
        64,
        64,
    ));

    // Malformed item: BUILDER_REQUEST_AUTH with data > MAX_BUILDER_AUTH_DATA_SIZE (4096 bytes)
    let bad_body = serde_json::to_vec(&serde_json::json!({
        "type": "BUILDER_REQUEST_AUTH",
        "builder_request_auth": {
            "version": "GLOAS",
            "data": {
                "data": format!("0x{}", "aa".repeat(5000)),
                "slot": "32"
            }
        }
    }))
    .unwrap();
    let ok_pk = encode_hex_prefixed(&[0x01; 48]);
    let bad_resp = handle_http_request(
        &HttpRequest {
            method: "POST".into(),
            path: format!("/api/v1/eth2/sign/{ok_pk}"),
            version: "HTTP/1.1".into(),
            headers: HashMap::new(),
            body: bad_body,
        },
        &scheduler,
    );
    assert_eq!(bad_resp.status, 400);
    // Must have been rejected BEFORE touching the TA batch scheduler!
    assert_eq!(scheduler.stats().total_batches, 0);

    // Byte-budget batch splitting: 3 concurrent valid ExecutionPayloadEnvelope items (~600 KiB each)
    // must be split into separate batches so no batch exceeds MAX_BATCH_WIRE_BYTES (1 MiB).
    let barrier = Arc::new(Barrier::new(3));
    let mut handles = Vec::new();
    for idx in 0..3u8 {
        let sched = Arc::clone(&scheduler);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut pk = [0x02u8; 48];
            pk[1] = idx;
            let item = SignRequestItem {
                pubkey: pk,
                expected_signing_root: None,
                payload: SigningPayload::ExecutionPayloadEnvelope {
                    fork_info: tz_signer_wire::ForkInfo {
                        fork: tz_signer_wire::Fork {
                            previous_version: [0, 0, 0, 1],
                            current_version: [0, 0, 0, 1],
                            epoch: 0,
                        },
                        genesis_validators_root: [0x11; 32],
                    },
                    version: tz_signer_wire::ForkName::Gloas,
                    data: Box::new(tz_signer_wire::ExecutionPayloadEnvelopeGloas {
                        payload: tz_signer_wire::ExecutionPayloadGloas {
                            parent_hash: [0; 32],
                            fee_recipient: [0; 20],
                            state_root: [0; 32],
                            receipts_root: [0; 32],
                            logs_bloom: [0; 256],
                            prev_randao: [0; 32],
                            block_number: 1,
                            gas_limit: 30_000_000,
                            gas_used: 0,
                            timestamp: 1,
                            extra_data: vec![],
                            base_fee_per_gas: [0; 32],
                            block_hash: [0; 32],
                            transactions: vec![vec![0xAB; 600 * 1024]],
                            withdrawals: vec![],
                            blob_gas_used: 0,
                            excess_blob_gas: 0,
                            block_access_list: vec![],
                            slot_number: 1,
                        },
                        execution_requests: tz_signer_wire::ExecutionRequestsGloas {
                            deposits: vec![],
                            withdrawals: vec![],
                            consolidations: vec![],
                            builder_deposits: vec![],
                            builder_exits: vec![],
                        },
                        builder_index: 1,
                        beacon_block_root: [0; 32],
                        parent_beacon_block_root: [0; 32],
                    }),
                },
            };
            bar.wait();
            let res = sched.sign(item).expect("large valid item must succeed");
            match res {
                SignItemResult::Signature(sig) => assert_eq!(&sig[..48], &pk),
                other => panic!("unexpected result: {other:?}"),
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    // Each ~600 KiB item exceeds half of 1 MiB, so all 3 must run in 3 separate batches.
    assert_eq!(scheduler.stats().total_batches, 3);
}

#[test]
fn test_b04_and_rt07_http_protocol_smuggling_and_slowloris_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let scheduler = Arc::new(GroupCommitScheduler::new(
        CorrelatingTestTransport::new(0),
        64,
        64,
    ));
    let shutdown = Arc::new(AtomicBool::new(false));
    let srv_sched = Arc::clone(&scheduler);
    let srv_stop = Arc::clone(&shutdown);
    let cfg = HttpServerConfig {
        enable_admin_http: false,
        enable_metrics: false,
        header_read_deadline: Duration::from_millis(250),
        body_read_deadline: Duration::from_millis(250),
        idle_keep_alive_timeout: Duration::from_secs(5),
        tls_server_config: None,
    };
    thread::spawn(move || {
        let _ = run_listener_with_config(listener, srv_sched, srv_stop, cfg);
    });
    thread::sleep(Duration::from_millis(40));

    let send_raw = |raw: &[u8]| -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(raw).unwrap();
        s.flush().unwrap();
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp);
        String::from_utf8_lossy(&resp).into_owned()
    };

    // 1. Oversized header line without newline -> 431
    let mut big_hdr = b"GET /upcheck HTTP/1.1\r\nX-Boom: ".to_vec();
    big_hdr.extend_from_slice(&vec![b'A'; 20_000]);
    let r1 = send_raw(&big_hdr);
    assert!(r1.starts_with("HTTP/1.1 431"), "expected 431, got: {r1}");

    // 2. Dual Transfer-Encoding + Content-Length -> 400 (anti-smuggling)
    let r2 = send_raw(
        b"POST /upcheck HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    );
    assert!(r2.starts_with("HTTP/1.1 400"), "expected 400, got: {r2}");

    // 3. Invalid chunk trailer (not CRLF) -> 400
    let r3 = send_raw(
        b"POST /upcheck HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntestXX0\r\n\r\n",
    );
    assert!(r3.starts_with("HTTP/1.1 400"), "expected 400, got: {r3}");

    // 4. RT-07: Extra trailing tokens in request line -> 400
    let r_extra = send_raw(b"GET /upcheck HTTP/1.1 EXTRA\r\nHost: localhost\r\n\r\n");
    assert!(
        r_extra.starts_with("HTTP/1.1 400"),
        "expected 400 on extra request-line token, got: {r_extra}"
    );

    // 5. RT-07: Unsupported HTTP version -> 400
    let r_ver = send_raw(b"GET /upcheck HTTP/2.0\r\nHost: localhost\r\n\r\n");
    assert!(
        r_ver.starts_with("HTTP/1.1 400"),
        "expected 400 on HTTP/2.0, got: {r_ver}"
    );

    // 6. RT-04: Valid GET /upcheck -> 200 text/plain; charset=utf-8 body "OK"
    let r4 = send_raw(b"GET /upcheck HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert!(r4.starts_with("HTTP/1.1 200"), "expected 200, got: {r4}");
    assert!(
        r4.contains("Content-Type: text/plain; charset=utf-8"),
        "expected text/plain; charset=utf-8, got: {r4}"
    );
    assert!(r4.ends_with("\r\n\r\nOK"), "expected body OK, got: {r4}");

    // 7. RT-04/RT-15: HEAD /upcheck -> 200 with Content-Length: 2 and empty wire body
    let r_head =
        send_raw(b"HEAD /upcheck HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert!(
        r_head.starts_with("HTTP/1.1 200"),
        "expected 200, got: {r_head}"
    );
    assert!(r_head.contains("Content-Length: 2"), "got: {r_head}");
    assert!(
        r_head.ends_with("\r\n\r\n"),
        "HEAD must not send body: {r_head}"
    );

    // 8. RT-07: Slowloris cumulative header deadline must fire even while bytes keep trickling!
    let t0 = Instant::now();
    let mut slow = TcpStream::connect(addr).unwrap();
    let mut slow_reader = slow.try_clone().unwrap();
    slow_reader
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let reader_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        loop {
            match slow_reader.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    slow.write_all(b"GET /upcheck HTTP/1.1\r\n").unwrap();
    slow.flush().unwrap();
    for _ in 0..15 {
        thread::sleep(Duration::from_millis(35));
        if slow.write_all(b"X-Slow: a\r\n").is_err() {
            break;
        }
        let _ = slow.flush();
    }
    let slow_str = reader_handle.join().unwrap();
    assert!(
        slow_str.starts_with("HTTP/1.1 408"),
        "expected Slowloris 408 Request Timeout, got: {slow_str} (elapsed={:?})",
        t0.elapsed()
    );
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "Slowloris deadline took too long: {:?}",
        t0.elapsed()
    );

    shutdown.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
}

#[test]
fn test_rt2_02_keep_alive_idle_silent_close_and_partial_eof_400() {
    // Configure header_read_deadline (100ms) SHORTER than idle_keep_alive_timeout (350ms),
    // modeling 10s Slowloris header deadline vs 12s Ethereum slots + 60s idle keep-alive.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let scheduler = Arc::new(GroupCommitScheduler::new(
        CorrelatingTestTransport::new(0),
        64,
        64,
    ));
    let shutdown = Arc::new(AtomicBool::new(false));
    let srv_sched = Arc::clone(&scheduler);
    let srv_stop = Arc::clone(&shutdown);
    let cfg = HttpServerConfig {
        enable_admin_http: false,
        enable_metrics: false,
        header_read_deadline: Duration::from_millis(100),
        body_read_deadline: Duration::from_millis(200),
        idle_keep_alive_timeout: Duration::from_millis(350),
        tls_server_config: None,
    };
    thread::spawn(move || {
        let _ = run_listener_with_config(listener, srv_sched, srv_stop, cfg);
    });
    thread::sleep(Duration::from_millis(40));

    let read_ok_response = |s: &mut TcpStream| -> String {
        let mut resp = Vec::new();
        let mut tmp = [0u8; 512];
        while !resp.ends_with(b"\r\n\r\nOK") {
            let n = s.read(&mut tmp).unwrap();
            assert!(
                n > 0,
                "unexpected EOF while reading response: {:?}",
                String::from_utf8_lossy(&resp)
            );
            resp.extend_from_slice(&tmp[..n]);
        }
        String::from_utf8_lossy(&resp).into_owned()
    };

    // 1. Keep-alive connection across idle gap (160ms > header_read_deadline 100ms,
    //    but < idle_keep_alive_timeout 350ms) MUST reuse cleanly and NOT get a spurious 408!
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(b"GET /upcheck HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        s.flush().unwrap();
        let r1 = read_ok_response(&mut s);
        assert!(
            r1.starts_with("HTTP/1.1 200") && r1.ends_with("\r\n\r\nOK"),
            "req1: {r1}"
        );

        // Wait longer than header_read_deadline (100ms) before sending slot N+1 request!
        thread::sleep(Duration::from_millis(160));

        s.write_all(b"GET /upcheck HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        s.flush().unwrap();
        let r2 = read_ok_response(&mut s);
        assert!(
            r2.starts_with("HTTP/1.1 200") && r2.ends_with("\r\n\r\nOK"),
            "req2 after idle gap > header_read_deadline must be 200 OK, got: {r2}"
        );

        // 2. Now stay idle past idle_keep_alive_timeout (350ms): server MUST close cleanly
        //    with ZERO unsolicited 408 bytes!
        let mut trailing = Vec::new();
        let _ = s.read_to_end(&mut trailing);
        assert!(
            trailing.is_empty(),
            "idle keep-alive expiry must close silently with 0 bytes, got: {:?}",
            String::from_utf8_lossy(&trailing)
        );
    }

    // 3. Premature EOF mid-header line without '\n' must return 400 Bad Request (NOT 431).
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(b"GET /upcheck HTTP/1.1\r\nX-Partial-Header-No-LF")
            .unwrap();
        s.flush().unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp);
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 400"),
            "premature EOF mid-header must return 400, got: {resp_str}"
        );
    }

    shutdown.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
}

#[test]
fn test_rt4_02_output_capacities_cover_worst_case_wire_responses() {
    assert!(output_capacity_for_cmd(CMD_INIT) >= MAX_INIT_RESP_WIRE_BYTES);
    assert!(output_capacity_for_cmd(CMD_GET_STATUS) >= MAX_STATUS_RESP_WIRE_BYTES);
    assert!(output_capacity_for_cmd(CMD_SIGN_BATCH) >= MAX_SIGN_BATCH_RESP_WIRE_BYTES);
    assert!(output_capacity_for_cmd(CMD_GET_PUBKEYS) >= MAX_GET_PUBKEYS_RESP_WIRE_BYTES);
    assert!(output_capacity_for_cmd(CMD_ADMIN) >= MAX_ADMIN_RESP_WIRE_BYTES);
    assert_eq!(output_capacity_for_cmd(CMD_ADMIN), 512 * 1024);
}

#[test]
fn test_lr05_path_normalization_healthcheck_and_block_v2_aliases() {
    assert_eq!(normalize_request_path("/upcheck/"), "/upcheck");
    assert_eq!(
        normalize_request_path("//api//v1/eth2/publicKeys/?x=1"),
        "/api/v1/eth2/publicKeys"
    );
    assert_eq!(normalize_request_path("/"), "/");

    let scheduler = GroupCommitScheduler::new(CorrelatingTestTransport::new(0), 64, 64);

    // /upcheck/, /healthcheck, /healthcheck/, HEAD /healthcheck, //api/v1/eth2/publicKeys/
    for (method, path) in [
        ("GET", "/upcheck/"),
        ("GET", "/healthcheck"),
        ("GET", "/healthcheck/"),
        ("HEAD", "/healthcheck"),
        ("GET", "//api//v1/eth2/publicKeys/"),
    ] {
        let resp = handle_http_request(
            &HttpRequest {
                method: method.into(),
                path: path.into(),
                version: "HTTP/1.1".into(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
            &scheduler,
        );
        assert_eq!(resp.status, 200, "{method} {path} expected 200");
    }

    // Trailing slash on /api/v1/eth2/sign/{pk}/ + camelCase BLOCK_V2 (beaconBlock + blockHeader)
    let ok_pk = encode_hex_prefixed(&[0x01; 48]);
    let r32 = format!("0x{}", "22".repeat(32));
    let camel_block_v2 = serde_json::to_vec(&serde_json::json!({
        "type": "BLOCK_V2",
        "fork_info": {
            "fork": { "previous_version": "0x00000001", "current_version": "0x00000002", "epoch": "1" },
            "genesis_validators_root": r32
        },
        "beaconBlock": {
            "version": "GLOAS",
            "blockHeader": {
                "slot": "10",
                "proposerIndex": "1",
                "parentRoot": r32,
                "stateRoot": r32,
                "bodyRoot": r32
            }
        }
    }))
    .unwrap();
    let sign_resp = handle_http_request(
        &HttpRequest {
            method: "POST".into(),
            path: format!("//api/v1/eth2/sign/{ok_pk}/"),
            version: "HTTP/1.1".into(),
            headers: HashMap::new(),
            body: camel_block_v2,
        },
        &scheduler,
    );
    assert_eq!(sign_resp.status, 200);
}

#[test]
fn test_a360_03_rfc9112_strict_framing_and_100_continue() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let scheduler = Arc::new(GroupCommitScheduler::new(
        CorrelatingTestTransport::new(0),
        64,
        64,
    ));
    let shutdown = Arc::new(AtomicBool::new(false));
    let srv_sched = Arc::clone(&scheduler);
    let srv_stop = Arc::clone(&shutdown);
    thread::spawn(move || {
        let _ =
            run_listener_with_config(listener, srv_sched, srv_stop, HttpServerConfig::default());
    });
    thread::sleep(Duration::from_millis(40));

    let send_raw = |raw: &[u8]| -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(raw).unwrap();
        s.flush().unwrap();
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp);
        String::from_utf8_lossy(&resp).into_owned()
    };

    // 1. Signed Content-Length: +10 -> 400 (RFC 9112 §6.2)
    let r_cl = send_raw(b"POST /upcheck HTTP/1.1\r\nContent-Length: +10\r\n\r\n0123456789");
    assert!(r_cl.starts_with("HTTP/1.1 400"), "got: {r_cl}");

    // 2. Signed chunk size +4 -> 400 (RFC 9112 §7.1)
    let r_cs = send_raw(
        b"POST /upcheck HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n+4\r\ntest\r\n0\r\n\r\n",
    );
    assert!(r_cs.starts_with("HTTP/1.1 400"), "got: {r_cs}");

    // 3. Compound/fuzzy Transfer-Encoding -> 400
    for te in ["chunked, gzip", "xchunked", "gzip, chunked"] {
        let req = format!("POST /upcheck HTTP/1.1\r\nTransfer-Encoding: {te}\r\n\r\n0\r\n\r\n");
        let r_te = send_raw(req.as_bytes());
        assert!(
            r_te.starts_with("HTTP/1.1 400"),
            "TE={te} expected 400, got: {r_te}"
        );
    }

    // 4. Expect: 100-continue with oversized Content-Length -> 413 WITHOUT 100 Continue!
    let r_big = send_raw(
        b"POST /upcheck HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 99999999\r\n\r\n",
    );
    assert!(
        r_big.starts_with("HTTP/1.1 413") && !r_big.contains("100 Continue"),
        "must reject 413 before 100 Continue, got: {r_big}"
    );

    // 5. Expect: 100-continue on HTTP/1.0 -> must NOT send 100 Continue
    let r_10 = send_raw(b"GET /upcheck HTTP/1.0\r\nExpect: 100-continue\r\n\r\n");
    assert!(
        r_10.starts_with("HTTP/1.1 200") && !r_10.contains("100 Continue"),
        "HTTP/1.0 must not receive 100 Continue, got: {r_10}"
    );

    // 6. Valid HTTP/1.1 Expect: 100-continue with valid Content-Length -> receives 100 Continue then response
    let r_ok = send_raw(
        b"GET /upcheck HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    assert!(
        r_ok.starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK"),
        "valid HTTP/1.1 Expect should receive 100 Continue then 200 OK, got: {r_ok}"
    );

    shutdown.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
}

fn generate_ephemeral_mtls_pki() -> (String, String, String, String, String, String, String) {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    };

    // Trusted CA
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    // Server cert signed by Trusted CA (SAN: localhost + 127.0.0.1)
    let mut srv_params =
        CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    // Valid client cert signed by Trusted CA
    let mut cli_params = CertificateParams::new(vec!["cl-validator".to_string()]).unwrap();
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

    // Rogue CA + untrusted client cert
    let mut rogue_ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    rogue_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    rogue_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let rogue_ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let rogue_ca_cert = rogue_ca_params.self_signed(&rogue_ca_key).unwrap();

    let mut rogue_cli_params = CertificateParams::new(vec!["rogue-client".to_string()]).unwrap();
    rogue_cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let rogue_cli_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let rogue_cli_cert = rogue_cli_params
        .signed_by(&rogue_cli_key, &rogue_ca_cert, &rogue_ca_key)
        .unwrap();

    (
        ca_cert.pem(),
        srv_cert.pem(),
        srv_key.serialize_pem(),
        cli_cert.pem(),
        cli_key.serialize_pem(),
        rogue_cli_cert.pem(),
        rogue_cli_key.serialize_pem(),
    )
}

#[test]
fn test_mtls_bind_policy_and_pem_validation() {
    // Non-loopback without mTLS and without explicit dev override MUST be refused.
    assert!(validate_bind_policy("0.0.0.0:9000", false, false).is_err());
    assert!(validate_bind_policy("[::]:9000", false, false).is_err());
    assert!(validate_bind_policy("192.168.1.50:9000", false, false).is_err());

    // Loopback is allowed without mTLS; non-loopback is allowed with mTLS or explicit override.
    assert!(validate_bind_policy("127.0.0.1:9000", false, false).is_ok());
    assert!(validate_bind_policy("[::1]:9000", false, false).is_ok());
    assert!(validate_bind_policy("0.0.0.0:9000", true, false).is_ok());
    assert!(validate_bind_policy("0.0.0.0:9000", false, true).is_ok());

    let (ca_pem, srv_cert_pem, srv_key_pem, _cli_cert, cli_key_pem, _, _) =
        generate_ephemeral_mtls_pki();

    // Valid server TLS and valid strict mTLS configs
    assert!(
        build_server_config_from_pem(srv_cert_pem.as_bytes(), srv_key_pem.as_bytes(), None).is_ok()
    );
    assert!(build_server_config_from_pem(
        srv_cert_pem.as_bytes(),
        srv_key_pem.as_bytes(),
        Some(ca_pem.as_bytes())
    )
    .is_ok());

    // Fail-closed on empty/malformed/mismatched PEM inputs
    assert!(build_server_config_from_pem(b"", srv_key_pem.as_bytes(), None).is_err());
    assert!(build_server_config_from_pem(srv_cert_pem.as_bytes(), b"", None).is_err());
    assert!(build_server_config_from_pem(
        srv_cert_pem.as_bytes(),
        srv_key_pem.as_bytes(),
        Some(b"")
    )
    .is_err());
    // Server cert paired with mismatched client key MUST fail closed
    assert!(build_server_config_from_pem(
        srv_cert_pem.as_bytes(),
        cli_key_pem.as_bytes(),
        Some(ca_pem.as_bytes())
    )
    .is_err());
}

#[test]
fn test_mtls_handshake_valid_missing_rogue_and_keep_alive() {
    use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use std::io::BufReader;

    let (
        ca_pem,
        srv_cert_pem,
        srv_key_pem,
        cli_cert_pem,
        cli_key_pem,
        rogue_cert_pem,
        rogue_key_pem,
    ) = generate_ephemeral_mtls_pki();

    let server_tls = build_server_config_from_pem(
        srv_cert_pem.as_bytes(),
        srv_key_pem.as_bytes(),
        Some(ca_pem.as_bytes()),
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let scheduler = Arc::new(GroupCommitScheduler::new(
        CorrelatingTestTransport::new(0),
        64,
        64,
    ));
    let shutdown = Arc::new(AtomicBool::new(false));
    let srv_sched = Arc::clone(&scheduler);
    let srv_stop = Arc::clone(&shutdown);
    let cfg = HttpServerConfig {
        enable_admin_http: false,
        tls_server_config: Some(server_tls),
        ..HttpServerConfig::default()
    };
    thread::spawn(move || {
        let _ = run_listener_with_config(listener, srv_sched, srv_stop, cfg);
    });
    thread::sleep(Duration::from_millis(40));

    let make_root_store = || -> RootCertStore {
        let mut roots = RootCertStore::empty();
        let certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut BufReader::new(ca_pem.as_bytes()))
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        let (added, ignored) = roots.add_parsable_certificates(certs);
        assert_eq!((added, ignored), (1, 0));
        roots
    };

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    // 1. Valid mTLS client cert -> /upcheck, /healthcheck, /publicKeys, and /sign over keep-alive TLS!
    {
        let cli_certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut BufReader::new(cli_cert_pem.as_bytes()))
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        let cli_key: PrivateKeyDer<'static> =
            rustls_pemfile::private_key(&mut BufReader::new(cli_key_pem.as_bytes()))
                .unwrap()
                .unwrap();

        let cli_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(make_root_store())
                .with_client_auth_cert(cli_certs, cli_key)
                .unwrap(),
        );
        let sock = TcpStream::connect(addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let conn =
            ClientConnection::new(cli_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut tls = StreamOwned::new(conn, sock);

        // Request 1: GET /upcheck (keep-alive)
        tls.write_all(b"GET /upcheck HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        tls.flush().unwrap();
        let mut r1 = Vec::new();
        let mut tmp = [0u8; 512];
        while !r1.ends_with(b"\r\n\r\nOK") {
            let n = tls.read(&mut tmp).unwrap();
            assert!(n > 0, "unexpected EOF on mTLS /upcheck");
            r1.extend_from_slice(&tmp[..n]);
        }
        let r1_s = String::from_utf8_lossy(&r1);
        assert!(r1_s.starts_with("HTTP/1.1 200 OK"), "mTLS /upcheck: {r1_s}");

        // Request 2 (same TLS socket!): POST /api/v1/eth2/sign/{pk}
        let ok_pk = encode_hex_prefixed(&[0x01; 48]);
        let r32 = format!("0x{}", "33".repeat(32));
        let body = serde_json::to_vec(&serde_json::json!({
            "type": "RANDAO_REVEAL",
            "fork_info": {
                "fork": { "previous_version": "0x00000001", "current_version": "0x00000001", "epoch": "1" },
                "genesis_validators_root": r32
            },
            "randao_reveal": { "epoch": "7" }
        }))
        .unwrap();
        let req2 = format!(
            "POST /api/v1/eth2/sign/{ok_pk} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        tls.write_all(req2.as_bytes()).unwrap();
        tls.write_all(&body).unwrap();
        tls.flush().unwrap();
        let mut r2 = Vec::new();
        let _ = tls.read_to_end(&mut r2);
        let r2_s = String::from_utf8_lossy(&r2);
        assert!(
            r2_s.starts_with("HTTP/1.1 200 OK") && r2_s.contains("\"signature\":\"0x"),
            "mTLS keep-alive /sign failed: {r2_s}"
        );
    }

    // 2. Missing client certificate -> MUST fail at TLS handshake with ZERO HTTP response bytes!
    {
        let no_cert_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(make_root_store())
                .with_no_client_auth(),
        );
        let sock = TcpStream::connect(addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let conn =
            ClientConnection::new(no_cert_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        let _ = tls.write_all(b"GET /upcheck HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let _ = tls.flush();
        let mut resp = Vec::new();
        let read_res = tls.read_to_end(&mut resp);
        assert!(
            read_res.is_err() && resp.is_empty(),
            "missing client cert MUST be rejected at TLS handshake; res={read_res:?} resp={:?}",
            String::from_utf8_lossy(&resp)
        );
    }

    // 3. Untrusted/rogue CA client cert -> MUST fail at TLS handshake with ZERO HTTP response bytes!
    {
        let rogue_certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut BufReader::new(rogue_cert_pem.as_bytes()))
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        let rogue_key: PrivateKeyDer<'static> =
            rustls_pemfile::private_key(&mut BufReader::new(rogue_key_pem.as_bytes()))
                .unwrap()
                .unwrap();
        let rogue_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(make_root_store())
                .with_client_auth_cert(rogue_certs, rogue_key)
                .unwrap(),
        );
        let sock = TcpStream::connect(addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let conn =
            ClientConnection::new(rogue_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        let _ = tls.write_all(b"GET /upcheck HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let _ = tls.flush();
        let mut resp = Vec::new();
        let read_res = tls.read_to_end(&mut resp);
        assert!(
            read_res.is_err() && resp.is_empty(),
            "rogue CA client cert MUST be rejected at TLS handshake; res={read_res:?} resp={:?}",
            String::from_utf8_lossy(&resp)
        );
    }

    // 4. Plaintext HTTP sent to mTLS socket -> MUST NEVER return HTTP 200!
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let _ = s.write_all(b"GET /upcheck HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let _ = s.flush();
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp);
        assert!(
            !String::from_utf8_lossy(&resp).contains("HTTP/1.1 200"),
            "plaintext HTTP must never succeed on mTLS listener"
        );
    }

    shutdown.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
}

#[test]
fn test_cr2_01_04_06_hardening_pem_shutdown_headers_and_primitives() {
    // CR2-06: strict uint64 (reject "+123", whitespace) & finite Accept q=NaN/inf
    assert!(parse_u64_val(&serde_json::json!("+123"), "slot").is_err());
    assert!(parse_u64_val(&serde_json::json!(" 123"), "slot").is_err());
    assert!(parse_u64_val(&serde_json::json!(""), "slot").is_err());
    assert_eq!(
        parse_u64_val(&serde_json::json!("123"), "slot").unwrap(),
        123
    );
    assert!(!prefers_text_plain(Some("text/plain;q=NaN")));
    assert!(!prefers_text_plain(Some("text/plain;q=inf")));
    assert!(!prefers_text_plain(Some("text/plain;q=-0.5")));

    // CR2-01: corrupted trailing PEM data after server private key MUST fail closed
    let (_, srv_cert_pem, srv_key_pem, _, _, _, _) = generate_ephemeral_mtls_pki();
    let corrupt_key = format!(
        "{srv_key_pem}\n-----BEGIN PRIVATE KEY-----\n%%%NOT_BASE64%%%\n-----END PRIVATE KEY-----\n"
    );
    assert!(
        build_server_config_from_pem(srv_cert_pem.as_bytes(), corrupt_key.as_bytes(), None)
            .is_err()
    );

    // CR2-04 + CR2-06: idle keep-alive socket exits promptly on shutdown (< 1.5s, not 10s),
    // header name with whitespace is rejected 400, and non-close Connection token keeps alive.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let scheduler = Arc::new(GroupCommitScheduler::new(
        CorrelatingTestTransport::new(0),
        64,
        64,
    ));
    let shutdown = Arc::new(AtomicBool::new(false));
    let srv_sched = Arc::clone(&scheduler);
    let srv_stop = Arc::clone(&shutdown);
    let cfg = HttpServerConfig {
        idle_keep_alive_timeout: Duration::from_secs(60),
        ..HttpServerConfig::default()
    };
    let server_handle = thread::spawn(move || {
        let _ = run_listener_with_config(listener, srv_sched, srv_stop, cfg);
    });
    thread::sleep(Duration::from_millis(40));

    // 1. Whitespace in header name ("Host : localhost") -> 400 Bad Request (RFC 9112 §5.1)
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(b"GET /upcheck HTTP/1.1\r\nHost : localhost\r\n\r\n")
            .unwrap();
        s.flush().unwrap();
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp);
        let resp_s = String::from_utf8_lossy(&resp);
        assert!(
            resp_s.starts_with("HTTP/1.1 400"),
            "whitespace in header name must return 400, got: {resp_s}"
        );
    }

    // 2. Connection: x-close-custom must NOT close keep-alive, and setting `shutdown=true`
    //    must cleanly drain the idle keep-alive socket within <= 1.5s (CR2-04).
    let mut idle_sock = TcpStream::connect(addr).unwrap();
    idle_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    idle_sock
        .write_all(
            b"GET /upcheck HTTP/1.1\r\nHost: localhost\r\nConnection: x-close-custom\r\n\r\n",
        )
        .unwrap();
    idle_sock.flush().unwrap();
    let mut r1 = Vec::new();
    let mut tmp = [0u8; 512];
    while !r1.ends_with(b"\r\n\r\nOK") {
        let n = idle_sock.read(&mut tmp).unwrap();
        assert!(n > 0);
        r1.extend_from_slice(&tmp[..n]);
    }
    let r1_s = String::from_utf8_lossy(&r1);
    assert!(
        r1_s.contains("Connection: keep-alive"),
        "non-close Connection token should preserve keep-alive, got: {r1_s}"
    );

    let t_stop = Instant::now();
    shutdown.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    server_handle.join().unwrap();
    assert!(
        t_stop.elapsed() < Duration::from_millis(1500),
        "CR2-04: idle keep-alive socket stalled graceful drain for {:?}",
        t_stop.elapsed()
    );
}

#[test]
fn test_ux_02_03_fine_grained_errors_metrics_and_tls_counter() {
    struct FineGrainedTestTransport;
    impl TeeTransport for FineGrainedTestTransport {
        fn invoke(&self, cmd_id: u32, input: &[u8]) -> Result<Vec<u8>, TeeError> {
            if cmd_id == CMD_GET_STATUS {
                return Ok(TaResult::Ok(StatusResponse {
                    initialized: true,
                    genesis_validators_root: [0x11; 32],
                    genesis_fork_version: [0, 0, 0, 1],
                    admin_nonce: 0,
                    admin_threshold: 1,
                    admin_pubkeys: vec![[0x22; 32]],
                    import_pubkey: [0x33; 32],
                    active_key_count: 1,
                    tombstone_count: 0,
                    policy: PolicyConfig::default(),
                })
                .to_framed_bytes());
            }
            assert_eq!(cmd_id, CMD_SIGN_BATCH);
            let req = SignBatchRequest::from_framed_bytes(input)
                .map_err(|e| TeeError(format!("decode: {e}")))?;
            let results = req
                .items
                .into_iter()
                .map(|item| match item.pubkey[0] {
                    0x01 => SignItemResult::Signature([0xAB; 96]),
                    0x08 => SignItemResult::Error(SignErrorCode::PolicyFeeRecipientNotAllowed),
                    0x09 => SignItemResult::Error(SignErrorCode::PolicyGasLimitExceeded),
                    0x0A => SignItemResult::Error(SignErrorCode::PolicyVoluntaryExitDisabled),
                    0x0B => SignItemResult::Error(SignErrorCode::PolicyDepositDisabled),
                    0x0C => SignItemResult::Error(SignErrorCode::PolicyDepositForkVersionMismatch),
                    0x0D => SignItemResult::Error(SignErrorCode::PolicyPayloadPubkeyMismatch),
                    0x0E => SignItemResult::Error(SignErrorCode::SlashingBlockSlotTooLow),
                    0x0F => SignItemResult::Error(SignErrorCode::SlashingInvalidSourceTarget),
                    0x10 => SignItemResult::Error(SignErrorCode::SlashingSourceEpochTooLow),
                    0x11 => SignItemResult::Error(SignErrorCode::SlashingTargetEpochTooLow),
                    0xDD => SignItemResult::Error(SignErrorCode::UnknownPubkey),
                    _ => SignItemResult::Error(SignErrorCode::StorageOrInternalError),
                })
                .collect();
            Ok(TaResult::Ok(SignBatchResponse { results }).to_framed_bytes())
        }
    }

    let scheduler = Arc::new(GroupCommitScheduler::new(FineGrainedTestTransport, 64, 64));

    // 1. Default config (metrics=false, admin=false) MUST fail-closed with 404 on /metrics and /api/v1/tz/*
    let default_cfg = HttpServerConfig::default();
    for path in [
        "/metrics",
        "/api/v1/tz/stats",
        "/api/v1/tz/status",
        "/api/v1/tz/init",
        "/api/v1/tz/admin",
    ] {
        let method = if path.ends_with("init") || path.ends_with("admin") {
            "POST"
        } else {
            "GET"
        };
        let resp = handle_http_request_with_config(
            &HttpRequest {
                method: method.into(),
                path: path.into(),
                version: "HTTP/1.1".into(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
            &scheduler,
            &default_cfg,
        );
        assert_eq!(resp.status, 404, "{method} {path} must be 404 by default");
    }

    // 2. Fine-grained 403 & 412 error bodies (UX-02) + exact outcome counters (UX-03)
    let metrics_cfg = HttpServerConfig {
        enable_metrics: true,
        enable_admin_http: false,
        ..HttpServerConfig::default()
    };
    let make_randao_body = || {
        serde_json::to_vec(&serde_json::json!({
            "type": "RANDAO_REVEAL",
            "fork_info": {
                "fork": { "previous_version": "0x00000001", "current_version": "0x00000002", "epoch": "1" },
                "genesis_validators_root": format!("0x{}", "11".repeat(32))
            },
            "randao_reveal": { "epoch": "5" }
        }))
        .unwrap()
    };
    let send_sign = |tag: u8, body: Vec<u8>| {
        let pk = encode_hex_prefixed(&[tag; 48]);
        handle_http_request_with_config(
            &HttpRequest {
                method: "POST".into(),
                path: format!("/api/v1/eth2/sign/{pk}"),
                version: "HTTP/1.1".into(),
                headers: HashMap::new(),
                body,
            },
            &scheduler,
            &metrics_cfg,
        )
    };

    assert_eq!(send_sign(0x01, make_randao_body()).status, 200);
    for (tag, expected_status, needle) in [
        (0x08u8, 403u16, "fee_recipient not in allowlist"),
        (0x09, 403, "gas_limit"),
        (0x0A, 403, "VOLUNTARY_EXIT"),
        (0x0B, 403, "DEPOSIT signing is disabled"),
        (0x0C, 403, "genesis_fork_version mismatch"),
        (0x0D, 403, "payload pubkey"),
        (0x0E, 412, "double proposal"),
        (0x0F, 412, "source/target epoch order"),
        (0x10, 412, "surround vote"),
        (0x11, 412, "double/surrounded vote"),
        (0xDD, 404, "not found or disabled"),
        (0xFF, 500, "TEE RPMB storage"),
    ] {
        let resp = send_sign(tag, make_randao_body());
        assert_eq!(resp.status, expected_status, "tag 0x{tag:02x}");
        let body = String::from_utf8(resp.body).unwrap();
        assert!(
            body.contains(needle),
            "tag 0x{tag:02x} body '{body}' missing '{needle}'"
        );
    }
    // Malformed JSON -> 400 invalid request counter
    assert_eq!(send_sign(0x01, b"{not-json".to_vec()).status, 400);

    // 3. Metrics-only mode exposes GET /metrics + GET /api/v1/tz/stats while keeping status/init/admin 404!
    for path in ["/api/v1/tz/status", "/api/v1/tz/init", "/api/v1/tz/admin"] {
        let method = if path.ends_with("status") {
            "GET"
        } else {
            "POST"
        };
        let resp = handle_http_request_with_config(
            &HttpRequest {
                method: method.into(),
                path: path.into(),
                version: "HTTP/1.1".into(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
            &scheduler,
            &metrics_cfg,
        );
        assert_eq!(
            resp.status, 404,
            "enable_metrics alone must keep {path} 404"
        );
    }

    let stats_resp = handle_http_request_with_config(
        &HttpRequest {
            method: "GET".into(),
            path: "/api/v1/tz/stats".into(),
            version: "HTTP/1.1".into(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
        &scheduler,
        &metrics_cfg,
    );
    assert_eq!(stats_resp.status, 200);
    let stats_json: serde_json::Value = serde_json::from_slice(&stats_resp.body).unwrap();
    assert_eq!(stats_json["sign_succeeded_total"], 1);
    assert_eq!(stats_json["sign_policy_rejected_total"], 6);
    assert_eq!(stats_json["sign_slashing_rejected_total"], 4);
    assert_eq!(stats_json["sign_unknown_pubkey_total"], 1);
    assert_eq!(stats_json["sign_invalid_request_total"], 1);
    assert_eq!(stats_json["sign_internal_error_total"], 1);

    // 4. Real mTLS handshake failure increments tls_handshake_errors_total and appears in /metrics!
    let (ca_pem, srv_cert_pem, srv_key_pem, _, _, _, _) = generate_ephemeral_mtls_pki();
    let tls_cfg = build_server_config_from_pem(
        srv_cert_pem.as_bytes(),
        srv_key_pem.as_bytes(),
        Some(ca_pem.as_bytes()),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let srv_sched = Arc::clone(&scheduler);
    let srv_stop = Arc::clone(&shutdown);
    let tls_metrics_cfg = HttpServerConfig {
        enable_metrics: true,
        tls_server_config: Some(tls_cfg),
        ..HttpServerConfig::default()
    };
    let h = thread::spawn(move || {
        let _ = run_listener_with_config(listener, srv_sched, srv_stop, tls_metrics_cfg);
    });
    thread::sleep(Duration::from_millis(40));

    // Send raw plaintext to TLS port -> handshake fails and increments tls_handshake_errors_total.
    {
        let mut s = TcpStream::connect(addr).unwrap();
        let _ = s.write_all(b"GET /upcheck HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let _ = s.flush();
        let mut sink = Vec::new();
        let _ = s.read_to_end(&mut sink);
    }
    thread::sleep(Duration::from_millis(80));
    shutdown.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = h.join();

    let metrics_resp = handle_http_request_with_config(
        &HttpRequest {
            method: "GET".into(),
            path: "/metrics".into(),
            version: "HTTP/1.1".into(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
        &scheduler,
        &metrics_cfg,
    );
    assert_eq!(metrics_resp.status, 200);
    assert_eq!(
        metrics_resp.content_type,
        "text/plain; version=0.0.4; charset=utf-8"
    );
    let prom = String::from_utf8(metrics_resp.body).unwrap();
    assert!(
        prom.contains("tz_signer_sign_succeeded_total 1\n"),
        "{prom}"
    );
    assert!(
        prom.contains("tz_signer_sign_policy_rejected_total 6\n"),
        "{prom}"
    );
    assert!(
        prom.contains("tz_signer_sign_slashing_rejected_total 4\n"),
        "{prom}"
    );
    assert!(
        prom.contains("tz_signer_sign_unknown_pubkey_total 1\n"),
        "{prom}"
    );
    assert!(
        prom.contains("tz_signer_sign_invalid_request_total 1\n"),
        "{prom}"
    );
    assert!(
        prom.contains("tz_signer_sign_internal_error_total 1\n"),
        "{prom}"
    );
    assert!(
        scheduler.stats().tls_handshake_errors_total >= 1,
        "failed TLS handshake must increment tls_handshake_errors_total"
    );
    assert!(
        prom.contains("tz_signer_tls_handshake_errors_total "),
        "{prom}"
    );

    // 5. CR3-03: GET /api/v1/tz/status emits exact `admin_set_hash` matching SHA256(AdminPolicy::to_bytes()).
    let admin_cfg = HttpServerConfig {
        enable_admin_http: true,
        ..HttpServerConfig::default()
    };
    let st_resp = handle_http_request_with_config(
        &HttpRequest {
            method: "GET".into(),
            path: "/api/v1/tz/status".into(),
            version: "HTTP/1.1".into(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
        &scheduler,
        &admin_cfg,
    );
    assert_eq!(st_resp.status, 200);
    let st_json: serde_json::Value = serde_json::from_slice(&st_resp.body).unwrap();
    let expected_admin_hash = {
        use sha2::{Digest, Sha256};
        let enc = tz_signer_wire::AdminPolicy {
            threshold: 1,
            signers: vec![[0x22; 32]],
        }
        .to_bytes();
        encode_hex_prefixed(&Sha256::digest(&enc))
    };
    assert_eq!(
        st_json["admin_set_hash"].as_str(),
        Some(expected_admin_hash.as_str())
    );
}
