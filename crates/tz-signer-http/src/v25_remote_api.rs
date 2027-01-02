//! Standard Web3Signer / Lodestar Remote Signing API handlers for V5 `leanXMSS` & `leanVRF`:
//! - `GET /api/v1/eth2/publicKeys?scheme=leanxmss`
//! - `POST /api/v1/eth2/sign/{40B_pubkey}` (6 consensus duties + `VOLUNTARY_EXIT` + `PQ_VRF_PROOF`)
//! - `POST /api/v1/v25/vrf/{40B_pubkey}`
//! - Automatic `b = 32` leaf prediction + `.tzw5` / `.tzvr5` local witness resolution with
//!   zero-SMC corruption eviction and single safe `CursorMismatch` cursor-refresh retry.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use subtle::ConstantTimeEq;
use tz_signer_core::v25_duty::compute_v25_duty_signing_root;
use tz_signer_wire::pq_v25::{GetPubkeysResponseV25, LeanXmssV25PublicKey, V5Mode};
use tz_signer_wire::pq_v25_ext::{
    SignV25Request, SignV25Response, StatusResponseV25, ValidatorTargetV25,
};
use tz_signer_wire::pq_v25_vrf::{
    RevealVrfRequestV25, RevealVrfResponseV25, V25_VRF_ROOT_LEN, V25_VRF_UPPER_PATH_LEN,
};
use tz_signer_wire::{
    encode_frame, TaError, CMD_GET_PUBKEYS_V25, CMD_REVEAL_VRF_V25, CMD_SIGN_V25, CMD_STATUS_V25,
};

use crate::api_types::{encode_hex_0x, prefers_text_plain};
use crate::server::{json_err, ta_err_response, AppState};
use crate::transport::decode_ta_result;
use crate::v25_dto::{parse_v25_pubkey, V25SignResponseDto};
use crate::v25_remote_dto::{
    parse_v25_remote_request, ParsedV25RemoteKind, V25VrfRevealResponseDto,
};
use crate::v25_witness::{verify_v25_upper_path_fold, verify_vrf_upper_path_fold};

pub(crate) async fn handle_eth2_pubkeys_leanxmss(st: &AppState) -> Response {
    let raw = match st.scheduler.invoke_raw(CMD_GET_PUBKEYS_V25, Vec::new()).await {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0),
    };
    match decode_ta_result::<GetPubkeysResponseV25>(&raw) {
        Ok(Ok(resp)) => {
            let pks: Vec<String> = resp
                .validators
                .into_iter()
                .filter(|v| v.xmss_root_finalized)
                .filter_map(|v| v.xmss_pk.map(|pk| encode_hex_0x(pk.as_bytes())))
                .collect();
            (StatusCode::OK, Json(pks)).into_response()
        }
        Ok(Err(e)) => ta_err_response(e),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0),
    }
}

async fn fetch_v25_status_internal(st: &AppState) -> Result<StatusResponseV25, Response> {
    let raw = st
        .scheduler
        .invoke_raw(CMD_STATUS_V25, Vec::new())
        .await
        .map_err(|e| json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0))?;
    match decode_ta_result::<StatusResponseV25>(&raw) {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(ta_err_response(e)),
        Err(e) => Err(json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0)),
    }
}

async fn lookup_vrf_root(
    st: &AppState,
    pk_arr: &[u8; 40],
    slot_id: Option<u8>,
) -> Result<[u8; V25_VRF_ROOT_LEN], Response> {
    let raw = st
        .scheduler
        .invoke_raw(CMD_GET_PUBKEYS_V25, Vec::new())
        .await
        .map_err(|e| json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0))?;
    let pubkeys = match decode_ta_result::<GetPubkeysResponseV25>(&raw) {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => return Err(ta_err_response(e)),
        Err(e) => return Err(json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0)),
    };
    let found = pubkeys.validators.iter().find(|v| {
        v.xmss_pk
            .as_ref()
            .and_then(|x| x.try_to_array().ok())
            .is_some_and(|a| bool::from(a.ct_eq(pk_arr)))
    });
    match found {
        Some(v) => {
            if let Some(req_sid) = slot_id {
                if v.slot_id.0 != u16::from(req_sid) {
                    return Err(json_err(
                        StatusCode::BAD_REQUEST,
                        format!("slot_id {req_sid} does not match URL pubkey"),
                    ));
                }
            }
            v.vrf_root
                .ok_or_else(|| json_err(StatusCode::FORBIDDEN, "validator slot has no VRF key".into()))
        }
        None => Err(json_err(StatusCode::NOT_FOUND, "unknown leanXMSS validator pubkey".into())),
    }
}

fn predict_auto_leaf(
    status: &StatusResponseV25,
    pk_arr: &[u8; 40],
    duty: &tz_signer_wire::pq_v25::V25ConsensusDuty,
) -> Result<u32, Response> {
    let slot_info = status
        .slots
        .iter()
        .find(|s| {
            s.xmss_pk
                .as_ref()
                .and_then(|x| x.try_to_array().ok())
                .is_some_and(|a| bool::from(a.ct_eq(pk_arr)))
        })
        .ok_or_else(|| json_err(StatusCode::NOT_FOUND, "unknown leanXMSS validator pubkey".into()))?;
    match slot_info.mode {
        V5Mode::Orbit => u32::try_from(slot_info.next_leaf)
            .map_err(|_| json_err(StatusCode::FORBIDDEN, "XMSS leaves exhausted".into())),
        V5Mode::Fixed => {
            let duty_v5 = tz_signer_core::v25_duty::duty_to_tz_v5(duty);
            predict_fixed_leaf(&duty_v5, slot_info.next_leaf)
                .ok_or_else(|| json_err(StatusCode::BAD_REQUEST, "XMSS leaf coordinate overflow".into()))
        }
    }
}

fn predict_fixed_leaf(duty: &tz_signer_core::offline_v5::policy::Duty, next_leaf: u64) -> Option<u32> {
    use tz_signer_core::offline_v5::policy::{Duty, ATT, BID, SLOT};
    let slot_base = |slot: u64, off: u64| slot.checked_mul(8)?.checked_add(SLOT)?.checked_add(off);
    let predicted = match *duty {
        Duty::Block(slot) => slot_base(slot, 0)?,
        Duty::Aggregate(slot) => slot_base(slot, 1)?,
        Duty::Ptc(slot) => slot_base(slot, 2)?,
        Duty::Preference(slot) => slot_base(slot, 3)?,
        Duty::Envelope(slot) => slot_base(slot, 4)?,
        Duty::Vote(_, target_epoch) => ATT.checked_add(target_epoch)?,
        Duty::Bid => BID,
        Duty::Exit | Duty::PreRegister => next_leaf,
    };
    u32::try_from(predicted).ok()
}

struct VrfRevealParams {
    slot: u64,
    slot_id: Option<u8>,
    require_witness: bool,
    explicit_upper: Option<[[u8; V25_VRF_ROOT_LEN]; V25_VRF_UPPER_PATH_LEN]>,
    level10_root: Option<[u8; V25_VRF_ROOT_LEN]>,
}

async fn execute_vrf_reveal(
    st: &AppState,
    pk: LeanXmssV25PublicKey,
    pk_arr: &[u8; 40],
    headers: &HeaderMap,
    params: VrfRevealParams,
) -> Response {
    let vrf_root = match lookup_vrf_root(st, pk_arr, params.slot_id).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let vrf_cache = st.scheduler.witness_cache().v25_vrf();

    let upper_path: Option<Vec<[u8; V25_VRF_ROOT_LEN]>> = if let Some(explicit) = params.explicit_upper {
        let Some(l10) = params.level10_root else {
            return json_err(
                StatusCode::BAD_REQUEST,
                "level10_root is required when upper_path is supplied".into(),
            );
        };
        if let Err(e) = verify_vrf_upper_path_fold(&vrf_root, params.slot, l10, &explicit) {
            return json_err(StatusCode::BAD_REQUEST, e.to_string());
        }
        Some(explicit.to_vec())
    } else if params.level10_root.is_some() {
        return json_err(
            StatusCode::BAD_REQUEST,
            "level10_root cannot be supplied without upper_path".into(),
        );
    } else if params.require_witness || vrf_cache.has_entry_or_known_b32(&vrf_root, params.slot) {
        match vrf_cache.load_verified_upper_path(&vrf_root, params.slot) {
            Ok(nodes) => Some(nodes),
            Err(e) => return json_err(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
        }
    } else {
        None
    };

    let req = RevealVrfRequestV25 {
        target: ValidatorTargetV25::Pubkey(pk),
        slot: params.slot,
        upper_path,
    };
    let frame = match encode_frame(&req) {
        Ok(f) => f,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let raw = match st.scheduler.invoke_raw(CMD_REVEAL_VRF_V25, frame).await {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0),
    };
    let accept = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok());
    match decode_ta_result::<RevealVrfResponseV25>(&raw) {
        Ok(Ok(resp)) => {
            if prefers_text_plain(accept) {
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                    encode_hex_0x(resp.proof.as_bytes()),
                )
                    .into_response()
            } else {
                (StatusCode::OK, Json(V25VrfRevealResponseDto::from(resp))).into_response()
            }
        }
        Ok(Err(e)) => ta_err_response(e),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0),
    }
}

pub(crate) async fn handle_v25_vrf_endpoint(
    State(st): State<AppState>,
    Path(pubkey_str): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let pk = match parse_v25_pubkey(&pubkey_str) {
        Ok(pk) => pk,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.0),
    };
    let Ok(pk_arr) = pk.try_to_array() else {
        return json_err(StatusCode::BAD_REQUEST, "invalid v25 pubkey".into());
    };
    let mut val: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, format!("invalid JSON: {e}")),
    };
    if let Some(obj) = val.as_object_mut() {
        obj.entry("type").or_insert_with(|| serde_json::Value::String("PQ_VRF_PROOF".into()));
    }
    let normalized = match serde_json::to_vec(&val) {
        Ok(b) => b,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    match parse_v25_remote_request(&normalized) {
        Ok(ParsedV25RemoteKind::Vrf { slot, slot_id, require_witness, upper_path, level10_root }) => {
            execute_vrf_reveal(
                &st,
                pk,
                &pk_arr,
                &headers,
                VrfRevealParams { slot, slot_id, require_witness, explicit_upper: upper_path, level10_root },
            )
            .await
        }
        Ok(_) => json_err(StatusCode::BAD_REQUEST, "expected PQ_VRF_PROOF payload".into()),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.0),
    }
}

pub(crate) async fn handle_eth2_sign_v25(
    st: &AppState,
    pk: LeanXmssV25PublicKey,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok(pk_arr) = pk.try_to_array() else {
        return json_err(StatusCode::BAD_REQUEST, "invalid v25 pubkey".into());
    };
    let parsed = match parse_v25_remote_request(&body) {
        Ok(p) => p,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.0),
    };
    let (duty, expected_signing_root, slot_id, leaf_index, require_witness, explicit_upper, level10_root) =
        match parsed {
            ParsedV25RemoteKind::Vrf { slot, slot_id, require_witness, upper_path, level10_root } => {
                return execute_vrf_reveal(
                    st,
                    pk,
                    &pk_arr,
                    &headers,
                    VrfRevealParams { slot, slot_id, require_witness, explicit_upper: upper_path, level10_root },
                )
                .await;
            }
            ParsedV25RemoteKind::Sign {
                duty, expected_signing_root, slot_id, leaf_index, require_witness, upper_path, level10_root,
            } => (duty, expected_signing_root, slot_id, leaf_index, require_witness, upper_path, level10_root),
        };

    if let Some(expected_sr) = expected_signing_root {
        let compat_raw = match st.scheduler.invoke_raw(tz_signer_wire::CMD_GET_STATUS, Vec::new()).await {
            Ok(r) => r,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0),
        };
        let (spe, capella_fv) = match decode_ta_result::<tz_signer_wire::StatusResponse>(&compat_raw) {
            Ok(Ok(s)) => (s.policy.preset.slots_per_epoch(), s.policy.capella_fork_version),
            Ok(Err(e)) => return ta_err_response(e),
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0),
        };
        let computed = match compute_v25_duty_signing_root(&duty, spe, capella_fv) {
            Ok(r) => r,
            Err(e) => return ta_err_response(e),
        };
        if !bool::from(computed.ct_eq(&expected_sr)) {
            return json_err(StatusCode::BAD_REQUEST, "signingRoot mismatch".into());
        }
    }

    if let Some(req_slot_id) = slot_id {
        let raw_pks = match st.scheduler.invoke_raw(CMD_GET_PUBKEYS_V25, Vec::new()).await {
            Ok(r) => r,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0),
        };
        let pubkeys = match decode_ta_result::<GetPubkeysResponseV25>(&raw_pks) {
            Ok(Ok(resp)) => resp,
            Ok(Err(e)) => return ta_err_response(e),
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0),
        };
        let matched = pubkeys.validators.iter().any(|v| {
            v.slot_id.0 == u16::from(req_slot_id)
                && v.xmss_pk
                    .as_ref()
                    .and_then(|x| x.try_to_array().ok())
                    .is_some_and(|arr| bool::from(arr.ct_eq(&pk_arr)))
        });
        if !matched {
            return json_err(
                StatusCode::BAD_REQUEST,
                format!("slot_id {req_slot_id} does not match URL pubkey"),
            );
        }
    }

    let v25_cache = st.scheduler.witness_cache().v25();
    let auto_b32 = leaf_index.is_none()
        && explicit_upper.is_none()
        && (require_witness || v25_cache.has_known_b32(&pk_arr));

    for attempt in 0..2u8 {
        let (eff_leaf, upper_path): (Option<u32>, Option<Vec<[u8; 20]>>) = if let Some(exp_path) = explicit_upper {
            let Some(leaf) = leaf_index else {
                return json_err(StatusCode::BAD_REQUEST, "leaf_index is required when upper_path is supplied".into());
            };
            let Some(l10) = level10_root else {
                return json_err(StatusCode::BAD_REQUEST, "level10_root is required when upper_path is supplied".into());
            };
            if let Err(e) = verify_v25_upper_path_fold(&pk, leaf, l10, &exp_path) {
                return json_err(StatusCode::BAD_REQUEST, e.to_string());
            }
            (Some(leaf), Some(exp_path.to_vec()))
        } else if level10_root.is_some() {
            return json_err(StatusCode::BAD_REQUEST, "level10_root cannot be supplied without upper_path".into());
        } else if let Some(leaf) = leaf_index {
            if require_witness || v25_cache.has_entry_or_known_b32(&pk_arr, leaf) {
                match v25_cache.load_verified_upper_path(&pk, leaf) {
                    Ok(nodes) => (Some(leaf), Some(nodes)),
                    Err(e) => return json_err(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
                }
            } else {
                (Some(leaf), None)
            }
        } else if auto_b32 {
            let status = match fetch_v25_status_internal(st).await {
                Ok(s) => s,
                Err(r) => return r,
            };
            let predicted = match predict_auto_leaf(&status, &pk_arr, &duty) {
                Ok(l) => l,
                Err(r) => return r,
            };
            match v25_cache.load_verified_upper_path(&pk, predicted) {
                Ok(nodes) => (Some(predicted), Some(nodes)),
                Err(e) => return json_err(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
            }
        } else {
            (None, None)
        };

        let req = SignV25Request {
            target: ValidatorTargetV25::Pubkey(pk.clone()),
            leaf_index: eff_leaf,
            duty: duty.clone(),
            upper_path,
        };
        let frame = match encode_frame(&req) {
            Ok(f) => f,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
        let raw = match st.scheduler.invoke_raw(CMD_SIGN_V25, frame).await {
            Ok(r) => r,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0),
        };
        let accept = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok());
        match decode_ta_result::<SignV25Response>(&raw) {
            Ok(Ok(resp)) => {
                if prefers_text_plain(accept) {
                    return (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                        encode_hex_0x(resp.signature.as_bytes()),
                    )
                        .into_response();
                }
                return (StatusCode::OK, Json(V25SignResponseDto::from(resp))).into_response();
            }
            Ok(Err(TaError::CursorMismatch)) if auto_b32 && attempt == 0 => continue,
            Ok(Err(e)) => return ta_err_response(e),
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0),
        }
    }
    ta_err_response(TaError::CursorMismatch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tz_signer_core::offline_v5::policy::{Duty, ATT, SLOT};
    use tz_signer_wire::pq_v25::{Erc8517Role, V25ConsensusDuty};
    use tz_signer_wire::pq_v25_ext::{BootStateV25, ValidatorSlotSummaryV25};
    use tz_signer_wire::pq_v25_handover::SlotHandoverStateV25;
    use tz_signer_wire::types::{AttestationData, BeaconBlockHeader, Checkpoint, ForkInfo};
    use tz_signer_wire::Fork;

    #[test]
    fn p2_2_fixed_leaf_predictor_checked_overflow_returns_400() {
        let huge = 1u64 << 61; // slot * 8 overflows u64
        for d in [
            Duty::Block(huge), Duty::Aggregate(huge), Duty::Ptc(huge), Duty::Preference(huge),
            Duty::Envelope(huge), Duty::Vote(0, u64::MAX), Duty::Vote(0, u64::MAX - ATT + 1),
        ] {
            assert_eq!(predict_fixed_leaf(&d, 0), None, "must reject overflow for {d:?}");
        }
        assert_eq!(predict_fixed_leaf(&Duty::Block(10), 0), Some((SLOT + 80) as u32));

        let pk = [0xAB; 40];
        let st = StatusResponseV25 {
            boot_state: BootStateV25::P5Sealed, storage_fault: None, init_id: Some([0x22; 32]),
            manifest_gen: 1, v25_admin_nonce: 1, admin_xmss_last_leaves: vec![],
            active_slot_count: 1, active_ceremony: None, telemetry: None,
            device_attest_pk: Some([0x33; 32]), import_x25519_pk: None, has_import_pq_psk: false,
            slots: vec![ValidatorSlotSummaryV25 {
                slot_id: 0, mode: V5Mode::Fixed, role: Erc8517Role::Validator,
                erc8517_account: None, xmss_pk: Some(LeanXmssV25PublicKey::from_bytes(pk)),
                vrf_root: None, finalized: true, tombstoned: false, dpa_strikes: 0, next_leaf: 0,
                handover_state: SlotHandoverStateV25::NativeFresh, expected_source_device_pk: None,
            }],
        };
        let fi = ForkInfo {
            fork: Fork { previous_version: [0; 4], current_version: [1; 4], epoch: 0 },
            genesis_validators_root: [0x11; 32],
        };
        let blk = V25ConsensusDuty::BlockProposal {
            header: BeaconBlockHeader { slot: huge, proposer_index: 0, parent_root: [0; 32], state_root: [0; 32], body_root: [0; 32] },
            fork_info: fi.clone(),
        };
        let att = V25ConsensusDuty::Attestation {
            attestation: AttestationData {
                slot: 0, index: 0, beacon_block_root: [0; 32],
                source: Checkpoint { epoch: 0, root: [0; 32] }, target: Checkpoint { epoch: u64::MAX, root: [0; 32] },
            },
            fork_info: fi,
        };
        assert_eq!(predict_auto_leaf(&st, &pk, &blk).unwrap_err().status(), StatusCode::BAD_REQUEST);
        assert_eq!(predict_auto_leaf(&st, &pk, &att).unwrap_err().status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn flaw3_vrf_slot_id_mismatch_returns_400_without_vrf_cache_or_reveal_smc() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::Duration;
        use axum::body::Body;
        use axum::http::{Method, Request};
        use http_body_util::BodyExt;
        use tower::ServiceExt;
        use tz_signer_wire::pq_v25::ValidatorPubkeyInfoV25;
        use tz_signer_wire::{TaResult, ValidatorSlotId};
        use crate::pq_witness::WitnessCache;
        use crate::scheduler::GroupCommitScheduler;
        use crate::server::{build_router, HttpServerConfig};
        use crate::transport::{TeeError, TeeTransport};

        struct SpyVrfTransport {
            pk: [u8; 40],
            vrf_root: [u8; 40],
            reveal_calls: AtomicUsize,
        }
        impl TeeTransport for SpyVrfTransport {
            fn invoke(&self, cmd: u32, _req: &[u8]) -> Result<Vec<u8>, TeeError> {
                match cmd {
                    CMD_GET_PUBKEYS_V25 => {
                        let resp = GetPubkeysResponseV25 {
                            validators: vec![ValidatorPubkeyInfoV25 {
                                slot_id: ValidatorSlotId(1),
                                bls_pk: None,
                                xmss_pk: Some(LeanXmssV25PublicKey::from_bytes(self.pk)),
                                vrf_root: Some(self.vrf_root),
                                xmss_root_finalized: true,
                            }],
                        };
                        encode_frame(&TaResult::Ok(resp)).map_err(|e| TeeError(e.to_string()))
                    }
                    CMD_REVEAL_VRF_V25 => {
                        self.reveal_calls.fetch_add(1, Ordering::SeqCst);
                        encode_frame(&TaResult::<RevealVrfResponseV25>::Err(TaError::PolicyViolation))
                            .map_err(|e| TeeError(e.to_string()))
                    }
                    other => Err(TeeError(format!("unexpected cmd {other}"))),
                }
            }
        }

        let pk = [0x42u8; 40];
        let vrf_root = [0x99u8; 40];
        let tr = Arc::new(SpyVrfTransport { pk, vrf_root, reveal_calls: AtomicUsize::new(0) });
        let tmp = tempfile::tempdir().unwrap();
        let wc = Arc::new(WitnessCache::new(tmp.path()).unwrap());
        let sched = GroupCommitScheduler::spawn(Arc::clone(&tr) as Arc<dyn TeeTransport>, Arc::clone(&wc), Duration::ZERO);
        let router = build_router(sched, &HttpServerConfig { enable_v25_dev_routes: true, ..Default::default() });
        let pk_hex = encode_hex_0x(&pk);

        // 1. Mismatched slot_id=3 on BOTH endpoints -> 400 Bad Request, 0 reveal SMCs, 0 cache hits/loads.
        let body_mismatch = serde_json::json!({
            "type": "PQ_VRF_PROOF", "slot": "5", "slot_id": 3, "require_witness": true
        }).to_string();
        for uri in [format!("/api/v1/eth2/sign/{pk_hex}"), format!("/api/v1/v25/vrf/{pk_hex}")] {
            let req = Request::builder()
                .method(Method::POST)
                .uri(&uri)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body_mismatch.clone()))
                .unwrap();
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "expected 400 for {uri}");
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let text = String::from_utf8(bytes.to_vec()).unwrap();
            assert!(text.contains("slot_id 3 does not match URL pubkey"), "got: {text}");
        }
        assert_eq!(tr.reveal_calls.load(Ordering::SeqCst), 0);
        assert_eq!(wc.v25_vrf().mem_hits.load(Ordering::Relaxed), 0);
        assert_eq!(wc.v25_vrf().disk_cold_loads.load(Ordering::Relaxed), 0);

        // 2. Matching slot_id=1 passes lookup_vrf_root and reaches CMD_REVEAL_VRF_V25.
        let body_match = serde_json::json!({ "type": "PQ_VRF_PROOF", "slot": "5", "slot_id": 1 }).to_string();
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/v25/vrf/{pk_hex}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body_match))
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(tr.reveal_calls.load(Ordering::SeqCst), 1);
    }
}
