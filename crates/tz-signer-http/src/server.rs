//! Axum + `tokio-rustls` mTLS server supporting HTTP/1.1 & HTTP/2, Web3Signer v1.4.0 BLS
//! endpoints, Post-Quantum `leanXMSS`/VRF/EIP-8483 PoP endpoints, `/metrics`, and opt-in admin proxy.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rustls::ServerConfig;
use serde::Deserialize;
use tz_signer_wire::{
    decode_frame, encode_frame, AdminAction, AdminCommandEnvelope, AdminResponse, TaError,
    ValidatorSlotId, CMD_ADMIN, CMD_DERIVE_R0, CMD_EXPORT_PUBLIC_LEAVES, CMD_FINALIZE_TREE,
    CMD_GET_PUBKEYS, CMD_GET_STATUS, CMD_INIT,
};
use zeroize::Zeroizing;

use crate::api_types::{
    encode_eip8483_calldata, encode_hex_0x, parse_bls_pubkey, parse_bls_sign_request, parse_hex_vec,
    parse_pq_sign_request, parse_xmss_pubkey, prefers_explicit_json, prefers_text_plain,
    ta_error_http_status, BlsSignResponseDto, ErrorBodyDto, PqPopRequestDto, PqPopResponseDto,
    PqPublicKeyEntryDto, PqSignResponseDto, PqVrfRequestDto, PqVrfResponseDto, VrfChunkSummaryDto,
};
pub use crate::listener::{serve_listener, serve_listener_with_limits, ServerLimits};
use crate::scheduler::{GroupCommitScheduler, ScheduleError, SignOutcome};
use crate::transport::decode_ta_result;

const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_WARM_TARGETS_PER_REQ: usize = 16;

#[derive(Clone)]
pub struct HttpServerConfig {
    pub enable_admin_http: bool,
    pub enable_metrics: bool,
    pub tls_server_config: Option<Arc<ServerConfig>>,
    #[cfg(feature = "experimental-suites")]
    pub enable_v25_dev_routes: bool,
}

impl Default for HttpServerConfig {
    fn default() -> Self {
        Self {
            enable_admin_http: false,
            enable_metrics: true,
            tls_server_config: None,
            #[cfg(feature = "experimental-suites")]
            enable_v25_dev_routes: false,
        }
    }
}

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) scheduler: Arc<GroupCommitScheduler>,
    enable_metrics: bool,
    #[cfg(feature = "experimental-suites")]
    enable_v25_dev_routes: bool,
}

/// Builds the Consensus HTTP router for `--bind`.
///
/// P2-3 Security Boundary: NEVER mounts `/api/v1/tz/*` admin routes on `--bind` (all `/api/v1/tz/*`
/// requests return `404 Not Found`). Experimental `/api/v1/v25/*` JSON routes are mounted ONLY
/// when `cfg.enable_v25_dev_routes` is explicitly set under `--features experimental-suites`.
pub fn build_router(scheduler: Arc<GroupCommitScheduler>, cfg: &HttpServerConfig) -> Router {
    let state = AppState {
        scheduler,
        enable_metrics: cfg.enable_metrics,
        #[cfg(feature = "experimental-suites")]
        enable_v25_dev_routes: cfg.enable_v25_dev_routes,
    };
    let mut router = Router::new()
        .route("/upcheck", get(handle_upcheck))
        .route("/api/v1/eth2/publicKeys", get(handle_bls_pubkeys))
        .route("/api/v1/eth2/sign/{pubkey}", post(handle_bls_sign))
        .route("/metrics", get(handle_metrics));

    if tz_signer_core::production_pq_enabled() {
        router = router
            .route("/api/v1/pq/publicKeys", get(handle_pq_pubkeys))
            .route("/api/v1/pq/sign/{pubkey}", post(handle_pq_sign))
            .route("/api/v1/pq/vrf/{pubkey}", post(handle_pq_vrf))
            .route("/api/v1/pq/pop", post(handle_pq_pop));
    }

    #[cfg(feature = "experimental-suites")]
    if cfg.enable_v25_dev_routes {
        router = crate::v25_routes::mount_v25_consensus_routes(router);
    }

    router.layer(DefaultBodyLimit::max(MAX_BODY_BYTES)).with_state(state)
}

/// Builds the dedicated Admin mTLS router for `--admin-bind` hosting all `/api/v1/tz/*` routes.
pub fn build_admin_router(scheduler: Arc<GroupCommitScheduler>, cfg: &HttpServerConfig) -> Router {
    let state = AppState {
        scheduler,
        enable_metrics: cfg.enable_metrics,
        #[cfg(feature = "experimental-suites")]
        enable_v25_dev_routes: cfg.enable_v25_dev_routes,
    };
    let mut router = Router::new()
        .route("/api/v1/tz/status", get(|State(st): State<AppState>| async move { proxy_cmd(&st, CMD_GET_STATUS, Bytes::new()).await }))
        .route("/api/v1/tz/pubkeys", get(|State(st): State<AppState>| async move { proxy_cmd(&st, CMD_GET_PUBKEYS, Bytes::new()).await }))
        .route("/api/v1/tz/init", post(|State(st): State<AppState>, b: Bytes| async move { proxy_cmd(&st, CMD_INIT, b).await }))
        .route("/api/v1/tz/admin", post(|State(st): State<AppState>, b: Bytes| async move { proxy_cmd(&st, CMD_ADMIN, b).await }));

    if tz_signer_core::production_pq_enabled() {
        router = router
            .route("/api/v1/tz/export-leaves", post(|State(st): State<AppState>, b: Bytes| async move { proxy_cmd(&st, CMD_EXPORT_PUBLIC_LEAVES, b).await }))
            .route("/api/v1/tz/finalize-tree", post(|State(st): State<AppState>, b: Bytes| async move { proxy_cmd(&st, CMD_FINALIZE_TREE, b).await }))
            .route("/api/v1/tz/derive-r0", post(|State(st): State<AppState>, b: Bytes| async move { proxy_cmd(&st, CMD_DERIVE_R0, b).await }))
            .route("/api/v1/tz/warm/{slot_id}", post(handle_tz_warm))
            .route("/api/v1/tz/witness/{slot_id}/{leaf_index}", get(handle_tz_witness));
    }

    #[cfg(feature = "experimental-suites")]
    if tz_signer_core::production_pq_enabled() || cfg.enable_v25_dev_routes {
        router = crate::v25_routes::mount_v25_admin_routes(router);
    }

    router.layer(DefaultBodyLimit::max(MAX_BODY_BYTES)).with_state(state)
}

async fn handle_upcheck(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if st.scheduler.is_closed() {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "scheduler unavailable".into());
    }
    let accept = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok());
    if prefers_explicit_json(accept) {
        (StatusCode::OK, Json(serde_json::json!({ "status": "OK" }))).into_response()
    } else {
        (StatusCode::OK, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], "OK").into_response()
    }
}

#[derive(Deserialize)]
struct PubkeysQuery {
    #[serde(default)]
    scheme: Option<String>,
}

async fn handle_bls_pubkeys(
    State(st): State<AppState>,
    Query(query): Query<PubkeysQuery>,
) -> Response {
    match query.scheme.as_deref() {
        None | Some("bls") => match st.scheduler.get_pubkeys().await {
            Ok(list) => {
                let pks: Vec<String> = list.into_iter().filter(|v| !v.tombstoned)
                    .filter_map(|v| v.bls_pk.map(|pk| encode_hex_0x(&pk))).collect();
                (StatusCode::OK, Json(pks)).into_response()
            }
            Err(e) => schedule_err_response(e),
        },
        Some("leanxmss") => {
            #[cfg(feature = "experimental-suites")]
            if st.enable_v25_dev_routes {
                return crate::v25_remote_api::handle_eth2_pubkeys_leanxmss(&st).await;
            }
            json_err(StatusCode::NOT_FOUND, "leanxmss routes disabled".into())
        }
        Some(other) => json_err(StatusCode::BAD_REQUEST, format!("unsupported scheme: {other}")),
    }
}

async fn handle_bls_sign(
    State(st): State<AppState>,
    Path(pubkey_str): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    #[cfg(feature = "experimental-suites")]
    if st.enable_v25_dev_routes {
        let stripped = pubkey_str.strip_prefix("0x").or_else(|| pubkey_str.strip_prefix("0X")).unwrap_or(&pubkey_str);
        if stripped.len() == 80 {
            let pk = match crate::v25_dto::parse_v25_pubkey(&pubkey_str) {
                Ok(pk) => pk,
                Err(e) => return json_err(StatusCode::BAD_REQUEST, e.0),
            };
            return crate::v25_remote_api::handle_eth2_sign_v25(&st, pk, headers, body).await;
        }
    }
    let pubkey = match parse_bls_pubkey(&pubkey_str) {
        Ok(pk) => pk,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.0),
    };
    let parsed = match parse_bls_sign_request(&body) {
        Ok(p) => p,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.0),
    };
    let accept = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok());
    match st.scheduler.sign_bls(pubkey, parsed.payload, parsed.expected_signing_root).await {
        Ok(SignOutcome::Bls { signature, .. }) => {
            let sig_hex = encode_hex_0x(&signature);
            if prefers_text_plain(accept) {
                (StatusCode::OK, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], sig_hex).into_response()
            } else {
                (StatusCode::OK, Json(BlsSignResponseDto { signature: sig_hex })).into_response()
            }
        }
        Ok(_) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "unexpected sign outcome".into()),
        Err(e) => schedule_err_response(e),
    }
}

async fn handle_pq_pubkeys(State(st): State<AppState>) -> Response {
    match st.scheduler.get_pubkeys().await {
        Ok(list) => {
            let entries: Vec<PqPublicKeyEntryDto> = list.into_iter()
                .filter(|v| !v.tombstoned && v.xmss_pk.is_some())
                .map(|v| PqPublicKeyEntryDto {
                    slot_id: v.slot_id.0,
                    scheme_id: v.scheme_id,
                    bls_pubkey: v.bls_pk.map(|b| encode_hex_0x(&b)),
                    xmss_pubkey: v.xmss_pk.map(|x| encode_hex_0x(&x)),
                    xmss_root_finalized: v.xmss_root_finalized,
                    vrf_chunks: v.vrf_roots.into_iter().flatten()
                        .map(|(chunk_idx, root)| VrfChunkSummaryDto { chunk_idx, vrf_root: encode_hex_0x(&root) }).collect(),
                    dpa_locked: v.dpa_locked,
                }).collect();
            (StatusCode::OK, Json(entries)).into_response()
        }
        Err(e) => schedule_err_response(e),
    }
}

async fn handle_pq_sign(
    State(st): State<AppState>,
    Path(pubkey_str): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let xmss_pk = match parse_xmss_pubkey(&pubkey_str) {
        Ok(pk) => pk,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.0),
    };
    let parsed = match parse_pq_sign_request(&body) {
        Ok(p) => p,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.0),
    };
    let accept = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok());
    match st.scheduler.sign_xmss(xmss_pk, parsed.duty, parsed.expected_signing_root).await {
        Ok(SignOutcome::Xmss { leaf_index, signature, signing_root }) => {
            let sig_hex = encode_hex_0x(&signature);
            if prefers_text_plain(accept) {
                (StatusCode::OK, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], sig_hex).into_response()
            } else {
                (StatusCode::OK, Json(PqSignResponseDto {
                    signature: sig_hex, leaf_index, signing_root: encode_hex_0x(&signing_root),
                })).into_response()
            }
        }
        Ok(_) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "unexpected sign outcome".into()),
        Err(e) => schedule_err_response(e),
    }
}

async fn handle_pq_vrf(
    State(st): State<AppState>,
    Path(pubkey_str): Path<String>,
    Json(req): Json<PqVrfRequestDto>,
) -> Response {
    let xmss_pk = match parse_xmss_pubkey(&pubkey_str) {
        Ok(pk) => pk,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.0),
    };
    let (fork_info, slot) = req.into_parts();
    match st.scheduler.reveal_vrf(xmss_pk, fork_info, slot).await {
        Ok(SignOutcome::Vrf { slot, secret, output }) => (
            StatusCode::OK,
            Json(PqVrfResponseDto { slot: slot.to_string(), secret: encode_hex_0x(&secret), output: encode_hex_0x(&output) }),
        ).into_response(),
        Ok(_) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "unexpected VRF outcome".into()),
        Err(e) => schedule_err_response(e),
    }
}

async fn handle_pq_pop(State(st): State<AppState>, Json(req): Json<PqPopRequestDto>) -> Response {
    let frame = match parse_hex_vec(&req.admin_envelope_hex, "admin_envelope_hex") {
        Ok(f) => f,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.0),
    };
    let Ok(env) = decode_frame::<AdminCommandEnvelope>(&frame) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid AdminCommandEnvelope frame".into());
    };
    match postcard::take_from_bytes::<AdminAction>(&env.raw_action) {
        Ok((AdminAction::SignEip8483Pop { .. }, rest)) if rest.is_empty() => {}
        _ => {
            return json_err(
                StatusCode::BAD_REQUEST,
                "only SignEip8483Pop envelopes are permitted on /api/v1/pq/pop".into(),
            );
        }
    }
    let raw = match st.scheduler.invoke_raw(CMD_ADMIN, frame).await {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0),
    };
    match decode_ta_result::<AdminResponse>(&raw) {
        Ok(Ok(AdminResponse::Eip8483PopSigned { slot_id, pop_digest, bls_signature, xmss_leaf_index, xmss_signature })) => {
            let calldata = encode_eip8483_calldata(&pop_digest, bls_signature.as_deref(), xmss_leaf_index, &xmss_signature);
            (StatusCode::OK, Json(PqPopResponseDto {
                slot_id: slot_id.0,
                pop_digest: encode_hex_0x(&pop_digest),
                bls_signature: bls_signature.as_deref().map(encode_hex_0x),
                xmss_leaf_index,
                xmss_signature: encode_hex_0x(&xmss_signature),
                calldata: encode_hex_0x(&calldata),
            })).into_response()
        }
        Ok(Ok(_)) => json_err(StatusCode::BAD_REQUEST, "envelope did not execute SignEip8483Pop".into()),
        Ok(Err(e)) => ta_err_response(e),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0),
    }
}

async fn handle_metrics(State(st): State<AppState>) -> Response {
    if !st.enable_metrics {
        return StatusCode::NOT_FOUND.into_response();
    }
    let (m, w) = (st.scheduler.metrics(), st.scheduler.witness_cache());
    let body = format!(
        "tz_signer_bls_signed_total {}\n\
         tz_signer_xmss_signed_total {}\n\
         tz_signer_vrf_revealed_total {}\n\
         tz_signer_batches_committed_total {}\n\
         tz_signer_batch_items_total {}\n\
         tz_signer_grind_micros_total {}\n\
         tz_signer_witness_mem_hits_total {}\n\
         tz_signer_witness_cold_loads_total {}\n\
         tz_signer_ta_errors_total {}\n",
        m.bls_signed.load(Ordering::Relaxed),
        m.xmss_signed.load(Ordering::Relaxed),
        m.vrf_revealed.load(Ordering::Relaxed),
        m.batches_committed.load(Ordering::Relaxed),
        m.batch_items_total.load(Ordering::Relaxed),
        m.grind_micros_total.load(Ordering::Relaxed),
        w.mem_hits.load(Ordering::Relaxed),
        w.disk_cold_loads.load(Ordering::Relaxed),
        m.ta_errors.load(Ordering::Relaxed),
    );
    (StatusCode::OK, [(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")], body).into_response()
}

pub(crate) async fn proxy_cmd(st: &AppState, cmd_id: u32, body: Bytes) -> Response {
    let frame = Zeroizing::new(body.to_vec());
    match st.scheduler.invoke_raw_zeroized(cmd_id, frame).await {
        Ok(raw) => (StatusCode::OK, [(header::CONTENT_TYPE, "application/octet-stream")], raw).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0),
    }
}

#[derive(Deserialize)]
struct WarmReq {
    #[serde(default)] bottom_trees: Vec<u16>,
    #[serde(default)] vrf_chunks: Vec<u64>,
}

struct CancelOnDrop(Arc<AtomicBool>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

async fn handle_tz_warm(State(st): State<AppState>, Path(slot_id): Path<u16>, Json(req): Json<WarmReq>) -> Response {
    if req.bottom_trees.len() > MAX_WARM_TARGETS_PER_REQ || req.vrf_chunks.len() > MAX_WARM_TARGETS_PER_REQ {
        return json_err(
            StatusCode::BAD_REQUEST,
            format!("warm request exceeds max {MAX_WARM_TARGETS_PER_REQ} trees/chunks per call"),
        );
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let _guard = CancelOnDrop(Arc::clone(&cancel));
    match st.scheduler.warm_validator_trees_cancellable(ValidatorSlotId(slot_id), &req.bottom_trees, &req.vrf_chunks, Some(cancel)).await {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response(),
        Err(e) => schedule_err_response(e),
    }
}

async fn handle_tz_witness(State(st): State<AppState>, Path((slot_id, leaf_index)): Path<(u16, u32)>) -> Response {
    match st.scheduler.get_verified_xmss_witness(ValidatorSlotId(slot_id), leaf_index).await {
        Ok(w) => match encode_frame(&w) {
            Ok(bytes) => (StatusCode::OK, [(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response(),
            Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        },
        Err(e) => json_err(StatusCode::NOT_FOUND, e.to_string()),
    }
}

pub(crate) fn json_err(status: StatusCode, msg: String) -> Response {
    (status, Json(ErrorBodyDto { error: msg })).into_response()
}
pub(crate) fn ta_err_response(err: TaError) -> Response {
    json_err(StatusCode::from_u16(ta_error_http_status(err)).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), format!("{err:?}"))
}
fn schedule_err_response(err: ScheduleError) -> Response {
    match err {
        ScheduleError::Ta(e) => ta_err_response(e),
        ScheduleError::SigningRootMismatch => json_err(StatusCode::BAD_REQUEST, "signingRoot mismatch".into()),
        ScheduleError::Witness(e) => json_err(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
        ScheduleError::Tee(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        ScheduleError::ChannelClosed => json_err(StatusCode::SERVICE_UNAVAILABLE, "scheduler unavailable".into()),
    }
}
