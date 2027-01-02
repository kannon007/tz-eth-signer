//! Axum + `tokio-rustls` mTLS server supporting HTTP/1.1 & HTTP/2, Web3Signer v1.4.0 BLS
//! endpoints, feature-gated V5 Clean-Slate PQ routes, `/metrics`, and dual-tier admin mTLS proxy.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rustls::ServerConfig;
use serde::Deserialize;
use tz_signer_wire::{TaError, CMD_ADMIN, CMD_GET_PUBKEYS, CMD_GET_STATUS, CMD_INIT};
use zeroize::Zeroizing;

use crate::api_types::{
    encode_hex_0x, parse_bls_pubkey, parse_bls_sign_request, prefers_explicit_json,
    prefers_text_plain, ta_error_http_status, BlsSignResponseDto, ErrorBodyDto,
};
pub use crate::listener::{serve_listener, serve_listener_with_limits, ServerLimits};
use crate::scheduler::{GroupCommitScheduler, ScheduleError, SignOutcome};

const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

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
    #[cfg_attr(not(feature = "experimental-suites"), allow(unused_mut))]
    let mut router = Router::new()
        .route("/upcheck", get(handle_upcheck))
        .route("/api/v1/eth2/publicKeys", get(handle_bls_pubkeys))
        .route("/api/v1/eth2/sign/{pubkey}", post(handle_bls_sign))
        .route("/metrics", get(handle_metrics));

    #[cfg(feature = "experimental-suites")]
    if cfg.enable_v25_dev_routes {
        router = crate::v25_routes::mount_v25_consensus_routes(router);
    }

    router
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

/// Builds the dedicated Admin mTLS router for `--admin-bind` hosting all `/api/v1/tz/*` routes.
pub fn build_admin_router(scheduler: Arc<GroupCommitScheduler>, cfg: &HttpServerConfig) -> Router {
    let state = AppState {
        scheduler,
        enable_metrics: cfg.enable_metrics,
        #[cfg(feature = "experimental-suites")]
        enable_v25_dev_routes: cfg.enable_v25_dev_routes,
    };
    #[cfg_attr(not(feature = "experimental-suites"), allow(unused_mut))]
    let mut router = Router::new()
        .route(
            "/api/v1/tz/status",
            get(|State(st): State<AppState>| async move {
                proxy_cmd(&st, CMD_GET_STATUS, Bytes::new()).await
            }),
        )
        .route(
            "/api/v1/tz/pubkeys",
            get(|State(st): State<AppState>| async move {
                proxy_cmd(&st, CMD_GET_PUBKEYS, Bytes::new()).await
            }),
        )
        .route(
            "/api/v1/tz/init",
            post(|State(st): State<AppState>, b: Bytes| async move {
                proxy_cmd(&st, CMD_INIT, b).await
            }),
        )
        .route(
            "/api/v1/tz/admin",
            post(|State(st): State<AppState>, b: Bytes| async move {
                proxy_cmd(&st, CMD_ADMIN, b).await
            }),
        );

    #[cfg(feature = "experimental-suites")]
    if tz_signer_core::production_pq_enabled() || cfg.enable_v25_dev_routes {
        router = crate::v25_routes::mount_v25_admin_routes(router);
    }

    router
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

async fn handle_upcheck(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if st.scheduler.is_closed() {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "scheduler unavailable".into());
    }
    let accept = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok());
    if prefers_explicit_json(accept) {
        (StatusCode::OK, Json(serde_json::json!({ "status": "OK" }))).into_response()
    } else {
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            "OK",
        )
            .into_response()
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
                let pks: Vec<String> = list
                    .into_iter()
                    .filter(|v| !v.tombstoned)
                    .filter_map(|v| v.bls_pk.map(|pk| encode_hex_0x(&pk)))
                    .collect();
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
        let stripped = pubkey_str
            .strip_prefix("0x")
            .or_else(|| pubkey_str.strip_prefix("0X"))
            .unwrap_or(&pubkey_str);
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
    match st
        .scheduler
        .sign_bls(pubkey, parsed.payload, parsed.expected_signing_root)
        .await
    {
        Ok(SignOutcome::Bls { signature, .. }) => {
            let sig_hex = encode_hex_0x(&signature);
            if prefers_text_plain(accept) {
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                    sig_hex,
                )
                    .into_response()
            } else {
                (StatusCode::OK, Json(BlsSignResponseDto { signature: sig_hex })).into_response()
            }
        }
        Err(e) => schedule_err_response(e),
    }
}

async fn handle_metrics(State(st): State<AppState>) -> Response {
    if !st.enable_metrics {
        return StatusCode::NOT_FOUND.into_response();
    }
    let (m, w) = (st.scheduler.metrics(), st.scheduler.witness_cache());
    #[cfg_attr(not(feature = "experimental-suites"), allow(unused_mut))]
    let mut body = format!(
        "tz_signer_bls_signed_total {}\n\
         tz_signer_batches_committed_total {}\n\
         tz_signer_batch_items_total {}\n\
         tz_signer_witness_mem_hits_total {}\n\
         tz_signer_witness_cold_loads_total {}\n\
         tz_signer_ta_errors_total {}\n",
        m.bls_signed.load(Ordering::Relaxed),
        m.batches_committed.load(Ordering::Relaxed),
        m.batch_items_total.load(Ordering::Relaxed),
        w.mem_hits(),
        w.disk_cold_loads(),
        m.ta_errors.load(Ordering::Relaxed),
    );
    #[cfg(feature = "experimental-suites")]
    {
        use std::fmt::Write as _;
        let (xmss, vrf) = (w.v25(), w.v25_vrf());
        let _ = write!(
            body,
            "tz_signer_v25_xmss_witness_mem_hits_total {}\n\
             tz_signer_v25_xmss_witness_cold_loads_total {}\n\
             tz_signer_v25_xmss_witness_evictions_total {}\n\
             tz_signer_v25_vrf_witness_mem_hits_total {}\n\
             tz_signer_v25_vrf_witness_cold_loads_total {}\n\
             tz_signer_v25_vrf_witness_evictions_total {}\n",
            xmss.mem_hits.load(Ordering::Relaxed),
            xmss.disk_cold_loads.load(Ordering::Relaxed),
            xmss.evictions.load(Ordering::Relaxed),
            vrf.mem_hits.load(Ordering::Relaxed),
            vrf.disk_cold_loads.load(Ordering::Relaxed),
            vrf.evictions.load(Ordering::Relaxed),
        );
    }
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
        .into_response()
}

pub(crate) async fn proxy_cmd(st: &AppState, cmd_id: u32, body: Bytes) -> Response {
    let frame = Zeroizing::new(body.to_vec());
    match st.scheduler.invoke_raw_zeroized(cmd_id, frame).await {
        Ok(raw) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            raw,
        )
            .into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0),
    }
}

pub(crate) fn json_err(status: StatusCode, msg: String) -> Response {
    (status, Json(ErrorBodyDto { error: msg })).into_response()
}

pub(crate) fn ta_err_response(err: TaError) -> Response {
    json_err(
        StatusCode::from_u16(ta_error_http_status(err)).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        format!("{err:?}"),
    )
}

fn schedule_err_response(err: ScheduleError) -> Response {
    match err {
        ScheduleError::Ta(e) => ta_err_response(e),
        ScheduleError::SigningRootMismatch => {
            json_err(StatusCode::BAD_REQUEST, "signingRoot mismatch".into())
        }
        ScheduleError::Witness(e) => json_err(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
        ScheduleError::Tee(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        ScheduleError::ChannelClosed => {
            json_err(StatusCode::SERVICE_UNAVAILABLE, "scheduler unavailable".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    use crate::pq_witness::WitnessCache;
    use crate::transport::{TeeError, TeeTransport};

    struct NoopTransport;
    impl TeeTransport for NoopTransport {
        fn invoke(&self, _cmd: u32, _req: &[u8]) -> Result<Vec<u8>, TeeError> {
            Err(TeeError("noop".into()))
        }
    }

    #[tokio::test]
    async fn metrics_endpoint_exposes_real_witness_counters() {
        let tmp = tempfile::tempdir().unwrap();
        let wc = Arc::new(WitnessCache::new(tmp.path()).unwrap());
        #[cfg(feature = "experimental-suites")]
        {
            wc.v25().mem_hits.store(3, Ordering::Relaxed);
            wc.v25().disk_cold_loads.store(2, Ordering::Relaxed);
            wc.v25().evictions.store(1, Ordering::Relaxed);
            wc.v25_vrf().mem_hits.store(4, Ordering::Relaxed);
            wc.v25_vrf().disk_cold_loads.store(5, Ordering::Relaxed);
            wc.v25_vrf().evictions.store(6, Ordering::Relaxed);
        }
        let sched = GroupCommitScheduler::spawn(Arc::new(NoopTransport), wc, Duration::ZERO);
        let router = build_router(sched, &HttpServerConfig::default());
        let resp = router
            .oneshot(Request::builder().uri("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let text = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        #[cfg(feature = "experimental-suites")]
        {
            assert!(text.contains("tz_signer_witness_mem_hits_total 7\n"));
            assert!(text.contains("tz_signer_witness_cold_loads_total 7\n"));
            assert!(text.contains("tz_signer_v25_xmss_witness_mem_hits_total 3\n"));
            assert!(text.contains("tz_signer_v25_xmss_witness_cold_loads_total 2\n"));
            assert!(text.contains("tz_signer_v25_xmss_witness_evictions_total 1\n"));
            assert!(text.contains("tz_signer_v25_vrf_witness_mem_hits_total 4\n"));
            assert!(text.contains("tz_signer_v25_vrf_witness_cold_loads_total 5\n"));
            assert!(text.contains("tz_signer_v25_vrf_witness_evictions_total 6\n"));
        }
        #[cfg(not(feature = "experimental-suites"))]
        {
            assert!(text.contains("tz_signer_witness_mem_hits_total 0\n"));
            assert!(text.contains("tz_signer_witness_cold_loads_total 0\n"));
            assert!(!text.contains("tz_signer_v25_"));
        }
    }
}
