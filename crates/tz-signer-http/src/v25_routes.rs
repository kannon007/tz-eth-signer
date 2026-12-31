//! Experimental V25 HTTP JSON routes (mounted on `--bind` ONLY when `--enable-v25-dev-routes` is
//! explicitly enabled) and V25 raw binary admin proxy routes (mounted ONLY on `--admin-bind`).

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use tz_signer_wire::pq_v25::GetPubkeysResponseV25;
use tz_signer_wire::pq_v25_ext::StatusResponseV25;
use tz_signer_wire::{
    CMD_ADMIN_V25, CMD_EIP8559_EXPORT_V25, CMD_EIP8559_IMPORT_V25, CMD_EXPORT_LEVEL10_ROOTS_V25,
    CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, CMD_FINALIZE_BATCH_V25, CMD_FINALIZE_TREE_V25,
    CMD_GENERATE_VALIDATOR_V25, CMD_GET_FROZEN_BUNDLE_V25, CMD_GET_PUBKEYS_V25, CMD_INIT_V25,
    CMD_SIGN_BATCH_V25, CMD_SIGN_V25, CMD_STATUS_V25,
};

use crate::server::{json_err, proxy_cmd, ta_err_response, AppState};
use crate::transport::decode_ta_result;
use crate::v25_dto::{parse_v25_pubkey, V25StatusResponseDto, V25ValidatorPubkeyDto};
use crate::v25_remote_api::{handle_eth2_sign_v25, handle_v25_vrf_endpoint};

/// Mounts V25 JSON consensus routes on `--bind` ONLY when `--enable-v25-dev-routes` is enabled.
pub(crate) fn mount_v25_consensus_routes(router: Router<AppState>) -> Router<AppState> {
    router
        .route("/api/v1/v25/status", get(handle_v25_status))
        .route("/api/v1/v25/pubkeys", get(handle_v25_pubkeys))
        .route("/api/v1/v25/sign/{pubkey}", post(handle_v25_sign))
        .route("/api/v1/v25/vrf/{pubkey}", post(handle_v25_vrf_endpoint))
}

/// Mounts all V25 raw binary admin proxy routes on the dedicated `--admin-bind` mTLS router.
/// NEVER mounted on `--bind`!
pub(crate) fn mount_v25_admin_routes(router: Router<AppState>) -> Router<AppState> {
    router
        .route(
            "/api/v1/tz/v25/init",
            post(|State(st): State<AppState>, b: Bytes| async move {
                proxy_cmd(&st, CMD_INIT_V25, b).await
            }),
        )
        .route(
            "/api/v1/tz/v25/admin",
            post(|State(st): State<AppState>, b: Bytes| async move {
                proxy_cmd(&st, CMD_ADMIN_V25, b).await
            }),
        )
        .route(
            "/api/v1/tz/v25/status",
            get(|State(st): State<AppState>| async move {
                proxy_cmd(&st, CMD_STATUS_V25, Bytes::new()).await
            }),
        )
        .route(
            "/api/v1/tz/v25/pubkeys",
            get(|State(st): State<AppState>| async move {
                proxy_cmd(&st, CMD_GET_PUBKEYS_V25, Bytes::new()).await
            }),
        )
        .route(
            "/api/v1/tz/v25/generate",
            post(|State(st): State<AppState>, b: Bytes| async move {
                proxy_cmd(&st, CMD_GENERATE_VALIDATOR_V25, b).await
            }),
        )
        .route(
            "/api/v1/tz/v25/finalize-tree",
            post(|State(st): State<AppState>, b: Bytes| async move {
                proxy_cmd(&st, CMD_FINALIZE_TREE_V25, b).await
            }),
        )
        .route(
            "/api/v1/tz/v25/finalize-batch",
            post(|State(st): State<AppState>, b: Bytes| async move {
                proxy_cmd(&st, CMD_FINALIZE_BATCH_V25, b).await
            }),
        )
        .route(
            "/api/v1/tz/v25/sign-batch",
            post(|State(st): State<AppState>, b: Bytes| async move {
                proxy_cmd(&st, CMD_SIGN_BATCH_V25, b).await
            }),
        )
        .route(
            "/api/v1/tz/v25/sign",
            post(|State(st): State<AppState>, b: Bytes| async move {
                proxy_cmd(&st, CMD_SIGN_V25, b).await
            }),
        )
        .route(
            "/api/v1/tz/v25/eip8559/export",
            post(|State(st): State<AppState>, b: Bytes| async move {
                proxy_cmd(&st, CMD_EIP8559_EXPORT_V25, b).await
            }),
        )
        .route(
            "/api/v1/tz/v25/eip8559/import",
            post(|State(st): State<AppState>, b: Bytes| async move {
                proxy_cmd(&st, CMD_EIP8559_IMPORT_V25, b).await
            }),
        )
        .route(
            "/api/v1/tz/v25/export-level10-roots",
            post(|State(st): State<AppState>, b: Bytes| async move {
                proxy_cmd(&st, CMD_EXPORT_LEVEL10_ROOTS_V25, b).await
            }),
        )
        .route(
            "/api/v1/tz/v25/export-vrf-level10-roots",
            post(|State(st): State<AppState>, b: Bytes| async move {
                proxy_cmd(&st, CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, b).await
            }),
        )
        .route(
            "/api/v1/tz/v25/eip8559/frozen-bundle",
            get(|State(st): State<AppState>| async move {
                proxy_cmd(&st, CMD_GET_FROZEN_BUNDLE_V25, Bytes::new()).await
            }),
        )
}

async fn handle_v25_status(State(st): State<AppState>) -> Response {
    let raw = match st.scheduler.invoke_raw(CMD_STATUS_V25, Vec::new()).await {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0),
    };
    match decode_ta_result::<StatusResponseV25>(&raw) {
        Ok(Ok(s)) => (StatusCode::OK, Json(V25StatusResponseDto::from(s))).into_response(),
        Ok(Err(e)) => ta_err_response(e),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0),
    }
}

async fn handle_v25_pubkeys(State(st): State<AppState>) -> Response {
    let raw = match st.scheduler.invoke_raw(CMD_GET_PUBKEYS_V25, Vec::new()).await {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0),
    };
    match decode_ta_result::<GetPubkeysResponseV25>(&raw) {
        Ok(Ok(resp)) => {
            let entries: Vec<V25ValidatorPubkeyDto> =
                resp.validators.into_iter().map(Into::into).collect();
            (StatusCode::OK, Json(entries)).into_response()
        }
        Ok(Err(e)) => ta_err_response(e),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0),
    }
}

async fn handle_v25_sign(
    State(st): State<AppState>,
    Path(pubkey_str): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let pk = match parse_v25_pubkey(&pubkey_str) {
        Ok(pk) => pk,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.0),
    };
    handle_eth2_sign_v25(&st, pk, headers, body).await
}
