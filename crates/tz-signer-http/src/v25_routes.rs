//! Experimental V25 HTTP JSON status route (mounted on `--bind` ONLY when `--enable-v25-dev-routes`
//! is explicitly enabled) and V25 raw binary admin proxy routes (mounted ONLY on `--admin-bind`).

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use tz_signer_wire::pq_v25_ext::StatusResponseV25;
use tz_signer_wire::{
    CMD_ADMIN_V25, CMD_EIP8559_EXPORT_V25, CMD_EIP8559_IMPORT_V25, CMD_EXPORT_LEVEL10_ROOTS_V25,
    CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, CMD_FINALIZE_BATCH_V25, CMD_FINALIZE_TREE_V25,
    CMD_GENERATE_VALIDATOR_V25, CMD_GET_FROZEN_BUNDLE_V25, CMD_GET_PUBKEYS_V25, CMD_INIT_V25,
    CMD_SIGN_BATCH_V25, CMD_SIGN_V25, CMD_STATUS_V25,
};

use crate::server::{json_err, proxy_cmd, ta_err_response, AppState};
use crate::transport::decode_ta_result;
use crate::v25_dto::V25StatusResponseDto;

const V25_ADMIN_GET_ROUTES: &[(&str, u32)] = &[
    ("/api/v1/tz/v25/status", CMD_STATUS_V25),
    ("/api/v1/tz/v25/pubkeys", CMD_GET_PUBKEYS_V25),
    ("/api/v1/tz/v25/eip8559/frozen-bundle", CMD_GET_FROZEN_BUNDLE_V25),
];

const V25_ADMIN_POST_ROUTES: &[(&str, u32)] = &[
    ("/api/v1/tz/v25/init", CMD_INIT_V25),
    ("/api/v1/tz/v25/admin", CMD_ADMIN_V25),
    ("/api/v1/tz/v25/generate", CMD_GENERATE_VALIDATOR_V25),
    ("/api/v1/tz/v25/finalize-tree", CMD_FINALIZE_TREE_V25),
    ("/api/v1/tz/v25/finalize-batch", CMD_FINALIZE_BATCH_V25),
    ("/api/v1/tz/v25/sign-batch", CMD_SIGN_BATCH_V25),
    ("/api/v1/tz/v25/sign", CMD_SIGN_V25),
    ("/api/v1/tz/v25/eip8559/export", CMD_EIP8559_EXPORT_V25),
    ("/api/v1/tz/v25/eip8559/import", CMD_EIP8559_IMPORT_V25),
    ("/api/v1/tz/v25/export-level10-roots", CMD_EXPORT_LEVEL10_ROOTS_V25),
    ("/api/v1/tz/v25/export-vrf-level10-roots", CMD_EXPORT_VRF_LEVEL10_ROOTS_V25),
];

/// Mounts the V25 JSON status route on `--bind` ONLY when `--enable-v25-dev-routes` is enabled.
pub(crate) fn mount_v25_consensus_routes(router: Router<AppState>) -> Router<AppState> {
    router.route("/api/v1/v25/status", get(handle_v25_status))
}

/// Mounts all 14 V25 raw binary admin proxy routes on the dedicated `--admin-bind` mTLS router.
/// NEVER mounted on `--bind`!
pub(crate) fn mount_v25_admin_routes(mut router: Router<AppState>) -> Router<AppState> {
    for &(path, cmd) in V25_ADMIN_GET_ROUTES {
        router = router.route(
            path,
            get(move |State(st): State<AppState>| async move {
                proxy_cmd(&st, cmd, Bytes::new()).await
            }),
        );
    }
    for &(path, cmd) in V25_ADMIN_POST_ROUTES {
        router = router.route(
            path,
            post(move |State(st): State<AppState>, b: Bytes| async move {
                proxy_cmd(&st, cmd, b).await
            }),
        );
    }
    router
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
