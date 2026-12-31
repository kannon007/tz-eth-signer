//! Experimental V25 HTTP JSON routes (mounted on `--bind` ONLY when `--enable-v25-dev-routes` is
//! explicitly enabled) and V25 raw binary admin proxy routes (mounted ONLY on `--admin-bind`).

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use subtle::ConstantTimeEq;
use tz_signer_wire::pq_v25::GetPubkeysResponseV25;
use tz_signer_wire::pq_v25_ext::{
    SignV25Request, SignV25Response, StatusResponseV25, ValidatorTargetV25,
};
use tz_signer_wire::{
    encode_frame, CMD_ADMIN_V25, CMD_EIP8559_EXPORT_V25, CMD_EIP8559_IMPORT_V25,
    CMD_EXPORT_LEVEL10_ROOTS_V25, CMD_FINALIZE_BATCH_V25, CMD_FINALIZE_TREE_V25,
    CMD_GENERATE_VALIDATOR_V25, CMD_GET_FROZEN_BUNDLE_V25, CMD_GET_PUBKEYS_V25, CMD_INIT_V25,
    CMD_SIGN_BATCH_V25, CMD_SIGN_V25, CMD_STATUS_V25,
};

use crate::server::{json_err, proxy_cmd, ta_err_response, AppState};
use crate::transport::decode_ta_result;
use crate::v25_dto::{
    parse_v25_pubkey, parse_v25_sign_request, V25SignResponseDto, V25StatusResponseDto,
    V25ValidatorPubkeyDto,
};
use crate::v25_witness::verify_v25_upper_path_fold;

/// Mounts V25 JSON consensus routes on `--bind` ONLY when `--enable-v25-dev-routes` is enabled.
pub(crate) fn mount_v25_consensus_routes(router: Router<AppState>) -> Router<AppState> {
    router
        .route("/api/v1/v25/status", get(handle_v25_status))
        .route("/api/v1/v25/pubkeys", get(handle_v25_pubkeys))
        .route("/api/v1/v25/sign/{pubkey}", post(handle_v25_sign))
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
    body: Bytes,
) -> Response {
    let pk = match parse_v25_pubkey(&pubkey_str) {
        Ok(pk) => pk,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.0),
    };
    let parsed = match parse_v25_sign_request(&body) {
        Ok(p) => p,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.0),
    };
    let pk_arr = match pk.try_to_array() {
        Ok(a) => a,
        Err(_) => return json_err(StatusCode::BAD_REQUEST, "invalid v25 pubkey".into()),
    };

    let v25_cache = st.scheduler.witness_cache().v25();
    let upper_path: Option<Vec<[u8; 20]>> = if let Some(explicit_path) = parsed.upper_path {
        let Some(leaf) = parsed.leaf_index else {
            return json_err(
                StatusCode::BAD_REQUEST,
                "leaf_index is required when upper_path is supplied".into(),
            );
        };
        let Some(level10_root) = parsed.level10_root else {
            return json_err(
                StatusCode::BAD_REQUEST,
                "level10_root is required when upper_path is supplied".into(),
            );
        };
        if let Err(e) = verify_v25_upper_path_fold(&pk, leaf, level10_root, &explicit_path) {
            return json_err(StatusCode::BAD_REQUEST, e.to_string());
        }
        Some(explicit_path.to_vec())
    } else if parsed.level10_root.is_some() {
        return json_err(
            StatusCode::BAD_REQUEST,
            "level10_root cannot be supplied without upper_path".into(),
        );
    } else if let Some(leaf) = parsed.leaf_index {
        if parsed.require_witness || v25_cache.has_entry_or_known_b32(&pk_arr, leaf) {
            match v25_cache.load_verified_upper_path(&pk, leaf) {
                Ok(nodes) => Some(nodes),
                Err(e) => return json_err(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
            }
        } else {
            None
        }
    } else if parsed.require_witness {
        return json_err(
            StatusCode::BAD_REQUEST,
            "leaf_index is required when require_witness is true".into(),
        );
    } else {
        None
    };

    if let Some(req_slot_id) = parsed.slot_id {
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

    let req = SignV25Request {
        target: ValidatorTargetV25::Pubkey(pk),
        leaf_index: parsed.leaf_index,
        duty: parsed.duty,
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
    match decode_ta_result::<SignV25Response>(&raw) {
        Ok(Ok(resp)) => (StatusCode::OK, Json(V25SignResponseDto::from(resp))).into_response(),
        Ok(Err(e)) => ta_err_response(e),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.0),
    }
}
