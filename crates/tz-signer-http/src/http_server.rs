use std::collections::HashMap;
use std::io::{BufRead, BufReader, ErrorKind as IoErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::json;
use sha2::{Digest, Sha256};
use tz_signer_wire::{
    AdminPolicy, NetworkPreset, SignErrorCode, SignItemResult, TaErrorCode, WireEncode,
};

use crate::json_api::{
    encode_hex_prefixed, parse_pubkey_identifier, parse_sign_request_json, prefers_explicit_json,
    prefers_text_plain,
};
use crate::scheduler::{GroupCommitScheduler, ScheduleError};
use crate::transport::TeeTransport;

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_CHUNK_LINE_BYTES: usize = 1024;
pub const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
/// CR2-02: Maximum chunk allocated upfront when reading an HTTP request body (prevents
/// `Content-Length: 4 MiB` + 0-byte stall OOM amplification across 256 concurrent sockets).
pub const BODY_READ_CHUNK_BYTES: usize = 64 * 1024;
/// CR2-04: Idle keep-alive poll slice so `SIGTERM`/`SIGINT` drains idle sockets promptly.
pub const IDLE_SHUTDOWN_POLL_SLICE: Duration = Duration::from_millis(250);
pub const MAX_CONCURRENT_CONNS: usize = 256;
/// A360-01: Bounded 512 KiB stack per HTTP worker thread (128 MiB max at 256 conns vs 2 GiB
/// glibc 8 MiB default), preventing OOM on 512 MiB–1 GiB Arm Cortex-A TrustZone boards & QEMU.
pub const CONN_THREAD_STACK_SIZE: usize = 512 * 1024;
/// A360-04: Maximum grace window to drain in-flight HTTP/RPMB signing calls on shutdown.
pub const GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
pub const HEADER_READ_DEADLINE: Duration = Duration::from_secs(10);
pub const BODY_READ_DEADLINE: Duration = Duration::from_secs(30);
/// Idle wait budget between HTTP/1.1 keep-alive requests (RT2-02).
/// Must exceed the 12-second Ethereum slot interval so CL validator pools can reuse
/// persistent connections across slots; idle expiry closes silently without `408`.
pub const KEEP_ALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
pub const ACCEPT_REJECT_WRITE_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Clone)]
pub struct HttpServerConfig {
    /// Whether `/api/v1/tz/init`, `/api/v1/tz/admin`, `/api/v1/tz/status`, and `/api/v1/tz/stats`
    /// are exposed over HTTP. Defaults to `false` (fail-closed; returns `404`).
    pub enable_admin_http: bool,
    /// Whether read-only observability endpoints (`GET /metrics` in Prometheus text format and
    /// `GET /api/v1/tz/stats` in JSON) are exposed without enabling write admin routes (`UX-03`).
    /// Defaults to `false`.
    pub enable_metrics: bool,
    /// Cumulative deadline to receive the full request line + HTTP headers once >= 1 byte
    /// of a request has arrived (Slowloris defense). Also bounds TLS handshake duration.
    pub header_read_deadline: Duration,
    /// Cumulative deadline to receive the full HTTP request body (Slowloris defense).
    pub body_read_deadline: Duration,
    /// Maximum idle time waiting for the first byte of a request on an open keep-alive socket.
    pub idle_keep_alive_timeout: Duration,
    /// Optional native `rustls` TLS / mutual TLS server configuration.
    /// When `Some`, all accepted TCP connections MUST complete TLS (and client cert verification
    /// when configured with `--tls-client-ca`) strictly BEFORE any HTTP bytes are parsed.
    pub tls_server_config: Option<Arc<ServerConfig>>,
}

impl std::fmt::Debug for HttpServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpServerConfig")
            .field("enable_admin_http", &self.enable_admin_http)
            .field("enable_metrics", &self.enable_metrics)
            .field("header_read_deadline", &self.header_read_deadline)
            .field("body_read_deadline", &self.body_read_deadline)
            .field("idle_keep_alive_timeout", &self.idle_keep_alive_timeout)
            .field("tls_enabled", &self.tls_server_config.is_some())
            .finish()
    }
}

impl Default for HttpServerConfig {
    fn default() -> Self {
        Self {
            enable_admin_http: false,
            enable_metrics: false,
            header_read_deadline: HEADER_READ_DEADLINE,
            body_read_deadline: BODY_READ_DEADLINE,
            idle_keep_alive_timeout: KEEP_ALIVE_IDLE_TIMEOUT,
            tls_server_config: None,
        }
    }
}

pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub version: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

pub struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub allow: Option<&'static str>,
    pub suppress_body: bool,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn json(status: u16, value: serde_json::Value) -> Self {
        Self {
            status,
            reason: status_reason(status),
            content_type: "application/json",
            allow: None,
            suppress_body: false,
            body: value.to_string().into_bytes(),
        }
    }

    pub fn text(status: u16, text: String) -> Self {
        Self {
            status,
            reason: status_reason(status),
            content_type: "text/plain",
            allow: None,
            suppress_body: false,
            body: text.into_bytes(),
        }
    }

    pub fn text_utf8(status: u16, text: String) -> Self {
        Self {
            status,
            reason: status_reason(status),
            content_type: "text/plain; charset=utf-8",
            allow: None,
            suppress_body: false,
            body: text.into_bytes(),
        }
    }

    pub fn prometheus(text: String) -> Self {
        Self {
            status: 200,
            reason: status_reason(200),
            content_type: "text/plain; version=0.0.4; charset=utf-8",
            allow: None,
            suppress_body: false,
            body: text.into_bytes(),
        }
    }

    pub fn binary(status: u16, bytes: Vec<u8>) -> Self {
        Self {
            status,
            reason: status_reason(status),
            content_type: "application/octet-stream",
            allow: None,
            suppress_body: false,
            body: bytes,
        }
    }

    pub fn error_json(status: u16, msg: &str) -> Self {
        Self::json(status, json!({ "error": msg }))
    }

    pub fn method_not_allowed(allow: &'static str) -> Self {
        let mut resp = Self::error_json(405, "method not allowed");
        resp.allow = Some(allow);
        resp
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Error",
    }
}

/// Core stateless request router using default (admin-disabled) configuration.
pub fn handle_http_request<T: TeeTransport + 'static>(
    req: &HttpRequest,
    scheduler: &GroupCommitScheduler<T>,
) -> HttpResponse {
    handle_http_request_with_config(req, scheduler, &HttpServerConfig::default())
}

/// Normalizes HTTP request paths for 3-CL interoperability (`LR-05`):
/// - Strips query string (`?foo=bar`)
/// - Collapses repeated slashes (`//api//v1/eth2/publicKeys` -> `/api/v1/eth2/publicKeys`)
/// - Strips trailing slash (except root `"/"`), so `/upcheck/`, `/healthcheck/`,
///   `/api/v1/eth2/publicKeys/`, and `/api/v1/eth2/sign/{pk}/` all route cleanly.
pub fn normalize_request_path(raw_path: &str) -> String {
    let without_query = raw_path.split('?').next().unwrap_or(raw_path);
    let mut collapsed = String::with_capacity(without_query.len());
    let mut prev_slash = false;
    for ch in without_query.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
                prev_slash = true;
            }
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    if collapsed.len() > 1 && collapsed.ends_with('/') {
        collapsed.pop();
    }
    collapsed
}

/// Core stateless request router with explicit `HttpServerConfig` (invoked per HTTP/1.x request).
pub fn handle_http_request_with_config<T: TeeTransport + 'static>(
    req: &HttpRequest,
    scheduler: &GroupCommitScheduler<T>,
    config: &HttpServerConfig,
) -> HttpResponse {
    let normalized = normalize_request_path(&req.path);
    let path_only = normalized.as_str();
    let method = req.method.as_str();

    // Known-path dispatch so wrong HTTP methods cleanly yield 405 Method Not Allowed (RT-07).
    match path_only {
        "/upcheck" | "/healthcheck" => match method {
            "GET" | "HEAD" => handle_upcheck(req, scheduler, method == "HEAD"),
            _ => HttpResponse::method_not_allowed("GET, HEAD"),
        },

        "/api/v1/eth2/publicKeys" => match method {
            "GET" => match scheduler.get_pubkeys() {
                Ok(resp) => {
                    let keys: Vec<String> = resp
                        .pubkeys
                        .iter()
                        .map(|k| encode_hex_prefixed(k))
                        .collect();
                    HttpResponse::json(200, json!(keys))
                }
                Err(ScheduleError::TaCommandError(TaErrorCode::NotInitialized)) => {
                    HttpResponse::error_json(500, "TA is not initialized")
                }
                Err(e) => HttpResponse::error_json(500, &e.to_string()),
            },
            _ => HttpResponse::method_not_allowed("GET"),
        },

        "/api/v1/tz/status" => {
            if !config.enable_admin_http {
                return HttpResponse::error_json(404, "not found");
            }
            match method {
                "GET" => match scheduler.get_status() {
                    Ok(st) => {
                        let allowlist: Vec<String> = st
                            .policy
                            .fee_recipient_allowlist
                            .iter()
                            .map(|a| encode_hex_prefixed(a))
                            .collect();
                        let preset = match st.policy.preset {
                            NetworkPreset::Mainnet => "mainnet",
                            NetworkPreset::Minimal => "minimal",
                        };
                        let admin_pubkeys: Vec<String> = st
                            .admin_pubkeys
                            .iter()
                            .map(|k| encode_hex_prefixed(k))
                            .collect();
                        // CR3-03: Emit `admin_set_hash` identically to `tz-admin-cli status --tee`
                        // and Secure World UART1 (`SHA256(AdminPolicy::to_bytes)`).
                        let admin_set_hash = st.initialized.then(|| {
                            let encoded = AdminPolicy {
                                threshold: st.admin_threshold,
                                signers: st.admin_pubkeys.clone(),
                            }
                            .to_bytes();
                            let digest = Sha256::digest(&encoded);
                            encode_hex_prefixed(&digest)
                        });
                        HttpResponse::json(
                            200,
                            json!({
                                "initialized": st.initialized,
                                "genesis_validators_root": encode_hex_prefixed(&st.genesis_validators_root),
                                "genesis_fork_version": encode_hex_prefixed(&st.genesis_fork_version),
                                "import_pubkey": encode_hex_prefixed(&st.import_pubkey),
                                "admin_nonce": st.admin_nonce,
                                "admin_threshold": st.admin_threshold,
                                "admin_set_hash": admin_set_hash,
                                "admin_pubkeys": admin_pubkeys,
                                "active_key_count": st.active_key_count,
                                "tombstone_count": st.tombstone_count,
                                "policy": {
                                    "preset": preset,
                                    "fee_recipient_allowlist": allowlist,
                                    "allow_any_fee_recipient": st.policy.allow_any_fee_recipient,
                                    "max_gas_limit": st.policy.max_gas_limit,
                                    "allow_voluntary_exit": st.policy.allow_voluntary_exit,
                                    "allow_deposit": st.policy.allow_deposit,
                                    "capella_fork_version": st.policy.capella_fork_version.map(|v| encode_hex_prefixed(&v)),
                                }
                            }),
                        )
                    }
                    Err(e) => HttpResponse::error_json(500, &e.to_string()),
                },
                _ => HttpResponse::method_not_allowed("GET"),
            }
        }

        "/metrics" => {
            if !config.enable_metrics {
                return HttpResponse::error_json(404, "not found");
            }
            match method {
                "GET" => HttpResponse::prometheus(format_prometheus_metrics(&scheduler.stats())),
                _ => HttpResponse::method_not_allowed("GET"),
            }
        }

        "/api/v1/tz/stats" => {
            if !config.enable_metrics && !config.enable_admin_http {
                return HttpResponse::error_json(404, "not found");
            }
            match method {
                "GET" => {
                    let s = scheduler.stats();
                    HttpResponse::json(
                        200,
                        json!({
                            "max_batch_size": s.max_batch_size,
                            "total_batches": s.total_batches,
                            "total_signed_items": s.total_signed_items,
                            "single_item_batches": s.single_item_batches,
                            "multi_item_batches": s.multi_item_batches,
                            "max_batch_observed": s.max_batch_observed,
                            "queue_full_rejects": s.queue_full_rejects,
                            "ta_error_batches": s.ta_error_batches,
                            "sign_succeeded_total": s.sign_succeeded_total,
                            "sign_slashing_rejected_total": s.sign_slashing_rejected_total,
                            "sign_policy_rejected_total": s.sign_policy_rejected_total,
                            "sign_unknown_pubkey_total": s.sign_unknown_pubkey_total,
                            "sign_invalid_request_total": s.sign_invalid_request_total,
                            "sign_internal_error_total": s.sign_internal_error_total,
                            "tls_handshake_errors_total": s.tls_handshake_errors_total,
                        }),
                    )
                }
                _ => HttpResponse::method_not_allowed("GET"),
            }
        }

        "/api/v1/tz/init" => {
            if !config.enable_admin_http {
                return HttpResponse::error_json(404, "not found");
            }
            if method != "POST" {
                return HttpResponse::method_not_allowed("POST");
            }
            if req.body.is_empty() {
                return HttpResponse::error_json(400, "empty CMD_INIT binary body");
            }
            match scheduler.forward_init_raw(&req.body) {
                Ok(raw) => HttpResponse::binary(200, raw),
                Err(e) => HttpResponse::error_json(500, &e.to_string()),
            }
        }

        "/api/v1/tz/admin" => {
            if !config.enable_admin_http {
                return HttpResponse::error_json(404, "not found");
            }
            if method != "POST" {
                return HttpResponse::method_not_allowed("POST");
            }
            if req.body.is_empty() {
                return HttpResponse::error_json(400, "empty CMD_ADMIN binary body");
            }
            match scheduler.forward_admin_raw(&req.body) {
                Ok(raw) => HttpResponse::binary(200, raw),
                Err(e) => HttpResponse::error_json(500, &e.to_string()),
            }
        }

        path if path.starts_with("/api/v1/eth2/sign/") => {
            if method != "POST" {
                return HttpResponse::method_not_allowed("POST");
            }
            let identifier = &path["/api/v1/eth2/sign/".len()..];
            if identifier.is_empty() || identifier.contains('/') {
                scheduler.record_sign_invalid_request();
                log_sign_rejection(
                    400,
                    "UNKNOWN",
                    "<invalid>",
                    "invalid public key path identifier",
                );
                return HttpResponse::error_json(400, "invalid public key path identifier");
            }
            let pubkey = match parse_pubkey_identifier(identifier) {
                Ok(pk) => pk,
                Err(e) => {
                    scheduler.record_sign_invalid_request();
                    log_sign_rejection(400, "UNKNOWN", "<invalid>", &e.0);
                    return HttpResponse::error_json(400, &e.0);
                }
            };
            let pk_short = format_short_pubkey(&pubkey);
            let item = match parse_sign_request_json(pubkey, &req.body) {
                Ok(it) => it,
                Err(e) => {
                    scheduler.record_sign_invalid_request();
                    log_sign_rejection(400, "UNKNOWN", &pk_short, &e.0);
                    return HttpResponse::error_json(400, &e.0);
                }
            };
            let req_type = item.payload.type_name();

            // Single canonical wire validation happens inside `scheduler.sign()`.
            let accept = req.headers.get("accept").map(|s| s.as_str());
            match scheduler.sign(item) {
                Ok(SignItemResult::Signature(sig)) => {
                    scheduler.record_sign_succeeded();
                    let sig_hex = encode_hex_prefixed(&sig);
                    if prefers_text_plain(accept) {
                        HttpResponse::text(200, sig_hex)
                    } else {
                        HttpResponse::json(200, json!({ "signature": sig_hex }))
                    }
                }
                Ok(SignItemResult::Error(code)) => {
                    record_sign_error_metric(scheduler, code);
                    let (status, reason) = map_sign_error_parts(code);
                    log_sign_rejection(status, req_type, &pk_short, reason);
                    HttpResponse::error_json(status, reason)
                }
                Err(ScheduleError::InvalidWireItem(msg)) => {
                    scheduler.record_sign_invalid_request();
                    log_sign_rejection(400, req_type, &pk_short, &msg);
                    HttpResponse::error_json(400, &msg)
                }
                Err(ScheduleError::QueueFull) => {
                    scheduler.record_sign_internal_error();
                    log_sign_rejection(503, req_type, &pk_short, "signing queue full");
                    HttpResponse::error_json(503, "signing queue full")
                }
                Err(ScheduleError::TimedOut) => {
                    scheduler.record_sign_internal_error();
                    log_sign_rejection(504, req_type, &pk_short, "signing request timed out");
                    HttpResponse::error_json(504, "signing request timed out")
                }
                Err(ScheduleError::TaCommandError(TaErrorCode::WireDecodeFailed)) => {
                    scheduler.record_sign_invalid_request();
                    log_sign_rejection(
                        400,
                        req_type,
                        &pk_short,
                        "TA rejected malformed wire payload",
                    );
                    HttpResponse::error_json(400, "TA rejected malformed wire payload")
                }
                Err(e) => {
                    scheduler.record_sign_internal_error();
                    let msg = e.to_string();
                    log_sign_rejection(500, req_type, &pk_short, &msg);
                    HttpResponse::error_json(500, &msg)
                }
            }
        }

        _ => HttpResponse::error_json(404, "not found"),
    }
}

/// RT-04: Probes both Group Commit dispatcher liveness and live OP-TEE TA health (`CMD_GET_STATUS`),
/// returning Web3Signer-canonical `200 OK` `text/plain; charset=utf-8` body `"OK"` by default
/// (or `application/json` `{"status":"OK"}` only when explicitly preferred over `text/plain`).
fn handle_upcheck<T: TeeTransport + 'static>(
    req: &HttpRequest,
    scheduler: &GroupCommitScheduler<T>,
    head_only: bool,
) -> HttpResponse {
    if scheduler.is_stopped() {
        let mut resp = HttpResponse::error_json(500, "signing dispatcher stopped");
        resp.suppress_body = head_only;
        return resp;
    }
    if let Err(e) = scheduler.get_status() {
        let mut resp = HttpResponse::error_json(500, &format!("TA health check failed: {e}"));
        resp.suppress_body = head_only;
        return resp;
    }

    let accept = req.headers.get("accept").map(|s| s.as_str());
    let mut resp = if prefers_explicit_json(accept) {
        HttpResponse::json(200, json!({ "status": "OK" }))
    } else {
        HttpResponse::text_utf8(200, "OK".to_string())
    };
    resp.suppress_body = head_only;
    resp
}

fn map_sign_error_parts(code: SignErrorCode) -> (u16, &'static str) {
    match code {
        SignErrorCode::UnknownPubkey => (404, "public key not found or disabled"),
        SignErrorCode::SlashingViolation => (412, "slashing protection refused to sign"),
        SignErrorCode::SlashingBlockSlotTooLow => (
            412,
            "slashing protection refused to sign: block slot <= highest signed slot (double proposal protection)",
        ),
        SignErrorCode::SlashingInvalidSourceTarget => (
            412,
            "slashing protection refused to sign: invalid attestation source/target epoch order",
        ),
        SignErrorCode::SlashingSourceEpochTooLow => (
            412,
            "slashing protection refused to sign: attestation source_epoch < highest signed source_epoch (surround vote protection)",
        ),
        SignErrorCode::SlashingTargetEpochTooLow => (
            412,
            "slashing protection refused to sign: attestation target_epoch <= highest signed target_epoch (double/surrounded vote protection)",
        ),
        SignErrorCode::PolicyViolation => (403, "rejected by TA locked policy"),
        SignErrorCode::PolicyFeeRecipientNotAllowed => (
            403,
            "rejected by TA locked policy: fee_recipient not in allowlist",
        ),
        SignErrorCode::PolicyGasLimitExceeded => (
            403,
            "rejected by TA locked policy: gas_limit is zero or exceeds max_gas_limit",
        ),
        SignErrorCode::PolicyVoluntaryExitDisabled => (
            403,
            "rejected by TA locked policy: HTTP VOLUNTARY_EXIT signing is disabled (use offline admin sign-presigned-exit)",
        ),
        SignErrorCode::PolicyDepositDisabled => (
            403,
            "rejected by TA locked policy: DEPOSIT signing is disabled",
        ),
        SignErrorCode::PolicyDepositForkVersionMismatch => (
            403,
            "rejected by TA locked policy: DEPOSIT genesis_fork_version mismatch",
        ),
        SignErrorCode::PolicyPayloadPubkeyMismatch => (
            403,
            "rejected by TA locked policy: payload pubkey does not match signing validator key",
        ),
        SignErrorCode::GenesisValidatorsRootMismatch => (403, "genesis_validators_root mismatch"),
        SignErrorCode::SigningRootMismatch => {
            (400, "signingRoot does not match TA-computed signing root")
        }
        SignErrorCode::InvalidRequest => (400, "invalid consensus payload"),
        SignErrorCode::StorageOrInternalError => (500, "TEE RPMB storage or signing failure"),
    }
}

fn record_sign_error_metric<T: TeeTransport + 'static>(
    scheduler: &GroupCommitScheduler<T>,
    code: SignErrorCode,
) {
    if code.is_slashing_violation() {
        scheduler.record_sign_slashing_rejected();
    } else if code.is_policy_violation() {
        scheduler.record_sign_policy_rejected();
    } else {
        match code {
            SignErrorCode::UnknownPubkey => scheduler.record_sign_unknown_pubkey(),
            SignErrorCode::SigningRootMismatch | SignErrorCode::InvalidRequest => {
                scheduler.record_sign_invalid_request()
            }
            _ => scheduler.record_sign_internal_error(),
        }
    }
}

fn format_short_pubkey(pubkey: &[u8; 48]) -> String {
    format!("0x{}..", hex::encode(&pubkey[..6]))
}

fn sanitize_log_text(s: &str) -> String {
    s.chars()
        .take(240)
        .map(|c| if c.is_control() || c == '"' { ' ' } else { c })
        .collect()
}

fn log_sign_rejection(status: u16, req_type: &str, pk_short: &str, reason: &str) {
    eprintln!(
        "[tz-signer-http] WARN sign rejected status={status} type={req_type} pubkey={pk_short} reason=\"{}\"",
        sanitize_log_text(reason)
    );
}

fn format_prometheus_metrics(s: &crate::scheduler::SchedulerStatsSnapshot) -> String {
    format!(
        "# HELP tz_signer_batch_max_size Configured Group Commit maximum batch size.\n\
# TYPE tz_signer_batch_max_size gauge\n\
tz_signer_batch_max_size {}\n\
# HELP tz_signer_batches_total Total CMD_SIGN_BATCH invocations dispatched to Secure World.\n\
# TYPE tz_signer_batches_total counter\n\
tz_signer_batches_total {}\n\
# HELP tz_signer_batched_items_total Total signing items batched into CMD_SIGN_BATCH.\n\
# TYPE tz_signer_batched_items_total counter\n\
tz_signer_batched_items_total {}\n\
# HELP tz_signer_single_item_batches_total Total 1-item CMD_SIGN_BATCH invocations.\n\
# TYPE tz_signer_single_item_batches_total counter\n\
tz_signer_single_item_batches_total {}\n\
# HELP tz_signer_multi_item_batches_total Total multi-item (2..=64) CMD_SIGN_BATCH invocations.\n\
# TYPE tz_signer_multi_item_batches_total counter\n\
tz_signer_multi_item_batches_total {}\n\
# HELP tz_signer_max_batch_observed Maximum observed CMD_SIGN_BATCH size.\n\
# TYPE tz_signer_max_batch_observed gauge\n\
tz_signer_max_batch_observed {}\n\
# HELP tz_signer_queue_full_rejects_total Signing requests rejected with HTTP 503 due to full queue.\n\
# TYPE tz_signer_queue_full_rejects_total counter\n\
tz_signer_queue_full_rejects_total {}\n\
# HELP tz_signer_ta_error_batches_total CMD_SIGN_BATCH invocations that returned a TA or transport error.\n\
# TYPE tz_signer_ta_error_batches_total counter\n\
tz_signer_ta_error_batches_total {}\n\
# HELP tz_signer_sign_succeeded_total Total signing requests completed with HTTP 200.\n\
# TYPE tz_signer_sign_succeeded_total counter\n\
tz_signer_sign_succeeded_total {}\n\
# HELP tz_signer_sign_slashing_rejected_total Total signing requests refused by EIP-3076 slashing protection (HTTP 412).\n\
# TYPE tz_signer_sign_slashing_rejected_total counter\n\
tz_signer_sign_slashing_rejected_total {}\n\
# HELP tz_signer_sign_policy_rejected_total Total signing requests rejected by locked TA policy (HTTP 403).\n\
# TYPE tz_signer_sign_policy_rejected_total counter\n\
tz_signer_sign_policy_rejected_total {}\n\
# HELP tz_signer_sign_unknown_pubkey_total Total signing requests for unknown or disabled public keys (HTTP 404).\n\
# TYPE tz_signer_sign_unknown_pubkey_total counter\n\
tz_signer_sign_unknown_pubkey_total {}\n\
# HELP tz_signer_sign_invalid_request_total Total malformed or tampered signing requests (HTTP 400).\n\
# TYPE tz_signer_sign_invalid_request_total counter\n\
tz_signer_sign_invalid_request_total {}\n\
# HELP tz_signer_sign_internal_error_total Total signing requests failing with HTTP 500/503/504.\n\
# TYPE tz_signer_sign_internal_error_total counter\n\
tz_signer_sign_internal_error_total {}\n\
# HELP tz_signer_tls_handshake_errors_total Total failed TLS/mTLS handshakes.\n\
# TYPE tz_signer_tls_handshake_errors_total counter\n\
tz_signer_tls_handshake_errors_total {}\n",
        s.max_batch_size,
        s.total_batches,
        s.total_signed_items,
        s.single_item_batches,
        s.multi_item_batches,
        s.max_batch_observed,
        s.queue_full_rejects,
        s.ta_error_batches,
        s.sign_succeeded_total,
        s.sign_slashing_rejected_total,
        s.sign_policy_rejected_total,
        s.sign_unknown_pubkey_total,
        s.sign_invalid_request_total,
        s.sign_internal_error_total,
        s.tls_handshake_errors_total,
    )
}

fn write_all_eintr<W: Write>(writer: &mut W, mut buf: &[u8]) -> std::io::Result<()> {
    while !buf.is_empty() {
        match writer.write(buf) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    IoErrorKind::WriteZero,
                    "write returned zero bytes",
                ));
            }
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn flush_eintr<W: Write>(writer: &mut W) -> std::io::Result<()> {
    loop {
        match writer.flush() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn drain_tls_writes_eintr(tls: &mut StreamOwned<ServerConnection, TcpStream>, budget: Duration) {
    let deadline = Instant::now() + budget;
    while tls.conn.wants_write() {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        if tls.sock.set_write_timeout(Some(rem)).is_err() {
            break;
        }
        match tls.conn.write_tls(&mut tls.sock) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let _ = flush_eintr(&mut tls.sock);
}

enum ConnStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ServerConnection, TcpStream>>),
}

impl ConnStream {
    fn set_read_timeout(&self, dur: Option<Duration>) -> std::io::Result<()> {
        match self {
            ConnStream::Plain(s) => s.set_read_timeout(dur),
            ConnStream::Tls(t) => t.sock.set_read_timeout(dur),
        }
    }

    fn complete_handshake(&mut self, deadline: Instant) -> Result<(), String> {
        match self {
            ConnStream::Plain(_) => Ok(()),
            ConnStream::Tls(tls) => {
                while tls.conn.is_handshaking() {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err("TLS handshake deadline exceeded".to_string());
                    }
                    tls.sock
                        .set_read_timeout(Some(rem))
                        .map_err(|e| format!("failed to set TLS read timeout: {e}"))?;
                    tls.sock
                        .set_write_timeout(Some(rem))
                        .map_err(|e| format!("failed to set TLS write timeout: {e}"))?;
                    match tls.conn.complete_io(&mut tls.sock) {
                        Ok(_) => {}
                        Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
                        Err(e) => {
                            // Drain any queued TLS fatal alert (e.g., certificate_required /
                            // unknown_ca / bad_certificate) with `wants_write()` + EINTR retry.
                            drain_tls_writes_eintr(tls, Duration::from_millis(200));
                            return Err(e.to_string());
                        }
                    }
                }
                let _ = tls.sock.set_write_timeout(Some(SOCKET_WRITE_TIMEOUT));
                Ok(())
            }
        }
    }

    fn shutdown_write(&mut self) {
        match self {
            ConnStream::Plain(s) => {
                let _ = s.shutdown(Shutdown::Write);
            }
            ConnStream::Tls(tls) => {
                tls.conn.send_close_notify();
                drain_tls_writes_eintr(tls, Duration::from_millis(200));
                let _ = tls.sock.shutdown(Shutdown::Write);
            }
        }
    }
}

impl Read for ConnStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            ConnStream::Plain(s) => s.read(buf),
            ConnStream::Tls(t) => t.read(buf),
        }
    }
}

impl Write for ConnStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            ConnStream::Plain(s) => s.write(buf),
            ConnStream::Tls(t) => t.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            ConnStream::Plain(s) => flush_eintr(s),
            ConnStream::Tls(tls) => {
                // CR2-03: `rustls::StreamOwned::flush` does not retry `EINTR` inside
                // `complete_prior_io()`. Explicitly drain `wants_write()` with EINTR retry
                // so a `SIGTERM` cannot truncate an encrypted BLS signature response.
                while tls.conn.wants_write() {
                    match tls.conn.write_tls(&mut tls.sock) {
                        Ok(0) => {
                            return Err(std::io::Error::new(
                                IoErrorKind::WriteZero,
                                "TLS write returned zero bytes",
                            ));
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                flush_eintr(&mut tls.sock)
            }
        }
    }
}

enum ReadRequestError {
    Eof,
    BadRequest(&'static str),
    HeadersTooLarge,
    BodyTooLarge,
    Timeout,
    Io,
}

fn apply_remaining_read_timeout(
    stream: &ConnStream,
    deadline: Instant,
) -> Result<(), ReadRequestError> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(ReadRequestError::Timeout);
    }
    stream
        .set_read_timeout(Some(rem))
        .map_err(|_| ReadRequestError::Io)
}

/// Reads a single LF-terminated line bounded strictly to `max_bytes` (B-04) AND
/// enforcing a cumulative wall-clock `deadline` (RT-07 Slowloris defense).
fn read_line_bounded_with_deadline(
    reader: &mut BufReader<ConnStream>,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Option<String>, ReadRequestError> {
    let mut raw = Vec::new();
    loop {
        if raw.len() > max_bytes {
            return Err(ReadRequestError::HeadersTooLarge);
        }
        apply_remaining_read_timeout(reader.get_ref(), deadline)?;

        let avail = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
            Err(e) if e.kind() == IoErrorKind::TimedOut || e.kind() == IoErrorKind::WouldBlock => {
                return Err(ReadRequestError::Timeout);
            }
            Err(_) => return Err(ReadRequestError::Io),
        };
        if avail.is_empty() {
            return if raw.is_empty() {
                Ok(None)
            } else {
                Err(ReadRequestError::BadRequest(
                    "unexpected EOF in HTTP headers",
                ))
            };
        }

        let remaining_cap = max_bytes.saturating_sub(raw.len());
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let need = pos + 1;
            if need > remaining_cap {
                return Err(ReadRequestError::HeadersTooLarge);
            }
            raw.extend_from_slice(&avail[..need]);
            reader.consume(need);
            let s = String::from_utf8(raw)
                .map_err(|_| ReadRequestError::BadRequest("non-UTF8 HTTP header line"))?;
            return Ok(Some(s));
        }

        if avail.len() > remaining_cap {
            return Err(ReadRequestError::HeadersTooLarge);
        }
        let n = avail.len();
        raw.extend_from_slice(avail);
        reader.consume(n);
    }
}

/// Reads exactly `buf.len()` bytes while enforcing a cumulative wall-clock `deadline` (RT-07).
fn read_exact_with_deadline(
    reader: &mut BufReader<ConnStream>,
    mut buf: &mut [u8],
    deadline: Instant,
) -> Result<(), ReadRequestError> {
    while !buf.is_empty() {
        apply_remaining_read_timeout(reader.get_ref(), deadline)?;
        match reader.read(buf) {
            Ok(0) => return Err(ReadRequestError::Io),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
            Err(e) if e.kind() == IoErrorKind::TimedOut || e.kind() == IoErrorKind::WouldBlock => {
                return Err(ReadRequestError::Timeout);
            }
            Err(_) => return Err(ReadRequestError::Io),
        }
    }
    Ok(())
}

/// Reads exactly `expected_len` bytes incrementally in bounded `<= 64 KiB` chunks (`CR2-02`)
/// while enforcing a cumulative wall-clock `deadline` (`RT-07`). Prevents a stalled peer from
/// forcing an upfront 4 MiB allocation per connection before sending a single body byte.
fn read_append_incremental_with_deadline(
    reader: &mut BufReader<ConnStream>,
    out: &mut Vec<u8>,
    expected_len: usize,
    deadline: Instant,
) -> Result<(), ReadRequestError> {
    if expected_len == 0 {
        return Ok(());
    }
    let chunk_cap = expected_len.min(BODY_READ_CHUNK_BYTES);
    let mut chunk = vec![0u8; chunk_cap];
    let mut remaining = expected_len;
    while remaining > 0 {
        apply_remaining_read_timeout(reader.get_ref(), deadline)?;
        let want = remaining.min(chunk_cap);
        match reader.read(&mut chunk[..want]) {
            Ok(0) => return Err(ReadRequestError::Io),
            Ok(n) => {
                out.extend_from_slice(&chunk[..n]);
                remaining -= n;
            }
            Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
            Err(e) if e.kind() == IoErrorKind::TimedOut || e.kind() == IoErrorKind::WouldBlock => {
                return Err(ReadRequestError::Timeout);
            }
            Err(_) => return Err(ReadRequestError::Io),
        }
    }
    Ok(())
}

fn read_http_request(
    io: &mut BufReader<ConnStream>,
    config: &HttpServerConfig,
    shutdown: &AtomicBool,
) -> Result<HttpRequest, ReadRequestError> {
    // RT2-02 + CR2-04: Wait up to `idle_keep_alive_timeout` for the very first byte of a request,
    // polling in 250ms slices so `SIGTERM`/`SIGINT` drains idle sockets promptly without waiting
    // the full 10s graceful drain timeout. On idle expiry or shutdown, return `Eof` (zero 408 bytes).
    let idle_deadline = Instant::now() + config.idle_keep_alive_timeout;
    loop {
        if shutdown.load(Ordering::Acquire) {
            return Err(ReadRequestError::Eof);
        }
        let rem = idle_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(ReadRequestError::Eof);
        }
        io.get_ref()
            .set_read_timeout(Some(rem.min(IDLE_SHUTDOWN_POLL_SLICE)))
            .map_err(|_| ReadRequestError::Io)?;
        match io.fill_buf() {
            Ok([]) => return Err(ReadRequestError::Eof),
            Ok(_) => break,
            Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
            Err(e) if e.kind() == IoErrorKind::TimedOut || e.kind() == IoErrorKind::WouldBlock => {
                if shutdown.load(Ordering::Acquire) || Instant::now() >= idle_deadline {
                    return Err(ReadRequestError::Eof);
                }
                continue;
            }
            Err(_) => return Err(ReadRequestError::Io),
        }
    }

    let header_deadline = Instant::now() + config.header_read_deadline;
    let mut total_header_bytes = 0usize;

    let request_line = loop {
        let remaining = MAX_HEADER_BYTES.saturating_sub(total_header_bytes);
        if remaining == 0 {
            return Err(ReadRequestError::HeadersTooLarge);
        }
        let Some(line) = read_line_bounded_with_deadline(io, remaining, header_deadline)? else {
            return Err(ReadRequestError::Eof);
        };
        total_header_bytes += line.len();
        if line != "\r\n" && line != "\n" {
            break line;
        }
    };

    let trimmed = request_line.trim_end_matches(&['\r', '\n'][..]);
    let mut parts = trimmed.split_whitespace();
    let method = parts
        .next()
        .ok_or(ReadRequestError::BadRequest("missing HTTP method"))?
        .to_string();
    let path = parts
        .next()
        .ok_or(ReadRequestError::BadRequest("missing HTTP path"))?
        .to_string();
    let version = parts
        .next()
        .ok_or(ReadRequestError::BadRequest("missing HTTP version"))?
        .to_string();
    // RT-07: Strictly reject extra trailing tokens and non-HTTP/1.{0,1} versions.
    if parts.next().is_some() {
        return Err(ReadRequestError::BadRequest(
            "unexpected trailing tokens in HTTP request line",
        ));
    }
    if !version.eq_ignore_ascii_case("HTTP/1.1") && !version.eq_ignore_ascii_case("HTTP/1.0") {
        return Err(ReadRequestError::BadRequest("unsupported HTTP version"));
    }

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut content_length_seen: Option<usize> = None;
    loop {
        let remaining = MAX_HEADER_BYTES.saturating_sub(total_header_bytes);
        if remaining == 0 {
            return Err(ReadRequestError::HeadersTooLarge);
        }
        let Some(line) = read_line_bounded_with_deadline(io, remaining, header_deadline)? else {
            return Err(ReadRequestError::Eof);
        };
        total_header_bytes += line.len();
        if line == "\r\n" || line == "\n" {
            break;
        }
        let header_line = line.trim_end_matches(&['\r', '\n'][..]);
        if let Some((name, val)) = header_line.split_once(':') {
            // CR2-06 (RFC 9112 §5.1): Reject empty header names or ANY whitespace in header name.
            if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace()) {
                return Err(ReadRequestError::BadRequest("invalid HTTP header name"));
            }
            let key = name.to_ascii_lowercase();
            let val_trimmed = val.trim().to_string();
            if key == "content-length" {
                // A360-03 (RFC 9112 §6.2): Strictly require ASCII digits only (reject `+10` / signs).
                if val_trimmed.is_empty() || !val_trimmed.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ReadRequestError::BadRequest("invalid Content-Length"));
                }
                let parsed = val_trimmed
                    .parse::<usize>()
                    .map_err(|_| ReadRequestError::BadRequest("invalid Content-Length"))?;
                if let Some(prev) = content_length_seen {
                    if prev != parsed {
                        return Err(ReadRequestError::BadRequest(
                            "conflicting duplicate Content-Length headers",
                        ));
                    }
                }
                content_length_seen = Some(parsed);
            }
            headers
                .entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(&val_trimmed);
                })
                .or_insert(val_trimmed);
        } else {
            return Err(ReadRequestError::BadRequest("malformed HTTP header"));
        }
    }

    // B-04 (RFC 9112 §6.3): Reject requests containing BOTH Transfer-Encoding and Content-Length
    // to eliminate HTTP request smuggling ambiguities.
    let has_te = headers.contains_key("transfer-encoding");
    if has_te && content_length_seen.is_some() {
        return Err(ReadRequestError::BadRequest(
            "conflicting Transfer-Encoding and Content-Length headers",
        ));
    }

    // A360-03 (RFC 9112 §6.1): Require exact `"chunked"` token (reject `"chunked, gzip"` / `"xchunked"`).
    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.trim().eq_ignore_ascii_case("chunked"))
        .unwrap_or(false);
    if has_te && !is_chunked {
        return Err(ReadRequestError::BadRequest(
            "unsupported Transfer-Encoding",
        ));
    }

    if let Some(len) = content_length_seen {
        if len > MAX_HTTP_BODY_BYTES {
            return Err(ReadRequestError::BodyTooLarge);
        }
    }

    // A360-03 + CR2-03 (RFC 9110 §10.1.1): Send `100 Continue` ONLY on HTTP/1.1 and strictly AFTER
    // framing and body-size validation have passed; propagate write/flush errors with EINTR retry.
    if version.eq_ignore_ascii_case("HTTP/1.1") {
        if let Some(exp) = headers.get("expect") {
            if exp.trim().eq_ignore_ascii_case("100-continue") {
                write_all_eintr(io.get_mut(), b"HTTP/1.1 100 Continue\r\n\r\n")
                    .map_err(|_| ReadRequestError::Io)?;
                flush_eintr(io.get_mut()).map_err(|_| ReadRequestError::Io)?;
            }
        }
    }

    let body_deadline = Instant::now() + config.body_read_deadline;
    let body = if is_chunked {
        read_chunked_body(io, body_deadline)?
    } else if let Some(len) = content_length_seen {
        let mut buf = Vec::with_capacity(len.min(BODY_READ_CHUNK_BYTES));
        read_append_incremental_with_deadline(io, &mut buf, len, body_deadline)?;
        buf
    } else {
        Vec::new()
    };

    Ok(HttpRequest {
        method,
        path,
        version,
        headers,
        body,
    })
}

fn read_chunked_body(
    reader: &mut BufReader<ConnStream>,
    deadline: Instant,
) -> Result<Vec<u8>, ReadRequestError> {
    let mut out = Vec::new();
    let mut trailer_bytes = 0usize;
    loop {
        let Some(size_line) =
            read_line_bounded_with_deadline(reader, MAX_CHUNK_LINE_BYTES, deadline)?
        else {
            return Err(ReadRequestError::BadRequest(
                "unexpected EOF in chunked body",
            ));
        };
        let hex_part = size_line.trim().split(';').next().unwrap_or("").trim();
        // A360-03 (RFC 9112 §7.1): Strictly require ASCII hex digits only (reject `+10`).
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ReadRequestError::BadRequest("invalid chunk size"));
        }
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| ReadRequestError::BadRequest("invalid chunk size"))?;
        if chunk_len == 0 {
            // Drain bounded trailer lines until empty line
            loop {
                let rem = MAX_HEADER_BYTES.saturating_sub(trailer_bytes);
                if rem == 0 {
                    return Err(ReadRequestError::HeadersTooLarge);
                }
                let Some(tline) = read_line_bounded_with_deadline(reader, rem, deadline)? else {
                    return Err(ReadRequestError::BadRequest(
                        "unexpected EOF in chunked trailers",
                    ));
                };
                trailer_bytes += tline.len();
                if tline == "\r\n" || tline == "\n" {
                    break;
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_HTTP_BODY_BYTES {
            return Err(ReadRequestError::BodyTooLarge);
        }
        read_append_incremental_with_deadline(reader, &mut out, chunk_len, deadline)?;
        // B-04: Strictly verify trailing CRLF after chunk payload.
        let mut crlf = [0u8; 2];
        read_exact_with_deadline(reader, &mut crlf, deadline)?;
        if crlf != *b"\r\n" {
            return Err(ReadRequestError::BadRequest(
                "invalid chunk terminator (expected CRLF)",
            ));
        }
    }
    Ok(out)
}

fn write_http_response<W: Write>(
    writer: &mut W,
    resp: &HttpResponse,
    keep_alive: bool,
) -> std::io::Result<()> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let mut header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: {}\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        resp.body.len(),
        conn
    );
    if let Some(allow) = resp.allow {
        header.push_str(&format!("Allow: {allow}\r\n"));
    }
    header.push_str("\r\n");
    write_all_eintr(writer, header.as_bytes())?;
    if !resp.suppress_body {
        write_all_eintr(writer, &resp.body)?;
    }
    flush_eintr(writer)
}

fn send_error_and_close(io: &mut BufReader<ConnStream>, resp: &HttpResponse) {
    let _ = write_http_response(io.get_mut(), resp, false);
    io.get_mut().shutdown_write();
    // RFC 9112 §9.6 lingering close: briefly drain unread client bytes so the peer
    // reliably receives the error status instead of seeing a premature TCP RST.
    let _ = io
        .get_ref()
        .set_read_timeout(Some(Duration::from_millis(50)));
    let mut discard = [0u8; 4096];
    let mut drained = 0usize;
    while drained < 64 * 1024 {
        match io.read(&mut discard) {
            Ok(0) => break,
            Ok(n) => drained += n,
            Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn has_connection_token(conn_hdr: &str, token: &str) -> bool {
    conn_hdr
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

fn serve_connection<T: TeeTransport + 'static>(
    stream: TcpStream,
    scheduler: Arc<GroupCommitScheduler<T>>,
    active_conns: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
    config: HttpServerConfig,
) {
    struct Guard(Arc<AtomicUsize>);
    impl Drop for Guard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }
    let _guard = Guard(active_conns);

    let _ = stream.set_read_timeout(Some(config.header_read_deadline));
    let _ = stream.set_write_timeout(Some(SOCKET_WRITE_TIMEOUT));
    let _ = stream.set_nodelay(true);

    let peer_addr = stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "<unknown>".to_string());

    let mut conn = match &config.tls_server_config {
        Some(tls_cfg) => match ServerConnection::new(Arc::clone(tls_cfg)) {
            Ok(server_conn) => ConnStream::Tls(Box::new(StreamOwned::new(server_conn, stream))),
            Err(e) => {
                scheduler.record_tls_handshake_error();
                eprintln!(
                    "[tz-signer-http] WARN tls connection init failed peer={peer_addr} error=\"{}\"",
                    sanitize_log_text(&e.to_string())
                );
                return;
            }
        },
        None => ConnStream::Plain(stream),
    };

    // Enforce TLS / mTLS handshake completion (with bounded Slowloris deadline) strictly BEFORE
    // reading or parsing a single HTTP byte.
    let handshake_deadline = Instant::now() + config.header_read_deadline;
    if let Err(err) = conn.complete_handshake(handshake_deadline) {
        scheduler.record_tls_handshake_error();
        eprintln!(
            "[tz-signer-http] WARN tls handshake failed peer={peer_addr} error=\"{}\"",
            sanitize_log_text(&err)
        );
        return;
    }

    let mut io = BufReader::with_capacity(8192, conn);

    loop {
        if shutdown.load(Ordering::Acquire) {
            io.get_mut().shutdown_write();
            break;
        }
        match read_http_request(&mut io, &config, &shutdown) {
            Ok(req) => {
                // CR2-06: Match exact comma-separated `Connection:` tokens (not substring `.contains()`).
                let conn_hdr = req
                    .headers
                    .get("connection")
                    .map(|s| s.as_str())
                    .unwrap_or("");
                let client_keep_alive = if req.version.eq_ignore_ascii_case("HTTP/1.0") {
                    has_connection_token(conn_hdr, "keep-alive")
                } else {
                    !has_connection_token(conn_hdr, "close")
                };

                let resp = handle_http_request_with_config(&req, &scheduler, &config);
                // CR2-04: Force `Connection: close` if shutdown began while serving this request.
                let keep_alive = client_keep_alive && !shutdown.load(Ordering::Acquire);
                if write_http_response(io.get_mut(), &resp, keep_alive).is_err() {
                    break;
                }
                if !keep_alive {
                    io.get_mut().shutdown_write();
                    break;
                }
            }
            Err(ReadRequestError::Eof) | Err(ReadRequestError::Io) => {
                io.get_mut().shutdown_write();
                break;
            }
            Err(ReadRequestError::Timeout) => {
                let resp = HttpResponse::error_json(408, "request read deadline exceeded");
                send_error_and_close(&mut io, &resp);
                break;
            }
            Err(ReadRequestError::BadRequest(msg)) => {
                let resp = HttpResponse::error_json(400, msg);
                send_error_and_close(&mut io, &resp);
                break;
            }
            Err(ReadRequestError::HeadersTooLarge) => {
                let resp = HttpResponse::error_json(431, "request headers too large");
                send_error_and_close(&mut io, &resp);
                break;
            }
            Err(ReadRequestError::BodyTooLarge) => {
                let resp = HttpResponse::error_json(413, "request body exceeds 4 MiB limit");
                send_error_and_close(&mut io, &resp);
                break;
            }
        }
    }
}

/// Runs the multithreaded HTTP/1.1 remote-signing-api v1.4.0 server with default configuration.
pub fn run_server<T: TeeTransport + 'static>(
    bind_addr: &str,
    scheduler: Arc<GroupCommitScheduler<T>>,
    shutdown: Arc<AtomicBool>,
) -> std::io::Result<()> {
    run_server_with_config(bind_addr, scheduler, shutdown, HttpServerConfig::default())
}

/// Runs the multithreaded HTTP/1.1 server until `shutdown` is set, returning the bound address
/// via an optional listener helper or binding `bind_addr`.
pub fn run_server_with_config<T: TeeTransport + 'static>(
    bind_addr: &str,
    scheduler: Arc<GroupCommitScheduler<T>>,
    shutdown: Arc<AtomicBool>,
    config: HttpServerConfig,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(bind_addr)?;
    run_listener_with_config(listener, scheduler, shutdown, config)
}

/// Serves an already-bound `TcpListener` until `shutdown` is set (useful for tests binding `:0`).
pub fn run_listener_with_config<T: TeeTransport + 'static>(
    listener: TcpListener,
    scheduler: Arc<GroupCommitScheduler<T>>,
    shutdown: Arc<AtomicBool>,
    config: HttpServerConfig,
) -> std::io::Result<()> {
    listener.set_nonblocking(false)?;
    let local_addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "<unknown>".to_string());
    let tls_enabled = config.tls_server_config.is_some();
    let scheme = if tls_enabled { "https" } else { "http" };
    eprintln!(
        "[tz-signer-http] listening on {scheme}://{local_addr} (max_batch_size={}, metrics={}, admin_http={}, tls={tls_enabled})",
        scheduler.stats().max_batch_size,
        config.enable_metrics,
        config.enable_admin_http
    );

    let active_conns = Arc::new(AtomicUsize::new(0));

    for incoming in listener.incoming() {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        match incoming {
            Ok(mut stream) => {
                let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_CONCURRENT_CONNS {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                    if !tls_enabled {
                        // RT-07: Bound reject write so a stalled peer cannot freeze the accept loop.
                        let _ = stream.set_write_timeout(Some(ACCEPT_REJECT_WRITE_TIMEOUT));
                        let resp = HttpResponse::error_json(503, "too many concurrent connections");
                        let _ = write_http_response(&mut stream, &resp, false);
                    }
                    continue;
                }
                let sched = Arc::clone(&scheduler);
                let conns = Arc::clone(&active_conns);
                let conn_stop = Arc::clone(&shutdown);
                let conn_cfg = config.clone();
                if thread::Builder::new()
                    .name("tz-http-conn".to_string())
                    .stack_size(CONN_THREAD_STACK_SIZE)
                    .spawn(move || serve_connection(stream, sched, conns, conn_stop, conn_cfg))
                    .is_err()
                {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                }
            }
            Err(e) if e.kind() == IoErrorKind::Interrupted => {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
            }
            Err(e) => {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                eprintln!("[tz-signer-http] accept error: {e}");
                thread::sleep(Duration::from_millis(10));
            }
        }
    }

    // A360-04: Gracefully wait for in-flight HTTP / RPMB signing requests to drain before exit.
    let drain_deadline = Instant::now() + GRACEFUL_DRAIN_TIMEOUT;
    while active_conns.load(Ordering::Acquire) > 0 && Instant::now() < drain_deadline {
        thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}
