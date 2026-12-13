#[cfg(not(feature = "optee"))]
compile_error!(
    "tz-signer-http daemon requires real OP-TEE transport (`--features optee`); mock signers are forbidden in production builds"
);

#[cfg(all(feature = "optee", unix))]
mod signals {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;

    static SIGNAL_RECEIVED: AtomicBool = AtomicBool::new(false);

    extern "C" fn handle_termination_signal(_sig: i32) {
        // Async-signal-safe: single relaxed atomic store only.
        SIGNAL_RECEIVED.store(true, Ordering::Relaxed);
    }

    extern "C" {
        fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    }

    /// A360-04: Installs async-signal-safe SIGINT/SIGTERM handlers and spawns a lightweight
    /// watcher that flips `shutdown` and wakes the blocking `accept()` loop cleanly so any
    /// in-flight `CMD_SIGN_BATCH` RPMB commit finishes before process termination.
    pub fn install_graceful_shutdown(shutdown: Arc<AtomicBool>, local_addr: SocketAddr) {
        // SAFETY: `handle_termination_signal` performs only an async-signal-safe atomic store.
        unsafe {
            signal(SIGINT, handle_termination_signal);
            signal(SIGTERM, handle_termination_signal);
        }

        let wake_addr = if local_addr.ip().is_unspecified() {
            if local_addr.is_ipv6() {
                SocketAddr::from((Ipv6Addr::LOCALHOST, local_addr.port()))
            } else {
                SocketAddr::from((Ipv4Addr::LOCALHOST, local_addr.port()))
            }
        } else {
            local_addr
        };

        let _ = thread::Builder::new()
            .name("tz-sig-watch".to_string())
            .stack_size(128 * 1024)
            .spawn(move || {
                while !shutdown.load(Ordering::Acquire) {
                    if SIGNAL_RECEIVED.load(Ordering::Relaxed) {
                        eprintln!("[tz-signer-http] received shutdown signal — draining in-flight requests");
                        shutdown.store(true, Ordering::Release);
                        let _ = TcpStream::connect_timeout(&wake_addr, Duration::from_millis(200));
                        break;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            });
    }
}

#[cfg(feature = "optee")]
fn main() {
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use std::time::Duration;
    use tz_signer_http::http_server::{run_listener_with_config, HttpServerConfig};
    use tz_signer_http::scheduler::{
        GroupCommitScheduler, DEFAULT_MAX_QUEUE_DEPTH, DEFAULT_SIGN_REPLY_TIMEOUT,
    };
    use tz_signer_http::tls::{
        build_server_config_from_files, validate_bind_policy, validate_bound_addr_policy,
        TlsServerPaths,
    };
    use tz_signer_http::transport::optee::OpteeTransport;
    use tz_signer_http::transport::TZ_SIGNER_TA_UUID;
    use tz_signer_wire::MAX_BATCH_SIZE;

    // RT-07: Bind loopback only by default and keep HTTP admin endpoints disabled unless opted in.
    let mut bind_addr = String::from("127.0.0.1:9000");
    let mut enable_admin_http = false;
    let mut enable_metrics = false;
    let mut allow_insecure_remote_http = false;
    let mut max_batch_size: usize = MAX_BATCH_SIZE;
    let mut max_queue_depth: usize = DEFAULT_MAX_QUEUE_DEPTH;
    let mut sign_reply_timeout = DEFAULT_SIGN_REPLY_TIMEOUT;
    let mut ta_uuid = String::from(TZ_SIGNER_TA_UUID);
    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;
    let mut tls_client_ca: Option<PathBuf> = None;

    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" | "-l" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    bind_addr = v.clone();
                } else {
                    eprintln!("Missing value for --listen");
                    std::process::exit(2);
                }
            }
            "--enable-admin-http" => {
                enable_admin_http = true;
            }
            "--enable-metrics" => {
                enable_metrics = true;
            }
            "--allow-insecure-remote-http" => {
                allow_insecure_remote_http = true;
            }
            "--tls-cert" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    tls_cert = Some(PathBuf::from(v));
                } else {
                    eprintln!("Missing value for --tls-cert");
                    std::process::exit(2);
                }
            }
            "--tls-key" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    tls_key = Some(PathBuf::from(v));
                } else {
                    eprintln!("Missing value for --tls-key");
                    std::process::exit(2);
                }
            }
            "--tls-client-ca" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    tls_client_ca = Some(PathBuf::from(v));
                } else {
                    eprintln!("Missing value for --tls-client-ca");
                    std::process::exit(2);
                }
            }
            "--max-batch-size" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("Missing value for --max-batch-size");
                    std::process::exit(2);
                };
                match v.parse::<usize>() {
                    Ok(n) if (1..=MAX_BATCH_SIZE).contains(&n) => max_batch_size = n,
                    _ => {
                        eprintln!(
                            "Invalid --max-batch-size '{v}' (must be integer 1..={MAX_BATCH_SIZE})"
                        );
                        std::process::exit(2);
                    }
                }
            }
            "--max-queue-depth" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("Missing value for --max-queue-depth");
                    std::process::exit(2);
                };
                match v.parse::<usize>() {
                    Ok(n) if n >= 1 => max_queue_depth = n,
                    _ => {
                        eprintln!("Invalid --max-queue-depth '{v}' (must be integer >= 1)");
                        std::process::exit(2);
                    }
                }
            }
            "--sign-timeout-secs" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("Missing value for --sign-timeout-secs");
                    std::process::exit(2);
                };
                match v.parse::<u64>() {
                    Ok(secs) if secs >= 1 => sign_reply_timeout = Duration::from_secs(secs),
                    _ => {
                        eprintln!("Invalid --sign-timeout-secs '{v}' (must be integer >= 1)");
                        std::process::exit(2);
                    }
                }
            }
            "--ta-uuid" => {
                i += 1;
                let Some(v) = args.get(i).filter(|s| !s.trim().is_empty()) else {
                    eprintln!("Missing or empty value for --ta-uuid");
                    std::process::exit(2);
                };
                ta_uuid = v.clone();
            }
            "--help" | "-h" => {
                println!(
                    "tz-signer-http {} — Arm TrustZone / OP-TEE Ethereum Remote Signer Daemon\n\n\
Usage:\n  tz-signer-http [OPTIONS]\n\n\
Options:\n  \
-l, --listen <ADDR>            Bind address (default: 127.0.0.1:9000)\n  \
--tls-cert <PEM>               Server TLS certificate chain PEM\n  \
--tls-key <PEM>                Server TLS private key PEM (requires --tls-cert)\n  \
--tls-client-ca <PEM>          Client CA PEM for mutual TLS (recommended for non-loopback binds)\n  \
--enable-metrics               Expose read-only GET /metrics (Prometheus) & GET /api/v1/tz/stats (default: false)\n  \
--enable-admin-http            Expose /api/v1/tz/{{init,admin,status,stats}} over HTTP (default: false; prefer local tz-admin-cli --tee)\n  \
--allow-insecure-remote-http   Permit non-loopback bind without mTLS (testing only; NOT for production)\n  \
--max-batch-size <1..={MAX_BATCH_SIZE}>      Group Commit max signing batch size (default: {MAX_BATCH_SIZE})\n  \
--max-queue-depth <N>          Max pending signing requests before HTTP 503 (default: {DEFAULT_MAX_QUEUE_DEPTH})\n  \
--sign-timeout-secs <N>        Per-request TA reply timeout in seconds (default: {})\n  \
--ta-uuid <UUID>               OP-TEE Trusted Application UUID (default: {TZ_SIGNER_TA_UUID})\n  \
-V, --version                  Print version and exit\n  \
-h, --help                     Print this help message and exit",
                    env!("CARGO_PKG_VERSION"),
                    DEFAULT_SIGN_REPLY_TIMEOUT.as_secs()
                );
                return;
            }
            "--version" | "-V" => {
                println!("tz-signer-http {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }

    let tls_server_config = match (tls_cert, tls_key) {
        (Some(cert_path), Some(key_path)) => {
            let paths = TlsServerPaths {
                cert_path,
                key_path,
                client_ca_path: tls_client_ca.clone(),
            };
            match build_server_config_from_files(&paths) {
                Ok(cfg) => Some(cfg),
                Err(e) => {
                    eprintln!("[tz-signer-http] FATAL: {e}");
                    std::process::exit(2);
                }
            }
        }
        (None, None) => {
            if tls_client_ca.is_some() {
                eprintln!(
                    "[tz-signer-http] FATAL: --tls-client-ca requires both --tls-cert and --tls-key"
                );
                std::process::exit(2);
            }
            None
        }
        _ => {
            eprintln!("[tz-signer-http] FATAL: --tls-cert and --tls-key must be provided together");
            std::process::exit(2);
        }
    };

    let mtls_enabled = tls_server_config.is_some() && tls_client_ca.is_some();
    if let Err(e) = validate_bind_policy(&bind_addr, mtls_enabled, allow_insecure_remote_http) {
        eprintln!("[tz-signer-http] FATAL: {e}");
        std::process::exit(2);
    }

    let listener = match TcpListener::bind(&bind_addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[tz-signer-http] FATAL: failed to bind {bind_addr}: {e}");
            std::process::exit(1);
        }
    };

    let local_addr = match listener.local_addr() {
        Ok(addr) => addr,
        Err(e) => {
            eprintln!("[tz-signer-http] FATAL: failed to inspect bound local address: {e}");
            std::process::exit(2);
        }
    };
    if let Err(e) = validate_bound_addr_policy(local_addr, mtls_enabled, allow_insecure_remote_http)
    {
        eprintln!("[tz-signer-http] FATAL: {e}");
        std::process::exit(2);
    }

    eprintln!(
        "[tz-signer-http] opening real OP-TEE TA session uuid={ta_uuid} max_batch_size={max_batch_size} metrics={enable_metrics} admin_http={enable_admin_http} mtls={mtls_enabled}"
    );
    let transport = match OpteeTransport::open_uuid(&ta_uuid) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[tz-signer-http] FATAL: failed to open OP-TEE TA session: {e}");
            std::process::exit(1);
        }
    };

    let scheduler = Arc::new(GroupCommitScheduler::with_reply_timeout(
        transport,
        max_batch_size,
        max_queue_depth,
        sign_reply_timeout,
    ));
    let shutdown = Arc::new(AtomicBool::new(false));

    #[cfg(unix)]
    signals::install_graceful_shutdown(Arc::clone(&shutdown), local_addr);

    let config = HttpServerConfig {
        enable_admin_http,
        enable_metrics,
        tls_server_config,
        ..HttpServerConfig::default()
    };
    if let Err(e) = run_listener_with_config(listener, scheduler, shutdown, config) {
        eprintln!("[tz-signer-http] FATAL server error: {e}");
        std::process::exit(1);
    }
}
