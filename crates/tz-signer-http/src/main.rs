#![forbid(unsafe_code)]

use std::process;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tz_signer_http::admin_tls::{validate_and_build_admin_listener, AdminTlsPolicyInput};
use tz_signer_http::cli::HttpDaemonArgs;
use tz_signer_http::pq_witness::WitnessCache;
use tz_signer_http::scheduler::GroupCommitScheduler;
use tz_signer_http::server::{
    build_admin_router, build_router, serve_listener, HttpServerConfig,
};
use tz_signer_http::tls::{
    build_server_config_from_files, validate_bind_policy, TlsServerPaths,
};
use tz_signer_http::transport::TeeTransport;

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("[tz-signer-http] error: {err}");
        process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args = HttpDaemonArgs::parse();
    if let Some(n) = args.rayon_threads {
        let _ = rayon::ThreadPoolBuilder::new().num_threads(n).build_global();
    }

    let tls_cfg = match (&args.tls_cert, &args.tls_key) {
        (Some(cert_path), Some(key_path)) => Some(build_server_config_from_files(&TlsServerPaths {
            cert_path: cert_path.clone(),
            key_path: key_path.clone(),
            client_ca_path: args.tls_client_ca.clone(),
        })?),
        (None, None) => {
            if args.tls_client_ca.is_some() {
                return Err("--tls-client-ca requires --tls-cert and --tls-key".into());
            }
            None
        }
        _ => return Err("--tls-cert and --tls-key must be specified together".into()),
    };
    let mtls_enabled = tls_cfg.is_some() && args.tls_client_ca.is_some();
    let bind_addrs =
        validate_bind_policy(&args.bind, mtls_enabled, args.allow_insecure_remote_http)?;

    let admin_validated = if args.enable_admin_http {
        Some(validate_and_build_admin_listener(&AdminTlsPolicyInput {
            consensus_bind: &args.bind,
            consensus_addrs: &bind_addrs,
            admin_bind: &args.admin_bind,
            tls_cert: args.tls_cert.as_deref(),
            tls_key: args.tls_key.as_deref(),
            consensus_client_ca: args.tls_client_ca.as_deref(),
            admin_client_ca: args.tls_admin_client_ca.as_deref(),
            allow_insecure_remote_http: args.allow_insecure_remote_http,
        })?)
    } else {
        None
    };

    let transport = open_production_transport(&args.ta_uuid)?;
    let witness = Arc::new(WitnessCache::new(&args.cache_dir)?);
    let scheduler = GroupCommitScheduler::spawn(
        transport,
        witness,
        Duration::from_millis(args.coalesce_ms),
    );
    scheduler.try_refresh_metadata().await;

    let server_cfg = HttpServerConfig {
        enable_admin_http: args.enable_admin_http,
        enable_metrics: args.enable_metrics,
        tls_server_config: tls_cfg.clone(),
        #[cfg(feature = "experimental-suites")]
        enable_v25_dev_routes: args.enable_v25_dev_routes,
    };

    let consensus_router = build_router(Arc::clone(&scheduler), &server_cfg);
    let listener = TcpListener::bind(bind_addrs.as_slice()).await?;
    eprintln!(
        "[tz-signer-http] consensus listening on {} (tls={}, mtls={}, metrics={})",
        listener.local_addr()?,
        tls_cfg.is_some(),
        mtls_enabled,
        args.enable_metrics,
    );

    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = tx.send(true);
    });

    if let Some(admin) = admin_validated {
        let admin_router = build_admin_router(scheduler, &server_cfg);
        let admin_listener = TcpListener::bind(admin.bind_addrs.as_slice()).await?;
        eprintln!(
            "[tz-signer-http] admin mTLS listening on {} (distinct_ca=true)",
            admin_listener.local_addr()?,
        );
        tokio::try_join!(
            serve_listener(listener, consensus_router, tls_cfg, rx.clone()),
            serve_listener(admin_listener, admin_router, Some(admin.tls_config), rx),
        )?;
    } else {
        serve_listener(listener, consensus_router, tls_cfg, rx).await?;
    }
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(all(target_os = "linux", feature = "optee"))]
fn open_production_transport(ta_uuid: &str) -> Result<Arc<dyn TeeTransport>, Box<dyn std::error::Error>> {
    Ok(Arc::new(tz_signer_http::transport::optee::OpteeTransport::open_uuid(ta_uuid)?))
}

#[cfg(not(all(target_os = "linux", feature = "optee")))]
fn open_production_transport(_ta_uuid: &str) -> Result<Arc<dyn TeeTransport>, Box<dyn std::error::Error>> {
    Err("production binary requires Linux + `--features optee` (`/dev/tee0`); use library `InProcessTransport` in host tests".into())
}
