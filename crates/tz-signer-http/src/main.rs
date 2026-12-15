#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tz_signer_http::pq_witness::WitnessCache;
use tz_signer_http::scheduler::GroupCommitScheduler;
use tz_signer_http::server::{build_router, serve_listener, HttpServerConfig};
use tz_signer_http::tls::{
    build_server_config_from_files, validate_bind_policy, TlsServerPaths,
};
use tz_signer_http::transport::{TeeTransport, DEFAULT_TA_UUID};

#[derive(Debug, Parser)]
#[command(name = "tz-signer-http", version, about = "V4 TrustZone Web3Signer + PQ leanXMSS/VRF mTLS HTTP daemon")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:9000")]
    bind: String,
    #[arg(long, default_value = "/var/lib/tz-signer/witness-cache")]
    cache_dir: PathBuf,
    #[arg(long)]
    tls_cert: Option<PathBuf>,
    #[arg(long)]
    tls_key: Option<PathBuf>,
    #[arg(long)]
    tls_client_ca: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    enable_admin_http: bool,
    #[arg(long, default_value_t = true)]
    enable_metrics: bool,
    #[arg(long, default_value_t = false)]
    allow_insecure_remote_http: bool,
    #[arg(long, default_value = DEFAULT_TA_UUID)]
    ta_uuid: String,
    #[arg(long, default_value_t = 0)]
    coalesce_ms: u64,
    #[arg(long)]
    rayon_threads: Option<usize>,
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("[tz-signer-http] error: {err}");
        process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if let Some(n) = args.rayon_threads {
        let _ = rayon::ThreadPoolBuilder::new().num_threads(n).build_global();
    }

    let tls_cfg = match (args.tls_cert, args.tls_key) {
        (Some(cert_path), Some(key_path)) => Some(build_server_config_from_files(&TlsServerPaths {
            cert_path,
            key_path,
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
    validate_bind_policy(&args.bind, mtls_enabled, args.allow_insecure_remote_http)?;

    let transport = open_production_transport(&args.ta_uuid)?;
    let witness = Arc::new(WitnessCache::new(&args.cache_dir)?);
    let scheduler = GroupCommitScheduler::spawn(
        transport,
        witness,
        Duration::from_millis(args.coalesce_ms),
    );
    let _ = scheduler.refresh_metadata().await;

    let router = build_router(
        scheduler,
        &HttpServerConfig {
            enable_admin_http: args.enable_admin_http,
            enable_metrics: args.enable_metrics,
            tls_server_config: tls_cfg.clone(),
        },
    );
    let listener = TcpListener::bind(&args.bind).await?;
    eprintln!(
        "[tz-signer-http] listening on {} (tls={}, mtls={}, admin_http={})",
        listener.local_addr()?,
        tls_cfg.is_some(),
        mtls_enabled,
        args.enable_admin_http
    );

    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = tx.send(true);
    });
    serve_listener(listener, router, tls_cfg, rx).await?;
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "optee"))]
fn open_production_transport(ta_uuid: &str) -> Result<Arc<dyn TeeTransport>, Box<dyn std::error::Error>> {
    Ok(Arc::new(tz_signer_http::transport::optee::OpteeTransport::open_uuid(ta_uuid)?))
}

#[cfg(not(all(target_os = "linux", feature = "optee")))]
fn open_production_transport(_ta_uuid: &str) -> Result<Arc<dyn TeeTransport>, Box<dyn std::error::Error>> {
    Err("production binary requires Linux + `--features optee` (`/dev/tee0`); use library `InProcessTransport` in host tests".into())
}
