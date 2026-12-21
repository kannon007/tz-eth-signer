//! CLI arguments for `tz-signer-http` with proper `clap` 4 `ArgAction::Set` bool flags
//! supporting bare `--flag`, `--flag=true`, and `--flag=false`.

use std::path::PathBuf;

use clap::{ArgAction, Parser};

use crate::transport::DEFAULT_TA_UUID;

#[derive(Debug, Parser)]
#[command(
    name = "tz-signer-http",
    version,
    about = "TrustZone Web3Signer mTLS HTTP daemon (default BLS-only; V5 Clean-Slate PQ feature-gated)"
)]
pub struct HttpDaemonArgs {
    #[arg(long, default_value = "127.0.0.1:9000")]
    pub bind: String,
    #[arg(long, default_value = "127.0.0.1:9443")]
    pub admin_bind: String,
    #[arg(long, default_value = "/var/lib/tz-signer/witness-cache")]
    pub cache_dir: PathBuf,
    #[arg(long)]
    pub tls_cert: Option<PathBuf>,
    #[arg(long)]
    pub tls_key: Option<PathBuf>,
    #[arg(long)]
    pub tls_client_ca: Option<PathBuf>,
    #[arg(long)]
    pub tls_admin_client_ca: Option<PathBuf>,
    #[arg(
        long,
        default_value_t = false,
        default_missing_value = "true",
        num_args = 0..=1,
        action = ArgAction::Set
    )]
    pub enable_admin_http: bool,
    #[cfg(feature = "experimental-suites")]
    #[arg(
        long,
        default_value_t = false,
        default_missing_value = "true",
        num_args = 0..=1,
        action = ArgAction::Set
    )]
    pub enable_v25_dev_routes: bool,
    #[arg(
        long,
        default_value_t = true,
        default_missing_value = "true",
        num_args = 0..=1,
        action = ArgAction::Set
    )]
    pub enable_metrics: bool,
    #[arg(
        long,
        default_value_t = false,
        default_missing_value = "true",
        num_args = 0..=1,
        action = ArgAction::Set
    )]
    pub allow_insecure_remote_http: bool,
    #[arg(long, default_value = DEFAULT_TA_UUID)]
    pub ta_uuid: String,
    #[arg(long, default_value_t = 0)]
    pub coalesce_ms: u64,
    #[arg(long)]
    pub rayon_threads: Option<usize>,
}
