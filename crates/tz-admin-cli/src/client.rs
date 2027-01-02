//! `ureq` + `rustls` mTLS HTTP client transport (zero redirects), optional direct `/dev/tee0`
//! OP-TEE transport, safe in-place-zeroized secret loading, and `O_EXCL` + parent-dir `fsync` atomic 0600 writes.

use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tz_signer_http::transport::{TeeError, TeeTransport};
use tz_signer_wire::{CMD_ADMIN, CMD_GET_PUBKEYS, CMD_GET_STATUS, CMD_INIT};
#[cfg(feature = "experimental-suites")]
use tz_signer_wire::{
    CMD_ADMIN_V25, CMD_EIP8559_EXPORT_V25, CMD_EIP8559_IMPORT_V25, CMD_EXPORT_LEVEL10_ROOTS_V25,
    CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, CMD_FINALIZE_BATCH_V25, CMD_FINALIZE_TREE_V25,
    CMD_GENERATE_VALIDATOR_V25, CMD_GET_FROZEN_BUNDLE_V25, CMD_GET_PUBKEYS_V25, CMD_INIT_V25,
    CMD_SIGN_BATCH_V25, CMD_SIGN_V25, CMD_STATUS_V25,
};
use zeroize::Zeroizing;

static PRIVATE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Default)]
pub struct TlsClientPaths {
    pub ca_cert: Option<PathBuf>,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
}

/// Mature `ureq` + `rustls` (pinned `ring`) mTLS HTTP/HTTPS transport for `tz-signer-http`.
pub struct UreqAdminTransport {
    base_url: String,
    agent: ureq::Agent,
}

#[cfg(feature = "experimental-suites")]
fn v25_cmd_route(cmd_id: u32) -> Option<(&'static str, &'static str)> {
    Some(match cmd_id {
        CMD_INIT_V25 => ("POST", "/api/v1/tz/v25/init"),
        CMD_ADMIN_V25 => ("POST", "/api/v1/tz/v25/admin"),
        CMD_STATUS_V25 => ("GET", "/api/v1/tz/v25/status"),
        CMD_GET_PUBKEYS_V25 => ("GET", "/api/v1/tz/v25/pubkeys"),
        CMD_GENERATE_VALIDATOR_V25 => ("POST", "/api/v1/tz/v25/generate"),
        CMD_FINALIZE_TREE_V25 => ("POST", "/api/v1/tz/v25/finalize-tree"),
        CMD_FINALIZE_BATCH_V25 => ("POST", "/api/v1/tz/v25/finalize-batch"),
        CMD_SIGN_BATCH_V25 => ("POST", "/api/v1/tz/v25/sign-batch"),
        CMD_SIGN_V25 => ("POST", "/api/v1/tz/v25/sign"),
        CMD_EIP8559_EXPORT_V25 => ("POST", "/api/v1/tz/v25/eip8559/export"),
        CMD_EIP8559_IMPORT_V25 => ("POST", "/api/v1/tz/v25/eip8559/import"),
        CMD_EXPORT_LEVEL10_ROOTS_V25 => ("POST", "/api/v1/tz/v25/export-level10-roots"),
        CMD_GET_FROZEN_BUNDLE_V25 => ("GET", "/api/v1/tz/v25/eip8559/frozen-bundle"),
        CMD_EXPORT_VRF_LEVEL10_ROOTS_V25 => ("POST", "/api/v1/tz/v25/export-vrf-level10-roots"),
        _ => return None,
    })
}

impl UreqAdminTransport {
    pub fn new(base_url: &str, tls: &TlsClientPaths) -> Result<Self, String> {
        let base_url = base_url.trim().trim_end_matches('/').to_string();
        let mut builder = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_secs(15))
            .timeout(Duration::from_secs(120));
        if base_url.starts_with("https://") {
            builder = builder.tls_config(build_rustls_client_config(tls)?);
        } else if !base_url.starts_with("http://") {
            let safe = crate::diag::sanitize_url_arg(&base_url);
            return Err(format!("unsupported URL scheme '{safe}' (expected http:// or https://)"));
        } else if tls.ca_cert.is_some() || tls.client_cert.is_some() || tls.client_key.is_some() {
            return Err("TLS flags (--ca-cert/--client-cert/--client-key) require an https:// URL".into());
        }
        Ok(Self { base_url, agent: builder.build() })
    }

    fn cmd_endpoint(&self, cmd_id: u32) -> Result<(&'static str, String), TeeError> {
        let route = match cmd_id {
            CMD_GET_STATUS => Some(("GET", "/api/v1/tz/status")),
            CMD_GET_PUBKEYS => Some(("GET", "/api/v1/tz/pubkeys")),
            CMD_INIT => Some(("POST", "/api/v1/tz/init")),
            CMD_ADMIN => Some(("POST", "/api/v1/tz/admin")),
            _ => {
                #[cfg(feature = "experimental-suites")]
                { v25_cmd_route(cmd_id) }
                #[cfg(not(feature = "experimental-suites"))]
                { None }
            }
        };
        let (method, path) = route.ok_or_else(|| TeeError(format!("unsupported HTTP proxy cmd 0x{cmd_id:04x}")))?;
        Ok((method, format!("{}{path}", self.base_url)))
    }
}

impl TeeTransport for UreqAdminTransport {
    fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
        let (method, url) = self.cmd_endpoint(cmd_id)?;
        let resp = match method {
            "GET" => self.agent.get(&url).call(),
            _ => self.agent.post(&url).set("Content-Type", "application/octet-stream").send_bytes(input_frame),
        }
        .map_err(|e| TeeError(format!(
            "HTTP {method} {} failed: {}",
            crate::diag::sanitize_url_arg(&url),
            crate::diag::redact_urls_in_text(&e.to_string()),
        )))?;
        let mut out = Vec::new();
        resp.into_reader().take(2 * 1024 * 1024).read_to_end(&mut out)
            .map_err(|e| TeeError(crate::diag::redact_urls_in_text(&format!("read HTTP response failed: {e}"))))?;
        Ok(out)
    }
}

pub fn build_rustls_client_config(tls: &TlsClientPaths) -> Result<Arc<ClientConfig>, String> {
    let ca_path = tls.ca_cert.as_ref().ok_or("https:// requires --ca-cert <pem> (pinned server CA)")?;
    let ca_pem = fs::read(ca_path).map_err(|e| format!("read --ca-cert: {e}"))?;
    let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(&ca_pem[..]))
        .collect::<Result<Vec<_>, _>>().map_err(|e| format!("invalid --ca-cert PEM: {e}"))?;
    let mut roots = RootCertStore::empty();
    let (added, ignored) = roots.add_parsable_certificates(ca_certs);
    if added == 0 || ignored > 0 {
        return Err(format!("invalid CA bundle (added={added}, ignored={ignored})"));
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions().map_err(|e| format!("TLS protocol versions: {e}"))?
        .with_root_certificates(roots);
    let cfg = match (&tls.client_cert, &tls.client_key) {
        (Some(cert_p), Some(key_p)) => {
            let cert_pem = fs::read(cert_p).map_err(|e| format!("read --client-cert: {e}"))?;
            let key_pem = crate::secret_input::read_secret_file_bytes(key_p, "client-key")?;
            let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(&cert_pem[..]))
                .collect::<Result<Vec<_>, _>>().map_err(|e| format!("invalid --client-cert PEM: {e}"))?;
            let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut Cursor::new(key_pem.as_slice()))
                .map_err(|e| format!("invalid --client-key PEM: {e}"))?
                .ok_or("no private key in --client-key PEM")?;
            builder.with_client_auth_cert(certs, key).map_err(|e| format!("client mTLS cert/key invalid: {e}"))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => return Err("--client-cert and --client-key must be specified together".into()),
    };
    Ok(Arc::new(cfg))
}

/// Extracts the file path if a secret source spec uses `file:<PATH>` or `@<PATH>`.
pub fn secret_source_file_path(spec: &str) -> Option<PathBuf> {
    spec.strip_prefix("file:").or_else(|| spec.strip_prefix('@')).map(PathBuf::from)
}

/// Reads secret text ONLY from `env:<VAR>`, `file:<PATH>`, `@<PATH>`, or `-`/`stdin`
/// and trims trailing newlines in-place inside `Zeroizing<String>` (enforcing Unix 0600 perms on files).
pub fn load_secret_string(spec: &str, label: &str) -> Result<Zeroizing<String>, String> {
    if let Some(var) = spec.strip_prefix("env:") {
        let mut raw = Zeroizing::new(std::env::var(var).map_err(|_| format!("{label}: env var '{var}' not set"))?);
        while raw.ends_with(['\r', '\n']) { raw.pop(); }
        Ok(raw)
    } else if let Some(path) = spec.strip_prefix("file:").or_else(|| spec.strip_prefix('@')) {
        crate::secret_input::read_secret_file(Path::new(path), label)
    } else if spec == "-" || spec == "stdin" {
        crate::secret_input::read_secret_stdin(label)
    } else {
        Err(format!("{label}: raw secrets on CLI argv are forbidden; use env:<VAR>, file:<PATH>, @<PATH>, or -"))
    }
}

pub fn load_secret_hex32(spec: &str, label: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    crate::secret_input::decode_secret_hex32(&load_secret_string(spec, label)?, label)
}

struct TempFileGuard(Option<PathBuf>);
impl Drop for TempFileGuard {
    fn drop(&mut self) { if let Some(p) = self.0.take() { let _ = fs::remove_file(p); } }
}

#[cfg(unix)]
fn fsync_parent_dir(path: &Path) -> std::io::Result<()> {
    fs::File::open(path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new(".")))?.sync_all()
}
#[cfg(not(unix))]
fn fsync_parent_dir(_path: &Path) -> std::io::Result<()> { Ok(()) }

fn atomic_replace(tmp: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    for attempt in 0..5u8 {
        match fs::rename(tmp, dst) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && attempt < 4 => {
                std::thread::sleep(Duration::from_millis(10 * u64::from(attempt + 1)));
            }
            Err(e) => return Err(e),
        }
    }
    fs::rename(tmp, dst)?;
    fsync_parent_dir(dst)
}

fn unique_tmp_name(prefix: &str, base: &str, tag: &str) -> Result<String, String> {
    let mut rnd = [0u8; 8];
    getrandom::getrandom(&mut rnd).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let seq = PRIVATE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    Ok(format!("{prefix}{base}.{tag}.{}.{seq}.{}", std::process::id(), hex::encode(rnd)))
}

/// Pre-checks that `path` is a writable file destination without touching or overwriting `path`.
pub fn probe_private_file_writable(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() || path.file_name().is_none() {
        return Err(format!("invalid output file path '{}'", path.display()));
    }
    if path.is_dir() { return Err(format!("output path '{}' is a directory", path.display())); }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        return Err(format!("output parent directory '{}' does not exist or is not a directory", parent.display()));
    }
    let probe = parent.join(unique_tmp_name(".", path.file_name().and_then(|n| n.to_str()).unwrap_or("out"), "probe")?);
    let mut guard = TempFileGuard(Some(probe.clone()));
    drop(create_private_file_excl(&probe).map_err(|e| format!("output directory '{}' is not writable: {e}", parent.display()))?);
    fs::remove_file(&probe).map_err(|e| format!("remove writability probe '{}': {e}", probe.display()))?;
    guard.0 = None;
    Ok(())
}

/// Atomically writes sensitive files with `O_EXCL` + random temp suffix + mode `0600` on Unix + parent-dir `fsync`.
pub fn write_private_file_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir '{}': {e}", parent.display()))?;
    }
    let tmp = path.with_file_name(unique_tmp_name("", path.file_name().and_then(|n| n.to_str()).unwrap_or("secret"), "tmp")?);
    let mut guard = TempFileGuard(Some(tmp.clone()));
    {
        let mut f = create_private_file_excl(&tmp)?;
        f.write_all(data).map_err(|e| format!("write '{}': {e}", tmp.display()))?;
        f.sync_all().map_err(|e| format!("fsync '{}': {e}", tmp.display()))?;
    }
    atomic_replace(&tmp, path).map_err(|e| format!("rename '{}' -> '{}': {e}", tmp.display(), path.display()))?;
    guard.0 = None;
    Ok(())
}

fn create_private_file_excl(path: &Path) -> Result<File, String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    { use std::os::unix::fs::OpenOptionsExt; opts.mode(0o600); }
    opts.open(path).map_err(|e| format!("create '{}': {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_endpoint_maps_base_and_v25_routes_including_0x0017() {
        let tr = UreqAdminTransport::new("http://127.0.0.1:9443/", &TlsClientPaths::default()).unwrap();
        assert_eq!(tr.cmd_endpoint(CMD_GET_STATUS).unwrap(), ("GET", "http://127.0.0.1:9443/api/v1/tz/status".into()));
        assert_eq!(tr.cmd_endpoint(CMD_ADMIN).unwrap(), ("POST", "http://127.0.0.1:9443/api/v1/tz/admin".into()));
        assert!(tr.cmd_endpoint(0xFFFF).is_err());
        #[cfg(feature = "experimental-suites")]
        {
            assert_eq!(CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, 0x0017);
            assert_eq!(
                tr.cmd_endpoint(CMD_EXPORT_VRF_LEVEL10_ROOTS_V25).unwrap(),
                ("POST", "http://127.0.0.1:9443/api/v1/tz/v25/export-vrf-level10-roots".into())
            );
            assert_eq!(
                tr.cmd_endpoint(CMD_EXPORT_LEVEL10_ROOTS_V25).unwrap(),
                ("POST", "http://127.0.0.1:9443/api/v1/tz/v25/export-level10-roots".into())
            );
            assert_eq!(
                tr.cmd_endpoint(CMD_GET_FROZEN_BUNDLE_V25).unwrap(),
                ("GET", "http://127.0.0.1:9443/api/v1/tz/v25/eip8559/frozen-bundle".into())
            );
        }
    }
}
