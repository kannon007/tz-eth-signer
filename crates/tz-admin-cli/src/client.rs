//! `ureq` + `rustls` mTLS HTTP client transport, optional direct `/dev/tee0` OP-TEE transport,
//! safe secret input loading (`env:`, `file:`, `@`, stdin — NEVER raw CLI argv), and atomic 0600 writes.

use std::fs::{self, File};
use std::io::{BufReader, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tz_signer_http::transport::{TeeError, TeeTransport};
use tz_signer_wire::{
    decode_frame, ValidatorSlotId, XmssWitness, CMD_ADMIN, CMD_DERIVE_R0,
    CMD_EXPORT_PUBLIC_LEAVES, CMD_FINALIZE_TREE, CMD_GET_PUBKEYS, CMD_GET_STATUS, CMD_INIT,
};
use zeroize::Zeroizing;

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

impl UreqAdminTransport {
    pub fn new(base_url: &str, tls: &TlsClientPaths) -> Result<Self, String> {
        let base_url = base_url.trim().trim_end_matches('/').to_string();
        let mut builder = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            .timeout(Duration::from_secs(120));
        if base_url.starts_with("https://") {
            let cfg = build_rustls_client_config(tls)?;
            builder = builder.tls_config(cfg);
        } else if !base_url.starts_with("http://") {
            return Err(format!("unsupported URL scheme '{base_url}' (expected http:// or https://)"));
        } else if tls.ca_cert.is_some() || tls.client_cert.is_some() || tls.client_key.is_some() {
            return Err("TLS flags (--ca-cert/--client-cert/--client-key) require an https:// URL".into());
        }
        Ok(Self { base_url, agent: builder.build() })
    }

    /// Fetches a pre-warmed `XmssWitness` from the daemon's disk cache (`/api/v1/tz/witness/{slot}/{leaf}`).
    pub fn fetch_witness(&self, slot_id: ValidatorSlotId, leaf_index: u32) -> Result<XmssWitness, String> {
        let url = format!("{}/api/v1/tz/witness/{}/{}", self.base_url, slot_id.0, leaf_index);
        let resp = self.agent.get(&url).call().map_err(|e| format!("GET {url}: {e}"))?;
        let mut buf = Vec::new();
        resp.into_reader().take(64 * 1024).read_to_end(&mut buf).map_err(|e| e.to_string())?;
        decode_frame(&buf).map_err(|e| format!("decode witness failed: {e}"))
    }

    fn cmd_endpoint(&self, cmd_id: u32) -> Result<(&'static str, String), TeeError> {
        let (method, path) = match cmd_id {
            CMD_GET_STATUS => ("GET", "/api/v1/tz/status"),
            CMD_GET_PUBKEYS => ("GET", "/api/v1/tz/pubkeys"),
            CMD_INIT => ("POST", "/api/v1/tz/init"),
            CMD_ADMIN => ("POST", "/api/v1/tz/admin"),
            CMD_EXPORT_PUBLIC_LEAVES => ("POST", "/api/v1/tz/export-leaves"),
            CMD_FINALIZE_TREE => ("POST", "/api/v1/tz/finalize-tree"),
            CMD_DERIVE_R0 => ("POST", "/api/v1/tz/derive-r0"),
            other => return Err(TeeError(format!("unsupported HTTP proxy cmd 0x{other:04x}"))),
        };
        Ok((method, format!("{}{path}", self.base_url)))
    }
}

impl TeeTransport for UreqAdminTransport {
    fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
        let (method, url) = self.cmd_endpoint(cmd_id)?;
        let resp = match method {
            "GET" => self.agent.get(&url).call(),
            _ => self
                .agent
                .post(&url)
                .set("Content-Type", "application/octet-stream")
                .send_bytes(input_frame),
        }
        .map_err(|e| TeeError(format!("HTTP {method} {url} failed: {e}")))?;

        let mut out = Vec::new();
        resp.into_reader()
            .take(2 * 1024 * 1024)
            .read_to_end(&mut out)
            .map_err(|e| TeeError(format!("read HTTP response failed: {e}")))?;
        Ok(out)
    }
}

pub fn build_rustls_client_config(tls: &TlsClientPaths) -> Result<Arc<ClientConfig>, String> {
    let ca_path = tls
        .ca_cert
        .as_ref()
        .ok_or_else(|| "https:// requires --ca-cert <pem> (pinned server CA)".to_string())?;
    let ca_pem = fs::read(ca_path).map_err(|e| format!("read --ca-cert: {e}"))?;
    let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(&ca_pem[..]))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid --ca-cert PEM: {e}"))?;
    let mut roots = RootCertStore::empty();
    let (added, ignored) = roots.add_parsable_certificates(ca_certs);
    if added == 0 || ignored > 0 {
        return Err(format!("invalid CA bundle (added={added}, ignored={ignored})"));
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol versions: {e}"))?
        .with_root_certificates(roots);

    let cfg = match (&tls.client_cert, &tls.client_key) {
        (Some(cert_p), Some(key_p)) => {
            let cert_pem = fs::read(cert_p).map_err(|e| format!("read --client-cert: {e}"))?;
            let key_pem = Zeroizing::new(fs::read(key_p).map_err(|e| format!("read --client-key: {e}"))?);
            let certs: Vec<CertificateDer<'static>> =
                rustls_pemfile::certs(&mut BufReader::new(&cert_pem[..]))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| format!("invalid --client-cert PEM: {e}"))?;
            let key: PrivateKeyDer<'static> =
                rustls_pemfile::private_key(&mut Cursor::new(key_pem.as_slice()))
                    .map_err(|e| format!("invalid --client-key PEM: {e}"))?
                    .ok_or_else(|| "no private key in --client-key PEM".to_string())?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| format!("client mTLS cert/key invalid: {e}"))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => return Err("--client-cert and --client-key must be specified together".into()),
    };
    Ok(Arc::new(cfg))
}

/// Reads secret text ONLY from `env:<VAR>`, `file:<PATH>`, `@<PATH>`, or `-`/`stdin`
/// (refuses raw secrets passed directly on argv so `ps` / shell history never capture keys).
pub fn load_secret_string(spec: &str, label: &str) -> Result<Zeroizing<String>, String> {
    let raw = if let Some(var) = spec.strip_prefix("env:") {
        std::env::var(var).map_err(|_| format!("{label}: env var '{var}' not set"))?
    } else if let Some(path) = spec.strip_prefix("file:").or_else(|| spec.strip_prefix('@')) {
        fs::read_to_string(path).map_err(|e| format!("{label}: read '{path}': {e}"))?
    } else if spec == "-" || spec == "stdin" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s).map_err(|e| format!("{label}: stdin: {e}"))?;
        s
    } else {
        return Err(format!(
            "{label}: raw secrets on CLI argv are forbidden; use env:<VAR>, file:<PATH>, @<PATH>, or -"
        ));
    };
    Ok(Zeroizing::new(raw.trim_end_matches(&['\r', '\n'][..]).to_string()))
}

pub fn load_secret_hex32(spec: &str, label: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let s = load_secret_string(spec, label)?;
    let stripped = s.trim().strip_prefix("0x").or_else(|| s.trim().strip_prefix("0X")).unwrap_or(s.trim());
    if stripped.len() != 64 {
        return Err(format!("{label}: expected 32-byte hex (64 chars), got {}", stripped.len()));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(stripped, out.as_mut()).map_err(|e| format!("{label}: invalid hex: {e}"))?;
    Ok(out)
}

/// Atomically writes sensitive files with `0600` permissions on Unix.
pub fn write_private_file_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir '{}': {e}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    {
        let mut f = create_private_file(&tmp)?;
        f.write_all(data).map_err(|e| format!("write '{}': {e}", tmp.display()))?;
        f.sync_all().map_err(|e| format!("fsync '{}': {e}", tmp.display()))?;
    }
    if let Err(e) = fs::rename(&tmp, path) {
        #[cfg(windows)]
        {
            let _ = fs::remove_file(path);
            if fs::rename(&tmp, path).is_ok() {
                return Ok(());
            }
        }
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename '{}' -> '{}': {e}", tmp.display(), path.display()));
    }
    Ok(())
}

fn create_private_file(path: &Path) -> Result<File, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("create '{}': {e}", path.display()))
    }
    #[cfg(not(unix))]
    {
        File::create(path).map_err(|e| format!("create '{}': {e}", path.display()))
    }
}
