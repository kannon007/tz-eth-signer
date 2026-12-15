//! Hardened `rustls` mutual TLS (`WebPkiClientVerifier`, ALPN `h2` + `http/1.1`)
//! and strict non-loopback plaintext refusal policy.

use std::fmt;
use std::fs;
use std::io::{BufReader, Cursor};
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;

use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct TlsError(pub String);

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TLS error: {}", self.0)
    }
}

impl std::error::Error for TlsError {}

#[derive(Debug, Clone)]
pub struct TlsServerPaths {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub client_ca_path: Option<PathBuf>,
}

pub fn build_server_config_from_files(
    paths: &TlsServerPaths,
) -> Result<Arc<ServerConfig>, TlsError> {
    let cert_pem = fs::read(&paths.cert_path)
        .map_err(|e| TlsError(format!("read cert '{}': {e}", paths.cert_path.display())))?;
    let key_pem = Zeroizing::new(
        fs::read(&paths.key_path)
            .map_err(|e| TlsError(format!("read key '{}': {e}", paths.key_path.display())))?,
    );
    let ca_pem = match &paths.client_ca_path {
        Some(p) => Some(fs::read(p).map_err(|e| TlsError(format!("read ca '{}': {e}", p.display())))?),
        None => None,
    };
    build_server_config_from_pem(&cert_pem, &key_pem, ca_pem.as_deref())
}

/// Builds a `rustls::ServerConfig` pinned to `ring`, advertising both `h2` and `http/1.1`,
/// and enforcing strict mTLS (`WebPkiClientVerifier`) whenever `client_ca_pem` is provided.
pub fn build_server_config_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: Option<&[u8]>,
) -> Result<Arc<ServerConfig>, TlsError> {
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(cert_pem))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsError(format!("invalid server cert PEM: {e}")))?;
    if certs.is_empty() {
        return Err(TlsError("server cert PEM is empty".into()));
    }
    let mut key_reader = Cursor::new(key_pem);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| TlsError(format!("invalid server key PEM: {e}")))?
        .ok_or_else(|| TlsError("server key PEM contains no private key".into()))?;
    if rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| TlsError(format!("trailing server key PEM error: {e}")))?
        .is_some()
    {
        return Err(TlsError("server key PEM contains multiple private keys".into()));
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError(format!("TLS protocol version config failed: {e}")))?;

    let mut cfg = if let Some(ca_pem) = client_ca_pem {
        let ca_certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut BufReader::new(ca_pem))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| TlsError(format!("invalid client CA PEM: {e}")))?;
        if ca_certs.is_empty() {
            return Err(TlsError("client CA PEM is empty".into()));
        }
        let mut roots = RootCertStore::empty();
        let (added, ignored) = roots.add_parsable_certificates(ca_certs);
        if added == 0 || ignored > 0 {
            return Err(TlsError(format!(
                "client CA PEM validation failed (added={added}, ignored={ignored})"
            )));
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|e| TlsError(format!("mTLS client verifier build failed: {e}")))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| TlsError(format!("invalid server cert/key pair: {e}")))?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| TlsError(format!("invalid server cert/key pair: {e}")))?
    };

    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Strictly refuses non-loopback binds without mutual TLS unless explicitly overridden for dev/QEMU.
/// Returns the validated resolved `SocketAddr`s so callers bind them directly (no double-DNS TOCTOU).
pub fn validate_bind_policy(
    bind_addr: &str,
    mtls_enabled: bool,
    allow_insecure_remote_http: bool,
) -> Result<Vec<SocketAddr>, TlsError> {
    if let Ok(sock) = bind_addr.parse::<SocketAddr>() {
        validate_socket_addr_policy(sock, mtls_enabled, allow_insecure_remote_http)?;
        return Ok(vec![sock]);
    }
    let resolved: Vec<SocketAddr> = bind_addr
        .to_socket_addrs()
        .map_err(|e| TlsError(format!("resolve bind '{bind_addr}': {e}")))?
        .collect();
    if resolved.is_empty() {
        return Err(TlsError(format!("bind '{bind_addr}' resolved to no addresses")));
    }
    for &sock in &resolved {
        validate_socket_addr_policy(sock, mtls_enabled, allow_insecure_remote_http)?;
    }
    Ok(resolved)
}

pub fn validate_socket_addr_policy(
    addr: SocketAddr,
    mtls_enabled: bool,
    allow_insecure_remote_http: bool,
) -> Result<(), TlsError> {
    if !addr.ip().is_loopback() && !mtls_enabled && !allow_insecure_remote_http {
        return Err(TlsError(format!(
            "refusing plaintext non-loopback bind {addr} without mTLS (--tls-cert, --tls-key, --tls-client-ca)"
        )));
    }
    Ok(())
}
