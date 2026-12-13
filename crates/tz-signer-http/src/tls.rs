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
        write!(f, "TLS configuration error: {}", self.0)
    }
}

impl std::error::Error for TlsError {}

/// File paths for native `rustls` TLS / mutual TLS (mTLS) server configuration.
#[derive(Debug, Clone)]
pub struct TlsServerPaths {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    /// When `Some`, strict mutual TLS (mTLS) is enforced: clients MUST present a certificate
    /// chaining to a trusted CA in this PEM bundle during the TLS handshake.
    pub client_ca_path: Option<PathBuf>,
}

/// Loads PEM files from disk (zeroizing raw private key bytes immediately after parsing)
/// and constructs a hardened `rustls::ServerConfig` backed by `ring`.
pub fn build_server_config_from_files(
    paths: &TlsServerPaths,
) -> Result<Arc<ServerConfig>, TlsError> {
    let cert_pem = fs::read(&paths.cert_path).map_err(|e| {
        TlsError(format!(
            "failed to read --tls-cert '{}': {e}",
            paths.cert_path.display()
        ))
    })?;
    // CR2-01: Hold raw private key PEM bytes in `Zeroizing<Vec<u8>>` so every exit path scrubs RAM.
    let key_pem = Zeroizing::new(fs::read(&paths.key_path).map_err(|e| {
        TlsError(format!(
            "failed to read --tls-key '{}': {e}",
            paths.key_path.display()
        ))
    })?);
    let client_ca_pem = match &paths.client_ca_path {
        Some(ca_path) => Some(fs::read(ca_path).map_err(|e| {
            TlsError(format!(
                "failed to read --tls-client-ca '{}': {e}",
                ca_path.display()
            ))
        })?),
        None => None,
    };

    build_server_config_from_pem(&cert_pem, &key_pem, client_ca_pem.as_deref())
}

/// Constructs a hardened `rustls::ServerConfig` from in-memory PEM byte slices.
///
/// Security invariants:
/// - Explicitly pins `rustls::crypto::ring::default_provider()` (TLS 1.3 + forward-secret AEAD TLS 1.2).
/// - Fails closed on empty certificate chains, missing/ambiguous private keys, or invalid CA certs.
/// - When `client_ca_pem` is `Some`, enforces strict mutual TLS (`WebPkiClientVerifier`) during the
///   TLS handshake so missing or untrusted client certificates are rejected before any HTTP bytes
///   are parsed.
/// - Advertises ALPN `http/1.1` matching the HTTP/1.1 remote-signing-api server.
pub fn build_server_config_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: Option<&[u8]>,
) -> Result<Arc<ServerConfig>, TlsError> {
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(cert_pem))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsError(format!("invalid server certificate PEM: {e}")))?;
    if certs.is_empty() {
        return Err(TlsError(
            "server certificate PEM contains no certificates".to_string(),
        ));
    }

    // CR2-01: Use zero-copy `Cursor::new(key_pem)` (never `BufReader`, which would copy plaintext
    // private key bytes into an unzeroized 8 KiB heap buffer), and fail closed on trailing PEM errors.
    let mut key_reader = Cursor::new(key_pem);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| TlsError(format!("invalid server private key PEM: {e}")))?
        .ok_or_else(|| TlsError("server private key PEM contains no private key".to_string()))?;
    match rustls_pemfile::private_key(&mut key_reader) {
        Ok(None) => {}
        Ok(Some(_)) => {
            return Err(TlsError(
                "server private key PEM contains multiple private keys (ambiguous)".to_string(),
            ));
        }
        Err(e) => {
            return Err(TlsError(format!(
                "corrupted trailing data in server private key PEM: {e}"
            )));
        }
    }

    // Explicitly pin audited `ring` provider (100% permissive license, clean AArch64 + MSVC builds
    // without aws-lc-sys cmake/nasm toolchain requirements).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError(format!("failed to configure TLS protocol versions: {e}")))?;

    let mut cfg = if let Some(ca_pem) = client_ca_pem {
        let ca_certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut BufReader::new(ca_pem))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| TlsError(format!("invalid client CA PEM: {e}")))?;
        if ca_certs.is_empty() {
            return Err(TlsError(
                "client CA PEM contains no certificates".to_string(),
            ));
        }
        let mut root_store = RootCertStore::empty();
        let (added, ignored) = root_store.add_parsable_certificates(ca_certs);
        if added == 0 || ignored > 0 {
            return Err(TlsError(format!(
                "client CA PEM failed strict validation (added={added}, ignored={ignored})"
            )));
        }
        let client_verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider)
                .build()
                .map_err(|e| TlsError(format!("failed to build mTLS client verifier: {e}")))?;
        builder
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(certs, key)
            .map_err(|e| TlsError(format!("invalid server certificate/key pair: {e}")))?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| TlsError(format!("invalid server certificate/key pair: {e}")))?
    };

    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Validates bind address policy BEFORE calling `TcpListener::bind`:
/// refuses any non-loopback bind address unless strict mutual TLS (`mtls_enabled`) is active
/// or the operator explicitly passed `--allow-insecure-remote-http` (dev/QEMU SLIRP only).
pub fn validate_bind_policy(
    bind_addr: &str,
    mtls_enabled: bool,
    allow_insecure_remote_http: bool,
) -> Result<(), TlsError> {
    if let Ok(sock) = bind_addr.parse::<SocketAddr>() {
        return validate_bound_addr_policy(sock, mtls_enabled, allow_insecure_remote_http);
    }
    let resolved: Vec<SocketAddr> = bind_addr
        .to_socket_addrs()
        .map_err(|e| TlsError(format!("failed to resolve bind address '{bind_addr}': {e}")))?
        .collect();
    if resolved.is_empty() {
        return Err(TlsError(format!(
            "bind address '{bind_addr}' resolved to no socket addresses"
        )));
    }
    for addr in resolved {
        validate_bound_addr_policy(addr, mtls_enabled, allow_insecure_remote_http)?;
    }
    Ok(())
}

/// Validates a concrete bound `SocketAddr` against the non-loopback mTLS policy.
pub fn validate_bound_addr_policy(
    local_addr: SocketAddr,
    mtls_enabled: bool,
    allow_insecure_remote_http: bool,
) -> Result<(), TlsError> {
    if !local_addr.ip().is_loopback() && !mtls_enabled && !allow_insecure_remote_http {
        return Err(TlsError(format!(
            "refusing to bind non-loopback address {local_addr} without mutual TLS (--tls-cert, --tls-key, --tls-client-ca); pass --allow-insecure-remote-http ONLY for local dev/QEMU SLIRP"
        )));
    }
    Ok(())
}
