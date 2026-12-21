//! P2-3 Dual-Tier Admin mTLS Security Boundary:
//! - Dedicated `--admin-bind` listener for `/api/v1/tz/*` routes.
//! - Absolute ban on plaintext admin HTTP (even on loopback or with `--allow-insecure-remote-http`).
//! - Mandatory distinct `--tls-admin-client-ca` vs `--tls-client-ca` (path, canonical path, and DER bytes).
//! - Mandatory distinct `--admin-bind` vs `--bind` socket addresses.

use std::fs;
use std::io::BufReader;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;

use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::CertificateDer;

use crate::tls::{build_server_config_from_files, TlsError, TlsServerPaths};

/// Startup policy parameters for the dedicated `/api/v1/tz/*` Admin mTLS listener.
#[derive(Debug, Clone)]
pub struct AdminTlsPolicyInput<'a> {
    pub consensus_bind: &'a str,
    pub consensus_addrs: &'a [SocketAddr],
    pub admin_bind: &'a str,
    pub tls_cert: Option<&'a Path>,
    pub tls_key: Option<&'a Path>,
    pub consensus_client_ca: Option<&'a Path>,
    pub admin_client_ca: Option<&'a Path>,
    /// Explicitly ignored by the Admin listener: plaintext admin HTTP is unconditionally banned.
    pub allow_insecure_remote_http: bool,
}

/// Validated admin listener bind addresses and mandatory mTLS `ServerConfig`.
pub struct ValidatedAdminListener {
    pub bind_addrs: Vec<SocketAddr>,
    pub tls_config: Arc<ServerConfig>,
}

/// Parses and validates all PEM certificates from `ca_pem`, returning their canonical DER encodings.
pub fn parse_ca_ders(ca_pem: &[u8], label: &str) -> Result<Vec<Vec<u8>>, TlsError> {
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(ca_pem))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsError(format!("invalid {label} PEM: {e}")))?;
    if certs.is_empty() {
        return Err(TlsError(format!("{label} PEM is empty")));
    }
    let ders: Vec<Vec<u8>> = certs.iter().map(|c| c.as_ref().to_vec()).collect();
    let mut roots = RootCertStore::empty();
    let (added, ignored) = roots.add_parsable_certificates(certs);
    if added == 0 || ignored > 0 {
        return Err(TlsError(format!(
            "{label} PEM validation failed (added={added}, ignored={ignored})"
        )));
    }
    Ok(ders)
}

/// Rejects identical or overlapping consensus vs admin CA PEMs by comparing both raw bytes and
/// every parsed DER certificate (blocks copied files and overlapping CA bundles).
pub fn ensure_distinct_ca_pems(
    consensus_ca_pem: &[u8],
    admin_ca_pem: &[u8],
) -> Result<(), TlsError> {
    let cons_ders = parse_ca_ders(consensus_ca_pem, "consensus client CA")?;
    let admin_ders = parse_ca_ders(admin_ca_pem, "admin client CA")?;
    if consensus_ca_pem == admin_ca_pem || admin_ders.iter().any(|a| cons_ders.contains(a)) {
        return Err(TlsError(
            "refusing admin listener: --tls-admin-client-ca must be distinct from --tls-client-ca \
             (matched certificate DER bytes)"
                .into(),
        ));
    }
    Ok(())
}

/// Rejects identical consensus vs admin CA files across raw paths, canonicalized paths (symlinks /
/// relative paths), and actual parsed PEM/DER certificate bytes.
pub fn ensure_distinct_ca_files(
    consensus_ca_path: &Path,
    admin_ca_path: &Path,
) -> Result<(), TlsError> {
    if consensus_ca_path == admin_ca_path {
        return Err(TlsError(
            "refusing admin listener: --tls-admin-client-ca path equals --tls-client-ca".into(),
        ));
    }
    let cons_canon = fs::canonicalize(consensus_ca_path).map_err(|e| {
        TlsError(format!(
            "canonicalize consensus client CA '{}': {e}",
            consensus_ca_path.display()
        ))
    })?;
    let admin_canon = fs::canonicalize(admin_ca_path).map_err(|e| {
        TlsError(format!(
            "canonicalize admin client CA '{}': {e}",
            admin_ca_path.display()
        ))
    })?;
    if cons_canon == admin_canon {
        return Err(TlsError(
            "refusing admin listener: --tls-admin-client-ca resolves to the same file as --tls-client-ca"
                .into(),
        ));
    }
    let cons_pem = fs::read(&cons_canon).map_err(|e| {
        TlsError(format!("read consensus client CA '{}': {e}", cons_canon.display()))
    })?;
    let admin_pem = fs::read(&admin_canon)
        .map_err(|e| TlsError(format!("read admin client CA '{}': {e}", admin_canon.display())))?;
    ensure_distinct_ca_pems(&cons_pem, &admin_pem)
}

fn addrs_collide(a: SocketAddr, b: SocketAddr) -> bool {
    if a == b {
        return true;
    }
    a.port() != 0
        && a.port() == b.port()
        && a.is_ipv4() == b.is_ipv4()
        && (a.ip().is_unspecified() || b.ip().is_unspecified())
}

/// Resolves `--admin-bind` and rejects any address collision with `--bind`.
pub fn resolve_distinct_admin_addrs(
    consensus_bind: &str,
    consensus_addrs: &[SocketAddr],
    admin_bind: &str,
) -> Result<Vec<SocketAddr>, TlsError> {
    let admin_trimmed = admin_bind.trim();
    if admin_trimmed.is_empty() {
        return Err(TlsError("--admin-bind must not be empty".into()));
    }
    if consensus_bind.trim() == admin_trimmed {
        return Err(TlsError(format!(
            "refusing admin listener: --admin-bind '{admin_trimmed}' collides with --bind"
        )));
    }
    let admin_addrs: Vec<SocketAddr> = if let Ok(sock) = admin_trimmed.parse::<SocketAddr>() {
        vec![sock]
    } else {
        admin_trimmed
            .to_socket_addrs()
            .map_err(|e| TlsError(format!("resolve admin bind '{admin_trimmed}': {e}")))?
            .collect()
    };
    if admin_addrs.is_empty() {
        return Err(TlsError(format!(
            "admin bind '{admin_trimmed}' resolved to no addresses"
        )));
    }
    for &admin_addr in &admin_addrs {
        if consensus_addrs.iter().any(|&c| addrs_collide(c, admin_addr)) {
            return Err(TlsError(format!(
                "refusing admin listener: --admin-bind {admin_addr} collides with consensus --bind"
            )));
        }
    }
    Ok(admin_addrs)
}

/// Validates P2-3 dual-tier Admin mTLS policy and builds the dedicated admin `ServerConfig`.
pub fn validate_and_build_admin_listener(
    input: &AdminTlsPolicyInput<'_>,
) -> Result<ValidatedAdminListener, TlsError> {
    let _plaintext_override_explicitly_ignored = input.allow_insecure_remote_http;
    let (Some(cert_path), Some(key_path), Some(admin_ca_path)) =
        (input.tls_cert, input.tls_key, input.admin_client_ca)
    else {
        return Err(TlsError(
            "refusing --enable-admin-http without mandatory mTLS \
             (--tls-cert, --tls-key, --tls-admin-client-ca); plaintext admin HTTP is forbidden \
             even on loopback or with --allow-insecure-remote-http"
                .into(),
        ));
    };

    let bind_addrs = resolve_distinct_admin_addrs(
        input.consensus_bind,
        input.consensus_addrs,
        input.admin_bind,
    )?;

    if let Some(cons_ca_path) = input.consensus_client_ca {
        ensure_distinct_ca_files(cons_ca_path, admin_ca_path)?;
    }

    let tls_config = build_server_config_from_files(&TlsServerPaths {
        cert_path: cert_path.to_path_buf(),
        key_path: key_path.to_path_buf(),
        client_ca_path: Some(admin_ca_path.to_path_buf()),
    })?;

    Ok(ValidatedAdminListener { bind_addrs, tls_config })
}
