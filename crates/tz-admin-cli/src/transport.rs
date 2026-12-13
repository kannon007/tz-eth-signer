use std::fs;
use std::io::{BufRead, BufReader, Cursor, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tz_signer_wire::{
    CMD_ADMIN, CMD_GET_PUBKEYS, CMD_GET_STATUS, CMD_INIT, CMD_SIGN_BATCH,
    MAX_ADMIN_EXPORT_RESPONSE_FRAMED_LEN, MAX_GET_PUBKEYS_RESPONSE_FRAMED_LEN,
    MAX_INIT_RESPONSE_FRAMED_LEN, MAX_SIGN_BATCH_RESPONSE_FRAMED_LEN,
    MAX_STATUS_RESPONSE_FRAMED_LEN, MAX_TA_ERROR_FRAMED_LEN,
};
use zeroize::Zeroizing;

/// Maximum cumulative HTTP response status + header bytes accepted from untrusted REE (`RT6-03` / `LR-FW-03`).
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
/// Maximum bytes permitted in a single chunked-encoding size/trailer line.
const MAX_CHUNK_LINE_BYTES: usize = 256;
/// Maximum HTTP response body accepted from `tz-signer-http` (1 MiB).
const MAX_HTTP_RESPONSE_BYTES: usize = 1024 * 1024;
/// Maximum incremental body read chunk size (64 KiB) to avoid eager pre-allocation OOM (`CR1-02`).
const HTTP_BODY_READ_CHUNK: usize = 64 * 1024;
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(60);

/// Transport-agnostic interface to dispatch framed TA commands (`CMD_INIT`, `CMD_ADMIN`,
/// `CMD_GET_STATUS`, `CMD_GET_PUBKEYS`) either over HTTPS+mTLS/HTTP or directly over `/dev/tee0`.
pub trait TaTransport {
    fn invoke_framed(&mut self, cmd_id: u32, input_framed: &[u8]) -> Result<Vec<u8>, String>;
}

/// Output buffer sizing per TA command derived strictly from `tz-signer-wire` constants (`RT4-02`).
pub const fn output_capacity_for_cmd(cmd_id: u32) -> usize {
    match cmd_id {
        CMD_INIT => {
            let cap = 4 * 1024;
            assert!(cap >= MAX_INIT_RESPONSE_FRAMED_LEN);
            cap
        }
        CMD_GET_STATUS => {
            let cap = 16 * 1024;
            assert!(cap >= MAX_STATUS_RESPONSE_FRAMED_LEN);
            cap
        }
        CMD_SIGN_BATCH => {
            let cap = 32 * 1024;
            assert!(cap >= MAX_SIGN_BATCH_RESPONSE_FRAMED_LEN);
            cap
        }
        CMD_GET_PUBKEYS => {
            let cap = 128 * 1024;
            assert!(cap >= MAX_GET_PUBKEYS_RESPONSE_FRAMED_LEN);
            cap
        }
        CMD_ADMIN => {
            let cap = 512 * 1024;
            assert!(cap >= MAX_ADMIN_EXPORT_RESPONSE_FRAMED_LEN);
            cap
        }
        _ => {
            let cap = 64 * 1024;
            assert!(cap >= MAX_TA_ERROR_FRAMED_LEN);
            cap
        }
    }
}

/// Optional TLS / mTLS client configuration for `HttpAdminClient`.
#[derive(Debug, Clone, Default)]
pub struct HttpTlsConfig {
    pub ca_cert_path: Option<PathBuf>,
    pub client_cert_path: Option<PathBuf>,
    pub client_key_path: Option<PathBuf>,
}

/// HTTP/1.1 + native `rustls` HTTPS/mTLS client for `tz-signer-http`.
pub struct HttpAdminClient {
    scheme_https: bool,
    host: String,
    port: u16,
    base_path: String,
    tls_config: Option<Arc<ClientConfig>>,
}

impl HttpAdminClient {
    /// Constructs an HTTP or HTTPS (+ optional mTLS) client from a base URL such as
    /// `http://127.0.0.1:9000`, `https://127.0.0.1:9443`, or `https://[::1]:9443`.
    pub fn new(base_url: &str, tls: &HttpTlsConfig) -> Result<Self, String> {
        let trimmed = base_url.trim().trim_end_matches('/');
        let (scheme_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(format!(
                "unsupported URL scheme in '{base_url}' (expected http:// or https://)"
            ));
        };

        let (authority, base_path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_string()),
            None => (rest, String::new()),
        };

        validate_url_component(authority, "URL authority")?;
        validate_url_component(&base_path, "URL path")?;
        let (host, port) = parse_authority(authority, if scheme_https { 443 } else { 80 })?;

        let tls_config = if scheme_https {
            Some(build_rustls_client_config(tls)?)
        } else {
            if tls.ca_cert_path.is_some()
                || tls.client_cert_path.is_some()
                || tls.client_key_path.is_some()
            {
                return Err(
                    "TLS options (--ca-cert/--client-cert/--client-key) require an https:// URL"
                        .to_string(),
                );
            }
            None
        };

        Ok(Self {
            scheme_https,
            host,
            port,
            base_path,
            tls_config,
        })
    }

    /// Formats `host:port` cleanly with RFC 3986 brackets around IPv6 literals (`RT6-03`).
    pub fn socket_addr_string(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Sends a raw HTTP/1.1 request and returns `(status_code, response_body)`.
    pub fn request(
        &self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>), String> {
        let full_path = if self.base_path.is_empty() {
            path.to_string()
        } else {
            format!("{}{}", self.base_path, path)
        };
        let host_header = self.socket_addr_string();

        let mut req_head = format!(
            "{method} {full_path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n"
        );
        if let Some(ct) = content_type {
            req_head.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        if !body.is_empty() || method == "POST" {
            req_head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req_head.push_str("\r\n");

        let tcp = connect_with_timeout(&host_header)?;
        tcp.set_read_timeout(Some(HTTP_IO_TIMEOUT))
            .map_err(|e| format!("failed to set socket read timeout: {e}"))?;
        tcp.set_write_timeout(Some(HTTP_IO_TIMEOUT))
            .map_err(|e| format!("failed to set socket write timeout: {e}"))?;

        if self.scheme_https {
            let cfg = self
                .tls_config
                .as_ref()
                .ok_or_else(|| "missing rustls ClientConfig".to_string())?;
            let server_name = ServerName::try_from(self.host.clone())
                .map_err(|e| format!("invalid TLS server name '{}': {e}", self.host))?;
            let conn = ClientConnection::new(Arc::clone(cfg), server_name)
                .map_err(|e| format!("rustls ClientConnection::new failed: {e}"))?;
            let mut stream = StreamOwned::new(conn, tcp);
            stream
                .write_all(req_head.as_bytes())
                .map_err(|e| format!("TLS write headers failed: {e}"))?;
            if !body.is_empty() {
                stream
                    .write_all(body)
                    .map_err(|e| format!("TLS write body failed: {e}"))?;
            }
            flush_retry_eintr(&mut stream).map_err(|e| format!("TLS flush failed: {e}"))?;
            read_http_response(stream)
        } else {
            let mut stream = tcp;
            stream
                .write_all(req_head.as_bytes())
                .map_err(|e| format!("HTTP write headers failed: {e}"))?;
            if !body.is_empty() {
                stream
                    .write_all(body)
                    .map_err(|e| format!("HTTP write body failed: {e}"))?;
            }
            flush_retry_eintr(&mut stream).map_err(|e| format!("HTTP flush failed: {e}"))?;
            read_http_response(stream)
        }
    }

    pub fn post_init_framed(&self, input_framed: &[u8]) -> Result<Vec<u8>, String> {
        let (status, body) = self.request(
            "POST",
            "/api/v1/tz/init",
            Some("application/octet-stream"),
            input_framed,
        )?;
        if status != 200 {
            return Err(format_admin_http_error(
                "POST",
                "/api/v1/tz/init",
                status,
                &String::from_utf8_lossy(&body),
            ));
        }
        Ok(body)
    }

    pub fn post_admin_framed(&self, input_framed: &[u8]) -> Result<Vec<u8>, String> {
        let (status, body) = self.request(
            "POST",
            "/api/v1/tz/admin",
            Some("application/octet-stream"),
            input_framed,
        )?;
        if status != 200 {
            return Err(format_admin_http_error(
                "POST",
                "/api/v1/tz/admin",
                status,
                &String::from_utf8_lossy(&body),
            ));
        }
        Ok(body)
    }

    pub fn get_status_json(&self) -> Result<String, String> {
        let (status, body) = self.request("GET", "/api/v1/tz/status", None, &[])?;
        let text = String::from_utf8_lossy(&body).to_string();
        if status != 200 {
            return Err(format_admin_http_error(
                "GET",
                "/api/v1/tz/status",
                status,
                &text,
            ));
        }
        Ok(text)
    }

    pub fn get_pubkeys_json(&self) -> Result<String, String> {
        let (status, body) = self.request("GET", "/api/v1/eth2/publicKeys", None, &[])?;
        let text = String::from_utf8_lossy(&body).to_string();
        if status != 200 {
            return Err(format!(
                "GET /api/v1/eth2/publicKeys failed with HTTP {status}: {text}"
            ));
        }
        Ok(text)
    }
}

impl TaTransport for HttpAdminClient {
    fn invoke_framed(&mut self, cmd_id: u32, input_framed: &[u8]) -> Result<Vec<u8>, String> {
        match cmd_id {
            CMD_INIT => self.post_init_framed(input_framed),
            CMD_ADMIN => self.post_admin_framed(input_framed),
            _ => Err(format!(
                "HttpAdminClient::invoke_framed only supports binary CMD_INIT/CMD_ADMIN (got 0x{cmd_id:04x})"
            )),
        }
    }
}

fn format_admin_http_error(method: &str, path: &str, status: u16, body: &str) -> String {
    if status == 404 {
        format!(
            "{method} {path} failed with HTTP 404: {body} (hint: admin HTTP routes /api/v1/tz/* are disabled by default; use local --tee on the signer host or start tz-signer-http with --enable-admin-http)"
        )
    } else {
        format!("{method} {path} failed with HTTP {status}: {body}")
    }
}

fn connect_with_timeout(addr_str: &str) -> Result<TcpStream, String> {
    let addrs: Vec<_> = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve '{addr_str}': {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("address '{addr_str}' resolved to zero endpoints"));
    }
    let mut last_err = None;
    for sa in addrs {
        match TcpStream::connect_timeout(&sa, HTTP_CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(format!(
        "failed to connect to {addr_str}: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".to_string())
    ))
}

fn validate_url_component(s: &str, label: &str) -> Result<(), String> {
    if s.bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'?' | b'#' | b'@'))
    {
        return Err(format!(
            "{label} contains forbidden whitespace, control, or delimiter characters"
        ));
    }
    Ok(())
}

fn parse_strict_port(p: &str) -> Result<u16, String> {
    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid port '{p}' in URL"));
    }
    let port = p
        .parse::<u16>()
        .map_err(|_| format!("invalid port '{p}' in URL"))?;
    if port == 0 {
        return Err("port 0 is not allowed in URL".to_string());
    }
    Ok(port)
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    if authority.is_empty() {
        return Err("empty host in URL".to_string());
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest
            .find(']')
            .ok_or_else(|| format!("malformed IPv6 host '{authority}'"))?;
        let host = &rest[..close];
        if host.is_empty() {
            return Err("empty IPv6 host in URL".to_string());
        }
        let after = &rest[close + 1..];
        let port = if let Some(p) = after.strip_prefix(':') {
            parse_strict_port(p)?
        } else if after.is_empty() {
            default_port
        } else {
            return Err(format!("malformed authority '{authority}'"));
        };
        Ok((host.to_string(), port))
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.is_empty() {
            return Err("empty host in URL".to_string());
        }
        if h.contains(':') || h.contains('[') || h.contains(']') {
            return Err(format!(
                "invalid host '{h}' in URL (IPv6 literals must be bracketed)"
            ));
        }
        let port = parse_strict_port(p)?;
        Ok((h.to_string(), port))
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(format!("malformed host '{authority}' in URL"));
        }
        Ok((authority.to_string(), default_port))
    }
}

/// Retries `Write::flush()` on `ErrorKind::Interrupted` (`EINTR`, `CR1-01`).
/// `rustls::StreamOwned::flush()` delegates to `complete_prior_io()` without retrying `EINTR`.
fn flush_retry_eintr<W: Write>(w: &mut W) -> std::io::Result<()> {
    loop {
        match w.flush() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Reads exactly `total` bytes into `out` incrementally in `<= 64 KiB` chunks with `EINTR`
/// retry so a hostile peer advertising a huge `Content-Length` cannot force eager OOM (`CR1-02`).
fn read_exact_incremental<R: Read>(
    reader: &mut R,
    out: &mut Vec<u8>,
    total: usize,
) -> Result<(), String> {
    let mut remaining = total;
    let mut scratch = [0u8; HTTP_BODY_READ_CHUNK];
    while remaining > 0 {
        let want = remaining.min(scratch.len());
        match reader.read(&mut scratch[..want]) {
            Ok(0) => {
                return Err(format!(
                    "unexpected EOF while reading HTTP body ({remaining} bytes remaining)"
                ));
            }
            Ok(n) => {
                out.extend_from_slice(&scratch[..n]);
                remaining -= n;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("failed reading HTTP body: {e}")),
        }
    }
    Ok(())
}

fn build_rustls_client_config(tls: &HttpTlsConfig) -> Result<Arc<ClientConfig>, String> {
    let ca_path = tls.ca_cert_path.as_ref().ok_or_else(|| {
        "HTTPS URL requires --ca-cert <pem> to pin the signer's TLS CA certificate".to_string()
    })?;
    let ca_bytes = fs::read(ca_path)
        .map_err(|e| format!("failed to open CA cert '{}': {e}", ca_path.display()))?;
    let mut ca_reader = Cursor::new(&ca_bytes);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse CA cert PEM '{}': {e}", ca_path.display()))?;
    if certs.is_empty() {
        return Err(format!(
            "CA cert PEM '{}' contains zero certificates",
            ca_path.display()
        ));
    }
    let mut root_store = RootCertStore::empty();
    let (added, ignored) = root_store.add_parsable_certificates(certs);
    if added == 0 || ignored > 0 {
        return Err(format!(
            "CA cert PEM '{}' invalid: added={added}, ignored={ignored} (all CA certs must parse cleanly)",
            ca_path.display()
        ));
    }

    // `ring` is chosen over `aws-lc-rs` for clean zero-CMake AArch64 cross-compilation inside OP-TEE containers.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("rustls protocol config failed: {e}"))?
        .with_root_certificates(root_store);

    let config = match (&tls.client_cert_path, &tls.client_key_path) {
        (Some(cert_path), Some(key_path)) => {
            let cert_bytes = fs::read(cert_path).map_err(|e| {
                format!("failed to open client cert '{}': {e}", cert_path.display())
            })?;
            let mut cert_reader = Cursor::new(&cert_bytes);
            let cert_chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| {
                    format!(
                        "failed to parse client cert PEM '{}': {e}",
                        cert_path.display()
                    )
                })?;
            if cert_chain.is_empty() {
                return Err(format!(
                    "client cert PEM '{}' contains zero certificates",
                    cert_path.display()
                ));
            }

            // RT6-03 / LR-FW-03: Zeroize raw private-key PEM bytes on drop and reject ambiguous multi-key PEMs.
            let key_pem =
                Zeroizing::new(fs::read(key_path).map_err(|e| {
                    format!("failed to open client key '{}': {e}", key_path.display())
                })?);
            let mut key_reader = Cursor::new(key_pem.as_slice());
            let first_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
                .map_err(|e| {
                    format!(
                        "failed to parse client key PEM '{}': {e}",
                        key_path.display()
                    )
                })?
                .ok_or_else(|| {
                    format!(
                        "client key PEM '{}' contains no private key",
                        key_path.display()
                    )
                })?;
            let extra_key = rustls_pemfile::private_key(&mut key_reader).map_err(|e| {
                format!(
                    "failed scanning trailing client key PEM '{}': {e}",
                    key_path.display()
                )
            })?;
            if extra_key.is_some() {
                return Err(format!(
                    "client key PEM '{}' contains multiple private keys (ambiguous identity rejected)",
                    key_path.display()
                ));
            }
            drop(key_pem);

            builder
                .with_client_auth_cert(cert_chain, first_key)
                .map_err(|e| format!("rustls client mTLS identity error: {e}"))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => {
            return Err(
                "mTLS requires BOTH --client-cert <pem> and --client-key <pem> together"
                    .to_string(),
            );
        }
    };

    Ok(Arc::new(config))
}

/// Reads a single LF-terminated line bounded strictly to `max_bytes` with `EINTR` retry so an
/// untrusted REE peer can never OOM `tz-admin-cli` and signals never abort mid-read (`RT6-03` / `CR1-01`).
fn read_line_bounded<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<String, String> {
    let mut buf = Vec::new();
    loop {
        let chunk = match reader.fill_buf() {
            Ok(c) => c,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("failed reading HTTP line: {e}")),
        };
        if chunk.is_empty() {
            break;
        }
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(format!("HTTP line exceeds {max_bytes}-byte bound"));
            }
            buf.extend_from_slice(&chunk[..take]);
            reader.consume(take);
            break;
        }
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("HTTP line exceeds {max_bytes}-byte bound"));
        }
        buf.extend_from_slice(chunk);
        let consumed = chunk.len();
        reader.consume(consumed);
    }
    String::from_utf8(buf).map_err(|_| "HTTP response header contains non-UTF-8 bytes".to_string())
}

/// Parses an HTTP/1.x response from an untrusted peer with strict cumulative header limits
/// (`16 KiB`), premature-EOF rejection, RFC 9112 framing checks, and incremental body reads (`CR1-02`).
pub fn read_http_response<R: Read>(reader: R) -> Result<(u16, Vec<u8>), String> {
    let mut br = BufReader::new(reader);
    let mut header_budget = MAX_HTTP_HEADER_BYTES;

    let status_line = read_line_bounded(&mut br, header_budget)?;
    if status_line.is_empty() || !status_line.ends_with('\n') {
        return Err("server closed connection before completing HTTP status line".to_string());
    }
    header_budget = header_budget.saturating_sub(status_line.len());

    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| format!("malformed HTTP status line '{status_line}'"))?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(format!("unsupported HTTP response version '{version}'"));
    }
    let status_str = parts
        .next()
        .ok_or_else(|| format!("missing HTTP status code in '{status_line}'"))?;
    if status_str.len() != 3 || !status_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid HTTP status code '{status_str}'"));
    }
    let status: u16 = status_str
        .parse()
        .map_err(|_| format!("invalid HTTP status code '{status_str}'"))?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        if header_budget == 0 {
            return Err(format!(
                "HTTP response headers exceeded {MAX_HTTP_HEADER_BYTES}-byte limit"
            ));
        }
        let line = read_line_bounded(&mut br, header_budget)?;
        if line.is_empty() || !line.ends_with('\n') {
            return Err("unexpected EOF while reading HTTP response headers".to_string());
        }
        header_budget = header_budget.saturating_sub(line.len());
        if line == "\r\n" || line == "\n" {
            break;
        }
        let trimmed_line = line
            .strip_suffix("\r\n")
            .or_else(|| line.strip_suffix('\n'))
            .unwrap_or(&line);
        let Some((name, val)) = trimmed_line.split_once(':') else {
            return Err("malformed HTTP response header line (missing ':')".to_string());
        };
        if name.is_empty() || name.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(format!("invalid HTTP response header name '{name}'"));
        }
        let lname = name.to_ascii_lowercase();
        let v = val.trim();
        if lname == "content-length" {
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("invalid Content-Length '{v}'"));
            }
            let len: usize = v
                .parse()
                .map_err(|_| format!("invalid Content-Length '{v}'"))?;
            if len > MAX_HTTP_RESPONSE_BYTES {
                return Err(format!("HTTP response Content-Length {len} exceeds limit"));
            }
            if let Some(prev) = content_length {
                if prev != len {
                    return Err("conflicting duplicate Content-Length headers".to_string());
                }
            }
            content_length = Some(len);
        } else if lname == "transfer-encoding" {
            if chunked {
                return Err("duplicate Transfer-Encoding header".to_string());
            }
            if !v.eq_ignore_ascii_case("chunked") {
                return Err(format!("unsupported Transfer-Encoding '{v}'"));
            }
            chunked = true;
        }
    }

    if chunked && content_length.is_some() {
        return Err(
            "HTTP response contains both Transfer-Encoding and Content-Length (RFC 9112 violation)"
                .to_string(),
        );
    }

    let body = if chunked {
        let mut out = Vec::new();
        loop {
            let size_line = read_line_bounded(&mut br, MAX_CHUNK_LINE_BYTES)?;
            if !size_line.ends_with("\r\n") {
                return Err("malformed chunk size line (missing CRLF)".to_string());
            }
            let size_hex = size_line
                .trim_end_matches("\r\n")
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("invalid chunk size '{size_hex}'"));
            }
            let chunk_len = usize::from_str_radix(size_hex, 16)
                .map_err(|_| format!("invalid chunk size '{size_hex}'"))?;
            if chunk_len == 0 {
                // Consume bounded optional trailers until empty CRLF line; reject premature EOF (`CR1-02`).
                let mut trailer_budget = MAX_CHUNK_LINE_BYTES;
                loop {
                    let tline = read_line_bounded(&mut br, trailer_budget)?;
                    if tline.is_empty() || !tline.ends_with("\r\n") {
                        return Err(
                            "unexpected EOF or malformed CRLF in chunked trailer".to_string()
                        );
                    }
                    if tline == "\r\n" {
                        break;
                    }
                    trailer_budget = trailer_budget.saturating_sub(tline.len());
                    if trailer_budget == 0 {
                        return Err("chunked response trailer exceeded limit".to_string());
                    }
                }
                break;
            }
            if out.len().saturating_add(chunk_len) > MAX_HTTP_RESPONSE_BYTES {
                return Err("chunked HTTP response exceeds size limit".to_string());
            }
            read_exact_incremental(&mut br, &mut out, chunk_len)?;
            let mut crlf = Vec::with_capacity(2);
            read_exact_incremental(&mut br, &mut crlf, 2)
                .map_err(|_| "failed reading chunk CRLF".to_string())?;
            if crlf.as_slice() != b"\r\n" {
                return Err("malformed chunk framing: missing CRLF terminator".to_string());
            }
        }
        out
    } else if let Some(len) = content_length {
        let mut out = Vec::new();
        read_exact_incremental(&mut br, &mut out, len)?;
        out
    } else {
        let mut out = Vec::new();
        let mut scratch = [0u8; HTTP_BODY_READ_CHUNK];
        loop {
            match br.read(&mut scratch) {
                Ok(0) => break,
                Ok(n) => {
                    if out.len().saturating_add(n) > MAX_HTTP_RESPONSE_BYTES {
                        return Err("HTTP response body exceeds size limit".to_string());
                    }
                    out.extend_from_slice(&scratch[..n]);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("failed reading HTTP body until EOF: {e}")),
            }
        }
        out
    };

    Ok((status, body))
}

/// Local direct `/dev/tee0` OP-TEE `libteec` transport (`--features optee`), requiring ZERO
/// HTTP daemon on the Arm board during air-gapped provisioning & administration (`LR-07`).
#[cfg(feature = "optee")]
pub mod optee {
    use super::{output_capacity_for_cmd, TaTransport};
    use optee_teec::{Context, Operation, ParamNone, ParamTmpRef, Session, Uuid};
    use tz_signer_wire::TZ_SIGNER_TA_UUID;

    pub struct OpteeDirectTransport {
        session: Session,
    }

    impl OpteeDirectTransport {
        pub fn open_default() -> Result<Self, String> {
            Self::open_uuid(TZ_SIGNER_TA_UUID)
        }

        pub fn open_uuid(uuid_str: &str) -> Result<Self, String> {
            let mut ctx = Context::new()
                .map_err(|e| format!("TEEC_InitializeContext (/dev/tee0) failed: {e}"))?;
            let uuid = Uuid::parse_str(uuid_str)
                .map_err(|e| format!("invalid TA UUID '{uuid_str}': {e}"))?;
            let session = ctx
                .open_session(uuid)
                .map_err(|e| format!("TEEC_OpenSession({uuid_str}) failed: {e}"))?;
            Ok(Self { session })
        }
    }

    impl TaTransport for OpteeDirectTransport {
        fn invoke_framed(&mut self, cmd_id: u32, input_framed: &[u8]) -> Result<Vec<u8>, String> {
            let mut out_buf = vec![0u8; output_capacity_for_cmd(cmd_id)];
            let p0 = ParamTmpRef::new_input(input_framed);
            let p1 = ParamTmpRef::new_output(&mut out_buf);
            let mut op = Operation::new(0, p0, p1, ParamNone, ParamNone);
            self.session
                .invoke_command(cmd_id, &mut op)
                .map_err(|e| format!("TEEC_InvokeCommand(0x{cmd_id:04x}) failed: {e}"))?;
            let updated = op.parameters().1.updated_size();
            if updated > out_buf.len() {
                return Err(format!(
                    "TA returned updated_size {updated} > buffer capacity {}",
                    out_buf.len()
                ));
            }
            out_buf.truncate(updated);
            Ok(out_buf)
        }
    }
}
