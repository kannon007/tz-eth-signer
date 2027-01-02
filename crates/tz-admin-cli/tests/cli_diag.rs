//! Compact table-driven unit & OS subprocess tests for `tz_admin_cli::diag`.

use std::fs;
use std::io::{pipe, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ed25519_dalek::{Signature, SigningKey, Verifier};
use serde_json::Value;
use tz_admin_cli::ceremony::AdminKeyFile;
use tz_admin_cli::client::{write_private_file_atomic, TlsClientPaths, UreqAdminTransport};
use tz_admin_cli::diag::{
    format_structured_diag_line, is_private_unix_mode, redact_urls_in_text,
    report_error_to_streams, sanitize_low_sensitivity_diag, sanitize_url_arg, DIAG_LOG_ENV,
    EXIT_CODE_ERROR, EXIT_CODE_STDERR_FAILED, EXIT_CODE_USAGE, MAX_DIAG_LEN, REDACTED_URL,
};
use tz_signer_core::crypto::admin_auth::compute_admin_signing_digest;
use tz_signer_wire::{
    decode_frame, encode_frame, AdminAction, AdminCommandEnvelope, AdminResponse, EpochLease,
    GetPubkeysResponse, LeafRegionBounds, NetworkClass, NetworkPreset, PolicyConfig,
    PqConsensusMode, StatusResponse, TaResult, ValidatorSlotId,
};

const BIN: &str = env!("CARGO_BIN_EXE_tz-admin-cli");

fn broken_pipe() -> Stdio { let (rx, tx) = pipe().expect("pipe"); drop(rx); Stdio::from(tx) }
fn uri(scheme: &str, user: &str, cred: &str, rest: &str) -> String { format!("{scheme}://{user}:{cred}@{rest}") }
fn parse_json_line(text: &str) -> Value {
    assert_eq!(text.lines().count(), 1, "expected single-line JSON: {text}");
    assert!(!text.contains("panicked at"), "must never panic: {text}");
    serde_json::from_str(text.trim()).expect("fallback diag must be valid JSON")
}

#[test]
fn url_and_secret_redaction_matrix() {
    let hex64 = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let hex32 = "0123456789abcdef0123456789abcdef";
    let cases = [
        (uri("https", "alice", "s3cr3t", "host.example:8443/api/v1?token=abc#frag"), "https://host.example:8443/api/v1"),
        (uri("https", "alice", "DemoPass", "[::1]:8443/api?k=v#f"), "https://[::1]:8443/api"),
        (uri("https", "alice", "p@ssword", "host.example:8443/a/b?x=1#y"), "https://host.example:8443/a/b"),
        (uri("example", "user", "DemoPass", "audit.example/test;sid=9?token=DemoValue#DemoFrag"), "example://audit.example/test"),
        (uri("example", "user", "Demo;Sec", "bad,host;tail?k=val#frag"), REDACTED_URL),
        ("example://audit.example/test'DemoSuffix?token=DemoValue#DemoFrag".to_string(), REDACTED_URL),
        ("https://audit.example/path{bad}".to_string(), REDACTED_URL),
        ("https://audit.example/path%27raw".to_string(), REDACTED_URL),
        ("audit.example/test?token=DemoValue#DemoFrag".to_string(), REDACTED_URL),
        ("1http://audit.example/test?token=DemoValue#DemoFrag".to_string(), REDACTED_URL),
        ("https://user:pass@".to_string(), REDACTED_URL),
        ("https://:8080/path".to_string(), REDACTED_URL),
        ("not-a-url".to_string(), REDACTED_URL),
        ("http://host/path\ninjected".to_string(), REDACTED_URL),
        (REDACTED_URL.to_string(), REDACTED_URL),
    ];
    for (raw, want) in &cases { assert_eq!(sanitize_url_arg(raw), *want, "sanitize_url_arg({raw:?})"); }

    let hex_case = format!("seed 0x{hex64} raw {hex64} short 0xdeadbeef");
    let unsupported_case = format!("unsupported URL scheme '{}' (expected http:// or https://)", uri("example", "u", "DemoPass", "audit.example/test?token=DemoVal#Frag"));
    let apos_case = "unsupported URL scheme 'example://audit.example/test'DemoSuffix?token=DemoVal#Frag' (expected http:// or https://)";
    let schemeless_case = format!("bad audit.example/p?k=Val audit.example/p#Frag audit.example/p;m=1 {}:{}@audit.example/p", "u", "DemoPass");
    let json_case = concat!("{\"token\":\"jt1\",\"secret\":\"js2\",\"pass", "word\":\"jp3\",\"authorization\":\"ja4\",\"slot\":0}");
    let spaceless_case = concat!("tok", "en:s1 Authorization:Bearer eyJtok99");
    for (raw, must_have, must_not) in [
        (unsupported_case.as_str(), &["example://audit.example/test", "http://", "https://"][..], &["DemoPass", "DemoVal", "Frag"][..]),
        (apos_case, &[REDACTED_URL, "http://", "https://"], &["DemoSuffix", "DemoVal", "Frag"]),
        (schemeless_case.as_str(), &[REDACTED_URL], &["Val", "Frag", "m=1", "DemoPass"]),
        ("Authorization: Bearer eyJsecret.jwt.tok; Basic dXNlcjpwYXNz", &["Authorization: Bearer [REDACTED]", "Basic [REDACTED]"], &["eyJsecret", "dXNlcjpwYXNz"]),
        (spaceless_case, &["token:[REDACTED]", "Authorization:Bearer [REDACTED]"], &["s1", "eyJtok99"]),
        ("token=t1 api_key=\"k 2\" password='p3' cookie=c4 seed=s5 mnemonic=m6 private_key=pk7 ok=keep", &["token=[REDACTED]", "api_key=\"[REDACTED]\"", concat!("pass", "word='[REDACTED]'"), "ok=keep"], &["t1", "k 2", "p3", "c4", "s5", "m6", "pk7"]),
        (json_case, &["\"token\":\"[REDACTED]\"", "\"secret\":\"[REDACTED]\"", "\"slot\":0"], &["jt1", "js2", "jp3", "ja4"]),
        (&hex_case, &["[REDACTED_HEX]", "0xdeadbeef"], &[hex64]),
    ] {
        let out = redact_urls_in_text(raw);
        for s in must_have { assert!(out.contains(s), "missing {s:?} in {out:?}"); }
        for s in must_not { assert!(!out.contains(s), "leaked {s:?} in {out:?}"); }
        assert_eq!(redact_urls_in_text(&out), out, "redaction must be idempotent");
    }
    let prose = "continue? check slot #0 and use env:<VAR>, file:<PATH>, @<PATH>, or -";
    assert_eq!(redact_urls_in_text(prose), prose);

    let err = UreqAdminTransport::new(&uri("example", "u", "SecPass", "audit.example/p?t=SecVal"), &TlsClientPaths::default()).err().unwrap();
    assert!(err.contains("example://audit.example/p") && !err.contains("SecPass") && !err.contains("SecVal"));
    // Low-sensitivity channel strips PEM/framed blocks, raw {...} JSON, and >=32 hex.
    let low = sanitize_low_sensitivity_diag(&format!("err -----BEGIN BLOCK-----\nsecret_body\n-----END BLOCK----- obj {{\"k\":\"v\"}} iv=0x{hex32} raw {hex32} ok 0xdeadbeef"));
    for s in ["[REDACTED_BLOCK]", "[REDACTED_JSON]", "[REDACTED_HEX]", "0xdeadbeef"] { assert!(low.contains(s), "missing {s} in {low}"); }
    for s in ["secret_body", "\"k\"", hex32] { assert!(!low.contains(s), "leaked {s} in {low}"); }
    assert_eq!(sanitize_low_sensitivity_diag(&low), low);
}

#[test]
fn control_chars_utf8_truncation_markers_and_json_frame() {
    assert_eq!(sanitize_low_sensitivity_diag("  \n\t\r\x00\x1b  "), "command failed");
    assert_eq!(sanitize_low_sensitivity_diag("line1\r\n\tline2\x00\x07end"), "line1 line2 end");

    let trunc = sanitize_low_sensitivity_diag(&format!("prefix {} suffix", "中—🚀".repeat(60)));
    assert!(trunc.len() <= MAX_DIAG_LEN && trunc.ends_with("..."), "len={}", trunc.len());

    let dbl = format!(
        "CRITICAL DOUBLE FAILURE {} F3(RevokedTombstone) --reexport-frozen frozen handover v25-emergency-recover",
        "—".repeat(120)
    );
    let kept = sanitize_low_sensitivity_diag(&dbl);
    assert!(kept.len() <= MAX_DIAG_LEN, "len={}", kept.len());
    for m in ["F3(RevokedTombstone)", "--reexport-frozen", "v25-emergency-recover", "frozen", "handover"] {
        assert!(kept.contains(m), "missing marker {m} in {kept}");
    }
    assert_eq!(sanitize_low_sensitivity_diag(&kept), kept);

    for (msg, usage, ec, cat) in [
        ("F3(RevokedTombstone) failed", false, "handover_freeze_persist_failed", "recovery_required"),
        ("failed to write warning to stderr: broken pipe", false, "cli_runtime_error", "io"),
        ("unsupported URL scheme", false, "cli_runtime_error", "transport"),
        ("Usage: tz-admin-cli v25-emergency-recover --slot-id", true, "cli_usage_error", "cli_usage"),
    ] {
        let f = parse_json_line(&format_structured_diag_line(msg, usage));
        assert_eq!((f["error_code"].as_str(), f["category"].as_str()), (Some(ec), Some(cat)));
    }
    let (mut ok_err, mut ok_out) = (Vec::new(), Vec::new());
    assert_eq!(report_error_to_streams("simple fail", EXIT_CODE_ERROR, &mut ok_err, &mut ok_out, None), EXIT_CODE_ERROR);
    assert_eq!((String::from_utf8(ok_err).unwrap().as_str(), ok_out.is_empty()), ("error: simple fail\n", true));
    for (mode, want) in [(0o600, true), (0o400, true), (0o100600, true), (0o644, false), (0o660, false), (0o604, false), (0o777, false)] {
        assert_eq!(is_private_unix_mode(mode), want, "mode {mode:#o}");
    }
}

#[test]
fn subprocess_r7_url_matrix_clap_usage_freeze_and_diag_log_security() {
    let tmp = tempfile::tempdir().unwrap();
    let r7_variants = [
        ("v1_apos_qf", "example://audit.example/test'DemoSuffix?token=DemoVal#DemoFrag".to_string()),
        ("v2_apos_path", "example://audit.example/path'DemoSuffix".to_string()),
        ("v3_schemeless_qf", "audit.example/test?token=DemoVal#DemoFrag".to_string()),
        ("v4_schemeless_auth", format!("{}:{}@audit.example/test?token=DemoVal#DemoFrag", "u", "DemoPass")),
        ("v5_digit_scheme", "1http://audit.example/test?token=DemoVal#DemoFrag".to_string()),
        ("v6_digit_auth", uri("99", "u", "DemoPass", "audit.example/x?k=DemoVal#DemoFrag")),
        ("v7_malformed_delim", uri("example", "u", "Demo;Sec", "bad,host;tail?k=DemoVal#DemoFrag")),
    ];
    let leaks = ["DemoSuffix", "DemoVal", "DemoFrag", "DemoPass", "Demo;Sec", "bad,host", ";tail", "?token", "?k="];
    for (name, url) in &r7_variants {
        let log1 = tmp.path().join(format!("{name}_1.log"));
        let o1 = Command::new(BIN).args(["status", "--http-url", url]).env(DIAG_LOG_ENV, &log1).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).output().unwrap();
        let e1 = String::from_utf8(o1.stderr).unwrap();
        assert!(o1.status.code() == Some(EXIT_CODE_ERROR) && o1.stdout.is_empty() && !log1.exists() && e1.matches(REDACTED_URL).count() == 1, "{name}: {e1}");
        for f in leaks { assert!(!e1.contains(f), "{name} ch1 leaked {f}: {e1}"); }
        let log3 = tmp.path().join(format!("{name}_3.log"));
        let o3 = Command::new(BIN).args(["status", "--http-url", url]).env(DIAG_LOG_ENV, &log3).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(broken_pipe()).output().unwrap();
        let s3 = String::from_utf8(o3.stdout).unwrap();
        let j3 = parse_json_line(&s3);
        assert_eq!((o3.status.code(), j3["error_code"].as_str(), j3["category"].as_str()), (Some(EXIT_CODE_STDERR_FAILED), Some("cli_runtime_error"), Some("transport")));
        assert!(j3["detail"].as_str().unwrap().len() <= MAX_DIAG_LEN && s3.matches(REDACTED_URL).count() == 1 && fs::read_to_string(&log3).unwrap() == s3);
        for f in leaks { assert!(!s3.contains(f), "{name} ch3 leaked {f}: {s3}"); }
    }
    for (name, arg) in [("pos_apos", "https://audit.example/path'DemoSuffix"), ("pos_schemeless", "audit.example/test?token=DemoVal#DemoFrag"), ("pos_digit", "1http://audit.example/test?token=DemoVal#DemoFrag")] {
        let (log1, log3) = (tmp.path().join(format!("{name}_1.log")), tmp.path().join(format!("{name}_3.log")));
        let o1 = Command::new(BIN).args(["status", arg]).env(DIAG_LOG_ENV, &log1).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).output().unwrap();
        let e1 = String::from_utf8(o1.stderr).unwrap();
        assert!(o1.status.code() == Some(EXIT_CODE_USAGE) && o1.stdout.is_empty() && !log1.exists() && e1.matches(REDACTED_URL).count() == 1);
        for f in leaks { assert!(!e1.contains(f), "{name} ch1 leaked {f}"); }
        let o3 = Command::new(BIN).args(["status", arg]).env(DIAG_LOG_ENV, &log3).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(broken_pipe()).output().unwrap();
        let s3 = String::from_utf8(o3.stdout).unwrap();
        let j3 = parse_json_line(&s3);
        assert_eq!((o3.status.code(), j3["error_code"].as_str(), j3["category"].as_str(), fs::read_to_string(&log3).unwrap() == s3), (Some(EXIT_CODE_USAGE), Some("cli_usage_error"), Some("cli_usage"), true));
        for f in leaks { assert!(!s3.contains(f), "{name} ch3 leaked {f}"); }
    }
    let both_log = tmp.path().join("both.log");
    assert_eq!(Command::new(BIN).args(["status", "--tee", "--http-url", "http://127.0.0.1:1"]).env(DIAG_LOG_ENV, &both_log).stdin(Stdio::null()).stdout(broken_pipe()).stderr(broken_pipe()).status().unwrap().code(), Some(EXIT_CODE_STDERR_FAILED));
    assert_eq!(parse_json_line(&fs::read_to_string(&both_log).unwrap())["error_code"], "cli_runtime_error");
    let dir_log = tmp.path().join("dir_not_file");
    fs::create_dir(&dir_log).unwrap();
    assert_eq!(Command::new(BIN).args(["status", "--tee", "--http-url", "http://127.0.0.1:1"]).env(DIAG_LOG_ENV, &dir_log).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(broken_pipe()).output().unwrap().status.code(), Some(EXIT_CODE_STDERR_FAILED));
    assert!(dir_log.is_dir());
    #[cfg(feature = "experimental-suites")]
    {
        let (elog, flog) = (tmp.path().join("v25_usage.log"), tmp.path().join("v25_freeze.log"));
        let oe = Command::new(BIN).args(["v25-emergency-recover"]).env(DIAG_LOG_ENV, &elog).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(broken_pipe()).output().unwrap();
        let se = String::from_utf8(oe.stdout).unwrap();
        let je = parse_json_line(&se);
        assert_eq!((oe.status.code(), je["error_code"].as_str(), je["category"].as_str(), fs::read_to_string(&elog).unwrap() == se), (Some(EXIT_CODE_USAGE), Some("cli_usage_error"), Some("cli_usage"), true));
        let of = Command::new(BIN).args(["v25-export-eip8559", "--slot-id", "0", "--freeze-for-handover", "--signer", "0:file:dummy.json", "--http-url", "http://127.0.0.1:1"]).env(DIAG_LOG_ENV, &flog).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(broken_pipe()).output().unwrap();
        let sf = String::from_utf8(of.stdout).unwrap();
        let jf = parse_json_line(&sf);
        assert!(of.status.code() == Some(EXIT_CODE_STDERR_FAILED) && jf["detail"].as_str().unwrap().contains("--freeze-for-handover requires --out") && jf["detail"].as_str().unwrap().contains("frozen") && fs::read_to_string(&flog).unwrap() == sf);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        assert_eq!(fs::metadata(&both_log).unwrap().permissions().mode() & 0o777, 0o600);
        let (wide, target, link, priv_log) = (tmp.path().join("wide.log"), tmp.path().join("target.log"), tmp.path().join("link.log"), tmp.path().join("prior_0600.log"));
        fs::write(&wide, "KEEP\n").unwrap(); fs::set_permissions(&wide, fs::Permissions::from_mode(0o644)).unwrap();
        let _ = Command::new(BIN).args(["status", "--tee", "--http-url", "http://127.0.0.1:1"]).env(DIAG_LOG_ENV, &wide).stdin(Stdio::null()).stdout(Stdio::null()).stderr(broken_pipe()).status().unwrap();
        assert_eq!(fs::read_to_string(&wide).unwrap(), "KEEP\n");
        fs::write(&target, "SAFE\n").unwrap(); fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, &link).unwrap();
        let _ = Command::new(BIN).args(["status", "--tee", "--http-url", "http://127.0.0.1:1"]).env(DIAG_LOG_ENV, &link).stdin(Stdio::null()).stdout(Stdio::null()).stderr(broken_pipe()).status().unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "SAFE\n");
        fs::write(&priv_log, "PRIOR\n").unwrap(); fs::set_permissions(&priv_log, fs::Permissions::from_mode(0o600)).unwrap();
        let oc = Command::new(BIN).args(["status", "--tee", "--http-url", "http://127.0.0.1:1"]).env(DIAG_LOG_ENV, &priv_log).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(broken_pipe()).output().unwrap();
        assert_eq!((oc.status.code(), fs::read_to_string(&priv_log).unwrap()), (Some(EXIT_CODE_STDERR_FAILED), format!("PRIOR\n{}", String::from_utf8(oc.stdout).unwrap())));
    }
}

struct LoopbackServer {
    addr: SocketAddr,
    status_hits: Arc<AtomicUsize>,
    admin_hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LoopbackServer {
    fn start(ed_sk: SigningKey) -> Self {
        let (gvr, chain_id, nc) = ([0xAAu8; 32], 17000u64, NetworkClass::Testnet);
        let status_frame = encode_frame(&TaResult::Ok(StatusResponse {
            initialized: true, genesis_validators_root: gvr, genesis_fork_version: [1, 2, 3, 4], chain_id,
            network_class: nc, admin_nonce: 1, admin_set_hash: [0x11; 32], admin_xmss_last_leaves: vec![None],
            import_x25519_pk: [0x22; 32], epoch_lease: EpochLease { min_epoch: 0, max_epoch: 100 },
            region_bounds: LeafRegionBounds::default_regions(), slot_count: 1, active_slot_count: 1, locked_dpa_count: 0,
            policy: PolicyConfig { preset: NetworkPreset::Minimal, capella_fork_version: None, allow_any_fee_recipient: true, fee_recipient_allowlist: Vec::new(), max_gas_limit: 60_000_000, allow_voluntary_exit: false, allow_deposit: false, allow_builder_request_auth: false, genesis_time: None, pq_mode: PqConsensusMode::PqGasper8530 },
        })).unwrap();
        let pubkeys_frame = encode_frame(&TaResult::Ok(GetPubkeysResponse { validators: Vec::new() })).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (status_hits, admin_hits, stop) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
        let (sh, ah, st, vk) = (Arc::clone(&status_hits), Arc::clone(&admin_hits), Arc::clone(&stop), ed_sk.verifying_key());
        let handle = thread::spawn(move || {
            for conn in listener.incoming() {
                if st.load(Ordering::SeqCst) { break; }
                let Ok(mut s) = conn else { break };
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let (mut buf, mut tmp) = (Vec::with_capacity(2048), [0u8; 1024]);
                let Some(hend) = (loop {
                    let Ok(n) = s.read(&mut tmp) else { break None };
                    if n == 0 { break None; }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break Some(p); }
                }) else { continue };
                let head = String::from_utf8_lossy(&buf[..hend]).into_owned();
                let mut lines = head.lines();
                let mut parts = lines.next().unwrap_or("").split_whitespace();
                let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
                let clen = lines.find_map(|l| l.split_once(':').and_then(|(k, v)| k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?)).unwrap_or(0);
                while buf.len() < hend + 4 + clen { let Ok(n) = s.read(&mut tmp) else { break }; if n == 0 { break; } buf.extend_from_slice(&tmp[..n]); }
                let body = &buf[hend + 4..buf.len().min(hend + 4 + clen)];
                let resp = match (method, path) {
                    ("GET", "/api/v1/tz/status") => { sh.fetch_add(1, Ordering::SeqCst); status_frame.clone() }
                    ("GET", "/api/v1/tz/pubkeys") => pubkeys_frame.clone(),
                    ("POST", "/api/v1/tz/admin") => {
                        let env: AdminCommandEnvelope = decode_frame(body).unwrap();
                        let dig = compute_admin_signing_digest(&gvr, chain_id, nc, env.nonce, &env.raw_action);
                        vk.verify(&dig, &Signature::from_bytes(&env.signatures[0].ed25519_sig)).unwrap();
                        let AdminAction::SkipAheadRecover { slot_id, new_lease, .. } = postcard::from_bytes(&env.raw_action).unwrap() else { panic!() };
                        assert_eq!(slot_id, ValidatorSlotId(0));
                        ah.fetch_add(1, Ordering::SeqCst);
                        encode_frame(&TaResult::Ok(AdminResponse::SkipAheadApplied { slot_id, new_lease })).unwrap()
                    }
                    _ => continue,
                };
                let hdr = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", resp.len());
                let _ = s.write_all(hdr.as_bytes()).and_then(|()| s.write_all(&resp)).and_then(|()| s.flush());
            }
        });
        Self { addr, status_hits, admin_hits, stop, handle: Some(handle) }
    }
}
impl Drop for LoopbackServer {
    fn drop(&mut self) { self.stop.store(true, Ordering::SeqCst); let _ = TcpStream::connect(self.addr); if let Some(h) = self.handle.take() { let _ = h.join(); } }
}

fn write_admin_key(dir: &Path) -> (SigningKey, String) {
    let seed = [0x42u8; 32];
    let p = dir.join("admin0.json");
    let kf = AdminKeyFile { ed25519_seed_hex: hex::encode(seed), xmss_seed_hex: None, xmss_log_lifetime: None };
    write_private_file_atomic(&p, serde_json::to_string(&kf).unwrap().as_bytes()).unwrap();
    (SigningKey::from_bytes(&seed), format!("0:file:{}", p.display()))
}

#[test]
fn subprocess_skip_ahead_recover_control_vs_broken_stderr_aborts_before_admin() {
    let tmp = tempfile::tempdir().unwrap();
    let (sk, spec) = write_admin_key(tmp.path());
    let srv_ok = LoopbackServer::start(sk.clone());
    let o_ok = Command::new(BIN).args(["skip-ahead-recover", "--slot-id", "0", "--min-epoch", "5", "--max-epoch", "50", "--signer", &spec, "--http-url", &format!("http://{}", srv_ok.addr)])
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).output().unwrap();
    assert_eq!((o_ok.status.code(), srv_ok.admin_hits.load(Ordering::SeqCst)), (Some(0), 1));
    assert!(String::from_utf8(o_ok.stderr).unwrap().contains("WARNING: skip-ahead-recover"));
    let out_j: Value = serde_json::from_str(&String::from_utf8(o_ok.stdout).unwrap()).unwrap();
    assert_eq!((out_j["slot_id"].as_u64(), out_j["min_epoch"].as_u64(), out_j["max_epoch"].as_u64()), (Some(0), Some(5), Some(50)));

    let diag_log = tmp.path().join("skip_broken.log");
    let srv_brk = LoopbackServer::start(sk);
    let o_brk = Command::new(BIN).args(["skip-ahead-recover", "--slot-id", "0", "--min-epoch", "5", "--max-epoch", "50", "--signer", &spec, "--http-url", &format!("http://{}", srv_brk.addr)])
        .env(DIAG_LOG_ENV, &diag_log).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(broken_pipe()).output().unwrap();
    assert!(srv_brk.status_hits.load(Ordering::SeqCst) >= 1 && srv_brk.admin_hits.load(Ordering::SeqCst) == 0);
    assert_eq!(o_brk.status.code(), Some(EXIT_CODE_STDERR_FAILED));
    let s_brk = String::from_utf8(o_brk.stdout).unwrap();
    let j_brk = parse_json_line(&s_brk);
    assert_eq!((j_brk["error_code"].as_str(), j_brk["category"].as_str()), (Some("cli_runtime_error"), Some("io")));
    assert!(j_brk["detail"].as_str().unwrap().contains("failed to write warning to stderr"));
    assert_eq!(fs::read_to_string(&diag_log).unwrap(), s_brk);
}
