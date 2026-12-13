#![forbid(unsafe_code)]

pub mod ceremony;
pub mod eip2335;
pub mod interchange;
pub mod secrets;
pub mod transport;

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use tz_signer_core::crypto::{encrypt_bls_key_for_import, verify_signing_root};
    use tz_signer_core::engine::SignerEngine;
    use tz_signer_core::storage::test_harness::{DeterministicTestRng, MemoryStorage};
    use tz_signer_wire::{
        AdminAction, AdminPolicy, AdminResponse, Fork, ForkInfo, InitRequest, NetworkPreset,
        PolicyConfig, TaResult, WireDecode, WireEncode, CMD_ADMIN, CMD_INIT,
    };
    use zeroize::Zeroizing;

    use crate::ceremony::{
        build_unsigned_bundle, combine_bundle_and_signatures, inspect_unsigned_bundle,
        sign_unsigned_bundle,
    };
    use crate::eip2335::{decrypt_keystore_json, normalize_eip2335_password};
    use crate::interchange::{format_eip3076_json, format_presigned_exit_json, parse_eip3076_json};
    use crate::secrets::{load_secret_hex32, load_secret_string, random_bytes_32};
    use crate::transport::{read_http_response, HttpAdminClient, HttpTlsConfig};

    const OFFICIAL_EIP2335_PASSWORD: &str = "𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑";
    const OFFICIAL_EIP2335_SK_HEX: &str =
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
    const OFFICIAL_EIP2335_PK_HEX: &str = "9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07";

    #[test]
    fn eip2335_password_nfkd_and_control_char_stripping() {
        let norm = normalize_eip2335_password(OFFICIAL_EIP2335_PASSWORD);
        assert_eq!(
            hex::encode(norm.as_slice()),
            "7465737470617373776f7264f09f9491"
        );
        let with_ctrl = format!("\u{0000}\u{001F}{OFFICIAL_EIP2335_PASSWORD}\u{007F}\u{0085}");
        assert_eq!(
            normalize_eip2335_password(&with_ctrl).as_slice(),
            norm.as_slice()
        );
    }

    #[test]
    fn eip2335_official_scrypt_and_pbkdf2_decrypt_and_seal_into_ta() {
        let scrypt_json = include_str!("../../../test-vectors/eip2335/scrypt.json");
        let pbkdf2_json = include_str!("../../../test-vectors/eip2335/pbkdf2.json");

        let d_scrypt = decrypt_keystore_json(scrypt_json, OFFICIAL_EIP2335_PASSWORD)
            .expect("decrypt official EIP-2335 scrypt vector");
        let d_pbkdf2 = decrypt_keystore_json(pbkdf2_json, OFFICIAL_EIP2335_PASSWORD)
            .expect("decrypt official EIP-2335 pbkdf2 vector");

        assert_eq!(
            hex::encode(d_scrypt.secret_key.as_slice()),
            OFFICIAL_EIP2335_SK_HEX
        );
        assert_eq!(
            hex::encode(d_pbkdf2.secret_key.as_slice()),
            OFFICIAL_EIP2335_SK_HEX
        );
        assert_eq!(hex::encode(d_scrypt.pubkey), OFFICIAL_EIP2335_PK_HEX);
        assert_eq!(hex::encode(d_pbkdf2.pubkey), OFFICIAL_EIP2335_PK_HEX);

        // Wrong password MUST fail checksum check!
        assert!(decrypt_keystore_json(scrypt_json, "wrong-password").is_err());
        assert!(decrypt_keystore_json(pbkdf2_json, "wrong-password").is_err());

        // End-to-end air-gapped 2-of-3 M-of-N ceremony: decrypt EIP-2335 -> seal with OS CSPRNG
        // ephemeral X25519 -> combine 2-of-3 co-signer signatures -> import into SignerEngine -> SignPreSignedExit!
        let gvr = [0x44; 32];
        let gfv = [0x10, 0x00, 0x09, 0x10];
        let capella_fv = [0x40, 0x00, 0x09, 0x10];
        let seeds: Vec<Zeroizing<[u8; 32]>> =
            (1u8..=3).map(|i| Zeroizing::new([0x30 + i; 32])).collect();
        let pks: Vec<[u8; 32]> = seeds
            .iter()
            .map(|s| SigningKey::from_bytes(s).verifying_key().to_bytes())
            .collect();

        let mut rng = DeterministicTestRng::new([0x22; 32]);
        let mut engine = SignerEngine::open(MemoryStorage::new()).unwrap();
        let init_req = InitRequest {
            genesis_validators_root: gvr,
            genesis_fork_version: gfv,
            admin_policy: AdminPolicy {
                threshold: 2,
                signers: pks,
            },
            initial_policy: PolicyConfig {
                preset: NetworkPreset::Mainnet,
                fee_recipient_allowlist: vec![[0xAA; 20]],
                allow_any_fee_recipient: false,
                max_gas_limit: 60_000_000,
                allow_voluntary_exit: false,
                allow_deposit: false,
                capella_fork_version: Some(capella_fv),
            },
        };
        let init_out = engine.dispatch_command(CMD_INIT, &init_req.to_framed_bytes(), &mut rng);
        let ta_import_pk =
            match TaResult::<tz_signer_wire::InitResponse>::from_framed_bytes(&init_out).unwrap() {
                TaResult::Ok(r) => r.import_pubkey,
                other => panic!("unexpected init response: {other:?}"),
            };

        let eph_sk = random_bytes_32().unwrap();
        let (eph_pk, ciphertext) =
            encrypt_bls_key_for_import(&eph_sk, &ta_import_pk, &gvr, 1, &d_scrypt.secret_key)
                .unwrap();
        let action = AdminAction::ImportEncryptedKey {
            ephemeral_pubkey: eph_pk,
            ciphertext,
        };
        let bundle = build_unsigned_bundle(&gvr, 1, &action, "import-eip2335");
        let sig0 = sign_unsigned_bundle(&bundle, 0, &seeds[0]).unwrap();
        let sig2 = sign_unsigned_bundle(&bundle, 2, &seeds[2]).unwrap();
        let framed_import = combine_bundle_and_signatures(&bundle, &[sig2, sig0]).unwrap();
        assert!(!framed_import
            .windows(32)
            .any(|w| w == d_scrypt.secret_key.as_slice()));

        let imp_out = engine.dispatch_command(CMD_ADMIN, &framed_import, &mut rng);
        match TaResult::<AdminResponse>::from_framed_bytes(&imp_out).unwrap() {
            TaResult::Ok(AdminResponse::KeyImported { pubkey }) => {
                assert_eq!(pubkey, d_scrypt.pubkey);
            }
            other => panic!("unexpected import response: {other:?}"),
        }

        // Now run 2-of-3 air-gapped SignPreSignedExit ceremony (while HTTP VOLUNTARY_EXIT stays locked)!
        let pse_action = AdminAction::SignPreSignedExit {
            pubkey: d_scrypt.pubkey,
            epoch: 2048,
            validator_index: 77,
            fork_info: ForkInfo {
                fork: Fork {
                    previous_version: [0x60, 0x00, 0x09, 0x10],
                    current_version: [0x70, 0x00, 0x09, 0x10],
                    epoch: 1000,
                },
                genesis_validators_root: gvr,
            },
        };
        let pse_bundle = build_unsigned_bundle(&gvr, 2, &pse_action, "sign-presigned-exit");
        let p_sig1 = sign_unsigned_bundle(&pse_bundle, 1, &seeds[1]).unwrap();
        let p_sig2 = sign_unsigned_bundle(&pse_bundle, 2, &seeds[2]).unwrap();
        let framed_pse = combine_bundle_and_signatures(&pse_bundle, &[p_sig1, p_sig2]).unwrap();
        let pse_out = engine.dispatch_command(CMD_ADMIN, &framed_pse, &mut rng);
        match TaResult::<AdminResponse>::from_framed_bytes(&pse_out).unwrap() {
            TaResult::Ok(AdminResponse::PreSignedExit {
                pubkey,
                signing_root,
                signature,
                ..
            }) => {
                assert_eq!(pubkey, d_scrypt.pubkey);
                assert!(verify_signing_root(&pubkey, &signing_root, &signature));
            }
            other => panic!("unexpected PreSignedExit response: {other:?}"),
        }
    }

    #[test]
    fn rejects_raw_argv_secrets_and_roundtrips_eip3076_json() {
        assert!(load_secret_string("my-plaintext-password", "password").is_err());
        assert!(load_secret_hex32(OFFICIAL_EIP2335_SK_HEX, "bls_sk").is_err());

        let sample = format!(
            r#"{{
              "metadata": {{
                "interchange_format_version": "5",
                "genesis_validators_root": "0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673"
              }},
              "data": [{{
                "pubkey": "0x{OFFICIAL_EIP2335_PK_HEX}",
                "signed_blocks": [{{"slot": "100"}}],
                "signed_attestations": [{{"source_epoch": "1", "target_epoch": "2"}}]
              }}]
            }}"#
        );
        let parsed = parse_eip3076_json(&sample).unwrap();
        let rendered = format_eip3076_json(&parsed).unwrap();
        let reparsed = parse_eip3076_json(&rendered).unwrap();
        assert_eq!(parsed, reparsed);
    }

    #[test]
    fn http_admin_client_real_rustls_mtls_handshake_and_rejection() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
        use rustls::server::WebPkiClientVerifier;
        use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
        use std::io::{Read, Write};
        use std::net::{IpAddr, Ipv4Addr, TcpListener};
        use std::sync::Arc;
        use std::thread;

        use crate::transport::{HttpAdminClient, HttpTlsConfig};

        let tmp = std::env::temp_dir().join(format!("tz_admin_mtls_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);

        // Generate real X.509 CA + server cert (SAN 127.0.0.1) + valid client cert.
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "tz-test-ca");
        let ca_kp = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();

        let mut srv_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        srv_params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let srv_kp = KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_kp, &ca_cert, &ca_kp).unwrap();

        let mut cli_params = CertificateParams::new(vec!["tz-admin-client".to_string()]).unwrap();
        cli_params
            .distinguished_name
            .push(DnType::CommonName, "tz-admin-client");
        let cli_kp = KeyPair::generate().unwrap();
        let cli_cert = cli_params.signed_by(&cli_kp, &ca_cert, &ca_kp).unwrap();

        let ca_pem_path = tmp.join("ca.pem");
        let cli_cert_path = tmp.join("client.pem");
        let cli_key_path = tmp.join("client.key");
        std::fs::write(&ca_pem_path, ca_cert.pem()).unwrap();
        std::fs::write(&cli_cert_path, cli_cert.pem()).unwrap();
        std::fs::write(&cli_key_path, cli_kp.serialize_pem()).unwrap();

        // Start a real rustls mTLS server requiring client cert signed by ca_cert.
        let mut client_roots = RootCertStore::empty();
        client_roots.add(ca_cert.der().clone()).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            Arc::clone(&provider),
        )
        .build()
        .unwrap();
        let srv_key = rustls_pki_types::PrivateKeyDer::try_from(srv_kp.serialize_der()).unwrap();
        let srv_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(verifier)
                .with_single_cert(vec![srv_cert.der().clone()], srv_key)
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((stream, _)) = listener.accept() {
                    let conn = ServerConnection::new(Arc::clone(&srv_cfg)).unwrap();
                    let mut tls = StreamOwned::new(conn, stream);
                    let mut buf = [0u8; 1024];
                    if tls.read(&mut buf).is_ok() {
                        let body = r#"{"initialized":false}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = tls.write_all(resp.as_bytes());
                        let _ = tls.flush();
                    }
                }
            }
        });

        let url = format!("https://127.0.0.1:{}", addr.port());

        // 1. Missing client cert MUST be rejected by mTLS server!
        let no_mtls = HttpAdminClient::new(
            &url,
            &HttpTlsConfig {
                ca_cert_path: Some(ca_pem_path.clone()),
                client_cert_path: None,
                client_key_path: None,
            },
        )
        .unwrap();
        assert!(no_mtls.get_status_json().is_err());

        // 2. Valid mTLS client cert MUST succeed!
        let with_mtls = HttpAdminClient::new(
            &url,
            &HttpTlsConfig {
                ca_cert_path: Some(ca_pem_path),
                client_cert_path: Some(cli_cert_path),
                client_key_path: Some(cli_key_path),
            },
        )
        .unwrap();
        let body = with_mtls.get_status_json().unwrap();
        assert_eq!(body, r#"{"initialized":false}"#);

        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ceremony_rejects_wrong_domain_and_exposes_spoofed_summary() {
        let gvr = [0x55; 32];
        let attacker_pk = SigningKey::from_bytes(&[0xDE; 32])
            .verifying_key()
            .to_bytes();
        let malicious_action = AdminAction::RotateAdminSet(AdminPolicy {
            threshold: 1,
            signers: vec![attacker_pk],
        });
        let mut bundle = build_unsigned_bundle(&gvr, 7, &malicious_action, "ignored");
        // Attacker tampers only with unauthenticated `action_summary` to claim harmless `keygen`.
        bundle.action_summary = "keygen".to_string();

        let report = inspect_unsigned_bundle(&bundle).expect("valid bundle still inspects");
        assert!(
            report.contains("RotateAdminSet(threshold=1/1"),
            "decoded_action must render real payload: {report}"
        );
        assert!(
            report.contains("admin_set_hash=0x"),
            "decoded_action must include admin_set_hash for UART1 cross-check: {report}"
        );
        assert!(
            report.contains(&hex::encode(attacker_pk)),
            "decoded_action must expose attacker signer pubkey: {report}"
        );
        assert!(
            report.contains("WARNING"),
            "spoofed action_summary must trigger loud WARNING: {report}"
        );

        // Wrong bundle domain MUST be rejected by inspect, sign, and combine (`LR-FW-01` / `FW-02`).
        let seed = Zeroizing::new([0x11; 32]);
        let valid_sig = sign_unsigned_bundle(&bundle, 0, &seed).unwrap();
        let mut bad_domain = bundle.clone();
        bad_domain.domain = "TZ-SIGNER-ADMIN-V2".to_string();
        assert!(inspect_unsigned_bundle(&bad_domain).is_err());
        assert!(sign_unsigned_bundle(&bad_domain, 0, &seed).is_err());
        assert!(combine_bundle_and_signatures(&bad_domain, &[valid_sig]).is_err());
    }

    #[test]
    fn presigned_exit_json_strict_beacon_api_schema_without_metadata() {
        let sig = [0xAB; 96];
        let rendered = format_presigned_exit_json(2048, 77, &sig).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&rendered).unwrap();
        let obj = parsed.as_object().expect("top-level JSON object");
        assert_eq!(
            obj.len(),
            2,
            "strict SignedVoluntaryExit must contain ONLY message and signature: {rendered}"
        );
        assert!(obj.get("metadata").is_none());
        assert_eq!(
            obj["signature"].as_str().unwrap(),
            format!("0x{}", hex::encode(sig))
        );
        let msg = obj["message"].as_object().expect("message object");
        assert_eq!(msg.len(), 2);
        assert_eq!(msg["epoch"].as_str().unwrap(), "2048");
        assert_eq!(msg["validator_index"].as_str().unwrap(), "77");
    }

    #[test]
    fn eip2335_scrypt_rejects_oversized_r_p_and_memory() {
        let base_scrypt = include_str!("../../../test-vectors/eip2335/scrypt.json");
        let make_evil = |n: u64, r: u64, p: u64| -> String {
            let mut v: serde_json::Value = serde_json::from_str(base_scrypt).unwrap();
            v["crypto"]["kdf"]["params"]["n"] = serde_json::json!(n);
            v["crypto"]["kdf"]["params"]["r"] = serde_json::json!(r);
            v["crypto"]["kdf"]["params"]["p"] = serde_json::json!(p);
            serde_json::to_string(&v).unwrap()
        };

        // r = 65 exceeds MAX_SCRYPT_R (64)
        let err_r = decrypt_keystore_json(&make_evil(1024, 65, 1), "pw")
            .err()
            .expect("oversized r must fail");
        assert!(err_r.contains("scrypt r="), "unexpected err: {err_r}");

        // p = 17 exceeds MAX_SCRYPT_P (16)
        let err_p = decrypt_keystore_json(&make_evil(1024, 8, 17), "pw")
            .err()
            .expect("oversized p must fail");
        assert!(err_p.contains("scrypt p="), "unexpected err: {err_p}");

        // n = 262144, r = 32 -> 128 * 32 * 262144 = 1 GiB > 512 MiB cap
        let err_mem = decrypt_keystore_json(&make_evil(262_144, 32, 1), "pw")
            .err()
            .expect("oversized memory must fail");
        assert!(err_mem.contains("memory"), "unexpected err: {err_mem}");
    }

    #[test]
    fn transport_hardening_http_parser_ipv6_and_strict_tls_pem() {
        use std::io::Cursor;

        // 1. IPv6 authority bracketing (`RT6-03` / `FW-04`)
        let v6 = HttpAdminClient::new("http://[::1]:9000", &HttpTlsConfig::default()).unwrap();
        assert_eq!(v6.socket_addr_string(), "[::1]:9000");

        // 2. Oversized newline-free HTTP header line (> 16 KiB) rejected without OOM
        let huge = format!("HTTP/1.1 200 OK\r\nX-Evil: {}\r\n\r\n", "A".repeat(20_000));
        assert!(read_http_response(Cursor::new(huge.as_bytes())).is_err());

        // 3. Dual Transfer-Encoding + Content-Length rejected (RFC 9112)
        let dual = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        assert!(read_http_response(Cursor::new(&dual[..])).is_err());

        // 4. Signed Content-Length `+5` rejected
        let plus_cl = b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello";
        assert!(read_http_response(Cursor::new(&plus_cl[..])).is_err());

        // 5. Malformed chunk terminator (`XX` instead of `\r\n`) rejected
        let bad_chunk =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n";
        assert!(read_http_response(Cursor::new(&bad_chunk[..])).is_err());

        // 6. Valid chunked response parses cleanly
        let good_chunk =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let (status, body) = read_http_response(Cursor::new(&good_chunk[..])).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, b"hello");

        // 7. Strict CA PEM (`ignored > 0`) and multi-key client PEM rejected (`RT6-03` / `LR-FW-03`)
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
        let tmp = std::env::temp_dir().join(format!("tz_admin_pem_strict_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);

        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_kp = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        let valid_ca_path = tmp.join("ca_valid.pem");
        std::fs::write(&valid_ca_path, ca_cert.pem()).unwrap();

        // CA file containing 1 valid cert + 1 garbage DER cert block -> ignored > 0 -> rejected!
        let bad_ca_path = tmp.join("ca_mixed.pem");
        std::fs::write(
            &bad_ca_path,
            format!(
                "{}\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
                ca_cert.pem()
            ),
        )
        .unwrap();
        assert!(HttpAdminClient::new(
            "https://127.0.0.1:9443",
            &HttpTlsConfig {
                ca_cert_path: Some(bad_ca_path),
                client_cert_path: None,
                client_key_path: None,
            }
        )
        .is_err());

        // Client key PEM with TWO private keys -> ambiguous -> rejected!
        let k1 = KeyPair::generate().unwrap();
        let k2 = KeyPair::generate().unwrap();
        let cli_cert = CertificateParams::new(vec!["cli".to_string()])
            .unwrap()
            .signed_by(&k1, &ca_cert, &ca_kp)
            .unwrap();
        let cli_cert_path = tmp.join("cli.pem");
        let multi_key_path = tmp.join("cli_multi.key");
        std::fs::write(&cli_cert_path, cli_cert.pem()).unwrap();
        std::fs::write(
            &multi_key_path,
            format!("{}\n{}", k1.serialize_pem(), k2.serialize_pem()),
        )
        .unwrap();
        let err = HttpAdminClient::new(
            "https://127.0.0.1:9443",
            &HttpTlsConfig {
                ca_cert_path: Some(valid_ca_path),
                client_cert_path: Some(cli_cert_path),
                client_key_path: Some(multi_key_path),
            },
        )
        .err()
        .expect("multi-key PEM must fail");
        assert!(
            err.contains("multiple private keys"),
            "unexpected multi-key error: {err}"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn code_review_cr1_01_02_06_http_eintr_framing_and_url_validation() {
        use std::io::{Error, ErrorKind, Read};

        // CR1-01: Reader injecting ErrorKind::Interrupted (EINTR) before every read chunk
        // MUST be retried seamlessly across status line, headers, chunk sizes, and body.
        struct EintrReader<'a> {
            data: &'a [u8],
            pos: usize,
            interrupt_next: bool,
        }
        impl Read for EintrReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.interrupt_next = !self.interrupt_next;
                if self.interrupt_next {
                    return Err(Error::new(ErrorKind::Interrupted, "simulated EINTR"));
                }
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                let n = buf.len().min(3).min(self.data.len() - self.pos);
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (st, body) = read_http_response(EintrReader {
            data: chunked,
            pos: 0,
            interrupt_next: false,
        })
        .expect("EINTR during HTTP read must retry cleanly");
        assert_eq!(st, 200);
        assert_eq!(body, b"hello world");

        // CR1-02: Premature EOF & strict RFC 9112 violations MUST fail closed!
        let bad_responses: &[&[u8]] = &[
            b"HTTP/1.1 200 OK",                                                // no newline
            b"HTTP/1.1 200 OK\r\n",                                            // EOF before blank line
            b"HTTP/1.1 200 OK\r\nX-Trunc: val",                                // mid-header EOF
            b"HTTP/1.99 200 OK\r\n\r\n",                                       // invalid HTTP version
            b"HTTP/1.1 200 OK\r\nMalformedHeaderNoColon\r\n\r\n",              // missing ':'
            b"HTTP/1.1 200 OK\r\nContent-Length : 5\r\n\r\nhello",             // space before ':'
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", // dup TE
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n", // truncated trailer EOF
            b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n",             // premature body EOF (no eager OOM)
        ];
        for raw in bad_responses {
            assert!(
                read_http_response(std::io::Cursor::new(*raw)).is_err(),
                "malformed HTTP response must fail: {:?}",
                String::from_utf8_lossy(raw)
            );
        }

        // CR1-06: Strict URL authority & path validation (CRLF, ?, #, @, empty host, port 0, +port, unbracketed :)
        let bad_urls = [
            "http://127.0.0.1:9000/foo\r\nX-Evil: 1",
            "http://127.0.0.1:9000/foo?bar=1",
            "http://127.0.0.1:9000/foo#frag",
            "http://user@127.0.0.1:9000",
            "http://[]:9000",
            "http://:9000",
            "http://127.0.0.1:0",
            "http://127.0.0.1:+9000",
            "http://a:b:9000",
            "http://[::1]:0",
            "http://[::1]:+9000",
        ];
        for url in bad_urls {
            assert!(
                HttpAdminClient::new(url, &HttpTlsConfig::default()).is_err(),
                "invalid URL must fail: {url}"
            );
        }
    }

    #[test]
    fn code_review_cr1_04_07_08_ceremony_secrets_and_strict_ints() {
        use crate::secrets::{parse_secret_hex32, parse_signer_spec};
        use tz_signer_wire::MAX_FEE_RECIPIENT_ALLOWLIST;

        // CR1-07: NFKD expanding characters allocate exact capacity once (zero reallocations).
        let expanded = normalize_eip2335_password("\u{00BC}\u{FDFA}test\u{0007}");
        assert_eq!(expanded.len(), expanded.capacity());
        assert!(expanded.len() > "\u{00BC}\u{FDFA}test".len());

        // CR1-07: Invalid secret hex error MUST NOT echo invalid secret characters.
        let err_hex = parse_secret_hex32("ZZZZZZZZ", "bls-sk").unwrap_err();
        assert!(
            !err_hex.contains('Z'),
            "secret hex error must not leak invalid char: {err_hex}"
        );

        // CR1-08: Reject signed `+N` in signer spec and EIP-3076 interchange JSON.
        assert!(parse_signer_spec("+0:env:UNUSED").is_err());
        let bad_ic = r#"{"metadata":{"interchange_format_version":"+5","genesis_validators_root":"0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673"},"data":[]}"#;
        assert!(parse_eip3076_json(bad_ic).is_err());

        // CR1-04 & CR1-08: Ceremony bundle validation rejects >64 fee recipients, invalid RotateAdminSet,
        // and duplicate signer_pubkey across distinct signer indices.
        let gvr = [0x42; 32];
        let seed0 = Zeroizing::new([0x10; 32]);
        let bad_policy_bundle = build_unsigned_bundle(
            &gvr,
            1,
            &AdminAction::UpdatePolicy(PolicyConfig {
                fee_recipient_allowlist: (0..=MAX_FEE_RECIPIENT_ALLOWLIST)
                    .map(|i| [i as u8; 20])
                    .collect(),
                ..PolicyConfig::default()
            }),
            "update-policy",
        );
        assert!(inspect_unsigned_bundle(&bad_policy_bundle).is_err());
        assert!(sign_unsigned_bundle(&bad_policy_bundle, 0, &seed0).is_err());

        let bad_rotate_bundle = build_unsigned_bundle(
            &gvr,
            1,
            &AdminAction::RotateAdminSet(AdminPolicy {
                threshold: 0,
                signers: vec![[0x01; 32]],
            }),
            "rotate-admin-set",
        );
        assert!(inspect_unsigned_bundle(&bad_rotate_bundle).is_err());

        let ok_bundle = build_unsigned_bundle(&gvr, 1, &AdminAction::GenerateKey, "keygen");
        let sig_a = sign_unsigned_bundle(&ok_bundle, 0, &seed0).unwrap();
        let sig_b = sign_unsigned_bundle(&ok_bundle, 1, &seed0).unwrap();
        let dup_err = combine_bundle_and_signatures(&ok_bundle, &[sig_a, sig_b]).unwrap_err();
        assert!(
            dup_err.contains("duplicate partial signature from the same signer_pubkey"),
            "unexpected dup pubkey err: {dup_err}"
        );
    }
}
