//! P1-1 regression tests proving:
//! 1. All removed plaintext CLI secret flags (`--pq-psk`, `--password`, `--bls-sk`,
//!    `--xmss-seed`, `--vrf-seed`, `--backup-x25519-sk`, `--backup-pq-psk`) are REJECTED by Clap.
//! 2. Replacement `--*-file` and `--*-stdin` flags parse cleanly and load secrets into
//!    `Zeroizing` buffers with trailing newline trimming.
//! 3. Unix secret file permission validation rejects group/other-readable mode bits (`0o644`,
//!    `0o640`, `0o604`, `0o660`, etc.) and accepts `0o600` / `0o400`.

use std::io::Cursor;

use clap::Parser;
use tz_admin_cli::cli::{Cli, Command};
use tz_admin_cli::client::{load_secret_string, write_private_file_atomic};
use tz_admin_cli::secret_input::{
    check_secret_file_permissions, load_optional_secret_hex32, load_optional_secret_string,
    read_secret_file, read_secret_from_reader, read_secret_hex32_file, validate_secret_file_mode,
};

const GVR: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";
const PK32: &str = "0x2222222222222222222222222222222222222222222222222222222222222222";

#[test]
fn p1_1_legacy_plaintext_secret_cli_flags_are_rejected_by_clap() {
    let rejected_cases: &[(&str, &[&str])] = &[
        (
            "init --pq-psk",
            &[
                "tz-admin-cli", "init", "--gvr", GVR, "--gfv", "0x00000000", "--admin-key", PK32,
                "--pq-psk", "deadbeef", "--tee",
            ],
        ),
        (
            "import --pq-psk",
            &[
                "tz-admin-cli", "import", "--keystore", "ks.json", "--password-file", "pw.txt",
                "--pq-psk", "deadbeef", "--signer", "0:file:k.json", "--tee",
            ],
        ),
        (
            "import --password",
            &[
                "tz-admin-cli", "import", "--keystore", "ks.json", "--password", "hunter2",
                "--pq-psk-file", "psk.hex", "--signer", "0:file:k.json", "--tee",
            ],
        ),
        (
            "import --bls-sk",
            &[
                "tz-admin-cli", "import", "--bls-sk", "deadbeef", "--pq-psk-file", "psk.hex",
                "--signer", "0:file:k.json", "--tee",
            ],
        ),
        (
            "import --xmss-seed",
            &[
                "tz-admin-cli", "import", "--xmss-seed", "deadbeef", "--pq-psk-file", "psk.hex",
                "--signer", "0:file:k.json", "--tee",
            ],
        ),
        (
            "import --vrf-seed",
            &[
                "tz-admin-cli", "import", "--bls-sk-file", "bls.hex", "--vrf-seed", "deadbeef",
                "--pq-psk-file", "psk.hex", "--signer", "0:file:k.json", "--tee",
            ],
        ),
        (
            "import --backup-x25519-sk",
            &[
                "tz-admin-cli", "import", "--backup", "b.json", "--backup-x25519-sk", "deadbeef",
                "--pq-psk-file", "psk.hex", "--signer", "0:file:k.json", "--tee",
            ],
        ),
        (
            "import --backup-pq-psk",
            &[
                "tz-admin-cli", "import", "--backup", "b.json", "--backup-x25519-sk-file", "sk.hex",
                "--backup-pq-psk", "deadbeef", "--pq-psk-file", "psk.hex", "--signer",
                "0:file:k.json", "--tee",
            ],
        ),
    ];

    for (label, argv) in rejected_cases {
        let res = Cli::try_parse_from(*argv);
        assert!(
            res.is_err(),
            "plaintext CLI flag case '{label}' MUST be rejected by Clap"
        );
    }
}

#[test]
fn p1_1_file_and_stdin_secret_flags_parse_and_conflict_safely() {
    let init_file = Cli::try_parse_from([
        "tz-admin-cli", "init", "--gvr", GVR, "--gfv", "0x00000000", "--admin-key", PK32,
        "--pq-psk-file", "psk.hex", "--tee",
    ])
    .expect("init --pq-psk-file");
    assert!(matches!(
        init_file.command,
        Command::Init { pq_psk_file: Some(_), pq_psk_stdin: false, .. }
    ));

    let init_stdin = Cli::try_parse_from([
        "tz-admin-cli", "init", "--gvr", GVR, "--gfv", "0x00000000", "--admin-key", PK32,
        "--pq-psk-stdin", "--tee",
    ])
    .expect("init --pq-psk-stdin");
    assert!(matches!(
        init_stdin.command,
        Command::Init { pq_psk_file: None, pq_psk_stdin: true, .. }
    ));

    // Mutually exclusive --pq-psk-file and --pq-psk-stdin MUST be rejected.
    assert!(Cli::try_parse_from([
        "tz-admin-cli", "init", "--gvr", GVR, "--gfv", "0x00000000", "--admin-key", PK32,
        "--pq-psk-file", "psk.hex", "--pq-psk-stdin", "--tee",
    ])
    .is_err());

    let imp_files = Cli::try_parse_from([
        "tz-admin-cli", "import", "--keystore", "ks.json", "--password-file", "pw.txt",
        "--bls-sk-file", "bls.hex", "--xmss-seed-file", "xmss.hex", "--vrf-seed-file", "vrf.hex",
        "--backup-x25519-sk-file", "bk.hex", "--backup-pq-psk-file", "bk_psk.hex",
        "--pq-psk-file", "psk.hex", "--signer", "0:file:k.json", "--tee",
    ])
    .expect("import with --*-file flags");
    assert!(matches!(
        imp_files.command,
        Command::Import {
            password_file: Some(_),
            password_stdin: false,
            bls_sk_file: Some(_),
            xmss_seed_file: Some(_),
            vrf_seed_file: Some(_),
            backup_x25519_sk_file: Some(_),
            backup_pq_psk_file: Some(_),
            pq_psk_file: Some(_),
            pq_psk_stdin: false,
            ..
        }
    ));

    let imp_pw_stdin = Cli::try_parse_from([
        "tz-admin-cli", "import", "--keystore", "ks.json", "--password-stdin",
        "--pq-psk-file", "psk.hex", "--signer", "0:file:k.json", "--tee",
    ])
    .expect("import --password-stdin + --pq-psk-file");
    assert!(matches!(
        imp_pw_stdin.command,
        Command::Import { password_stdin: true, pq_psk_stdin: false, .. }
    ));

    // Cannot read both --password-stdin and --pq-psk-stdin from stdin simultaneously.
    assert!(Cli::try_parse_from([
        "tz-admin-cli", "import", "--keystore", "ks.json", "--password-stdin",
        "--pq-psk-stdin", "--signer", "0:file:k.json", "--tee",
    ])
    .is_err());

    // Omitting both --pq-psk-file and --pq-psk-stdin on import MUST be rejected.
    assert!(Cli::try_parse_from([
        "tz-admin-cli", "import", "--keystore", "ks.json", "--password-file", "pw.txt",
        "--signer", "0:file:k.json", "--tee",
    ])
    .is_err());
}

#[test]
fn p1_1_secret_file_loaders_and_permission_mode_validation() {
    // Permission validator MUST reject group/other-readable mode bits and accept 0600 / 0400.
    for bad_mode in [0o644u32, 0o640, 0o604, 0o660, 0o666, 0o755, 0o777, 0o100644, 0o100640] {
        let err = validate_secret_file_mode(bad_mode, "secret.key", "pq-psk").unwrap_err();
        assert!(
            err.contains("unsafe permissions"),
            "mode 0o{bad_mode:o} should be rejected, got: {err}"
        );
    }
    for ok_mode in [0o600u32, 0o400, 0o200, 0o100600, 0o100400] {
        assert!(
            validate_secret_file_mode(ok_mode, "secret.key", "pq-psk").is_ok(),
            "mode 0o{ok_mode:o} should be accepted"
        );
    }

    // Load secrets from private files into Zeroizing buffers with CRLF/LF trimming.
    let tmp = tempfile::tempdir().unwrap();
    let hex_path = tmp.path().join("psk.hex");
    let expected = [0xab_u8; 32];
    write_private_file_atomic(&hex_path, format!("0x{}\r\n", hex::encode(expected)).as_bytes())
        .unwrap();
    assert!(check_secret_file_permissions(&hex_path, "pq-psk").is_ok());

    let loaded_hex = read_secret_hex32_file(&hex_path, "pq-psk").unwrap();
    assert_eq!(*loaded_hex, expected);

    let opt_hex = load_optional_secret_hex32(Some(&hex_path), false, "pq-psk")
        .unwrap()
        .unwrap();
    assert_eq!(*opt_hex, expected);
    assert!(load_optional_secret_hex32(Some(&hex_path), true, "pq-psk").is_err());

    let pw_path = tmp.path().join("pw.txt");
    write_private_file_atomic(&pw_path, b"correct-horse-battery\r\n").unwrap();
    let loaded_pw = read_secret_file(&pw_path, "password").unwrap();
    assert_eq!(loaded_pw.as_str(), "correct-horse-battery");

    let opt_pw = load_optional_secret_string(Some(&pw_path), false, "password")
        .unwrap()
        .unwrap();
    assert_eq!(opt_pw.as_str(), "correct-horse-battery");
    assert!(load_optional_secret_string(Some(&pw_path), true, "password").is_err());

    let from_reader = read_secret_from_reader(Cursor::new(b"stdin-secret\n"), "password").unwrap();
    assert_eq!(from_reader.as_str(), "stdin-secret");

    // Raw CLI argv strings remain forbidden in load_secret_string (used by --signer).
    assert!(load_secret_string("deadbeef", "signer-key").is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let loose_path = tmp.path().join("loose.hex");
        std::fs::write(&loose_path, hex::encode(expected)).unwrap();
        std::fs::set_permissions(&loose_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_secret_hex32_file(&loose_path, "pq-psk").is_err());
        assert!(load_secret_string(&format!("file:{}", loose_path.display()), "signer-key").is_err());

        std::fs::set_permissions(&loose_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(*read_secret_hex32_file(&loose_path, "pq-psk").unwrap(), expected);
    }
}
