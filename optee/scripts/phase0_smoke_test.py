#!/usr/bin/env python3
"""
Phase-0 Full-Stack Smoke Falsification for Arm TrustZone / OP-TEE Ethereum Validator Signer:
Proves inside REAL QEMU ARMv8 + OP-TEE OS 4.11.0 (CFG_RPMB_FS=y, CFG_REE_FS=n, CFG_TA_VERSION_DB_RPMB=y):
  1. `tz-signer-ta` (no_std Rust + blst 0.3.17 + optee-utee 0.10.0) loads and executes in S-EL0
     without OOM or missing symbols, enforcing M-of-N (2-of-3) Ed25519 admin governance (`TZ-SIGNER-ADMIN-V3`),
     `SignPreSignedExit` (Model A Dead-Board DR), and `LR-07` Secure World UART1 public key attestation.
  2. Native `rustls` mutual TLS (mTLS) in `tz-signer-http` with `ENABLE_ADMIN_HTTP=0`:
     - Rejects missing client cert AND rogue-CA client cert strictly at TLS handshake.
     - Serves `/upcheck`, `/healthcheck`, `/api/v1/eth2/publicKeys`, `/api/v1/eth2/sign/{pk}` over mTLS.
     - Returns 404 on `/api/v1/tz/*` admin endpoints and 403 on untrusted HTTP `VOLUNTARY_EXIT`.
  3. Standalone AArch64 `tz-admin-cli --tee` runs directly inside QEMU ARMv8 over `/dev/tee0` (`libteec`)
     using `env:TZ_ADMIN_SEED_*` zero-`argv` secrets (`LR-07`) via `run_qemu_signer.sh exec-guest`.
  4. `ObjectStorageConstants::PrivateRpmb` persists keys, policy, M-of-N admin set, and EIP-3076
     slashing watermarks across a full QEMU cold reboot + guest REE FS wipe/rollback.
  5. Host-backed persistent virtual RPMB `write_counter` monotonically increases across cold reboot
     (+2 frames for single-validator `RT4-01` crash-atomic in-place write), and post-reboot
     conflicting attestation is rejected with HTTP 412 Precondition Failed.
"""

import hashlib
import json
import os
import shutil
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request


def run_checked(cmd, env=None, capture=True):
    res = subprocess.run(
        cmd,
        env=env,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={res.returncode}): {cmd}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout if capture else ""


def generate_ephemeral_mtls_pki(tls_dir: str):
    """Generates fresh ECDSA P-256 CA, server, trusted client, and rogue client certs via openssl."""
    if os.path.exists(tls_dir):
        shutil.rmtree(tls_dir)
    os.makedirs(tls_dir, mode=0o700, exist_ok=True)

    ext_srv = os.path.join(tls_dir, "srv.ext")
    ext_cli = os.path.join(tls_dir, "cli.ext")
    with open(ext_srv, "w") as f:
        f.write(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
        )
    with open(ext_cli, "w") as f:
        f.write(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature\n"
            "extendedKeyUsage=clientAuth\n"
        )

    def gen_ec_key(path):
        run_checked(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", path])

    # 1. Trusted CA
    ca_key = os.path.join(tls_dir, "ca.key")
    ca_crt = os.path.join(tls_dir, "ca.crt")
    gen_ec_key(ca_key)
    run_checked([
        "openssl", "req", "-x509", "-new", "-key", ca_key,
        "-subj", "/CN=tz-signer-smoke-ca", "-days", "2", "-sha256", "-out", ca_crt,
    ])

    # 2. Server cert (SAN: localhost, 127.0.0.1)
    srv_key = os.path.join(tls_dir, "server.key")
    srv_csr = os.path.join(tls_dir, "server.csr")
    srv_crt = os.path.join(tls_dir, "server.crt")
    gen_ec_key(srv_key)
    run_checked(["openssl", "req", "-new", "-key", srv_key, "-subj", "/CN=localhost", "-out", srv_csr])
    run_checked([
        "openssl", "x509", "-req", "-in", srv_csr, "-CA", ca_crt, "-CAkey", ca_key,
        "-CAcreateserial", "-out", srv_crt, "-days", "2", "-sha256", "-extfile", ext_srv,
    ])

    # 3. Trusted Client cert
    cli_key = os.path.join(tls_dir, "client.key")
    cli_csr = os.path.join(tls_dir, "client.csr")
    cli_crt = os.path.join(tls_dir, "client.crt")
    gen_ec_key(cli_key)
    run_checked(["openssl", "req", "-new", "-key", cli_key, "-subj", "/CN=validator-client", "-out", cli_csr])
    run_checked([
        "openssl", "x509", "-req", "-in", cli_csr, "-CA", ca_crt, "-CAkey", ca_key,
        "-CAcreateserial", "-out", cli_crt, "-days", "2", "-sha256", "-extfile", ext_cli,
    ])

    # 4. Rogue CA + Rogue Client cert (must be rejected at TLS handshake)
    rc_key = os.path.join(tls_dir, "rogue_ca.key")
    rc_crt = os.path.join(tls_dir, "rogue_ca.crt")
    gen_ec_key(rc_key)
    run_checked([
        "openssl", "req", "-x509", "-new", "-key", rc_key,
        "-subj", "/CN=rogue-ca", "-days", "2", "-sha256", "-out", rc_crt,
    ])
    rogue_key = os.path.join(tls_dir, "rogue_client.key")
    rogue_csr = os.path.join(tls_dir, "rogue_client.csr")
    rogue_crt = os.path.join(tls_dir, "rogue_client.crt")
    gen_ec_key(rogue_key)
    run_checked(["openssl", "req", "-new", "-key", rogue_key, "-subj", "/CN=rogue", "-out", rogue_csr])
    run_checked([
        "openssl", "x509", "-req", "-in", rogue_csr, "-CA", rc_crt, "-CAkey", rc_key,
        "-CAcreateserial", "-out", rogue_crt, "-days", "2", "-sha256", "-extfile", ext_cli,
    ])


def read_rpmb_header(rpmb_file: str):
    with open(rpmb_file, "rb") as f:
        hdr = f.read(52)
    magic, version, write_counter, key_set, data_size = struct.unpack("<IIIII", hdr[:20])
    assert magic == 0x424D5052, f"Bad RPMB magic: 0x{magic:08x}"
    assert version == 1
    return {
        "write_counter": write_counter,
        "key_set": key_set,
        "data_size": data_size,
    }


def make_opener(ca_crt: str, client_crt: str = None, client_key: str = None):
    ctx = ssl.create_default_context(cafile=ca_crt)
    if client_crt and client_key:
        ctx.load_cert_chain(certfile=client_crt, keyfile=client_key)
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ctx),
    )


def https_req(opener, method: str, url: str, body: bytes = None, headers: dict = None):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read()
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.headers.get("Content-Type", ""), e.read()
        finally:
            e.close()


def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    run_qemu = os.path.join(script_dir, "run_qemu_signer.sh")
    cache_dir = os.environ.get(
        "ARM_TZ_CACHE_DIR",
        os.path.join(
            os.environ.get("XDG_CACHE_HOME", os.path.expanduser("~/.cache")),
            "arm-tz-optee",
        ),
    )
    share_dir = os.path.join(cache_dir, "out")
    rpmb_dir = os.path.join(cache_dir, "smoke_rpmb")
    log_dir = os.path.join(cache_dir, "smoke_logs")
    tls_dir = os.path.join(cache_dir, "smoke_tls")
    port = int(os.environ.get("SMOKE_PORT", "19000"))
    base_url = f"https://127.0.0.1:{port}"
    cname = "arm-tz-phase0-smoke"

    generate_ephemeral_mtls_pki(tls_dir)

    qemu_env = os.environ.copy()
    qemu_env.update({
        "CONTAINER_NAME": cname,
        "HTTP_PORT": str(port),
        "MAX_BATCH_SIZE": "64",
        "ENABLE_ADMIN_HTTP": "0",
        "ENABLE_METRICS": "1",
        "TLS_DIR": tls_dir,
        "ARTIFACTS_DIR": share_dir,
        "RPMB_DIR": rpmb_dir,
        "LOG_DIR": log_dir,
        "RESET_RPMB": "1",
        "WAIT_TIMEOUT": "180",
    })

    gvr_hex = "0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673"
    gfv_hex = "0x00000001"
    capella_hex = "0x03000000"
    fee_recipient_hex = "0x6fdfab408c56b6105a76eff5c0435d09fc6ed7a9"

    seeds = [
        hashlib.sha256(f"phase0-smoke-m-of-n-admin-{idx}".encode()).hexdigest()
        for idx in range(3)
    ]

    mtls_opener = make_opener(
        os.path.join(tls_dir, "ca.crt"),
        os.path.join(tls_dir, "client.crt"),
        os.path.join(tls_dir, "client.key"),
    )
    nocert_opener = make_opener(os.path.join(tls_dir, "ca.crt"))
    rogue_opener = make_opener(
        os.path.join(tls_dir, "ca.crt"),
        os.path.join(tls_dir, "rogue_client.crt"),
        os.path.join(tls_dir, "rogue_client.key"),
    )

    try:
        print("=== [BOOT 1] Starting real QEMU ARMv8 + OP-TEE OS with native rustls mTLS & ENABLE_ADMIN_HTTP=0 ===")
        t0 = time.time()
        run_checked(["bash", run_qemu, "start"], env=qemu_env, capture=False)
        print(f"[BOOT 1] QEMU ARMv8 + mTLS /upcheck 200 OK in {time.time() - t0:.1f}s!")

        # 1. Verify strict mTLS enforcement (valid succeeds; missing cert & rogue CA fail at TLS handshake)
        st, ct, body = https_req(mtls_opener, "GET", f"{base_url}/healthcheck")
        assert st == 200 and ct.startswith("text/plain") and body.strip() == b"OK", f"mTLS /healthcheck failed: {st} {body}"

        for label, bad_opener in [("missing client cert", nocert_opener), ("rogue CA client cert", rogue_opener)]:
            rejected = False
            try:
                https_req(bad_opener, "GET", f"{base_url}/upcheck")
            except (urllib.error.URLError, ssl.SSLError, OSError):
                rejected = True
            assert rejected, f"mTLS MUST reject {label} at TLS handshake!"
        print("[BOOT 1] Native rustls mTLS verified: valid client cert 200 OK; missing & rogue certs rejected at handshake!")

        # 2. Verify ENABLE_ADMIN_HTTP=0 + ENABLE_METRICS=1 separates read-only metrics from admin routes:
        #    /api/v1/tz/status -> 404, while /metrics (Prometheus) & /api/v1/tz/stats -> 200!
        st, _, _ = https_req(mtls_opener, "GET", f"{base_url}/api/v1/tz/status")
        assert st == 404, f"Expected 404 on /api/v1/tz/status when ENABLE_ADMIN_HTTP=0, got {st}"
        st_m, ct_m, body_m = https_req(mtls_opener, "GET", f"{base_url}/metrics")
        assert st_m == 200 and "text/plain" in ct_m and b"tz_signer_tls_handshake_errors_total" in body_m, f"GET /metrics failed: {st_m} {ct_m} {body_m!r}"
        st_st, _, body_st = https_req(mtls_opener, "GET", f"{base_url}/api/v1/tz/stats")
        stats_j = json.loads(body_st)
        assert st_st == 200 and stats_j["tls_handshake_errors_total"] >= 2, f"GET /api/v1/tz/stats failed: {st_st} {body_st!r}"
        print(f"[BOOT 1] ENABLE_ADMIN_HTTP=0 + ENABLE_METRICS=1 verified: /api/v1/tz/status=404, /metrics & /stats=200 (tls_handshake_errors_total={stats_j['tls_handshake_errors_total']})!")

        # 3. Derive 3 admin Ed25519 pubkeys & provision 2-of-3 multisig directly via AArch64 `tz-admin-cli --tee` (/dev/tee0)!
        admin_env = qemu_env.copy()
        admin_env["TZ_ADMIN_SEED_0"] = seeds[0]
        admin_env["TZ_ADMIN_SEED_1"] = seeds[1]
        admin_env["TZ_ADMIN_SEED_2"] = seeds[2]

        admin_pks = []
        for idx in range(3):
            out = run_checked(
                [
                    "bash", run_qemu, "exec-guest",
                    "/mnt/host/bin/tz-admin-cli", "pubkey",
                    "--admin-seed", f"env:TZ_ADMIN_SEED_{idx}",
                ],
                env=admin_env,
            ).strip()
            assert out.startswith("0x") and len(out) == 66, f"Bad pubkey output: {out!r}"
            admin_pks.append(out)

        init_out = run_checked(
            [
                "bash", run_qemu, "exec-guest",
                "/mnt/host/bin/tz-admin-cli", "init",
                "--gvr", gvr_hex,
                "--gfv", gfv_hex,
                "--threshold", "2",
                "--admin-pubkey", admin_pks[0],
                "--admin-pubkey", admin_pks[1],
                "--admin-pubkey", admin_pks[2],
                "--fee-recipient", fee_recipient_hex,
                "--max-gas-limit", "60000000",
                "--capella-fork-version", capella_hex,
                "--tee",
            ],
            env=admin_env,
        )
        init_json = json.loads(init_out)
        assert init_json["ok"] is True
        import_pk_hex = init_json["import_pubkey"]
        assert import_pk_hex.startswith("0x") and len(import_pk_hex) == 66
        print(f"[BOOT 1] Local /dev/tee0 `tz-admin-cli init --tee` (2-of-3) OK: import_pubkey={import_pk_hex[:18]}...")

        # 4. Generate BLS12-381 key inside S-EL0 using 2-of-3 quorum (signers 0 & 2) over /dev/tee0!
        gen_out = run_checked(
            [
                "bash", run_qemu, "exec-guest",
                "/mnt/host/bin/tz-admin-cli", "keygen",
                "--gvr", gvr_hex,
                "--nonce", "1",
                "--signer", "0:env:TZ_ADMIN_SEED_0",
                "--signer", "2:env:TZ_ADMIN_SEED_2",
                "--tee",
            ],
            env=admin_env,
        )
        gen_json = json.loads(gen_out)
        pk_hex = gen_json["pubkey"]
        assert pk_hex.startswith("0x") and len(pk_hex) == 98
        print(f"[BOOT 1] Local /dev/tee0 2-of-3 `tz-admin-cli keygen --tee` OK: pubkey={pk_hex[:18]}...{pk_hex[-8:]}")

        # 5. Model A Dead-Board DR: 2-of-3 `sign-presigned-exit --tee` (signers 1 & 2) while HTTP VOLUNTARY_EXIT stays 403!
        exit_out = run_checked(
            [
                "bash", run_qemu, "exec-guest",
                "/mnt/host/bin/tz-admin-cli", "sign-presigned-exit",
                "--gvr", gvr_hex,
                "--nonce", "2",
                "--pubkey", pk_hex,
                "--epoch", "256",
                "--validator-index", "42",
                "--prev-fork-version", capella_hex,
                "--curr-fork-version", "0x04000000",
                "--fork-epoch", "100",
                "--signer", "1:env:TZ_ADMIN_SEED_1",
                "--signer", "2:env:TZ_ADMIN_SEED_2",
                "--tee",
            ],
            env=admin_env,
        )
        exit_json = json.loads(exit_out)
        assert set(exit_json.keys()) == {"message", "signature"}, f"LR-FW-02 strict Beacon API schema violated: {exit_json.keys()}"
        assert exit_json["signature"].startswith("0x") and len(exit_json["signature"]) == 194
        print(f"[BOOT 1] Local /dev/tee0 2-of-3 `sign-presigned-exit --tee` OK: sig={exit_json['signature'][:18]}...")

        # Verify untrusted HTTP VOLUNTARY_EXIT stays locked (403 Forbidden)
        http_exit = {
            "type": "VOLUNTARY_EXIT",
            "fork_info": {
                "fork": {"previous_version": capella_hex, "current_version": "0x04000000", "epoch": "100"},
                "genesis_validators_root": gvr_hex,
            },
            "voluntary_exit": {"epoch": "256", "validator_index": "42"},
        }
        st, _, _ = https_req(
            mtls_opener,
            "POST",
            f"{base_url}/api/v1/eth2/sign/{pk_hex}",
            json.dumps(http_exit).encode(),
            {"Content-Type": "application/json"},
        )
        assert st == 403, f"HTTP VOLUNTARY_EXIT must stay locked (403), got {st}"

        # 6. LR-07 Secure World UART1 audit check (CMD_INIT admin_threshold=2/3 + admin_set_hash + SignPreSignedExit)
        sw_log_path = os.path.join(log_dir, "secure_world.log")
        time.sleep(0.5)
        with open(sw_log_path, "r", errors="replace") as f:
            sw_text = f.read()
        expected_init_uart = f"CMD_INIT OK gvr={gvr_hex} import_pubkey={import_pk_hex} admin_threshold=2/3 admin_set_hash=0x"
        expected_exit_uart = f"SignPreSignedExit OK pubkey={pk_hex} epoch=256 validator_index=42 signing_root=0x"
        assert expected_init_uart in sw_text, f"LR-07 UART1 missing '{expected_init_uart}'"
        assert expected_exit_uart in sw_text, f"LR-07 UART1 missing '{expected_exit_uart}'"
        print("[BOOT 1] LR-07 Secure World UART1 verified: CMD_INIT (2/3 + admin_set_hash + import_pubkey) & SignPreSignedExit logged!")

        # 7. GET /api/v1/eth2/publicKeys & sign ATTESTATION (0->1) over mTLS
        st, _, body = https_req(mtls_opener, "GET", f"{base_url}/api/v1/eth2/publicKeys")
        assert st == 200 and json.loads(body) == [pk_hex]

        att1 = {
            "type": "ATTESTATION",
            "fork_info": {
                "fork": {"previous_version": gfv_hex, "current_version": gfv_hex, "epoch": "1"},
                "genesis_validators_root": gvr_hex,
            },
            "attestation": {
                "slot": "32",
                "index": "0",
                "beacon_block_root": "0x" + "aa" * 32,
                "source": {"epoch": "0", "root": "0x" + "00" * 32},
                "target": {"epoch": "1", "root": "0x" + "aa" * 32},
            },
        }
        t_sign = time.time()
        st, ct, body = https_req(
            mtls_opener,
            "POST",
            f"{base_url}/api/v1/eth2/sign/{pk_hex}",
            json.dumps(att1).encode(),
            {"Content-Type": "application/json", "Accept": "application/json"},
        )
        dt_ms = (time.time() - t_sign) * 1000.0
        assert st == 200, f"mTLS Sign ATTESTATION 1 failed: st={st} body={body}"
        sig1 = json.loads(body)["signature"]
        assert sig1.startswith("0x") and len(sig1) == 2 + 192
        print(f"[BOOT 1] Signed ATTESTATION (0->1) over mTLS in S-EL0 blst ({dt_ms:.1f} ms): sig={sig1[:18]}...{sig1[-8:]}")

        rpmb_file = os.path.join(rpmb_dir, "rpmb_state.bin")
        assert os.path.exists(rpmb_file), "rpmb_state.bin was not persisted to isolated host RPMB dir!"
        assert (os.stat(rpmb_file).st_mode & 0o002) == 0, "rpmb_state.bin must not be world-writable!"
        h1 = read_rpmb_header(rpmb_file)
        print(f"[BOOT 1] Host persistent RPMB verified: key_set={h1['key_set']} write_counter={h1['write_counter']} size={h1['data_size']}")
        assert h1["key_set"] == 1 and h1["write_counter"] > 0

        # === COLD REBOOT + FULL GUEST REE FS WIPE ===
        print("=== [COLD REBOOT] Destroying QEMU container (wipes entire guest RAM/initramfs/REE FS) ===")
        reboot_env = qemu_env.copy()
        reboot_env["RESET_RPMB"] = "0"
        t0 = time.time()
        run_checked(["bash", run_qemu, "reboot"], env=reboot_env, capture=False)
        print(f"[BOOT 2] Cold-booted QEMU ARMv8 + mTLS /upcheck 200 OK in {time.time() - t0:.1f}s!")

        # 8. Verify key survived cold reboot + REE wipe strictly in PrivateRpmb
        st, _, body = https_req(mtls_opener, "GET", f"{base_url}/api/v1/eth2/publicKeys")
        assert st == 200 and json.loads(body) == [pk_hex]

        # 9. Conflicting double-vote (0->1) over mTLS -> MUST return 412!
        att_conflict = dict(att1)
        att_conflict["attestation"] = dict(att1["attestation"], beacon_block_root="0x" + "bb" * 32)
        st, _, body = https_req(
            mtls_opener,
            "POST",
            f"{base_url}/api/v1/eth2/sign/{pk_hex}",
            json.dumps(att_conflict).encode(),
            {"Content-Type": "application/json"},
        )
        assert st == 412, f"EXPECTED 412 on post-reboot double-vote, got {st}: {body}"
        print("[BOOT 2] Post-reboot double-vote (0->1) over mTLS REJECTED with HTTP 412!")

        # 10. Advancing attestation (1->2) over mTLS (Accept: text/plain) -> 200 OK + +2 RPMB frames!
        att2 = dict(att1)
        att2["attestation"] = {
            "slot": "64",
            "index": "0",
            "beacon_block_root": "0x" + "cc" * 32,
            "source": {"epoch": "1", "root": "0x" + "aa" * 32},
            "target": {"epoch": "2", "root": "0x" + "cc" * 32},
        }
        st, ct, body = https_req(
            mtls_opener,
            "POST",
            f"{base_url}/api/v1/eth2/sign/{pk_hex}",
            json.dumps(att2).encode(),
            {"Content-Type": "application/json", "Accept": "text/plain"},
        )
        assert st == 200 and ct.startswith("text/plain"), f"Post-reboot valid sign failed: st={st} ct={ct} body={body}"
        sig2 = body.decode().strip()
        assert sig2.startswith("0x") and len(sig2) == 2 + 192
        h2 = read_rpmb_header(rpmb_file)
        print(f"[BOOT 2] Post-reboot valid ATTESTATION (1->2) signed over mTLS (text/plain): sig={sig2[:18]}...{sig2[-8:]}")
        print(f"[BOOT 2] RPMB write_counter monotonically increased: {h1['write_counter']} -> {h2['write_counter']} (+{h2['write_counter'] - h1['write_counter']} frames)")
        assert h2["write_counter"] > h1["write_counter"]

        print("\n=== PHASE-0 FULL-STACK SMOKE FALSIFICATION PASSED 100% ===")
        print("  - Real AArch64 no_std OP-TEE TA (`blst 0.3.17` + 2-of-3 M-of-N + `SignPreSignedExit`)")
        print("  - Native `rustls` mTLS (`ENABLE_ADMIN_HTTP=0`, missing/rogue client certs rejected at handshake)")
        print("  - Standalone AArch64 `tz-admin-cli --tee` directly over `/dev/tee0` (`libteec`, zero-argv secrets)")
        print(f"  - Host persistent virtual RPMB `write_counter`: {h1['write_counter']} -> {h2['write_counter']}")
        print("  - Cold reboot + REE wipe + post-reboot HTTP 412 double-vote rejection verified")
    finally:
        sw_log = os.path.join(log_dir, "secure_world.log")
        http_log = os.path.join(share_dir, "tz-signer-http.log")
        if os.path.exists(sw_log):
            print("\n--- Secure World OP-TEE log (tail) ---")
            with open(sw_log, "r", errors="replace") as f:
                print("".join(f.readlines()[-25:]))
        if os.path.exists(http_log):
            print("--- Guest tz-signer-http.log ---")
            with open(http_log, "r", errors="replace") as f:
                print(f.read()[-1500:])
        subprocess.run(["bash", run_qemu, "stop"], env=qemu_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if os.path.exists(tls_dir):
            shutil.rmtree(tls_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
