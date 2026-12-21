#!/usr/bin/env python3
"""
V4 Full-Stack Live QEMU ARMv8 + OP-TEE 4.11.0 (CFG_RPMB_FS=y, CFG_REE_FS=n, CFG_TA_VERSION_DB_RPMB=y)
mTLS HTTP + `/dev/tee0` CLI + Cold-Reboot REE-Wipe Rollback Verification.

Proves end-to-end across REAL AArch64 binaries inside QEMU ARMv8 (`tz-signer-ta` + `tz-signer-http` + `tz-admin-cli`):
  1. Strict native `rustls` mutual TLS (`ENABLE_ADMIN_HTTP=0`, `ENABLE_METRICS=1`):
     - Rejects missing client cert and rogue-CA client cert at TLS handshake.
     - Returns 404 on `/api/v1/tz/status`, 200 on `/upcheck` & `/metrics`.
  2. Local `/dev/tee0` 2-of-2 M-of-N admin provisioning via standalone AArch64 `tz-admin-cli --tee`:
     - `admin-keygen`, `init --pq-psk-file /tmp/tz_pq_psk.hex --tee`, `keygen --scheme dual --warm-bottom-tree 1 --warm-vrf-chunk 0 --tee`.
  3. Live mTLS signing over `tz-signer-http` -> `/dev/tee0` `tz-signer-ta`:
     - BLS Attestation (0->1) -> HTTP 200.
     - `leanXMSS` Attestation (1->2, leaf 65538, AArch64 NEON SIMD grind) -> HTTP 200.
     - Merkle-VRF Reveal (slot 32) -> HTTP 200.
  4. Full QEMU container destruction (cold reboot wiping guest RAM, initramfs, `/var/lib/tee`, `/data/tee`)
     preserving ONLY isolated host `rpmb_state.bin` (and public non-secret witness files):
     - Post-reboot BLS double-vote (0->1) -> **HTTP 412 Precondition Failed**.
     - Post-reboot `leanXMSS` leaf reuse (target 2, leaf 65538) -> **HTTP 412 Precondition Failed**.
     - Post-reboot PQ Gasper FFG surround-vote (0->4 surrounding 1->2) -> **HTTP 412 Precondition Failed**.
     - Post-reboot VRF re-reveal (slot 32) -> **HTTP 412 Precondition Failed**.
     - Advancing post-reboot `leanXMSS` (2->3, leaf 65539) + VRF (slot 33) -> **HTTP 200 OK** with
       monotonic RPMB `write_counter` increase!
  5. Secure World UART1 `secure_world.log` public attestation verified (0 secret leakage).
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
        f.write("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n")

    def gen_key(p):
        run_checked(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", p])

    ca_key, ca_crt = os.path.join(tls_dir, "ca.key"), os.path.join(tls_dir, "ca.crt")
    gen_key(ca_key)
    run_checked(["openssl", "req", "-x509", "-new", "-key", ca_key, "-subj", "/CN=tz-v4-ca", "-days", "2", "-sha256", "-out", ca_crt])

    for name, subj, ext, ckey, ccrt in [
        ("server", "/CN=localhost", ext_srv, ca_key, ca_crt),
        ("client", "/CN=validator-client", ext_cli, ca_key, ca_crt),
    ]:
        k, csr, crt = os.path.join(tls_dir, f"{name}.key"), os.path.join(tls_dir, f"{name}.csr"), os.path.join(tls_dir, f"{name}.crt")
        gen_key(k)
        run_checked(["openssl", "req", "-new", "-key", k, "-subj", subj, "-out", csr])
        run_checked(["openssl", "x509", "-req", "-in", csr, "-CA", ccrt, "-CAkey", ckey, "-CAcreateserial", "-out", crt, "-days", "2", "-sha256", "-extfile", ext])

    rc_key, rc_crt = os.path.join(tls_dir, "rogue_ca.key"), os.path.join(tls_dir, "rogue_ca.crt")
    gen_key(rc_key)
    run_checked(["openssl", "req", "-x509", "-new", "-key", rc_key, "-subj", "/CN=rogue-ca", "-days", "2", "-sha256", "-out", rc_crt])
    rk, rcsr, rcrt = os.path.join(tls_dir, "rogue_client.key"), os.path.join(tls_dir, "rogue_client.csr"), os.path.join(tls_dir, "rogue_client.crt")
    gen_key(rk)
    run_checked(["openssl", "req", "-new", "-key", rk, "-subj", "/CN=rogue", "-out", rcsr])
    run_checked(["openssl", "x509", "-req", "-in", rcsr, "-CA", rc_crt, "-CAkey", rc_key, "-CAcreateserial", "-out", rcrt, "-days", "2", "-sha256", "-extfile", ext_cli])


def read_rpmb_header(rpmb_file: str):
    with open(rpmb_file, "rb") as f:
        hdr = f.read(52)
    magic, version, write_counter, key_set, data_size = struct.unpack("<IIIII", hdr[:20])
    assert magic == 0x424D5052 and version == 1
    return {"write_counter": write_counter, "key_set": key_set, "data_size": data_size}


def make_opener(ca_crt: str, client_crt: str = None, client_key: str = None):
    ctx = ssl.create_default_context(cafile=ca_crt)
    if client_crt and client_key:
        ctx.load_cert_chain(certfile=client_crt, keyfile=client_key)
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))


def https_req(opener, method: str, url: str, body: bytes = None, headers: dict = None, timeout: int = 120):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read()
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.headers.get("Content-Type", ""), e.read()
        finally:
            e.close()


def att_body(gvr_hex: str, gfv_hex: str, slot: int, src: int, tgt: int, root_byte: str) -> bytes:
    return json.dumps({
        "type": "ATTESTATION",
        "fork_info": {
            "fork": {"previous_version": gfv_hex, "current_version": gfv_hex, "epoch": "0"},
            "genesis_validators_root": gvr_hex,
        },
        "attestation": {
            "slot": str(slot),
            "index": "0",
            "beacon_block_root": "0x" + root_byte * 32,
            "source": {"epoch": str(src), "root": "0x" + "11" * 32},
            "target": {"epoch": str(tgt), "root": "0x" + root_byte * 32},
        },
    }).encode()


def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    run_qemu = os.path.join(script_dir, "run_qemu_signer.sh")
    cache_dir = os.environ.get(
        "ARM_TZ_CACHE_DIR",
        os.path.join(os.environ.get("XDG_CACHE_HOME", os.path.expanduser("~/.cache")), "arm-tz-optee"),
    )
    share_dir = os.path.join(cache_dir, "out-v4")
    rpmb_dir = os.path.join(cache_dir, "v4_mtls_rpmb")
    log_dir = os.path.join(cache_dir, "v4_mtls_logs")
    tls_dir = os.path.join(cache_dir, "v4_mtls_tls")
    witness_host = os.path.join(share_dir, "smoke_witness")
    port = int(os.environ.get("V4_MTLS_PORT", "19443"))
    base_url = f"https://127.0.0.1:{port}"
    cname = "arm-tz-v4-mtls-smoke"

    if os.path.exists(witness_host):
        shutil.rmtree(witness_host)
    os.makedirs(witness_host, exist_ok=True)
    generate_ephemeral_mtls_pki(tls_dir)

    qemu_env = os.environ.copy()
    qemu_env.update({
        "CONTAINER_NAME": cname,
        "HTTP_PORT": str(port),
        "WAIT_MODE": "http",
        "ENABLE_ADMIN_HTTP": "0",
        "ENABLE_METRICS": "1",
        "WITNESS_CACHE_DIR": "/mnt/host/smoke_witness",
        "TLS_DIR": tls_dir,
        "ARTIFACTS_DIR": share_dir,
        "RPMB_DIR": rpmb_dir,
        "LOG_DIR": log_dir,
        "RESET_RPMB": "1",
        "WAIT_TIMEOUT": "180",
    })

    gvr_hex = "0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673"
    gfv_hex = "0x00000001"
    fee_recipient_hex = "0x6fdfab408c56b6105a76eff5c0435d09fc6ed7a9"
    pq_psk_hex = hashlib.sha256(b"v4-mtls-qemu-smoke-pq-psk").hexdigest()

    mtls = make_opener(os.path.join(tls_dir, "ca.crt"), os.path.join(tls_dir, "client.crt"), os.path.join(tls_dir, "client.key"))
    nocert = make_opener(os.path.join(tls_dir, "ca.crt"))
    rogue = make_opener(os.path.join(tls_dir, "ca.crt"), os.path.join(tls_dir, "rogue_client.crt"), os.path.join(tls_dir, "rogue_client.key"))

    report = {}
    try:
        print("=== [BOOT 1] Starting real QEMU ARMv8 + OP-TEE 4.11.0 + V4 mTLS tz-signer-http ===")
        t0 = time.time()
        run_checked(["bash", run_qemu, "start"], env=qemu_env, capture=False)
        report["boot1_ready_s"] = round(time.time() - t0, 2)

        # 1. Strict mTLS + ENABLE_ADMIN_HTTP=0 + /metrics
        for label, bad in [("no-cert", nocert), ("rogue-ca", rogue)]:
            rejected = False
            try:
                https_req(bad, "GET", f"{base_url}/upcheck", timeout=10)
            except (urllib.error.URLError, ssl.SSLError, OSError):
                rejected = True
            assert rejected, f"mTLS MUST reject {label}"
        st, _, _ = https_req(mtls, "GET", f"{base_url}/api/v1/tz/status")
        assert st == 404, f"Expected 404 on /api/v1/tz/status when ENABLE_ADMIN_HTTP=0, got {st}"
        st, _, mbody = https_req(mtls, "GET", f"{base_url}/metrics")
        assert st == 200 and b"tz_signer_" in mbody
        report["mtls_strict_enforced"] = True

        # 2. Local /dev/tee0 2-of-2 init + Dual keygen + chunked Top/Bottom(1)/Vrf(0) warm via tz-admin-cli!
        admin_env = qemu_env.copy()
        a0 = json.loads(run_checked(["bash", run_qemu, "exec-guest", "/mnt/host/bin/tz-admin-cli", "admin-keygen", "--out", "/tmp/admin0.json", "--force"], env=admin_env))
        a1 = json.loads(run_checked(["bash", run_qemu, "exec-guest", "/mnt/host/bin/tz-admin-cli", "admin-keygen", "--out", "/tmp/admin1.json", "--force"], env=admin_env))
        run_checked(["bash", run_qemu, "exec-guest", "sh", "-c", f"umask 077 && printf '%s\\n' '{pq_psk_hex}' > /tmp/tz_pq_psk.hex"], env=admin_env)

        init_j = json.loads(run_checked([
            "bash", run_qemu, "exec-guest", "/mnt/host/bin/tz-admin-cli", "init",
            "--gvr", gvr_hex, "--gfv", gfv_hex, "--chain-id", "1", "--network", "mainnet",
            "--threshold", "2", "--admin-key", a0["ed25519_pk"], "--admin-key", a1["ed25519_pk"],
            "--min-epoch", "0", "--max-epoch", "500", "--fee-recipient", fee_recipient_hex,
            "--pq-psk-file", "/tmp/tz_pq_psk.hex", "--tee",
        ], env=admin_env))
        run_checked(["bash", run_qemu, "exec-guest", "rm", "-f", "/tmp/tz_pq_psk.hex"], env=admin_env)
        assert init_j["ok"] is True and init_j["has_pq_psk"] is True

        print("[BOOT 1] Generating Dual BLS+leanXMSS+VRF key + warming Bottom(1) & VRF(0) trees via /dev/tee0...")
        t_kg = time.time()
        kg_j = json.loads(run_checked([
            "bash", run_qemu, "exec-guest", "/mnt/host/bin/tz-admin-cli", "keygen",
            "--scheme", "dual", "--warm-cache-dir", "/mnt/host/smoke_witness",
            "--warm-bottom-tree", "1", "--warm-vrf-chunk", "0",
            "--signer", "0:file:/tmp/admin0.json", "--signer", "1:file:/tmp/admin1.json", "--tee",
        ], env=admin_env))
        report["keygen_warm_qemu_s"] = round(time.time() - t_kg, 2)
        bls_pk = kg_j["bls_pk"]
        xmss_pk = kg_j["xmss_pk"]
        assert bls_pk.startswith("0x") and len(bls_pk) == 98
        assert xmss_pk.startswith("0x") and len(xmss_pk) == 66
        print(f"[BOOT 1] Dual key ready in {report['keygen_warm_qemu_s']}s: bls={bls_pk[:16]}... xmss={xmss_pk[:16]}...")

        # Verify public key discovery over mTLS
        st, _, b = https_req(mtls, "GET", f"{base_url}/api/v1/eth2/publicKeys")
        assert st == 200 and json.loads(b) == [bls_pk]
        st, _, b = https_req(mtls, "GET", f"{base_url}/api/v1/pq/publicKeys")
        assert st == 200 and json.loads(b)[0]["xmss_pubkey"] == xmss_pk

        # 3. Sign BLS (slot 63, 0->1) + leanXMSS (slot 64, 1->2, leaf 65538) + VRF (slot 32) over mTLS!
        st, _, b = https_req(mtls, "POST", f"{base_url}/api/v1/eth2/sign/{bls_pk}", att_body(gvr_hex, gfv_hex, 63, 0, 1, "aa"), {"Content-Type": "application/json"})
        assert st == 200 and len(json.loads(b)["signature"]) == 194, f"BLS sign failed: {st} {b}"

        t_pq = time.time()
        st, _, b = https_req(mtls, "POST", f"{base_url}/api/v1/pq/sign/{xmss_pk}", att_body(gvr_hex, gfv_hex, 64, 1, 2, "bb"), {"Content-Type": "application/json"})
        assert st == 200, f"PQ sign failed: {st} {b}"
        pq_j = json.loads(b)
        assert pq_j["leaf_index"] == 65538 and len(pq_j["signature"]) == 2 + 2404 * 2
        report["boot1_xmss_sign_ms"] = round((time.time() - t_pq) * 1000.0, 1)

        vrf_32 = json.dumps({"fork_info": {"fork": {"previous_version": gfv_hex, "current_version": gfv_hex, "epoch": "0"}, "genesis_validators_root": gvr_hex}, "slot": "32"}).encode()
        st, _, b = https_req(mtls, "POST", f"{base_url}/api/v1/pq/vrf/{xmss_pk}", vrf_32, {"Content-Type": "application/json"})
        assert st == 200 and str(json.loads(b)["slot"]) == "32", f"VRF sign failed: {st} {b}"

        rpmb_file = os.path.join(rpmb_dir, "rpmb_state.bin")
        h1 = read_rpmb_header(rpmb_file)
        report["rpmb_write_counter_pre_reboot"] = h1["write_counter"]
        print(f"[BOOT 1] Signed BLS + leanXMSS ({report['boot1_xmss_sign_ms']} ms) + VRF over mTLS! RPMB write_counter={h1['write_counter']}")

        # Verify Boot 1 UART1 attestation (zero pq_psk leak!)
        sw_log = os.path.join(log_dir, "secure_world.log")
        time.sleep(0.5)
        with open(sw_log, "r", errors="replace") as f:
            sw1 = f.read()
        assert "V4 TA create (SINGLE_INSTANCE|KEEP_ALIVE, BLS+leanXMSS+VRF, A/B PrivateRpmb)" in sw1
        assert f"CMD_INIT OK gvr={gvr_hex}" in sw1 and f"TopFinalized OK xmss_pk={xmss_pk}" in sw1
        assert pq_psk_hex not in sw1, "CRITICAL: pq_psk leaked into UART1 log!"

        # 4. COLD REBOOT + FULL GUEST REE FS WIPE (/var/lib/tee & /data/tee destroyed!)
        #    Also boot with ENABLE_METRICS=0 to prove S99tz_signer H6 + clap --enable-metrics=false H13!
        print("=== [COLD REBOOT] Destroying QEMU container (wipes RAM + /var/lib/tee & /data/tee; ENABLE_METRICS=0) ===")
        reboot_env = qemu_env.copy()
        reboot_env["RESET_RPMB"] = "0"
        reboot_env["ENABLE_METRICS"] = "0"
        t0 = time.time()
        run_checked(["bash", run_qemu, "reboot"], env=reboot_env, capture=False)
        report["boot2_ready_s"] = round(time.time() - t0, 2)

        st_metrics_off, _, _ = https_req(mtls, "GET", f"{base_url}/metrics")
        assert st_metrics_off == 404, f"Expected 404 on /metrics when ENABLE_METRICS=0, got {st_metrics_off}"
        report["metrics_disabled_on_boot2_404"] = True

        # 5. Post-reboot HTTP 412 rejections across ALL 4 attack classes!
        st_bls_412, _, _ = https_req(mtls, "POST", f"{base_url}/api/v1/eth2/sign/{bls_pk}", att_body(gvr_hex, gfv_hex, 63, 0, 1, "cc"), {"Content-Type": "application/json"})
        assert st_bls_412 == 412, f"Expected 412 on post-reboot BLS double-vote, got {st_bls_412}"

        st_xmss_412, _, _ = https_req(mtls, "POST", f"{base_url}/api/v1/pq/sign/{xmss_pk}", att_body(gvr_hex, gfv_hex, 64, 1, 2, "dd"), {"Content-Type": "application/json"})
        assert st_xmss_412 == 412, f"Expected 412 on post-reboot leanXMSS leaf reuse, got {st_xmss_412}"

        st_ffg_412, _, _ = https_req(mtls, "POST", f"{base_url}/api/v1/pq/sign/{xmss_pk}", att_body(gvr_hex, gfv_hex, 128, 0, 4, "ee"), {"Content-Type": "application/json"})
        assert st_ffg_412 == 412, f"Expected 412 on post-reboot PQ FFG surround-vote, got {st_ffg_412}"

        st_vrf_412, _, _ = https_req(mtls, "POST", f"{base_url}/api/v1/pq/vrf/{xmss_pk}", vrf_32, {"Content-Type": "application/json"})
        assert st_vrf_412 == 412, f"Expected 412 on post-reboot VRF re-reveal, got {st_vrf_412}"
        report["post_reboot_http_412"] = {
            "bls_double_vote": st_bls_412,
            "xmss_leaf_reuse": st_xmss_412,
            "pq_ffg_surround_vote": st_ffg_412,
            "vrf_re_reveal": st_vrf_412,
        }
        print("[BOOT 2] All 4 post-reboot replay/slashing attacks REJECTED with HTTP 412!")

        # 6. Post-reboot advancing leanXMSS (2->3, leaf 65539) + VRF (slot 33) -> HTTP 200 OK!
        t_cold_sig = time.time()
        st, _, b = https_req(mtls, "POST", f"{base_url}/api/v1/pq/sign/{xmss_pk}", att_body(gvr_hex, gfv_hex, 96, 2, 3, "ff"), {"Content-Type": "application/json"})
        assert st == 200 and json.loads(b)["leaf_index"] == 65539, f"Post-reboot advancing PQ sign failed: {st} {b}"
        report["boot2_first_xmss_sig_ms"] = round((time.time() - t_cold_sig) * 1000.0, 1)

        vrf_33 = json.dumps({"fork_info": {"fork": {"previous_version": gfv_hex, "current_version": gfv_hex, "epoch": "0"}, "genesis_validators_root": gvr_hex}, "slot": "33"}).encode()
        st, _, b = https_req(mtls, "POST", f"{base_url}/api/v1/pq/vrf/{xmss_pk}", vrf_33, {"Content-Type": "application/json"})
        assert st == 200 and str(json.loads(b)["slot"]) == "33", f"Post-reboot VRF 33 failed: {st} {b}"

        h2 = read_rpmb_header(rpmb_file)
        report["rpmb_write_counter_post_reboot"] = h2["write_counter"]
        report["rpmb_delta_post_reboot"] = h2["write_counter"] - h1["write_counter"]
        assert h2["write_counter"] > h1["write_counter"]

        out_path = os.environ.get("V4_MTLS_REPORT_JSON", os.path.join(log_dir, "v4_mtls_qemu_report.json"))
        with open(out_path, "w") as f:
            json.dump(report, f, indent=2)
        print("\n=== V4 FULL-STACK mTLS QEMU ARMv8 OP-TEE SMOKE PASSED 100% ===")
        print(json.dumps(report, indent=2))
    finally:
        for label, path in [("Secure World UART1 log", os.path.join(log_dir, "secure_world.log")), ("Guest tz-signer-http.log", os.path.join(share_dir, "tz-signer-http.log"))]:
            if os.path.exists(path):
                print(f"\n--- {label} (tail) ---")
                with open(path, "r", errors="replace") as f:
                    print("".join(f.readlines()[-20:]))
        subprocess.run(["bash", run_qemu, "stop"], env=qemu_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(tls_dir, ignore_errors=True)
        shutil.rmtree(witness_host, ignore_errors=True)


if __name__ == "__main__":
    main()
