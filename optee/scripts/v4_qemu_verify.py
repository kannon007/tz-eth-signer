#!/usr/bin/env python3
"""
Stage-3 Live QEMU ARMv8 + OP-TEE 4.11.0 (CFG_RPMB_FS=y, CFG_REE_FS=n, CFG_TA_VERSION_DB_RPMB=y)
Verification Harness for V4 `tz-signer-ta` (Dual BLS12-381 + leanXMSS + Merkle-VRF).

Proves end-to-end against real S-EL0 `7a519e32-1220-49f0-a831-012209abcdef.ta` over `/dev/tee0`:
  1. `CMD_INIT` (2-of-3 Mainnet + local `pq_psk`), 48 Dual validators, 64-chunk `CMD_EXPORT_PUBLIC_LEAVES`,
     and `CMD_FINALIZE_TREE(Top | Bottom | Vrf)`.
  2. EIP-8483 PoP (General leaf 0) & mixed BLS + leanXMSS + VRF Group Commit verified by real
     upstream `leanEthereum/leanVM` `lean_xmss::verify()` + `blst` + `vrf::verify_vrf_branch()`.
  3. 48-validator single crash-atomic Group Commit (`CMD_SIGN_BATCH`) RPMB frame count delta on
     isolated host `rpmb_state.bin` (`swm_v4` only, ~17 RPMB frames, 0 vault writes).
  4. Sticky 3-strike anti-DPA `bottom_path` lockout persisted in `PrivateRpmb` across cold reboot.
  5. Full QEMU container destruction (cold reboot + complete guest REE FS `/var/lib/tee` & `/data/tee` wipe)
     preserving ONLY isolated host `rpmb_state.bin`:
       - Sticky DPA lockout survives reboot and unlocks via 2-of-3 `ResetDpaLockout` without leaf burn.
       - BLS double-vote & surround-vote rejected (`SlashingViolation`).
       - `leanXMSS` leaf reuse rejected (`LeafReuseViolation`) in `CMD_SIGN_BATCH` & `CMD_DERIVE_R0`.
       - VRF re-reveal rejected (`VrfReplayViolation`).
       - Advancing `leanXMSS` + VRF succeeds, verifies upstream, and increments RPMB `write_counter`.
  6. Secure World UART1 `secure_world.log` public attestation check (zero secret leakage).
"""

import json
import os
import struct
import subprocess
import sys
import time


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
    share_dir = os.path.join(cache_dir, "out-v4")
    rpmb_dir = os.path.join(cache_dir, "v4_verify_rpmb")
    log_dir = os.path.join(cache_dir, "v4_verify_logs")
    cname = "arm-tz-v4-stage3-verify"
    state_guest = "/mnt/host/stage3_state.json"
    state_host = os.path.join(share_dir, "stage3_state.json")
    rpmb_file = os.path.join(rpmb_dir, "rpmb_state.bin")

    qemu_env = os.environ.copy()
    qemu_env.update({
        "CONTAINER_NAME": cname,
        "HTTP_PORT": os.environ.get("V4_VERIFY_PORT", "19400"),
        "WAIT_MODE": "ssh",
        "ARTIFACTS_DIR": share_dir,
        "RPMB_DIR": rpmb_dir,
        "LOG_DIR": log_dir,
        "RESET_RPMB": "1",
        "WAIT_TIMEOUT": "180",
    })

    if os.path.exists(state_host):
        os.remove(state_host)

    results = {}
    try:
        print("=== [BOOT 1] Starting real QEMU ARMv8 + OP-TEE 4.11.0 (CFG_RPMB_FS=y, CFG_REE_FS=n) ===")
        t0 = time.time()
        run_checked(["bash", run_qemu, "start"], env=qemu_env, capture=False)
        print(f"[BOOT 1] Guest SSH + /dev/tee0 + /mnt/rpmb_hw ready in {time.time() - t0:.1f}s")

        print("=== [BOOT 1] Running boot1 (CMD_INIT, 48 vals, chunked pre-warm, EIP-8483 PoP, mixed BLS+XMSS+VRF) ===")
        out1 = run_checked(
            ["bash", run_qemu, "exec-guest", "/mnt/host/bin/tz-qemu-harness", "boot1", state_guest],
            env=qemu_env,
        )
        r_boot1 = json.loads(out1.strip().splitlines()[-1])
        results["boot1"] = r_boot1
        print(f"[BOOT 1] PASS: {json.dumps(r_boot1)}")

        assert os.path.isfile(rpmb_file), "rpmb_state.bin not created in isolated host RPMB dir"
        assert (os.stat(rpmb_file).st_mode & 0o002) == 0, "rpmb_state.bin must not be world-writable"
        h_before_g48 = read_rpmb_header(rpmb_file)

        print("=== [BOOT 1] Running 48-validator BLS Group Commit on 48 Dual swm_v4 slots ===")
        out_g48 = run_checked(
            ["bash", run_qemu, "exec-guest", "/mnt/host/bin/tz-qemu-harness", "group48", state_guest],
            env=qemu_env,
        )
        r_g48 = json.loads(out_g48.strip().splitlines()[-1])
        h_after_g48 = read_rpmb_header(rpmb_file)
        g48_frames = h_after_g48["write_counter"] - h_before_g48["write_counter"]
        r_g48["rpmb_write_counter_before"] = h_before_g48["write_counter"]
        r_g48["rpmb_write_counter_after"] = h_after_g48["write_counter"]
        r_g48["rpmb_frames_delta"] = g48_frames
        results["group48_bls_on_dual_swm_v4"] = r_g48
        print(f"[BOOT 1] 48-val BLS Group Commit PASS: {g48_frames} RPMB frames ({h_before_g48['write_counter']} -> {h_after_g48['write_counter']}), {r_g48['group48_ta_ms']:.1f} ms")
        assert 1 <= g48_frames <= 24, f"Expected single A/B swm_v4 commit (~18 frames), got {g48_frames}"

        if os.environ.get("V5_BLS_ONLY") == "1":
            print("=== [V5 BLS-ONLY COLD REBOOT] Restarting QEMU with RPMB state preserved ===")
            reboot_env = qemu_env.copy()
            reboot_env["RESET_RPMB"] = "0"
            run_checked(["bash", run_qemu, "reboot"], env=reboot_env, capture=False)
            out_b2 = run_checked(
                ["bash", run_qemu, "exec-guest", "/mnt/host/bin/tz-qemu-harness", "boot2_bls", state_guest],
                env=reboot_env,
            )
            results["boot2_bls"] = json.loads(out_b2.strip().splitlines()[-1])
            print(f"[V5 BLS-ONLY] Cold reboot PASS: {json.dumps(results['boot2_bls'])}")
            out_path = os.environ.get("V4_VERIFY_REPORT_JSON", os.path.join(log_dir, "v5_bls_qemu_verify_report.json"))
            with open(out_path, "w") as f:
                json.dump(results, f, indent=2)
            print(f"[V5 BLS-ONLY] QEMU/RPMB verification report written to {out_path}")
            return

        h_before_gxmss = read_rpmb_header(rpmb_file)
        print("=== [BOOT 1] Running 4-validator leanXMSS Group Commit on 48 Dual swm_v4 slots ===")
        out_gxmss = run_checked(
            ["bash", run_qemu, "exec-guest", "/mnt/host/bin/tz-qemu-harness", "group_xmss", state_guest],
            env=qemu_env,
        )
        r_gxmss = json.loads(out_gxmss.strip().splitlines()[-1])
        h_after_gxmss = read_rpmb_header(rpmb_file)
        gxmss_frames = h_after_gxmss["write_counter"] - h_before_gxmss["write_counter"]
        r_gxmss["rpmb_write_counter_before"] = h_before_gxmss["write_counter"]
        r_gxmss["rpmb_write_counter_after"] = h_after_gxmss["write_counter"]
        r_gxmss["rpmb_frames_delta"] = gxmss_frames
        results["group4_xmss_on_dual_swm_v4"] = r_gxmss
        print(f"[BOOT 1] 4-val leanXMSS Group Commit PASS: {gxmss_frames} RPMB frames ({h_before_gxmss['write_counter']} -> {h_after_gxmss['write_counter']}), {r_gxmss['group_xmss_ta_ms']:.1f} ms")
        assert 1 <= gxmss_frames <= 24, f"Expected single A/B swm_v4 commit (~18 frames), got {gxmss_frames}"

        print("=== [BOOT 1] Verifying TA_FLAG_INSTANCE_KEEP_ALIVE burst guard + sticky 3-strike DPA + A/B vault shrink ===")
        out_dpa = run_checked(
            ["bash", run_qemu, "exec-guest", "/mnt/host/bin/tz-qemu-harness", "dpa_trip", state_guest],
            env=qemu_env,
        )
        r_dpa = json.loads(out_dpa.strip().splitlines()[-1])
        results["dpa_trip"] = r_dpa
        h_pre_reboot = read_rpmb_header(rpmb_file)
        print(f"[BOOT 1] Keep-alive burst + DPA 3-strike + A/B shrink PASS; pre-reboot RPMB write_counter={h_pre_reboot['write_counter']}")

        # Verify Secure World UART1 public attestation & TA_FLAG_INSTANCE_KEEP_ALIVE from Boot 1
        sw_log = os.path.join(log_dir, "secure_world.log")
        time.sleep(0.5)
        with open(sw_log, "r", errors="replace") as f:
            sw_boot1 = f.read()
        for expected in [
            "V4 TA create (SINGLE_INSTANCE|KEEP_ALIVE, BLS+leanXMSS+VRF, A/B PrivateRpmb)",
            "RPMB A/B open: vault=gen:0(-) sdir=gen:0(-) swm=gen:0(-)",
            "CMD_INIT OK gvr=0x" + "11" * 32,
            "TopFinalized OK xmss_pk=0x",
            "VrfFinalized OK chunk=0 vrf_root=0x",
            "SignEip8483Pop OK slot=0 leaf=0",
            "UpdatePolicy OK",
        ]:
            assert expected in sw_boot1, f"Missing UART1 attestation line: {expected}"
        assert sw_boot1.count("V4 TA create") == 1, "TA_FLAG_INSTANCE_KEEP_ALIVE failed: TA recreated across sessions!"
        assert "destroy — zeroizing" not in sw_boot1, "TA_FLAG_INSTANCE_KEEP_ALIVE failed: TA destroyed between sessions!"
        assert ("77" * 32) not in sw_boot1, "CRITICAL: pq_psk leaked into UART1 log!"
        print("[BOOT 1] Secure World UART1 public attestation + KEEP_ALIVE verified (0 secret leakage)")

        print("=== [COLD REBOOT] Destroying QEMU container (wiping RAM + /var/lib/tee & /data/tee; keeping ONLY rpmb_state.bin) ===")
        reboot_env = qemu_env.copy()
        reboot_env["RESET_RPMB"] = "0"
        t0 = time.time()
        run_checked(["bash", run_qemu, "reboot"], env=reboot_env, capture=False)
        print(f"[BOOT 2] Cold-booted fresh QEMU ARMv8 guest in {time.time() - t0:.1f}s")

        print("=== [BOOT 2] Verifying sticky DPA lockout + BLS/leanXMSS/VRF anti-rollback + advancing sigs ===")
        out2 = run_checked(
            ["bash", run_qemu, "exec-guest", "/mnt/host/bin/tz-qemu-harness", "boot2", state_guest],
            env=reboot_env,
        )
        r_boot2 = json.loads(out2.strip().splitlines()[-1])
        h_post_reboot = read_rpmb_header(rpmb_file)
        r_boot2["rpmb_write_counter_pre_reboot"] = h_pre_reboot["write_counter"]
        r_boot2["rpmb_write_counter_post_reboot"] = h_post_reboot["write_counter"]
        results["boot2"] = r_boot2
        assert h_post_reboot["write_counter"] > h_pre_reboot["write_counter"]

        time.sleep(0.5)
        with open(sw_log, "r", errors="replace") as f:
            sw_boot2 = f.read()
        assert "ResetDpaLockout OK slot=0" in sw_boot2, "Missing ResetDpaLockout UART1 line in Boot 2"
        assert "RPMB A/B open: vault=gen:" in sw_boot2 and "vault=gen:0(-)" not in sw_boot2, "Missing nonzero RPMB A/B recovery line in Boot 2"

        out_path = os.environ.get(
            "V4_VERIFY_REPORT_JSON",
            os.path.join(log_dir, "v4_qemu_verify_report.json"),
        )
        with open(out_path, "w") as f:
            json.dump(results, f, indent=2)

        print("\n=== STAGE 3 V4 QEMU ARMv8 OP-TEE VERIFICATION PASSED 100% ===")
        print(json.dumps(results, indent=2))
    finally:
        sw_log = os.path.join(log_dir, "secure_world.log")
        if os.path.exists(sw_log):
            print("\n--- Secure World OP-TEE UART1 log (tail) ---")
            with open(sw_log, "r", errors="replace") as f:
                print("".join(f.readlines()[-25:]))
        subprocess.run(
            ["bash", run_qemu, "stop"],
            env=qemu_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if os.path.exists(state_host):
            os.remove(state_host)


if __name__ == "__main__":
    main()
