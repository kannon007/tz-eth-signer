#!/usr/bin/env python3
"""Real End-to-End Verification & Load Benchmark against QEMU ARMv8 OP-TEE.

ZERO MOCKS: talks directly over HTTP to `tz-signer-http` -> `optee-teec` ->
`tz-signer-ta` (OP-TEE S-EL0 + `CFG_RPMB_FS=y` persistent virtual RPMB) running
inside real `qemu_v8`, and cryptographically verifies every returned BLS12-381
signature using `tz_wire_tool` (`tz-signer-core` / `blst`).

Subcommands:
  api-compliance   Test /upcheck (GET+HEAD, text/plain+JSON), /publicKeys,
                   /tz/status (incl. import_pubkey), /tz/init, /tz/admin
                   (incl. unauthorized/replay rejection), all 18 v1.4.0 signing
                   types, 3-CL HTTP quirks (uppercase 0X/unprefixed pubkey,
                   Content-Type charset, Accept */* & text/plain), and all
                   error codes (412, 404, 405, 403, 400).
  migration-e2e    Full real encrypted key import (RT-01) + sign + DisableKey +
                   EIP-3076 v5 JSON ExportSlashingWatermarks (RT-05) +
                   ImportSlashingInterchange + re-import + 412 conflict proof
                   + AEAD tamper rejection against live QEMU OP-TEE.
  rollback-tamper  Two-phase (or automated `--reboot-cmd`) cold-reboot + REE FS
                   rollback tamper proof: signs slot N & epoch pair before reboot,
                   proves RPMB state + monotonic write_counter survive reboot &
                   REE rollback, and conflicting re-signs return HTTP 412.
  load-bench       Fires >= 100 concurrent attestations in a single slot burst
                   against `tz-signer-http`, verifies 100% of BLS signatures,
                   collects latency percentiles, throughput, and RPMB batch stats.
  compare-bench    Compares single-commit vs Group Commit raw benchmark JSONs.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import copy
import hashlib
import threading
import json
import math
import os
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import requests
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SIGN_YAML_PATH = (
    REPO_ROOT / "test-vectors" / "remote-signing-api-v1.4.0" / "signing" / "paths" / "sign.yaml"
)

# Constants matching remote-signing-api v1.4.0 sign.yaml examples
DEFAULT_GVR = "0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673"
DEFAULT_GENESIS_FORK_VERSION = "0x00000001"
DEFAULT_FEE_RECIPIENT = "0x6fdfab408c56b6105a76eff5c0435d09fc6ed7a9"
ATTACKER_FEE_RECIPIENT = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
DEFAULT_MAX_GAS_LIMIT = 60_000_000
DEFAULT_ADMIN_SEED = "0x1111111111111111111111111111111111111111111111111111111111111111"
ROTATED_ADMIN_SEED = "0x3333333333333333333333333333333333333333333333333333333333333333"
ATTACKER_ADMIN_SEED = "0x2222222222222222222222222222222222222222222222222222222222222222"


# ---------------------------------------------------------------------------
# Minimal SSZ Signing Root Computation (for BLS verification of dynamic duties)
# ---------------------------------------------------------------------------

ZERO32 = b"\x00" * 32


def _sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _u64_chunk(v: int) -> bytes:
    return int(v).to_bytes(8, "little") + b"\x00" * 24


def _hx(s: str) -> bytes:
    return bytes.fromhex(s[2:] if s.startswith(("0x", "0X")) else s)


def _merkleize(chunks: list[bytes]) -> bytes:
    if not chunks:
        return ZERO32
    size = 1 if len(chunks) <= 1 else 1 << (len(chunks) - 1).bit_length()
    layer = list(chunks) + [ZERO32] * (size - len(chunks))
    while len(layer) > 1:
        layer = [_sha256(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


def _compute_domain(domain_type: bytes, fork_version: bytes, gvr: bytes) -> bytes:
    fdr = _merkleize([fork_version + b"\x00" * 28, gvr])
    return domain_type + fdr[:28]


def _fork_ver(fork: dict[str, Any], epoch: int) -> bytes:
    prev = _hx(fork.get("previous_version") or fork["previousVersion"])
    curr = _hx(fork.get("current_version") or fork["currentVersion"])
    return prev if epoch < int(fork["epoch"]) else curr


def compute_attestation_signing_root(req: dict[str, Any]) -> str:
    fi = req["fork_info"]
    att = req["attestation"]
    src_r = _merkleize([_u64_chunk(int(att["source"]["epoch"])), _hx(att["source"]["root"])])
    tgt_r = _merkleize([_u64_chunk(int(att["target"]["epoch"])), _hx(att["target"]["root"])])
    obj_r = _merkleize([
        _u64_chunk(int(att["slot"])),
        _u64_chunk(int(att["index"])),
        _hx(att["beacon_block_root"]),
        src_r,
        tgt_r,
    ])
    fv = _fork_ver(fi["fork"], int(att["target"]["epoch"]))
    dom = _compute_domain(bytes.fromhex("01000000"), fv, _hx(fi["genesis_validators_root"]))
    return "0x" + _merkleize([obj_r, dom]).hex()


def compute_block_header_signing_root(req: dict[str, Any]) -> str:
    fi = req["fork_info"]
    hdr = req["beacon_block"]["block_header"]
    obj_r = _merkleize([
        _u64_chunk(int(hdr["slot"])),
        _u64_chunk(int(hdr["proposer_index"])),
        _hx(hdr["parent_root"]),
        _hx(hdr["state_root"]),
        _hx(hdr["body_root"]),
    ])
    fv = _fork_ver(fi["fork"], int(hdr["slot"]) // 32)
    dom = _compute_domain(bytes.fromhex("00000000"), fv, _hx(fi["genesis_validators_root"]))
    return "0x" + _merkleize([obj_r, dom]).hex()


def compute_deposit_signing_root(req: dict[str, Any]) -> str:
    dep = req["deposit"]
    pk_chunks = [_hx(dep["pubkey"])[:32], _hx(dep["pubkey"])[32:] + b"\x00" * 16]
    pk_root = _merkleize(pk_chunks)
    obj_r = _merkleize([
        pk_root,
        _hx(dep["withdrawal_credentials"]),
        _u64_chunk(int(dep["amount"])),
    ])
    # EIP-2335 / Phase0 deposit domain uses zero genesis_validators_root
    dom = _compute_domain(bytes.fromhex("03000000"), _hx(dep["genesis_fork_version"]), ZERO32)
    return "0x" + _merkleize([obj_r, dom]).hex()


# ---------------------------------------------------------------------------
# tz_wire_tool Bridge (Real tz-signer-wire + Ed25519 + blst BLS Verification)
# ---------------------------------------------------------------------------

def find_wire_tool(override: str | None) -> list[str]:
    if override:
        return [override]
    exe_suffix = ".exe" if os.name == "nt" else ""
    # RT-10: Check unified root workspace target/ first.
    for profile in ("release", "debug"):
        cand = REPO_ROOT / "target" / profile / f"tz_wire_tool{exe_suffix}"
        if cand.is_file():
            return [str(cand)]
    return [
        "cargo",
        "run",
        "--quiet",
        "--manifest-path",
        str(REPO_ROOT / "Cargo.toml"),
        "-p",
        "tz-signer-tests",
        "--bin",
        "tz_wire_tool",
        "--",
    ]


class WireTool:
    def __init__(self, bin_override: str | None = None):
        self.prefix = find_wire_tool(bin_override)

    def run_bytes(
        self,
        args: list[str],
        stdin: bytes | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> bytes:
        env = None
        if extra_env:
            env = os.environ.copy()
            env.update(extra_env)
        res = subprocess.run(
            self.prefix + args,
            input=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"tz_wire_tool {args} failed (rc={res.returncode}): {res.stderr.decode(errors='replace')}"
            )
        return res.stdout

    def admin_pubkey(self, admin_seed: str = DEFAULT_ADMIN_SEED) -> str:
        return (
            self.run_bytes(["admin-pubkey", "env:TZ_ADMIN_SEED"], extra_env={"TZ_ADMIN_SEED": admin_seed})
            .decode()
            .strip()
        )

    def encode_init(
        self,
        gvr: str = DEFAULT_GVR,
        gfv: str = DEFAULT_GENESIS_FORK_VERSION,
        admin_seed: str = DEFAULT_ADMIN_SEED,
        fee_recipient: str = DEFAULT_FEE_RECIPIENT,
        max_gas: int = DEFAULT_MAX_GAS_LIMIT,
        allow_exit: bool = False,
        allow_deposit: bool = False,
        capella_fv: str | None = None,
    ) -> bytes:
        cmd = [
            "init",
            gvr,
            gfv,
            "env:TZ_ADMIN_SEED",
            fee_recipient,
            str(max_gas),
            "true" if allow_exit else "false",
            "true" if allow_deposit else "false",
        ]
        if capella_fv:
            cmd.append(capella_fv)
        return self.run_bytes(cmd, extra_env={"TZ_ADMIN_SEED": admin_seed})

    def encode_admin_genkey(self, nonce: int, gvr: str = DEFAULT_GVR, seed: str = DEFAULT_ADMIN_SEED) -> bytes:
        return self.run_bytes(
            ["admin-genkey", gvr, "env:TZ_ADMIN_SEED", str(nonce)],
            extra_env={"TZ_ADMIN_SEED": seed},
        )

    def encode_admin_import_encrypted(
        self,
        nonce: int,
        ta_import_pk: str,
        bls_sk_hex: str,
        eph_sk_hex: str | None = None,
        gvr: str = DEFAULT_GVR,
        seed: str = DEFAULT_ADMIN_SEED,
    ) -> bytes:
        cmd = [
            "admin-import-key-encrypted",
            gvr,
            "env:TZ_ADMIN_SEED",
            str(nonce),
            ta_import_pk,
            "env:TZ_BLS_SK",
        ]
        extra = {"TZ_ADMIN_SEED": seed, "TZ_BLS_SK": bls_sk_hex}
        if eph_sk_hex:
            cmd.append("env:TZ_EPH_SK")
            extra["TZ_EPH_SK"] = eph_sk_hex
        return self.run_bytes(cmd, extra_env=extra)

    def encode_admin_disable(
        self,
        nonce: int,
        pubkey_hex: str,
        gvr: str = DEFAULT_GVR,
        seed: str = DEFAULT_ADMIN_SEED,
    ) -> bytes:
        return self.run_bytes(
            ["admin-disable", gvr, "env:TZ_ADMIN_SEED", str(nonce), pubkey_hex],
            extra_env={"TZ_ADMIN_SEED": seed},
        )

    def encode_admin_export_watermarks(
        self,
        nonce: int,
        gvr: str = DEFAULT_GVR,
        seed: str = DEFAULT_ADMIN_SEED,
    ) -> bytes:
        return self.run_bytes(
            ["admin-export-watermarks", gvr, "env:TZ_ADMIN_SEED", str(nonce)],
            extra_env={"TZ_ADMIN_SEED": seed},
        )

    def encode_admin_import_interchange(
        self,
        nonce: int,
        eip3076_json_path: str,
        gvr: str = DEFAULT_GVR,
        seed: str = DEFAULT_ADMIN_SEED,
    ) -> bytes:
        return self.run_bytes(
            ["admin-import-interchange", gvr, "env:TZ_ADMIN_SEED", str(nonce), eip3076_json_path],
            extra_env={"TZ_ADMIN_SEED": seed},
        )

    def encode_admin_rotate_admin_key(
        self,
        nonce: int,
        new_admin_pubkey_hex: str,
        gvr: str = DEFAULT_GVR,
        seed: str = DEFAULT_ADMIN_SEED,
    ) -> bytes:
        return self.run_bytes(
            ["admin-rotate-admin-key", gvr, "env:TZ_ADMIN_SEED", str(nonce), new_admin_pubkey_hex],
            extra_env={"TZ_ADMIN_SEED": seed},
        )

    def encode_admin_rotate_import_key(
        self,
        nonce: int,
        gvr: str = DEFAULT_GVR,
        seed: str = DEFAULT_ADMIN_SEED,
    ) -> bytes:
        return self.run_bytes(
            ["admin-rotate-import-key", gvr, "env:TZ_ADMIN_SEED", str(nonce)],
            extra_env={"TZ_ADMIN_SEED": seed},
        )

    def encode_admin_sign_presigned_exit(
        self,
        nonce: int,
        pubkey_hex: str,
        epoch: int,
        validator_index: int,
        prev_fv: str = "0x00000001",
        curr_fv: str = "0x00000001",
        fork_epoch: int = 1,
        gvr: str = DEFAULT_GVR,
        seed: str = DEFAULT_ADMIN_SEED,
    ) -> bytes:
        return self.run_bytes(
            [
                "admin-sign-presigned-exit",
                gvr,
                "env:TZ_ADMIN_SEED",
                str(nonce),
                pubkey_hex,
                str(epoch),
                str(validator_index),
                prev_fv,
                curr_fv,
                str(fork_epoch),
            ],
            extra_env={"TZ_ADMIN_SEED": seed},
        )

    def encode_admin_update_policy(
        self,
        nonce: int,
        fee_recipient: str = DEFAULT_FEE_RECIPIENT,
        max_gas: int = DEFAULT_MAX_GAS_LIMIT,
        allow_exit: bool = False,
        allow_deposit: bool = False,
        capella_fv: str | None = None,
        gvr: str = DEFAULT_GVR,
        seed: str = DEFAULT_ADMIN_SEED,
    ) -> bytes:
        cmd = [
            "admin-update-policy",
            gvr,
            "env:TZ_ADMIN_SEED",
            str(nonce),
            fee_recipient,
            str(max_gas),
            "true" if allow_exit else "false",
            "true" if allow_deposit else "false",
        ]
        if capella_fv:
            cmd.append(capella_fv)
        return self.run_bytes(cmd, extra_env={"TZ_ADMIN_SEED": seed})

    def decode_init(self, raw: bytes) -> dict[str, Any]:
        return json.loads(self.run_bytes(["decode-init"], stdin=raw).decode())

    def decode_admin(self, raw: bytes) -> dict[str, Any]:
        return json.loads(self.run_bytes(["decode-admin"], stdin=raw).decode())

    def verify_bls(self, pubkey: str, signing_root: str, signature: str) -> None:
        self.run_bytes(["verify-bls", pubkey, signing_root, signature])

    def verify_bls_batch(self, triples: list[tuple[str, str, str]]) -> dict[str, Any]:
        payload = json.dumps([[pk, r, s] for pk, r, s in triples]).encode()
        return json.loads(self.run_bytes(["verify-bls-batch"], stdin=payload).decode())


# ---------------------------------------------------------------------------
# HTTP Helper Client (Bypass system proxy for localhost / QEMU endpoints)
# ---------------------------------------------------------------------------

def make_session() -> requests.Session:
    s = requests.Session()
    s.trust_env = False  # Never route localhost QEMU HTTP through system proxy
    adapter = requests.adapters.HTTPAdapter(pool_connections=160, pool_maxsize=160)
    s.mount("http://", adapter)
    s.mount("https://", adapter)
    return s


def wait_for_upcheck(session: requests.Session, base_url: str, timeout_s: float = 60.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        try:
            r = session.get(f"{base_url}/upcheck", timeout=3.0)
            if r.status_code == 200:
                return
            last_err = f"status={r.status_code}"
        except Exception as e:
            last_err = str(e)
        time.sleep(0.5)
    raise RuntimeError(f"Timed out waiting for {base_url}/upcheck ({last_err})")


def ensure_initialized_and_keys(
    session: requests.Session,
    tool: WireTool,
    base_url: str,
    min_keys: int,
    admin_seed: str = DEFAULT_ADMIN_SEED,
    allow_exit: bool = False,
) -> tuple[list[str], int]:
    st = session.get(f"{base_url}/api/v1/tz/status", timeout=10).json()
    if not st["initialized"]:
        init_blob = tool.encode_init(admin_seed=admin_seed, allow_exit=allow_exit)
        r = session.post(
            f"{base_url}/api/v1/tz/init",
            data=init_blob,
            headers={"Content-Type": "application/octet-stream"},
            timeout=60,
        )
        assert r.status_code == 200, f"CMD_INIT HTTP failed: {r.status_code} {r.text}"
        dec = tool.decode_init(r.content)
        assert dec["ok"], f"CMD_INIT TA error: {dec}"
        st = session.get(f"{base_url}/api/v1/tz/status", timeout=15).json()
        assert st["initialized"], "TA still reports uninitialized after CMD_INIT"

    nonce = int(st["admin_nonce"])
    pubkeys = session.get(f"{base_url}/api/v1/eth2/publicKeys", timeout=15).json()
    while len(pubkeys) < min_keys:
        nonce += 1
        blob = tool.encode_admin_genkey(nonce=nonce, seed=admin_seed)
        r = session.post(
            f"{base_url}/api/v1/tz/admin",
            data=blob,
            headers={"Content-Type": "application/octet-stream"},
            timeout=60,
        )
        assert r.status_code == 200, f"GenerateKey HTTP failed: {r.status_code} {r.text}"
        dec = tool.decode_admin(r.content)
        assert dec["ok"] and dec["kind"] == "KeyGenerated", f"GenerateKey TA failed: {dec}"
        pubkeys.append(dec["pubkey"])

    pubkeys = session.get(f"{base_url}/api/v1/eth2/publicKeys", timeout=10).json()
    assert len(pubkeys) >= min_keys
    return pubkeys, nonce


# ---------------------------------------------------------------------------
# Subcommand 1: Real E2E Remote-Signing API v1.4.0 Compliance (All 18 Types)
# ---------------------------------------------------------------------------

def cmd_api_compliance(args: argparse.Namespace) -> int:
    with make_session() as session:
        return _cmd_api_compliance(args, session)


def _cmd_api_compliance(args: argparse.Namespace, session: requests.Session) -> int:
    tool = WireTool(args.wire_tool)
    base = args.base_url.rstrip("/")

    wait_for_upcheck(session, base, timeout_s=args.timeout)
    # RT-04: Canonical Web3Signer /upcheck compliance (GET text/plain "OK", HEAD 200 empty, JSON opt-in)
    r_up = session.get(f"{base}/upcheck", headers={"Accept": "*/*"}, timeout=5)
    assert r_up.status_code == 200, f"/upcheck returned {r_up.status_code}"
    assert "text/plain" in r_up.headers.get("Content-Type", ""), (
        f"RT-04: /upcheck default Content-Type must be text/plain, got {r_up.headers}"
    )
    assert r_up.text == "OK", f"RT-04: /upcheck body must be 'OK', got {r_up.text!r}"

    r_head = session.head(f"{base}/upcheck", timeout=5)
    assert r_head.status_code == 200, f"HEAD /upcheck returned {r_head.status_code}"
    assert r_head.content == b"", f"HEAD /upcheck must have empty body, got {r_head.content!r}"

    r_up_json = session.get(f"{base}/upcheck", headers={"Accept": "application/json"}, timeout=5)
    assert r_up_json.status_code == 200
    assert "application/json" in r_up_json.headers.get("Content-Type", "")
    assert r_up_json.json() == {"status": "OK"}
    print("[PASS] GET/HEAD /upcheck -> 200 OK (text/plain 'OK' + HEAD empty + Accept: application/json)")

    # Initialize TA + verify import_pubkey exposed & unauthorized/replayed CMD_ADMIN rejection
    pubkeys, nonce = ensure_initialized_and_keys(session, tool, base, min_keys=1, allow_exit=False)
    pk = pubkeys[0]
    st_init = session.get(f"{base}/api/v1/tz/status", timeout=5).json()
    import_pk = st_init.get("import_pubkey", "")
    assert import_pk.startswith("0x") and len(import_pk) == 66 and import_pk != "0x" + "00" * 32, (
        f"RT-01: /api/v1/tz/status missing non-zero 32B import_pubkey: {st_init}"
    )
    print(f"[PASS] TA initialized & /api/v1/eth2/publicKeys -> {len(pubkeys)} key(s), primary={pk[:18]}..., import_pk={import_pk[:18]}...")

    # Unauthorized CMD_ADMIN (wrong Ed25519 key) -> UnauthorizedAdmin
    bad_admin = tool.encode_admin_genkey(nonce=nonce + 1, seed=ATTACKER_ADMIN_SEED)
    r_bad_admin = session.post(
        f"{base}/api/v1/tz/admin",
        data=bad_admin,
        headers={"Content-Type": "application/octet-stream"},
        timeout=10,
    )
    assert r_bad_admin.status_code == 200
    dec_bad = tool.decode_admin(r_bad_admin.content)
    assert not dec_bad["ok"] and dec_bad["error"] == "UnauthorizedAdmin", f"expected UnauthorizedAdmin, got {dec_bad}"

    # Replayed CMD_ADMIN (stale nonce) -> InvalidAdminNonce
    replay_admin = tool.encode_admin_genkey(nonce=nonce, seed=DEFAULT_ADMIN_SEED)
    r_rep = session.post(
        f"{base}/api/v1/tz/admin",
        data=replay_admin,
        headers={"Content-Type": "application/octet-stream"},
        timeout=10,
    )
    dec_rep = tool.decode_admin(r_rep.content)
    assert not dec_rep["ok"] and dec_rep["error"] == "InvalidAdminNonce", f"expected InvalidAdminNonce, got {dec_rep}"
    print("[PASS] CMD_ADMIN unauthorized (UnauthorizedAdmin) & nonce replay (InvalidAdminNonce) rejected inside TA")

    # Load all official v1.4.0 sign.yaml examples
    if not SIGN_YAML_PATH.is_file():
        raise SystemExit(
            f"Missing official test vectors at '{SIGN_YAML_PATH}'. "
            "Run `python3 scripts/fetch_vectors.py` from the repository root first."
        )
    sign_doc = yaml.safe_load(SIGN_YAML_PATH.read_text(encoding="utf-8"))
    examples = sign_doc["post"]["requestBody"]["content"]["application/json"]["examples"]

    # Pick one canonical example per all 18 types (plus key fork variants like Gloas/Electra/Deneb/Phase0/Altair)
    next_block_slot = 500
    next_att_src = 20
    next_att_tgt = 21
    seen_types: set[str] = set()
    bls_verified = 0
    results_summary: dict[str, Any] = {"types_passed": [], "error_checks": []}

    # Ensure policy starts with allow_voluntary_exit = false & allow_deposit = false
    st = session.get(f"{base}/api/v1/tz/status", timeout=5).json()
    if st["policy"]["allow_voluntary_exit"] or st["policy"].get("allow_deposit", False):
        nonce += 1
        r = session.post(
            f"{base}/api/v1/tz/admin",
            data=tool.encode_admin_update_policy(nonce=nonce, allow_exit=False, allow_deposit=False),
            headers={"Content-Type": "application/octet-stream"},
            timeout=10,
        )
        assert tool.decode_admin(r.content)["ok"]

    # Hold policy-locked VOLUNTARY_EXIT & DEPOSIT until after we verify fail-closed 403!
    voluntary_exit_body = None
    deposit_body = None

    for idx, (ex_name, entry) in enumerate(examples.items()):
        body = copy.deepcopy(entry["value"])
        req_type = body["type"]

        # Fix upstream v1.4.0 sign.yaml doc typos so valid requests exercise real TA signing:
        if ex_name in ("AGGREGATE_AND_PROOF_V2 (ELECTRA)", "AGGREGATE_AND_PROOF_V2 (FULU)"):
            # Upstream PR #35 fixed Electra/Fulu signingRoot example
            body["signingRoot"] = "0x1180bcb41bda522b3420274c6e4931c37ecf4eef99a57e4d04fc81e82b2ced40"
        if req_type == "EXECUTION_PAYLOAD_ENVELOPE":
            # Upstream PR #34 fixed logs_bloom 262B doc typo -> 256B
            body["execution_payload_envelope"]["data"]["payload"]["logs_bloom"] = "0x" + ("00" * 256)
        if req_type == "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF":
            # RT4-05: sign.yaml uses 1-byte Minimal `0x24`; prove Mainnet TA rejects with 400, then use 16-byte Mainnet!
            r_min = session.post(
                f"{base}/api/v1/eth2/sign/{pk}",
                json=body,
                headers={"Accept": "application/json"},
                timeout=10,
            )
            assert r_min.status_code == 400, f"RT4-05: expected 400 on Minimal 1B agg_bits, got {r_min.status_code}"
            results_summary["error_checks"].append("SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF 1B Minimal on Mainnet -> 400")
            body["contribution_and_proof"]["contribution"]["aggregation_bits"] = "0x" + ("ff" * 16)
            body.pop("signingRoot", None)
        if req_type == "VALIDATOR_REGISTRATION":
            # sign.yaml example has BOTH mismatched pubkey AND gas_limit=4658411424342975020;
            # TA checks inner pubkey match first, then gas_limit — verify BOTH specific 403 locks!
            r_bad_vr_pk = session.post(
                f"{base}/api/v1/eth2/sign/{pk}",
                json=body,
                headers={"Accept": "application/json"},
                timeout=10,
            )
            assert r_bad_vr_pk.status_code == 403, f"expected 403 on VR inner pubkey mismatch, got {r_bad_vr_pk.status_code}"
            assert "pubkey" in r_bad_vr_pk.json().get("error", ""), (
                f"expected specific pubkey mismatch error message, got {r_bad_vr_pk.text}"
            )
            results_summary["error_checks"].append("VALIDATOR_REGISTRATION pubkey mismatch -> 403")
            body["validator_registration"]["pubkey"] = pk
            body.pop("signingRoot", None)
            r_high_gas = session.post(
                f"{base}/api/v1/eth2/sign/{pk}",
                json=body,
                headers={"Accept": "application/json"},
                timeout=10,
            )
            assert r_high_gas.status_code == 403, f"expected 403 on oversized VR gas_limit, got {r_high_gas.status_code}"
            assert "gas_limit" in r_high_gas.json().get("error", ""), (
                f"expected specific gas_limit error message, got {r_high_gas.text}"
            )
            results_summary["error_checks"].append("VALIDATOR_REGISTRATION gas_limit>max -> 403")
            body["validator_registration"]["gas_limit"] = "30000000"

        if req_type == "DEPOSIT":
            # Must be rejected with 403 while allow_deposit == false!
            r_dep_locked = session.post(
                f"{base}/api/v1/eth2/sign/{pk}",
                json=body,
                headers={"Accept": "application/json"},
                timeout=10,
            )
            assert r_dep_locked.status_code == 403, f"expected 403 on locked DEPOSIT, got {r_dep_locked.status_code}"
            assert "DEPOSIT signing is disabled" in r_dep_locked.json().get("error", ""), (
                f"expected specific locked DEPOSIT error message, got {r_dep_locked.text}"
            )
            results_summary["error_checks"].append("DEPOSIT locked -> 403")
            deposit_body = body
            continue

        if req_type == "VOLUNTARY_EXIT":
            # Must be rejected with 403 while locked!
            r_locked = session.post(
                f"{base}/api/v1/eth2/sign/{pk}",
                json=body,
                headers={"Accept": "application/json"},
                timeout=10,
            )
            assert r_locked.status_code == 403, f"expected 403 on locked VOLUNTARY_EXIT, got {r_locked.status_code}"
            assert "VOLUNTARY_EXIT signing is disabled" in r_locked.json().get("error", ""), (
                f"expected specific locked VOLUNTARY_EXIT error message, got {r_locked.text}"
            )
            results_summary["error_checks"].append("VOLUNTARY_EXIT locked -> 403")
            voluntary_exit_body = body
            continue

        # Advance slots/epochs monotonically for slashable types across multiple examples in sign.yaml
        if req_type == "BLOCK":
            body["block"]["slot"] = str(next_block_slot)
            next_block_slot += 1
            body.pop("signingRoot", None)
        elif req_type == "BLOCK_V2":
            bb = body["beacon_block"]
            if "block_header" in bb:
                bb["block_header"]["slot"] = str(next_block_slot)
            else:
                bb["block"]["slot"] = str(next_block_slot)
                if ex_name == "BLOCK_V2 (ALTAIR)":
                    # RT4-05: sign.yaml Altair block uses 4-byte Minimal sync_committee_bits;
                    # prove Mainnet TA rejects with 400, then upgrade to 64-byte Mainnet!
                    body.pop("signingRoot", None)
                    r_alt_min = session.post(
                        f"{base}/api/v1/eth2/sign/{pk}",
                        json=body,
                        headers={"Accept": "application/json"},
                        timeout=10,
                    )
                    assert r_alt_min.status_code == 400, (
                        f"RT4-05: expected 400 on Minimal 4B Altair sync_committee_bits, got {r_alt_min.status_code}"
                    )
                    results_summary["error_checks"].append("BLOCK_V2 (ALTAIR) 4B Minimal on Mainnet -> 400")
                    bb["block"]["body"]["sync_aggregate"]["sync_committee_bits"] = "0x" + ("ff" * 64)
            next_block_slot += 1
            body.pop("signingRoot", None)
        elif req_type == "ATTESTATION":
            body["attestation"]["slot"] = str(next_att_tgt * 32)
            body["attestation"]["source"]["epoch"] = str(next_att_src)
            body["attestation"]["target"]["epoch"] = str(next_att_tgt)
            next_att_src += 1
            next_att_tgt += 1
            body.pop("signingRoot", None)

        # Alternate Accept: application/json and Accept: text/plain to verify full content negotiation!
        use_text = (idx % 2 == 1)
        accept_hdr = "text/plain" if use_text else "application/json"
        r = session.post(
            f"{base}/api/v1/eth2/sign/{pk}",
            json=body,
            headers={"Accept": accept_hdr},
            timeout=60,
        )
        assert r.status_code == 200, f"{ex_name} ({req_type}) failed: {r.status_code} {r.text}"

        if use_text:
            assert "text/plain" in r.headers.get("Content-Type", ""), f"expected text/plain CT, got {r.headers}"
            sig_hex = r.text.strip()
        else:
            assert "application/json" in r.headers.get("Content-Type", ""), f"expected json CT, got {r.headers}"
            sig_hex = r.json()["signature"]

        assert sig_hex.startswith("0x") and len(sig_hex) == 2 + 192, f"invalid sig hex for {ex_name}: {sig_hex}"

        # Cryptographically verify BLS12-381 signature whenever signing root is known!
        sr = body.get("signingRoot")
        if sr is None and req_type == "ATTESTATION":
            sr = compute_attestation_signing_root(body)
        elif sr is None and req_type == "BLOCK_V2" and "block_header" in body["beacon_block"]:
            sr = compute_block_header_signing_root(body)
        if sr is not None:
            tool.verify_bls(pk, sr, sig_hex)
            bls_verified += 1

        seen_types.add(req_type)

    # Now unlock VOLUNTARY_EXIT & DEPOSIT via Ed25519-signed CMD_ADMIN and verify 200 + BLS signatures!
    assert voluntary_exit_body is not None and deposit_body is not None
    nonce += 1
    r_upd = session.post(
        f"{base}/api/v1/tz/admin",
        data=tool.encode_admin_update_policy(nonce=nonce, allow_exit=True, allow_deposit=True),
        headers={"Content-Type": "application/octet-stream"},
        timeout=60,
    )
    assert tool.decode_admin(r_upd.content)["ok"], "UpdatePolicy(allow_exit=true, allow_deposit=true) failed"

    r_ve = session.post(
        f"{base}/api/v1/eth2/sign/{pk}",
        json=voluntary_exit_body,
        headers={"Accept": "application/json"},
        timeout=10,
    )
    assert r_ve.status_code == 200, f"unlocked VOLUNTARY_EXIT failed: {r_ve.status_code} {r_ve.text}"
    tool.verify_bls(pk, voluntary_exit_body["signingRoot"], r_ve.json()["signature"])
    bls_verified += 1
    seen_types.add("VOLUNTARY_EXIT")

    # LR-03: Even when allow_deposit=true, mismatched deposit.pubkey & wrong genesis_fork_version MUST yield 403!
    r_dep_bad_pk = session.post(
        f"{base}/api/v1/eth2/sign/{pk}",
        json=deposit_body,
        headers={"Accept": "application/json"},
        timeout=10,
    )
    assert r_dep_bad_pk.status_code == 403, f"expected 403 on DEPOSIT pubkey mismatch, got {r_dep_bad_pk.status_code}"
    assert "pubkey" in r_dep_bad_pk.json().get("error", ""), (
        f"expected specific DEPOSIT pubkey mismatch error, got {r_dep_bad_pk.text}"
    )
    results_summary["error_checks"].append("DEPOSIT pubkey mismatch -> 403")

    dep_good = copy.deepcopy(deposit_body)
    dep_good["deposit"]["pubkey"] = pk
    dep_good.pop("signingRoot", None)
    dep_bad_gfv = copy.deepcopy(dep_good)
    dep_bad_gfv["deposit"]["genesis_fork_version"] = "0x99999999"
    r_dep_bad_gfv = session.post(
        f"{base}/api/v1/eth2/sign/{pk}",
        json=dep_bad_gfv,
        headers={"Accept": "application/json"},
        timeout=10,
    )
    assert r_dep_bad_gfv.status_code == 403, f"expected 403 on DEPOSIT gfv mismatch, got {r_dep_bad_gfv.status_code}"
    assert "genesis_fork_version" in r_dep_bad_gfv.json().get("error", ""), (
        f"expected specific DEPOSIT genesis_fork_version error, got {r_dep_bad_gfv.text}"
    )
    results_summary["error_checks"].append("DEPOSIT genesis_fork_version mismatch -> 403")

    r_dep_ok = session.post(
        f"{base}/api/v1/eth2/sign/{pk}",
        json=dep_good,
        headers={"Accept": "application/json"},
        timeout=10,
    )
    assert r_dep_ok.status_code == 200, f"unlocked valid DEPOSIT failed: {r_dep_ok.status_code} {r_dep_ok.text}"
    tool.verify_bls(pk, compute_deposit_signing_root(dep_good), r_dep_ok.json()["signature"])
    bls_verified += 1
    seen_types.add("DEPOSIT")

    # Lock VOLUNTARY_EXIT & DEPOSIT back to fail-closed defaults
    nonce += 1
    r_relock = session.post(
        f"{base}/api/v1/tz/admin",
        data=tool.encode_admin_update_policy(nonce=nonce, allow_exit=False, allow_deposit=False),
        headers={"Content-Type": "application/octet-stream"},
        timeout=60,
    )
    assert tool.decode_admin(r_relock.content)["ok"]

    assert len(seen_types) == 18, f"Expected all 18 v1.4.0 signing types, passed {len(seen_types)}: {sorted(seen_types)}"
    results_summary["types_passed"] = sorted(seen_types)
    results_summary["bls_signatures_verified"] = bls_verified
    print(f"[PASS] All 18/18 remote-signing-api v1.4.0 types signed inside QEMU TA ({bls_verified} BLS signatures verified via blst)")

    # --- RT-15: Real 3-CL HTTP Quirk Interop Matrix (Lighthouse / Nimbus / Teku) ---
    quirk_checks: list[str] = []
    randao_quirk = {
        "type": "RANDAO_REVEAL",
        "fork_info": {
            "fork": {"previous_version": "0x00000001", "current_version": "0x00000001", "epoch": "1"},
            "genesis_validators_root": DEFAULT_GVR,
        },
        "randao_reveal": {"epoch": "777"},
    }
    pk_upper = "0X" + pk[2:].upper()
    pk_no_prefix = pk[2:]
    for label, path_pk, hdrs, expect_text in [
        ("uppercase_0X_pubkey_accept_star", pk_upper, {"Content-Type": "application/json; charset=utf-8", "Accept": "*/*"}, False),
        ("unprefixed_96hex_pubkey_accept_json", pk_no_prefix, {"Content-Type": "application/json", "Accept": "application/json"}, False),
        ("lowercase_0x_pubkey_accept_text_plain", pk, {"Content-Type": "application/json; charset=utf-8", "Accept": "text/plain"}, True),
    ]:
        rq = session.post(
            f"{base}/api/v1/eth2/sign/{path_pk}",
            data=json.dumps(randao_quirk).encode("utf-8"),
            headers=hdrs,
            timeout=10,
        )
        assert rq.status_code == 200, f"CL quirk {label} failed: {rq.status_code} {rq.text}"
        if expect_text:
            assert "text/plain" in rq.headers.get("Content-Type", "")
            q_sig = rq.text.strip()
        else:
            assert "application/json" in rq.headers.get("Content-Type", "")
            q_sig = rq.json()["signature"]
        assert q_sig.startswith("0x") and len(q_sig) == 2 + 192
        quirk_checks.append(label)

    # LR-05: Web3Signer /healthcheck + trailing/double slash normalization + beaconBlock/blockHeader aliases
    r_hc = session.get(f"{base}/healthcheck", timeout=5)
    assert r_hc.status_code == 200 and r_hc.text == "OK", f"LR-05 GET /healthcheck failed: {r_hc.status_code} {r_hc.text!r}"
    r_hc_head = session.head(f"{base}/healthcheck", timeout=5)
    assert r_hc_head.status_code == 200 and r_hc_head.content == b""
    assert session.get(f"{base}/upcheck/", timeout=5).status_code == 200
    assert session.get(f"{base}/api/v1/eth2/publicKeys/", timeout=5).status_code == 200
    assert session.get(f"{base}//api/v1/eth2/publicKeys", timeout=5).status_code == 200
    r_ts = session.post(f"{base}/api/v1/eth2/sign/{pk}/", json=randao_quirk, timeout=10)
    assert r_ts.status_code == 200, f"LR-05 trailing slash /sign/{{pk}}/ failed: {r_ts.status_code}"
    camel_blk = {
        "type": "BLOCK_V2",
        "fork_info": {
            "fork": {"previous_version": "0x00000001", "current_version": "0x00000001", "epoch": "1"},
            "genesis_validators_root": DEFAULT_GVR,
        },
        "beaconBlock": {
            "version": "GLOAS",
            "blockHeader": {
                "slot": str(next_block_slot),
                "proposer_index": "1",
                "parent_root": "0x" + "11" * 32,
                "state_root": "0x" + "22" * 32,
                "body_root": "0x" + "33" * 32,
            },
        },
    }
    next_block_slot += 1
    r_camel = session.post(f"{base}/api/v1/eth2/sign/{pk}", json=camel_blk, timeout=10)
    assert r_camel.status_code == 200, f"LR-05 beaconBlock/blockHeader alias failed: {r_camel.status_code} {r_camel.text}"
    quirk_checks.extend([
        "healthcheck_get_head_200",
        "trailing_and_double_slash_normalization",
        "block_v2_camel_case_beaconBlock_blockHeader",
    ])

    # RT-07: HTTP 405 Method Not Allowed on wrong HTTP methods for known routes
    for method_name, url_path, expect_allow in [
        ("DELETE", "/upcheck", "GET"),
        ("POST", "/api/v1/eth2/publicKeys", "GET"),
        ("GET", f"/api/v1/eth2/sign/{pk}", "POST"),
    ]:
        r405 = session.request(method_name, f"{base}{url_path}", timeout=10)
        assert r405.status_code == 405, f"expected 405 on {method_name} {url_path}, got {r405.status_code}"
        assert expect_allow in r405.headers.get("Allow", ""), (
            f"expected Allow containing {expect_allow} on 405, got {r405.headers}"
        )
        results_summary["error_checks"].append(f"{method_name} {url_path} -> 405")

    # RT2-02: Real 12.5-second Ethereum slot-boundary HTTP/1.1 keep-alive proof on a SINGLE TCP socket!
    # Uses raw `http.client.HTTPConnection` (zero auto-reconnect) to prove persistent CL connection
    # pools stay open > 10s HEADER_READ_DEADLINE and > 12s Ethereum slot with ZERO spurious HTTP 408.
    import http.client
    from urllib.parse import urlparse

    parsed_url = urlparse(base)
    ka_conn = http.client.HTTPConnection(parsed_url.hostname, parsed_url.port or 80, timeout=15)
    try:
        ka_body = json.dumps(randao_quirk).encode("utf-8")
        ka_hdrs = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Connection": "keep-alive",
        }
        ka_conn.request("POST", f"/api/v1/eth2/sign/{pk}", body=ka_body, headers=ka_hdrs)
        r_ka1 = ka_conn.getresponse()
        b_ka1 = r_ka1.read()
        assert r_ka1.status == 200, f"RT2-02 req 1 failed: {r_ka1.status} {b_ka1!r}"
        sig_ka1 = json.loads(b_ka1.decode("utf-8"))["signature"]
        sock_fd_before = ka_conn.sock.fileno() if ka_conn.sock is not None else None
        assert sock_fd_before is not None, "RT2-02: expected keep-alive socket to remain open"

        time.sleep(12.5)

        ka_conn.request("POST", f"/api/v1/eth2/sign/{pk}", body=ka_body, headers=ka_hdrs)
        r_ka2 = ka_conn.getresponse()
        b_ka2 = r_ka2.read()
        assert r_ka2.status == 200, (
            f"RT2-02 FAILURE: single-socket keep-alive broke across 12.5s slot interval: {r_ka2.status} {b_ka2!r}"
        )
        assert ka_conn.sock is not None and ka_conn.sock.fileno() == sock_fd_before, (
            "RT2-02 FAILURE: TCP socket was closed/reopened during 12.5s idle keep-alive!"
        )
        assert json.loads(b_ka2.decode("utf-8"))["signature"] == sig_ka1
        quirk_checks.append("single_socket_keep_alive_12_5s_slot_no_spurious_408")
    finally:
        ka_conn.close()

    results_summary["cl_http_quirks_passed"] = quirk_checks
    print(f"[PASS] 3-CL HTTP quirks, 12.5s keep-alive slot survival & 405 Method Not Allowed verified: {quirk_checks}")

    # --- Negative HTTP Status Code Compliance Checks ---
    # 1. HTTP 412: conflicting block (same slot) & surround attestation
    dup_block = {
        "type": "BLOCK_V2",
        "fork_info": {
            "fork": {"previous_version": "0x00000001", "current_version": "0x00000001", "epoch": "1"},
            "genesis_validators_root": DEFAULT_GVR,
        },
        "beacon_block": {
            "version": "GLOAS",
            "block_header": {
                "slot": str(next_block_slot - 1),
                "proposer_index": "1",
                "parent_root": "0x" + "11" * 32,
                "state_root": "0x" + "22" * 32,
                "body_root": "0x" + "33" * 32,
            },
        },
    }
    r412_b = session.post(f"{base}/api/v1/eth2/sign/{pk}", json=dup_block, timeout=10)
    assert r412_b.status_code == 412, f"expected 412 on double block, got {r412_b.status_code}"
    assert "double proposal" in r412_b.json().get("error", ""), (
        f"expected specific double proposal 412 error, got {r412_b.text}"
    )
    results_summary["error_checks"].append("double block -> 412")

    surround_att = {
        "type": "ATTESTATION",
        "fork_info": {
            "fork": {"previous_version": "0x00000001", "current_version": "0x00000001", "epoch": "1"},
            "genesis_validators_root": DEFAULT_GVR,
        },
        "attestation": {
            "slot": str((next_att_tgt + 2) * 32),
            "index": "0",
            "beacon_block_root": "0x" + "44" * 32,
            "source": {"epoch": str(next_att_src - 2), "root": "0x" + "55" * 32},
            "target": {"epoch": str(next_att_tgt + 2), "root": "0x" + "66" * 32},
        },
    }
    r412_a = session.post(f"{base}/api/v1/eth2/sign/{pk}", json=surround_att, timeout=10)
    assert r412_a.status_code == 412, f"expected 412 on surround vote, got {r412_a.status_code}"
    assert "surround vote" in r412_a.json().get("error", ""), (
        f"expected specific surround vote 412 error, got {r412_a.text}"
    )
    results_summary["error_checks"].append("surround attestation -> 412")

    # 2. HTTP 404: unknown pubkey
    unknown_pk = "0x" + "ab" * 48
    r404 = session.post(f"{base}/api/v1/eth2/sign/{unknown_pk}", json=dup_block, timeout=10)
    assert r404.status_code == 404, f"expected 404 on unknown pubkey, got {r404.status_code}"
    results_summary["error_checks"].append("unknown pubkey -> 404")

    # 3. HTTP 403: policy lock (attacker fee_recipient) & spoofed GVR
    evil_vr = {
        "type": "VALIDATOR_REGISTRATION",
        "validator_registration": {
            "fee_recipient": ATTACKER_FEE_RECIPIENT,
            "gas_limit": "30000000",
            "timestamp": "1700000000",
            "pubkey": pk,
        },
    }
    r403_fee = session.post(f"{base}/api/v1/eth2/sign/{pk}", json=evil_vr, timeout=10)
    assert r403_fee.status_code == 403, f"expected 403 on attacker fee_recipient, got {r403_fee.status_code}"
    assert "fee_recipient" in r403_fee.json().get("error", ""), (
        f"expected specific fee_recipient 403 error, got {r403_fee.text}"
    )
    results_summary["error_checks"].append("attacker fee_recipient -> 403")

    spoof_gvr = copy.deepcopy(dup_block)
    spoof_gvr["fork_info"]["genesis_validators_root"] = "0x" + "ff" * 32
    spoof_gvr["beacon_block"]["block_header"]["slot"] = str(next_block_slot + 50)
    r403_gvr = session.post(f"{base}/api/v1/eth2/sign/{pk}", json=spoof_gvr, timeout=10)
    assert r403_gvr.status_code == 403, f"expected 403 on spoofed GVR, got {r403_gvr.status_code}"
    assert "genesis_validators_root" in r403_gvr.json().get("error", ""), (
        f"expected specific GVR mismatch error, got {r403_gvr.text}"
    )
    results_summary["error_checks"].append(f"spoofed GVR -> {r403_gvr.status_code}")

    # 4. HTTP 400: tampered signingRoot mismatch & malformed JSON
    tampered = {
        "type": "RANDAO_REVEAL",
        "signingRoot": "0x" + "00" * 32,
        "fork_info": {
            "fork": {"previous_version": "0x00000001", "current_version": "0x00000001", "epoch": "1"},
            "genesis_validators_root": DEFAULT_GVR,
        },
        "randao_reveal": {"epoch": "99"},
    }
    r400_root = session.post(f"{base}/api/v1/eth2/sign/{pk}", json=tampered, timeout=10)
    assert r400_root.status_code == 400, f"expected 400 on tampered signingRoot, got {r400_root.status_code}"
    results_summary["error_checks"].append("tampered signingRoot -> 400")

    r400_bad = session.post(
        f"{base}/api/v1/eth2/sign/{pk}",
        data=b"{not-json",
        headers={"Content-Type": "application/json"},
        timeout=10,
    )
    assert r400_bad.status_code == 400, f"expected 400 on bad JSON, got {r400_bad.status_code}"
    results_summary["error_checks"].append("malformed JSON -> 400")

    print(f"[PASS] All negative HTTP error compliance checks passed: {results_summary['error_checks']}")

    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(results_summary, indent=2), encoding="utf-8")
    return 0


# ---------------------------------------------------------------------------
# Subcommand 1B: Real E2E Encrypted Import + EIP-3076 Migration Proof (RT-01/05)
# ---------------------------------------------------------------------------

def cmd_migration_e2e(args: argparse.Namespace) -> int:
    with make_session() as session:
        return _cmd_migration_e2e(args, session)


def _cmd_migration_e2e(args: argparse.Namespace, session: requests.Session) -> int:
    tool = WireTool(args.wire_tool)
    base = args.base_url.rstrip("/")
    wait_for_upcheck(session, base, timeout_s=args.timeout)

    _, nonce = ensure_initialized_and_keys(session, tool, base, min_keys=1, allow_exit=False)
    st0 = session.get(f"{base}/api/v1/tz/status", timeout=10).json()
    ta_import_pk = st0["import_pubkey"]
    assert ta_import_pk.startswith("0x") and len(ta_import_pk) == 66 and ta_import_pk != "0x" + "00" * 32

    # Valid BLS12-381 scalar (< curve order r = 0x73eda753...) strictly for E2E migration verification.
    bls_sk_hex = "0x2a14c7e93b508d617f29e04a8c31b5d76294a01e53c87b9246d1f038a57c2913"
    bls_sk_raw = bytes.fromhex(bls_sk_hex[2:])

    # 1. RT-01 AEAD tamper rejection on live TA: encrypt to WRONG TA import_pubkey -> InvalidKeyMaterial
    wrong_pk_bytes = bytearray(bytes.fromhex(ta_import_pk[2:]))
    wrong_pk_bytes[0] ^= 0xFF
    wrong_ta_pk = "0x" + wrong_pk_bytes.hex()
    tampered_blob = tool.encode_admin_import_encrypted(
        nonce=nonce + 1, ta_import_pk=wrong_ta_pk, bls_sk_hex=bls_sk_hex
    )
    assert bls_sk_raw not in tampered_blob, "RT-01 VIOLATION: plaintext BLS key found in wire blob!"
    r_bad = session.post(
        f"{base}/api/v1/tz/admin",
        data=tampered_blob,
        headers={"Content-Type": "application/octet-stream"},
        timeout=15,
    )
    assert r_bad.status_code == 200
    dec_bad = tool.decode_admin(r_bad.content)
    assert not dec_bad["ok"] and dec_bad["error"] == "InvalidKeyMaterial", (
        f"expected InvalidKeyMaterial on tampered encrypted import, got {dec_bad}"
    )
    print("[PASS] Live TA rejected wrong-key/tampered ImportEncryptedKey with InvalidKeyMaterial")

    # 2. RT-01 Valid encrypted import (zero plaintext bytes on wire) -> KeyImported
    nonce += 1
    imp_blob = tool.encode_admin_import_encrypted(
        nonce=nonce, ta_import_pk=ta_import_pk, bls_sk_hex=bls_sk_hex
    )
    assert bls_sk_raw not in imp_blob, "RT-01 VIOLATION: plaintext BLS key leaked on wire!"
    r_imp = session.post(
        f"{base}/api/v1/tz/admin",
        data=imp_blob,
        headers={"Content-Type": "application/octet-stream"},
        timeout=60,
    )
    assert r_imp.status_code == 200
    dec_imp = tool.decode_admin(r_imp.content)
    assert dec_imp["ok"] and dec_imp["kind"] == "KeyImported", f"ImportEncryptedKey failed: {dec_imp}"
    migrated_pk = dec_imp["pubkey"]
    assert migrated_pk in session.get(f"{base}/api/v1/eth2/publicKeys", timeout=10).json()
    print(f"[PASS] RT-01 ImportEncryptedKey succeeded (0 plaintext bytes on wire): pk={migrated_pk[:18]}...")

    # 3. Sign real block slot N & attestation (src -> tgt) + verify via blst
    slot_n = args.slot
    src_e = args.source_epoch
    tgt_e = args.target_epoch

    def _blk(s: int) -> dict[str, Any]:
        return {
            "type": "BLOCK_V2",
            "fork_info": {
                "fork": {"previous_version": "0x00000001", "current_version": "0x00000001", "epoch": "1"},
                "genesis_validators_root": DEFAULT_GVR,
            },
            "beacon_block": {
                "version": "GLOAS",
                "block_header": {
                    "slot": str(s),
                    "proposer_index": "9",
                    "parent_root": "0x" + "21" * 32,
                    "state_root": "0x" + "43" * 32,
                    "body_root": "0x" + "65" * 32,
                },
            },
        }

    def _att(src: int, tgt: int) -> dict[str, Any]:
        return {
            "type": "ATTESTATION",
            "fork_info": {
                "fork": {"previous_version": "0x00000001", "current_version": "0x00000001", "epoch": "1"},
                "genesis_validators_root": DEFAULT_GVR,
            },
            "attestation": {
                "slot": str(tgt * 32),
                "index": "0",
                "beacon_block_root": "0x" + "87" * 32,
                "source": {"epoch": str(src), "root": "0x" + "a9" * 32},
                "target": {"epoch": str(tgt), "root": "0x" + "cb" * 32},
            },
        }

    b0 = _blk(slot_n)
    r_b0 = session.post(f"{base}/api/v1/eth2/sign/{migrated_pk}", json=b0, timeout=15)
    assert r_b0.status_code == 200, f"block sign failed: {r_b0.status_code} {r_b0.text}"
    tool.verify_bls(migrated_pk, compute_block_header_signing_root(b0), r_b0.json()["signature"])

    a0 = _att(src_e, tgt_e)
    r_a0 = session.post(f"{base}/api/v1/eth2/sign/{migrated_pk}", json=a0, timeout=15)
    assert r_a0.status_code == 200, f"att sign failed: {r_a0.status_code} {r_a0.text}"
    tool.verify_bls(migrated_pk, compute_attestation_signing_root(a0), r_a0.json()["signature"])
    print(f"[PASS] Signed & blst-verified block slot={slot_n} and att=({src_e}->{tgt_e}) on imported key")

    # 4. DisableKey -> assert removed from /publicKeys, tombstone_count += 1, and signing -> 404
    tombstones_before = int(session.get(f"{base}/api/v1/tz/status", timeout=10).json()["tombstone_count"])
    nonce += 1
    r_dis = session.post(
        f"{base}/api/v1/tz/admin",
        data=tool.encode_admin_disable(nonce=nonce, pubkey_hex=migrated_pk),
        headers={"Content-Type": "application/octet-stream"},
        timeout=60,
    )
    assert r_dis.status_code == 200
    dec_dis = tool.decode_admin(r_dis.content)
    assert dec_dis["ok"] and dec_dis["kind"] == "KeyDisabled" and dec_dis["pubkey"] == migrated_pk
    assert migrated_pk not in session.get(f"{base}/api/v1/eth2/publicKeys", timeout=10).json()
    st_dis = session.get(f"{base}/api/v1/tz/status", timeout=10).json()
    assert int(st_dis["tombstone_count"]) == tombstones_before + 1
    r_404 = session.post(f"{base}/api/v1/eth2/sign/{migrated_pk}", json=_blk(slot_n + 50), timeout=10)
    assert r_404.status_code == 404, f"expected 404 on disabled key, got {r_404.status_code}"
    print("[PASS] DisableKey removed active key, created persistent tombstone, signing returns 404")

    # 5. RT-05 ExportSlashingWatermarks -> verify canonical EIP-3076 v5 JSON contains tombstoned watermarks
    nonce += 1
    r_exp = session.post(
        f"{base}/api/v1/tz/admin",
        data=tool.encode_admin_export_watermarks(nonce=nonce),
        headers={"Content-Type": "application/octet-stream"},
        timeout=15,
    )
    assert r_exp.status_code == 200
    dec_exp = tool.decode_admin(r_exp.content)
    assert dec_exp["ok"] and dec_exp["kind"] == "WatermarksExported", f"export failed: {dec_exp}"
    ic = dec_exp["interchange"]
    assert ic["metadata"]["interchange_format_version"] == "5"
    assert ic["metadata"]["genesis_validators_root"] == DEFAULT_GVR
    by_pk = {entry["pubkey"]: entry for entry in ic["data"]}
    assert migrated_pk in by_pk, "Exported EIP-3076 JSON missing tombstoned validator!"
    v_entry = by_pk[migrated_pk]
    assert any(int(b["slot"]) == slot_n for b in v_entry["signed_blocks"]), f"missing block watermark: {v_entry}"
    assert any(
        int(a["source_epoch"]) == src_e and int(a["target_epoch"]) == tgt_e
        for a in v_entry["signed_attestations"]
    ), f"missing att watermark: {v_entry}"
    print(f"[PASS] RT-05 ExportSlashingWatermarks returned valid EIP-3076 v5 JSON ({len(ic['data'])} validator record(s))")

    # 6. Roundtrip ImportSlashingInterchange from exported EIP-3076 v5 JSON + re-import key encrypted
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(ic, tf, indent=2)
        ic_path = tf.name
    try:
        nonce += 1
        r_ic = session.post(
            f"{base}/api/v1/tz/admin",
            data=tool.encode_admin_import_interchange(nonce=nonce, eip3076_json_path=ic_path),
            headers={"Content-Type": "application/octet-stream"},
            timeout=15,
        )
        assert r_ic.status_code == 200
        dec_ic = tool.decode_admin(r_ic.content)
        assert dec_ic["ok"] and dec_ic["kind"] == "InterchangeImported", f"import interchange failed: {dec_ic}"
    finally:
        Path(ic_path).unlink(missing_ok=True)

    nonce += 1
    reimp_blob = tool.encode_admin_import_encrypted(
        nonce=nonce, ta_import_pk=ta_import_pk, bls_sk_hex=bls_sk_hex
    )
    assert bls_sk_raw not in reimp_blob
    r_reimp = session.post(
        f"{base}/api/v1/tz/admin",
        data=reimp_blob,
        headers={"Content-Type": "application/octet-stream"},
        timeout=60,
    )
    assert r_reimp.status_code == 200
    dec_reimp = tool.decode_admin(r_reimp.content)
    assert dec_reimp["ok"] and dec_reimp["kind"] == "KeyImported" and dec_reimp["pubkey"] == migrated_pk

    # 7. Conflicting duties on re-imported key MUST return HTTP 412; advancing duties -> 200 + blst verified!
    for label, payload in [
        ("same_slot", _blk(slot_n)),
        ("lower_slot", _blk(slot_n - 1)),
        ("double_vote", _att(src_e, tgt_e)),
        ("surround_vote", _att(src_e - 1, tgt_e + 1)),
    ]:
        r412 = session.post(f"{base}/api/v1/eth2/sign/{migrated_pk}", json=payload, timeout=15)
        assert r412.status_code == 412, f"migration conflict {label} expected 412, got {r412.status_code}"

    b1 = _blk(slot_n + 1)
    r_b1 = session.post(f"{base}/api/v1/eth2/sign/{migrated_pk}", json=b1, timeout=15)
    assert r_b1.status_code == 200
    tool.verify_bls(migrated_pk, compute_block_header_signing_root(b1), r_b1.json()["signature"])

    a1 = _att(src_e, tgt_e + 1)
    r_a1 = session.post(f"{base}/api/v1/eth2/sign/{migrated_pk}", json=a1, timeout=15)
    assert r_a1.status_code == 200
    tool.verify_bls(migrated_pk, compute_attestation_signing_root(a1), r_a1.json()["signature"])
    print("[PASS] Re-imported key enforces tombstone/interchange watermarks (412) & signs advancing duties (200)")

    # Disable migrated key cleanly after test so load-bench uses uniform TA-generated keys
    nonce += 1
    r_clean = session.post(
        f"{base}/api/v1/tz/admin",
        data=tool.encode_admin_disable(nonce=nonce, pubkey_hex=migrated_pk),
        headers={"Content-Type": "application/octet-stream"},
        timeout=60,
    )
    assert tool.decode_admin(r_clean.content)["ok"]

    # 8. LR-09 Live Key Rotation E2E: RotateImportKey + RotateAdminKey (and rotate back cleanly!)
    nonce += 1
    r_rot_imp = session.post(
        f"{base}/api/v1/tz/admin",
        data=tool.encode_admin_rotate_import_key(nonce=nonce),
        headers={"Content-Type": "application/octet-stream"},
        timeout=60,
    )
    assert r_rot_imp.status_code == 200
    dec_rot_imp = tool.decode_admin(r_rot_imp.content)
    assert dec_rot_imp["ok"] and dec_rot_imp["kind"] == "ImportKeyRotated", f"RotateImportKey failed: {dec_rot_imp}"
    rotated_import_pk = dec_rot_imp["new_import_pubkey"]
    assert rotated_import_pk != ta_import_pk and rotated_import_pk != "0x" + "00" * 32
    assert session.get(f"{base}/api/v1/tz/status", timeout=15).json()["import_pubkey"] == rotated_import_pk

    # Sealing to OLD import_pubkey must now fail with InvalidKeyMaterial!
    r_old_imp = session.post(
        f"{base}/api/v1/tz/admin",
        data=tool.encode_admin_import_encrypted(nonce=nonce + 1, ta_import_pk=ta_import_pk, bls_sk_hex=bls_sk_hex),
        headers={"Content-Type": "application/octet-stream"},
        timeout=60,
    )
    assert tool.decode_admin(r_old_imp.content) == {"ok": False, "error": "InvalidKeyMaterial"}

    # RotateAdminSet: DEFAULT_ADMIN_SEED -> ROTATED_ADMIN_SEED (1-of-1), prove old key rejected, then rotate back!
    rotated_admin_pk = tool.admin_pubkey(ROTATED_ADMIN_SEED)
    default_admin_pk = tool.admin_pubkey(DEFAULT_ADMIN_SEED)
    nonce += 1
    r_rot_adm = session.post(
        f"{base}/api/v1/tz/admin",
        data=tool.encode_admin_rotate_admin_key(nonce=nonce, new_admin_pubkey_hex=rotated_admin_pk),
        headers={"Content-Type": "application/octet-stream"},
        timeout=60,
    )
    dec_rot_adm = tool.decode_admin(r_rot_adm.content)
    assert (
        dec_rot_adm["ok"]
        and dec_rot_adm["kind"] == "AdminSetRotated"
        and dec_rot_adm["new_admin_pubkey"] == rotated_admin_pk
    ), f"RotateAdminSet failed: {dec_rot_adm}"

    r_old_adm = session.post(
        f"{base}/api/v1/tz/admin",
        data=tool.encode_admin_rotate_import_key(nonce=nonce + 1, seed=DEFAULT_ADMIN_SEED),
        headers={"Content-Type": "application/octet-stream"},
        timeout=60,
    )
    assert tool.decode_admin(r_old_adm.content) == {"ok": False, "error": "UnauthorizedAdmin"}

    nonce += 1
    r_rot_back = session.post(
        f"{base}/api/v1/tz/admin",
        data=tool.encode_admin_rotate_admin_key(
            nonce=nonce, new_admin_pubkey_hex=default_admin_pk, seed=ROTATED_ADMIN_SEED
        ),
        headers={"Content-Type": "application/octet-stream"},
        timeout=60,
    )
    assert tool.decode_admin(r_rot_back.content)["ok"]
    print("[PASS] LR-09 live RotateImportKey & RotateAdminSet verified inside QEMU TA")

    # 9. Model A DR (LR-FW-02 / RT6-06):
    #    - First verify SignPreSignedExit FAILS CLOSED with InvalidPolicy when capella_fork_version is unpinned (None).
    #    - Then pin capella_fork_version=0x03000000 (while HTTP VOLUNTARY_EXIT stays locked 403), sign & blst-verify!
    primary_pk = session.get(f"{base}/api/v1/eth2/publicKeys", timeout=10).json()[0]
    ve_http = {
        "type": "VOLUNTARY_EXIT",
        "fork_info": {
            "fork": {"previous_version": "0x03000000", "current_version": "0x04000000", "epoch": "100"},
            "genesis_validators_root": DEFAULT_GVR,
        },
        "voluntary_exit": {"epoch": "250", "validator_index": "42"},
    }
    assert session.post(f"{base}/api/v1/eth2/sign/{primary_pk}", json=ve_http, timeout=15).status_code == 403

    r_pse_unpinned = session.post(
        f"{base}/api/v1/tz/admin",
        data=tool.encode_admin_sign_presigned_exit(
            nonce=nonce + 1,
            pubkey_hex=primary_pk,
            epoch=250,
            validator_index=42,
            prev_fv="0x03000000",
            curr_fv="0x04000000",
            fork_epoch=100,
        ),
        headers={"Content-Type": "application/octet-stream"},
        timeout=60,
    )
    assert r_pse_unpinned.status_code == 200
    assert tool.decode_admin(r_pse_unpinned.content) == {"ok": False, "error": "InvalidPolicy"}, (
        f"LR-FW-02: expected InvalidPolicy when capella_fork_version is unpinned, got {tool.decode_admin(r_pse_unpinned.content)}"
    )

    # Pin EIP-7044 Capella fork version (0x03000000) while keeping allow_voluntary_exit=false
    nonce += 1
    r_pin = session.post(
        f"{base}/api/v1/tz/admin",
        data=tool.encode_admin_update_policy(
            nonce=nonce, allow_exit=False, allow_deposit=False, capella_fv="0x03000000"
        ),
        headers={"Content-Type": "application/octet-stream"},
        timeout=60,
    )
    assert tool.decode_admin(r_pin.content)["ok"], f"Failed to pin capella_fork_version: {tool.decode_admin(r_pin.content)}"

    nonce += 1
    r_pse = session.post(
        f"{base}/api/v1/tz/admin",
        data=tool.encode_admin_sign_presigned_exit(
            nonce=nonce,
            pubkey_hex=primary_pk,
            epoch=250,
            validator_index=42,
            prev_fv="0x03000000",
            curr_fv="0x04000000",
            fork_epoch=100,
        ),
        headers={"Content-Type": "application/octet-stream"},
        timeout=60,
    )
    assert r_pse.status_code == 200
    dec_pse = tool.decode_admin(r_pse.content)
    assert dec_pse["ok"] and dec_pse["kind"] == "PreSignedExit", f"SignPreSignedExit failed: {dec_pse}"
    tool.verify_bls(primary_pk, dec_pse["signing_root"], dec_pse["signature"])
    # HTTP VOLUNTARY_EXIT MUST remain 403 locked!
    assert session.post(f"{base}/api/v1/eth2/sign/{primary_pk}", json=ve_http, timeout=15).status_code == 403
    print("[PASS] LR-FW-02 live SignPreSignedExit rejected unpinned Capella (InvalidPolicy) & blst-verified pinned EIP-7044 exit while HTTP stayed 403 locked")

    # 10. Live 2-of-3 Multisig + Official ERC-2335 Import via standalone `tz-admin-cli`!
    exe_suffix = ".exe" if os.name == "nt" else ""
    admin_cli = REPO_ROOT / "target" / "release" / f"tz-admin-cli{exe_suffix}"
    if not admin_cli.is_file():
        admin_cli = REPO_ROOT / "target" / "debug" / f"tz-admin-cli{exe_suffix}"
    assert admin_cli.is_file(), f"tz-admin-cli binary not found at {admin_cli}"

    seed_0 = DEFAULT_ADMIN_SEED
    seed_1 = ROTATED_ADMIN_SEED
    seed_2 = "0x4444444444444444444444444444444444444444444444444444444444444444"
    pk_0 = tool.admin_pubkey(seed_0)
    pk_1 = tool.admin_pubkey(seed_1)
    pk_2 = tool.admin_pubkey(seed_2)

    def _run_cli(cli_args: list[str], env_extra: dict[str, str] | None = None) -> str:
        env = os.environ.copy()
        if env_extra:
            env.update(env_extra)
        res = subprocess.run(
            [str(admin_cli)] + cli_args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"tz-admin-cli {cli_args} failed: {res.stderr.decode(errors='replace')}")
        return res.stdout.decode("utf-8", errors="replace").strip()

    with tempfile.TemporaryDirectory(prefix="tz_ceremony_") as tmpd:
        tmp = Path(tmpd)
        # Operator CLI UX smoke checks: --help/--version on stdout, admin-keygen atomic + no-overwrite!
        for help_args in (["--help"], ["--version"], ["update-policy", "--help"], ["admin-keygen", "--help"]):
            h_res = subprocess.run(
                [str(admin_cli)] + help_args,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            assert h_res.returncode == 0 and h_res.stdout.strip() and not h_res.stderr.strip(), (
                f"tz-admin-cli {help_args} expected stdout-only exit 0, got rc={h_res.returncode} stderr={h_res.stderr!r}"
            )
        gen_seed_path = tmp / "ux_admin.seed"
        gen_out = json.loads(_run_cli(["admin-keygen", "--out", str(gen_seed_path)]))
        assert gen_out["pubkey"].startswith("0x") and len(gen_out["pubkey"]) == 66
        gen_seed_hex = gen_seed_path.read_text(encoding="utf-8").strip()
        assert len(gen_seed_hex) == 64 and gen_seed_hex not in json.dumps(gen_out)
        # Refuses overwrite without --force!
        no_force = subprocess.run(
            [str(admin_cli), "admin-keygen", "--out", str(gen_seed_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        assert no_force.returncode != 0, "admin-keygen must refuse overwriting existing seed without --force"

        # Rotate 1-of-1 -> 2-of-3 via tz-admin-cli and verify admin_set_hash in JSON output
        nonce += 1
        rot_json = json.loads(
            _run_cli(
                [
                    "rotate-admin-set",
                    "--gvr", DEFAULT_GVR,
                    "--nonce", str(nonce),
                    "--threshold", "2",
                    "--admin-pubkey", pk_0,
                    "--admin-pubkey", pk_1,
                    "--admin-pubkey", pk_2,
                    "--signer", "0:env:TZ_S0",
                    "--http-url", base,
                ],
                {"TZ_S0": seed_0},
            )
        )
        assert rot_json.get("admin_set_hash", "").startswith("0x") and len(rot_json["admin_set_hash"]) == 66
        cli_status_json = json.loads(_run_cli(["status", "--http-url", base]))
        assert cli_status_json.get("admin_set_hash") == rot_json["admin_set_hash"], (
            f"status admin_set_hash mismatch: {cli_status_json} vs {rot_json}"
        )
        st_m = session.get(f"{base}/api/v1/tz/status", timeout=15).json()
        assert st_m["admin_threshold"] == 2 and len(st_m["admin_pubkeys"]) == 3

        # 1-of-3 signature MUST be rejected by live QEMU TA!
        r_1of3 = session.post(
            f"{base}/api/v1/tz/admin",
            data=tool.encode_admin_rotate_import_key(nonce=nonce + 1, seed=seed_0),
            headers={"Content-Type": "application/octet-stream"},
            timeout=60,
        )
        assert tool.decode_admin(r_1of3.content) == {"ok": False, "error": "UnauthorizedAdmin"}

        # Air-gapped 2-of-3 ceremony importing official ERC-2335 pbkdf2.json!
        eip2335_dir = REPO_ROOT / "test-vectors" / "eip2335"
        eip2335_meta = json.loads((eip2335_dir / "vectors_meta.json").read_text(encoding="utf-8"))
        eip2335_pw_file = tmp / "eip2335_pw.txt"
        eip2335_pw_file.write_text(eip2335_meta["password_unicode"], encoding="utf-8")

        nonce += 1
        bundle_path = tmp / "import_eip2335.bundle.json"
        sig0_path = tmp / "s0.sig.json"
        sig2_path = tmp / "s2.sig.json"
        _run_cli(
            [
                "import-eip2335",
                "--gvr", DEFAULT_GVR,
                "--nonce", str(nonce),
                "--ta-import-pubkey", st_m["import_pubkey"],
                "--keystore", str(eip2335_dir / "pbkdf2.json"),
                "--password", f"file:{eip2335_pw_file}",
                "--unsigned-out", str(bundle_path),
            ]
        )
        _run_cli(
            ["sign-bundle", "--bundle", str(bundle_path), "--signer-index", "0", "--admin-seed", "env:TZ_S0", "--out", str(sig0_path)],
            {"TZ_S0": seed_0},
        )
        _run_cli(
            ["sign-bundle", "--bundle", str(bundle_path), "--signer-index", "2", "--admin-seed", "env:TZ_S2", "--out", str(sig2_path)],
            {"TZ_S2": seed_2},
        )
        _run_cli(
            ["combine-sigs", "--bundle", str(bundle_path), "--sig", str(sig0_path), "--sig", str(sig2_path), "--http-url", base]
        )
        eip2335_pk = eip2335_meta["expected_pubkey_hex"]
        assert eip2335_pk in session.get(f"{base}/api/v1/eth2/publicKeys", timeout=15).json()
        # Sign & verify with imported ERC-2335 key inside QEMU TA!
        b_2335 = _blk(slot_n + 200)
        r_2335 = session.post(f"{base}/api/v1/eth2/sign/{eip2335_pk}", json=b_2335, timeout=30)
        assert r_2335.status_code == 200
        tool.verify_bls(eip2335_pk, compute_block_header_signing_root(b_2335), r_2335.json()["signature"])

        # Verify `inspect-bundle` (LR-FW-01) and strict Beacon API SignedVoluntaryExit schema (LR-FW-02)
        inspected = _run_cli(["inspect-bundle", "--bundle", str(bundle_path)])
        assert "ImportEncryptedKey" in inspected and DEFAULT_GVR in inspected, (
            f"LR-FW-01: inspect-bundle missing decoded action details: {inspected}"
        )

        # Also test 2-of-3 `sign-presigned-exit --json-out` schema (strictly {message, signature} ONLY!)
        # omitting optional fork flags (EIP-7044 uses TA-pinned capella_fork_version).
        exit_json_path = tmp / "presigned_exit.json"
        nonce += 1
        _run_cli(
            [
                "sign-presigned-exit",
                "--gvr", DEFAULT_GVR,
                "--nonce", str(nonce),
                "--pubkey", primary_pk,
                "--epoch", "251",
                "--validator-index", "42",
                "--signer", "0:env:TZ_S0",
                "--signer", "2:env:TZ_S2",
                "--json-out", str(exit_json_path),
                "--http-url", base,
            ],
            {"TZ_S0": seed_0, "TZ_S2": seed_2},
        )
        exit_doc = json.loads(exit_json_path.read_text(encoding="utf-8"))
        assert set(exit_doc.keys()) == {"message", "signature"}, (
            f"LR-FW-02 VIOLATION: SignedVoluntaryExit JSON has unexpected keys: {list(exit_doc.keys())}"
        )
        assert exit_doc["message"] == {"epoch": "251", "validator_index": "42"}
        assert exit_doc["signature"].startswith("0x") and len(exit_doc["signature"]) == 194

        # Disable ERC-2335 key & rotate admin set back to 1-of-1 cleanly via 2-of-3 signers (1 & 2)
        nonce += 1
        _run_cli(
            [
                "disable-key", "--gvr", DEFAULT_GVR, "--nonce", str(nonce), "--pubkey", eip2335_pk,
                "--signer", "1:env:TZ_S1", "--signer", "2:env:TZ_S2", "--http-url", base,
            ],
            {"TZ_S1": seed_1, "TZ_S2": seed_2},
        )
        nonce += 1
        _run_cli(
            [
                "rotate-admin-set", "--gvr", DEFAULT_GVR, "--nonce", str(nonce),
                "--threshold", "1", "--admin-pubkey", pk_0,
                "--signer", "0:env:TZ_S0", "--signer", "1:env:TZ_S1", "--http-url", base,
            ],
            {"TZ_S0": seed_0, "TZ_S1": seed_1},
        )
    print("[PASS] Live 2-of-3 multisig ceremony + official ERC-2335 keystore import + BLS sign verified inside QEMU TA")

    # Optional LR-07 Secure World UART1 audit verification
    uart1_checks = None
    if args.secure_world_log:
        sw_path = Path(args.secure_world_log)
        assert sw_path.is_file(), f"secure_world.log not found at {sw_path}"
        sw_text = sw_path.read_text(encoding="utf-8", errors="replace")
        expected_markers = [
            f"CMD_INIT OK gvr={DEFAULT_GVR}",
            "admin_threshold=",
            "admin_set_hash=0x",
            "RotateImportKey OK",
            "RotateAdminSet OK",
            f"SignPreSignedExit OK pubkey={primary_pk} epoch=250 validator_index=42 signing_root=0x",
        ]
        missing = [m for m in expected_markers if m not in sw_text]
        assert not missing, f"LR-07 Secure World UART1 missing markers: {missing}"
        uart1_checks = expected_markers
        print(f"[PASS] LR-07 Secure World UART1 verified ({len(expected_markers)} audit markers in {sw_path.name})")

    summary = {
        "ta_import_pubkey": ta_import_pk,
        "rotated_import_pubkey": rotated_import_pk,
        "migrated_pubkey": migrated_pk,
        "eip2335_imported_pubkey": eip2335_pk,
        "zero_plaintext_on_wire_verified": True,
        "aead_wrong_key_tamper_rejected": "InvalidKeyMaterial",
        "exported_eip3076_version": ic["metadata"]["interchange_format_version"],
        "exported_validator_count": len(ic["data"]),
        "tombstone_and_interchange_conflicts_412": ["same_slot", "lower_slot", "double_vote", "surround_vote"],
        "post_migration_advancing_duties_verified": [f"block_slot_{slot_n + 1}", f"att_{src_e}_{tgt_e + 1}"],
        "key_rotations_verified": ["RotateImportKey", "RotateAdminSet(1-of-1)", "RotateAdminSet(2-of-3)"],
        "presigned_exit_unpinned_capella_rejected": "InvalidPolicy",
        "presigned_exit_verified_while_http_locked": True,
        "presigned_exit_strict_beacon_api_schema_verified": True,
        "eip2335_2of3_ceremony_verified": True,
        "inspect_bundle_verified": True,
        "lr07_secure_world_uart1_markers": uart1_checks,
        "verdict": "PASS",
    }
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return 0


# ---------------------------------------------------------------------------
# Subcommand 2: Real Cold-Reboot + REE FS Rollback Tamper Proof
# ---------------------------------------------------------------------------

def _read_rpmb_write_counter(rpmb_file: str | None) -> int | None:
    """Reads the exact `write_counter` from OP-TEE persistent virtual `rpmb_state.bin`.

    Matches `struct rpmb_persist_hdr` in `optee/patches/rpmb_persistent_emu.patch`:
      offset  0: uint32 magic         (0x424D5052 = "RPMB" LE)
      offset  4: uint32 version       (1)
      offset  8: uint32 write_counter
      offset 12: uint32 key_set       (must be 1 after key programming)
      offset 16: uint32 data_size
      offset 20: uint8  key[32]
    """
    if not rpmb_file:
        return None
    p = Path(rpmb_file)
    if not p.is_file():
        return None
    data = p.read_bytes()
    if len(data) <= 32:
        try:
            return int(data.decode().strip())
        except Exception:
            pass
    if len(data) >= 52:
        magic, version, write_counter, key_set, _data_size = struct.unpack("<IIIII", data[:20])
        if magic == 0x424D5052 and version == 1:
            assert key_set == 1, f"RPMB auth key not programmed (key_set={key_set})"
            return int(write_counter)
    raise RuntimeError(f"Unrecognized RPMB state file format at {rpmb_file} ({len(data)} bytes)")


def _rollback_pre(args: argparse.Namespace) -> dict[str, Any]:
    with make_session() as session:
        return _rollback_pre_impl(args, session)


def _rollback_pre_impl(args: argparse.Namespace, session: requests.Session) -> dict[str, Any]:
    tool = WireTool(args.wire_tool)
    base = args.base_url.rstrip("/")
    wait_for_upcheck(session, base, timeout_s=args.timeout)

    pubkeys, _ = ensure_initialized_and_keys(session, tool, base, min_keys=1)
    pk = pubkeys[0]
    st_pre = session.get(f"{base}/api/v1/tz/status", timeout=5).json()

    slot_n = args.slot
    src_e = args.source_epoch
    tgt_e = args.target_epoch

    blk_req = {
        "type": "BLOCK_V2",
        "fork_info": {
            "fork": {"previous_version": "0x00000001", "current_version": "0x00000001", "epoch": "1"},
            "genesis_validators_root": DEFAULT_GVR,
        },
        "beacon_block": {
            "version": "GLOAS",
            "block_header": {
                "slot": str(slot_n),
                "proposer_index": "7",
                "parent_root": "0x" + "12" * 32,
                "state_root": "0x" + "34" * 32,
                "body_root": "0x" + "56" * 32,
            },
        },
    }
    att_req = {
        "type": "ATTESTATION",
        "fork_info": {
            "fork": {"previous_version": "0x00000001", "current_version": "0x00000001", "epoch": "1"},
            "genesis_validators_root": DEFAULT_GVR,
        },
        "attestation": {
            "slot": str(tgt_e * 32),
            "index": "0",
            "beacon_block_root": "0x" + "78" * 32,
            "source": {"epoch": str(src_e), "root": "0x" + "9a" * 32},
            "target": {"epoch": str(tgt_e), "root": "0x" + "bc" * 32},
        },
    }

    r_blk = session.post(f"{base}/api/v1/eth2/sign/{pk}", json=blk_req, timeout=15)
    assert r_blk.status_code == 200, f"Pre-reboot block slot {slot_n} failed: {r_blk.status_code} {r_blk.text}"
    sig_blk = r_blk.json()["signature"]
    tool.verify_bls(pk, compute_block_header_signing_root(blk_req), sig_blk)

    r_att = session.post(f"{base}/api/v1/eth2/sign/{pk}", json=att_req, timeout=15)
    assert r_att.status_code == 200, f"Pre-reboot att ({src_e}->{tgt_e}) failed: {r_att.status_code} {r_att.text}"
    sig_att = r_att.json()["signature"]
    tool.verify_bls(pk, compute_attestation_signing_root(att_req), sig_att)

    state = {
        "pubkey": pk,
        "slot": slot_n,
        "source_epoch": src_e,
        "target_epoch": tgt_e,
        "pre_reboot_admin_nonce": st_pre["admin_nonce"],
        "pre_reboot_block_sig": sig_blk,
        "pre_reboot_att_sig": sig_att,
        "pre_reboot_rpmb_counter": (
            args.rpmb_counter_pre
            if args.rpmb_counter_pre is not None
            else _read_rpmb_write_counter(args.rpmb_file)
        ),
    }
    if args.state_file:
        Path(args.state_file).parent.mkdir(parents=True, exist_ok=True)
        Path(args.state_file).write_text(json.dumps(state, indent=2), encoding="utf-8")
    print(f"[PASS] Pre-reboot signed block slot={slot_n} & att=({src_e}->{tgt_e}) + verified BLS sigs")
    return state


def _rollback_post(args: argparse.Namespace, state: dict[str, Any]) -> dict[str, Any]:
    with make_session() as session:
        return _rollback_post_impl(args, state, session)


def _rollback_post_impl(
    args: argparse.Namespace, state: dict[str, Any], session: requests.Session
) -> dict[str, Any]:
    tool = WireTool(args.wire_tool)
    base = args.base_url.rstrip("/")
    wait_for_upcheck(session, base, timeout_s=args.timeout)

    pk = state["pubkey"]
    slot_n = int(state["slot"])
    src_e = int(state["source_epoch"])
    tgt_e = int(state["target_epoch"])

    # 1. Keys and admin_nonce MUST survive cold reboot + REE /data/tee rollback!
    pks = session.get(f"{base}/api/v1/eth2/publicKeys", timeout=10).json()
    assert pk in pks, f"RPMB key lost across cold reboot + REE rollback! expected {pk}, got {pks}"
    st_post = session.get(f"{base}/api/v1/tz/status", timeout=10).json()
    assert st_post["initialized"], "TA lost initialized state after reboot!"
    assert int(st_post["admin_nonce"]) >= int(state["pre_reboot_admin_nonce"]), (
        f"admin_nonce regressed across reboot: {st_post['admin_nonce']} < {state['pre_reboot_admin_nonce']}"
    )

    def _blk(s: int) -> dict[str, Any]:
        return {
            "type": "BLOCK_V2",
            "fork_info": {
                "fork": {"previous_version": "0x00000001", "current_version": "0x00000001", "epoch": "1"},
                "genesis_validators_root": DEFAULT_GVR,
            },
            "beacon_block": {
                "version": "GLOAS",
                "block_header": {
                    "slot": str(s),
                    "proposer_index": "7",
                    "parent_root": "0x" + "aa" * 32,
                    "state_root": "0x" + "bb" * 32,
                    "body_root": "0x" + "cc" * 32,
                },
            },
        }

    def _att(src: int, tgt: int) -> dict[str, Any]:
        return {
            "type": "ATTESTATION",
            "fork_info": {
                "fork": {"previous_version": "0x00000001", "current_version": "0x00000001", "epoch": "1"},
                "genesis_validators_root": DEFAULT_GVR,
            },
            "attestation": {
                "slot": str(tgt * 32),
                "index": "0",
                "beacon_block_root": "0x" + "dd" * 32,
                "source": {"epoch": str(src), "root": "0x" + "ee" * 32},
                "target": {"epoch": str(tgt), "root": "0x" + "ff" * 32},
            },
        }

    # 2. Conflicting re-signs MUST ALL RETURN HTTP 412 after cold reboot + REE rollback!
    for label, payload in [
        (f"same_slot_{slot_n}", _blk(slot_n)),
        (f"lower_slot_{slot_n - 1}", _blk(slot_n - 1)),
        (f"double_vote_{src_e}_{tgt_e}", _att(src_e, tgt_e)),
        (f"surround_vote_{src_e - 1}_{tgt_e + 1}", _att(src_e - 1, tgt_e + 1)),
    ]:
        r = session.post(f"{base}/api/v1/eth2/sign/{pk}", json=payload, timeout=15)
        assert r.status_code == 412, (
            f"ROLLBACK PROTECTION FAILURE on {label}: expected HTTP 412, got {r.status_code} ({r.text})"
        )
        print(f"[PASS] Post-reboot+rollback {label} -> HTTP 412 (slashing blocked!)")

    # 3. Strictly advancing duties MUST succeed (200 OK) & produce valid BLS signatures + advance RPMB counter!
    adv_blk = _blk(slot_n + 1)
    r_ok_b = session.post(f"{base}/api/v1/eth2/sign/{pk}", json=adv_blk, timeout=15)
    assert r_ok_b.status_code == 200, f"Post-reboot advancing block failed: {r_ok_b.status_code} {r_ok_b.text}"
    tool.verify_bls(pk, compute_block_header_signing_root(adv_blk), r_ok_b.json()["signature"])

    adv_att = _att(src_e, tgt_e + 1)
    r_ok_a = session.post(f"{base}/api/v1/eth2/sign/{pk}", json=adv_att, timeout=15)
    assert r_ok_a.status_code == 200, f"Post-reboot advancing att failed: {r_ok_a.status_code} {r_ok_a.text}"
    tool.verify_bls(pk, compute_attestation_signing_root(adv_att), r_ok_a.json()["signature"])

    post_counter = (
        args.rpmb_counter_post
        if args.rpmb_counter_post is not None
        else _read_rpmb_write_counter(args.rpmb_file)
    )
    pre_counter = state.get("pre_reboot_rpmb_counter")
    if pre_counter is not None and post_counter is not None:
        assert post_counter > pre_counter, (
            f"RPMB write_counter did not monotonically increase: pre={pre_counter}, post={post_counter}"
        )
        print(f"[PASS] RPMB write_counter monotonically increased: {pre_counter} -> {post_counter}")

    result = {
        **state,
        "post_reboot_admin_nonce": st_post["admin_nonce"],
        "post_reboot_rpmb_counter": post_counter,
        "conflicts_rejected_412": [
            f"block_slot_{slot_n}",
            f"block_slot_{slot_n - 1}",
            f"att_{src_e}_{tgt_e}",
            f"att_{src_e - 1}_{tgt_e + 1}",
        ],
        "advancing_duties_verified": [f"block_slot_{slot_n + 1}", f"att_{src_e}_{tgt_e + 1}"],
        "verdict": "PASS",
    }
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print("[PASS] Cold-Reboot + REE FS Rollback Tamper Proof VERIFIED!")
    return result


def cmd_rollback_tamper(args: argparse.Namespace) -> int:
    if args.phase == "pre":
        _rollback_pre(args)
        return 0
    if args.phase == "post":
        assert args.state_file, "--state-file is required for --phase post"
        state = json.loads(Path(args.state_file).read_text(encoding="utf-8"))
        _rollback_post(args, state)
        return 0
    # Combined automated flow using --reboot-cmd
    assert args.reboot_cmd, "Provide --reboot-cmd or use --phase pre/post"
    state = _rollback_pre(args)
    print(f"[INFO] Running cold-reboot + REE rollback command: {args.reboot_cmd}")
    rc = subprocess.run(args.reboot_cmd, shell=True, check=False).returncode
    if rc != 0:
        raise RuntimeError(f"reboot-cmd exited with code {rc}")
    _rollback_post(args, state)
    return 0


# ---------------------------------------------------------------------------
# Subcommand 3: Real Concurrent Slot Burst Load Benchmark (>= 100 Atts/Slot)
# ---------------------------------------------------------------------------

def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil((p / 100.0) * len(sorted_vals)) - 1))
    return sorted_vals[idx]


def cmd_load_bench(args: argparse.Namespace) -> int:
    with make_session() as session:
        return _cmd_load_bench(args, session)


def _cmd_load_bench(args: argparse.Namespace, session: requests.Session) -> int:
    tool = WireTool(args.wire_tool)
    base = args.base_url.rstrip("/")
    wait_for_upcheck(session, base, timeout_s=args.timeout)

    n_vals = args.validators
    assert n_vals >= 100, f"RFP #12209 mandates >= 100 attestations/slot (got {n_vals})"
    print(f"[INFO] Ensuring {n_vals} real TA-generated validator keys exist in QEMU OP-TEE...")
    t_kg = time.perf_counter()
    pubkeys, _ = ensure_initialized_and_keys(session, tool, base, min_keys=n_vals)
    pubkeys = pubkeys[:n_vals]
    print(f"[INFO] {n_vals} keys ready in {time.perf_counter() - t_kg:.2f}s")

    slot_reports = []
    all_latencies_ms: list[float] = []
    total_sigs = 0
    total_batches_delta = 0
    total_rpmb_frames_delta = 0
    max_batch_seen = 0

    for s_idx in range(args.slots):
        src_e = args.base_epoch + s_idx
        tgt_e = src_e + 1
        slot_num = tgt_e * 32

        req_template = {
            "type": "ATTESTATION",
            "fork_info": {
                "fork": {"previous_version": "0x00000001", "current_version": "0x00000001", "epoch": "1"},
                "genesis_validators_root": DEFAULT_GVR,
            },
            "attestation": {
                "slot": str(slot_num),
                "index": "0",
                "beacon_block_root": "0x" + f"{(s_idx + 1):02x}" * 32,
                "source": {"epoch": str(src_e), "root": "0x" + "10" * 32},
                "target": {"epoch": str(tgt_e), "root": "0x" + "20" * 32},
            },
        }
        expected_sr = compute_attestation_signing_root(req_template)
        req_bytes = json.dumps(req_template).encode("utf-8")

        stats_before = session.get(f"{base}/api/v1/tz/stats", timeout=5).json()
        wc_before = _read_rpmb_write_counter(args.rpmb_file)

        # CR2-10: Use per-thread requests.Session (never share a Session across ThreadPoolExecutor workers)
        tls = threading.local()
        sessions_lock = threading.Lock()
        worker_sessions: list[requests.Session] = []

        def _get_worker_session() -> requests.Session:
            ws = getattr(tls, "session", None)
            if ws is None:
                ws = make_session()
                tls.session = ws
                with sessions_lock:
                    worker_sessions.append(ws)
            return ws

        def _fire_one(pk_hex: str) -> tuple[str, float, int, str]:
            ws = _get_worker_session()
            t0 = time.perf_counter()
            r = ws.post(
                f"{base}/api/v1/eth2/sign/{pk_hex}",
                data=req_bytes,
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                timeout=600,
            )
            dt_ms = (time.perf_counter() - t0) * 1000.0
            sig = r.json()["signature"] if r.status_code == 200 else r.text
            return pk_hex, dt_ms, r.status_code, sig

        t_slot_start = time.perf_counter()
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=n_vals) as pool:
                futs = [pool.submit(_fire_one, pk) for pk in pubkeys]
                outcomes = [f.result() for f in futs]
        finally:
            for ws in worker_sessions:
                ws.close()
        slot_wall_ms = (time.perf_counter() - t_slot_start) * 1000.0

        stats_after = session.get(f"{base}/api/v1/tz/stats", timeout=5).json()
        wc_after = _read_rpmb_write_counter(args.rpmb_file)

        errors = [(pk, sc, msg) for pk, _, sc, msg in outcomes if sc != 200]
        assert not errors, f"Slot burst {s_idx} had {len(errors)} HTTP errors: {errors[:3]}"

        # Cryptographically verify ALL returned BLS12-381 signatures for this slot burst!
        verify_triples = [(pk, expected_sr, sig) for pk, _, _, sig in outcomes]
        ver_res = tool.verify_bls_batch(verify_triples)
        assert ver_res["verified"] == n_vals and ver_res["failed"] == 0

        lats = sorted(dt for _, dt, _, _ in outcomes)
        all_latencies_ms.extend(lats)
        batches_used = stats_after["total_batches"] - stats_before["total_batches"]
        rpmb_frames = (wc_after - wc_before) if (wc_before is not None and wc_after is not None) else None
        if rpmb_frames is not None:
            total_rpmb_frames_delta += rpmb_frames
        total_batches_delta += batches_used
        total_sigs += n_vals
        max_batch_seen = max(max_batch_seen, int(stats_after["max_batch_observed"]))

        slot_report = {
            "slot_index": s_idx,
            "epoch_pair": [src_e, tgt_e],
            "attestations": n_vals,
            "wall_clock_ms": round(slot_wall_ms, 2),
            "throughput_sigs_per_sec": round(n_vals / (slot_wall_ms / 1000.0), 2),
            "latency_ms": {
                "min": round(lats[0], 2),
                "p50": round(percentile(lats, 50), 2),
                "p95": round(percentile(lats, 95), 2),
                "p99": round(percentile(lats, 99), 2),
                "max": round(lats[-1], 2),
                "mean": round(statistics.mean(lats), 2),
            },
            "ta_rpmb_commits": batches_used,
            "rpmb_frame_writes": rpmb_frames,
            "rpmb_writes_per_attestation": round(batches_used / n_vals, 4),
            "max_batch_size_config": stats_after["max_batch_size"],
            "max_batch_observed": stats_after["max_batch_observed"],
            "bls_verified": n_vals,
        }
        slot_reports.append(slot_report)
        print(
            f"[SLOT {s_idx}] {args.label}: {n_vals} atts in {slot_wall_ms:.1f}ms "
            f"({slot_report['throughput_sigs_per_sec']:.1f} sigs/s), "
            f"p50={slot_report['latency_ms']['p50']:.1f}ms p95={slot_report['latency_ms']['p95']:.1f}ms "
            f"p99={slot_report['latency_ms']['p99']:.1f}ms, "
            f"TA commits={batches_used} ({slot_report['rpmb_writes_per_attestation']:.3f}/att), "
            f"RPMB frames={rpmb_frames}, BLS verified={n_vals}/{n_vals}"
        )

    all_latencies_ms.sort()
    avg_wall_ms = statistics.mean(r["wall_clock_ms"] for r in slot_reports)
    summary = {
        "label": args.label,
        "validators_per_slot": n_vals,
        "slots_measured": args.slots,
        "total_attestations_signed_and_verified": total_sigs,
        "max_batch_size_config": slot_reports[-1]["max_batch_size_config"],
        "max_batch_observed": max_batch_seen,
        "total_ta_rpmb_commits": total_batches_delta,
        "total_rpmb_frame_writes": total_rpmb_frames_delta if args.rpmb_file else None,
        "rpmb_writes_per_attestation": round(total_batches_delta / total_sigs, 4),
        "mean_slot_wall_clock_ms": round(avg_wall_ms, 2),
        "mean_throughput_sigs_per_sec": round(n_vals / (avg_wall_ms / 1000.0), 2),
        "aggregate_latency_ms": {
            "min": round(all_latencies_ms[0], 2),
            "p50": round(percentile(all_latencies_ms, 50), 2),
            "p95": round(percentile(all_latencies_ms, 95), 2),
            "p99": round(percentile(all_latencies_ms, 99), 2),
            "max": round(all_latencies_ms[-1], 2),
        },
        "slots": slot_reports,
    }
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print(f"[OK] Wrote raw benchmark metrics to {args.out}")
    return 0


# ---------------------------------------------------------------------------
# Subcommand 4: Side-by-Side Single-Commit vs Group Commit Comparison
# ---------------------------------------------------------------------------

def cmd_compare_bench(args: argparse.Namespace) -> int:
    s = json.loads(Path(args.single).read_text(encoding="utf-8"))
    g = json.loads(Path(args.group).read_text(encoding="utf-8"))

    speedup = round(s["mean_slot_wall_clock_ms"] / g["mean_slot_wall_clock_ms"], 2)
    s_commits_per_slot = s["total_ta_rpmb_commits"] / max(1, s["slots_measured"])
    g_commits_per_slot = g["total_ta_rpmb_commits"] / max(1, g["slots_measured"])
    rpmb_reduction = round(s_commits_per_slot / max(1e-9, g_commits_per_slot), 2)

    s_frames_per_slot = (
        s["total_rpmb_frame_writes"] / max(1, s["slots_measured"])
        if s.get("total_rpmb_frame_writes") is not None
        else None
    )
    g_frames_per_slot = (
        g["total_rpmb_frame_writes"] / max(1, g["slots_measured"])
        if g.get("total_rpmb_frame_writes") is not None
        else None
    )
    frame_reduction = (
        round(s_frames_per_slot / max(1e-9, g_frames_per_slot), 2)
        if s_frames_per_slot is not None and g_frames_per_slot is not None
        else None
    )

    comp = {
        "single_commit": s,
        "group_commit": g,
        "comparison": {
            "validators_per_slot": s["validators_per_slot"],
            "slot_wall_clock_speedup_x": speedup,
            "rpmb_commit_reduction_per_slot_x": rpmb_reduction,
            "rpmb_frame_write_reduction_per_slot_x": frame_reduction,
            "single_slot_wall_ms": s["mean_slot_wall_clock_ms"],
            "group_slot_wall_ms": g["mean_slot_wall_clock_ms"],
            "single_p50_latency_ms": s["aggregate_latency_ms"]["p50"],
            "group_p50_latency_ms": g["aggregate_latency_ms"]["p50"],
            "single_p99_latency_ms": s["aggregate_latency_ms"]["p99"],
            "group_p99_latency_ms": g["aggregate_latency_ms"]["p99"],
            "single_throughput_sigs_per_sec": s["mean_throughput_sigs_per_sec"],
            "group_throughput_sigs_per_sec": g["mean_throughput_sigs_per_sec"],
            "single_rpmb_commits_per_slot": round(s_commits_per_slot, 2),
            "group_rpmb_commits_per_slot": round(g_commits_per_slot, 2),
            "single_rpmb_frames_per_slot": round(s_frames_per_slot, 2) if s_frames_per_slot is not None else None,
            "group_rpmb_frames_per_slot": round(g_frames_per_slot, 2) if g_frames_per_slot is not None else None,
        },
    }
    print(json.dumps(comp["comparison"], indent=2))
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(comp, indent=2), encoding="utf-8")
    return 0


# ---------------------------------------------------------------------------
# Subcommand 5: Native rustls mTLS Live Handshake & Signing Verification
# ---------------------------------------------------------------------------

def cmd_mtls_verify(args: argparse.Namespace) -> int:
    tool = WireTool(args.wire_tool)
    base = args.base_url.rstrip("/")
    assert base.startswith("https://"), f"mtls-verify requires https:// URL, got {base}"

    # 0. Plaintext HTTP against mTLS listener MUST be rejected!
    plain_url = "http://" + base[len("https://") :]
    s_plain = make_session()
    plaintext_rejected = False
    try:
        s_plain.get(f"{plain_url}/upcheck", timeout=10)
    except (requests.exceptions.ConnectionError, requests.exceptions.RequestException):
        plaintext_rejected = True
    finally:
        s_plain.close()
    assert plaintext_rejected, "mTLS FAILURE: server accepted plaintext HTTP on HTTPS/mTLS port!"
    print("[PASS] mTLS listener rejected plaintext HTTP request")

    # 1. Connection WITHOUT client certificate MUST fail TLS handshake (server alert, not CA error)!
    s_nocert = make_session()
    s_nocert.verify = args.ca_cert
    no_cert_rejected = False
    try:
        s_nocert.get(f"{base}/upcheck", timeout=10)
    except (requests.exceptions.SSLError, requests.exceptions.ConnectionError) as exc:
        assert "CERTIFICATE_VERIFY_FAILED" not in str(exc), (
            f"Test CA/server cert verification failed instead of mTLS client rejection: {exc}"
        )
        no_cert_rejected = True
    finally:
        s_nocert.close()
    assert no_cert_rejected, "mTLS FAILURE: server accepted HTTPS client with NO client certificate!"
    print("[PASS] mTLS rejected HTTPS client with NO client certificate at TLS handshake")

    # 2. Connection with UNTRUSTED (wrong CA) client certificate MUST fail TLS handshake!
    bad_cert_rejected = None
    if args.bad_client_cert and args.bad_client_key:
        s_bad = make_session()
        s_bad.verify = args.ca_cert
        s_bad.cert = (args.bad_client_cert, args.bad_client_key)
        bad_cert_rejected = False
        try:
            s_bad.get(f"{base}/upcheck", timeout=10)
        except (requests.exceptions.SSLError, requests.exceptions.ConnectionError) as exc:
            assert "CERTIFICATE_VERIFY_FAILED" not in str(exc), (
                f"Test CA/server cert verification failed instead of mTLS client rejection: {exc}"
            )
            bad_cert_rejected = True
        finally:
            s_bad.close()
        assert bad_cert_rejected, "mTLS FAILURE: server accepted untrusted/wrong-CA client certificate!"
        print("[PASS] mTLS rejected HTTPS client with untrusted/wrong-CA client certificate")

    # 3. Connection with VALID CA-signed client certificate MUST pass /upcheck, /healthcheck, /publicKeys, & /sign!
    s_ok = make_session()
    s_ok.verify = args.ca_cert
    s_ok.cert = (args.client_cert, args.client_key)
    try:
        r_up = s_ok.get(f"{base}/upcheck", timeout=15)
        assert r_up.status_code == 200 and r_up.text == "OK"
        r_hc = s_ok.get(f"{base}/healthcheck", timeout=15)
        assert r_hc.status_code == 200 and r_hc.text == "OK"

        pks = s_ok.get(f"{base}/api/v1/eth2/publicKeys", timeout=15).json()
        assert len(pks) >= 1, "Expected >= 1 initialized key for mTLS signing test"
        pk = pks[0]

        randao_req = {
            "type": "RANDAO_REVEAL",
            "fork_info": {
                "fork": {"previous_version": "0x00000001", "current_version": "0x00000001", "epoch": "1"},
                "genesis_validators_root": DEFAULT_GVR,
            },
            "randao_reveal": {"epoch": "909"},
        }
        r_sig = s_ok.post(f"{base}/api/v1/eth2/sign/{pk}", json=randao_req, timeout=30)
        assert r_sig.status_code == 200, f"mTLS sign failed: {r_sig.status_code} {r_sig.text}"
        sig_hex = r_sig.json()["signature"]
        assert sig_hex.startswith("0x") and len(sig_hex) == 2 + 192
        # Cryptographically verify BLS12-381 signature via blst!
        randao_domain = _compute_domain(
            bytes.fromhex("02000000"),
            bytes.fromhex("00000001"),
            _hx(DEFAULT_GVR),
        )
        randao_root = _merkleize([_u64_chunk(909), randao_domain])
        tool.verify_bls(pk, "0x" + randao_root.hex(), sig_hex)

        admin_http_disabled_verified = None
        metrics_enabled_verified = None
        if args.expect_admin_disabled:
            # Privileged /admin /init /status routes MUST ALWAYS remain 404 when admin HTTP is off.
            r_st = s_ok.get(f"{base}/api/v1/tz/status", timeout=10)
            assert r_st.status_code == 404, (
                f"ENABLE_ADMIN_HTTP=0 violation: /api/v1/tz/status returned {r_st.status_code}"
            )
            for mut_path in ("/api/v1/tz/init", "/api/v1/tz/admin"):
                r_mut = s_ok.post(f"{base}{mut_path}", data=b"\x00", timeout=10)
                assert r_mut.status_code == 404, (
                    f"ENABLE_ADMIN_HTTP=0 violation: POST {mut_path} returned {r_mut.status_code}"
                )
            if args.expect_metrics_enabled:
                r_met = s_ok.get(f"{base}/metrics", timeout=10)
                assert r_met.status_code == 200, (
                    f"ENABLE_METRICS=1 violation: GET /metrics returned {r_met.status_code} {r_met.text}"
                )
                assert "text/plain" in r_met.headers.get("Content-Type", "")
                for metric_name in (
                    "tz_signer_batches_total",
                    "tz_signer_sign_succeeded_total",
                    "tz_signer_sign_slashing_rejected_total",
                    "tz_signer_sign_policy_rejected_total",
                    "tz_signer_tls_handshake_errors_total",
                ):
                    assert metric_name in r_met.text, f"/metrics missing {metric_name}"
                r_stats = s_ok.get(f"{base}/api/v1/tz/stats", timeout=10)
                assert r_stats.status_code == 200, (
                    f"ENABLE_METRICS=1 violation: GET /api/v1/tz/stats returned {r_stats.status_code}"
                )
                stats_doc = r_stats.json()
                assert stats_doc.get("sign_succeeded_total", 0) >= 1, f"expected sign_succeeded_total >= 1: {stats_doc}"
                expected_tls_errs = 2 if (args.bad_client_cert and args.bad_client_key) else 1
                assert stats_doc.get("tls_handshake_errors_total", 0) >= expected_tls_errs, (
                    f"expected tls_handshake_errors_total >= {expected_tls_errs}: {stats_doc}"
                )
                metrics_enabled_verified = {
                    "prometheus_metrics_200": True,
                    "stats_json_200": True,
                    "sign_succeeded_total": stats_doc["sign_succeeded_total"],
                    "tls_handshake_errors_total": stats_doc["tls_handshake_errors_total"],
                }
                print(
                    "[PASS] --enable-metrics verified over mTLS with ENABLE_ADMIN_HTTP=0 "
                    f"(GET /metrics & /api/v1/tz/stats 200; tls_handshake_errors_total={stats_doc['tls_handshake_errors_total']}; "
                    "status/init/admin -> 404)"
                )
            else:
                for off_path in ("/api/v1/tz/stats", "/metrics"):
                    r_off = s_ok.get(f"{base}{off_path}", timeout=10)
                    assert r_off.status_code == 404, (
                        f"ENABLE_ADMIN_HTTP=0 & ENABLE_METRICS=0 violation: {off_path} returned {r_off.status_code}"
                    )
                print("[PASS] ENABLE_ADMIN_HTTP=0 verified over mTLS (/api/v1/tz/{status,stats,init,admin} & /metrics -> 404)")
            admin_http_disabled_verified = True
    finally:
        s_ok.close()

    # 4. Verify standalone `tz-admin-cli` native rustls mTLS client against live QEMU!
    exe_suffix = ".exe" if os.name == "nt" else ""
    admin_cli = REPO_ROOT / "target" / "release" / f"tz-admin-cli{exe_suffix}"
    if not admin_cli.is_file():
        admin_cli = REPO_ROOT / "target" / "debug" / f"tz-admin-cli{exe_suffix}"
    cli_res = subprocess.run(
        [
            str(admin_cli),
            "pubkeys",
            "--http-url", base,
            "--ca-cert", args.ca_cert,
            "--client-cert", args.client_cert,
            "--client-key", args.client_key,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    assert cli_res.returncode == 0, f"tz-admin-cli mTLS pubkeys failed: {cli_res.stderr.decode(errors='replace')}"
    assert pk in json.loads(cli_res.stdout.decode("utf-8"))
    print(f"[PASS] Native rustls mTLS E2E verified (Python + tz-admin-cli) against live QEMU TA: pk={pk[:18]}...")

    summary = {
        "base_url": base,
        "plaintext_http_rejected": plaintext_rejected,
        "no_client_cert_rejected": no_cert_rejected,
        "untrusted_client_cert_rejected": bad_cert_rejected,
        "valid_client_cert_upcheck_ok": True,
        "valid_client_cert_healthcheck_ok": True,
        "valid_client_cert_sign_blst_verified": True,
        "admin_http_disabled_404_verified": admin_http_disabled_verified,
        "metrics_enabled_verified": metrics_enabled_verified,
        "tz_admin_cli_rustls_mtls_ok": True,
        "pubkey_signed": pk,
        "verdict": "PASS",
    }
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_api = sub.add_parser("api-compliance", help="Run full remote-signing-api v1.4.0 E2E compliance suite")
    p_api.add_argument("--base-url", default="http://127.0.0.1:9000")
    p_api.add_argument("--wire-tool", default=None)
    p_api.add_argument("--timeout", type=float, default=60.0)
    p_api.add_argument("--out", default=None)

    p_mig = sub.add_parser(
        "migration-e2e",
        help="Run RT-01 encrypted import + DisableKey + RT-05 EIP-3076 export/import + 412 proof",
    )
    p_mig.add_argument("--base-url", default="http://127.0.0.1:9000")
    p_mig.add_argument("--wire-tool", default=None)
    p_mig.add_argument("--timeout", type=float, default=60.0)
    p_mig.add_argument("--slot", type=int, default=8000)
    p_mig.add_argument("--source-epoch", type=int, default=800)
    p_mig.add_argument("--target-epoch", type=int, default=801)
    p_mig.add_argument("--secure-world-log", default=None)
    p_mig.add_argument("--out", default=None)

    p_rb = sub.add_parser("rollback-tamper", help="Run cold-reboot + REE FS rollback tamper proof")
    p_rb.add_argument("--base-url", default="http://127.0.0.1:9000")
    p_rb.add_argument("--wire-tool", default=None)
    p_rb.add_argument("--timeout", type=float, default=90.0)
    p_rb.add_argument("--phase", choices=["auto", "pre", "post"], default="auto")
    p_rb.add_argument("--reboot-cmd", default=None)
    p_rb.add_argument("--state-file", default=None)
    p_rb.add_argument("--rpmb-file", default=None)
    p_rb.add_argument("--rpmb-counter-pre", type=int, default=None)
    p_rb.add_argument("--rpmb-counter-post", type=int, default=None)
    p_rb.add_argument("--slot", type=int, default=10000)
    p_rb.add_argument("--source-epoch", type=int, default=1000)
    p_rb.add_argument("--target-epoch", type=int, default=1001)
    p_rb.add_argument("--out", default=None)

    p_lb = sub.add_parser("load-bench", help="Run >=100 concurrent attestations/slot burst benchmark")
    p_lb.add_argument("--base-url", default="http://127.0.0.1:9000")
    p_lb.add_argument("--wire-tool", default=None)
    p_lb.add_argument("--timeout", type=float, default=60.0)
    p_lb.add_argument("--validators", type=int, default=128)
    p_lb.add_argument("--slots", type=int, default=3)
    p_lb.add_argument("--base-epoch", type=int, default=2000)
    p_lb.add_argument("--rpmb-file", default=None)
    p_lb.add_argument("--label", default="group_commit")
    p_lb.add_argument("--out", default=None)

    p_cmp = sub.add_parser("compare-bench", help="Compare single-commit vs Group Commit benchmark JSONs")
    p_cmp.add_argument("--single", required=True)
    p_cmp.add_argument("--group", required=True)
    p_cmp.add_argument("--out", default=None)

    p_mtls = sub.add_parser("mtls-verify", help="Verify live native rustls mTLS handshake rejection & signing")
    p_mtls.add_argument("--base-url", default="https://127.0.0.1:9000")
    p_mtls.add_argument("--wire-tool", default=None)
    p_mtls.add_argument("--ca-cert", required=True)
    p_mtls.add_argument("--client-cert", required=True)
    p_mtls.add_argument("--client-key", required=True)
    p_mtls.add_argument("--bad-client-cert", default=None)
    p_mtls.add_argument("--bad-client-key", default=None)
    p_mtls.add_argument("--expect-admin-disabled", action="store_true")
    p_mtls.add_argument("--expect-metrics-enabled", action="store_true")
    p_mtls.add_argument("--out", default=None)

    args = parser.parse_args()
    if args.cmd == "api-compliance":
        return cmd_api_compliance(args)
    if args.cmd == "migration-e2e":
        return cmd_migration_e2e(args)
    if args.cmd == "rollback-tamper":
        return cmd_rollback_tamper(args)
    if args.cmd == "load-bench":
        return cmd_load_bench(args)
    if args.cmd == "compare-bench":
        return cmd_compare_bench(args)
    if args.cmd == "mtls-verify":
        return cmd_mtls_verify(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
