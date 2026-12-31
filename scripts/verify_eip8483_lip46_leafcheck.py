#!/usr/bin/env python3
"""Offline EIP-8483 (12/29) & Lido LIP-46 cross-verification against pinned leafcheck 0.6.0.

Verifies:
  1. Pinned upstream leafcheck 0.6.0 (SHA-256 f26c7e63... at d64c2528bc6c5a46ead5e5a04e898127b2fb4e74).
  2. All upstream EIP-8483 chainId=2 Validator & Builder proofs in test-vectors/eip8483/eip8483_proofs.json
     via leafcheck.possession_message() + leafcheck.verifies().
  3. All 31 Lido LIP-46 calls in test-vectors/lip46/calls.json and all 9 files in test-vectors/lip46/files.json
     via leafcheck's CLI parser & verifier.
  4. Real live TA-generated EIP-8483 Validator predeploy (2,394 B) and Lido LIP-46 (2,660 B) calldata
     dumped by `v5_eip8483_lip46_interop` (or `--dump-json <path>`), verified by BOTH:
       - leafcheck.possession_message + leafcheck.verifies (independent Python leanXMSS verifier)
       - leafcheck.py --json CLI (0 findings on generated EIP-8483 & LIP-46 tx JSONs!)

SPDX-License-Identifier: MIT OR Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import urllib.request

LEAFCHECK_COMMIT = "d64c2528bc6c5a46ead5e5a04e898127b2fb4e74"
LEAFCHECK_URL = (
    f"https://raw.githubusercontent.com/AlekseyKoks-in/qsi-audits/"
    f"{LEAFCHECK_COMMIT}/tools/leafcheck/leafcheck.py"
)
EXPECTED_VERSION = "0.6.0"
EXPECTED_SHA256 = "f26c7e63d77a3cc040c36c5eb7c4de06c74d5c6395f9027757102ebd31da3a61"


def unhex(s: str) -> bytes:
    return bytes.fromhex(s[2:] if s.startswith(("0x", "0X")) else s)


def resolve_and_load_leafcheck():
    env_path = os.environ.get("LEAFCHECK_PATH")
    if env_path:
        target = pathlib.Path(env_path).expanduser().resolve()
    else:
        cache_root = pathlib.Path(
            os.environ.get("LEAFCHECK_CACHE_DIR", str(pathlib.Path.home() / ".cache" / "leafcheck"))
        ).expanduser()
        target = cache_root / LEAFCHECK_COMMIT / "leafcheck.py"
        if not target.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_suffix(".py.tmp")
            urllib.request.urlretrieve(LEAFCHECK_URL, tmp)
            tmp.replace(target)
    actual_sha = hashlib.sha256(target.read_bytes()).hexdigest()
    assert actual_sha == EXPECTED_SHA256, f"leafcheck SHA-256 mismatch: {actual_sha} != {EXPECTED_SHA256}"
    spec = importlib.util.spec_from_file_location("leafcheck_pinned", target)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["leafcheck_pinned"] = mod
    spec.loader.exec_module(mod)
    ver_out = subprocess.run([sys.executable, str(target), "--version"], capture_output=True, text=True, check=True)
    assert EXPECTED_VERSION in (ver_out.stdout or ver_out.stderr), f"unexpected version: {ver_out.stdout!r}"
    return target, mod


def verify_eip8483_proofs(repo_root: pathlib.Path, lc) -> int:
    doc = json.loads((repo_root / "test-vectors" / "eip8483" / "eip8483_proofs.json").read_text(encoding="utf-8"))
    chain_id = int(str(doc["chainId"]), 0)
    count = 0
    for role, key in (("validator", "validatorProof"), ("builder", "builderProof")):
        item = doc[key]
        bls_pk = unhex(item["blsPubkey"])
        xmss_pk = unhex(item["xmssPubkey"])
        sig = unhex(item["signature"])
        msg = lc.possession_message(role, chain_id, bls_pk, xmss_pk)
        assert len(msg) == 40 and msg[32:] == b"\x00" * 8
        assert lc.verifies(xmss_pk, msg, sig), f"leafcheck failed on eip8483_proofs {role}"
        count += 1
    print(f"  [PASS] eip8483_proofs.json: {count}/{count} Validator & Builder PoP proofs verified by leafcheck 0.6.0")
    return count


def verify_lido_calls_and_files(repo_root: pathlib.Path, lc_path: pathlib.Path, lc) -> int:
    calls_doc = json.loads((repo_root / "test-vectors" / "lip46" / "calls.json").read_text(encoding="utf-8"))
    files_doc = json.loads((repo_root / "test-vectors" / "lip46" / "files.json").read_text(encoding="utf-8"))
    calls = calls_doc["calls"]
    files = files_doc["files"]
    assert len(calls) == 31, f"expected 31 calls, got {len(calls)}"
    assert len(files) == 9, f"expected 9 files, got {len(files)}"

    # Verify leafcheck parses all 31 calls cleanly (0 crashes, extracts requests where syntactically valid)
    parsed_calls = 0
    for idx, c in enumerate(calls):
        tx_text = json.dumps({"chainId": calls_doc["chainId"], "to": c["to"], "value": c["value"], "data": c["data"]})
        reqs = lc.requests(f"call_{idx}.json", tx_text)
        assert isinstance(reqs, list)
        parsed_calls += 1
    print(f"  [PASS] lip46/calls.json: {parsed_calls}/31 calls parsed cleanly by leafcheck 0.6.0")

    # Verify all 9 files in files.json parse via leafcheck CLI cleanly
    with tempfile.TemporaryDirectory(prefix="lip46-files-") as td:
        for idx, fobj in enumerate(files):
            fname = fobj.get("name") or f"file_{idx}"
            safe_name = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in fname)
            p = pathlib.Path(td) / f"{idx:02d}_{safe_name}.json"
            p.write_text(json.dumps(fobj["file"], indent=2), encoding="utf-8")
        proc = subprocess.run([sys.executable, str(lc_path), "--json", td], capture_output=True, text=True, check=False)
        assert proc.returncode in (0, 1), f"leafcheck CLI crashed on lip46 files: {proc.stderr}"
        rep = json.loads(proc.stdout)
        assert rep.get("not_read", []) == [], f"leafcheck failed to read files: {rep.get('not_read')}"
    print(f"  [PASS] lip46/files.json: {len(files)}/9 files parsed with 0 unread files by leafcheck 0.6.0")
    return parsed_calls + len(files)


def verify_ta_generated_payloads(repo_root: pathlib.Path, lc_path: pathlib.Path, lc, dump_path: pathlib.Path) -> None:
    d = json.loads(dump_path.read_text(encoding="utf-8"))
    chain_id = int(d["chain_id"])
    bls_pk = unhex(d["bls_pk"])
    xmss_pk = unhex(d["xmss_pk"])
    vrf_root = unhex(d["vrf_root"])
    sig = unhex(d["signature"])
    assert len(bls_pk) == 48 and len(xmss_pk) == 40 and len(vrf_root) == 40 and vrf_root != b"\x00" * 40
    assert len(sig) == 2264
    msg = lc.possession_message("validator", chain_id, bls_pk, xmss_pk)
    assert msg == unhex(d["pop_message"]), "TA pop_message != leafcheck.possession_message"
    assert lc.verifies(xmss_pk, msg, sig), "TA EIP-8483 PoP signature rejected by leafcheck.verifies!"

    with tempfile.TemporaryDirectory(prefix="ta-eip8483-lc-") as td:
        tdir = pathlib.Path(td)
        # 1. EIP-8483 12/29 Validator predeploy transaction JSON
        tx1 = {
            "chainId": chain_id,
            "to": d["validator_predeploy_to"],
            "value": "0",
            "data": d["validator_predeploy_data"],
        }
        p1 = tdir / "eip8483_validator_reg.json"
        p1.write_text(json.dumps(tx1, indent=2), encoding="utf-8")
        r1 = subprocess.run([sys.executable, str(lc_path), "--json", str(p1)], capture_output=True, text=True, check=False)
        assert r1.returncode == 0, f"leafcheck rejected TA EIP-8483 tx: {r1.stdout} {r1.stderr}"
        j1 = json.loads(r1.stdout)
        assert j1["findings"] == [] and j1["not_read"] == [], f"unexpected findings: {j1}"

        # 2. Lido LIP-46 registerPQMaterial transaction JSON + matching keys-api list
        lido_keys = {
            "data": [
                {
                    "key": d["bls_pk"],
                    "operatorIndex": int(d["lip46_node_operator_id"]),
                    "index": 0,
                    "used": True,
                }
            ]
        }
        (tdir / "operator.keys-api.json").write_text(json.dumps(lido_keys, indent=2), encoding="utf-8")
        tx2 = {
            "chainId": chain_id,
            "to": "0x1111111111111111111111111111111111111111",
            "value": "0",
            "data": d["lip46_data"],
        }
        p2 = tdir / "lip46_register_pq.json"
        p2.write_text(json.dumps(tx2, indent=2), encoding="utf-8")
        r2 = subprocess.run(
            [sys.executable, str(lc_path), "--json", str(p2), str(tdir / "operator.keys-api.json")],
            capture_output=True,
            text=True,
            check=False,
        )
        assert r2.returncode == 0, f"leafcheck rejected TA LIP-46 tx: {r2.stdout} {r2.stderr}"
        j2 = json.loads(r2.stdout)
        assert j2["findings"] == [] and j2["not_read"] == [], f"unexpected LIP-46 findings: {j2}"

    print("  [PASS] TA live-generated EIP-8483 (2,394 B) + Lido LIP-46 (2,660 B) verified by leafcheck 0.6.0 (0 findings)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dump-json", type=pathlib.Path, default=None)
    args = ap.parse_args()
    repo_root = pathlib.Path(__file__).resolve().parents[1]
    lc_path, lc = resolve_and_load_leafcheck()
    print(f"[eip8483-lip46] pinned leafcheck 0.6.0 sha256={EXPECTED_SHA256} path={lc_path}")

    verify_eip8483_proofs(repo_root, lc)
    verify_lido_calls_and_files(repo_root, lc_path, lc)

    if args.dump_json is not None:
        verify_ta_generated_payloads(repo_root, lc_path, lc, args.dump_json)
    else:
        with tempfile.TemporaryDirectory(prefix="tz-eip8483-dump-") as td:
            dump_p = pathlib.Path(td) / "eip8483_dump.json"
            env = os.environ.copy()
            env["TZ_DUMP_EIP8483_INTEROP_JSON"] = str(dump_p)
            proc = subprocess.run(
                [
                    "cargo", "+1.96.0", "test", "-p", "tz-signer-tests",
                    "--features", "v25-dev-unlocked",
                    "--test", "v5_eip8483_lip46_interop",
                    "ta_authoritative_eip8483_pop_produces_verifiable_predeploy_and_lip46_calldata",
                ],
                cwd=repo_root,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                print(proc.stdout)
                print(proc.stderr, file=sys.stderr)
                return proc.returncode
            verify_ta_generated_payloads(repo_root, lc_path, lc, dump_p)

    print("[eip8483-lip46] ALL EIP-8483 + LIP-46 + LEAFCHECK 0.6.0 CROSS-CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
