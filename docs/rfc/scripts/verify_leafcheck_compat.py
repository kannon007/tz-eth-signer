#!/usr/bin/env python3
"""Verify backwards compatibility of EIP-8559 Hardware Handover Extension vectors
against upstream leafcheck 0.4.1 (AlekseyKoks-in/qsi-audits@30abda7d6e39030f50b25e27617afcc6b50969a9).

Behavior:
  - Locates leafcheck.py via LEAFCHECK_PATH or caches it outside the repository at
    ${LEAFCHECK_CACHE_DIR:-${HOME}/.cache/leafcheck}/30abda7d6e39030f50b25e27617afcc6b50969a9/leafcheck.py.
  - Verifies version == 0.4.1 and prints SHA-256.
  - Runs `leafcheck.py --json <vector>` on every positive vector (`pos_*.json`) and asserts:
      * exit code == 0
      * findings == []
      * not_read == []
      * no note mentioning "own field names"
  - Constructs a temporary directory holding an older and a newer positive history for the
    SAME leanXMSS pubkey, runs `leafcheck.py --json <tmpdir>`, and asserts:
      * exit code == 1
      * findings contains kind == "old_history"

SPDX-License-Identifier: MIT OR Apache-2.0
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import urllib.request

LEAFCHECK_COMMIT = "30abda7d6e39030f50b25e27617afcc6b50969a9"
LEAFCHECK_URL = (
    f"https://raw.githubusercontent.com/AlekseyKoks-in/qsi-audits/"
    f"{LEAFCHECK_COMMIT}/tools/leafcheck/leafcheck.py"
)
EXPECTED_VERSION = "0.4.1"
EXPECTED_SHA256 = "0901128444de34f58b44b5efdac96706e09b7a9d36df14bbbabc5894d7055bbf"


def resolve_leafcheck() -> pathlib.Path:
    env_path = os.environ.get("LEAFCHECK_PATH")
    if env_path:
        p = pathlib.Path(env_path).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"LEAFCHECK_PATH does not exist: {p}")
        return p

    cache_root = pathlib.Path(
        os.environ.get("LEAFCHECK_CACHE_DIR", str(pathlib.Path.home() / ".cache" / "leafcheck"))
    ).expanduser()
    target = cache_root / LEAFCHECK_COMMIT / "leafcheck.py"
    if not target.is_file():
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(".py.tmp")
        print(f"[leafcheck] Downloading pinned leafcheck {EXPECTED_VERSION} ({LEAFCHECK_COMMIT[:12]}) to {target}...")
        urllib.request.urlretrieve(LEAFCHECK_URL, tmp)
        tmp.replace(target)
    return target


def run_leafcheck(leafcheck_path: pathlib.Path, target: pathlib.Path) -> tuple[int, dict]:
    proc = subprocess.run(
        [sys.executable, str(leafcheck_path), "--json", str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode not in (0, 1):
        raise RuntimeError(
            f"leafcheck exited with {proc.returncode} on {target}: stderr={proc.stderr!r} stdout={proc.stdout!r}"
        )
    payload = json.loads(proc.stdout)
    return proc.returncode, payload


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parents[3]
    vectors_dir = repo_root / "docs" / "rfc" / "vectors" / "eip8559"

    leafcheck_path = resolve_leafcheck()
    actual_sha = hashlib.sha256(leafcheck_path.read_bytes()).hexdigest()
    ver_proc = subprocess.run(
        [sys.executable, str(leafcheck_path), "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    actual_ver = (ver_proc.stdout or ver_proc.stderr).strip()
    print(f"[leafcheck] path={leafcheck_path}")
    print(f"[leafcheck] version={actual_ver} sha256={actual_sha}")
    if EXPECTED_VERSION not in actual_ver:
        print(f"[leafcheck] FAIL: expected version {EXPECTED_VERSION}, got {actual_ver!r}", file=sys.stderr)
        return 1
    if actual_sha != EXPECTED_SHA256:
        print(
            f"[leafcheck] FAIL: SHA-256 mismatch (expected {EXPECTED_SHA256}, actual {actual_sha})",
            file=sys.stderr,
        )
        return 1

    pos_files = sorted(vectors_dir.glob("pos_*.json"))
    if len(pos_files) < 5:
        print(f"[leafcheck] FAIL: expected >= 5 positive vectors, found {len(pos_files)}", file=sys.stderr)
        return 1

    failures = 0
    print(f"=== [1/2] Single-file positive vector compatibility ({len(pos_files)} files) ===")
    for pf in pos_files:
        rc, report = run_leafcheck(leafcheck_path, pf)
        findings = report.get("findings", [])
        not_read = report.get("not_read", [])
        notes = report.get("notes", [])
        own_notes = [n for n in notes if "own field names" in n.lower()]
        ok = (rc == 0) and (findings == []) and (not_read == []) and (own_notes == [])
        status = "PASS" if ok else "FAIL"
        print(
            f"  [{status}] {pf.name}: exit={rc}, findings={len(findings)}, "
            f"not_read={len(not_read)}, notes={notes}, keys_in_histories={report.get('counts', {}).get('leanxmss_keys_in_histories')}"
        )
        if not ok:
            failures += 1

    print("=== [2/2] Same-key older vs newer history directory comparison (old_history detection) ===")
    newer_src = vectors_dir / "pos_02_canonical_frozen_optee_target_bound.json"
    older_src = vectors_dir / "pos_01_legacy_unfrozen_compat.json"
    with tempfile.TemporaryDirectory(prefix="eip8559-leafcheck-") as td:
        tdir = pathlib.Path(td)
        # Ensure both files share the exact same pubkey (pos_01 is earlier history of pos_02 key)
        shutil.copy2(older_src, tdir / "older_history.json")
        shutil.copy2(newer_src, tdir / "newer_frozen_handover.json")
        rc, report = run_leafcheck(leafcheck_path, tdir)
        findings = report.get("findings", [])
        kinds = [f.get("kind") for f in findings]
        ok = (rc == 1) and ("old_history" in kinds)
        status = "PASS" if ok else "FAIL"
        print(
            f"  [{status}] old_history_dir: exit={rc}, kinds={kinds}, "
            f"findings={json.dumps(findings, ensure_ascii=False)}"
        )
        if not ok:
            failures += 1

    if failures == 0:
        print(f"[leafcheck] ALL {len(pos_files) + 1} LEAFCHECK COMPATIBILITY CHECKS PASSED.")
        return 0
    print(f"[leafcheck] {failures} CHECK(S) FAILED.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
