#!/usr/bin/env python3
"""Verify backwards compatibility of EIP-8559 Hardware Handover Extension vectors
against upstream leafcheck 0.6.0 (AlekseyKoks-in/qsi-audits@d64c2528bc6c5a46ead5e5a04e898127b2fb4e74).

Behavior:
  - Locates leafcheck.py via LEAFCHECK_PATH or caches it outside the repository at
    ${LEAFCHECK_CACHE_DIR:-${HOME}/.cache/leafcheck}/d64c2528bc6c5a46ead5e5a04e898127b2fb4e74/leafcheck.py.
  - Verifies version == 0.6.0 and prints SHA-256.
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

LEAFCHECK_COMMIT = "d64c2528bc6c5a46ead5e5a04e898127b2fb4e74"
LEAFCHECK_URL = (
    f"https://raw.githubusercontent.com/AlekseyKoks-in/qsi-audits/"
    f"{LEAFCHECK_COMMIT}/tools/leafcheck/leafcheck.py"
)
EXPECTED_VERSION = "0.6.0"
EXPECTED_SHA256 = "f26c7e63d77a3cc040c36c5eb7c4de06c74d5c6395f9027757102ebd31da3a61"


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
    repo_root = pathlib.Path(__file__).resolve().parents[1]
    vectors_dir = repo_root / "test-vectors" / "eip8559"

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
    hoodi_names = [
        "earlier_unfrozen_v6.json",
        "frozen_handover_v6.json",
        "builder_stopped_v6.json",
        "frozen_multislot_v6.json",
    ]
    hoodi_files = [vectors_dir / n for n in hoodi_names if (vectors_dir / n).is_file()]
    if len(pos_files) < 5 or len(hoodi_files) != 4:
        print(
            f"[leafcheck] FAIL: expected >= 5 pos_*.json and 4 Hoodi vectors, found {len(pos_files)} / {len(hoodi_files)}",
            file=sys.stderr,
        )
        return 1

    all_single = pos_files + hoodi_files
    failures = 0
    print(f"=== [1/3] Single-file positive + real Hoodi vector compatibility ({len(all_single)} files) ===")
    for pf in all_single:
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

    print("=== [2/3] Same-key older vs newer #13059 history directory comparison (old_history) ===")
    newer_src = vectors_dir / "pos_02_canonical_frozen_optee_target_bound.json"
    older_src = vectors_dir / "pos_01_legacy_unfrozen_compat.json"
    with tempfile.TemporaryDirectory(prefix="eip8559-leafcheck-") as td:
        tdir = pathlib.Path(td)
        shutil.copy2(older_src, tdir / "older_history.json")
        shutil.copy2(newer_src, tdir / "newer_frozen_handover.json")
        rc, report = run_leafcheck(leafcheck_path, tdir)
        findings = report.get("findings", [])
        kinds = [f.get("kind") for f in findings]
        ok = (rc == 1) and ("old_history" in kinds)
        status = "PASS" if ok else "FAIL"
        print(
            f"  [{status}] old_history_dir(#13059): exit={rc}, kinds={kinds}, "
            f"findings={json.dumps(findings, ensure_ascii=False)}"
        )
        if not ok:
            failures += 1

    print("=== [3/3] Real Hoodi earlier vs frozen handover directory comparison (old_history) ===")
    with tempfile.TemporaryDirectory(prefix="eip8559-hoodi-leafcheck-") as td:
        tdir = pathlib.Path(td)
        shutil.copy2(vectors_dir / "earlier_unfrozen_v6.json", tdir / "earlier_unfrozen_v6.json")
        shutil.copy2(vectors_dir / "frozen_handover_v6.json", tdir / "frozen_handover_v6.json")
        rc, report = run_leafcheck(leafcheck_path, tdir)
        findings = report.get("findings", [])
        kinds = [f.get("kind") for f in findings]
        ok = (rc == 1) and ("old_history" in kinds)
        status = "PASS" if ok else "FAIL"
        print(
            f"  [{status}] old_history_dir(hoodi): exit={rc}, kinds={kinds}, "
            f"findings={json.dumps(findings, ensure_ascii=False)}"
        )
        if not ok:
            failures += 1

    total = len(all_single) + 2
    if failures == 0:
        print(f"[leafcheck] ALL {total} LEAFCHECK COMPATIBILITY CHECKS PASSED.")
        return 0
    print(f"[leafcheck] {failures} CHECK(S) FAILED.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
