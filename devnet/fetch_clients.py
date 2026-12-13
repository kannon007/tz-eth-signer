#!/usr/bin/env python3
"""SHA-256 pinned downloader for official upstream Ethereum EL & 3-CL devnet binaries.

Downloads Linux x86_64 release artifacts into `${ARM_TZ_CACHE_DIR}/devnet-bins`
(never committing binaries into the Git repository):
  - ethereum/go-ethereum   v1.17.11  (geth)
  - sigp/lighthouse        v8.3.3    (lighthouse bn + lighthouse vc)
  - OffchainLabs/prysm     v7.4.0    (prysmctl, prysm-validator, prysm-beacon-chain)
  - status-im/nimbus-eth2  v26.12.0  (nimbus_validator_client)
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import io
import os
import stat
import sys
import tarfile
import threading
import time
from pathlib import Path

import requests

PINNED_CLIENTS = [
    {
        "name": "geth",
        "version": "v1.17.11",
        "url": "https://gethstore.blob.core.windows.net/builds/geth-linux-amd64-1.17.11-8f1cb155.tar.gz",
        "sha256": "47e139a3c1f5920fe334edc1b0001d373918ab65dbb8a019adc349c6072025ab",
        "kind": "tar",
        "binaries": ["geth"],
    },
    {
        "name": "lighthouse",
        "version": "v8.3.3",
        "url": "https://github.com/sigp/lighthouse/releases/download/v8.3.3/lighthouse-v8.3.3-x86_64-unknown-linux-gnu.tar.gz",
        "sha256": "951eec412c675e71193541270d15e470f4bd55e6b5d0e8f9f23a4d264b906d6b",
        "kind": "tar",
        "binaries": ["lighthouse"],
    },
    {
        "name": "prysm-validator",
        "version": "v7.4.0",
        "url": "https://github.com/OffchainLabs/prysm/releases/download/v7.4.0/validator-v7.4.0-linux-amd64",
        "sha256": "ef0f55b36aa204b7f252de878ca28b06c1c5e70bdaffb0d8f97d4939a870fadd",
        "kind": "bin",
        "binaries": ["prysm-validator"],
    },
    {
        "name": "prysmctl",
        "version": "v7.4.0",
        "url": "https://github.com/OffchainLabs/prysm/releases/download/v7.4.0/prysmctl-v7.4.0-linux-amd64",
        "sha256": "8c31caf1759d4a5535e2d92496490edf5cf68870d9f37129879f60bc2758d1ef",
        "kind": "bin",
        "binaries": ["prysmctl"],
    },
    {
        "name": "prysm-beacon-chain",
        "version": "v7.4.0",
        "url": "https://github.com/OffchainLabs/prysm/releases/download/v7.4.0/beacon-chain-v7.4.0-linux-amd64",
        "sha256": "aa2831ca12b1793398fc063f0274b56fbf698b7179996650a0e846969ffaef78",
        "kind": "bin",
        "binaries": ["prysm-beacon-chain"],
    },
    {
        "name": "nimbus",
        "version": "v26.12.0",
        "url": "https://github.com/status-im/nimbus-eth2/releases/download/v26.12.0/nimbus-eth2_Linux_amd64_26.12.0_51b25eb3.tar.gz",
        "sha256": "c1d20ae70fda5d0dc292efd7479ef5d080737fc8c096a25b8abf41c77373c37f",
        "kind": "tar",
        "binaries": ["nimbus_validator_client"],
    },
]


def default_dest_dir() -> Path:
    cache_root = os.environ.get("ARM_TZ_CACHE_DIR")
    if not cache_root:
        xdg = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
        cache_root = str(Path(xdg) / "arm-tz-optee")
    return Path(cache_root) / "devnet-bins"


def download_range_chunks(url: str, expected_sha256: str) -> bytes:
    headers = {"User-Agent": "arm-tz-eth-signer-devnet/1.0"}
    with requests.Session() as head_sess:
        head_sess.headers.update(headers)
        head = head_sess.head(url, allow_redirects=True, timeout=30)
        head.raise_for_status()
        final_url = head.url
        total = int(head.headers.get("Content-Length", "0"))
        if total <= 0:
            r = head_sess.get(final_url, timeout=180)
            r.raise_for_status()
            data = r.content
        else:
            chunk_sz = 4 * 1024 * 1024
            ranges = [(i, min(i + chunk_sz - 1, total - 1)) for i in range(0, total, chunk_sz)]
            parts: list[bytes] = [b""] * len(ranges)
            tls = threading.local()
            sessions_lock = threading.Lock()
            worker_sessions: list[requests.Session] = []

            def get_worker_session() -> requests.Session:
                sess = getattr(tls, "session", None)
                if sess is None:
                    sess = requests.Session()
                    sess.headers.update(headers)
                    tls.session = sess
                    with sessions_lock:
                        worker_sessions.append(sess)
                return sess

            def fetch_part(idx_rng: tuple[int, tuple[int, int]]) -> tuple[int, bytes]:
                idx, (lo, hi) = idx_rng
                sess = get_worker_session()
                for attempt in range(5):
                    try:
                        r = sess.get(final_url, headers={"Range": f"bytes={lo}-{hi}"}, timeout=45)
                        if r.status_code in (200, 206) and len(r.content) == (hi - lo + 1):
                            return idx, r.content
                    except Exception:
                        if attempt == 4:
                            raise
                        time.sleep(1.0)
                raise RuntimeError(f"failed chunk {idx} for {url}")

            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                    for idx, buf in pool.map(fetch_part, enumerate(ranges)):
                        parts[idx] = buf
            finally:
                for sess in worker_sessions:
                    sess.close()
            data = b"".join(parts)

    actual = hashlib.sha256(data).hexdigest()
    if actual != expected_sha256:
        raise RuntimeError(
            f"SHA-256 mismatch for {url}: expected {expected_sha256}, got {actual}"
        )
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dest", default=str(default_dest_dir()))
    parser.add_argument("--verify", action="store_true", help="Only verify binaries exist")
    args = parser.parse_args()

    dest = Path(args.dest)
    dest.mkdir(parents=True, exist_ok=True)

    for item in PINNED_CLIENTS:
        missing = [b for b in item["binaries"] if not (dest / b).is_file()]
        if args.verify:
            if missing:
                print(f"[MISSING] {item['name']} ({item['version']}): {missing}", file=sys.stderr)
                return 1
            continue
        if not missing:
            print(f"[cached] {item['name']} ({item['version']}): {item['binaries']}")
            continue
        print(f"[fetch]  {item['name']} ({item['version']}): {item['url']}", flush=True)
        data = download_range_chunks(item["url"], item["sha256"])
        if item["kind"] == "bin":
            out = dest / item["binaries"][0]
            out.write_bytes(data)
            out.chmod(out.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        else:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
                for m in tf.getmembers():
                    base = os.path.basename(m.name)
                    if m.isfile() and base in item["binaries"]:
                        out = dest / base
                        out.write_bytes(tf.extractfile(m).read())
                        out.chmod(out.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    print(f"[OK] All pinned 3-CL devnet binaries ready in {dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
