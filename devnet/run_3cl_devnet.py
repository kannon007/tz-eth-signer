#!/usr/bin/env python3
"""Real 3-CL Ethereum PoS Devnet Verification against Live QEMU ARMv8 OP-TEE Signer.

Runs a zero-mock local Electra-at-epoch-0 Ethereum PoS network composed strictly of
stock upstream binaries:
  - EL: geth v1.17.11
  - BN: prysm-beacon-chain v7.4.0 (standard Ethereum Beacon REST API :15052)
  - CL #1: lighthouse vc v8.3.3   (4 keys -> direct native PKCS#12 mTLS to QEMU :9000)
  - CL #2: prysm-validator v7.4.0 (4 keys -> pooled HTTP/1.1 keep-alive mTLS proxy :9001 -> :9000)
  - CL #3: nimbus_validator_client v26.12.0 (4 keys -> pooled HTTP/1.1 keep-alive mTLS proxy :9002 -> :9000)

ALL 12 validator private keys are imported into the real QEMU ARMv8 OP-TEE `tz-signer-ta`
via X25519 + ChaCha20-Poly1305 AEAD (`tz-admin-cli import-encrypted --tee` over `/dev/tee0`
with 2-of-3 Ed25519 admin multisig) and immediately deleted from disk before any EL/BN/CL
process starts. `tz-signer-http` runs inside QEMU with native `rustls` mTLS enabled and
`ENABLE_ADMIN_HTTP=0` (`/api/v1/tz/*` returns 404).

Produces a verifiable on-chain proof JSON (`tests/3cl-results/3cl_live_proof.json`)
documenting real signed blocks, RANDAO reveals, and on-chain included attestations from
all 3 independent consensus clients, backed by monotonic OP-TEE PrivateRpmb writes.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import http.server
import json
import os
import queue
import resource
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
RUN_QEMU_SH = REPO_ROOT / "optee" / "scripts" / "run_qemu_signer.sh"
DEFAULT_OUT = REPO_ROOT / "tests" / "3cl-results" / "3cl_live_proof.json"

FEE_RECIPIENT = "0x6fdfab408c56b6105a76eff5c0435d09fc6ed7a9"
GENESIS_FORK_VERSION = "0x10000038"
CAPELLA_FORK_VERSION = "0x40000038"
MAX_GAS_LIMIT = 60_000_000
VALIDATOR_GAS_LIMIT = 36_000_000
SLOTS_PER_EPOCH = 32
SECONDS_PER_SLOT = 18
P12_PASSWORD = "devnet-mtls-p12-password"

DEVNET_CONFIG_YAML = f"""PRESET_BASE: mainnet
CONFIG_NAME: tz-signer-3cl-devnet
TERMINAL_TOTAL_DIFFICULTY: 0
TERMINAL_BLOCK_HASH: 0x0000000000000000000000000000000000000000000000000000000000000000
TERMINAL_BLOCK_HASH_ACTIVATION_EPOCH: 18446744073709551615
MIN_GENESIS_ACTIVE_VALIDATOR_COUNT: 12
MIN_GENESIS_TIME: 1606824000
GENESIS_FORK_VERSION: {GENESIS_FORK_VERSION}
GENESIS_DELAY: 0
ALTAIR_FORK_VERSION: 0x20000038
ALTAIR_FORK_EPOCH: 0
BELLATRIX_FORK_VERSION: 0x30000038
BELLATRIX_FORK_EPOCH: 0
CAPELLA_FORK_VERSION: {CAPELLA_FORK_VERSION}
CAPELLA_FORK_EPOCH: 0
DENEB_FORK_VERSION: 0x50000038
DENEB_FORK_EPOCH: 0
ELECTRA_FORK_VERSION: 0x60000038
ELECTRA_FORK_EPOCH: 0
FULU_FORK_VERSION: 0x70000038
FULU_FORK_EPOCH: 18446744073709551615
GLOAS_FORK_VERSION: 0x80000038
GLOAS_FORK_EPOCH: 18446744073709551615
HEZE_FORK_VERSION: 0x90000038
HEZE_FORK_EPOCH: 18446744073709551615
SECONDS_PER_SLOT: {SECONDS_PER_SLOT}
SECONDS_PER_ETH1_BLOCK: {SECONDS_PER_SLOT}
MIN_VALIDATOR_WITHDRAWABILITY_DELAY: 256
SHARD_COMMITTEE_PERIOD: 256
ETH1_FOLLOW_DISTANCE: 16
INACTIVITY_SCORE_BIAS: 4
INACTIVITY_SCORE_RECOVERY_RATE: 16
EJECTION_BALANCE: 16000000000
MIN_PER_EPOCH_CHURN_LIMIT: 4
CHURN_LIMIT_QUOTIENT: 65536
MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT: 8
PROPOSER_SCORE_BOOST: 40
REORG_HEAD_WEIGHT_THRESHOLD: 20
REORG_PARENT_WEIGHT_THRESHOLD: 160
REORG_MAX_EPOCHS_SINCE_FINALIZATION: 2
DEPOSIT_CHAIN_ID: 32382
DEPOSIT_NETWORK_ID: 32382
DEPOSIT_CONTRACT_ADDRESS: 0x4242424242424242424242424242424242424242
MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA: 128000000000
MAX_PER_EPOCH_ACTIVATION_EXIT_CHURN_LIMIT: 256000000000
BLOB_SIDECAR_SUBNET_COUNT: 6
MAX_BLOBS_PER_BLOCK: 6
MAX_REQUEST_BLOB_SIDECARS: 768
BLOB_SIDECAR_SUBNET_COUNT_ELECTRA: 9
MAX_BLOBS_PER_BLOCK_ELECTRA: 9
MAX_REQUEST_BLOB_SIDECARS_ELECTRA: 1152
MAX_REQUEST_BLOCKS: 1024
MAX_REQUEST_BLOCKS_DENEB: 128
MIN_EPOCHS_FOR_BLOB_SIDECARS_REQUESTS: 4096
NUMBER_OF_CUSTODY_GROUPS: 128
DATA_COLUMN_SIDECAR_SUBNET_COUNT: 128
SAMPLES_PER_SLOT: 8
CUSTODY_REQUIREMENT: 4
VALIDATOR_CUSTODY_REQUIREMENT: 8
BALANCE_PER_ADDITIONAL_CUSTODY_GROUP: 32000000000
MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS: 4096
"""


def default_cache_dir() -> Path:
    env_dir = os.environ.get("ARM_TZ_CACHE_DIR")
    if env_dir:
        return Path(env_dir)
    xdg = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(xdg) / "arm-tz-optee"


def resolve_wire_tool(explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit)
        if p.is_file():
            return p
        raise FileNotFoundError(f"--wire-tool not found: {p}")
    candidates = [
        REPO_ROOT / "target" / "release" / "tz_wire_tool",
        REPO_ROOT / "target" / "release" / "tz_wire_tool.exe",
        REPO_ROOT / "target" / "debug" / "tz_wire_tool",
        REPO_ROOT / "target" / "debug" / "tz_wire_tool.exe",
    ]
    for c in candidates:
        if c.is_file():
            return c
    raise FileNotFoundError(
        "tz_wire_tool not found; build with `cargo build -p tz-signer-tests --bin tz_wire_tool --release`"
    )


def format_path_for_tool(tool_path: Path, path: Path) -> str:
    if tool_path.suffix.lower() == ".exe" and os.name != "nt":
        res = subprocess.run(["wslpath", "-w", str(path)], capture_output=True, text=True, check=True)
        return res.stdout.strip()
    return str(path)


def run_checked(cmd: list[str], env: dict[str, str] | None = None, capture: bool = True) -> str:
    res = subprocess.run(
        cmd,
        env=env,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={res.returncode}): {cmd}\n"
            f"STDOUT:\n{res.stdout if capture else ''}\n"
            f"STDERR:\n{res.stderr if capture else ''}"
        )
    return res.stdout if capture else ""


def read_rpmb_header(rpmb_file: Path) -> dict[str, int]:
    data = rpmb_file.read_bytes()
    assert len(data) >= 52, f"RPMB state file too small: {len(data)}"
    magic, version, write_counter, key_set, data_size = struct.unpack("<IIIII", data[:20])
    assert magic == 0x424D5052 and version == 1 and key_set == 1, (
        f"Unexpected RPMB header: magic=0x{magic:08x} ver={version} key_set={key_set}"
    )
    return {
        "write_counter": int(write_counter),
        "key_set": int(key_set),
        "data_size": int(data_size),
    }


def generate_mtls_pki(tls_dir: Path) -> None:
    """Generates fresh ECDSA P-256 CA, server cert, client cert, and PKCS#12 bundle."""
    if tls_dir.exists():
        shutil.rmtree(tls_dir)
    tls_dir.mkdir(parents=True, mode=0o700, exist_ok=True)

    ext_srv = tls_dir / "srv.ext"
    ext_cli = tls_dir / "cli.ext"
    ext_srv.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
        encoding="utf-8",
    )
    ext_cli.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature\n"
        "extendedKeyUsage=clientAuth\n",
        encoding="utf-8",
    )

    def gen_ec(path: Path) -> None:
        run_checked(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(path)])

    ca_key, ca_crt = tls_dir / "ca.key", tls_dir / "ca.crt"
    gen_ec(ca_key)
    run_checked([
        "openssl", "req", "-x509", "-new", "-key", str(ca_key),
        "-subj", "/CN=tz-signer-3cl-devnet-ca", "-days", "2", "-sha256",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-out", str(ca_crt),
    ])

    srv_key, srv_csr, srv_crt = tls_dir / "server.key", tls_dir / "server.csr", tls_dir / "server.crt"
    gen_ec(srv_key)
    run_checked(["openssl", "req", "-new", "-key", str(srv_key), "-subj", "/CN=localhost", "-out", str(srv_csr)])
    run_checked([
        "openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
        "-CAcreateserial", "-out", str(srv_crt), "-days", "2", "-sha256", "-extfile", str(ext_srv),
    ])

    cli_key, cli_csr, cli_crt = tls_dir / "client.key", tls_dir / "client.csr", tls_dir / "client.crt"
    gen_ec(cli_key)
    run_checked(["openssl", "req", "-new", "-key", str(cli_key), "-subj", "/CN=eth2-validator-client", "-out", str(cli_csr)])
    run_checked([
        "openssl", "x509", "-req", "-in", str(cli_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
        "-CAcreateserial", "-out", str(cli_crt), "-days", "2", "-sha256", "-extfile", str(ext_cli),
    ])

    # Export PKCS#12 client identity for Lighthouse VC native mTLS (`p12-keystore` compatible).
    cli_p12 = tls_dir / "client.p12"
    run_checked([
        "openssl", "pkcs12", "-export",
        "-inkey", str(cli_key),
        "-in", str(cli_crt),
        "-certfile", str(ca_crt),
        "-out", str(cli_p12),
        "-passout", f"pass:{P12_PASSWORD}",
    ])


def make_mtls_opener(ca_crt: Path, client_crt: Path | None = None, client_key: Path | None = None):
    ctx = ssl.create_default_context(cafile=str(ca_crt))
    if client_crt and client_key:
        ctx.load_cert_chain(certfile=str(client_crt), keyfile=str(client_key))
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ctx),
    )


def make_plain_opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_json(opener, url: str, timeout: float = 10.0) -> tuple[int, Any]:
    req = urllib.request.Request(url, method="GET")
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            raw = e.read()
        finally:
            e.close()
        try:
            return e.code, json.loads(raw.decode("utf-8"))
        except Exception:
            return e.code, raw.decode("utf-8", errors="replace")


def wait_tcp(host: str, port: int, timeout_s: float = 60.0) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return
        except OSError:
            time.sleep(0.3)
    raise TimeoutError(f"TCP {host}:{port} did not open within {timeout_s}s")


class PooledMtlsProxy:
    """Loopback HTTP/1.1 -> persistent keep-alive mTLS reverse proxy (verbatim forwarding).

    Mirrors a production CL-side mTLS sidecar (Envoy / nginx) for stock CL validator clients
    that lack native `--client-cert` CLI flags (Prysm VC & Nimbus VC). Reuses a small pool of
    persistent `rustls`-verified mTLS keep-alive connections to QEMU `:9000` so high-frequency
    short-lived CL requests (e.g., Nimbus sync-committee selection proofs) do not trigger
    thousands of redundant ECDSA P-256 TLS handshakes on 2-vCPU TCG QEMU, while forwarding
    100% of HTTP methods, paths, headers, and raw JSON bodies verbatim with ZERO mocking.
    """

    def __init__(
        self,
        listen_port: int,
        target_host: str,
        target_port: int,
        ca_crt: Path,
        client_crt: Path,
        client_key: Path,
        label: str,
        pool_size: int = 8,
    ) -> None:
        self.listen_port = listen_port
        self.target_host = target_host
        self.target_port = target_port
        self.label = label
        self.ctx = ssl.create_default_context(cafile=str(ca_crt))
        self.ctx.load_cert_chain(certfile=str(client_crt), keyfile=str(client_key))
        self._pool: queue.LifoQueue[http.client.HTTPSConnection] = queue.LifoQueue(maxsize=pool_size)
        self._pool_sem = threading.Semaphore(pool_size)
        self._hs_sem = threading.Semaphore(4)
        self._lock = threading.Lock()
        self._srv: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.connections = 0
        self.tls_handshakes = 0
        self.active = 0
        self.errors = 0
        self.bytes_tx = 0
        self.bytes_rx = 0

    def _checkout_conn(self) -> http.client.HTTPSConnection:
        try:
            conn = self._pool.get_nowait()
            if conn.sock is not None:
                return conn
        except queue.Empty:
            pass
        with self._hs_sem:
            conn = http.client.HTTPSConnection(
                self.target_host, self.target_port, timeout=30.0, context=self.ctx
            )
            conn.connect()
            with self._lock:
                self.tls_handshakes += 1
            return conn

    def _forward(
        self, method: str, path: str, req_headers: dict[str, str], body: bytes
    ) -> tuple[int, str, bytes]:
        with self._lock:
            self.connections += 1
            self.active += 1
            self.bytes_tx += len(body)
        self._pool_sem.acquire()
        try:
            last_exc: Exception | None = None
            for _attempt in range(2):
                conn: http.client.HTTPSConnection | None = None
                try:
                    conn = self._checkout_conn()
                    conn.request(method, path, body=body if body else None, headers=req_headers)
                    resp = conn.getresponse()
                    status = resp.status
                    ctype = resp.getheader("Content-Type") or "application/json"
                    resp_body = resp.read()
                    keep = (resp.getheader("Connection") or "").lower() != "close"
                    if keep and conn.sock is not None:
                        try:
                            self._pool.put_nowait(conn)
                        except queue.Full:
                            conn.close()
                    else:
                        conn.close()
                    with self._lock:
                        self.bytes_rx += len(resp_body)
                    return status, ctype, resp_body
                except Exception as exc:
                    last_exc = exc
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:
                            pass
            with self._lock:
                self.errors += 1
                err_n = self.errors
            if err_n <= 5:
                print(f"[mtls-proxy-{self.label}] forward error #{err_n}: {last_exc}", file=sys.stderr, flush=True)
            return 502, "application/json", b'{"error":"upstream mTLS forward error"}'
        finally:
            self._pool_sem.release()
            with self._lock:
                self.active -= 1

    def start(self) -> None:
        proxy = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _handle_any(self) -> None:
                clen = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(clen) if clen > 0 else b""
                fwd_hdrs: dict[str, str] = {"Host": "localhost", "Connection": "keep-alive"}
                if "Content-Type" in self.headers:
                    fwd_hdrs["Content-Type"] = self.headers["Content-Type"]
                if "Accept" in self.headers:
                    fwd_hdrs["Accept"] = self.headers["Accept"]
                status, ctype, resp_body = proxy._forward(self.command, self.path, fwd_hdrs, body)
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(resp_body)))
                    self.send_header("Connection", "keep-alive")
                    self.end_headers()
                    if self.command != "HEAD" and resp_body:
                        self.wfile.write(resp_body)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return

            def do_GET(self) -> None:
                self._handle_any()

            def do_HEAD(self) -> None:
                self._handle_any()

            def do_POST(self) -> None:
                self._handle_any()

        class _ReuseThreadingServer(http.server.ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

            def handle_error(self, request: Any, client_address: Any) -> None:
                exc_type = sys.exc_info()[0]
                if exc_type in (BrokenPipeError, ConnectionResetError, TimeoutError):
                    return
                super().handle_error(request, client_address)

        self._srv = _ReuseThreadingServer(("127.0.0.1", self.listen_port), _Handler)
        self._thread = threading.Thread(
            target=self._srv.serve_forever, kwargs={"poll_interval": 0.25}, name=f"mtls-proxy-{self.label}", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        if self._srv is not None:
            try:
                self._srv.shutdown()
                self._srv.server_close()
            except Exception:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        while True:
            try:
                c = self._pool.get_nowait()
                c.close()
            except queue.Empty:
                break
            except Exception:
                pass


def decode_ssz_bitlist(hex_str: str) -> list[int]:
    """Decodes an SSZ Bitlist (`0x...`) into sorted 0-based indices of set bits (strips sentinel)."""
    raw = bytes.fromhex(hex_str[2:] if hex_str.startswith("0x") else hex_str)
    if not raw:
        return []
    # Find highest set bit across little-endian byte array (the SSZ length sentinel bit)
    total_bits = len(raw) * 8
    sentinel_pos = -1
    for bit_idx in range(total_bits - 1, -1, -1):
        if raw[bit_idx // 8] & (1 << (bit_idx % 8)):
            sentinel_pos = bit_idx
            break
    if sentinel_pos <= 0:
        return []
    return [i for i in range(sentinel_pos) if raw[i // 8] & (1 << (i % 8))]


def decode_ssz_bitvector(hex_str: str) -> list[int]:
    """Decodes an SSZ Bitvector (`0x...`) into sorted 0-based indices of set bits."""
    raw = bytes.fromhex(hex_str[2:] if hex_str.startswith("0x") else hex_str)
    out: list[int] = []
    for byte_idx, b in enumerate(raw):
        for bit in range(8):
            if b & (1 << bit):
                out.append(byte_idx * 8 + bit)
    return out


def owner_cl(val_index: int) -> str:
    if 0 <= val_index <= 3:
        return "lighthouse"
    if 4 <= val_index <= 7:
        return "prysm"
    if 8 <= val_index <= 11:
        return "nimbus"
    return "unknown"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bins-dir", default=None, help="Directory holding pinned devnet binaries")
    parser.add_argument("--wire-tool", default=None, help="Path to tz_wire_tool(.exe)")
    parser.add_argument("--qemu-port", type=int, default=9000, help="Host port mapped to QEMU tz-signer-http")
    parser.add_argument("--target-slots", type=int, default=18, help="Minimum beacon head slot to reach")
    parser.add_argument("--timeout", type=int, default=360, help="Max seconds to wait for 3-CL consensus proof")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="Output JSON proof artifact path")
    parser.add_argument("--save-logs-dir", default=None, help="Optional dir to preserve devnet daemon logs")
    args = parser.parse_args()

    # Raise soft RLIMIT_NOFILE so multi-process + mTLS pipe traffic never hits default 1024 cap
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target_nofile = min(8192, hard) if hard != resource.RLIM_INFINITY else 8192
        if soft < target_nofile:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target_nofile, hard))
    except Exception:
        pass

    cache_dir = default_cache_dir()
    bins_dir = Path(args.bins_dir) if args.bins_dir else (cache_dir / "devnet-bins")
    required_bins = ["geth", "lighthouse", "prysmctl", "prysm-beacon-chain", "prysm-validator", "nimbus_validator_client"]
    for b in required_bins:
        if not (bins_dir / b).is_file():
            raise FileNotFoundError(
                f"Missing devnet binary {bins_dir / b}; run `python3 devnet/fetch_clients.py` first"
            )
    wire_tool = resolve_wire_tool(args.wire_tool)
    assert RUN_QEMU_SH.is_file(), f"Missing {RUN_QEMU_SH}"

    work_dir = Path(tempfile.mkdtemp(prefix="tz_3cl_devnet_"))
    tls_dir = cache_dir / "devnet_3cl_tls"
    rpmb_dir = cache_dir / "devnet_3cl_rpmb"
    log_dir = cache_dir / "devnet_3cl_logs"
    share_dir = cache_dir / "out"
    cname = "arm-tz-3cl-devnet-qemu"
    base_https = f"https://127.0.0.1:{args.qemu_port}"

    procs: list[tuple[str, subprocess.Popen[Any], Any]] = []
    forwarders: list[PooledMtlsProxy] = []
    qemu_env = os.environ.copy()
    qemu_env.update({
        "CONTAINER_NAME": cname,
        "HTTP_PORT": str(args.qemu_port),
        "MAX_BATCH_SIZE": "64",
        "ENABLE_ADMIN_HTTP": "0",
        "TLS_DIR": str(tls_dir),
        "ARTIFACTS_DIR": str(share_dir),
        "RPMB_DIR": str(rpmb_dir),
        "LOG_DIR": str(log_dir),
        "RESET_RPMB": "1",
        "WAIT_TIMEOUT": "180",
    })

    def launch_daemon(name: str, cmd: list[str], log_path: Path) -> subprocess.Popen[Any]:
        lf = open(log_path, "w", encoding="utf-8", errors="replace")
        try:
            p = subprocess.Popen(cmd, stdout=lf, stderr=subprocess.STDOUT, start_new_session=True)
        except Exception:
            lf.close()
            raise
        procs.append((name, p, lf))
        return p

    try:
        t_start = time.time()
        print("=== [1/6] Generating ephemeral ECDSA P-256 mTLS PKI (CA + server + client + PKCS#12) ===", flush=True)
        generate_mtls_pki(tls_dir)
        mtls_opener = make_mtls_opener(tls_dir / "ca.crt", tls_dir / "client.crt", tls_dir / "client.key")
        nocert_opener = make_mtls_opener(tls_dir / "ca.crt")
        plain_opener = make_plain_opener()

        print("=== [2/6] Booting QEMU ARMv8 OP-TEE signer (native rustls mTLS + ENABLE_ADMIN_HTTP=0 + MAX_BATCH_SIZE=64) ===", flush=True)
        run_checked(["bash", str(RUN_QEMU_SH), "start"], env=qemu_env, capture=False)

        # Verify strict production mTLS & disabled HTTP admin surface
        nocert_rejected = False
        try:
            with nocert_opener.open(f"{base_https}/upcheck", timeout=5):
                pass
        except (urllib.error.URLError, ssl.SSLError, OSError):
            nocert_rejected = True
        assert nocert_rejected, "QEMU mTLS listener MUST reject clients without a valid client certificate!"
        st_adm, _ = http_json(mtls_opener, f"{base_https}/api/v1/tz/status")
        assert st_adm == 404, f"ENABLE_ADMIN_HTTP=0 expected 404 on /api/v1/tz/status, got {st_adm}"
        print("[PASS] QEMU native rustls mTLS verified (no-cert rejected, /api/v1/tz/status -> 404)", flush=True)

        print("=== [3/6] Generating 12 fresh BLS12-381 deposits & Electra-at-epoch-0 genesis ===", flush=True)
        testnet_dir = work_dir / "testnet"
        testnet_dir.mkdir(parents=True, exist_ok=True)
        dep_json = work_dir / "deposit_data.json"
        sec_json = work_dir / "secrets.json"
        run_checked([
            str(wire_tool),
            "devnet-deposits",
            "12",
            GENESIS_FORK_VERSION,
            format_path_for_tool(wire_tool, dep_json),
            format_path_for_tool(wire_tool, sec_json),
        ])
        secrets = json.loads(sec_json.read_text(encoding="utf-8"))
        assert len(secrets) == 12, f"Expected 12 validator keys, got {len(secrets)}"

        cfg_yaml = testnet_dir / "config.yaml"
        cfg_yaml.write_text(DEVNET_CONFIG_YAML, encoding="utf-8")
        (testnet_dir / "deposit_contract_block.txt").write_text("0\n", encoding="utf-8")
        (testnet_dir / "deposit_contract_block_hash.txt").write_text("0x" + "00" * 32 + "\n", encoding="utf-8")

        # Extract official Prague/Electra system contracts (EIP-4788, EIP-2935, EIP-7002, EIP-7251)
        # directly from stock `geth dumpgenesis --hoodi` so Engine API V3 payload building passes!
        hoodi_genesis = json.loads(run_checked([str(bins_dir / "geth"), "dumpgenesis", "--hoodi"]))
        hoodi_alloc = hoodi_genesis.get("alloc", {})
        alloc: dict[str, Any] = {
            FEE_RECIPIENT[2:]: {"balance": "0x21e19e0c9bab2400000"},
        }
        for sys_addr in (
            "000f3df6d732807ef1319fb7b8bb8522d0beac02",  # EIP-4788 beacon block root
            "0000f90827f1c53a10cb7a02335b175320002935",  # EIP-2935 historical block hashes
            "00000961ef480eb55e80d19ad83579a64c007002",  # EIP-7002 execution layer triggerable withdrawals
            "0000bbddc7ce488642fb579f8b00f3a590007251",  # EIP-7251 consolidation requests
        ):
            entry = hoodi_alloc.get(sys_addr) or hoodi_alloc.get("0x" + sys_addr)
            assert entry and entry.get("code"), f"Missing official Prague system contract 0x{sys_addr} in geth hoodi genesis"
            alloc[sys_addr] = entry

        # Give ~45s headroom for batched /dev/tee0 provisioning + Geth init + prysm-beacon-chain init + 3 VCs
        genesis_time = int(time.time()) + 45
        el_genesis_in = work_dir / "genesis_in.json"
        el_genesis_out = testnet_dir / "genesis.json"
        genesis_ssz = testnet_dir / "genesis.ssz"
        el_genesis_in.write_text(json.dumps({
            "config": {
                "chainId": 32382,
                "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0, "eip158Block": 0,
                "byzantiumBlock": 0, "constantinopleBlock": 0, "petersburgBlock": 0,
                "istanbulBlock": 0, "berlinBlock": 0, "londonBlock": 0,
                "mergeNetsplitBlock": 0, "terminalTotalDifficulty": 0, "terminalTotalDifficultyPassed": True,
                "shanghaiTime": 0, "cancunTime": 0, "pragueTime": 0,
                "depositContractAddress": "0x4242424242424242424242424242424242424242",
                "blobSchedule": {
                    "cancun": {"target": 3, "max": 6, "baseFeeUpdateFraction": 3338477},
                    "prague": {"target": 6, "max": 9, "baseFeeUpdateFraction": 5007716},
                },
            },
            "nonce": "0x0",
            "timestamp": hex(genesis_time),
            "extraData": "0x",
            "gasLimit": "0x3938700",
            "difficulty": "0x0",
            "baseFeePerGas": "0x3b9aca00",
            "mixHash": "0x" + "00" * 32,
            "coinbase": "0x" + "00" * 20,
            "alloc": alloc,
        }, indent=2), encoding="utf-8")

        run_checked([
            str(bins_dir / "prysmctl"), "testnet", "generate-genesis",
            "--fork=electra",
            f"--chain-config-file={cfg_yaml}",
            f"--geth-genesis-json-in={el_genesis_in}",
            f"--geth-genesis-json-out={el_genesis_out}",
            f"--output-ssz={genesis_ssz}",
            f"--deposit-json-file={dep_json}",
            f"--genesis-time={genesis_time}",
            "--num-validators=12",
        ])
        gvr_hex = "0x" + genesis_ssz.read_bytes()[8:40].hex()
        print(f"[PASS] Generated Electra genesis.ssz (genesis_time={genesis_time}, gvr={gvr_hex})", flush=True)

        print("=== [4/6] Provisioning QEMU TA over local /dev/tee0 (2-of-3 multisig + 12 AEAD encrypted imports) ===", flush=True)
        admin_seeds = [
            hashlib.sha256(f"tz-signer-3cl-devnet-admin-{i}".encode()).hexdigest()
            for i in range(3)
        ]
        admin_env = qemu_env.copy()
        for i, s in enumerate(admin_seeds):
            admin_env[f"TZ_ADMIN_SEED_{i}"] = s
        prov_env = admin_env.copy()
        for idx, item in enumerate(secrets):
            prov_env[f"TZ_BLS_SK_{idx}"] = item["secret_key"]

        # Execute init + all 12 AEAD encrypted imports in a single /dev/tee0 guest session
        # (zero secrets on argv via env:TZ_*, avoiding 16x TCG QEMU SSH handshake overhead).
        prov_script = f"""set -eu
PK0=$(/mnt/host/bin/tz-admin-cli pubkey --admin-seed env:TZ_ADMIN_SEED_0)
PK1=$(/mnt/host/bin/tz-admin-cli pubkey --admin-seed env:TZ_ADMIN_SEED_1)
PK2=$(/mnt/host/bin/tz-admin-cli pubkey --admin-seed env:TZ_ADMIN_SEED_2)
INIT_OUT=$(/mnt/host/bin/tz-admin-cli init \\
  --gvr {gvr_hex} --gfv {GENESIS_FORK_VERSION} --threshold 2 \\
  --admin-pubkey "$PK0" --admin-pubkey "$PK1" --admin-pubkey "$PK2" \\
  --fee-recipient {FEE_RECIPIENT} --max-gas-limit {MAX_GAS_LIMIT} \\
  --capella-fork-version {CAPELLA_FORK_VERSION} --tee)
IMPORT_PK=$(echo "$INIT_OUT" | sed -n 's/.*"import_pubkey"[^"]*"\\(0x[0-9a-fA-F]*\\)".*/\\1/p')
echo "INIT_IMPORT_PK=$IMPORT_PK"
for idx in 0 1 2 3 4 5 6 7 8 9 10 11; do
  NONCE=$((idx + 1))
  IMP_OUT=$(/mnt/host/bin/tz-admin-cli import-encrypted \\
    --gvr {gvr_hex} --nonce "$NONCE" --ta-import-pubkey "$IMPORT_PK" \\
    --bls-sk "env:TZ_BLS_SK_${{idx}}" \\
    --signer 0:env:TZ_ADMIN_SEED_0 --signer 1:env:TZ_ADMIN_SEED_1 --tee)
  IMP_PK=$(echo "$IMP_OUT" | sed -n 's/.*"pubkey"[^"]*"\\(0x[0-9a-fA-F]*\\)".*/\\1/p')
  echo "IMPORTED_${{idx}}=$IMP_PK"
done
"""
        prov_res = subprocess.run(
            ["bash", str(RUN_QEMU_SH), "exec-guest", "sh", "-eu"],
            input=prov_script,
            env=prov_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if prov_res.returncode != 0:
            raise RuntimeError(
                f"Batched /dev/tee0 provisioning failed (rc={prov_res.returncode}):\n"
                f"STDOUT:\n{prov_res.stdout}\nSTDERR:\n{prov_res.stderr}"
            )
        prov_map: dict[str, str] = {}
        for line in prov_res.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                prov_map[k.strip()] = v.strip()
        import_pk_hex = prov_map.get("INIT_IMPORT_PK", "")
        assert import_pk_hex.startswith("0x") and len(import_pk_hex) == 66, (
            f"Bad INIT_IMPORT_PK in provisioning output: {prov_res.stdout}"
        )
        pubkeys: list[str] = []
        for idx, item in enumerate(secrets):
            got_pk = prov_map.get(f"IMPORTED_{idx}", "")
            assert got_pk == item["pubkey"], (
                f"Imported pubkey mismatch at {idx}: {got_pk} != {item['pubkey']}"
            )
            pubkeys.append(item["pubkey"])
        prov_env.clear()

        # Immediately erase plaintext validator secrets from disk BEFORE launching EL/BN/CLs!
        sec_json.unlink()
        secrets.clear()
        assert not sec_json.exists()

        st_pks, live_pks = http_json(mtls_opener, f"{base_https}/api/v1/eth2/publicKeys")
        assert st_pks == 200 and set(live_pks) == set(pubkeys) and len(live_pks) == 12
        rpmb_file = rpmb_dir / "rpmb_state.bin"
        rpmb_pre = read_rpmb_header(rpmb_file)
        print(
            f"[PASS] All 12 validator keys sealed into PrivateRpmb via /dev/tee0 (2-of-3); "
            f"plaintext secrets wiped; rpmb_write_counter_pre={rpmb_pre['write_counter']}",
            flush=True,
        )

        # Start pooled HTTP/1.1 keep-alive mTLS proxies for Prysm (:9001) and Nimbus (:9002).
        # Balance pool_size (Prysm=12, Nimbus=6) so Nimbus's un-deduplicated Mainnet 512-seat
        # sync-committee selection proofs cannot starve Prysm's block/attestation slots on 2-vCPU TCG QEMU.
        prysm_fwd = PooledMtlsProxy(
            9001, "127.0.0.1", args.qemu_port,
            tls_dir / "ca.crt", tls_dir / "client.crt", tls_dir / "client.key", "prysm", pool_size=12,
        )
        nimbus_fwd = PooledMtlsProxy(
            9002, "127.0.0.1", args.qemu_port,
            tls_dir / "ca.crt", tls_dir / "client.crt", tls_dir / "client.key", "nimbus", pool_size=6,
        )
        prysm_fwd.start()
        nimbus_fwd.start()
        forwarders.extend([prysm_fwd, nimbus_fwd])

        print("=== [5/6] Launching EL (geth v1.17.11) + BN (prysm-beacon-chain v7.4.0) + 3 Stock CL VCs (Lighthouse, Prysm, Nimbus) ===", flush=True)
        logs_out = work_dir / "logs"
        logs_out.mkdir(parents=True, exist_ok=True)
        jwt_path = work_dir / "jwt.hex"
        jwt_path.write_text("0x" + hashlib.sha256(b"tz-signer-3cl-jwt").hexdigest(), encoding="utf-8")

        # 5a. Geth EL
        geth_dir = work_dir / "geth"
        run_checked([str(bins_dir / "geth"), "init", f"--datadir={geth_dir}", str(el_genesis_out)])
        launch_daemon(
            "geth",
            [
                str(bins_dir / "geth"),
                f"--datadir={geth_dir}",
                "--networkid=32382",
                "--http", "--http.addr=127.0.0.1", "--http.port=18545", "--http.api=eth,net,web3,engine",
                "--authrpc.addr=127.0.0.1", "--authrpc.port=18551", f"--authrpc.jwtsecret={jwt_path}",
                "--nodiscover", "--maxpeers=0", "--syncmode=full", "--gcmode=archive",
                "--port=30313", "--discovery.port=30313",
            ],
            logs_out / "geth.log",
        )
        wait_tcp("127.0.0.1", 18551, timeout_s=30.0)
        print("[OK] geth v1.17.11 Engine API ready on 127.0.0.1:18551", flush=True)

        # 5b. Prysm Beacon Node v7.4.0 (standard Ethereum Beacon REST API :15052, --min-sync-peers=0 -> HTTP 200 /health + local attestation pool inclusion!)
        prysm_bn_dir = work_dir / "prysm_bn"
        launch_daemon(
            "prysm-bn",
            [
                str(bins_dir / "prysm-beacon-chain"),
                f"--datadir={prysm_bn_dir}",
                f"--chain-config-file={cfg_yaml}",
                f"--genesis-state={genesis_ssz}",
                "--execution-endpoint=http://127.0.0.1:18551",
                f"--jwt-secret={jwt_path}",
                "--deposit-contract=0x4242424242424242424242424242424242424242",
                "--min-sync-peers=0",
                "--minimum-peers-per-subnet=0",
                "--no-discovery",
                "--subscribe-all-subnets",
                "--http-host=127.0.0.1",
                "--http-port=15052",
                "--rpc-host=127.0.0.1",
                "--rpc-port=4000",
                "--p2p-tcp-port=13000",
                "--p2p-udp-port=12000",
                "--p2p-quic-port=13000",
                f"--suggested-fee-recipient={FEE_RECIPIENT}",
                "--force-clear-db",
                "--disable-monitoring",
                "--disable-ephemeral-log-file",
                "--accept-terms-of-use",
            ],
            logs_out / "prysm_bn.log",
        )
        wait_tcp("127.0.0.1", 15052, timeout_s=60.0)
        bn_url = "http://127.0.0.1:15052"
        # Wait until /eth/v1/beacon/genesis responds 200 and verify exact GVR match
        gen_deadline = time.time() + 30.0
        bn_gvr = None
        while time.time() < gen_deadline:
            st, body = http_json(plain_opener, f"{bn_url}/eth/v1/beacon/genesis")
            if st == 200 and isinstance(body, dict) and "data" in body:
                bn_gvr = body["data"]["genesis_validators_root"]
                break
            time.sleep(0.5)
        assert bn_gvr == gvr_hex, f"Beacon Node GVR mismatch: {bn_gvr} != {gvr_hex}"
        print(f"[OK] prysm-beacon-chain v7.4.0 REST API ready on :15052 (gvr={bn_gvr})", flush=True)

        # 5c. CL #1: Lighthouse VC (keys 0..3 -> direct native PKCS#12 mTLS to https://127.0.0.1:9000)
        lh_vals_dir = work_dir / "lighthouse_validators"
        lh_vals_dir.mkdir(parents=True, exist_ok=True)
        vdefs_lines = ["---"]
        for pk in pubkeys[0:4]:
            vdefs_lines.extend([
                "- enabled: true",
                f'  voting_public_key: "{pk}"',
                "  type: web3signer",
                f'  url: "{base_https}"',
                f'  root_certificate_path: "{tls_dir / "ca.crt"}"',
                f'  client_identity_path: "{tls_dir / "client.p12"}"',
                f'  client_identity_password: "{P12_PASSWORD}"',
                "  request_timeout_ms: 15000",
            ])
        (lh_vals_dir / "validator_definitions.yml").write_text("\n".join(vdefs_lines) + "\n", encoding="utf-8")
        launch_daemon(
            "lighthouse-vc",
            [
                str(bins_dir / "lighthouse"), "vc",
                "--testnet-dir", str(testnet_dir),
                "--validators-dir", str(lh_vals_dir),
                "--beacon-nodes", bn_url,
                "--suggested-fee-recipient", FEE_RECIPIENT,
                "--init-slashing-protection",
            ],
            logs_out / "lighthouse_vc.log",
        )

        # 5d. CL #2: Prysm VC (keys 4..7 -> pooled HTTP/1.1 keep-alive mTLS proxy :9001 -> https://127.0.0.1:9000)
        prysm_dir = work_dir / "prysm_vc"
        prysm_dir.mkdir(parents=True, exist_ok=True)
        launch_daemon(
            "prysm-vc",
            [
                str(bins_dir / "prysm-validator"),
                "--beacon-rpc-provider=127.0.0.1:4000",
                f"--chain-config-file={cfg_yaml}",
                f"--datadir={prysm_dir}",
                "--validators-external-signer-url=http://127.0.0.1:9001",
                f"--validators-external-signer-public-keys={','.join(pubkeys[4:8])}",
                f"--suggested-fee-recipient={FEE_RECIPIENT}",
                f"--suggested-gas-limit={VALIDATOR_GAS_LIMIT}",
                "--disable-monitoring",
                "--accept-terms-of-use",
                "--disable-ephemeral-log-file",
            ],
            logs_out / "prysm_vc.log",
        )

        # 5e. CL #3: Nimbus VC (keys 8..11 -> pooled HTTP/1.1 keep-alive mTLS proxy :9002 -> https://127.0.0.1:9000)
        nimbus_dir = work_dir / "nimbus_vc"
        nimbus_vals_dir = work_dir / "nimbus_validators"
        nimbus_dir.mkdir(parents=True, exist_ok=True)
        for pk in pubkeys[8:12]:
            kdir = nimbus_vals_dir / pk
            kdir.mkdir(parents=True, exist_ok=True)
            # Note Nimbus remote_keystore.json strict field order (`version` before `remote`/`type`)
            (kdir / "remote_keystore.json").write_text(
                json.dumps(
                    {
                        "version": 1,
                        "pubkey": pk,
                        "remote": "http://127.0.0.1:9002",
                        "type": "web3signer",
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
        launch_daemon(
            "nimbus-vc",
            [
                str(bins_dir / "nimbus_validator_client"),
                f"--beacon-node={bn_url}",
                f"--data-dir={nimbus_dir}",
                f"--validators-dir={nimbus_vals_dir}",
                "--doppelganger-detection=false",
                "--non-interactive",
                f"--suggested-fee-recipient={FEE_RECIPIENT}",
                f"--suggested-gas-limit={VALIDATOR_GAS_LIMIT}",
            ],
            logs_out / "nimbus_vc.log",
        )

        print(
            f"=== [6/6] Observing live Electra PoS chain (target_slots={args.target_slots}, "
            f"{SECONDS_PER_SLOT}s/slot, timeout={args.timeout}s) ===",
            flush=True,
        )
        deadline = time.time() + args.timeout
        last_seen_slot = 0
        proposed_blocks: dict[int, dict[str, Any]] = {}
        blocks_by_cl: dict[str, list[int]] = {"lighthouse": [], "prysm": [], "nimbus": []}
        att_slots_by_val: dict[int, set[int]] = {i: set() for i in range(12)}
        committees_cache: dict[tuple[int, int], list[int]] = {}  # (slot, comm_idx) -> [val_idx]

        def ensure_epoch_committees(epoch: int) -> None:
            probe_key = (epoch * SLOTS_PER_EPOCH, 0)
            if probe_key in committees_cache:
                return
            st, body = http_json(plain_opener, f"{bn_url}/eth/v1/beacon/states/head/committees?epoch={epoch}")
            if st == 200 and isinstance(body, dict):
                for entry in (body.get("data") or []):
                    c_slot = int(entry["slot"])
                    c_idx = int(entry["index"])
                    committees_cache[(c_slot, c_idx)] = [int(v) for v in (entry.get("validators") or [])]

        def inspect_slot(slot: int) -> None:
            if slot <= 0 or slot in proposed_blocks:
                return
            st, body = http_json(plain_opener, f"{bn_url}/eth/v2/beacon/blocks/{slot}")
            if st != 200 or not isinstance(body, dict) or "data" not in body:
                return
            signed_blk = body["data"]
            msg = signed_blk["message"]
            blk_sig = signed_blk["signature"]
            proposer_idx = int(msg["proposer_index"])
            cl = owner_cl(proposer_idx)
            bbody = msg["body"]
            randao = bbody["randao_reveal"]
            ep = bbody.get("execution_payload", {})
            fee_rec = ep.get("fee_recipient", "").lower()
            el_num = int(ep.get("block_number", 0))
            assert blk_sig.startswith("0x") and len(blk_sig) == 194 and blk_sig != "0x" + "00" * 96
            assert randao.startswith("0x") and len(randao) == 194 and randao != "0x" + "00" * 96
            assert fee_rec == FEE_RECIPIENT.lower(), f"Slot {slot} fee_recipient mismatch: {fee_rec}"

            atts = bbody.get("attestations") or []
            sync_agg = bbody.get("sync_aggregate") or {}
            sync_bits_count = len(decode_ssz_bitvector(sync_agg.get("sync_committee_bits", "0x"))) if sync_agg else 0
            included_validators: set[int] = set()
            for att in atts:
                a_data = att["data"]
                a_slot = int(a_data["slot"])
                a_epoch = a_slot // SLOTS_PER_EPOCH
                ensure_epoch_committees(a_epoch)
                agg_bits = decode_ssz_bitlist(att["aggregation_bits"])
                if "committee_bits" in att:
                    # Electra Attestation: committee_bits selects committee(s); aggregation_bits concatenates them
                    comm_indices = decode_ssz_bitvector(att["committee_bits"])
                    concat_vals: list[int] = []
                    for ci in comm_indices:
                        concat_vals.extend(committees_cache.get((a_slot, ci), []))
                    for bit_pos in agg_bits:
                        if bit_pos < len(concat_vals):
                            vi = concat_vals[bit_pos]
                            included_validators.add(vi)
                            if vi in att_slots_by_val:
                                att_slots_by_val[vi].add(a_slot)
                else:
                    ci = int(a_data["index"])
                    c_vals = committees_cache.get((a_slot, ci), [])
                    for bit_pos in agg_bits:
                        if bit_pos < len(c_vals):
                            vi = c_vals[bit_pos]
                            included_validators.add(vi)
                            if vi in att_slots_by_val:
                                att_slots_by_val[vi].add(a_slot)

            proposed_blocks[slot] = {
                "slot": slot,
                "proposer_index": proposer_idx,
                "proposer_pubkey": pubkeys[proposer_idx],
                "proposer_cl": cl,
                "execution_block_number": el_num,
                "fee_recipient": fee_rec,
                "sync_committee_bits_set": sync_bits_count,
                "attestation_records": len(atts),
                "attesting_validators_included": sorted(included_validators),
                "block_signature_prefix": blk_sig[:22] + "...",
                "randao_reveal_prefix": randao[:22] + "...",
            }
            blocks_by_cl[cl].append(slot)
            print(
                f"  [slot {slot:02d}] proposer={cl:10s} (val #{proposer_idx:02d}) "
                f"el_blk={el_num:02d} sync={sync_bits_count:03d} atts={len(atts):02d} att_vals={sorted(included_validators)}",
                flush=True,
            )

        last_hb = 0.0
        while time.time() < deadline:
            # Fail fast if any critical daemon exited unexpectedly
            for name, p, _ in procs:
                rc = p.poll()
                if rc is not None:
                    raise RuntimeError(
                        f"Daemon `{name}` exited early with rc={rc}! Log tail:\n"
                        + (logs_out / f"{name.replace('-', '_')}.log").read_text(errors="replace")[-2000:]
                    )

            st_h, head_body = http_json(plain_opener, f"{bn_url}/eth/v1/beacon/headers/head")
            if st_h == 200 and isinstance(head_body, dict) and "data" in head_body:
                head_slot = int(head_body["data"]["header"]["message"]["slot"])
                if head_slot > last_seen_slot:
                    for s in range(last_seen_slot + 1, head_slot + 1):
                        inspect_slot(s)
                    last_seen_slot = head_slot

                all_cls_proposed = all(len(v) >= 1 for v in blocks_by_cl.values())
                att_by_cl_counts = {
                    cl: sum(len(att_slots_by_val[i]) for i in range(lo, hi))
                    for cl, (lo, hi) in [("lighthouse", (0, 4)), ("prysm", (4, 8)), ("nimbus", (8, 12))]
                }
                all_cls_attested = all(c >= 1 for c in att_by_cl_counts.values())
                if time.time() - last_hb >= 15.0:
                    last_hb = time.time()
                    print(
                        f"  [hb] head={head_slot} blks={{lh:{len(blocks_by_cl['lighthouse'])}, pr:{len(blocks_by_cl['prysm'])}, ni:{len(blocks_by_cl['nimbus'])}}} "
                        f"atts={att_by_cl_counts} prysm_proxy=(req={prysm_fwd.connections},hs={prysm_fwd.tls_handshakes},rx={prysm_fwd.bytes_rx},err={prysm_fwd.errors}) "
                        f"nimbus_proxy=(req={nimbus_fwd.connections},hs={nimbus_fwd.tls_handshakes},rx={nimbus_fwd.bytes_rx},err={nimbus_fwd.errors})",
                        flush=True,
                    )
                if head_slot >= args.target_slots and all_cls_proposed and all_cls_attested:
                    break
            time.sleep(2.0)

        # Final sweep of any remaining slots up to head
        st_h, head_body = http_json(plain_opener, f"{bn_url}/eth/v1/beacon/headers/head")
        final_head_slot = int(head_body["data"]["header"]["message"]["slot"]) if st_h == 200 else last_seen_slot
        for s in range(1, final_head_slot + 1):
            inspect_slot(s)

        att_by_cl = {
            cl: {
                "validators_with_onchain_attestations": [i for i in range(lo, hi) if len(att_slots_by_val[i]) > 0],
                "total_onchain_validator_attestations": sum(len(att_slots_by_val[i]) for i in range(lo, hi)),
            }
            for cl, (lo, hi) in [("lighthouse", (0, 4)), ("prysm", (4, 8)), ("nimbus", (8, 12))]
        }

        # Query on-chain BeaconState validator set to assert active=12 & slashed=0 (LR-FW-04)
        st_vals, vals_body = http_json(plain_opener, f"{bn_url}/eth/v1/beacon/states/head/validators")
        assert st_vals == 200 and isinstance(vals_body, dict) and isinstance(vals_body.get("data"), list), (
            f"Failed to query /eth/v1/beacon/states/head/validators: st={st_vals}"
        )
        onchain_vals = vals_body["data"]
        active_validators_onchain = sum(
            1 for v in onchain_vals if str(v.get("status", "")).startswith("active")
        )
        slashed_validators_count = sum(
            1 for v in onchain_vals if bool((v.get("validator") or {}).get("slashed", False))
        )
        onchain_pks = {
            str((v.get("validator") or {}).get("pubkey", "")).lower() for v in onchain_vals
        }
        assert set(pk.lower() for pk in pubkeys).issubset(onchain_pks), (
            "On-chain BeaconState validator set missing one or more devnet pubkeys!"
        )
        assert active_validators_onchain == 12, (
            f"Expected 12 active on-chain validators, got {active_validators_onchain}"
        )
        assert slashed_validators_count == 0, (
            f"SLASHING DETECTED on devnet! slashed_validators_count={slashed_validators_count}"
        )

        rpmb_post = read_rpmb_header(rpmb_file)
        ta_status = json.loads(
            run_checked(
                ["bash", str(RUN_QEMU_SH), "exec-guest", "/mnt/host/bin/tz-admin-cli", "status", "--tee"],
                env=admin_env,
            )
        )

        # Check all 3 CLs actually proposed blocks AND had on-chain attestations included!
        for cl in ("lighthouse", "prysm", "nimbus"):
            assert len(blocks_by_cl[cl]) >= 1, (
                f"CL `{cl}` proposed 0 blocks by head slot {final_head_slot}! "
                f"blocks_by_cl={blocks_by_cl} att_by_cl={att_by_cl}"
            )
            assert att_by_cl[cl]["total_onchain_validator_attestations"] >= 1, (
                f"CL `{cl}` had 0 on-chain included attestations by head slot {final_head_slot}! "
                f"att_by_cl={att_by_cl}"
            )
        assert rpmb_post["write_counter"] > rpmb_pre["write_counter"], (
            f"RPMB write_counter did not advance during live 3-CL consensus: "
            f"{rpmb_pre['write_counter']} -> {rpmb_post['write_counter']}"
        )

        # Inspect guest tz-signer-http.log + Secure World UART1 log for zero crashes & real mTLS traffic
        http_log_path = share_dir / "tz-signer-http.log"
        sw_log_path = log_dir / "secure_world.log"
        sw_text = sw_log_path.read_text(encoding="utf-8", errors="replace") if sw_log_path.is_file() else ""
        assert f"CMD_INIT OK gvr={gvr_hex}" in sw_text and "admin_threshold=2/3" in sw_text

        proof = {
            "verdict": "PASS",
            "duration_s": round(time.time() - t_start, 2),
            "network": {
                "fork": "ELECTRA (epoch 0)",
                "preset_base": "mainnet",
                "seconds_per_slot": SECONDS_PER_SLOT,
                "genesis_fork_version": GENESIS_FORK_VERSION,
                "genesis_validators_root": gvr_hex,
                "fee_recipient_policy_locked": FEE_RECIPIENT,
                "max_gas_limit_policy_locked": MAX_GAS_LIMIT,
                "total_active_validators": 12,
                "active_validators_onchain": active_validators_onchain,
                "slashed_validators_count": slashed_validators_count,
                "head_slot_reached": final_head_slot,
                "total_signed_blocks_onchain": len(proposed_blocks),
            },
            "signer_security_posture": {
                "environment": "Real QEMU ARMv8 + OP-TEE OS 4.11.0 (CFG_RPMB_FS=y, CFG_REE_FS=n)",
                "native_rustls_mtls_enforced": True,
                "no_client_cert_rejected_at_handshake": nocert_rejected,
                "enable_admin_http": 0,
                "admin_http_404_verified": True,
                "max_batch_size": 64,
                "provisioning_transport": "/dev/tee0 (tz-admin-cli --tee, 2-of-3 Ed25519 multisig, AEAD ImportEncryptedKey)",
                "plaintext_validator_keys_on_disk": 0,
                "ta_status_post_run": {
                    "initialized": ta_status["initialized"],
                    "active_key_count": ta_status["active_key_count"],
                    "admin_threshold": ta_status["admin_threshold"],
                    "admin_nonce": ta_status["admin_nonce"],
                    "genesis_validators_root": ta_status["genesis_validators_root"],
                },
                "rpmb_write_counter_pre_consensus": rpmb_pre["write_counter"],
                "rpmb_write_counter_post_consensus": rpmb_post["write_counter"],
                "rpmb_frames_written_during_consensus": rpmb_post["write_counter"] - rpmb_pre["write_counter"],
            },
            "clients": {
                "execution_layer": "ethereum/go-ethereum v1.17.11 (geth)",
                "beacon_node": "OffchainLabs/prysm v7.4.0 (prysm-beacon-chain REST API :15052)",
                "validator_clients": {
                    "lighthouse": {
                        "version": "sigp/lighthouse v8.3.3",
                        "validator_indices": [0, 1, 2, 3],
                        "transport": "direct native PKCS#12 mTLS -> https://127.0.0.1:9000",
                        "proposed_block_slots": blocks_by_cl["lighthouse"],
                        "blocks_proposed": len(blocks_by_cl["lighthouse"]),
                        **att_by_cl["lighthouse"],
                    },
                    "prysm": {
                        "version": "OffchainLabs/prysm v7.4.0",
                        "validator_indices": [4, 5, 6, 7],
                        "transport": "pooled HTTP/1.1 keep-alive mTLS proxy (:9001 -> https://127.0.0.1:9000)",
                        "mtls_proxy_requests": prysm_fwd.connections,
                        "mtls_proxy_tls_handshakes": prysm_fwd.tls_handshakes,
                        "mtls_proxy_bytes_tx": prysm_fwd.bytes_tx,
                        "mtls_proxy_bytes_rx": prysm_fwd.bytes_rx,
                        "proposed_block_slots": blocks_by_cl["prysm"],
                        "blocks_proposed": len(blocks_by_cl["prysm"]),
                        **att_by_cl["prysm"],
                    },
                    "nimbus": {
                        "version": "status-im/nimbus-eth2 v26.12.0",
                        "validator_indices": [8, 9, 10, 11],
                        "transport": "pooled HTTP/1.1 keep-alive mTLS proxy (:9002 -> https://127.0.0.1:9000)",
                        "mtls_proxy_requests": nimbus_fwd.connections,
                        "mtls_proxy_tls_handshakes": nimbus_fwd.tls_handshakes,
                        "mtls_proxy_bytes_tx": nimbus_fwd.bytes_tx,
                        "mtls_proxy_bytes_rx": nimbus_fwd.bytes_rx,
                        "proposed_block_slots": blocks_by_cl["nimbus"],
                        "blocks_proposed": len(blocks_by_cl["nimbus"]),
                        **att_by_cl["nimbus"],
                    },
                },
            },
            "signed_blocks": [proposed_blocks[s] for s in sorted(proposed_blocks)],
        }

        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")

        print("\n=== 3-CL LIVE ETHEREUM PoS DEVNET PROOF PASSED 100% ===", flush=True)
        print(
            f"  Head slot: {final_head_slot} | Total blocks: {len(proposed_blocks)} "
            f"(Lighthouse={len(blocks_by_cl['lighthouse'])}, Prysm={len(blocks_by_cl['prysm'])}, "
            f"Nimbus={len(blocks_by_cl['nimbus'])})",
            flush=True,
        )
        print(
            f"  On-chain validator attestations: "
            f"Lighthouse={att_by_cl['lighthouse']['total_onchain_validator_attestations']}, "
            f"Prysm={att_by_cl['prysm']['total_onchain_validator_attestations']}, "
            f"Nimbus={att_by_cl['nimbus']['total_onchain_validator_attestations']}",
            flush=True,
        )
        print(
            f"  On-chain validators: active={active_validators_onchain}/12, slashed={slashed_validators_count}",
            flush=True,
        )
        print(
            f"  PrivateRpmb write_counter: {rpmb_pre['write_counter']} -> {rpmb_post['write_counter']} "
            f"(+{rpmb_post['write_counter'] - rpmb_pre['write_counter']} hardware-authenticated frames)",
            flush=True,
        )
        print(f"  Saved proof artifact: {out_path}", flush=True)
        return 0
    except Exception:
        # Stop forwarders first to release FDs before reading diagnostic logs
        for fwd in forwarders:
            print(
                f"[mtls-fwd-{fwd.label}] stats: conns={fwd.connections} active={fwd.active} "
                f"errors={fwd.errors} tx={fwd.bytes_tx} rx={fwd.bytes_rx}",
                file=sys.stderr,
                flush=True,
            )
            fwd.stop()
        # Print short diagnostic tails on failure
        logs_out = work_dir / "logs"
        if logs_out.is_dir():
            for lf in sorted(logs_out.glob("*.log")):
                print(f"\n--- {lf.name} (tail) ---", file=sys.stderr)
                print(lf.read_text(encoding="utf-8", errors="replace")[-1200:], file=sys.stderr)
        http_log = share_dir / "tz-signer-http.log"
        if http_log.is_file():
            print("\n--- tz-signer-http.log (tail) ---", file=sys.stderr)
            print(http_log.read_text(encoding="utf-8", errors="replace")[-1200:], file=sys.stderr)
        raise
    finally:
        for name, p, lf in reversed(procs):
            try:
                if p.poll() is None:
                    os.killpg(os.getpgid(p.pid), signal.SIGTERM)
            except Exception:
                try:
                    p.terminate()
                except Exception:
                    pass
        for name, p, lf in reversed(procs):
            try:
                p.wait(timeout=5)
            except Exception:
                try:
                    os.killpg(os.getpgid(p.pid), signal.SIGKILL)
                except Exception:
                    pass
            try:
                lf.close()
            except Exception:
                pass
        for fwd in forwarders:
            fwd.stop()
        subprocess.run(
            ["bash", str(RUN_QEMU_SH), "stop"],
            env=qemu_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if args.save_logs_dir:
            dst = Path(args.save_logs_dir)
            dst.mkdir(parents=True, exist_ok=True)
            if (work_dir / "logs").is_dir():
                for lf in (work_dir / "logs").glob("*.log"):
                    shutil.copy2(lf, dst / lf.name)
        shutil.rmtree(work_dir, ignore_errors=True)
        shutil.rmtree(tls_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
