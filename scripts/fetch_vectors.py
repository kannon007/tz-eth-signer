#!/usr/bin/env python3
"""Reproducible downloader and verifier for official Ethereum test vectors.

Downloads and verifies exact SHA-256 pinned official upstream archives:
  1. eth-clients/slashing-protection-interchange-tests v5.3.0 (38/38 EIP-3076 JSON tests)
  2. ethereum/bls12-381-tests v0.1.2 (98 official BLS12-381 JSON vectors)
  3. ethereum/consensus-specs v1.6.1 general.tar.gz (Altair BLS vectors)
  4. ethereum/consensus-specs v1.7.0-beta.6 mainnet.tar.gz (1,155 SSZ static cases, Phase0..Gloas)
  5. ethereum/remote-signing-api v1.4.0 (OpenAPI schemas & 18 signing request examples)
  6. ethereum/ercs ERCS/erc-2335.md (official EIP-2335 Scrypt & PBKDF2 keystore test vectors)

Usage:
  python scripts/fetch_vectors.py --verify   # Verify already-fetched local vectors
  python scripts/fetch_vectors.py            # Download (re-fetch) and verify all pinned archives
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VECTORS_DIR = REPO_ROOT / "test-vectors"

SOURCES = {
    "eip3076": {
        "repo": "eth-clients/slashing-protection-interchange-tests",
        "tag": "v5.3.0",
        "commit": "bb7900688eecd287d8723154faac6addb5e63336",
        "url": "https://github.com/eth-clients/slashing-protection-interchange-tests/archive/bb7900688eecd287d8723154faac6addb5e63336.tar.gz",
        "sha256": "f59908e927db1e5ceefec3a4d224cc6434b1a0e24eb5a57c8f31fc1b157cbfaf",
    },
    "bls12_381_tests": {
        "repo": "ethereum/bls12-381-tests",
        "tag": "v0.1.2",
        "url": "https://github.com/ethereum/bls12-381-tests/releases/download/v0.1.2/bls_tests_json.tar.gz",
        "sha256": "0dc1dfabfa7b3e0f8e8029f9cb2bb8733597526fa085b18f160d2c4eb0b448bc",
    },
    "consensus_v1_6_1_general": {
        "repo": "ethereum/consensus-specs",
        "tag": "v1.6.1",
        "url": "https://github.com/ethereum/consensus-specs/releases/download/v1.6.1/general.tar.gz",
        "sha256": "87898ba7a3fa16bc66b08c88b4ccab008833a517a7602cf421c6ce79734e07e9",
    },
    "consensus_v1_7_0_beta_6_mainnet": {
        "repo": "ethereum/consensus-specs",
        "tag": "v1.7.0-beta.6",
        "url": "https://github.com/ethereum/consensus-specs/releases/download/v1.7.0-beta.6/mainnet.tar.gz",
        "sha256": "196223aae66b96c35869c71e9f2d50c6c51e78777ad1bfc420ac0d54f3444ba3",
    },
    "remote_signing_api": {
        "repo": "ethereum/remote-signing-api",
        "tag": "v1.4.0",
        "url": "https://github.com/ethereum/remote-signing-api/archive/refs/tags/v1.4.0.tar.gz",
        "sha256": "7a48131182539c26b97addd411bfa342b9c64ab04824b50405601043048d509f",
    },
    "eip2335": {
        "repo": "ethereum/ercs",
        "commit": "be307c948f28897adb8f25afcc253c2c909de35d",
        "url": "https://raw.githubusercontent.com/ethereum/ercs/be307c948f28897adb8f25afcc253c2c909de35d/ERCS/erc-2335.md",
        "sha256": "c2eb0c9d06c403d73885299b33ae040fba1b71b5d8797ab3f6eac312ac216097",
    },
}

SSZ_TARGET_CONTAINERS = {
    "BeaconBlockHeader",
    "SignedBeaconBlockHeader",
    "AttestationData",
    "Attestation",
    "AggregateAndProof",
    "Checkpoint",
    "Fork",
    "ForkData",
    "SigningData",
    "DepositMessage",
    "DepositData",
    "Deposit",
    "Eth1Data",
    "ProposerSlashing",
    "AttesterSlashing",
    "IndexedAttestation",
    "VoluntaryExit",
    "SignedVoluntaryExit",
    "SyncAggregate",
    "SyncCommitteeMessage",
    "SyncAggregatorSelectionData",
    "SyncCommitteeContribution",
    "ContributionAndProof",
    "ExecutionPayloadBid",
    "ExecutionPayloadEnvelope",
    "ExecutionPayload",
    "ExecutionRequests",
    "PayloadAttestationData",
    "PayloadAttestationMessage",
    "ProposerPreferences",
    "BuilderRequestAuth",
    "ValidatorRegistrationV1",
}
FULL_BLOCK_FORKS = {"phase0", "altair"}
REQUIRED_FORKS = ("phase0", "altair", "bellatrix", "capella", "deneb", "electra", "fulu", "gloas")


class _HashReader:
    def __init__(self, stream):
        self.stream = stream
        self.hasher = hashlib.sha256()
        self.total = 0

    def read(self, n: int = -1) -> bytes:
        chunk = self.stream.read(n)
        if chunk:
            self.hasher.update(chunk)
            self.total += len(chunk)
        return chunk


def _fetch_bytes(url: str, expected_sha256: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "arm-tz-eth-signer-fetch-vectors/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = resp.read()
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected_sha256:
        raise RuntimeError(f"SHA-256 mismatch for {url}: expected {expected_sha256}, got {actual}")
    return data


def _safe_write(dest: Path, content: bytes, root: Path = VECTORS_DIR) -> None:
    resolved = dest.resolve()
    root_resolved = root.resolve()
    if resolved == root_resolved or not resolved.is_relative_to(root_resolved):
        raise RuntimeError(f"Path traversal blocked: {dest}")
    resolved.parent.mkdir(parents=True, exist_ok=True)
    resolved.write_bytes(content)


def _promote_staged_dir(stage_dir: Path, out_dir: Path) -> None:
    """Atomically replaces `out_dir` with verified `stage_dir` contents (CR2-09)."""
    resolved_out = out_dir.resolve()
    vectors_root = VECTORS_DIR.resolve()
    if resolved_out == vectors_root or not resolved_out.is_relative_to(vectors_root):
        raise RuntimeError(f"Refusing to overwrite path outside VECTORS_DIR: {out_dir}")
    if resolved_out.exists():
        shutil.rmtree(resolved_out)
    resolved_out.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(stage_dir, resolved_out)


def fetch_eip3076() -> None:
    src = SOURCES["eip3076"]
    print(f"[fetch] EIP-3076 {src['tag']} ({src['commit'][:12]})...")
    raw = _fetch_bytes(src["url"], src["sha256"])
    out_dir = VECTORS_DIR / "eip3076"
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        for m in tf.getmembers():
            if not m.isfile():
                continue
            rel = "/".join(m.name.split("/")[1:])
            if rel.startswith("tests/generated/") and rel.endswith(".json"):
                _safe_write(out_dir / os.path.basename(rel), tf.extractfile(m).read())
            elif rel in ("README.md", "schema.json"):
                _safe_write(out_dir / rel, tf.extractfile(m).read())


def fetch_remote_signing_api() -> None:
    src = SOURCES["remote_signing_api"]
    print(f"[fetch] remote-signing-api {src['tag']}...")
    raw = _fetch_bytes(src["url"], src["sha256"])
    out_dir = VECTORS_DIR / "remote-signing-api-v1.4.0"
    keep = {
        "remote-signing-oapi.yaml",
        "signing/schemas.yaml",
        "signing/paths/sign.yaml",
        "signing/paths/public_keys.yaml",
        "LICENSE",
        "README.md",
    }
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        for m in tf.getmembers():
            if not m.isfile():
                continue
            rel = "/".join(m.name.split("/")[1:])
            if rel in keep:
                _safe_write(out_dir / rel, tf.extractfile(m).read())


def fetch_bls12_381_tests() -> None:
    src = SOURCES["bls12_381_tests"]
    print(f"[fetch] bls12-381-tests {src['tag']}...")
    raw = _fetch_bytes(src["url"], src["sha256"])
    out_dir = VECTORS_DIR / "bls12-381-tests-v0.1.2"
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        for m in tf.getmembers():
            if not m.isfile():
                continue
            rel = m.name.lstrip("./")
            _safe_write(out_dir / rel, tf.extractfile(m).read())


def fetch_consensus_general() -> None:
    src = SOURCES["consensus_v1_6_1_general"]
    print(f"[fetch] consensus-specs {src['tag']} general.tar.gz (streaming BLS)...")
    req = urllib.request.Request(src["url"], headers={"User-Agent": "arm-tz-eth-signer-fetch-vectors/1.0"})
    out_dir = VECTORS_DIR / "consensus-spec-tests" / "v1.6.1" / "general"
    with tempfile.TemporaryDirectory(prefix="tz_vectors_general_") as tmpd:
        stage_root = Path(tmpd)
        with urllib.request.urlopen(req, timeout=180) as resp:
            hr = _HashReader(resp)
            with tarfile.open(fileobj=hr, mode="r|gz") as tf:
                for m in tf:
                    if not m.isfile() or "/bls/" not in m.name:
                        continue
                    rel = m.name[len("tests/general/"):] if m.name.startswith("tests/general/") else m.name
                    f = tf.extractfile(m)
                    if f is not None:
                        _safe_write(stage_root / rel, f.read(), root=stage_root)
            while hr.read(65536):
                pass
        actual = hr.hasher.hexdigest()
        if actual != src["sha256"]:
            raise RuntimeError(f"SHA-256 mismatch for general.tar.gz: expected {src['sha256']}, got {actual}")
        _promote_staged_dir(stage_root, out_dir)


def fetch_consensus_mainnet() -> None:
    src = SOURCES["consensus_v1_7_0_beta_6_mainnet"]
    print(f"[fetch] consensus-specs {src['tag']} mainnet.tar.gz (streaming ssz_static)...")
    req = urllib.request.Request(src["url"], headers={"User-Agent": "arm-tz-eth-signer-fetch-vectors/1.0"})
    out_dir = VECTORS_DIR / "consensus-spec-tests" / "v1.7.0-beta.6" / "mainnet"
    with tempfile.TemporaryDirectory(prefix="tz_vectors_mainnet_") as tmpd:
        stage_root = Path(tmpd)
        with urllib.request.urlopen(req, timeout=300) as resp:
            hr = _HashReader(resp)
            with tarfile.open(fileobj=hr, mode="r|gz") as tf:
                for m in tf:
                    if not m.isfile():
                        continue
                    parts = m.name.split("/")
                    if len(parts) >= 5 and parts[0] == "tests" and parts[1] == "mainnet" and parts[3] == "ssz_static":
                        fork, ctype = parts[2], parts[4]
                        if (
                            fork in REQUIRED_FORKS
                            and not m.name.endswith(".ssz_snappy")
                            and (
                                (ctype in SSZ_TARGET_CONTAINERS)
                                or (ctype in ("BeaconBlock", "BeaconBlockBody") and fork in FULL_BLOCK_FORKS)
                            )
                        ):
                            f = tf.extractfile(m)
                            if f is not None:
                                _safe_write(stage_root / "/".join(parts[2:]), f.read(), root=stage_root)
            while hr.read(65536):
                pass
        actual = hr.hasher.hexdigest()
        if actual != src["sha256"]:
            raise RuntimeError(f"SHA-256 mismatch for mainnet.tar.gz: expected {src['sha256']}, got {actual}")
        _promote_staged_dir(stage_root, out_dir)


def fetch_eip2335() -> None:
    src = SOURCES["eip2335"]
    print(f"[fetch] EIP-2335 ({src['commit'][:12]})...")
    raw = _fetch_bytes(src["url"], src["sha256"])
    text = raw.decode("utf-8")
    blocks = re.findall(r"```json\s*(\{.*?\})\s*```", text, flags=re.S)
    out_dir = VECTORS_DIR / "eip2335"
    _safe_write(out_dir / "erc-2335.md", raw)
    found = {}
    for b in blocks:
        obj = json.loads(b)
        kdf = obj.get("crypto", {}).get("kdf", {}).get("function")
        if kdf in ("scrypt", "pbkdf2"):
            found[kdf] = obj
            _safe_write(out_dir / f"{kdf}.json", (json.dumps(obj, indent=2) + "\n").encode("utf-8"))
    if set(found.keys()) != {"scrypt", "pbkdf2"}:
        raise RuntimeError(f"Expected scrypt & pbkdf2 vectors in erc-2335.md, got {sorted(found.keys())}")
    meta = {
        "source_repo": src["repo"],
        "commit": src["commit"],
        "sha256": src["sha256"],
        "password_unicode": "\U0001d531\U0001d522\U0001d530\U0001d531\U0001d52d\U0001d51e\U0001d530\U0001d530\U0001d534\U0001d52c\U0001d52f\U0001d521\U0001f511",
        "password_nfkd_utf8_hex": "0x7465737470617373776f7264f09f9491",
        "expected_secret_hex": "0x000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
        "expected_pubkey_hex": "0x9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07",
    }
    _safe_write(out_dir / "vectors_meta.json", (json.dumps(meta, indent=2) + "\n").encode("utf-8"))


def verify_local() -> int:
    errors = []

    eip_files = [
        p for p in glob.glob(str(VECTORS_DIR / "eip3076" / "*.json"))
        if os.path.basename(p) != "schema.json"
    ]
    if len(eip_files) != 38:
        errors.append(f"EIP-3076: expected 38 JSON tests, found {len(eip_files)}")

    bls_files = glob.glob(str(VECTORS_DIR / "bls12-381-tests-v0.1.2" / "*" / "*.json"))
    if len(bls_files) != 98:
        errors.append(f"bls12-381-tests v0.1.2: expected 98 JSON vectors, found {len(bls_files)}")

    altair_bls = glob.glob(
        str(VECTORS_DIR / "consensus-spec-tests" / "v1.6.1" / "general" / "altair" / "bls" / "*" / "bls" / "*" / "data.yaml")
    )
    if len(altair_bls) != 20:
        errors.append(f"Altair BLS (v1.6.1): expected 20 cases, found {len(altair_bls)}")

    ssz_total = 0
    for fork in REQUIRED_FORKS:
        cases = glob.glob(
            str(VECTORS_DIR / "consensus-spec-tests" / "v1.7.0-beta.6" / "mainnet" / fork / "ssz_static" / "*" / "*" / "*" / "roots.yaml")
        )
        if not cases:
            errors.append(f"SSZ static ({fork}): 0 cases found")
        ssz_total += len(cases)

    for rel in [
        "remote-signing-api-v1.4.0/signing/paths/sign.yaml",
        "remote-signing-api-v1.4.0/signing/schemas.yaml",
        "remote-signing-api-v1.4.0/signing/paths/public_keys.yaml",
        "eip2335/scrypt.json",
        "eip2335/pbkdf2.json",
        "eip2335/vectors_meta.json",
        "MANIFEST.json",
    ]:
        if not (VECTORS_DIR / rel).is_file():
            errors.append(f"Missing required file: test-vectors/{rel}")

    if errors:
        for e in errors:
            print(f"[FAIL] {e}", file=sys.stderr)
        return 1

    print(
        f"[OK] Official test vectors verified: "
        f"EIP-3076={len(eip_files)}/38, "
        f"EIP-2335=2/2 (scrypt+pbkdf2), "
        f"BLS12-381={len(bls_files)}+Altair={len(altair_bls)}, "
        f"SSZ_static={ssz_total} cases across {len(REQUIRED_FORKS)} required forks (Phase0..Gloas), "
        f"remote-signing-api=v1.4.0"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="Only verify existing local test vectors")
    args = parser.parse_args()

    if not args.verify:
        VECTORS_DIR.mkdir(parents=True, exist_ok=True)
        fetch_eip3076()
        fetch_remote_signing_api()
        fetch_bls12_381_tests()
        fetch_consensus_general()
        fetch_consensus_mainnet()
        fetch_eip2335()

    return verify_local()


if __name__ == "__main__":
    sys.exit(main())
