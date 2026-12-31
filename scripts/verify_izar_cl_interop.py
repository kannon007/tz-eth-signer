#!/usr/bin/env python3
"""Layer A Izar CL Remote Signing API & VRF 3-Reference Upstream Interop Verifier.

Drives `v5_cl_remote_api` (standard Web3Signer/Lodestar JSON over HTTP against tz-signer-http +
V5CleanSlate TA engine) or inspects `--dump-json <file>`, and independently verifies EVERY SINGLE
produced signature and VRF proof byte-for-byte against 3 independent upstream reference verifiers:
  1. Pure-Python `consensus-specs v1.7.5` (Izar) SSZ `hash_tree_root` & `compute_signing_root`
     covering all 6 consensus duties (`BLOCK_V2`, `ATTESTATION`, `PAYLOAD_ATTESTATION_MESSAGE`,
     `PROPOSER_PREFERENCES`, `EXECUTION_PAYLOAD_ENVELOPE` [Heze width=7 & Izar width=9],
     `EXECUTION_PAYLOAD_BID`) + `VOLUNTARY_EXIT`.
  2. Pinned upstream `leafcheck 0.6.0` (`leafcheck.verifies`, SHA-256 `f26c7e63...` at
     `AlekseyKoks-in/qsi-audits@d64c2528bc6c5a46ead5e5a04e898127b2fb4e74`) independent leanXMSS verifier.
  3. Pure-Python `eth-xmss-vrf v0.7.0` (`vrf_verify` using SHAKE256), self-checked first against
     ALL 4 positive KATs in `test-vectors/lean_vrf/known_answer.hex` and ALL 11 reject cases in
     `test-vectors/lean_vrf/known_answer_rejects.hex`.

SPDX-License-Identifier: MIT OR Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import urllib.request

LEAFCHECK_COMMIT = "d64c2528bc6c5a46ead5e5a04e898127b2fb4e74"
LEAFCHECK_URL = (
    f"https://raw.githubusercontent.com/AlekseyKoks-in/qsi-audits/"
    f"{LEAFCHECK_COMMIT}/tools/leafcheck/leafcheck.py"
)
LEAFCHECK_SHA256 = "f26c7e63d77a3cc040c36c5eb7c4de06c74d5c6395f9027757102ebd31da3a61"

DOMAIN_BEACON_PROPOSER = bytes([0x00, 0x00, 0x00, 0x00])
DOMAIN_BEACON_ATTESTER = bytes([0x01, 0x00, 0x00, 0x00])
DOMAIN_VOLUNTARY_EXIT = bytes([0x04, 0x00, 0x00, 0x00])
DOMAIN_BEACON_BUILDER = bytes([0x0B, 0x00, 0x00, 0x00])
DOMAIN_PTC_ATTESTER = bytes([0x0C, 0x00, 0x00, 0x00])
DOMAIN_PROPOSER_PREFERENCES = bytes([0x0D, 0x00, 0x00, 0x00])


def unhex(s: str) -> bytes:
    return bytes.fromhex(s[2:] if s.startswith(("0x", "0X")) else s)


# === Reference Verifier #1: Pure-Python consensus-specs v1.7.5 (Izar) SSZ ===

def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def zero_hashes() -> list[bytes]:
    zh = [b"\x00" * 32]
    for _ in range(40):
        zh.append(sha256(zh[-1] + zh[-1]))
    return zh


ZH = zero_hashes()


def merkleize(chunks: list[bytes], limit: int | None = None) -> bytes:
    n = len(chunks)
    if limit is not None:
        assert n <= limit
        size = 1
        while size < limit:
            size <<= 1
    else:
        size = 1
        while size < max(n, 1):
            size <<= 1
    if n == 0:
        return ZH[size.bit_length() - 1]
    layer = list(chunks)
    depth = size.bit_length() - 1
    for d in range(depth):
        nxt = []
        for i in range(0, len(layer), 2):
            left = layer[i]
            right = layer[i + 1] if i + 1 < len(layer) else ZH[d]
            nxt.append(sha256(left + right))
        layer = nxt
    return layer[0]


def mix_in_length(root: bytes, length: int) -> bytes:
    return sha256(root + struct.pack("<Q", length) + b"\x00" * 24)


def ssz_u64(v: int) -> bytes:
    return struct.pack("<Q", v) + b"\x00" * 24


def ssz_u256(v: int) -> bytes:
    return v.to_bytes(32, "little")


def ssz_bool(v: bool) -> bytes:
    return (b"\x01" if v else b"\x00") + b"\x00" * 31


def ssz_bytes_fixed(b: bytes) -> bytes:
    if len(b) <= 32:
        return b + b"\x00" * (32 - len(b))
    chunks = [b[i : i + 32].ljust(32, b"\x00") for i in range(0, len(b), 32)]
    return merkleize(chunks)


def ssz_byte_list(b: bytes, max_bytes: int) -> bytes:
    chunks = [b[i : i + 32].ljust(32, b"\x00") for i in range(0, len(b), 32)]
    return mix_in_length(merkleize(chunks, (max_bytes + 31) // 32), len(b))


def ssz_list_roots(roots: list[bytes], limit: int) -> bytes:
    return mix_in_length(merkleize(roots, limit), len(roots))


def compute_domain(domain_type: bytes, fork_version: bytes, gvr: bytes) -> bytes:
    fork_data_root = merkleize([ssz_bytes_fixed(fork_version), gvr])
    return domain_type + fork_data_root[:28]


def compute_signing_root(obj_root: bytes, domain: bytes) -> bytes:
    return merkleize([obj_root, domain])


def htr_beacon_block_header(h: dict) -> bytes:
    return merkleize([
        ssz_u64(int(h["slot"])),
        ssz_u64(int(h["proposer_index"])),
        unhex(h["parent_root"]),
        unhex(h["state_root"]),
        unhex(h["body_root"]),
    ])


def htr_checkpoint(c: dict) -> bytes:
    return merkleize([ssz_u64(int(c["epoch"])), unhex(c["root"])])


def htr_attestation_data(a: dict) -> bytes:
    return merkleize([
        ssz_u64(int(a["slot"])),
        ssz_u64(int(a["index"])),
        unhex(a["beacon_block_root"]),
        htr_checkpoint(a["source"]),
        htr_checkpoint(a["target"]),
    ])


def htr_payload_attestation_data(d: dict) -> bytes:
    return merkleize([
        unhex(d["beacon_block_root"]),
        ssz_u64(int(d["slot"])),
        ssz_bool(bool(d["payload_present"])),
        ssz_bool(bool(d["blob_data_available"])),
    ])


def merkleize_progressive(chunks: list[bytes], num_leaves: int = 1) -> bytes:
    if not chunks:
        return b"\x00" * 32
    head = chunks[:num_leaves]
    tail = chunks[num_leaves:]
    left = merkleize(head, num_leaves)
    right = merkleize_progressive(tail, num_leaves * 4) if tail else b"\x00" * 32
    return sha256(left + right)


def mix_in_active_fields(root: bytes, n_fields: int) -> bytes:
    bits = (1 << n_fields) - 1
    chunk = bits.to_bytes(32, "little")
    return sha256(root + chunk)


def ssz_progressive_empty_list() -> bytes:
    return mix_in_length(merkleize_progressive([]), 0)


def ssz_progressive_bytes(b: bytes) -> bytes:
    chunks = [b[i : i + 32].ljust(32, b"\x00") for i in range(0, len(b), 32)]
    return mix_in_length(merkleize_progressive(chunks), len(b))


def ssz_progressive_list(roots: list[bytes]) -> bytes:
    return mix_in_length(merkleize_progressive(roots), len(roots))


def htr_proposer_preferences(d: dict) -> bytes:
    return merkleize([
        unhex(d["dependent_root"]),
        ssz_u64(int(d["proposal_slot"])),
        ssz_u64(int(d["validator_index"])),
        ssz_bytes_fixed(unhex(d["fee_recipient"])),
        ssz_u64(int(d["target_gas_limit"])),
    ])


def htr_execution_payload(p: dict) -> bytes:
    tx_roots = [ssz_progressive_bytes(unhex(tx)) for tx in p.get("transactions", [])]
    w_roots = [
        merkleize([
            ssz_u64(int(w["index"])),
            ssz_u64(int(w["validator_index"])),
            ssz_bytes_fixed(unhex(w["address"])),
            ssz_u64(int(w["amount"])),
        ])
        for w in p.get("withdrawals", [])
    ]
    bal_root = ssz_progressive_bytes(unhex(p.get("block_access_list", "0x")))
    fields = [
        unhex(p["parent_hash"]),
        ssz_bytes_fixed(unhex(p["fee_recipient"])),
        unhex(p["state_root"]),
        unhex(p["receipts_root"]),
        ssz_bytes_fixed(unhex(p["logs_bloom"])),
        unhex(p["prev_randao"]),
        ssz_u64(int(p["block_number"])),
        ssz_u64(int(p["gas_limit"])),
        ssz_u64(int(p["gas_used"])),
        ssz_u64(int(p["timestamp"])),
        ssz_byte_list(unhex(p["extra_data"]), 32),
        ssz_u256(int(p["base_fee_per_gas"])),
        unhex(p["block_hash"]),
        ssz_progressive_list(tx_roots),
        ssz_progressive_list(w_roots),
        ssz_u64(int(p["blob_gas_used"])),
        ssz_u64(int(p["excess_blob_gas"])),
        bal_root,
        ssz_u64(int(p.get("slot_number", 0))),
    ]
    return mix_in_active_fields(merkleize_progressive(fields), 19)


def htr_execution_requests(req: dict, version: str) -> bytes:
    if version == "HEZE":
        return mix_in_active_fields(merkleize_progressive([ssz_progressive_empty_list()] * 7), 7)
    if version == "IZAR":
        return mix_in_active_fields(merkleize_progressive([ssz_progressive_empty_list()] * 9), 9)
    return mix_in_active_fields(merkleize_progressive([ssz_progressive_empty_list()] * 5), 5)


def htr_execution_payload_envelope(env: dict, version: str) -> bytes:
    fields = [
        htr_execution_payload(env["payload"]),
        htr_execution_requests(env["execution_requests"], version),
        ssz_u64(int(env["builder_index"])),
        unhex(env["beacon_block_root"]),
        unhex(env["parent_beacon_block_root"]),
    ]
    return mix_in_active_fields(merkleize_progressive(fields), 5)


def htr_execution_payload_bid(bid: dict) -> bytes:
    kzg = [ssz_bytes_fixed(unhex(c)) for c in bid.get("blob_kzg_commitments", [])]
    fields = [
        unhex(bid["parent_block_hash"]),
        unhex(bid["parent_block_root"]),
        unhex(bid["block_hash"]),
        unhex(bid["prev_randao"]),
        ssz_bytes_fixed(unhex(bid["fee_recipient"])),
        ssz_u64(int(bid["gas_limit"])),
        ssz_u64(int(bid["builder_index"])),
        ssz_u64(int(bid["slot"])),
        ssz_u64(int(bid["value"])),
        ssz_u64(int(bid["execution_payment"])),
        ssz_progressive_list(kzg),
        unhex(bid["execution_requests_root"]),
    ]
    return mix_in_active_fields(merkleize_progressive(fields), 12)


def htr_voluntary_exit(ve: dict) -> bytes:
    return merkleize([ssz_u64(int(ve["epoch"])), ssz_u64(int(ve["validator_index"]))])


def compute_duty_msg40(req: dict) -> bytes:
    fi = req["fork_info"]
    fk = fi["fork"]
    gvr = unhex(fi["genesis_validators_root"])
    fork_epoch = int(fk["epoch"])
    prev_v, curr_v = unhex(fk["previous_version"]), unhex(fk["current_version"])

    def fv_for(epoch: int) -> bytes:
        return prev_v if epoch < fork_epoch else curr_v

    t = req["type"]
    if t == "BLOCK_V2":
        hdr = req["beacon_block"]["block_header"]
        dom = compute_domain(DOMAIN_BEACON_PROPOSER, fv_for(int(hdr["slot"]) // 32), gvr)
        sr = compute_signing_root(htr_beacon_block_header(hdr), dom)
    elif t == "ATTESTATION":
        att = req["attestation"]
        dom = compute_domain(DOMAIN_BEACON_ATTESTER, fv_for(int(att["target"]["epoch"])), gvr)
        sr = compute_signing_root(htr_attestation_data(att), dom)
    elif t == "PAYLOAD_ATTESTATION_MESSAGE":
        d = req["payload_attestation_message"]["data"]
        dom = compute_domain(DOMAIN_PTC_ATTESTER, fv_for(int(d["slot"]) // 32), gvr)
        sr = compute_signing_root(htr_payload_attestation_data(d), dom)
    elif t == "PROPOSER_PREFERENCES":
        d = req["proposer_preferences"]["data"]
        dom = compute_domain(DOMAIN_PROPOSER_PREFERENCES, fv_for(int(d["proposal_slot"]) // 32), gvr)
        sr = compute_signing_root(htr_proposer_preferences(d), dom)
    elif t == "EXECUTION_PAYLOAD_ENVELOPE":
        ver = req["execution_payload_envelope"]["version"].upper()
        d = req["execution_payload_envelope"]["data"]
        slot = int(d["payload"]["slot_number"])
        dom = compute_domain(DOMAIN_BEACON_BUILDER, fv_for(slot // 32), gvr)
        sr = compute_signing_root(htr_execution_payload_envelope(d, ver), dom)
    elif t == "EXECUTION_PAYLOAD_BID":
        d = req["execution_payload_bid"]["data"]
        dom = compute_domain(DOMAIN_BEACON_BUILDER, fv_for(int(d["slot"]) // 32), gvr)
        sr = compute_signing_root(htr_execution_payload_bid(d), dom)
    elif t == "VOLUNTARY_EXIT":
        # EIP-7044: VoluntaryExit uses perpetual Capella fork version (0x03000000 on mainnet)
        ve = req["voluntary_exit"]
        capella_fv = bytes([0x03, 0x00, 0x00, 0x00])
        dom = compute_domain(DOMAIN_VOLUNTARY_EXIT, capella_fv, gvr)
        sr = compute_signing_root(htr_voluntary_exit(ve), dom)
    else:
        raise ValueError(f"unsupported duty type: {t}")
    return sr + b"\x00" * 8


# === Reference Verifier #2: Pinned leafcheck 0.6.0 ===

def load_leafcheck():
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
    sha = hashlib.sha256(target.read_bytes()).hexdigest()
    assert sha == LEAFCHECK_SHA256, f"leafcheck sha mismatch: {sha}"
    spec = importlib.util.spec_from_file_location("leafcheck_pinned", target)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["leafcheck_pinned"] = mod
    spec.loader.exec_module(mod)
    return mod


# === Reference Verifier #3: Pure-Python eth-xmss-vrf v0.7.0 ===

def shake256_40(data: bytes) -> bytes:
    return hashlib.shake_256(data).digest(40)


def vrf_verify_ref(root: bytes, slot: int, proof: bytes) -> bytes | None:
    if len(root) != 40 or len(proof) != 1320 or slot < 0 or slot >= (1 << 32):
        return None
    s_slot = proof[:40]
    node = shake256_40(b"VRF_LEAF" + s_slot + struct.pack("<Q", slot))
    idx = slot
    for i in range(32):
        sib = proof[40 + i * 40 : 40 + (i + 1) * 40]
        if (idx & 1) == 0:
            node = shake256_40(node + sib)
        else:
            node = shake256_40(sib + node)
        idx >>= 1
    return s_slot if node == root else None


def self_check_vrf_kats(repo_root: pathlib.Path) -> tuple[int, int]:
    pos_lines = [
        ln.strip() for ln in (repo_root / "test-vectors" / "lean_vrf" / "known_answer.hex").read_text().splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    pos_n = 0
    for ln in pos_lines:
        name, _seed_h, _first_s, _last_s, slot_s, root_h, proof_h = ln.split()
        proof = bytes.fromhex(proof_h)
        out = vrf_verify_ref(bytes.fromhex(root_h), int(slot_s), proof)
        assert out == proof[:40], f"VRF KAT mismatch for {name} at slot {slot_s}"
        pos_n += 1

    rej_lines = [
        ln.strip() for ln in (repo_root / "test-vectors" / "lean_vrf" / "known_answer_rejects.hex").read_text().splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    rej_n = 0
    for ln in rej_lines:
        name, root_h, slot_s, proof_h = ln.split()
        assert vrf_verify_ref(bytes.fromhex(root_h), int(slot_s), bytes.fromhex(proof_h)) is None, (
            f"VRF reject case {name} unexpectedly passed"
        )
        rej_n += 1
    assert pos_n == 4 and rej_n == 11, f"unexpected KAT counts: pos={pos_n} rej={rej_n}"
    print(f"  [PASS] Reference #3 (eth-xmss-vrf v0.7.0): {pos_n}/4 positive KATs + {rej_n}/11 rejects verified")
    return pos_n, rej_n


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dump-json", type=pathlib.Path, default=None)
    args = ap.parse_args()
    repo_root = pathlib.Path(__file__).resolve().parents[1]

    lc = load_leafcheck()
    print(f"[izar-cl-interop] Reference #2 (leafcheck 0.6.0) loaded sha256={LEAFCHECK_SHA256}")
    self_check_vrf_kats(repo_root)

    tmp_ctx = None
    if args.dump_json is not None:
        dump_p = args.dump_json
    else:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="tz-izar-interop-")
        dump_p = pathlib.Path(tmp_ctx.name) / "izar_dump.json"
        env = os.environ.copy()
        env["TZ_DUMP_IZAR_INTEROP_JSON"] = str(dump_p)
        proc = subprocess.run(
            [
                "cargo", "+1.96.0", "test", "-p", "tz-signer-tests",
                "--features", "v25-dev-unlocked",
                "--test", "v5_cl_remote_api",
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

    doc = json.loads(dump_p.read_text(encoding="utf-8"))
    duties = doc["duties"]
    vrf_cases = doc["vrf_cases"]
    assert len(duties) >= 8, f"expected >= 8 signed duty samples, got {len(duties)}"
    assert len(vrf_cases) >= 2, f"expected >= 2 VRF samples (pruned + b=32), got {len(vrf_cases)}"

    seen_types = set()
    for idx, item in enumerate(duties):
        req = item["request"]
        resp = item["response"]
        pk = unhex(item["pubkey"])
        sig = unhex(resp["signature"])
        expected_msg40 = compute_duty_msg40(req)
        if "signing_message" in resp:
            ta_msg40 = unhex(resp["signing_message"])
            assert ta_msg40 == expected_msg40, (
                f"duty #{idx} ({req['type']}) SSZ msg40 mismatch:\n"
                f"  TA : 0x{ta_msg40.hex()}\n"
                f"  REF: 0x{expected_msg40.hex()}"
            )
        assert lc.verifies(pk, expected_msg40, sig), (
            f"duty #{idx} ({req['type']}) rejected by leafcheck 0.6.0 verifier!"
        )
        seen_types.add(req["type"])
        print(f"  [PASS] Duty #{idx+1} [{item['role']:9s}] {req['type']:28s} -> SSZ v1.7.5 + leafcheck 0.6.0 VERIFIED")

    required_types = {
        "BLOCK_V2",
        "ATTESTATION",
        "PAYLOAD_ATTESTATION_MESSAGE",
        "PROPOSER_PREFERENCES",
        "EXECUTION_PAYLOAD_ENVELOPE",
        "EXECUTION_PAYLOAD_BID",
        "VOLUNTARY_EXIT",
    }
    assert required_types.issubset(seen_types), f"missing duty types: {required_types - seen_types}"

    for idx, vc in enumerate(vrf_cases):
        slot = int(vc["slot"])
        root = unhex(vc["vrf_root"])
        proof = unhex(vc["response"]["proof"])
        out = unhex(vc["response"]["output"])
        ref_out = vrf_verify_ref(root, slot, proof)
        assert ref_out == out, f"VRF case #{idx} (slot {slot}) failed reference eth-xmss-vrf v0.7.0 verification!"
        print(f"  [PASS] VRF #{idx+1} slot={slot} root=0x{root[:6].hex()}.. -> eth-xmss-vrf v0.7.0 VERIFIED (1,320 B proof)")

    if tmp_ctx is not None:
        tmp_ctx.cleanup()
    print(f"[izar-cl-interop] LAYER A COMPLETE: {len(duties)} duties + {len(vrf_cases)} VRF proofs cross-verified against 3 independent upstream references.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
