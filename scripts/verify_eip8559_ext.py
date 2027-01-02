#!/usr/bin/env python3
"""Automated verifier for EIP-8559 Hardware Handover Extension & upstream leafcheck 0.6.0.

Validates Draft 2020-12 schema + built-in bounds, canonical used_leaf_ranges, duplicate-pubkey
and source_frozen <-> handover_attestation coupling, transfer_id / H_handover SHA-256 digests
with constant-time hmac.compare_digest, external trust pins, optee-rpmb-v5 AnchorV5 receipts,
RFC 8032 Ed25519 (cryptography or pure-Python fallback), and `--leafcheck` 0.6.0 compatibility.

SPDX-License-Identifier: MIT OR Apache-2.0
"""
from __future__ import annotations

import argparse, copy, hashlib, hmac, importlib.metadata, json, os, pathlib, re
import shutil, struct, subprocess, sys, tempfile, urllib.request
from dataclasses import dataclass, field
from typing import Any

try:
    import jsonschema  # type: ignore
except ImportError:
    jsonschema = None

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as _CryptoEd25519Pub  # type: ignore
except ImportError:
    _CryptoEd25519Pub = None

U16_MAX, U32_MAX, U64_MAX = 65535, 4294967295, (1 << 64) - 1
UINT32_RE = re.compile(r"\A(0|[1-9][0-9]{0,9})\Z")
UINT64_RE = re.compile(r"\A(0|[1-9][0-9]{0,19})\Z")
HEX_EVEN_RE = re.compile(r"\A0x([0-9a-fA-F]{2})*\Z")

PUBKEY_BOUNDS, DEVICE_ID_BOUNDS, RECEIPT_BOUNDS = (32, U16_MAX), (16, U16_MAX), (1, U16_MAX)
HANDOVER_DOMAIN, TARGET_BIND_DOMAIN = b"EIP-8559-HANDOVER-V1", b"EIP-8559-TARGET-BIND-V1"
TZ_REVOKE_DOMAIN, TZ_UNBOUND_DOMAIN, ANCHOR_MAGIC = b"TZ-REVOKE-V5", b"TZ-EIP8559-UNBOUND-V5", b"TZAN"
SUPPORTED_PROFILES = {"optee-rpmb-v5", "aws-nitro-v1", "ledger-se-v1", "intel-tdx-sgx-v1"}

LEAFCHECK_COMMIT = "d64c2528bc6c5a46ead5e5a04e898127b2fb4e74"
LEAFCHECK_URL = f"https://raw.githubusercontent.com/AlekseyKoks-in/qsi-audits/{LEAFCHECK_COMMIT}/tools/leafcheck/leafcheck.py"
LEAFCHECK_VERSION = "0.6.0"
LEAFCHECK_SHA256 = "f26c7e63d77a3cc040c36c5eb7c4de06c74d5c6395f9027757102ebd31da3a61"

# Small-order Ed25519 torsion subgroup points rejected for device keys (RFC 8032 / ZIP-215).
_ED25519_SMALL_ORDER = tuple(bytes.fromhex(h) for h in (
    "01" + "00" * 31, "ec" + "ff" * 31, "00" * 32, "00" * 31 + "80",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
))
_P, _L = 2**255 - 19, 2**252 + 27742317777372353535851937790883648493
_D, _I = (-121665 * pow(121666, _P - 2, _P)) % _P, pow(2, (_P - 1) // 4, _P)


def _ed_xrecover(y: int) -> int | None:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    return None if (x * x - xx) % _P != 0 else (_P - x if x % 2 else x)


def _ed_decode(b: bytes) -> tuple[int, int, int, int] | None:
    if len(b) != 32:
        return None
    y_raw = int.from_bytes(b, "little")
    sign, y = (y_raw >> 255) & 1, y_raw & ((1 << 255) - 1)
    x = None if y >= _P else _ed_xrecover(y)
    if x is None or (x == 0 and sign == 1):
        return None
    x = _P - x if (x & 1) != sign else x
    return (x, y, 1, (x * y) % _P)


def _ed_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a, b = ((y1 - x1) * (y2 - x2)) % _P, ((y1 + x1) * (y2 + x2)) % _P
    c, d = (2 * _D * t1 * t2) % _P, (2 * z1 * z2) % _P
    e, f, g, h = (b - a) % _P, (d - c) % _P, (d + c) % _P, (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _ed_mul(pt: tuple[int, int, int, int], n: int) -> tuple[int, int, int, int]:
    res, addend = (0, 1, 1, 0), pt
    while n > 0:
        if n & 1:
            res = _ed_add(res, addend)
        addend, n = _ed_add(addend, addend), n >> 1
    return res


def _ed_encode(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    return (((y * zi) % _P) | ((((x * zi) % _P) & 1) << 255)).to_bytes(32, "little")


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _ed_xrecover(_BY)
assert _BX is not None
_B_PT = (_P - _BX if (_BX & 1) else _BX, _BY, 1, ((_P - _BX if (_BX & 1) else _BX) * _BY) % _P)


def verify_ed25519(pk: bytes, msg: bytes, sig: bytes) -> bool:
    """Strict RFC 8032 Ed25519 verification rejecting small-order keys & non-canonical S."""
    if len(pk) != 32 or len(sig) != 64 or any(hmac.compare_digest(pk, pt) for pt in _ED25519_SMALL_ORDER):
        return False
    a_pt, s = _ed_decode(pk), int.from_bytes(sig[32:], "little")
    if a_pt is None or s >= _L:
        return False
    if _CryptoEd25519Pub is not None:
        try:
            _CryptoEd25519Pub.from_public_bytes(pk).verify(sig, msg)
            return True
        except Exception:
            return False
    r_pt = _ed_decode(sig[:32])
    if r_pt is None:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(), "little") % _L
    return hmac.compare_digest(_ed_encode(_ed_mul(_B_PT, s)), _ed_encode(_ed_add(r_pt, _ed_mul(a_pt, k))))


class VerificationError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


@dataclass
class VerificationResult:
    ok: bool
    error_code: str | None = None
    error_detail: str | None = None
    warnings: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    digests: list[str] = field(default_factory=list)


def _req(cond: bool, code: str, detail: str) -> None:
    if not cond:
        raise VerificationError(code, detail)


def parse_hex(val: Any, name: str, exact_len: int | None = None, min_len: int = 1, max_len: int | None = None) -> bytes:
    _req(isinstance(val, str) and "\n" not in val and "\r" not in val and bool(HEX_EVEN_RE.fullmatch(val)),
         "INVALID_HEX", f"{name} must be 0x-prefixed even-length hex")
    n = (len(val) - 2) // 2
    _req((exact_len is None or n == exact_len) and n >= min_len and (max_len is None or n <= max_len),
         "INVALID_HEX_LENGTH", f"{name} invalid byte length {n}")
    return bytes.fromhex(val[2:])


def parse_uint_str(val: Any, name: str, max_val: int, rx: re.Pattern[str]) -> int:
    _req(isinstance(val, str) and "\n" not in val and "\r" not in val and bool(rx.fullmatch(val)),
         "INVALID_UINT_STRING", f"{name}={val!r} is not a canonical decimal uint string")
    n = int(val)
    _req(n <= max_val, "INVALID_UINT_STRING", f"{name}={val!r} exceeds max ({max_val})")
    return n


def validate_canonical_ranges(ranges_raw: Any) -> list[tuple[int, int]]:
    _req(isinstance(ranges_raw, list), "MISSING_REQUIRED_FIELD", "used_leaf_ranges must be a JSON array")
    parsed: list[tuple[int, int]] = []
    prev_first: int | None = None
    prev_last: int | None = None
    for idx, entry in enumerate(ranges_raw):
        _req(isinstance(entry, dict) and "first" in entry and "last" in entry,
             "MISSING_REQUIRED_FIELD", f"used_leaf_ranges[{idx}] missing first/last")
        extra = set(entry.keys()) - {"first", "last"}
        _req(not extra, "SCHEMA_VIOLATION", f"used_leaf_ranges[{idx}] unexpected keys: {sorted(extra)}")
        first = parse_uint_str(entry["first"], f"used_leaf_ranges[{idx}].first", U32_MAX, UINT32_RE)
        last = parse_uint_str(entry["last"], f"used_leaf_ranges[{idx}].last", U32_MAX, UINT32_RE)
        _req(first <= last, "INVALID_RANGE_ORDER", f"used_leaf_ranges[{idx}] has first ({first}) > last ({last})")
        if prev_last is not None and prev_first is not None:
            _req(prev_last != U32_MAX, "U32_MAX_TRAILING_RANGE", f"used_leaf_ranges[{idx}] follows u32::MAX")
            _req(first >= prev_first, "NON_CANONICAL_UNSORTED", f"used_leaf_ranges[{idx}].first ({first}) < {prev_first}")
            _req(first > prev_last, "NON_CANONICAL_OVERLAP", f"used_leaf_ranges[{idx}] overlaps [{prev_first}, {prev_last}]")
            _req((first - prev_last) >= 2, "NON_CANONICAL_ADJACENT", f"used_leaf_ranges[{idx}] adjacent to [{prev_first}, {prev_last}]")
        parsed.append((first, last))
        prev_first, prev_last = first, last
    return parsed


def compute_transfer_id(target_device_pk: bytes, target_nonce: bytes) -> bytes:
    return hashlib.sha256(
        TARGET_BIND_DOMAIN
        + struct.pack(">H", len(target_device_pk)) + target_device_pk
        + struct.pack(">H", len(target_nonce)) + target_nonce
    ).digest()


def compute_h_handover(
    *, profile: str, gvr: bytes, pubkey: bytes, ranges: list[tuple[int, int]],
    blocks: list[tuple[int, bytes | None]], attestations: list[tuple[int, int, bytes | None]],
    source_device_id: bytes, transfer_id: bytes | None, revocation_receipt: bytes,
) -> bytes:
    pb = profile.encode("utf-8")
    canon_blocks = sorted(set(blocks), key=lambda b: (b[0], 0 if b[1] is None else 1, b[1] or b""))
    canon_atts = sorted(set(attestations), key=lambda a: (a[0], a[1], 0 if a[2] is None else 1, a[2] or b""))
    h = hashlib.sha256()
    h.update(HANDOVER_DOMAIN + bytes([1, 6, 1]) + struct.pack(">H", len(pb)) + pb + gvr)
    h.update(struct.pack(">H", len(pubkey)) + pubkey + struct.pack(">I", len(ranges)))
    for first, last in ranges:
        h.update(struct.pack(">II", first, last))
    h.update(struct.pack(">I", len(canon_blocks)))
    for slot, sroot in canon_blocks:
        h.update(struct.pack(">Q", slot) + (b"\x00" if sroot is None else b"\x01" + sroot))
    h.update(struct.pack(">I", len(canon_atts)))
    for src, tgt, sroot in canon_atts:
        h.update(struct.pack(">QQ", src, tgt) + (b"\x00" if sroot is None else b"\x01" + sroot))
    h.update(struct.pack(">H", len(source_device_id)) + source_device_id)
    h.update(b"\x00" if transfer_id is None else b"\x01" + transfer_id)
    h.update(struct.pack(">I", len(revocation_receipt)) + revocation_receipt)
    return h.digest()


def compute_optee_revocation_receipt(
    source_init_id: bytes, source_anchor_gen: int, source_manifest_hash: bytes, transfer_id: bytes | None
) -> bytes:
    _req(source_anchor_gen >= 1, "INVALID_ANCHOR_GEN", "source_anchor_gen must be >= 1")
    prev = ANCHOR_MAGIC + struct.pack("<Q", source_anchor_gen) + source_manifest_hash + struct.pack("<I", 0)
    bind = transfer_id if transfer_id is not None else hashlib.sha256(
        TZ_UNBOUND_DOMAIN + source_init_id + struct.pack(">Q", source_anchor_gen) + source_manifest_hash
    ).digest()
    tomb = hashlib.sha256(TZ_REVOKE_DOMAIN + source_init_id + prev + bind).digest()
    return ANCHOR_MAGIC + struct.pack("<Q", 0) + tomb + struct.pack("<I", 1)


def verify_document(
    doc: Any, schema: dict[str, Any] | None = None, *,
    expected_gvr_hex: str | None = None, pinned_source_device_id_hex: str | None = None,
    local_target_device_pk_hex: str | None = None, allow_unbound: bool = False,
) -> VerificationResult:
    warnings, notes, digests = [], [], []
    try:
        _req(isinstance(doc, dict), "SCHEMA_VIOLATION", "Top-level document must be a JSON object")
        meta = doc.get("metadata")
        _req(isinstance(meta, dict), "MISSING_REQUIRED_FIELD", "Missing metadata object")
        _req(meta.get("interchange_format_version") == "6", "UNSUPPORTED_INTERCHANGE_VERSION", f"Expected '6', got {meta.get('interchange_format_version')!r}")
        gvr = parse_hex(meta.get("genesis_validators_root"), "metadata.genesis_validators_root", exact_len=32)
        if expected_gvr_hex is not None:
            exp_gvr = parse_hex(expected_gvr_hex, "expected_gvr", exact_len=32)
            _req(hmac.compare_digest(gvr, exp_gvr), "GVR_MISMATCH", f"gvr=0x{gvr.hex()[:16]}... != expected 0x{exp_gvr.hex()[:16]}...")
            notes.append("EXTERNAL_GVR_PIN_VERIFIED")

        pin_src = parse_hex(pinned_source_device_id_hex, "pinned_source_device_id", min_len=DEVICE_ID_BOUNDS[0], max_len=DEVICE_ID_BOUNDS[1]) if pinned_source_device_id_hex is not None else None
        pin_tgt = parse_hex(local_target_device_pk_hex, "local_target_device_pk", min_len=DEVICE_ID_BOUNDS[0], max_len=DEVICE_ID_BOUNDS[1]) if local_target_device_pk_hex is not None else None

        data = doc.get("data")
        _req(isinstance(data, list), "MISSING_REQUIRED_FIELD", "Missing data array")
        _req(bool(data) or (pin_src is None and pin_tgt is None), "UNVERIFIABLE_UNFROZEN_WITH_PIN", "External pin(s) supplied for empty data[]")

        seen: dict[bytes, list[tuple[int, bool]]] = {}
        for idx, item in enumerate(data):
            _req(isinstance(item, dict), "SCHEMA_VIOLATION", f"data[{idx}] must be an object")
            _req("pubkey" in item, "MISSING_REQUIRED_FIELD", f"data[{idx}] missing pubkey")
            pk_b = parse_hex(item["pubkey"], f"data[{idx}].pubkey", min_len=PUBKEY_BOUNDS[0], max_len=PUBKEY_BOUNDS[1])
            seen.setdefault(pk_b, []).append((idx, bool(item.get("source_frozen") is True)))
        for pk_b, occ in seen.items():
            if len(occ) > 1:
                _req(not any(f for _, f in occ), "DUPLICATE_PUBKEY_FROZEN", f"Duplicate frozen pubkey 0x{pk_b.hex()[:16]}...")
                warnings.append(f"DUPLICATE_PUBKEY_UNFROZEN_MERGE_REQUIRED:0x{pk_b.hex()[:16]}...")

        for idx, item in enumerate(data):
            for k in ("pubkey", "used_leaf_ranges", "signed_blocks", "signed_attestations"):
                _req(k in item, "MISSING_REQUIRED_FIELD", f"data[{idx}] missing '{k}'")
            pubkey = parse_hex(item["pubkey"], f"data[{idx}].pubkey", min_len=PUBKEY_BOUNDS[0], max_len=PUBKEY_BOUNDS[1])
            ranges = validate_canonical_ranges(item["used_leaf_ranges"])

            _req(isinstance(item["signed_blocks"], list), "SCHEMA_VIOLATION", f"data[{idx}].signed_blocks must be an array")
            blocks = []
            for bi, blk in enumerate(item["signed_blocks"]):
                _req(isinstance(blk, dict) and "slot" in blk, "MISSING_REQUIRED_FIELD", f"data[{idx}].signed_blocks[{bi}] missing slot")
                slot = parse_uint_str(blk["slot"], f"data[{idx}].signed_blocks[{bi}].slot", U64_MAX, UINT64_RE)
                sr = parse_hex(blk["signing_root"], f"data[{idx}].signed_blocks[{bi}].signing_root", exact_len=32) if "signing_root" in blk else None
                blocks.append((slot, sr))

            _req(isinstance(item["signed_attestations"], list), "SCHEMA_VIOLATION", f"data[{idx}].signed_attestations must be an array")
            attestations = []
            for ai, ae in enumerate(item["signed_attestations"]):
                _req(isinstance(ae, dict) and "source_epoch" in ae and "target_epoch" in ae, "MISSING_REQUIRED_FIELD", f"data[{idx}].signed_attestations[{ai}] missing epochs")
                se = parse_uint_str(ae["source_epoch"], f"data[{idx}].signed_attestations[{ai}].source_epoch", U64_MAX, UINT64_RE)
                te = parse_uint_str(ae["target_epoch"], f"data[{idx}].signed_attestations[{ai}].target_epoch", U64_MAX, UINT64_RE)
                _req(se <= te, "MALFORMED_FFG_ATTESTATION", f"source_epoch ({se}) > target_epoch ({te})")
                sr = parse_hex(ae["signing_root"], f"data[{idx}].signed_attestations[{ai}].signing_root", exact_len=32) if "signing_root" in ae else None
                attestations.append((se, te, sr))

            source_frozen = item.get("source_frozen", False)
            _req("source_frozen" not in item or isinstance(source_frozen, bool), "SCHEMA_VIOLATION", f"data[{idx}].source_frozen must be boolean")
            has_attest = "handover_attestation" in item
            _req(not (source_frozen and not has_attest), "FROZEN_WITHOUT_ATTESTATION", f"data[{idx}] source_frozen=true without handover_attestation")
            _req(not (not source_frozen and has_attest), "ATTESTATION_WITHOUT_FROZEN", f"data[{idx}] handover_attestation while source_frozen!=true")
            if not source_frozen:
                _req(pin_src is None and pin_tgt is None, "UNVERIFIABLE_UNFROZEN_WITH_PIN", f"data[{idx}] unfrozen with external device pin(s)")
                warnings.append("UNFROZEN_LEGACY_COMPAT")
                continue

            att = item["handover_attestation"]
            _req(isinstance(att, dict), "SCHEMA_VIOLATION", f"data[{idx}].handover_attestation must be an object")
            if expected_gvr_hex is None and pin_src is None and pin_tgt is None and "EXTERNAL_PINS_NOT_PROVIDED_OFFLINE_SELF_CONSISTENCY_ONLY" not in notes:
                notes.append("EXTERNAL_PINS_NOT_PROVIDED_OFFLINE_SELF_CONSISTENCY_ONLY")
            _req(att.get("attest_schema_version") == "1", "UNSUPPORTED_ATTEST_VERSION", f"attest_schema_version={att.get('attest_schema_version')!r}")
            profile = att.get("profile")
            _req(isinstance(profile, str) and profile in SUPPORTED_PROFILES, "UNSUPPORTED_PROFILE", f"profile={profile!r}")

            src_id = parse_hex(att.get("source_device_id"), f"data[{idx}].source_device_id", min_len=DEVICE_ID_BOUNDS[0], max_len=DEVICE_ID_BOUNDS[1])
            if pin_src is not None:
                _req(hmac.compare_digest(src_id, pin_src), "SOURCE_DEVICE_MISMATCH", f"source_device_id=0x{src_id.hex()[:16]}... != pinned")
                notes.append("EXTERNAL_SOURCE_DEVICE_PIN_VERIFIED")
            receipt = parse_hex(att.get("revocation_receipt"), f"data[{idx}].revocation_receipt", min_len=RECEIPT_BOUNDS[0], max_len=RECEIPT_BOUNDS[1])

            transfer_id: bytes | None = None
            if "target_binding" in att:
                tb = att["target_binding"]
                _req(isinstance(tb, dict), "SCHEMA_VIOLATION", "target_binding must be an object")
                tgt_pk = parse_hex(tb.get("target_device_pk"), "target_binding.target_device_pk", min_len=DEVICE_ID_BOUNDS[0], max_len=DEVICE_ID_BOUNDS[1])
                tgt_nonce = parse_hex(tb.get("target_nonce"), "target_binding.target_nonce", exact_len=32)
                claimed_tid = parse_hex(tb.get("transfer_id"), "target_binding.transfer_id", exact_len=32)
                _req(not hmac.compare_digest(tgt_nonce, b"\x00" * 32), "ZERO_TARGET_NONCE", "target_binding.target_nonce must be non-zero")
                _req(not hmac.compare_digest(tgt_pk, src_id), "SELF_TARGET_BINDING", "target_device_pk must differ from source_device_id")
                exp_tid = compute_transfer_id(tgt_pk, tgt_nonce)
                _req(hmac.compare_digest(claimed_tid, exp_tid), "TRANSFER_ID_MISMATCH", f"claimed 0x{claimed_tid.hex()} != computed 0x{exp_tid.hex()}")
                if pin_tgt is not None:
                    _req(hmac.compare_digest(tgt_pk, pin_tgt), "TARGET_DEVICE_MISMATCH", f"bundle bound to 0x{tgt_pk.hex()[:16]}..., expected local target")
                    notes.append("EXTERNAL_LOCAL_TARGET_PK_VERIFIED")
                transfer_id = claimed_tid
            else:
                _req(allow_unbound, "UNBOUND_NOT_ALLOWED", "target_binding absent without --allow-unbound")
                _req(pin_tgt is None, "TARGET_DEVICE_MISMATCH", "target_binding absent with --local-target-device-pk")
                warnings.append("UNBOUND_HANDOVER_WARNING")

            missing_pins = [n for n, v in (("expected_gvr", expected_gvr_hex), ("pinned_source_device_id", pin_src)) if v is None]
            if transfer_id is not None and pin_tgt is None:
                missing_pins.append("local_target_device_pk")
            if missing_pins and "EXTERNAL_PINS_NOT_PROVIDED_OFFLINE_SELF_CONSISTENCY_ONLY" not in notes:
                np = "EXTERNAL_PINS_PARTIAL_OMITTED:" + ",".join(missing_pins)
                if np not in notes:
                    notes.append(np)

            h_handover = compute_h_handover(
                profile=profile, gvr=gvr, pubkey=pubkey, ranges=ranges, blocks=blocks,
                attestations=attestations, source_device_id=src_id, transfer_id=transfer_id, revocation_receipt=receipt,
            )
            digests.append("0x" + h_handover.hex())

            ev = att.get("evidence")
            _req(isinstance(ev, dict) and bool(ev), "MISSING_REQUIRED_FIELD", "handover_attestation.evidence must be non-empty object")
            ev_digest = parse_hex(ev.get("handover_digest"), "evidence.handover_digest", exact_len=32)
            if profile == "optee-rpmb-v5":
                _req(len(src_id) == 32, "INVALID_HEX_LENGTH", "optee-rpmb-v5 source_device_id must be 32B Ed25519 pk")
                _req(len(receipt) == 48, "REVOCATION_RECEIPT_MISMATCH", "optee-rpmb-v5 revocation_receipt must be 48B AnchorV5")
                init_id = parse_hex(ev.get("source_init_id"), "evidence.source_init_id", exact_len=32)
                gen = parse_uint_str(ev.get("source_anchor_gen"), "evidence.source_anchor_gen", U64_MAX, UINT64_RE)
                mhash = parse_hex(ev.get("source_manifest_hash"), "evidence.source_manifest_hash", exact_len=32)
                sig = parse_hex(ev.get("signature"), "evidence.signature", exact_len=64)
                _req(verify_ed25519(src_id, h_handover, sig), "SIGNATURE_INVALID", f"Ed25519 failed over H_handover=0x{h_handover.hex()[:16]}...")
                _req(hmac.compare_digest(ev_digest, h_handover), "HANDOVER_DIGEST_MISMATCH", "evidence.handover_digest != computed H_handover")
                exp_rcpt = compute_optee_revocation_receipt(init_id, gen, mhash, transfer_id)
                _req(hmac.compare_digest(receipt, exp_rcpt), "REVOCATION_RECEIPT_MISMATCH", "AnchorV5 receipt mismatch")
                notes.append("OPTEE_RPMB_V5_ED25519_AND_ANCHOR_VERIFIED")
            else:
                _req(hmac.compare_digest(ev_digest, h_handover), "HANDOVER_DIGEST_MISMATCH", f"{profile} evidence.handover_digest != computed H_handover")
                notes.append(f"MOCK_PROFILE_ENVELOPE_STRUCTURAL_ONLY:{profile}")

        if schema is not None and jsonschema is not None and hasattr(jsonschema, "Draft202012Validator"):
            errs = sorted(jsonschema.Draft202012Validator(schema).iter_errors(doc), key=lambda e: list(e.path))
            _req(not errs, "SCHEMA_VIOLATION", f"JSON Schema error at {list(errs[0].path)}: {errs[0].message}" if errs else "")
            notes.append("JSONSCHEMA_DRAFT_2020_12_PASSED")
        return VerificationResult(ok=True, warnings=warnings, notes=notes, digests=digests)
    except VerificationError as exc:
        return VerificationResult(ok=False, error_code=exc.code, error_detail=exc.detail, warnings=warnings, notes=notes)


def run_policy_and_bound_self_tests(vectors_dir: pathlib.Path, schema: dict[str, Any]) -> tuple[int, int]:
    """Table-driven self-tests for external trust pins, --allow-unbound, u16 bounds, and CR/LF bypass."""
    passed = failed = 0

    def check(label: str, cond: bool, detail: str) -> None:
        nonlocal passed, failed
        passed, failed = passed + int(cond), failed + int(not cond)
        print(f"  [{'PASS' if cond else 'FAIL'}][POLICY] {label} ({detail})", file=sys.stdout if cond else sys.stderr)

    def set_path(d: dict[str, Any], path: tuple[Any, ...], val: Any) -> None:
        cur: Any = d
        for p in path[:-1]:
            cur = cur[p]
        cur[path[-1]] = val(cur[path[-1]]) if callable(val) else val

    load = lambda n: json.loads((vectors_dir / n).read_text(encoding="utf-8"))
    pos01, pos02 = load("pos_01_legacy_unfrozen_compat.json"), load("pos_02_canonical_frozen_optee_target_bound.json")
    pos04, pos05 = load("pos_04_frozen_unbound_warning.json"), load("pos_05_multi_profile_aws_nitro_mock_envelope.json")
    gvr_ok = pos02["metadata"]["genesis_validators_root"]
    src_ok = pos02["data"][0]["handover_attestation"]["source_device_id"]
    tgt_ok = pos02["data"][0]["handover_attestation"]["target_binding"]["target_device_pk"]

    for label, doc, kw, pred in (
        ("external_pins_all_match", pos02, dict(expected_gvr_hex=gvr_ok, pinned_source_device_id_hex=src_ok, local_target_device_pk_hex=tgt_ok),
         lambda r: r.ok and all(n in r.notes for n in ("EXTERNAL_GVR_PIN_VERIFIED", "EXTERNAL_SOURCE_DEVICE_PIN_VERIFIED", "EXTERNAL_LOCAL_TARGET_PK_VERIFIED")) and "EXTERNAL_PINS_NOT_PROVIDED_OFFLINE_SELF_CONSISTENCY_ONLY" not in r.notes),
        ("expected_gvr_mismatch", pos02, dict(expected_gvr_hex="0x" + "ff" * 32), lambda r: (not r.ok) and r.error_code == "GVR_MISMATCH"),
        ("pinned_source_device_id_mismatch", pos02, dict(pinned_source_device_id_hex="0x" + "11" * 32), lambda r: (not r.ok) and r.error_code == "SOURCE_DEVICE_MISMATCH"),
        ("local_target_device_pk_mismatch", pos02, dict(local_target_device_pk_hex="0x" + "22" * 32), lambda r: (not r.ok) and r.error_code == "TARGET_DEVICE_MISMATCH"),
        ("unbound_default_rejected", pos04, dict(allow_unbound=False), lambda r: (not r.ok) and r.error_code == "UNBOUND_NOT_ALLOWED"),
        ("unbound_opt_in_accepted_with_warning", pos04, dict(allow_unbound=True), lambda r: r.ok and "UNBOUND_HANDOVER_WARNING" in r.warnings),
        ("unfrozen_with_source_pin_rejected", pos01, dict(pinned_source_device_id_hex=src_ok), lambda r: (not r.ok) and r.error_code == "UNVERIFIABLE_UNFROZEN_WITH_PIN"),
        ("unfrozen_with_target_pin_rejected", pos01, dict(local_target_device_pk_hex=tgt_ok), lambda r: (not r.ok) and r.error_code == "UNVERIFIABLE_UNFROZEN_WITH_PIN"),
        ("frozen_without_pins_notes_offline_only", pos02, {}, lambda r: r.ok and "EXTERNAL_PINS_NOT_PROVIDED_OFFLINE_SELF_CONSISTENCY_ONLY" in r.notes),
    ):
        r = verify_document(doc, schema=schema, **kw)
        check(label, pred(r), f"ok={r.ok} err={r.error_code} warnings={r.warnings} notes={r.notes}")

    for label, path, val in (
        ("pubkey_below_32B_rejected", ("data", 0, "pubkey"), "0x" + "ab" * 31),
        ("pubkey_above_65535B_rejected", ("data", 0, "pubkey"), "0x" + "ab" * 65536),
        ("source_device_id_below_16B_rejected", ("data", 0, "handover_attestation", "source_device_id"), "0x" + "cd" * 15),
        ("source_device_id_above_65535B_rejected", ("data", 0, "handover_attestation", "source_device_id"), "0x" + "cd" * 65536),
        ("target_device_pk_above_65535B_rejected", ("data", 0, "handover_attestation", "target_binding", "target_device_pk"), "0x" + "ef" * 65536),
        ("revocation_receipt_above_65535B_rejected", ("data", 0, "handover_attestation", "revocation_receipt"), "0x" + "12" * 65536),
        ("revocation_receipt_empty_0x_rejected_as_length", ("data", 0, "handover_attestation", "revocation_receipt"), "0x"),
        ("pubkey_empty_0x_rejected_as_length", ("data", 0, "pubkey"), "0x"),
        ("source_device_id_empty_0x_rejected_as_length", ("data", 0, "handover_attestation", "source_device_id"), "0x"),
        ("target_device_pk_empty_0x_rejected_as_length", ("data", 0, "handover_attestation", "target_binding", "target_device_pk"), "0x"),
    ):
        m = copy.deepcopy(pos05)
        set_path(m, path, val)
        rw, rwo = verify_document(m, schema=schema), verify_document(m, schema=None)
        check(label, (not rw.ok) and rw.error_code == "INVALID_HEX_LENGTH" and (not rwo.ok) and rwo.error_code == "INVALID_HEX_LENGTH",
              f"with_schema={rw.error_code} without_schema={rwo.error_code}")

    for sfx_name, sfx in (("lf", "\n"), ("cr", "\r")):
        for fname, path, code in (
            ("first", ("data", 0, "used_leaf_ranges", 0, "first"), "INVALID_UINT_STRING"),
            ("last", ("data", 0, "used_leaf_ranges", 0, "last"), "INVALID_UINT_STRING"),
            ("pubkey", ("data", 0, "pubkey"), "INVALID_HEX"),
            ("revocation_receipt", ("data", 0, "handover_attestation", "revocation_receipt"), "INVALID_HEX"),
        ):
            m = copy.deepcopy(pos05)
            set_path(m, path, lambda prev, s=sfx: prev + s)
            rw, rwo = verify_document(m, schema=schema), verify_document(m, schema=None)
            raw_rej = True if (jsonschema is None or not hasattr(jsonschema, "Draft202012Validator")) else any(
                True for _ in jsonschema.Draft202012Validator(schema).iter_errors(m)
            )
            check(f"trailing_{sfx_name}_{fname}_rejected",
                  (not rw.ok) and rw.error_code == code and (not rwo.ok) and rwo.error_code == code and raw_rej,
                  f"with_schema={rw.error_code} without_schema={rwo.error_code} raw_schema_rejected={raw_rej}")
    return passed, failed


def run_leafcheck_compat(vectors_dir: pathlib.Path) -> int:
    """Verify EIP-8559 vectors & Hoodi exports against pinned upstream leafcheck 0.6.0."""
    env_path = os.environ.get("LEAFCHECK_PATH")
    if env_path:
        lc = pathlib.Path(env_path).expanduser().resolve()
        if not lc.is_file():
            raise FileNotFoundError(f"LEAFCHECK_PATH does not exist: {lc}")
    else:
        cache = pathlib.Path(os.environ.get("LEAFCHECK_CACHE_DIR", str(pathlib.Path.home() / ".cache" / "leafcheck"))).expanduser()
        lc = cache / LEAFCHECK_COMMIT / "leafcheck.py"
        if not lc.is_file():
            lc.parent.mkdir(parents=True, exist_ok=True)
            tmp = lc.with_suffix(".py.tmp")
            print(f"[leafcheck] Downloading pinned leafcheck {LEAFCHECK_VERSION} ({LEAFCHECK_COMMIT[:12]}) to {lc}...")
            urllib.request.urlretrieve(LEAFCHECK_URL, tmp)
            tmp.replace(lc)

    actual_sha = hashlib.sha256(lc.read_bytes()).hexdigest()
    ver_proc = subprocess.run([sys.executable, str(lc), "--version"], capture_output=True, text=True, check=True)
    actual_ver = (ver_proc.stdout or ver_proc.stderr).strip()
    print(f"[leafcheck] path={lc}\n[leafcheck] version={actual_ver} sha256={actual_sha}")
    if LEAFCHECK_VERSION not in actual_ver or actual_sha != LEAFCHECK_SHA256:
        print(f"[leafcheck] FAIL: version/sha mismatch (expected {LEAFCHECK_VERSION} / {LEAFCHECK_SHA256})", file=sys.stderr)
        return 1

    def exec_lc(target: pathlib.Path) -> tuple[int, dict[str, Any]]:
        p = subprocess.run([sys.executable, str(lc), "--json", str(target)], capture_output=True, text=True, check=False)
        if p.returncode not in (0, 1):
            raise RuntimeError(f"leafcheck exited {p.returncode} on {target}: {p.stderr!r}")
        return p.returncode, json.loads(p.stdout)

    pos_files = sorted(vectors_dir.glob("pos_*.json"))
    hoodi_files = [vectors_dir / n for n in ("earlier_unfrozen_v6.json", "frozen_handover_v6.json", "builder_stopped_v6.json", "frozen_multislot_v6.json") if (vectors_dir / n).is_file()]
    if len(pos_files) < 5 or len(hoodi_files) != 4:
        print(f"[leafcheck] FAIL: expected >=5 pos_*.json and 4 Hoodi vectors, found {len(pos_files)}/{len(hoodi_files)}", file=sys.stderr)
        return 1

    all_single, failures = pos_files + hoodi_files, 0
    print(f"=== [1/3] Single-file positive + real Hoodi vector compatibility ({len(all_single)} files) ===")
    for pf in all_single:
        rc, rep = exec_lc(pf)
        ok = rc == 0 and not rep.get("findings") and not rep.get("not_read") and not any("own field names" in n.lower() for n in rep.get("notes", []))
        print(f"  [{'PASS' if ok else 'FAIL'}] {pf.name}: exit={rc}, findings={len(rep.get('findings', []))}, not_read={len(rep.get('not_read', []))}")
        failures += int(not ok)

    dir_pairs = (
        ("[2/3] Same-key older vs newer #13059 history (old_history)", "old_history_dir(#13059)",
         ("pos_01_legacy_unfrozen_compat.json", "older_history.json"), ("pos_02_canonical_frozen_optee_target_bound.json", "newer_frozen_handover.json")),
        ("[3/3] Real Hoodi earlier vs frozen handover (old_history)", "old_history_dir(hoodi)",
         ("earlier_unfrozen_v6.json", "earlier_unfrozen_v6.json"), ("frozen_handover_v6.json", "frozen_handover_v6.json")),
    )
    for title, label, (src1, dst1), (src2, dst2) in dir_pairs:
        print(f"=== {title} ===")
        with tempfile.TemporaryDirectory(prefix="eip8559-leafcheck-") as td:
            tdir = pathlib.Path(td)
            shutil.copy2(vectors_dir / src1, tdir / dst1)
            shutil.copy2(vectors_dir / src2, tdir / dst2)
            rc, rep = exec_lc(tdir)
            kinds = [f.get("kind") for f in rep.get("findings", [])]
            ok = rc == 1 and "old_history" in kinds
            print(f"  [{'PASS' if ok else 'FAIL'}] {label}: exit={rc}, kinds={kinds}")
            failures += int(not ok)

    total = len(all_single) + len(dir_pairs)
    print(f"[leafcheck] {failures} CHECK(S) FAILED." if failures else f"[leafcheck] ALL {total} LEAFCHECK COMPATIBILITY CHECKS PASSED.", file=sys.stderr if failures else sys.stdout)
    return 1 if failures else 0


def run_suite(repo_root: pathlib.Path) -> int:
    vectors_dir = repo_root / "test-vectors" / "eip8559"
    schema_path = vectors_dir / "eip-8559-ext.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    if jsonschema is not None and hasattr(jsonschema, "Draft202012Validator"):
        jsonschema.Draft202012Validator.check_schema(schema)
        print(f"[schema] Draft 2020-12 meta-schema check PASS ({schema_path.name}, jsonschema={importlib.metadata.version('jsonschema')})")
    else:
        print(f"[schema] jsonschema Draft202012Validator unavailable; running built-in checks ({schema_path.name})")
    print(f"[crypto] Ed25519 verifier backend: {'cryptography.Ed25519PublicKey' if _CryptoEd25519Pub else 'pure-python-rfc8032'}")

    cases = json.loads((vectors_dir / "manifest.json").read_text(encoding="utf-8"))["cases"]
    passed = failed = 0
    for c in cases:
        doc = json.loads((vectors_dir / c["file"]).read_text(encoding="utf-8"))
        res = verify_document(
            doc, schema=schema, expected_gvr_hex=c.get("expected_gvr"),
            pinned_source_device_id_hex=c.get("pinned_source_device_id"),
            local_target_device_pk_hex=c.get("local_target_device_pk") or c.get("expected_target_pk"),
            allow_unbound=bool(c.get("allow_unbound", False)),
        )
        if c["expect_ok"]:
            ok = res.ok and all(w in res.warnings for w in c.get("expected_warnings", []))
            msg = f"  [{'PASS' if ok else 'FAIL'}][POS] {c['file']} (warnings={','.join(res.warnings) or 'none'}; notes={','.join(res.notes) or 'none'})"
        else:
            ok = (not res.ok) and res.error_code == c.get("expected_error")
            msg = f"  [{'PASS' if ok else 'FAIL'}][NEG] {c['file']} -> {res.error_code} ({res.error_detail})"
        print(msg, file=sys.stdout if ok else sys.stderr)
        passed, failed = passed + int(ok), failed + int(not ok)

    print("[policy] Running external trust-policy, --allow-unbound, and u16 upper/lower bound self-tests...")
    p_ok, p_fail = run_policy_and_bound_self_tests(vectors_dir, schema)
    passed, failed = passed + p_ok, failed + p_fail
    print(f"[summary] {passed}/{len(cases) + p_ok + p_fail} checks passed ({len(cases)} vectors + {p_ok + p_fail} policy/bound self-tests), {failed} failed.")
    return 0 if failed == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify EIP-8559 Hardware Handover Extension documents, vectors, and leafcheck 0.6.0 compatibility.")
    ap.add_argument("--file", type=pathlib.Path, help="Verify a single EIP-8559 JSON document.")
    ap.add_argument("--expected-gvr", type=str, default=None, help="Pinned local chain genesis_validators_root (0x 32B hex).")
    ap.add_argument("--pinned-source-device-id", type=str, default=None, help="Pinned source hardware device identity (0x hex).")
    ap.add_argument("--local-target-device-pk", "--expected-target-pk", dest="local_target_device_pk", type=str, default=None, help="Local destination hardware attestation public key (0x hex).")
    ap.add_argument("--allow-unbound", action="store_true", help="Explicit opt-in allowing source_frozen=true bundles without target_binding.")
    ap.add_argument("--leafcheck", action="store_true", help="Run pinned upstream leafcheck 0.6.0 compatibility & old_history checks.")
    args = ap.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parents[1]
    if args.leafcheck:
        return run_leafcheck_compat(repo_root / "test-vectors" / "eip8559")
    if args.file is not None:
        schema = json.loads((repo_root / "test-vectors" / "eip8559" / "eip-8559-ext.schema.json").read_text(encoding="utf-8"))
        res = verify_document(
            json.loads(args.file.read_text(encoding="utf-8")), schema=schema,
            expected_gvr_hex=args.expected_gvr, pinned_source_device_id_hex=args.pinned_source_device_id,
            local_target_device_pk_hex=args.local_target_device_pk, allow_unbound=args.allow_unbound,
        )
        print(json.dumps(res.__dict__, indent=2))
        return 0 if res.ok else 1
    return run_suite(repo_root)


if __name__ == "__main__":
    sys.exit(main())
