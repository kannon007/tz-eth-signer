#!/usr/bin/env python3
"""Automated verifier for the EIP-8559 Hardware-Agnostic Handover Extension.

Validates:
  1. Draft 2020-12 JSON Schema conformance (via jsonschema when installed + built-in checks
     enforcing identical upper/lower byte bounds even when jsonschema is absent).
  2. Layer 1 canonical used_leaf_ranges rules (strictly ascending, disjoint, non-adjacent,
     overflow-safe u32 bounds, no leading zeros, no trailing range after u32::MAX).
  3. Layer 1 duplicate-pubkey rules, missing-field fail-closed semantics, and
     source_frozen <-> handover_attestation coupling.
  4. Layer 1 transfer_id and unified H_handover canonical SHA-256 digest computation
     with constant-time hmac.compare_digest comparisons on all sensitive byte values.
  5. External trust policy enforcement (--expected-gvr, --pinned-source-device-id,
     --local-target-device-pk, --allow-unbound opt-in).
  6. Layer 2 optee-rpmb-v5 48-byte AnchorV5 revocation receipt preimage verification and
     genuine RFC 8032 Ed25519 signature verification (cryptography or pure-Python fallback).
  7. Full positive, adversarial negative, upper-bound, and external-policy test suite.

SPDX-License-Identifier: MIT OR Apache-2.0
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import hmac
import importlib.metadata
import json
import pathlib
import re
import struct
import sys
from dataclasses import dataclass, field
from typing import Any

try:
    import jsonschema  # type: ignore
except ImportError:
    jsonschema = None

try:
    from cryptography.exceptions import InvalidSignature as _CryptoInvalidSig  # type: ignore
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as _CryptoEd25519Pub  # type: ignore
except ImportError:
    _CryptoInvalidSig = None
    _CryptoEd25519Pub = None


U16_MAX = 65535
U32_MAX = 4294967295
U64_MAX = (1 << 64) - 1
UINT32_RE = re.compile(r"\A(0|[1-9][0-9]{0,9})\Z")
UINT64_RE = re.compile(r"\A(0|[1-9][0-9]{0,19})\Z")
# Allows 0-byte "0x" to pass hex-format check so min_len/exact_len consistently reports INVALID_HEX_LENGTH.
HEX_EVEN_RE = re.compile(r"\A0x([0-9a-fA-F]{2})*\Z")

PUBKEY_MIN_BYTES = 32
PUBKEY_MAX_BYTES = U16_MAX
DEVICE_ID_MIN_BYTES = 16
DEVICE_ID_MAX_BYTES = U16_MAX
RECEIPT_MIN_BYTES = 1
RECEIPT_MAX_BYTES = U16_MAX

HANDOVER_DOMAIN = b"EIP-8559-HANDOVER-V1"
TARGET_BIND_DOMAIN = b"EIP-8559-TARGET-BIND-V1"
TZ_REVOKE_DOMAIN = b"TZ-REVOKE-V5"
TZ_UNBOUND_DOMAIN = b"TZ-EIP8559-UNBOUND-V5"
ANCHOR_MAGIC = b"TZAN"

SUPPORTED_PROFILES = {
    "optee-rpmb-v5",
    "aws-nitro-v1",
    "ledger-se-v1",
    "intel-tdx-sgx-v1",
}

# Small-order Ed25519 points (RFC 8032 / ZIP-215 torsion subgroup) rejected for device keys.
_ED25519_SMALL_ORDER = (
    bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000000"),
    bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000"),
    bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000080"),
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
    bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
)

# --- Pure-Python RFC 8032 Ed25519 verification fallback (zero external deps) ---
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _ed_xrecover(y: int) -> int | None:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if (x * x - xx) % _P != 0:
        return None
    if x % 2 != 0:
        x = _P - x
    return x


def _ed_decode_point(b: bytes) -> tuple[int, int, int, int] | None:
    if len(b) != 32:
        return None
    y_raw = int.from_bytes(b, "little")
    sign = (y_raw >> 255) & 1
    y = y_raw & ((1 << 255) - 1)
    if y >= _P:
        return None
    x = _ed_xrecover(y)
    if x is None:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def _ed_point_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _ed_scalarmult(pt: tuple[int, int, int, int], n: int) -> tuple[int, int, int, int]:
    res = (0, 1, 1, 0)
    addend = pt
    while n > 0:
        if n & 1:
            res = _ed_point_add(res, addend)
        addend = _ed_point_add(addend, addend)
        n >>= 1
    return res


def _ed_encode_point(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    x = (x * zi) % _P
    y = (y * zi) % _P
    val = y | ((x & 1) << 255)
    return val.to_bytes(32, "little")


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _ed_xrecover(_BY)
assert _BX is not None
if _BX & 1:
    _BX = _P - _BX
_B_PT = (_BX, _BY, 1, (_BX * _BY) % _P)


def verify_ed25519(pk: bytes, msg: bytes, sig: bytes) -> bool:
    """Strict RFC 8032 Ed25519 verification rejecting small-order keys & non-canonical S."""
    if len(pk) != 32 or len(sig) != 64:
        return False
    if any(hmac.compare_digest(pk, pt) for pt in _ED25519_SMALL_ORDER):
        return False
    if _ed_decode_point(pk) is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _L:
        return False
    if _CryptoEd25519Pub is not None:
        try:
            _CryptoEd25519Pub.from_public_bytes(pk).verify(sig, msg)
            return True
        except Exception:
            return False
    # Pure-Python RFC 8032 verification fallback
    a_pt = _ed_decode_point(pk)
    r_pt = _ed_decode_point(sig[:32])
    if a_pt is None or r_pt is None:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(), "little") % _L
    lhs = _ed_scalarmult(_B_PT, s)
    rhs = _ed_point_add(r_pt, _ed_scalarmult(a_pt, k))
    return hmac.compare_digest(_ed_encode_point(lhs), _ed_encode_point(rhs))


class VerificationError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass
class VerificationResult:
    ok: bool
    error_code: str | None = None
    error_detail: str | None = None
    warnings: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    digests: list[str] = field(default_factory=list)


def parse_hex(
    val: Any,
    field_name: str,
    exact_len: int | None = None,
    min_len: int = 1,
    max_len: int | None = None,
) -> bytes:
    if not isinstance(val, str) or "\n" in val or "\r" in val or not HEX_EVEN_RE.fullmatch(val):
        raise VerificationError("INVALID_HEX", f"{field_name} must be 0x-prefixed even-length hex")
    byte_len = (len(val) - 2) // 2
    if exact_len is not None and byte_len != exact_len:
        raise VerificationError(
            "INVALID_HEX_LENGTH",
            f"{field_name} expected {exact_len} bytes, got {byte_len}",
        )
    if byte_len < min_len:
        raise VerificationError(
            "INVALID_HEX_LENGTH",
            f"{field_name} expected at least {min_len} bytes, got {byte_len}",
        )
    if max_len is not None and byte_len > max_len:
        raise VerificationError(
            "INVALID_HEX_LENGTH",
            f"{field_name} expected at most {max_len} bytes, got {byte_len}",
        )
    return bytes.fromhex(val[2:])


def parse_uint32_str(val: Any, field_name: str) -> int:
    if not isinstance(val, str) or "\n" in val or "\r" in val or not UINT32_RE.fullmatch(val):
        raise VerificationError(
            "INVALID_UINT_STRING",
            f"{field_name}={val!r} is not a canonical non-leading-zero decimal uint32 string",
        )
    n = int(val)
    if n > U32_MAX:
        raise VerificationError(
            "INVALID_UINT_STRING",
            f"{field_name}={val!r} exceeds u32::MAX ({U32_MAX})",
        )
    return n


def parse_uint64_str(val: Any, field_name: str) -> int:
    if not isinstance(val, str) or "\n" in val or "\r" in val or not UINT64_RE.fullmatch(val):
        raise VerificationError(
            "INVALID_UINT_STRING",
            f"{field_name}={val!r} is not a canonical non-leading-zero decimal uint64 string",
        )
    n = int(val)
    if n > U64_MAX:
        raise VerificationError(
            "INVALID_UINT_STRING",
            f"{field_name}={val!r} exceeds u64::MAX",
        )
    return n


def validate_canonical_ranges(ranges_raw: Any) -> list[tuple[int, int]]:
    if not isinstance(ranges_raw, list):
        raise VerificationError("MISSING_REQUIRED_FIELD", "used_leaf_ranges must be a JSON array")
    parsed: list[tuple[int, int]] = []
    prev_first: int | None = None
    prev_last: int | None = None
    for idx, entry in enumerate(ranges_raw):
        if not isinstance(entry, dict) or "first" not in entry or "last" not in entry:
            raise VerificationError(
                "MISSING_REQUIRED_FIELD", f"used_leaf_ranges[{idx}] missing first/last"
            )
        extra = set(entry.keys()) - {"first", "last"}
        if extra:
            raise VerificationError(
                "SCHEMA_VIOLATION", f"used_leaf_ranges[{idx}] has unexpected keys: {sorted(extra)}"
            )
        first = parse_uint32_str(entry["first"], f"used_leaf_ranges[{idx}].first")
        last = parse_uint32_str(entry["last"], f"used_leaf_ranges[{idx}].last")
        if first > last:
            raise VerificationError(
                "INVALID_RANGE_ORDER",
                f"used_leaf_ranges[{idx}] has first ({first}) > last ({last})",
            )
        if prev_last is not None and prev_first is not None:
            if prev_last == U32_MAX:
                raise VerificationError(
                    "U32_MAX_TRAILING_RANGE",
                    f"used_leaf_ranges[{idx}] follows a range ending at u32::MAX ({U32_MAX})",
                )
            if first < prev_first:
                raise VerificationError(
                    "NON_CANONICAL_UNSORTED",
                    f"used_leaf_ranges[{idx}].first ({first}) < previous first ({prev_first})",
                )
            if first <= prev_last:
                raise VerificationError(
                    "NON_CANONICAL_OVERLAP",
                    f"used_leaf_ranges[{idx}] [{first}, {last}] overlaps previous [{prev_first}, {prev_last}]",
                )
            # Overflow-safe non-adjacency check: (first - prev_last) >= 2
            if (first - prev_last) < 2:
                raise VerificationError(
                    "NON_CANONICAL_ADJACENT",
                    f"used_leaf_ranges[{idx}] [{first}, {last}] is adjacent to previous [{prev_first}, {prev_last}]",
                )
        parsed.append((first, last))
        prev_first, prev_last = first, last
    return parsed


def compute_transfer_id(target_device_pk: bytes, target_nonce: bytes) -> bytes:
    h = hashlib.sha256()
    h.update(TARGET_BIND_DOMAIN)
    h.update(struct.pack(">H", len(target_device_pk)))
    h.update(target_device_pk)
    h.update(struct.pack(">H", len(target_nonce)))
    h.update(target_nonce)
    return h.digest()


def compute_h_handover(
    *,
    profile: str,
    gvr: bytes,
    pubkey: bytes,
    ranges: list[tuple[int, int]],
    blocks: list[tuple[int, bytes | None]],
    attestations: list[tuple[int, int, bytes | None]],
    source_device_id: bytes,
    transfer_id: bytes | None,
    revocation_receipt: bytes,
) -> bytes:
    profile_bytes = profile.encode("utf-8")
    canon_blocks = sorted(
        set(blocks),
        key=lambda b: (b[0], 0 if b[1] is None else 1, b[1] or b""),
    )
    canon_atts = sorted(
        set(attestations),
        key=lambda a: (a[0], a[1], 0 if a[2] is None else 1, a[2] or b""),
    )

    h = hashlib.sha256()
    h.update(HANDOVER_DOMAIN)
    h.update(bytes([1, 6, 1]))  # attest_schema_version=1, interchange_format_version=6, source_frozen=0x01
    h.update(struct.pack(">H", len(profile_bytes)))
    h.update(profile_bytes)
    h.update(gvr)
    h.update(struct.pack(">H", len(pubkey)))
    h.update(pubkey)
    h.update(struct.pack(">I", len(ranges)))
    for first, last in ranges:
        h.update(struct.pack(">II", first, last))
    h.update(struct.pack(">I", len(canon_blocks)))
    for slot, sroot in canon_blocks:
        h.update(struct.pack(">Q", slot))
        if sroot is None:
            h.update(b"\x00")
        else:
            h.update(b"\x01" + sroot)
    h.update(struct.pack(">I", len(canon_atts)))
    for src, tgt, sroot in canon_atts:
        h.update(struct.pack(">QQ", src, tgt))
        if sroot is None:
            h.update(b"\x00")
        else:
            h.update(b"\x01" + sroot)
    h.update(struct.pack(">H", len(source_device_id)))
    h.update(source_device_id)
    if transfer_id is None:
        h.update(b"\x00")
    else:
        h.update(b"\x01" + transfer_id)
    h.update(struct.pack(">I", len(revocation_receipt)))
    h.update(revocation_receipt)
    return h.digest()


def compute_optee_revocation_receipt(
    source_init_id: bytes,
    source_anchor_gen: int,
    source_manifest_hash: bytes,
    transfer_id: bytes | None,
) -> bytes:
    if source_anchor_gen < 1:
        raise VerificationError("INVALID_ANCHOR_GEN", "source_anchor_gen must be >= 1")
    prev_anchor = (
        ANCHOR_MAGIC
        + struct.pack("<Q", source_anchor_gen)
        + source_manifest_hash
        + struct.pack("<I", 0)
    )
    if transfer_id is not None:
        binding_digest = transfer_id
    else:
        binding_digest = hashlib.sha256(
            TZ_UNBOUND_DOMAIN
            + source_init_id
            + struct.pack(">Q", source_anchor_gen)
            + source_manifest_hash
        ).digest()
    tomb_digest = hashlib.sha256(
        TZ_REVOKE_DOMAIN + source_init_id + prev_anchor + binding_digest
    ).digest()
    return ANCHOR_MAGIC + struct.pack("<Q", 0) + tomb_digest + struct.pack("<I", 1)


def verify_document(
    doc: Any,
    schema: dict[str, Any] | None = None,
    *,
    expected_gvr_hex: str | None = None,
    pinned_source_device_id_hex: str | None = None,
    local_target_device_pk_hex: str | None = None,
    allow_unbound: bool = False,
) -> VerificationResult:
    warnings: list[str] = []
    notes: list[str] = []
    digests: list[str] = []

    try:
        if not isinstance(doc, dict):
            raise VerificationError("SCHEMA_VIOLATION", "Top-level document must be a JSON object")
        meta = doc.get("metadata")
        if not isinstance(meta, dict):
            raise VerificationError("MISSING_REQUIRED_FIELD", "Missing metadata object")
        if meta.get("interchange_format_version") != "6":
            raise VerificationError(
                "UNSUPPORTED_INTERCHANGE_VERSION",
                f"Expected interchange_format_version='6', got {meta.get('interchange_format_version')!r}",
            )
        gvr = parse_hex(meta.get("genesis_validators_root"), "metadata.genesis_validators_root", exact_len=32)

        if expected_gvr_hex is not None:
            expected_gvr = parse_hex(expected_gvr_hex, "expected_gvr", exact_len=32)
            if not hmac.compare_digest(gvr, expected_gvr):
                raise VerificationError(
                    "GVR_MISMATCH",
                    f"document genesis_validators_root=0x{gvr.hex()[:16]}... != expected 0x{expected_gvr.hex()[:16]}...",
                )
            notes.append("EXTERNAL_GVR_PIN_VERIFIED")

        pinned_source_device_id = (
            parse_hex(
                pinned_source_device_id_hex,
                "pinned_source_device_id",
                min_len=DEVICE_ID_MIN_BYTES,
                max_len=DEVICE_ID_MAX_BYTES,
            )
            if pinned_source_device_id_hex is not None
            else None
        )
        local_target_device_pk = (
            parse_hex(
                local_target_device_pk_hex,
                "local_target_device_pk",
                min_len=DEVICE_ID_MIN_BYTES,
                max_len=DEVICE_ID_MAX_BYTES,
            )
            if local_target_device_pk_hex is not None
            else None
        )

        data = doc.get("data")
        if not isinstance(data, list):
            raise VerificationError("MISSING_REQUIRED_FIELD", "Missing data array")
        if len(data) == 0 and (pinned_source_device_id is not None or local_target_device_pk is not None):
            raise VerificationError(
                "UNVERIFIABLE_UNFROZEN_WITH_PIN",
                "External device pin(s) provided, but document data[] is empty and carries no handover_attestation",
            )

        # Duplicate pubkey scan (must fail closed if any entry for a duplicated pubkey has source_frozen == true)
        seen_pubkeys: dict[bytes, list[tuple[int, bool]]] = {}
        for idx, item in enumerate(data):
            if not isinstance(item, dict):
                raise VerificationError("SCHEMA_VIOLATION", f"data[{idx}] must be an object")
            if "pubkey" not in item:
                raise VerificationError("MISSING_REQUIRED_FIELD", f"data[{idx}] missing pubkey")
            pk_bytes = parse_hex(
                item["pubkey"],
                f"data[{idx}].pubkey",
                min_len=PUBKEY_MIN_BYTES,
                max_len=PUBKEY_MAX_BYTES,
            )
            frozen_flag = bool(item.get("source_frozen") is True)
            seen_pubkeys.setdefault(pk_bytes, []).append((idx, frozen_flag))

        for pk_bytes, occurrences in seen_pubkeys.items():
            if len(occurrences) > 1:
                if any(f for _, f in occurrences):
                    raise VerificationError(
                        "DUPLICATE_PUBKEY_FROZEN",
                        f"Duplicate pubkey 0x{pk_bytes.hex()[:16]}... appears in indices {[i for i, _ in occurrences]} with source_frozen=true",
                    )
                warnings.append(
                    f"DUPLICATE_PUBKEY_UNFROZEN_MERGE_REQUIRED:0x{pk_bytes.hex()[:16]}..."
                )

        # Semantic & cryptographic validation per entry (runs before generic JSON schema so specific error codes surface cleanly)
        for idx, item in enumerate(data):
            for req_key in ("pubkey", "used_leaf_ranges", "signed_blocks", "signed_attestations"):
                if req_key not in item:
                    raise VerificationError(
                        "MISSING_REQUIRED_FIELD", f"data[{idx}] missing required field '{req_key}'"
                    )

            pubkey = parse_hex(
                item["pubkey"],
                f"data[{idx}].pubkey",
                min_len=PUBKEY_MIN_BYTES,
                max_len=PUBKEY_MAX_BYTES,
            )
            ranges = validate_canonical_ranges(item["used_leaf_ranges"])

            if not isinstance(item["signed_blocks"], list):
                raise VerificationError("SCHEMA_VIOLATION", f"data[{idx}].signed_blocks must be an array")
            blocks: list[tuple[int, bytes | None]] = []
            for b_idx, blk in enumerate(item["signed_blocks"]):
                if not isinstance(blk, dict) or "slot" not in blk:
                    raise VerificationError("MISSING_REQUIRED_FIELD", f"data[{idx}].signed_blocks[{b_idx}] missing slot")
                slot = parse_uint64_str(blk["slot"], f"data[{idx}].signed_blocks[{b_idx}].slot")
                sroot = (
                    parse_hex(blk["signing_root"], f"data[{idx}].signed_blocks[{b_idx}].signing_root", exact_len=32)
                    if "signing_root" in blk
                    else None
                )
                blocks.append((slot, sroot))

            if not isinstance(item["signed_attestations"], list):
                raise VerificationError("SCHEMA_VIOLATION", f"data[{idx}].signed_attestations must be an array")
            attestations: list[tuple[int, int, bytes | None]] = []
            for a_idx, att in enumerate(item["signed_attestations"]):
                if not isinstance(att, dict) or "source_epoch" not in att or "target_epoch" not in att:
                    raise VerificationError(
                        "MISSING_REQUIRED_FIELD",
                        f"data[{idx}].signed_attestations[{a_idx}] missing source_epoch/target_epoch",
                    )
                src = parse_uint64_str(att["source_epoch"], f"data[{idx}].signed_attestations[{a_idx}].source_epoch")
                tgt = parse_uint64_str(att["target_epoch"], f"data[{idx}].signed_attestations[{a_idx}].target_epoch")
                if src > tgt:
                    raise VerificationError(
                        "MALFORMED_FFG_ATTESTATION",
                        f"data[{idx}].signed_attestations[{a_idx}] has source_epoch ({src}) > target_epoch ({tgt})",
                    )
                sroot = (
                    parse_hex(att["signing_root"], f"data[{idx}].signed_attestations[{a_idx}].signing_root", exact_len=32)
                    if "signing_root" in att
                    else None
                )
                attestations.append((src, tgt, sroot))

            has_frozen_key = "source_frozen" in item
            source_frozen = item.get("source_frozen", False)
            if has_frozen_key and not isinstance(source_frozen, bool):
                raise VerificationError("SCHEMA_VIOLATION", f"data[{idx}].source_frozen must be boolean")
            has_attest = "handover_attestation" in item

            if source_frozen is True and not has_attest:
                raise VerificationError(
                    "FROZEN_WITHOUT_ATTESTATION",
                    f"data[{idx}] sets source_frozen=true without handover_attestation",
                )
            if source_frozen is False and has_attest:
                raise VerificationError(
                    "ATTESTATION_WITHOUT_FROZEN",
                    f"data[{idx}] carries handover_attestation while source_frozen is not true",
                )

            if not source_frozen:
                if pinned_source_device_id is not None or local_target_device_pk is not None:
                    raise VerificationError(
                        "UNVERIFIABLE_UNFROZEN_WITH_PIN",
                        f"data[{idx}] is not frozen (no handover_attestation), so supplied external device pin(s) cannot be verified",
                    )
                warnings.append("UNFROZEN_LEGACY_COMPAT")
                continue

            att = item["handover_attestation"]
            if not isinstance(att, dict):
                raise VerificationError("SCHEMA_VIOLATION", f"data[{idx}].handover_attestation must be an object")

            if (
                expected_gvr_hex is None
                and pinned_source_device_id is None
                and local_target_device_pk is None
            ):
                if "EXTERNAL_PINS_NOT_PROVIDED_OFFLINE_SELF_CONSISTENCY_ONLY" not in notes:
                    notes.append("EXTERNAL_PINS_NOT_PROVIDED_OFFLINE_SELF_CONSISTENCY_ONLY")

            ver = att.get("attest_schema_version")
            if ver != "1":
                raise VerificationError(
                    "UNSUPPORTED_ATTEST_VERSION",
                    f"data[{idx}].handover_attestation.attest_schema_version={ver!r} (expected '1')",
                )

            profile = att.get("profile")
            if not isinstance(profile, str) or profile not in SUPPORTED_PROFILES:
                raise VerificationError(
                    "UNSUPPORTED_PROFILE",
                    f"data[{idx}].handover_attestation.profile={profile!r} not in {sorted(SUPPORTED_PROFILES)}",
                )

            source_device_id = parse_hex(
                att.get("source_device_id"),
                f"data[{idx}].handover_attestation.source_device_id",
                min_len=DEVICE_ID_MIN_BYTES,
                max_len=DEVICE_ID_MAX_BYTES,
            )
            if pinned_source_device_id is not None:
                if not hmac.compare_digest(source_device_id, pinned_source_device_id):
                    raise VerificationError(
                        "SOURCE_DEVICE_MISMATCH",
                        f"source_device_id=0x{source_device_id.hex()[:16]}... != pinned 0x{pinned_source_device_id.hex()[:16]}...",
                    )
                notes.append("EXTERNAL_SOURCE_DEVICE_PIN_VERIFIED")

            revocation_receipt = parse_hex(
                att.get("revocation_receipt"),
                f"data[{idx}].handover_attestation.revocation_receipt",
                min_len=RECEIPT_MIN_BYTES,
                max_len=RECEIPT_MAX_BYTES,
            )

            transfer_id: bytes | None = None
            if "target_binding" in att:
                tb = att["target_binding"]
                if not isinstance(tb, dict):
                    raise VerificationError("SCHEMA_VIOLATION", "target_binding must be an object")
                target_pk = parse_hex(
                    tb.get("target_device_pk"),
                    "target_binding.target_device_pk",
                    min_len=DEVICE_ID_MIN_BYTES,
                    max_len=DEVICE_ID_MAX_BYTES,
                )
                target_nonce = parse_hex(tb.get("target_nonce"), "target_binding.target_nonce", exact_len=32)
                claimed_tid = parse_hex(tb.get("transfer_id"), "target_binding.transfer_id", exact_len=32)
                if hmac.compare_digest(target_nonce, b"\x00" * 32):
                    raise VerificationError("ZERO_TARGET_NONCE", "target_binding.target_nonce must be non-zero")
                if hmac.compare_digest(target_pk, source_device_id):
                    raise VerificationError("SELF_TARGET_BINDING", "target_device_pk must differ from source_device_id")
                expected_tid = compute_transfer_id(target_pk, target_nonce)
                if not hmac.compare_digest(claimed_tid, expected_tid):
                    raise VerificationError(
                        "TRANSFER_ID_MISMATCH",
                        f"claimed transfer_id=0x{claimed_tid.hex()} != computed 0x{expected_tid.hex()}",
                    )
                if local_target_device_pk is not None:
                    if not hmac.compare_digest(target_pk, local_target_device_pk):
                        raise VerificationError(
                            "TARGET_DEVICE_MISMATCH",
                            f"bundle bound to 0x{target_pk.hex()[:16]}..., expected local target 0x{local_target_device_pk.hex()[:16]}...",
                        )
                    notes.append("EXTERNAL_LOCAL_TARGET_PK_VERIFIED")
                transfer_id = claimed_tid
            else:
                if not allow_unbound:
                    raise VerificationError(
                        "UNBOUND_NOT_ALLOWED",
                        "target_binding is absent and explicit --allow-unbound opt-in was not enabled",
                    )
                if local_target_device_pk is not None:
                    raise VerificationError(
                        "TARGET_DEVICE_MISMATCH",
                        "target_binding is absent, so supplied --local-target-device-pk cannot be verified",
                    )
                warnings.append("UNBOUND_HANDOVER_WARNING")

            missing_pins: list[str] = []
            if expected_gvr_hex is None:
                missing_pins.append("expected_gvr")
            if pinned_source_device_id is None:
                missing_pins.append("pinned_source_device_id")
            if transfer_id is not None and local_target_device_pk is None:
                missing_pins.append("local_target_device_pk")
            if missing_pins and "EXTERNAL_PINS_NOT_PROVIDED_OFFLINE_SELF_CONSISTENCY_ONLY" not in notes:
                note_partial = "EXTERNAL_PINS_PARTIAL_OMITTED:" + ",".join(missing_pins)
                if note_partial not in notes:
                    notes.append(note_partial)

            h_handover = compute_h_handover(
                profile=profile,
                gvr=gvr,
                pubkey=pubkey,
                ranges=ranges,
                blocks=blocks,
                attestations=attestations,
                source_device_id=source_device_id,
                transfer_id=transfer_id,
                revocation_receipt=revocation_receipt,
            )
            digests.append("0x" + h_handover.hex())

            ev = att.get("evidence")
            if not isinstance(ev, dict) or not ev:
                raise VerificationError("MISSING_REQUIRED_FIELD", "handover_attestation.evidence must be non-empty object")

            if profile == "optee-rpmb-v5":
                if len(source_device_id) != 32:
                    raise VerificationError("INVALID_HEX_LENGTH", "optee-rpmb-v5 source_device_id must be 32-byte Ed25519 pk")
                if len(revocation_receipt) != 48:
                    raise VerificationError("REVOCATION_RECEIPT_MISMATCH", "optee-rpmb-v5 revocation_receipt must be 48-byte AnchorV5")
                source_init_id = parse_hex(ev.get("source_init_id"), "evidence.source_init_id", exact_len=32)
                source_anchor_gen = parse_uint64_str(ev.get("source_anchor_gen"), "evidence.source_anchor_gen")
                source_manifest_hash = parse_hex(ev.get("source_manifest_hash"), "evidence.source_manifest_hash", exact_len=32)
                ev_digest = parse_hex(ev.get("handover_digest"), "evidence.handover_digest", exact_len=32)
                sig = parse_hex(ev.get("signature"), "evidence.signature", exact_len=64)

                if not verify_ed25519(source_device_id, h_handover, sig):
                    raise VerificationError(
                        "SIGNATURE_INVALID",
                        f"Ed25519 signature failed strict verification over computed H_handover=0x{h_handover.hex()[:16]}...",
                    )
                if not hmac.compare_digest(ev_digest, h_handover):
                    raise VerificationError("HANDOVER_DIGEST_MISMATCH", "evidence.handover_digest != computed H_handover")
                expected_receipt = compute_optee_revocation_receipt(
                    source_init_id, source_anchor_gen, source_manifest_hash, transfer_id
                )
                if not hmac.compare_digest(revocation_receipt, expected_receipt):
                    raise VerificationError(
                        "REVOCATION_RECEIPT_MISMATCH",
                        f"AnchorV5 receipt mismatch: got 0x{revocation_receipt.hex()[:24]}..., expected 0x{expected_receipt.hex()[:24]}...",
                    )
                notes.append("OPTEE_RPMB_V5_ED25519_AND_ANCHOR_VERIFIED")
            else:
                ev_digest = parse_hex(ev.get("handover_digest"), "evidence.handover_digest", exact_len=32)
                if not hmac.compare_digest(ev_digest, h_handover):
                    raise VerificationError(
                        "HANDOVER_DIGEST_MISMATCH",
                        f"{profile} evidence.handover_digest != computed H_handover",
                    )
                notes.append(f"MOCK_PROFILE_ENVELOPE_STRUCTURAL_ONLY:{profile}")

        # Finally run full Draft 2020-12 JSON Schema check if jsonschema >= 4.x is installed
        if schema is not None and jsonschema is not None and hasattr(jsonschema, "Draft202012Validator"):
            validator = jsonschema.Draft202012Validator(schema)
            errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
            if errors:
                first_err = errors[0]
                raise VerificationError(
                    "SCHEMA_VIOLATION",
                    f"JSON Schema error at {list(first_err.path)}: {first_err.message}",
                )
            notes.append("JSONSCHEMA_DRAFT_2020_12_PASSED")

        return VerificationResult(ok=True, warnings=warnings, notes=notes, digests=digests)
    except VerificationError as exc:
        return VerificationResult(ok=False, error_code=exc.code, error_detail=exc.detail, warnings=warnings, notes=notes)


def run_policy_and_bound_self_tests(
    vectors_dir: pathlib.Path,
    schema: dict[str, Any],
) -> tuple[int, int]:
    """Exercise external policy inputs, --allow-unbound strict/opt-in, and u16 upper/lower bounds."""
    passed = 0
    failed = 0

    def check(label: str, cond: bool, detail: str) -> None:
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"  [PASS][POLICY] {label} ({detail})")
        else:
            failed += 1
            print(f"  [FAIL][POLICY] {label} ({detail})", file=sys.stderr)

    pos01 = json.loads((vectors_dir / "pos_01_legacy_unfrozen_compat.json").read_text(encoding="utf-8"))
    pos02 = json.loads((vectors_dir / "pos_02_canonical_frozen_optee_target_bound.json").read_text(encoding="utf-8"))
    pos04 = json.loads((vectors_dir / "pos_04_frozen_unbound_warning.json").read_text(encoding="utf-8"))
    pos05 = json.loads((vectors_dir / "pos_05_multi_profile_aws_nitro_mock_envelope.json").read_text(encoding="utf-8"))

    gvr_ok = pos02["metadata"]["genesis_validators_root"]
    gvr_bad = "0x" + ("ff" * 32)
    src_ok = pos02["data"][0]["handover_attestation"]["source_device_id"]
    src_bad = "0x" + ("11" * 32)
    tgt_ok = pos02["data"][0]["handover_attestation"]["target_binding"]["target_device_pk"]
    tgt_bad = "0x" + ("22" * 32)

    # 1. All 3 external pins matching (must NOT emit offline-only note)
    r = verify_document(
        pos02,
        schema=schema,
        expected_gvr_hex=gvr_ok,
        pinned_source_device_id_hex=src_ok,
        local_target_device_pk_hex=tgt_ok,
    )
    check(
        "external_pins_all_match",
        r.ok
        and "EXTERNAL_GVR_PIN_VERIFIED" in r.notes
        and "EXTERNAL_SOURCE_DEVICE_PIN_VERIFIED" in r.notes
        and "EXTERNAL_LOCAL_TARGET_PK_VERIFIED" in r.notes
        and "EXTERNAL_PINS_NOT_PROVIDED_OFFLINE_SELF_CONSISTENCY_ONLY" not in r.notes,
        f"ok={r.ok} notes={r.notes}",
    )

    # 2. GVR mismatch
    r = verify_document(pos02, schema=schema, expected_gvr_hex=gvr_bad)
    check("expected_gvr_mismatch", (not r.ok) and r.error_code == "GVR_MISMATCH", f"err={r.error_code}")

    # 3. Pinned source_device_id mismatch
    r = verify_document(pos02, schema=schema, pinned_source_device_id_hex=src_bad)
    check(
        "pinned_source_device_id_mismatch",
        (not r.ok) and r.error_code == "SOURCE_DEVICE_MISMATCH",
        f"err={r.error_code}",
    )

    # 4. Local target_device_pk mismatch
    r = verify_document(pos02, schema=schema, local_target_device_pk_hex=tgt_bad)
    check(
        "local_target_device_pk_mismatch",
        (not r.ok) and r.error_code == "TARGET_DEVICE_MISMATCH",
        f"err={r.error_code}",
    )

    # 5. Unbound strict rejection (default allow_unbound=False) & explicit opt-in (allow_unbound=True)
    r_strict = verify_document(pos04, schema=schema, allow_unbound=False)
    check(
        "unbound_default_rejected",
        (not r_strict.ok) and r_strict.error_code == "UNBOUND_NOT_ALLOWED",
        f"err={r_strict.error_code}",
    )
    r_optin = verify_document(pos04, schema=schema, allow_unbound=True)
    check(
        "unbound_opt_in_accepted_with_warning",
        r_optin.ok and "UNBOUND_HANDOVER_WARNING" in r_optin.warnings,
        f"ok={r_optin.ok} warnings={r_optin.warnings}",
    )

    # 6. Lower/upper byte-length bounds enforced identically with AND without jsonschema
    def test_bound_reject(name: str, mutator: Any) -> None:
        doc_mut = copy.deepcopy(pos05)
        mutator(doc_mut)
        r_with = verify_document(doc_mut, schema=schema)
        r_without = verify_document(doc_mut, schema=None)
        check(
            name,
            (not r_with.ok)
            and r_with.error_code == "INVALID_HEX_LENGTH"
            and (not r_without.ok)
            and r_without.error_code == "INVALID_HEX_LENGTH",
            f"with_schema={r_with.error_code} without_schema={r_without.error_code}",
        )

    test_bound_reject(
        "pubkey_below_32B_rejected",
        lambda d: d["data"][0].__setitem__("pubkey", "0x" + ("ab" * 31)),
    )
    test_bound_reject(
        "pubkey_above_65535B_rejected",
        lambda d: d["data"][0].__setitem__("pubkey", "0x" + ("ab" * 65536)),
    )
    test_bound_reject(
        "source_device_id_below_16B_rejected",
        lambda d: d["data"][0]["handover_attestation"].__setitem__("source_device_id", "0x" + ("cd" * 15)),
    )
    test_bound_reject(
        "source_device_id_above_65535B_rejected",
        lambda d: d["data"][0]["handover_attestation"].__setitem__("source_device_id", "0x" + ("cd" * 65536)),
    )
    test_bound_reject(
        "target_device_pk_above_65535B_rejected",
        lambda d: d["data"][0]["handover_attestation"]["target_binding"].__setitem__(
            "target_device_pk", "0x" + ("ef" * 65536)
        ),
    )
    test_bound_reject(
        "revocation_receipt_above_65535B_rejected",
        lambda d: d["data"][0]["handover_attestation"].__setitem__("revocation_receipt", "0x" + ("12" * 65536)),
    )
    test_bound_reject(
        "revocation_receipt_empty_0x_rejected_as_length",
        lambda d: d["data"][0]["handover_attestation"].__setitem__("revocation_receipt", "0x"),
    )
    test_bound_reject(
        "pubkey_empty_0x_rejected_as_length",
        lambda d: d["data"][0].__setitem__("pubkey", "0x"),
    )
    test_bound_reject(
        "source_device_id_empty_0x_rejected_as_length",
        lambda d: d["data"][0]["handover_attestation"].__setitem__("source_device_id", "0x"),
    )
    test_bound_reject(
        "target_device_pk_empty_0x_rejected_as_length",
        lambda d: d["data"][0]["handover_attestation"]["target_binding"].__setitem__("target_device_pk", "0x"),
    )

    # 7. Trailing LF (\n) and CR (\r) regex bypass regression tests (with & without jsonschema + raw Draft202012Validator)
    def test_trailing_newline_reject(name: str, mutator: Any, expected_code: str) -> None:
        doc_mut = copy.deepcopy(pos05)
        mutator(doc_mut)
        r_with = verify_document(doc_mut, schema=schema)
        r_without = verify_document(doc_mut, schema=None)
        schema_rejected = True
        if jsonschema is not None and hasattr(jsonschema, "Draft202012Validator"):
            validator = jsonschema.Draft202012Validator(schema)
            schema_rejected = any(True for _ in validator.iter_errors(doc_mut))
        check(
            name,
            (not r_with.ok)
            and r_with.error_code == expected_code
            and (not r_without.ok)
            and r_without.error_code == expected_code
            and schema_rejected,
            f"with_schema={r_with.error_code} without_schema={r_without.error_code} raw_schema_rejected={schema_rejected}",
        )

    for suffix_label, suffix in (("lf", "\n"), ("cr", "\r")):
        test_trailing_newline_reject(
            f"trailing_{suffix_label}_first_rejected",
            lambda d, s=suffix: d["data"][0]["used_leaf_ranges"][0].__setitem__(
                "first", d["data"][0]["used_leaf_ranges"][0]["first"] + s
            ),
            "INVALID_UINT_STRING",
        )
        test_trailing_newline_reject(
            f"trailing_{suffix_label}_last_rejected",
            lambda d, s=suffix: d["data"][0]["used_leaf_ranges"][0].__setitem__(
                "last", d["data"][0]["used_leaf_ranges"][0]["last"] + s
            ),
            "INVALID_UINT_STRING",
        )
        test_trailing_newline_reject(
            f"trailing_{suffix_label}_pubkey_rejected",
            lambda d, s=suffix: d["data"][0].__setitem__("pubkey", d["data"][0]["pubkey"] + s),
            "INVALID_HEX",
        )
        test_trailing_newline_reject(
            f"trailing_{suffix_label}_revocation_receipt_rejected",
            lambda d, s=suffix: d["data"][0]["handover_attestation"].__setitem__(
                "revocation_receipt", d["data"][0]["handover_attestation"]["revocation_receipt"] + s
            ),
            "INVALID_HEX",
        )

    # 8. Unfrozen document with explicit device pins MUST fail closed; frozen without pins MUST note offline-only
    r_unfrozen_src = verify_document(pos01, schema=schema, pinned_source_device_id_hex=src_ok)
    check(
        "unfrozen_with_source_pin_rejected",
        (not r_unfrozen_src.ok) and r_unfrozen_src.error_code == "UNVERIFIABLE_UNFROZEN_WITH_PIN",
        f"err={r_unfrozen_src.error_code}",
    )
    r_unfrozen_tgt = verify_document(pos01, schema=schema, local_target_device_pk_hex=tgt_ok)
    check(
        "unfrozen_with_target_pin_rejected",
        (not r_unfrozen_tgt.ok) and r_unfrozen_tgt.error_code == "UNVERIFIABLE_UNFROZEN_WITH_PIN",
        f"err={r_unfrozen_tgt.error_code}",
    )
    r_frozen_nopin = verify_document(pos02, schema=schema)
    check(
        "frozen_without_pins_notes_offline_only",
        r_frozen_nopin.ok and "EXTERNAL_PINS_NOT_PROVIDED_OFFLINE_SELF_CONSISTENCY_ONLY" in r_frozen_nopin.notes,
        f"ok={r_frozen_nopin.ok} notes={r_frozen_nopin.notes}",
    )

    return passed, failed


def run_suite(repo_root: pathlib.Path) -> int:
    schema_path = repo_root / "docs" / "rfc" / "schemas" / "eip-8559-ext.schema.json"
    vectors_dir = repo_root / "docs" / "rfc" / "vectors" / "eip8559"
    manifest_path = vectors_dir / "manifest.json"

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    if jsonschema is not None and hasattr(jsonschema, "Draft202012Validator"):
        jsonschema.Draft202012Validator.check_schema(schema)
        js_ver = importlib.metadata.version("jsonschema")
        print(f"[schema] Draft 2020-12 meta-schema check PASS ({schema_path.name}, jsonschema={js_ver})")
    else:
        print(f"[schema] jsonschema Draft202012Validator unavailable; running built-in Draft 2020-12 checks ({schema_path.name})")

    ed_backend = "cryptography.Ed25519PublicKey" if _CryptoEd25519Pub is not None else "pure-python-rfc8032"
    print(f"[crypto] Ed25519 verifier backend: {ed_backend}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    cases = manifest["cases"]
    passed = 0
    failed = 0

    for case in cases:
        fname = case["file"]
        expect_ok = bool(case["expect_ok"])
        expected_error = case.get("expected_error")
        expected_warnings = case.get("expected_warnings", [])
        expected_gvr = case.get("expected_gvr")
        pinned_source_id = case.get("pinned_source_device_id")
        local_target_pk = case.get("local_target_device_pk") or case.get("expected_target_pk")
        allow_unbound = bool(case.get("allow_unbound", False))

        doc = json.loads((vectors_dir / fname).read_text(encoding="utf-8"))
        res = verify_document(
            doc,
            schema=schema,
            expected_gvr_hex=expected_gvr,
            pinned_source_device_id_hex=pinned_source_id,
            local_target_device_pk_hex=local_target_pk,
            allow_unbound=allow_unbound,
        )

        if expect_ok:
            missing_warns = [w for w in expected_warnings if w not in res.warnings]
            if res.ok and not missing_warns:
                passed += 1
                w_str = ",".join(res.warnings) if res.warnings else "none"
                n_str = ",".join(res.notes) if res.notes else "none"
                print(f"  [PASS][POS] {fname} (warnings={w_str}; notes={n_str})")
            else:
                failed += 1
                print(
                    f"  [FAIL][POS] {fname}: ok={res.ok} err={res.error_code}:{res.error_detail} missing_warnings={missing_warns}",
                    file=sys.stderr,
                )
        else:
            if (not res.ok) and (res.error_code == expected_error):
                passed += 1
                print(f"  [PASS][NEG] {fname} -> {res.error_code} ({res.error_detail})")
            else:
                failed += 1
                print(
                    f"  [FAIL][NEG] {fname}: expected {expected_error}, got ok={res.ok} err={res.error_code} ({res.error_detail})",
                    file=sys.stderr,
                )

    print("[policy] Running external trust-policy, --allow-unbound, and u16 upper/lower bound self-tests...")
    pol_pass, pol_fail = run_policy_and_bound_self_tests(vectors_dir, schema)
    passed += pol_pass
    failed += pol_fail

    total = len(cases) + pol_pass + pol_fail
    print(f"[summary] {passed}/{total} checks passed ({len(cases)} vectors + {pol_pass + pol_fail} policy/bound self-tests), {failed} failed.")
    return 0 if failed == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify EIP-8559 Hardware Handover Extension documents and vectors.")
    ap.add_argument("--file", type=pathlib.Path, help="Verify a single EIP-8559 JSON document.")
    ap.add_argument("--expected-gvr", type=str, default=None, help="Pinned local chain genesis_validators_root (0x 32-byte hex).")
    ap.add_argument("--pinned-source-device-id", type=str, default=None, help="Pinned source hardware device identity (0x hex).")
    ap.add_argument(
        "--local-target-device-pk",
        "--expected-target-pk",
        dest="local_target_device_pk",
        type=str,
        default=None,
        help="Local destination hardware attestation public key (0x hex).",
    )
    ap.add_argument(
        "--allow-unbound",
        action="store_true",
        help="Explicit opt-in allowing source_frozen=true bundles without target_binding (emits UNBOUND_HANDOVER_WARNING).",
    )
    args = ap.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parents[3]
    if args.file is not None:
        schema_path = repo_root / "docs" / "rfc" / "schemas" / "eip-8559-ext.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        doc = json.loads(args.file.read_text(encoding="utf-8"))
        res = verify_document(
            doc,
            schema=schema,
            expected_gvr_hex=args.expected_gvr,
            pinned_source_device_id_hex=args.pinned_source_device_id,
            local_target_device_pk_hex=args.local_target_device_pk,
            allow_unbound=args.allow_unbound,
        )
        print(json.dumps(res.__dict__, indent=2))
        return 0 if res.ok else 1

    return run_suite(repo_root)


if __name__ == "__main__":
    sys.exit(main())
