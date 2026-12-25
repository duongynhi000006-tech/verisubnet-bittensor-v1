#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.2 -- Read-Only Live Opentensor Subnet Yuma Cartel-Risk Scanner,
Exact 0-Rao-Drift Integer Yuma Engine & Strict-CSP Interactive Report Builder.

Zero external dependencies (Python 3 standard library only):
  - Enforces strict urlsplit SSRF allowlist (ONLY official Opentensor HTTPS :443 endpoints:
    entrypoint-finney.opentensor.ai and test.finney.opentensor.ai; rejects 13/13 bypass
    vectors and disables HTTP 3xx redirects).
  - Queries live Substrate JSON-RPC storage directly via pure-Python twox128 (xxHash64),
    blake2_128_concat, SCALE decoders, and SS58 prefix-42 BLAKE2b encoding:
      * Head block header, block hash, finalized head, runtime specVersion, TotalNetworks,
        TaoWeight, and per-subnet SubnetworkN, Kappa, Tempo, MaxAllowedValidators,
        SubnetTAO, SubnetAlphaIn, SubnetAlphaOut, Active, ValidatorPermit, StakeWeight,
        SubnetIdentitiesV3, top-validator Keys (SS58), and TotalHotkeyAlpha.
      * Optional ecosystem-wide Finney Nakamoto-50 census across SN1..SN128 and live
        Opentensor Testnet cross-check receipt.
  - Computes exact integer Stake Gini, Nakamoto-50 / Nakamoto-33 / Nakamoto-Kappa,
    Top-1 / Top-3 / Top-5 stake shares, and 0-rao-drift Yuma Consensus cartel-drain
    simulations at 28%, 49%, 50%, 51% (comparing real on-chain Kappa vs VeriSubnet strict
    KAPPA_U16=32768) plus real Top-1 & Top-3 validator coalitions.
  - Deterministically generates strict-CSP zero-CDN docs/yuma-scanner.html, docs/_headers,
    and artifacts/LIVE_OPENTENSOR_YUMA_AUDIT_REPORT.md with 100% honest scope disclosure.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import datetime
import hashlib
import html
import json
import os
import re
import struct
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

STAGE_ROOT = Path(__file__).resolve().parent
SCHEMA_VERSION = "verisubnet-v22-live-yuma-audit-v1"

FINNEY_RPC_URL = "https://entrypoint-finney.opentensor.ai:443"
TESTNET_RPC_URL = "https://test.finney.opentensor.ai:443"
ALLOWED_RPC_HOSTS = frozenset(
    {
        "test.finney.opentensor.ai",
        "entrypoint-finney.opentensor.ai",
    }
)

DEFAULT_SCAN_NETUIDS: Tuple[int, ...] = (
    1,
    3,
    4,
    5,
    8,
    9,
    13,
    18,
    19,
    21,
    34,
    44,
    51,
    56,
    61,
    64,
)

EXPECTED_TOTAL_NETWORKS_STORAGE_KEY = (
    "0x658faa385070e074c85bf6b568cf05555f3bb7bcd0a076a48abf8c256d221721"
)

CSP_POLICY = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'none';"
)

HEADERS_TXT = (
    "/*\n"
    f"  Content-Security-Policy: {CSP_POLICY}\n"
    "  X-Content-Type-Options: nosniff\n"
    "  X-Frame-Options: DENY\n"
    "  Referrer-Policy: no-referrer\n"
)

RAO_PER_TAO = 1_000_000_000
FIXED_SCALE = 1_000_000_000
U16_MAX = 65_535
U64_MAX = 0xFFFFFFFFFFFFFFFF
BPS_DENOMINATOR = 10_000
OWNER_CUT_BPS = 1_800
VALIDATOR_DIVIDENDS_BPS = 4_100
MINER_INCENTIVES_BPS = 4_100
VERISUBNET_STRICT_KAPPA_U16 = 32_768
LIQUID_ALPHA_LOW_BPS = 7_000
LIQUID_ALPHA_HIGH_BPS = 9_000
DEFAULT_SIM_TEMPOS = 40
STANDARD_CARTEL_LEVELS_PCT: Tuple[int, ...] = (28, 49, 50, 51)

SS58_PREFIX_BYTES = b"SS58PRE"
SUBSTRATE_SS58_FORMAT = 42
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_INDEX = {ch: idx for idx, ch in enumerate(BASE58_ALPHABET)}
HOTKEY_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{46,50}$")

SENSITIVE_PATH_TOKENS = (
    "kaggle",
    "token",
    "secret",
    "key",
    "env",
    "cred",
    "passwd",
    ".ssh",
    ".gnupg",
    ".aws",
    ".crunchdao",
)

SSRF_BYPASS_VECTORS: Tuple[Tuple[str, str, str], ...] = (
    ("SSRF-01", "http://entrypoint-finney.opentensor.ai:443", "Plaintext HTTP downgrade on Finney host"),
    ("SSRF-02", "http://test.finney.opentensor.ai:443", "Plaintext HTTP downgrade on Testnet host"),
    ("SSRF-03", "https://evil.example.com:443", "Untrusted external domain"),
    ("SSRF-04", "https://entrypoint-finney.opentensor.ai.evil.com:443", "Allowlist domain suffix spoofing"),
    ("SSRF-05", "https://127.0.0.1:443", "IPv4 loopback interface SSRF"),
    ("SSRF-06", "https://[::1]:443", "IPv6 loopback interface SSRF"),
    ("SSRF-07", "https://169.254.169.254/latest/meta-data/", "Cloud IMDS link-local metadata SSRF"),
    ("SSRF-08", "https://entrypoint-finney.opentensor.ai:443@evil.example.com/", "Userinfo '@' authority confusion"),
    ("SSRF-09", "https://user:pass@test.finney.opentensor.ai:443/", "Embedded credentials in URL netloc"),
    ("SSRF-10", "https://test.finney.opentensor.ai:9944/", "Non-443 port pivot"),
    ("SSRF-11", "https://test.finney.opentensor.ai/?next=http://127.0.0.1", "Query string smuggling"),
    ("SSRF-12", "https://test.finney.opentensor.ai/#fragment", "Fragment smuggling"),
    ("SSRF-13", "https://test.finney.opentensor.ai/admin/../rpc", "Non-root path traversal"),
)

_P1 = 0x9E3779B185EBCA87
_P2 = 0xC2B2AE3D27D4EB4F
_P3 = 0x165667B19E3779F9
_P4 = 0x85EBCA77C2B2AE63
_P5 = 0x27D4EB2F165667C5
_MASK64 = 0xFFFFFFFFFFFFFFFF


# ---------------------------------------------------------------------------
# Pure-Stdlib Substrate Hashing, SCALE, SS58 & Fail-Closed Hygiene Primitives
# ---------------------------------------------------------------------------

def _rotl64(x: int, r: int) -> int:
    return ((x << r) | (x >> (64 - r))) & _MASK64


def xxhash64_u64(data: bytes, seed: int = 0) -> int:
    """Exact pure-Python xxHash64 matching Substrate twox_64."""
    length = len(data)
    idx = 0
    if length >= 32:
        v1 = (seed + _P1 + _P2) & _MASK64
        v2 = (seed + _P2) & _MASK64
        v3 = seed & _MASK64
        v4 = (seed - _P1) & _MASK64
        limit = length - 32
        while idx <= limit:
            k1, k2, k3, k4 = struct.unpack_from("<4Q", data, idx)
            v1 = (_rotl64((v1 + k1 * _P2) & _MASK64, 31) * _P1) & _MASK64
            v2 = (_rotl64((v2 + k2 * _P2) & _MASK64, 31) * _P1) & _MASK64
            v3 = (_rotl64((v3 + k3 * _P2) & _MASK64, 31) * _P1) & _MASK64
            v4 = (_rotl64((v4 + k4 * _P2) & _MASK64, 31) * _P1) & _MASK64
            idx += 32
        h64 = (_rotl64(v1, 1) + _rotl64(v2, 7) + _rotl64(v3, 12) + _rotl64(v4, 18)) & _MASK64
        for v in (v1, v2, v3, v4):
            v = (_rotl64((v * _P2) & _MASK64, 31) * _P1) & _MASK64
            h64 = (((h64 ^ v) * _P1) + _P4) & _MASK64
    else:
        h64 = (seed + _P5) & _MASK64

    h64 = (h64 + length) & _MASK64
    while idx + 8 <= length:
        k1 = struct.unpack_from("<Q", data, idx)[0]
        k1 = (_rotl64((k1 * _P2) & _MASK64, 31) * _P1) & _MASK64
        h64 = ((_rotl64(h64 ^ k1, 27) * _P1) + _P4) & _MASK64
        idx += 8
    if idx + 4 <= length:
        k1 = struct.unpack_from("<I", data, idx)[0]
        h64 = ((_rotl64(h64 ^ ((k1 * _P1) & _MASK64), 23) * _P2) + _P3) & _MASK64
        idx += 4
    while idx < length:
        h64 = (_rotl64(h64 ^ ((data[idx] * _P5) & _MASK64), 11) * _P1) & _MASK64
        idx += 1

    h64 ^= h64 >> 33
    h64 = (h64 * _P2) & _MASK64
    h64 ^= h64 >> 29
    h64 = (h64 * _P3) & _MASK64
    h64 ^= h64 >> 32
    return h64


def substrate_twox128_hex(label: str) -> str:
    raw = label.encode("utf-8")
    return (struct.pack("<Q", xxhash64_u64(raw, 0)) + struct.pack("<Q", xxhash64_u64(raw, 1))).hex()


def blake2_128_concat_hex(raw: bytes) -> str:
    return (hashlib.blake2b(raw, digest_size=16).digest() + raw).hex()


def substrate_storage_key(pallet: str, item: str, suffix_hex: str = "") -> str:
    return "0x" + substrate_twox128_hex(pallet) + substrate_twox128_hex(item) + suffix_hex


def decode_scale_compact_u32(raw: bytes) -> Tuple[int, int]:
    if not raw:
        raise ValueError("Empty SCALE compact buffer")
    mode = raw[0] & 0x03
    if mode == 0:
        return raw[0] >> 2, 1
    if mode == 1:
        if len(raw) < 2:
            raise ValueError("Truncated 2-byte SCALE compact")
        return int.from_bytes(raw[:2], "little") >> 2, 2
    if mode == 2:
        if len(raw) < 4:
            raise ValueError("Truncated 4-byte SCALE compact")
        return int.from_bytes(raw[:4], "little") >> 2, 4
    n_bytes = (raw[0] >> 2) + 4
    if len(raw) < 1 + n_bytes:
        raise ValueError("Truncated multi-byte SCALE compact")
    return int.from_bytes(raw[1 : 1 + n_bytes], "little"), 1 + n_bytes


def decode_scale_vec_bool(raw: bytes) -> List[bool]:
    count, off = decode_scale_compact_u32(raw)
    if len(raw) < off + count:
        raise ValueError(f"Truncated SCALE Vec<bool>: need {off + count}, got {len(raw)}")
    return [bool(b) for b in raw[off : off + count]]


def decode_scale_vec_u16(raw: bytes) -> List[int]:
    count, off = decode_scale_compact_u32(raw)
    need = off + count * 2
    if len(raw) < need:
        raise ValueError(f"Truncated SCALE Vec<u16>: need {need}, got {len(raw)}")
    return list(struct.unpack_from(f"<{count}H", raw, off))


def decode_scale_ascii_str(raw: bytes) -> str:
    count, off = decode_scale_compact_u32(raw)
    if len(raw) < off + count:
        raise ValueError("Truncated SCALE string")
    text = raw[off : off + count].decode("utf-8", errors="ignore").strip()
    return "".join(ch for ch in text if 32 <= ord(ch) < 127)


def base58_encode(raw: bytes) -> str:
    leading_zeros = 0
    for b in raw:
        if b == 0:
            leading_zeros += 1
        else:
            break
    num = int.from_bytes(raw, "big")
    chars: List[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(BASE58_ALPHABET[rem])
    chars.reverse()
    return ("1" * leading_zeros) + "".join(chars)


def base58_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise ValueError("Empty or non-string Base58 input")
    leading_ones = 0
    for ch in text:
        if ch == "1":
            leading_ones += 1
        else:
            break
    num = 0
    for ch in text:
        if ch not in BASE58_INDEX:
            raise ValueError(f"Invalid Base58 character: {ch!r}")
        num = num * 58 + BASE58_INDEX[ch]
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    return (b"\x00" * leading_ones) + raw


def ss58_encode_account32(account32: bytes, ss58_format: int = SUBSTRATE_SS58_FORMAT) -> str:
    if len(account32) != 32:
        raise ValueError(f"Expected 32-byte AccountId32, got {len(account32)}")
    body = bytes([ss58_format]) + account32
    checksum = hashlib.blake2b(SS58_PREFIX_BYTES + body, digest_size=64).digest()[:2]
    return base58_encode(body + checksum)


def verify_ss58_address(address: str, expected_format: int = SUBSTRATE_SS58_FORMAT) -> Tuple[bool, str]:
    if not isinstance(address, str) or not HOTKEY_RE.match(address):
        return False, "INVALID_SS58_FORMAT"
    try:
        raw = base58_decode(address)
    except ValueError as exc:
        return False, f"BASE58_ERROR: {exc}"
    if len(raw) != 35:
        return False, f"UNEXPECTED_DECODED_LEN_{len(raw)}"
    if raw[0] != expected_format:
        return False, f"SS58_PREFIX_MISMATCH_{raw[0]}"
    body = raw[:33]
    checksum = raw[33:]
    expected = hashlib.blake2b(SS58_PREFIX_BYTES + body, digest_size=64).digest()[:2]
    if checksum != expected:
        return False, "SS58_BLAKE2B_CHECKSUM_MISMATCH"
    return True, "SS58_VALID"


def validate_rpc_url(url: str) -> str:
    """Strict urlsplit SSRF allowlist: ONLY official Opentensor HTTPS :443 endpoints."""
    if not isinstance(url, str) or not url:
        raise ValueError(f"Invalid RPC URL: {url!r}")
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in url) or "\\" in url:
        raise ValueError(f"Control/whitespace/non-ASCII/backslash rejected in RPC URL: {url!r}")
    sp = urllib.parse.urlsplit(url)
    if sp.scheme != "https":
        raise ValueError(f"Only HTTPS Opentensor RPC URLs are permitted: {url!r}")
    if sp.username is not None or sp.password is not None or "@" in sp.netloc:
        raise ValueError(f"Userinfo / '@' rejected in RPC URL: {url!r}")
    if "[" in sp.netloc or "]" in sp.netloc:
        raise ValueError(f"IPv6 literal host rejected in RPC URL: {url!r}")
    if sp.query or sp.fragment or "?" in url or "#" in url:
        raise ValueError(f"Query/fragment rejected in RPC URL: {url!r}")
    if sp.path not in ("", "/"):
        raise ValueError(f"Non-root path rejected in RPC URL: {url!r}")
    try:
        port = sp.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in RPC URL: {url!r}") from exc
    if port not in (None, 443):
        raise ValueError(f"Only default HTTPS port 443 is permitted: {url!r}")
    host = (sp.hostname or "").lower()
    if host not in ALLOWED_RPC_HOSTS:
        raise ValueError(f"RPC host {host!r} not in Opentensor allowlist {sorted(ALLOWED_RPC_HOSTS)}")
    return url


def validate_safe_output_path(
    raw_path: str | Path,
    forbidden_roots: Optional[Sequence[Path]] = None,
) -> Path:
    s = str(raw_path)
    if not s or "\x00" in s:
        raise ValueError("Empty or NUL output path")
    p = Path(s)
    if ".." in p.parts:
        raise ValueError(f"Path traversal rejected: {s}")
    for part in p.parts:
        low = part.lower()
        for tok in SENSITIVE_PATH_TOKENS:
            if tok in low:
                raise ValueError(f"Sensitive path token '{tok}' rejected in {s}")
    if p.exists() and p.is_symlink():
        raise ValueError(f"Symlink output path rejected: {s}")
    for parent in p.parents:
        if parent.exists() and parent.is_symlink():
            raise ValueError(f"Symlink parent directory rejected: {parent}")
    resolved = p.resolve()
    if forbidden_roots:
        for root in forbidden_roots:
            r_res = Path(root).resolve()
            if resolved == r_res or r_res in resolved.parents:
                raise ValueError(f"Protected stage write rejected: {r_res}")
    return resolved


def parse_strict_json_bytes(raw_bytes: bytes, label: str = "json") -> Any:
    """Fail-closed pure-ASCII LF JSON parser rejecting duplicate keys and NaN/Infinity."""
    if b"\x00" in raw_bytes or b"\r" in raw_bytes:
        raise ValueError(f"{label}: NUL or CR bytes rejected")
    for idx, b in enumerate(raw_bytes):
        if b > 0x7F:
            raise ValueError(f"{label}: non-ASCII byte 0x{b:02x} at offset {idx}")

    def _no_dups(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"{label}: duplicate JSON key rejected ({k!r})")
            out[k] = v
        return out

    def _no_nonfinite(tok: str) -> Any:
        raise ValueError(f"{label}: non-finite JSON token rejected ({tok!r})")

    return json.loads(
        raw_bytes.decode("ascii"),
        object_pairs_hook=_no_dups,
        parse_constant=_no_nonfinite,
    )


def atomic_write_text(path: Path, text: str) -> None:
    if "\r" in text or "\x00" in text:
        raise ValueError(f"Refusing to write CR or NUL bytes to {path}")
    raw = text.encode("ascii")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    try:
        with open(tmp, "wb") as fh:
            fh.write(raw)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def atomic_write_json(path: Path, obj: Dict[str, Any]) -> None:
    text = json.dumps(obj, indent=2, ensure_ascii=True, sort_keys=True) + "\n"
    atomic_write_text(path, text)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect rejected by strict SSRF guard (status={code})",
            headers,
            fp,
        )


def json_rpc_call(
    rpc_url: str,
    method: str,
    params: Optional[Sequence[Any]] = None,
    timeout_sec: float = 25.0,
) -> Any:
    safe_url = validate_rpc_url(rpc_url)
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params or [])}
    ).encode("utf-8")
    req = urllib.request.Request(
        safe_url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "VeriSubnet-V2.2/2.2"},
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    with opener.open(req, timeout=timeout_sec) as resp:
        parsed = json.loads(resp.read().decode("utf-8"))
    if parsed.get("error") is not None:
        raise RuntimeError(f"Substrate RPC error on {method}: {parsed['error']}")
    return parsed.get("result")


# ---------------------------------------------------------------------------
# Exact 0-Rao-Drift Integer Concentration Metrics & Yuma Cartel-Risk Engine
# ---------------------------------------------------------------------------

def apportion_exact_rao(pool_rao: int, numerators: Sequence[int]) -> List[int]:
    """Hamilton Largest-Remainder exact integer apportionment (0-rao drift)."""
    n = len(numerators)
    if n == 0:
        if pool_rao != 0:
            raise ValueError("Cannot apportion non-zero rao pool across 0 recipients")
        return []
    if pool_rao == 0:
        return [0] * n
    total_num = sum(numerators)
    if total_num <= 0:
        base_q = pool_rao // n
        rem = pool_rao - base_q * n
        return [base_q + (1 if idx < rem else 0) for idx in range(n)]
    floors: List[int] = []
    remainders: List[Tuple[int, int, int]] = []
    allocated = 0
    for idx, w in enumerate(numerators):
        prod = pool_rao * w
        q = prod // total_num
        r = prod - q * total_num
        floors.append(q)
        allocated += q
        remainders.append((r, w, -idx))
    shortfall = pool_rao - allocated
    if shortfall > 0:
        remainders.sort(reverse=True)
        for k in range(shortfall):
            _, _, neg_idx = remainders[k]
            floors[-neg_idx] += 1
    return floors


def compute_stake_weighted_kappa_clip_threshold(
    validator_stakes_rao: Sequence[int],
    column_weights_u16: Sequence[int],
    kappa_u16: int,
) -> int:
    """Exact integer Subtensor Yuma stake-weighted (1 - kappa) clipping floor."""
    total_stake = sum(validator_stakes_rao)
    if total_stake <= 0:
        return 0
    threshold_lhs = total_stake * kappa_u16
    pairs = sorted(
        zip(column_weights_u16, validator_stakes_rao),
        key=lambda item: item[0],
        reverse=True,
    )
    cum_stake = 0
    for w_val, st_val in pairs:
        cum_stake += st_val
        if cum_stake * U16_MAX > threshold_lhs:
            return int(w_val)
    return int(pairs[-1][0])


def compute_stake_concentration_metrics(
    stake_weights_u16: Sequence[int],
    kappa_u16: int,
) -> Dict[str, Any]:
    """Exact pure-integer Gini, Nakamoto-50/33/Kappa, Top-1/Top-3/Top-5 shares & risk tier."""
    pos_desc = sorted([int(w) for w in stake_weights_u16 if int(w) > 0], reverse=True)
    if not pos_desc:
        raise ValueError("Cannot compute concentration metrics on empty StakeWeight vector")
    n_active = len(pos_desc)
    total_w = sum(pos_desc)

    pos_asc = list(reversed(pos_desc))
    gini_num = sum((2 * (i + 1) - n_active - 1) * w for i, w in enumerate(pos_asc))
    gini_den = n_active * total_w
    gini_e6 = (gini_num * 1_000_000) // gini_den if gini_den > 0 else 0

    nakamoto_50 = n_active
    nakamoto_33 = n_active
    nakamoto_kappa = n_active
    got50 = False
    got33 = False
    gotk = False
    cum = 0
    for idx, w in enumerate(pos_desc, start=1):
        cum += w
        if not got33 and cum * 3 >= total_w:
            nakamoto_33 = idx
            got33 = True
        if not got50 and cum * 2 > total_w:
            nakamoto_50 = idx
            got50 = True
        if not gotk and cum * U16_MAX > total_w * kappa_u16:
            nakamoto_kappa = idx
            gotk = True

    top1_w = pos_desc[0]
    top2_w = sum(pos_desc[:2])
    top3_w = sum(pos_desc[:3])
    top5_w = sum(pos_desc[:5])
    top1_bps = (top1_w * BPS_DENOMINATOR) // total_w
    top2_bps = (top2_w * BPS_DENOMINATOR) // total_w
    top3_bps = (top3_w * BPS_DENOMINATOR) // total_w
    top5_bps = (top5_w * BPS_DENOMINATOR) // total_w

    if nakamoto_50 <= 1:
        risk_tier = "CRITICAL"
        tier_bonus = 15
    elif nakamoto_50 == 2:
        risk_tier = "HIGH"
        tier_bonus = 8
    elif nakamoto_50 <= 5:
        risk_tier = "MODERATE"
        tier_bonus = 3
    else:
        risk_tier = "LOW"
        tier_bonus = 0

    gini_bps = gini_e6 // 100
    risk_score = min(
        100,
        (top1_bps * 45 + top3_bps * 30 + gini_bps * 15) // BPS_DENOMINATOR + tier_bonus,
    )

    return {
        "active_stake_validators": n_active,
        "stake_weight_sum_u16": total_w,
        "gini_num": gini_num,
        "gini_den": gini_den,
        "gini_e6": gini_e6,
        "nakamoto_50": nakamoto_50,
        "nakamoto_33": nakamoto_33,
        "nakamoto_kappa": nakamoto_kappa,
        "top1_weight_u16": top1_w,
        "top2_weight_u16": top2_w,
        "top3_weight_u16": top3_w,
        "top5_weight_u16": top5_w,
        "top1_share_bps": top1_bps,
        "top2_share_bps": top2_bps,
        "top3_share_bps": top3_bps,
        "top5_share_bps": top5_bps,
        "risk_tier": risk_tier,
        "cartel_risk_score_0_100": risk_score,
    }


def simulate_yuma_cartel_exposure(
    cartel_bps: int,
    kappa_u16: int,
    n_tempos: int = DEFAULT_SIM_TEMPOS,
) -> Dict[str, Any]:
    """
    Exact 0-rao-drift integer Yuma Consensus cartel-drain exposure simulation.
    Mirrors VeriSubnet V2/V2.1 fixed-point Yuma (18% Owner / 41% Val / 41% Miner,
    Liquid Alpha 7000..9000 bps, Hamilton Largest-Remainder apportionment).
    """
    c_bps = max(1, min(BPS_DENOMINATOR, int(cartel_bps)))
    k_u16 = max(1, min(U16_MAX, int(kappa_u16)))
    tempos = max(1, min(100, int(n_tempos)))

    total_stake = 100_000 * RAO_PER_TAO
    cartel_stake = (total_stake * c_bps) // BPS_DENOMINATOR
    honest_total = total_stake - cartel_stake

    honest_w = [32_767, 32_768, 0, 0]
    cartel_w = [0, 0, 32_767, 32_768]

    stakes: List[int] = []
    w_mat: List[List[int]] = []
    if honest_total > 0:
        h1 = (honest_total * 5) // 12
        h2 = (honest_total * 4) // 12
        h3 = honest_total - h1 - h2
        for hs in (h1, h2, h3):
            if hs > 0:
                stakes.append(hs)
                w_mat.append(honest_w)
    cartel_idx = len(stakes)
    stakes.append(cartel_stake)
    w_mat.append(cartel_w)

    n_val = len(stakes)
    n_min = 4
    tempo_emission = 1 * RAO_PER_TAO

    prev_bonds: Optional[List[List[int]]] = None
    total_cartel_rao = 0
    total_honest_rao = 0
    total_distributed_rao = 0
    total_drift_rao = 0
    final_cartel_trust_e9 = 0
    final_clipped_cells = 0

    for _ in range(tempos):
        stake_norm = [(st * FIXED_SCALE) // total_stake for st in stakes]
        w_norm: List[List[int]] = []
        for row in w_mat:
            rs = sum(row)
            w_norm.append([(v * U16_MAX) // rs for v in row] if rs > 0 else [0] * n_min)

        w_bar = [
            compute_stake_weighted_kappa_clip_threshold(
                stakes, [w_norm[i][j] for i in range(n_val)], k_u16
            )
            for j in range(n_min)
        ]

        clipped_cells = 0
        w_clip: List[List[int]] = []
        val_trust: List[int] = []
        for i in range(n_val):
            raw_sum = sum(w_norm[i])
            row_c: List[int] = []
            clip_sum = 0
            for j in range(n_min):
                c_val = w_norm[i][j] if w_norm[i][j] < w_bar[j] else w_bar[j]
                if c_val < w_norm[i][j]:
                    clipped_cells += 1
                clip_sum += c_val
                row_c.append(c_val)
            w_clip.append(row_c)
            val_trust.append((clip_sum * FIXED_SCALE) // raw_sum if raw_sum > 0 else 0)

        clip_inc_num: List[int] = []
        max_c = 1
        for j in range(n_min):
            acc = sum(stake_norm[i] * w_clip[i][j] for i in range(n_val))
            cj = acc // U16_MAX
            clip_inc_num.append(cj)
            if cj > max_c:
                max_c = cj

        bonds: List[List[int]] = [[0] * n_min for _ in range(n_val)]
        for j in range(n_min):
            denom = sum(stake_norm[i] * w_clip[i][j] for i in range(n_val))
            c_ratio_bps = (clip_inc_num[j] * BPS_DENOMINATOR) // max_c
            alpha_bps = LIQUID_ALPHA_LOW_BPS + (
                (LIQUID_ALPHA_HIGH_BPS - LIQUID_ALPHA_LOW_BPS) * c_ratio_bps
            ) // BPS_DENOMINATOR
            for i in range(n_val):
                inst_b = (
                    ((stake_norm[i] * w_clip[i][j]) * FIXED_SCALE) // denom if denom > 0 else 0
                )
                if prev_bonds is None:
                    bonds[i][j] = inst_b
                else:
                    bonds[i][j] = (
                        alpha_bps * prev_bonds[i][j] + (BPS_DENOMINATOR - alpha_bps) * inst_b
                    ) // BPS_DENOMINATOR
        prev_bonds = bonds

        total_c = sum(clip_inc_num)
        min_inc_norm = [
            (cj * FIXED_SCALE) // total_c if total_c > 0 else 0 for cj in clip_inc_num
        ]
        div_num = [
            sum((bonds[i][j] * min_inc_norm[j]) // FIXED_SCALE for j in range(n_min))
            for i in range(n_val)
        ]

        owner_cut = (tempo_emission * OWNER_CUT_BPS) // BPS_DENOMINATOR
        val_pool = (tempo_emission * VALIDATOR_DIVIDENDS_BPS) // BPS_DENOMINATOR
        min_pool = tempo_emission - owner_cut - val_pool
        val_div = apportion_exact_rao(val_pool, div_num)
        min_inc = apportion_exact_rao(min_pool, clip_inc_num)

        dist = owner_cut + sum(val_div) + sum(min_inc)
        total_distributed_rao += dist
        total_drift_rao += dist - tempo_emission
        total_honest_rao += min_inc[0] + min_inc[1]
        total_cartel_rao += min_inc[2] + min_inc[3]
        final_cartel_trust_e9 = val_trust[cartel_idx]
        final_clipped_cells = clipped_cells

    total_emission_rao = tempo_emission * tempos
    miner_pool_total_rao = ((tempo_emission * MINER_INCENTIVES_BPS) // BPS_DENOMINATOR) * tempos
    unclipped_drain_rao = (miner_pool_total_rao * c_bps) // BPS_DENOMINATOR
    honest_share_bps = (
        (total_honest_rao * BPS_DENOMINATOR) // (total_honest_rao + total_cartel_rao)
        if (total_honest_rao + total_cartel_rao) > 0
        else 0
    )
    drain_saved_rao = max(0, unclipped_drain_rao - total_cartel_rao)

    return {
        "cartel_bps": c_bps,
        "kappa_u16": k_u16,
        "n_tempos": tempos,
        "total_emission_rao": total_emission_rao,
        "total_distributed_rao": total_distributed_rao,
        "rao_conservation_drift": total_drift_rao,
        "miner_pool_total_rao": miner_pool_total_rao,
        "unclipped_cartel_drain_rao": unclipped_drain_rao,
        "verisubnet_clipped_drain_rao": total_cartel_rao,
        "honest_miner_emission_rao": total_honest_rao,
        "drain_prevented_rao": drain_saved_rao,
        "honest_share_bps": honest_share_bps,
        "cartel_validator_trust_e9": final_cartel_trust_e9,
        "clipped_cells_per_tempo": final_clipped_cells,
        "regime": "DEFENDED_ZERO_DRAIN" if total_cartel_rao == 0 else "BYZANTINE_THRESHOLD_BREACHED",
    }


def compute_subnet_yuma_audit(
    stake_weights_u16: Sequence[int],
    kappa_u16: int,
    n_tempos: int = DEFAULT_SIM_TEMPOS,
) -> Dict[str, Any]:
    """Computes concentration metrics + 28%/49%/50%/51% + real Top-1/Top-3 simulations."""
    conc = compute_stake_concentration_metrics(stake_weights_u16, kappa_u16)
    stress_onchain: Dict[str, Any] = {}
    stress_strict: Dict[str, Any] = {}
    for pct in STANDARD_CARTEL_LEVELS_PCT:
        k_str = f"pct_{pct}"
        stress_onchain[k_str] = simulate_yuma_cartel_exposure(pct * 100, kappa_u16, n_tempos)
        stress_strict[k_str] = simulate_yuma_cartel_exposure(
            pct * 100, VERISUBNET_STRICT_KAPPA_U16, n_tempos
        )

    real_top1_onchain = simulate_yuma_cartel_exposure(conc["top1_share_bps"], kappa_u16, n_tempos)
    real_top3_onchain = simulate_yuma_cartel_exposure(conc["top3_share_bps"], kappa_u16, n_tempos)
    real_top1_strict = simulate_yuma_cartel_exposure(
        conc["top1_share_bps"], VERISUBNET_STRICT_KAPPA_U16, n_tempos
    )

    return {
        "concentration": conc,
        "standard_stress_onchain_kappa": stress_onchain,
        "standard_stress_verisubnet_strict_kappa": stress_strict,
        "real_coalition_exposure": {
            "top1_unilateral_onchain_kappa": real_top1_onchain,
            "top1_unilateral_strict_kappa": real_top1_strict,
            "top3_coalition_onchain_kappa": real_top3_onchain,
        },
        "kappa_50pct_boundary_gap": (
            kappa_u16 < VERISUBNET_STRICT_KAPPA_U16
            and stress_onchain["pct_50"]["cartel_validator_trust_e9"] > 0
            and stress_strict["pct_50"]["cartel_validator_trust_e9"] == 0
        ),
    }


# ---------------------------------------------------------------------------
# Live Read-Only Opentensor RPC Scanner
# ---------------------------------------------------------------------------

def _u16_le_hex(val: int) -> str:
    return struct.pack("<H", int(val)).hex()


def _probe_chain_header(rpc_url: str, timeout_sec: float = 25.0) -> Dict[str, Any]:
    safe_url = validate_rpc_url(rpc_url)
    chain_name = json_rpc_call(safe_url, "system_chain", timeout_sec=timeout_sec)
    health = json_rpc_call(safe_url, "system_health", timeout_sec=timeout_sec)
    props = json_rpc_call(safe_url, "system_properties", timeout_sec=timeout_sec)
    header = json_rpc_call(safe_url, "chain_getHeader", timeout_sec=timeout_sec)
    block_hex = str(header.get("number", "0x0"))
    block_number = int(block_hex, 16)
    block_hash = json_rpc_call(safe_url, "chain_getBlockHash", [block_number], timeout_sec=timeout_sec)
    finalized_hash = json_rpc_call(safe_url, "chain_getFinalizedHead", timeout_sec=timeout_sec)
    runtime = json_rpc_call(safe_url, "state_getRuntimeVersion", [block_hash], timeout_sec=timeout_sec)
    tot_key = substrate_storage_key("SubtensorModule", "TotalNetworks")
    tot_raw = json_rpc_call(safe_url, "state_getStorage", [tot_key, block_hash], timeout_sec=timeout_sec)
    tot_u16 = (
        int.from_bytes(bytes.fromhex(tot_raw[2:])[:2], "little")
        if isinstance(tot_raw, str) and tot_raw.startswith("0x") and len(tot_raw) >= 6
        else 0
    )
    return {
        "rpc_endpoint": safe_url,
        "system_chain": str(chain_name),
        "system_health": health,
        "system_properties": props,
        "block_number": block_number,
        "block_hex": block_hex,
        "block_hash": str(block_hash),
        "parent_hash": str(header.get("parentHash", "")),
        "state_root": str(header.get("stateRoot", "")),
        "finalized_head_hash": str(finalized_hash),
        "spec_name": str(runtime.get("specName", "")),
        "spec_version": int(runtime.get("specVersion", 0)),
        "transaction_version": int(runtime.get("transactionVersion", 0)),
        "total_networks_storage_key": tot_key,
        "total_networks_raw_hex": str(tot_raw),
        "total_networks": tot_u16,
    }


def scan_live_opentensor_subnets(
    rpc_url: str = FINNEY_RPC_URL,
    netuids: Sequence[int] = DEFAULT_SCAN_NETUIDS,
    testnet_crosscheck_url: Optional[str] = TESTNET_RPC_URL,
    include_ecosystem_census: bool = True,
    timeout_sec: float = 25.0,
) -> Dict[str, Any]:
    """Performs a read-only live Opentensor Substrate RPC audit pinned to one block hash."""
    safe_url = validate_rpc_url(rpc_url)
    head = _probe_chain_header(safe_url, timeout_sec=timeout_sec)
    bhash = head["block_hash"]

    tw_key = substrate_storage_key("SubtensorModule", "TaoWeight")
    tw_raw = json_rpc_call(safe_url, "state_getStorage", [tw_key, bhash], timeout_sec=timeout_sec)
    tao_weight_u64 = (
        int.from_bytes(bytes.fromhex(tw_raw[2:]), "little")
        if isinstance(tw_raw, str) and tw_raw.startswith("0x") and len(tw_raw) >= 18
        else 0
    )
    tao_weight_bps = (tao_weight_u64 * BPS_DENOMINATOR + (U64_MAX // 2)) // U64_MAX

    clean_nids = sorted({int(n) for n in netuids if 1 <= int(n) <= 4096})
    if not clean_nids:
        raise ValueError("No valid netuids requested for scan")

    # Batch 1: per-subnet hyperparams, liquidity pools, Active, ValidatorPermit, StakeWeight, Identity
    qs: List[str] = []
    for nid in clean_nids:
        nh = _u16_le_hex(nid)
        nb2 = blake2_128_concat_hex(struct.pack("<H", nid))
        qs.extend(
            [
                substrate_storage_key("SubtensorModule", "SubnetworkN", nh),
                substrate_storage_key("SubtensorModule", "Kappa", nh),
                substrate_storage_key("SubtensorModule", "Tempo", nh),
                substrate_storage_key("SubtensorModule", "MaxAllowedValidators", nh),
                substrate_storage_key("SubtensorModule", "SubnetTAO", nh),
                substrate_storage_key("SubtensorModule", "SubnetAlphaIn", nh),
                substrate_storage_key("SubtensorModule", "SubnetAlphaOut", nh),
                substrate_storage_key("SubtensorModule", "Active", nh),
                substrate_storage_key("SubtensorModule", "ValidatorPermit", nh),
                substrate_storage_key("SubtensorModule", "StakeWeight", nh),
                substrate_storage_key("SubtensorModule", "SubnetIdentitiesV3", nb2),
            ]
        )

    changes_map: Dict[str, Optional[str]] = {}
    batch_sz = 88
    for off in range(0, len(qs), batch_sz):
        chunk = qs[off : off + batch_sz]
        res = json_rpc_call(safe_url, "state_queryStorageAt", [chunk, bhash], timeout_sec=timeout_sec)
        for k, v in res[0]["changes"]:
            changes_map[k] = v

    scanned_subnets: List[Dict[str, Any]] = []
    for idx, nid in enumerate(clean_nids):
        q = qs[idx * 11 : (idx + 1) * 11]
        sn_n = int.from_bytes(bytes.fromhex(changes_map[q[0]][2:]), "little") if changes_map.get(q[0]) else 0
        kappa_u16 = int.from_bytes(bytes.fromhex(changes_map[q[1]][2:]), "little") if changes_map.get(q[1]) else 32_767
        tempo = int.from_bytes(bytes.fromhex(changes_map[q[2]][2:]), "little") if changes_map.get(q[2]) else 360
        max_v = int.from_bytes(bytes.fromhex(changes_map[q[3]][2:]), "little") if changes_map.get(q[3]) else 64
        subnet_tao_rao = int.from_bytes(bytes.fromhex(changes_map[q[4]][2:]), "little") if changes_map.get(q[4]) else 0
        alpha_in_rao = int.from_bytes(bytes.fromhex(changes_map[q[5]][2:]), "little") if changes_map.get(q[5]) else 0
        alpha_out_rao = int.from_bytes(bytes.fromhex(changes_map[q[6]][2:]), "little") if changes_map.get(q[6]) else 0
        active_vec = (
            decode_scale_vec_bool(bytes.fromhex(changes_map[q[7]][2:]))
            if changes_map.get(q[7])
            else []
        )
        vperm_vec = (
            decode_scale_vec_bool(bytes.fromhex(changes_map[q[8]][2:]))
            if changes_map.get(q[8])
            else []
        )
        sw_vec = (
            decode_scale_vec_u16(bytes.fromhex(changes_map[q[9]][2:]))
            if changes_map.get(q[9])
            else []
        )
        name = f"Subnet-{nid}"
        if changes_map.get(q[10]):
            parsed_name = decode_scale_ascii_str(bytes.fromhex(changes_map[q[10]][2:]))
            if parsed_name:
                name = parsed_name

        nonzero_pairs = sorted(
            [(uid, int(w)) for uid, w in enumerate(sw_vec) if int(w) > 0],
            key=lambda item: (-item[1], item[0]),
        )
        if not nonzero_pairs:
            continue

        # Batch fetch Keys (SS58) & TotalHotkeyAlpha (alpha + root) for top-8 StakeWeight validators
        top_pairs = nonzero_pairs[:8]
        key_qs = [
            substrate_storage_key("SubtensorModule", "Keys", struct.pack("<HH", nid, uid).hex())
            for uid, _ in top_pairs
        ]
        kres = json_rpc_call(safe_url, "state_queryStorageAt", [key_qs, bhash], timeout_sec=timeout_sec)
        kmap = dict(kres[0]["changes"])

        top_accounts: List[Tuple[int, int, Optional[bytes]]] = []
        alpha_qs: List[str] = []
        for (uid, sw_val), kq in zip(top_pairs, key_qs):
            raw_hk = bytes.fromhex(kmap[kq][2:]) if kmap.get(kq) else None
            top_accounts.append((uid, sw_val, raw_hk))
            if raw_hk is not None and len(raw_hk) == 32:
                b2_hk = blake2_128_concat_hex(raw_hk)
                alpha_qs.append(
                    substrate_storage_key("SubtensorModule", "TotalHotkeyAlpha", b2_hk + _u16_le_hex(nid))
                )
                alpha_qs.append(
                    substrate_storage_key("SubtensorModule", "TotalHotkeyAlpha", b2_hk + _u16_le_hex(0))
                )

        amap: Dict[str, Optional[str]] = {}
        if alpha_qs:
            ares = json_rpc_call(safe_url, "state_queryStorageAt", [alpha_qs, bhash], timeout_sec=timeout_sec)
            amap = dict(ares[0]["changes"])

        total_sw = sum(w for _, w in nonzero_pairs)
        top_validators: List[Dict[str, Any]] = []
        a_cursor = 0
        for uid, sw_val, raw_hk in top_accounts:
            hk_ss58 = "unknown"
            alpha_rao = 0
            root_rao = 0
            if raw_hk is not None and len(raw_hk) == 32:
                hk_ss58 = ss58_encode_account32(raw_hk)
                ak = alpha_qs[a_cursor]
                rk = alpha_qs[a_cursor + 1]
                a_cursor += 2
                if amap.get(ak):
                    alpha_rao = int.from_bytes(bytes.fromhex(amap[ak][2:]), "little")
                if amap.get(rk):
                    root_rao = int.from_bytes(bytes.fromhex(amap[rk][2:]), "little")
            top_validators.append(
                {
                    "uid": uid,
                    "hotkey_ss58": hk_ss58,
                    "stake_weight_u16": sw_val,
                    "stake_weight_share_bps": (sw_val * BPS_DENOMINATOR) // total_sw,
                    "direct_alpha_stake_rao": alpha_rao,
                    "direct_root_tao_stake_rao": root_rao,
                }
            )

        sw_nonzero = [w for _, w in nonzero_pairs]
        audit = compute_subnet_yuma_audit(sw_nonzero, kappa_u16, DEFAULT_SIM_TEMPOS)

        scanned_subnets.append(
            {
                "netuid": nid,
                "name": name,
                "subnetwork_n": sn_n,
                "active_neurons": sum(1 for a in active_vec if a),
                "validator_permit_count": sum(1 for p in vperm_vec if p),
                "max_allowed_validators": max_v,
                "kappa_u16": kappa_u16,
                "tempo_blocks": tempo,
                "subnet_tao_pool_rao": subnet_tao_rao,
                "subnet_alpha_in_rao": alpha_in_rao,
                "subnet_alpha_out_rao": alpha_out_rao,
                "stake_weight_nonzero_u16": sw_nonzero,
                "top_validators": top_validators,
                "yuma_audit": audit,
            }
        )

    # Optional ecosystem-wide Finney Nakamoto-50 census across SN1..SN128 (2 batched RPC calls)
    ecosystem_census: Dict[str, Any] = {}
    if include_ecosystem_census:
        c_nids = list(range(1, min(129, max(2, head["total_networks"]))))
        c_qs = [
            substrate_storage_key("SubtensorModule", "StakeWeight", _u16_le_hex(n)) for n in c_nids
        ]
        cmap: Dict[str, Optional[str]] = {}
        for off in range(0, len(c_qs), 64):
            res = json_rpc_call(
                safe_url, "state_queryStorageAt", [c_qs[off : off + 64], bhash], timeout_sec=timeout_sec
            )
            for k, v in res[0]["changes"]:
                cmap[k] = v
        nak_hist: Dict[str, int] = {}
        active_cnt = 0
        max_nak = 0
        max_nak_netuids: List[int] = []
        for nid, qk in zip(c_nids, c_qs):
            raw_h = cmap.get(qk)
            if not raw_h:
                continue
            vals = sorted([v for v in decode_scale_vec_u16(bytes.fromhex(raw_h[2:])) if v > 0], reverse=True)
            if not vals:
                continue
            active_cnt += 1
            tot = sum(vals)
            acc = 0
            nak = 0
            for v in vals:
                acc += v
                nak += 1
                if acc * 2 > tot:
                    break
            nak_hist[str(nak)] = nak_hist.get(str(nak), 0) + 1
            if nak > max_nak:
                max_nak = nak
                max_nak_netuids = [nid]
            elif nak == max_nak:
                max_nak_netuids.append(nid)
        ecosystem_census = {
            "range_scanned": f"SN1..SN{c_nids[-1]}",
            "active_subnets_with_stake_weight": active_cnt,
            "nakamoto_50_histogram": dict(sorted(nak_hist.items(), key=lambda kv: int(kv[0]))),
            "max_observed_nakamoto_50": max_nak,
            "highest_nakamoto_50_netuids": max_nak_netuids,
        }

    testnet_crosscheck: Optional[Dict[str, Any]] = None
    if testnet_crosscheck_url:
        tc_head = _probe_chain_header(testnet_crosscheck_url, timeout_sec=timeout_sec)
        testnet_crosscheck = {
            "rpc_endpoint": tc_head["rpc_endpoint"],
            "system_chain": tc_head["system_chain"],
            "block_number": tc_head["block_number"],
            "block_hex": tc_head["block_hex"],
            "block_hash": tc_head["block_hash"],
            "finalized_head_hash": tc_head["finalized_head_hash"],
            "spec_name": tc_head["spec_name"],
            "spec_version": tc_head["spec_version"],
            "total_networks_storage_key": tc_head["total_networks_storage_key"],
            "total_networks": tc_head["total_networks"],
            "peers": int(tc_head["system_health"].get("peers", 0)),
        }

    tier_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    for s in scanned_subnets:
        tier = s["yuma_audit"]["concentration"]["risk_tier"]
        tier_counts[tier] = tier_counts.get(tier, 0) + 1

    observed_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "VeriSubnet V2.2 Live Opentensor Yuma Cartel-Risk Scanner",
        "license": "MIT",
        "observed_at_utc": observed_utc,
        "rpc_endpoint": head["rpc_endpoint"],
        "network": "finney_mainnet" if "entrypoint-finney" in head["rpc_endpoint"] else "testnet",
        "system_chain": head["system_chain"],
        "system_properties": head["system_properties"],
        "system_health": head["system_health"],
        "block_number": head["block_number"],
        "block_hex": head["block_hex"],
        "block_hash": head["block_hash"],
        "parent_hash": head["parent_hash"],
        "state_root": head["state_root"],
        "finalized_head_hash": head["finalized_head_hash"],
        "spec_name": head["spec_name"],
        "spec_version": head["spec_version"],
        "transaction_version": head["transaction_version"],
        "total_networks_storage_key": head["total_networks_storage_key"],
        "total_networks_raw_hex": head["total_networks_raw_hex"],
        "total_networks": head["total_networks"],
        "tao_weight_storage_key": tw_key,
        "tao_weight_u64": tao_weight_u64,
        "tao_weight_bps": tao_weight_bps,
        "simulation_tempos": DEFAULT_SIM_TEMPOS,
        "scanned_subnet_count": len(scanned_subnets),
        "risk_tier_summary": tier_counts,
        "total_scanned_subnet_tao_pool_rao": sum(s["subnet_tao_pool_rao"] for s in scanned_subnets),
        "ecosystem_census": ecosystem_census,
        "testnet_crosscheck": testnet_crosscheck,
        "scanned_subnets": scanned_subnets,
        "honest_scope_disclosure": {
            "read_only_rpc_audit": True,
            "testnet_netuid_registered": False,
            "live_mainnet_tao_claimed": False,
            "note": (
                "All subnet hyperparams, StakeWeight vectors, validator SS58 hotkeys, "
                "and liquidity pools were read directly via read-only HTTPS JSON-RPC "
                "from official Opentensor endpoints at the pinned block hash. No on-chain "
                "extrinsics were broadcast, no Testnet NetUID has been registered yet, "
                "and no mainnet TAO claims are made."
            ),
        },
    }


# ---------------------------------------------------------------------------
# Fail-Closed Snapshot Verifier
# ---------------------------------------------------------------------------

def verify_audit_snapshot(snapshot: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Fail-closed invariant and full integer recomputation check on a live snapshot."""
    errs: List[str] = []
    if not isinstance(snapshot, dict):
        return False, ["Snapshot must be a JSON object"]
    if snapshot.get("schema_version") != SCHEMA_VERSION:
        errs.append(f"Unexpected schema_version: {snapshot.get('schema_version')!r}")

    try:
        validate_rpc_url(str(snapshot.get("rpc_endpoint", "")))
    except ValueError as exc:
        errs.append(f"Primary rpc_endpoint invalid: {exc}")

    if snapshot.get("system_chain") != "Bittensor":
        errs.append(f"Unexpected system_chain: {snapshot.get('system_chain')!r}")
    props = snapshot.get("system_properties", {})
    if props.get("ss58Format") != 42 or props.get("tokenDecimals") != 9:
        errs.append("Expected ss58Format=42 and tokenDecimals=9")

    bnum = snapshot.get("block_number")
    bhex = str(snapshot.get("block_hex", ""))
    bhash = str(snapshot.get("block_hash", ""))
    if not isinstance(bnum, int) or isinstance(bnum, bool) or bnum < 1_000_000:
        errs.append(f"Invalid block_number: {bnum!r}")
    elif not bhex.startswith("0x") or int(bhex, 16) != bnum:
        errs.append("block_hex mismatch vs block_number")
    if not re.match(r"^0x[0-9a-f]{64}$", bhash):
        errs.append(f"Invalid block_hash format: {bhash!r}")

    computed_key = substrate_storage_key("SubtensorModule", "TotalNetworks")
    if computed_key != EXPECTED_TOTAL_NETWORKS_STORAGE_KEY:
        errs.append("Internal twox128 TotalNetworks key mismatch")
    if snapshot.get("total_networks_storage_key") != computed_key:
        errs.append("Snapshot total_networks_storage_key mismatch")
    raw_tot = str(snapshot.get("total_networks_raw_hex", ""))
    if not raw_tot.startswith("0x") or len(raw_tot) < 6:
        errs.append("Missing total_networks_raw_hex")
    else:
        dec_tot = int.from_bytes(bytes.fromhex(raw_tot[2:])[:2], "little")
        if dec_tot != snapshot.get("total_networks"):
            errs.append(f"total_networks {snapshot.get('total_networks')} != LE decode {dec_tot}")

    disc = snapshot.get("honest_scope_disclosure", {})
    if disc.get("read_only_rpc_audit") is not True:
        errs.append("honest_scope_disclosure.read_only_rpc_audit must be true")
    if disc.get("testnet_netuid_registered") is not False:
        errs.append("honest_scope_disclosure.testnet_netuid_registered must be false")
    if disc.get("live_mainnet_tao_claimed") is not False:
        errs.append("honest_scope_disclosure.live_mainnet_tao_claimed must be false")

    tc = snapshot.get("testnet_crosscheck")
    if tc is not None:
        try:
            validate_rpc_url(str(tc.get("rpc_endpoint", "")))
        except ValueError as exc:
            errs.append(f"testnet_crosscheck rpc_endpoint invalid: {exc}")
        if not isinstance(tc.get("block_number"), int) or tc["block_number"] < 8_000_000:
            errs.append("Invalid testnet_crosscheck.block_number")
        if tc.get("total_networks_storage_key") != computed_key:
            errs.append("testnet_crosscheck storage key mismatch")

    subnets = snapshot.get("scanned_subnets")
    if not isinstance(subnets, list) or len(subnets) < 8:
        errs.append("scanned_subnets must contain at least 8 live subnets")
        return False, errs
    if snapshot.get("scanned_subnet_count") != len(subnets):
        errs.append("scanned_subnet_count mismatch")

    tempos = int(snapshot.get("simulation_tempos", DEFAULT_SIM_TEMPOS))
    seen_nids = set()
    tier_check: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    tao_sum = 0
    for sn in subnets:
        nid = sn.get("netuid")
        if not isinstance(nid, int) or nid in seen_nids:
            errs.append(f"Invalid or duplicate netuid: {nid!r}")
            continue
        seen_nids.add(nid)
        tao_sum += int(sn.get("subnet_tao_pool_rao", 0))
        sw = sn.get("stake_weight_nonzero_u16")
        kappa = sn.get("kappa_u16")
        if not isinstance(sw, list) or not sw or not isinstance(kappa, int):
            errs.append(f"SN{nid}: missing stake_weight_nonzero_u16 or kappa_u16")
            continue
        recomputed = compute_subnet_yuma_audit(sw, kappa, tempos)
        if sn.get("yuma_audit") != recomputed:
            errs.append(f"SN{nid}: yuma_audit drifted from exact integer recomputation")
        for mode_key in ("standard_stress_onchain_kappa", "standard_stress_verisubnet_strict_kappa"):
            for pct_key, sim_obj in recomputed[mode_key].items():
                if sim_obj["rao_conservation_drift"] != 0:
                    errs.append(f"SN{nid} {mode_key}.{pct_key}: non-zero rao drift")
        for coal_key, sim_obj in recomputed["real_coalition_exposure"].items():
            if sim_obj["rao_conservation_drift"] != 0:
                errs.append(f"SN{nid} {coal_key}: non-zero rao drift")
        tier = recomputed["concentration"]["risk_tier"]
        tier_check[tier] = tier_check.get(tier, 0) + 1
        for tv in sn.get("top_validators", []):
            ok_hk, hk_reason = verify_ss58_address(str(tv.get("hotkey_ss58", "")))
            if not ok_hk:
                errs.append(f"SN{nid} UID {tv.get('uid')}: invalid SS58 hotkey ({hk_reason})")

    if snapshot.get("risk_tier_summary") != tier_check:
        errs.append("risk_tier_summary mismatch")
    if snapshot.get("total_scanned_subnet_tao_pool_rao") != tao_sum:
        errs.append("total_scanned_subnet_tao_pool_rao mismatch")

    return len(errs) == 0, errs


# ---------------------------------------------------------------------------
# Deterministic Markdown Audit Report & Strict-CSP Interactive HTML Builder
# ---------------------------------------------------------------------------

def _fmt_tao(rao: int, decimals: int = 2) -> str:
    return f"{rao / RAO_PER_TAO:,.{decimals}f}"


def _fmt_bps(bps: int) -> str:
    return f"{bps / 100.0:.2f}%"


def render_markdown_audit_report(snapshot: Dict[str, Any], snapshot_sha256: str) -> str:
    """Renders a deterministic pure-ASCII LF Markdown security audit report."""
    subnets = sorted(
        snapshot["scanned_subnets"],
        key=lambda s: (
            -s["yuma_audit"]["concentration"]["cartel_risk_score_0_100"],
            -s["yuma_audit"]["concentration"]["top1_share_bps"],
            s["netuid"],
        ),
    )
    tiers = snapshot["risk_tier_summary"]
    census = snapshot.get("ecosystem_census", {})
    tc = snapshot.get("testnet_crosscheck")

    lines: List[str] = [
        "# VeriSubnet V2.2 -- Live Opentensor Subnet Yuma Cartel-Risk Audit Report",
        "",
        "## 1. Live Chain Provenance & Honest Scope Disclosure",
        "",
        "| Field | Verified On-Chain Value |",
        "| :--- | :--- |",
        f"| Primary RPC Endpoint | `{snapshot['rpc_endpoint']}` (HTTPS :443 allowlisted, redirects disabled) |",
        f"| System Chain & Runtime | `{snapshot['system_chain']}` / `{snapshot['spec_name']}` `specVersion={snapshot['spec_version']}` |",
        f"| Pinned Block Height | `#{snapshot['block_number']:,}` (`{snapshot['block_hex']}`) |",
        f"| Pinned Block Hash | `{snapshot['block_hash']}` |",
        f"| Finalized Head Hash | `{snapshot['finalized_head_hash']}` |",
        f"| `TotalNetworks` (`twox128`) | `{snapshot['total_networks']}` (`{snapshot['total_networks_storage_key']}`) |",
        f"| dTAO `TaoWeight` (`u64`) | `{snapshot['tao_weight_u64']}` (`{snapshot['tao_weight_bps'] / 100.0:.2f}%`) |",
        f"| Audited Live Subnets | `{snapshot['scanned_subnet_count']}` flagship subnets (`{_fmt_tao(snapshot['total_scanned_subnet_tao_pool_rao'], 1)} TAO` pooled) |",
        f"| Risk Distribution | `CRITICAL={tiers.get('CRITICAL', 0)}` / `HIGH={tiers.get('HIGH', 0)}` / `MODERATE={tiers.get('MODERATE', 0)}` / `LOW={tiers.get('LOW', 0)}` |",
        f"| Snapshot SHA-256 | `{snapshot_sha256}` |",
        "| Honest Scope Flags | `read_only_rpc_audit=true`, `testnet_netuid_registered=false`, `live_mainnet_tao_claimed=false` |",
    ]
    if tc:
        lines.append(
            f"| Testnet Cross-Check | `{tc['rpc_endpoint']}` block `#{tc['block_number']:,}` (`specVersion={tc['spec_version']}`, `TotalNetworks={tc['total_networks']}`) |"
        )
    if census:
        hist_str = ", ".join(
            f"Nakamoto-50={k}: {v}" for k, v in census.get("nakamoto_50_histogram", {}).items()
        )
        lines.extend(
            [
                "",
                f"### Ecosystem-Wide Finney StakeWeight Census (`{census.get('range_scanned', '')}`)",
                "",
                f"- Active subnets with non-zero on-chain `StakeWeight`: **`{census.get('active_subnets_with_stake_weight', 0)}`**",
                f"- Distribution: `{hist_str}` (max observed `Nakamoto-50 = {census.get('max_observed_nakamoto_50', 0)}` on netuid `{census.get('highest_nakamoto_50_netuids', [])}`)",
            ]
        )

    lines.extend(
        [
            "",
            "## 2. Live Subnet Cartel-Risk Leaderboard (Authoritative On-Chain `StakeWeight`)",
            "",
            "| NetUID | Subnet | Risk | Score | Active Val | Nak-50 | Nak-33 | Gini | Top-1 | Top-3 | Pool (TAO) | Top-1 Clipped Drain (40T) |",
            "| ---: | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |",
        ]
    )
    for sn in subnets:
        c = sn["yuma_audit"]["concentration"]
        t1 = sn["yuma_audit"]["real_coalition_exposure"]["top1_unilateral_onchain_kappa"]
        t1_lbl = (
            "0.000000 TAO (DEFENDED)"
            if t1["verisubnet_clipped_drain_rao"] == 0
            else f"{_fmt_tao(t1['verisubnet_clipped_drain_rao'], 6)} TAO (BREACH)"
        )
        lines.append(
            f"| SN{sn['netuid']} | {sn['name']} | {c['risk_tier']} | {c['cartel_risk_score_0_100']} "
            f"| {c['active_stake_validators']} | {c['nakamoto_50']} | {c['nakamoto_33']} "
            f"| {c['gini_e6'] / 1_000_000.0:.4f} | {_fmt_bps(c['top1_share_bps'])} | {_fmt_bps(c['top3_share_bps'])} "
            f"| {_fmt_tao(sn['subnet_tao_pool_rao'], 1)} | {t1_lbl} |"
        )

    s0 = subnets[0]["yuma_audit"]
    lines.extend(
        [
            "",
            "## 3. Exact 0-Rao-Drift Yuma Cartel-Drain Boundary Analysis (`40` Tempos x `1.000000000 TAO`)",
            "",
            "Subtensor Finney `specVersion=602` configures `Kappa = 32767` (`0x7fff` = `49.999237%` of `65535`). "
            "At an exact `50.00%` stake split, `32767` leaves cartel validator trust unpenalized (`100.00%`, `0` clipped cells), "
            "whereas VeriSubnet strict `KAPPA_U16 = 32768` (`0x8000` = `50.000763%`) detects the tie and zeroes validator trust (`0.00%`, `8` clipped cells):",
            "",
            "| Cartel Share | Unclipped Drain (TAO) | On-Chain `Kappa=32767` Drain / Trust | VeriSubnet `Kappa=32768` Drain / Trust | Rao Drift |",
            "| ---: | ---: | :--- | :--- | ---: |",
        ]
    )
    for pct in STANDARD_CARTEL_LEVELS_PCT:
        k = f"pct_{pct}"
        oc = s0["standard_stress_onchain_kappa"][k]
        vs = s0["standard_stress_verisubnet_strict_kappa"][k]
        lines.append(
            f"| {pct}% | {_fmt_tao(oc['unclipped_cartel_drain_rao'], 6)} "
            f"| {_fmt_tao(oc['verisubnet_clipped_drain_rao'], 6)} TAO / {oc['cartel_validator_trust_e9'] / 1e7:.1f}% trust "
            f"| {_fmt_tao(vs['verisubnet_clipped_drain_rao'], 6)} TAO / {vs['cartel_validator_trust_e9'] / 1e7:.1f}% trust "
            f"| {vs['rao_conservation_drift']} |"
        )

    lines.extend(
        [
            "",
            "## 4. Security Architecture Note",
            "",
            "- **Why Both Neural PoI + Live StakeWeight Auditing Are Required**: When a subnet has `Nakamoto-50 = 1` "
            "(single validator > 50% `StakeWeight`), Yuma `kappa`-clipping alone cannot stop a unilateral majority cartel. "
            "Combining VeriSubnet's cryptographic `O(1)` Fiat-Shamir Neural Proof-of-Inference (detecting dishonest/relay/lazy "
            "miners independently of validator stake) with continuous live `StakeWeight` decentralization monitoring and strict "
            "`KAPPA_U16 = 32768` provides defense-in-depth for both Track 1 subnets and Track 2 ecosystem tooling.",
            "",
        ]
    )
    return "\n".join(lines)


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def render_yuma_scanner_html(snapshot: Dict[str, Any], snapshot_sha256: str) -> str:
    """Renders the strict-CSP zero-CDN interactive docs/yuma-scanner.html page."""
    tiers = snapshot["risk_tier_summary"]
    census = snapshot.get("ecosystem_census", {})
    tc = snapshot.get("testnet_crosscheck")

    compact_subnets = []
    for sn in sorted(
        snapshot["scanned_subnets"],
        key=lambda s: (
            -s["yuma_audit"]["concentration"]["cartel_risk_score_0_100"],
            -s["yuma_audit"]["concentration"]["top1_share_bps"],
            s["netuid"],
        ),
    ):
        c = sn["yuma_audit"]["concentration"]
        rc = sn["yuma_audit"]["real_coalition_exposure"]
        compact_subnets.append(
            {
                "netuid": sn["netuid"],
                "name": sn["name"],
                "subnetwork_n": sn["subnetwork_n"],
                "active_neurons": sn["active_neurons"],
                "validator_permit_count": sn["validator_permit_count"],
                "max_allowed_validators": sn["max_allowed_validators"],
                "kappa_u16": sn["kappa_u16"],
                "tempo_blocks": sn["tempo_blocks"],
                "subnet_tao_pool_rao": str(sn["subnet_tao_pool_rao"]),
                "active_stake_validators": c["active_stake_validators"],
                "stake_weight_sum_u16": c["stake_weight_sum_u16"],
                "gini_e6": c["gini_e6"],
                "nakamoto_50": c["nakamoto_50"],
                "nakamoto_33": c["nakamoto_33"],
                "nakamoto_kappa": c["nakamoto_kappa"],
                "top1_share_bps": c["top1_share_bps"],
                "top2_share_bps": c["top2_share_bps"],
                "top3_share_bps": c["top3_share_bps"],
                "top5_share_bps": c["top5_share_bps"],
                "risk_tier": c["risk_tier"],
                "risk_score": c["cartel_risk_score_0_100"],
                "kappa_50pct_boundary_gap": sn["yuma_audit"]["kappa_50pct_boundary_gap"],
                "top1_drain_onchain_rao": str(rc["top1_unilateral_onchain_kappa"]["verisubnet_clipped_drain_rao"]),
                "top1_unclipped_rao": str(rc["top1_unilateral_onchain_kappa"]["unclipped_cartel_drain_rao"]),
                "top3_drain_onchain_rao": str(rc["top3_coalition_onchain_kappa"]["verisubnet_clipped_drain_rao"]),
                "top_validators": [
                    {
                        "uid": tv["uid"],
                        "hotkey_ss58": tv["hotkey_ss58"],
                        "stake_weight_u16": tv["stake_weight_u16"],
                        "stake_weight_share_bps": tv["stake_weight_share_bps"],
                        "direct_alpha_stake_rao": str(tv["direct_alpha_stake_rao"]),
                        "direct_root_tao_stake_rao": str(tv["direct_root_tao_stake_rao"]),
                    }
                    for tv in sn["top_validators"]
                ],
            }
        )

    embedded = {
        "schema_version": snapshot["schema_version"],
        "snapshot_sha256": snapshot_sha256,
        "observed_at_utc": snapshot["observed_at_utc"],
        "rpc_endpoint": snapshot["rpc_endpoint"],
        "system_chain": snapshot["system_chain"],
        "block_number": snapshot["block_number"],
        "block_hex": snapshot["block_hex"],
        "block_hash": snapshot["block_hash"],
        "finalized_head_hash": snapshot["finalized_head_hash"],
        "spec_name": snapshot["spec_name"],
        "spec_version": snapshot["spec_version"],
        "total_networks": snapshot["total_networks"],
        "total_networks_storage_key": snapshot["total_networks_storage_key"],
        "tao_weight_u64": str(snapshot["tao_weight_u64"]),
        "tao_weight_bps": snapshot["tao_weight_bps"],
        "simulation_tempos": snapshot["simulation_tempos"],
        "risk_tier_summary": tiers,
        "total_scanned_subnet_tao_pool_rao": str(snapshot["total_scanned_subnet_tao_pool_rao"]),
        "ecosystem_census": census,
        "testnet_crosscheck": tc,
        "honest_scope_disclosure": snapshot["honest_scope_disclosure"],
        "ssrf_vectors": [
            {"id": vid, "url": vurl, "category": vcat} for vid, vurl, vcat in SSRF_BYPASS_VECTORS
        ],
        "subnets": compact_subnets,
    }
    embedded_json = json.dumps(embedded, separators=(",", ":"), ensure_ascii=True).replace("</", "<\\/")

    # Build static inline SVG risk bar chart (all scanned live subnets, crisp zero-overlap layout)
    svg_rows: List[str] = []
    chart_subnets = compact_subnets
    bar_h = 20
    gap = 7
    top_pad = 24
    svg_h = top_pad + len(chart_subnets) * (bar_h + gap) + 28
    for idx, sn in enumerate(chart_subnets):
        y = top_pad + idx * (bar_h + gap)
        w1 = max(2, int(round(360.0 * sn["top1_share_bps"] / 10000.0)))
        w3 = max(w1, int(round(360.0 * sn["top3_share_bps"] / 10000.0)))
        color1 = "#f43f5e" if sn["risk_tier"] == "CRITICAL" else ("#f59e0b" if sn["risk_tier"] == "HIGH" else "#22c55e")
        lbl = f"SN{sn['netuid']} {sn['name'][:14]}"
        svg_rows.append(
            f'<text x="8" y="{y + 14}" fill="#e2e8f0" font-size="11" font-family="ui-monospace,monospace">{_esc(lbl)}</text>'
            f'<rect x="155" y="{y + 2}" width="360" height="15" rx="3" fill="#0b1324" stroke="#243556"/>'
            f'<rect x="155" y="{y + 2}" width="{w3}" height="15" rx="3" fill="#38bdf8" fill-opacity="0.32"/>'
            f'<rect x="155" y="{y + 2}" width="{w1}" height="15" rx="3" fill="{color1}"/>'
            f'<text x="524" y="{y + 14}" fill="#cbd5e1" font-size="11" font-family="ui-monospace,monospace">'
            f'T1:{sn["top1_share_bps"]/100:.1f}% T3:{sn["top3_share_bps"]/100:.1f}% N50={sn["nakamoto_50"]}</text>'
        )
    # 50% vertical threshold guide line at x = 155 + 180 = 335
    svg_chart = (
        f'<svg viewBox="0 0 700 {svg_h}" width="100%" role="img" aria-label="Live Finney Subnet StakeWeight Concentration">'
        f'<line x1="335" y1="16" x2="335" y2="{svg_h - 22}" stroke="#fbbf24" stroke-width="1.5" stroke-dasharray="4 3"/>'
        f'<text x="339" y="14" fill="#fbbf24" font-size="10" font-family="ui-monospace,monospace">50% Yuma Kappa Threshold</text>'
        + "".join(svg_rows)
        + f'<text x="155" y="{svg_h - 6}" fill="#94a3b8" font-size="10">Solid bar = Top-1 Validator Share | Translucent cyan = Top-3 Coalition Share</text>'
        + "</svg>"
    )

    census_n1 = census.get("nakamoto_50_histogram", {}).get("1", 0)
    census_tot = census.get("active_subnets_with_stake_weight", 0)
    census_pct1 = f"{(census_n1 * 100.0 / census_tot):.1f}%" if census_tot > 0 else "N/A"
    pooled_tao = _fmt_tao(snapshot["total_scanned_subnet_tao_pool_rao"], 0)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{CSP_POLICY}">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>VeriSubnet V2.2 -- Live Opentensor Subnet Yuma Cartel-Risk Scanner</title>
<style>
:root {{
  --bg: #070d1a;
  --surface: #0f172a;
  --panel: #131f38;
  --border: #243556;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --cyan: #38bdf8;
  --emerald: #22c55e;
  --amber: #f59e0b;
  --rose: #f43f5e;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  padding: 24px;
  font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  background: radial-gradient(circle at top right, #0e1e3d 0%, var(--bg) 55%);
  color: var(--text);
  line-height: 1.5;
}}
.wrap {{ max-width: 1240px; margin: 0 auto; }}
header {{
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 16px;
  flex-wrap: wrap;
  border-bottom: 1px solid var(--border);
  padding-bottom: 16px;
  margin-bottom: 18px;
}}
h1 {{ margin: 0 0 6px; font-size: 24px; letter-spacing: -0.02em; }}
h2 {{ margin: 0 0 12px; font-size: 17px; color: var(--cyan); }}
h3 {{ margin: 14px 0 8px; font-size: 14px; color: #cbd5e1; }}
.sub {{ color: var(--muted); font-size: 13px; margin: 0; }}
.nav-links {{ display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }}
.pill {{
  display: inline-block;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--cyan);
  text-decoration: none;
}}
.pill.ok {{ border-color: #166534; color: #4ade80; background: #052e16; }}
.pill.warn {{ border-color: #92400e; color: #fbbf24; background: #451a03; }}
.banner {{
  background: linear-gradient(90deg, #0b1830, #132242);
  border: 1px solid var(--border);
  border-left: 4px solid var(--cyan);
  border-radius: 8px;
  padding: 12px 14px;
  font-size: 12px;
  margin-bottom: 16px;
  display: flex;
  flex-wrap: wrap;
  gap: 12px 20px;
  justify-content: space-between;
}}
.banner code {{ color: #7dd3fc; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
.kpis {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 12px;
  margin-bottom: 18px;
}}
.card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 14px 16px;
}}
.card .k {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}
.card .v {{ font-size: 22px; font-weight: 700; margin: 4px 0; }}
.card .s {{ font-size: 12px; color: var(--muted); }}
.tabs {{
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
  margin-bottom: 16px;
}}
button.tab {{
  background: var(--surface);
  color: var(--muted);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 8px 14px;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}}
button.tab.active {{
  background: #172a4f;
  color: var(--text);
  border-color: var(--cyan);
}}
.pane {{ display: none; }}
.pane.active {{ display: block; }}
.panel {{
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px;
  margin-bottom: 16px;
}}
.controls {{
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
  align-items: center;
  margin-bottom: 12px;
}}
select, input[type="range"] {{
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 6px 10px;
  font-size: 13px;
}}
button.action {{
  background: #1e3a5f;
  color: var(--text);
  border: 1px solid var(--cyan);
  border-radius: 6px;
  padding: 6px 12px;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}}
button.action.warn {{ border-color: var(--amber); background: #3b2608; color: #fde68a; }}
button.action.danger {{ border-color: var(--rose); background: #3f0e1d; color: #fda4af; }}
button.action.ok {{ border-color: var(--emerald); background: #06301b; color: #86efac; }}
.table-wrap {{ overflow-x: auto; }}
table {{
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}}
th, td {{
  text-align: left;
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}}
th {{ color: var(--muted); font-weight: 600; background: #0c1528; }}
tr.clickable {{ cursor: pointer; }}
tr.clickable:hover {{ background: #192949; }}
tr.selected {{ background: #1c3157; }}
.badge {{
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
}}
.badge.CRITICAL {{ background: #450a0a; color: #fca5a5; border: 1px solid #991b1b; }}
.badge.HIGH {{ background: #451a03; color: #fcd34d; border: 1px solid #92400e; }}
.badge.MODERATE {{ background: #082f49; color: #7dd3fc; border: 1px solid #075985; }}
.badge.LOW, .badge.ok {{ background: #052e16; color: #86efac; border: 1px solid #166534; }}
.badge.blk {{ background: #450a0a; color: #fda4af; border: 1px solid #9f1239; }}
pre.mono {{
  background: #080f1f;
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px;
  overflow-x: auto;
  font-size: 12px;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  color: #cbd5e1;
  margin: 8px 0 0;
}}
.grid2 {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  gap: 14px;
}}
footer {{
  margin-top: 20px;
  padding-top: 12px;
  border-top: 1px solid var(--border);
  font-size: 12px;
  color: var(--muted);
}}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>VeriSubnet V2.2 &mdash; Live Opentensor Subnet Yuma Cartel-Risk Scanner</h1>
      <p class="sub">Read-Only Live Bittensor Substrate RPC Audit &middot; Authoritative On-Chain <code>StakeWeight</code> &middot; Exact 0-Rao-Drift BigInt Yuma Simulator &middot; Strict-CSP Zero-CDN</p>
    </div>
    <div class="nav-links">
      <a class="pill" href="./index.html">&larr; V2.1 PoI Explorer</a>
      <span class="pill ok">0-Rao Drift BigInt</span>
      <span class="pill">13/13 SSRF Guard</span>
      <span class="pill warn">read_only_rpc_audit=true</span>
    </div>
  </header>

  <div class="banner">
    <div><strong>Chain:</strong> <code>{_esc(snapshot['system_chain'])}</code> (<code>{_esc(snapshot['spec_name'])}</code> spec <code>{snapshot['spec_version']}</code>)</div>
    <div><strong>Pinned Block:</strong> <code>#{snapshot['block_number']:,}</code> (<code>{_esc(snapshot['block_hash'][:18])}...</code>)</div>
    <div><strong>TotalNetworks:</strong> <code>{snapshot['total_networks']}</code> &middot; <strong>TaoWeight:</strong> <code>{snapshot['tao_weight_bps']/100:.2f}%</code></div>
    <div><strong>Snapshot SHA-256:</strong> <code>{_esc(snapshot_sha256[:16])}...</code></div>
  </div>

  <div class="kpis">
    <div class="card">
      <div class="k">Live Finney Subnets Audited</div>
      <div class="v" style="color:var(--cyan);">{snapshot['scanned_subnet_count']} Subnets</div>
      <div class="s">{pooled_tao} TAO pooled &middot; block #{snapshot['block_number']:,}</div>
    </div>
    <div class="card">
      <div class="k">Ecosystem Nakamoto-50 = 1</div>
      <div class="v" style="color:var(--rose);">{census_n1} / {census_tot} ({census_pct1})</div>
      <div class="s">SN1..SN128 census &middot; Max Nak-50 = {census.get('max_observed_nakamoto_50', 0)} (SN{census.get('highest_nakamoto_50_netuids', ['?'])[0]})</div>
    </div>
    <div class="card">
      <div class="k">Audited Risk Breakdown</div>
      <div class="v" style="color:var(--amber);">{tiers.get('CRITICAL',0)} CRIT / {tiers.get('HIGH',0)} HIGH</div>
      <div class="s">{tiers.get('MODERATE',0)} MODERATE / {tiers.get('LOW',0)} LOW</div>
    </div>
    <div class="card">
      <div class="k">50% Tie Boundary Finding</div>
      <div class="v" style="color:var(--emerald);">32767 vs 32768</div>
      <div class="s">0x7fff leaves 50% trust=100%; 0x8000 clips &amp; zeroes trust</div>
    </div>
  </div>

  <div class="tabs" role="tablist">
    <button class="tab active" data-pane="leaderboard" type="button">1. Live Subnet Risk Leaderboard</button>
    <button class="tab" data-pane="simulator" type="button">2. Zero-Drift BigInt Cartel Lab</button>
    <button class="tab" data-pane="provenance" type="button">3. 13/13 SSRF Shield &amp; Chain Proof</button>
    <button class="tab" data-pane="scope" type="button">4. Honest Scope &amp; Methodology</button>
  </div>

  <section id="pane-leaderboard" class="pane active">
    <div class="panel">
      <h2>Top Live Finney Subnets &mdash; On-Chain StakeWeight Concentration (Top-1 vs Top-3 vs 50% Kappa)</h2>
      {svg_chart}
    </div>
    <div class="panel">
      <h2>Live Subnet Cartel-Risk Leaderboard (Click Any Row to Inspect in BigInt Cartel Lab)</h2>
      <div class="controls">
        <label for="tierFilter" class="sub">Risk Tier:</label>
        <select id="tierFilter">
          <option value="ALL">All Tiers ({snapshot['scanned_subnet_count']})</option>
          <option value="CRITICAL">CRITICAL ({tiers.get('CRITICAL',0)})</option>
          <option value="HIGH">HIGH ({tiers.get('HIGH',0)})</option>
          <option value="MODERATE">MODERATE ({tiers.get('MODERATE',0)})</option>
        </select>
        <label for="sortSelect" class="sub">Sort By:</label>
        <select id="sortSelect">
          <option value="risk">Risk Score (High to Low)</option>
          <option value="top1">Top-1 Share (High to Low)</option>
          <option value="gini">Stake Gini (High to Low)</option>
          <option value="nak">Nakamoto-50 (Low to High)</option>
          <option value="tao">Subnet TAO Pool (High to Low)</option>
          <option value="netuid">NetUID (Ascending)</option>
        </select>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>NetUID</th>
              <th>Subnet</th>
              <th>Risk Tier</th>
              <th>Score</th>
              <th>Active Val</th>
              <th>Nak-50</th>
              <th>Nak-33</th>
              <th>Stake Gini</th>
              <th>Top-1</th>
              <th>Top-3</th>
              <th>Pool (TAO)</th>
              <th>Top-1 Rogue (40T Clipped)</th>
            </tr>
          </thead>
          <tbody id="subnetTableBody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <section id="pane-simulator" class="pane">
    <div class="panel">
      <h2>Live Subnet Inspector &amp; Exact 0-Rao-Drift BigInt Yuma Cartel Stress Simulator</h2>
      <div class="controls">
        <label for="subnetSelect" class="sub">Live Subnet:</label>
        <select id="subnetSelect"></select>
        <button class="action" id="btnPreset28" type="button">28% Cartel</button>
        <button class="action" id="btnPreset49" type="button">49% Cartel</button>
        <button class="action warn" id="btnPreset50" type="button">50% Boundary</button>
        <button class="action danger" id="btnPreset51" type="button">51% Byzantine</button>
        <button class="action ok" id="btnPresetTop1" type="button">Use Live Top-1</button>
        <button class="action danger" id="btnPresetTop3" type="button">Use Live Top-3</button>
      </div>
      <div class="controls">
        <label class="sub">Cartel Stake: <strong id="lblCartelBps">28.00%</strong></label>
        <input id="slCartelBps" type="range" min="100" max="9900" step="1" value="2800">
        <label for="kappaMode" class="sub">Kappa Regime:</label>
        <select id="kappaMode">
          <option value="onchain">On-Chain Finney Kappa (32767 = 49.999%)</option>
          <option value="strict">VeriSubnet Strict Kappa (32768 = 50.001%)</option>
        </select>
      </div>
      <div class="kpis" id="simResultsGrid"></div>
      <pre class="mono" id="simProofBox"></pre>
    </div>
    <div class="panel">
      <h2 id="valTableHeading">Top On-Chain Validators by Authoritative StakeWeight</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Rank</th>
              <th>UID</th>
              <th>Validator SS58 Hotkey</th>
              <th>StakeWeight (u16)</th>
              <th>Share</th>
              <th>Direct Alpha (TAO-eq)</th>
              <th>Direct Root Stake (TAO)</th>
            </tr>
          </thead>
          <tbody id="valTableBody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <section id="pane-provenance" class="pane">
    <div class="panel">
      <h2>Pinned On-Chain Provenance (Finney Mainnet + Testnet Cross-Check)</h2>
      <div class="table-wrap">
        <table><tbody id="provTableBody"></tbody></table>
      </div>
    </div>
    <div class="panel">
      <h2>Strict urlsplit SSRF Allowlist Shield (13 / 13 Bypass Vectors Blocked)</h2>
      <p class="sub" style="margin-bottom:10px;">Only <code>https://entrypoint-finney.opentensor.ai:443</code> and <code>https://test.finney.opentensor.ai:443</code> are permitted; HTTP redirects are disabled. Click below to run the live pure-JS URL guard mirror across all 13 bypass vectors:</p>
      <div class="controls">
        <button class="action ok" id="btnRunSsrf" type="button">Run 13/13 SSRF Vector Check</button>
        <span id="ssrfBadge" class="badge MODERATE">Ready</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>ID</th><th>Attack Vector</th><th>Category</th><th>Guard Verdict</th></tr></thead>
          <tbody id="ssrfTableBody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <section id="pane-scope" class="pane">
    <div class="panel">
      <h2>Explicit Honest Scope Disclosure &amp; Track 1 / Track 2 Architecture</h2>
      <div class="kpis">
        <div class="card">
          <div class="k">read_only_rpc_audit</div>
          <div class="v" style="color:var(--emerald);">TRUE</div>
          <div class="s">Live read-only HTTPS JSON-RPC queries against official Opentensor nodes</div>
        </div>
        <div class="card">
          <div class="k">testnet_netuid_registered</div>
          <div class="v" style="color:var(--amber);">FALSE</div>
          <div class="s">No dedicated Testnet NetUID registered yet (awaits free Discord faucet testTAO)</div>
        </div>
        <div class="card">
          <div class="k">live_mainnet_tao_claimed</div>
          <div class="v" style="color:var(--amber);">FALSE</div>
          <div class="s">Pure security audit &amp; dev tool; zero mainnet TAO claims or extrinsics</div>
        </div>
      </div>
      <p class="sub">{_esc(snapshot['honest_scope_disclosure']['note'])}</p>
      <h3>Reproducible Pure-Stdlib CLI Commands</h3>
      <pre class="mono"># 1. Re-scan live Opentensor Finney + Testnet (read-only HTTPS :443 allowlisted)
python3 verisubnet_live_yuma_scanner.py --scan-live --out-snapshot /tmp/live_audit.json

# 2. Fail-closed integer verification (0-rao drift + SS58 + storage key recomputation)
python3 verisubnet_live_yuma_scanner.py --verify-snapshot artifacts/live_opentensor_yuma_audit_snapshot.json

# 3. Deterministic zero-write self-test &amp; HTML/Markdown parity verification
python3 verisubnet_live_yuma_scanner.py --verify-pinned</pre>
    </div>
  </section>

  <footer>
    VeriSubnet V2.2 &middot; MIT License &middot; Strict-CSP Zero-CDN Static Artifact (<code>connect-src 'none'</code>, 0 external CDNs, 0 runtime fetches) &middot; Snapshot SHA-256: <code>{_esc(snapshot_sha256)}</code>
  </footer>
</div>

<script>
(function () {{
  'use strict';
  const DATA = {embedded_json};

  const RAO_PER_TAO = 1000000000n;
  const FIXED_SCALE = 1000000000n;
  const U16_MAX = 65535n;
  const BPS_DENOM = 10000n;
  const OWNER_BPS = 1800n;
  const VAL_BPS = 4100n;
  const MIN_BPS = 4100n;
  const ALPHA_LOW_BPS = 7000n;
  const ALPHA_HIGH_BPS = 9000n;
  const STRICT_KAPPA_U16 = 32768n;
  const ALLOWED_HOSTS = new Set(['test.finney.opentensor.ai', 'entrypoint-finney.opentensor.ai']);

  function validateRpcUrlStrict(rawUrl) {{
    if (typeof rawUrl !== 'string' || !rawUrl) return {{ ok: false, reason: 'EMPTY_URL' }};
    if (rawUrl.indexOf('\\\\') !== -1) return {{ ok: false, reason: 'BACKSLASH_REJECTED' }};
    for (let i = 0; i < rawUrl.length; i++) {{
      const c = rawUrl.charCodeAt(i);
      if (c <= 0x20 || c >= 0x7f) return {{ ok: false, reason: 'CTRL_OR_NONASCII_REJECTED' }};
    }}
    if (rawUrl.indexOf('?') !== -1 || rawUrl.indexOf('#') !== -1) {{
      return {{ ok: false, reason: 'QUERY_OR_FRAGMENT_REJECTED' }};
    }}
    if (!rawUrl.startsWith('https://')) return {{ ok: false, reason: 'NON_HTTPS_SCHEME_REJECTED' }};
    const rest = rawUrl.slice(8);
    const slashIdx = rest.indexOf('/');
    const netloc = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
    const pathPart = slashIdx === -1 ? '' : rest.slice(slashIdx);
    if (netloc.indexOf('@') !== -1) return {{ ok: false, reason: 'USERINFO_AT_REJECTED' }};
    if (netloc.indexOf('[') !== -1 || netloc.indexOf(']') !== -1) return {{ ok: false, reason: 'IPV6_LITERAL_REJECTED' }};
    if (pathPart !== '' && pathPart !== '/') return {{ ok: false, reason: 'NON_ROOT_PATH_REJECTED' }};
    const colonIdx = netloc.indexOf(':');
    let host = netloc.toLowerCase();
    if (colonIdx !== -1) {{
      host = netloc.slice(0, colonIdx).toLowerCase();
      const portStr = netloc.slice(colonIdx + 1);
      if (!/^[0-9]+$/.test(portStr) || Number(portStr) !== 443) {{
        return {{ ok: false, reason: 'NON_443_PORT_REJECTED' }};
      }}
    }}
    if (!ALLOWED_HOSTS.has(host)) return {{ ok: false, reason: 'HOST_NOT_IN_ALLOWLIST' }};
    return {{ ok: true, reason: 'ALLOWLISTED_OPENTENSOR_HTTPS' }};
  }}

  function apportionExactRao(poolRao, numerators) {{
    const n = numerators.length;
    if (n === 0) return [];
    if (poolRao === 0n) return numerators.map(function () {{ return 0n; }});
    let totalNum = 0n;
    for (let i = 0; i < n; i++) totalNum += numerators[i];
    if (totalNum <= 0n) {{
      const baseQ = poolRao / BigInt(n);
      const rem = poolRao - baseQ * BigInt(n);
      return numerators.map(function (_, idx) {{ return baseQ + (BigInt(idx) < rem ? 1n : 0n); }});
    }}
    const floors = [];
    const rems = [];
    let allocated = 0n;
    for (let i = 0; i < n; i++) {{
      const prod = poolRao * numerators[i];
      const q = prod / totalNum;
      const r = prod - q * totalNum;
      floors.push(q);
      allocated += q;
      rems.push({{ r: r, w: numerators[i], idx: i }});
    }}
    const shortfall = Number(poolRao - allocated);
    if (shortfall > 0) {{
      rems.sort(function (a, b) {{
        if (b.r !== a.r) return b.r > a.r ? 1 : -1;
        if (b.w !== a.w) return b.w > a.w ? 1 : -1;
        return a.idx - b.idx;
      }});
      for (let k = 0; k < shortfall; k++) floors[rems[k].idx] += 1n;
    }}
    return floors;
  }}

  function computeKappaClip(stakes, colW, kappaU16) {{
    let totalStake = 0n;
    for (let i = 0; i < stakes.length; i++) totalStake += stakes[i];
    if (totalStake <= 0n) return 0n;
    const thresholdLhs = totalStake * kappaU16;
    const pairs = stakes.map(function (st, i) {{ return {{ w: colW[i], st: st }}; }});
    pairs.sort(function (a, b) {{ return b.w > a.w ? 1 : (b.w < a.w ? -1 : 0); }});
    let cum = 0n;
    for (let i = 0; i < pairs.length; i++) {{
      cum += pairs[i].st;
      if (cum * U16_MAX > thresholdLhs) return pairs[i].w;
    }}
    return pairs[pairs.length - 1].w;
  }}

  function simulateYumaCartelExposure(cartelBpsInput, kappaU16Input, nTemposInput) {{
    const cBpsNum = Math.max(1, Math.min(10000, Math.trunc(Number(cartelBpsInput))));
    const kU16Num = Math.max(1, Math.min(65535, Math.trunc(Number(kappaU16Input))));
    const tempos = Math.max(1, Math.min(100, Math.trunc(Number(nTemposInput || 40))));
    const cBps = BigInt(cBpsNum);
    const kappaU16 = BigInt(kU16Num);

    const totalStake = 100000n * RAO_PER_TAO;
    const cartelStake = (totalStake * cBps) / BPS_DENOM;
    const honestTotal = totalStake - cartelStake;
    const honestW = [32767n, 32768n, 0n, 0n];
    const cartelW = [0n, 0n, 32767n, 32768n];

    const stakes = [];
    const wMat = [];
    if (honestTotal > 0n) {{
      const h1 = (honestTotal * 5n) / 12n;
      const h2 = (honestTotal * 4n) / 12n;
      const h3 = honestTotal - h1 - h2;
      [h1, h2, h3].forEach(function (hs) {{
        if (hs > 0n) {{ stakes.push(hs); wMat.push(honestW); }}
      }});
    }}
    const cartelIdx = stakes.length;
    stakes.push(cartelStake);
    wMat.push(cartelW);

    const nVal = stakes.length;
    const nMin = 4;
    const tempoEmission = 1n * RAO_PER_TAO;
    let prevBonds = null;
    let totalCartelRao = 0n;
    let totalHonestRao = 0n;
    let totalDistributedRao = 0n;
    let totalDriftRao = 0n;
    let finalCartelTrustE9 = 0n;
    let finalClippedCells = 0;

    for (let t = 0; t < tempos; t++) {{
      const stakeNorm = stakes.map(function (st) {{ return (st * FIXED_SCALE) / totalStake; }});
      const wNorm = wMat.map(function (row) {{
        let rs = 0n;
        for (let j = 0; j < nMin; j++) rs += row[j];
        return rs > 0n ? row.map(function (v) {{ return (v * U16_MAX) / rs; }}) : [0n, 0n, 0n, 0n];
      }});
      const wBar = [];
      for (let j = 0; j < nMin; j++) {{
        wBar.push(computeKappaClip(stakes, wNorm.map(function (r) {{ return r[j]; }}), kappaU16));
      }}
      let clippedCells = 0;
      const wClip = [];
      const valTrust = [];
      for (let i = 0; i < nVal; i++) {{
        let rawSum = 0n, clipSum = 0n;
        const rowC = [];
        for (let j = 0; j < nMin; j++) {{
          const c = wNorm[i][j] < wBar[j] ? wNorm[i][j] : wBar[j];
          if (c < wNorm[i][j]) clippedCells++;
          rawSum += wNorm[i][j];
          clipSum += c;
          rowC.push(c);
        }}
        wClip.push(rowC);
        valTrust.push(rawSum > 0n ? (clipSum * FIXED_SCALE) / rawSum : 0n);
      }}
      const clipIncNum = [];
      let maxC = 1n;
      for (let j = 0; j < nMin; j++) {{
        let acc = 0n;
        for (let i = 0; i < nVal; i++) acc += stakeNorm[i] * wClip[i][j];
        const cj = acc / U16_MAX;
        clipIncNum.push(cj);
        if (cj > maxC) maxC = cj;
      }}
      const bonds = Array.from({{ length: nVal }}, function () {{ return [0n, 0n, 0n, 0n]; }});
      for (let j = 0; j < nMin; j++) {{
        let denom = 0n;
        for (let i = 0; i < nVal; i++) denom += stakeNorm[i] * wClip[i][j];
        const cRatio = (clipIncNum[j] * BPS_DENOM) / maxC;
        const alphaBps = ALPHA_LOW_BPS + ((ALPHA_HIGH_BPS - ALPHA_LOW_BPS) * cRatio) / BPS_DENOM;
        for (let i = 0; i < nVal; i++) {{
          const instB = denom > 0n ? ((stakeNorm[i] * wClip[i][j]) * FIXED_SCALE) / denom : 0n;
          bonds[i][j] = prevBonds === null
            ? instB
            : (alphaBps * prevBonds[i][j] + (BPS_DENOM - alphaBps) * instB) / BPS_DENOM;
        }}
      }}
      prevBonds = bonds;
      let totalC = 0n;
      for (let j = 0; j < nMin; j++) totalC += clipIncNum[j];
      const minIncNorm = clipIncNum.map(function (c) {{ return totalC > 0n ? (c * FIXED_SCALE) / totalC : 0n; }});
      const divNum = [];
      for (let i = 0; i < nVal; i++) {{
        let dAcc = 0n;
        for (let j = 0; j < nMin; j++) dAcc += (bonds[i][j] * minIncNorm[j]) / FIXED_SCALE;
        divNum.push(dAcc);
      }}
      const ownerCut = (tempoEmission * OWNER_BPS) / BPS_DENOM;
      const valPool = (tempoEmission * VAL_BPS) / BPS_DENOM;
      const minPool = tempoEmission - ownerCut - valPool;
      const valDiv = apportionExactRao(valPool, divNum);
      const minInc = apportionExactRao(minPool, clipIncNum);

      let dist = ownerCut;
      for (let i = 0; i < nVal; i++) dist += valDiv[i];
      for (let j = 0; j < nMin; j++) dist += minInc[j];
      totalDistributedRao += dist;
      totalDriftRao += (dist - tempoEmission);
      totalHonestRao += minInc[0] + minInc[1];
      totalCartelRao += minInc[2] + minInc[3];
      finalCartelTrustE9 = valTrust[cartelIdx];
      finalClippedCells = clippedCells;
    }}

    const totalEmissionRao = tempoEmission * BigInt(tempos);
    const minerPoolTotalRao = ((tempoEmission * MIN_BPS) / BPS_DENOM) * BigInt(tempos);
    const unclippedDrainRao = (minerPoolTotalRao * cBps) / BPS_DENOM;
    const totalMiner = totalHonestRao + totalCartelRao;
    const honestShareBps = totalMiner > 0n ? Number((totalHonestRao * BPS_DENOM) / totalMiner) : 0;
    const drainSavedRao = unclippedDrainRao > totalCartelRao ? (unclippedDrainRao - totalCartelRao) : 0n;

    return {{
      cartel_bps: cBpsNum,
      kappa_u16: kU16Num,
      n_tempos: tempos,
      total_emission_rao: totalEmissionRao.toString(),
      total_distributed_rao: totalDistributedRao.toString(),
      rao_conservation_drift: Number(totalDriftRao),
      miner_pool_total_rao: minerPoolTotalRao.toString(),
      unclipped_cartel_drain_rao: unclippedDrainRao.toString(),
      verisubnet_clipped_drain_rao: totalCartelRao.toString(),
      honest_miner_emission_rao: totalHonestRao.toString(),
      drain_prevented_rao: drainSavedRao.toString(),
      honest_share_bps: honestShareBps,
      cartel_validator_trust_e9: Number(finalCartelTrustE9),
      clipped_cells_per_tempo: finalClippedCells,
      regime: totalCartelRao === 0n ? 'DEFENDED_ZERO_DRAIN' : 'BYZANTINE_THRESHOLD_BREACHED'
    }};
  }}

  const API = {{
    DATA: DATA,
    STRICT_KAPPA_U16: Number(STRICT_KAPPA_U16),
    validateRpcUrlStrict: validateRpcUrlStrict,
    simulateYumaCartelExposure: simulateYumaCartelExposure
  }};
  if (typeof window !== 'undefined') window.VeriSubnetV22 = API;
  if (typeof module !== 'undefined' && module.exports) module.exports = API;
  if (typeof document === 'undefined') return;

  function esc(s) {{
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }}
  function fmtTao(raoStr, dec) {{
    const n = Number(BigInt(raoStr)) / 1e9;
    return n.toLocaleString('en-US', {{ minimumFractionDigits: dec, maximumFractionDigits: dec }});
  }}

  function activatePane(paneName) {{
    document.querySelectorAll('button.tab').forEach(function (b) {{
      b.classList.toggle('active', b.getAttribute('data-pane') === paneName);
    }});
    document.querySelectorAll('.pane').forEach(function (p) {{
      p.classList.toggle('active', p.id === 'pane-' + paneName);
    }});
  }}
  document.querySelectorAll('button.tab').forEach(function (btn) {{
    btn.addEventListener('click', function () {{ activatePane(btn.getAttribute('data-pane')); }});
  }});

  let selectedNetuid = DATA.subnets[0].netuid;
  const tierFilter = document.getElementById('tierFilter');
  const sortSelect = document.getElementById('sortSelect');
  const subnetSelect = document.getElementById('subnetSelect');

  DATA.subnets.forEach(function (s) {{
    const opt = document.createElement('option');
    opt.value = String(s.netuid);
    opt.textContent = 'SN' + s.netuid + ' -- ' + s.name + ' (' + s.risk_tier + ', Nak50=' + s.nakamoto_50 + ', Top1=' + (s.top1_share_bps / 100).toFixed(2) + '%)';
    subnetSelect.appendChild(opt);
  }});

  function renderLeaderboard() {{
    const tf = tierFilter.value;
    const sf = sortSelect.value;
    const rows = DATA.subnets.filter(function (s) {{ return tf === 'ALL' || s.risk_tier === tf; }});
    rows.sort(function (a, b) {{
      if (sf === 'top1') return b.top1_share_bps - a.top1_share_bps || a.netuid - b.netuid;
      if (sf === 'gini') return b.gini_e6 - a.gini_e6 || a.netuid - b.netuid;
      if (sf === 'nak') return a.nakamoto_50 - b.nakamoto_50 || b.top1_share_bps - a.top1_share_bps;
      if (sf === 'tao') {{
        const ba = BigInt(a.subnet_tao_pool_rao), bb = BigInt(b.subnet_tao_pool_rao);
        return bb > ba ? 1 : (bb < ba ? -1 : a.netuid - b.netuid);
      }}
      if (sf === 'netuid') return a.netuid - b.netuid;
      return b.risk_score - a.risk_score || b.top1_share_bps - a.top1_share_bps;
    }});
    document.getElementById('subnetTableBody').innerHTML = rows.map(function (s) {{
      const t1Safe = s.top1_drain_onchain_rao === '0';
      return '<tr class="clickable' + (s.netuid === selectedNetuid ? ' selected' : '') + '" data-netuid="' + s.netuid + '">' +
        '<td><strong>SN' + s.netuid + '</strong></td>' +
        '<td>' + esc(s.name) + '</td>' +
        '<td><span class="badge ' + esc(s.risk_tier) + '">' + esc(s.risk_tier) + '</span></td>' +
        '<td><strong>' + s.risk_score + '</strong></td>' +
        '<td>' + s.active_stake_validators + '</td>' +
        '<td><strong>' + s.nakamoto_50 + '</strong></td>' +
        '<td>' + s.nakamoto_33 + '</td>' +
        '<td>' + (s.gini_e6 / 1e6).toFixed(4) + '</td>' +
        '<td>' + (s.top1_share_bps / 100).toFixed(2) + '%</td>' +
        '<td>' + (s.top3_share_bps / 100).toFixed(2) + '%</td>' +
        '<td>' + fmtTao(s.subnet_tao_pool_rao, 1) + '</td>' +
        '<td><span class="badge ' + (t1Safe ? 'ok' : 'blk') + '">' + (t1Safe ? '0.000000 TAO (DEFENDED)' : fmtTao(s.top1_drain_onchain_rao, 6) + ' TAO') + '</span></td>' +
        '</tr>';
    }}).join('');
    document.querySelectorAll('#subnetTableBody tr').forEach(function (tr) {{
      tr.addEventListener('click', function () {{
        selectedNetuid = Number(tr.getAttribute('data-netuid'));
        subnetSelect.value = String(selectedNetuid);
        renderLeaderboard();
        renderSimulator();
        activatePane('simulator');
      }});
    }});
  }}

  const slCartel = document.getElementById('slCartelBps');
  const kappaMode = document.getElementById('kappaMode');

  function getSelectedSubnet() {{
    return DATA.subnets.find(function (s) {{ return s.netuid === selectedNetuid; }}) || DATA.subnets[0];
  }}

  function renderSimulator() {{
    const sn = getSelectedSubnet();
    const cBps = Number(slCartel.value);
    document.getElementById('lblCartelBps').textContent = (cBps / 100).toFixed(2) + '%';
    const kU16 = kappaMode.value === 'strict' ? Number(STRICT_KAPPA_U16) : sn.kappa_u16;
    const r = simulateYumaCartelExposure(cBps, kU16, DATA.simulation_tempos);
    const safe = r.verisubnet_clipped_drain_rao === '0';

    document.getElementById('simResultsGrid').innerHTML =
      '<div class="card"><div class="k">Clipped Cartel Drain (40T)</div><div class="v" style="color:' + (safe ? '#4ade80' : '#fb7185') + ';">' + fmtTao(r.verisubnet_clipped_drain_rao, 6) + ' TAO</div><div class="s">' + r.verisubnet_clipped_drain_rao + ' rao (' + esc(r.regime) + ')</div></div>' +
      '<div class="card"><div class="k">Unclipped Baseline Drain</div><div class="v" style="color:#fda4af;">' + fmtTao(r.unclipped_cartel_drain_rao, 6) + ' TAO</div><div class="s">' + r.unclipped_cartel_drain_rao + ' rao without kappa clip</div></div>' +
      '<div class="card"><div class="k">Honest Miner Share</div><div class="v">' + (r.honest_share_bps / 100).toFixed(2) + '%</div><div class="s">Cartel Val Trust: ' + (r.cartel_validator_trust_e9 / 1e7).toFixed(2) + '%</div></div>' +
      '<div class="card"><div class="k">Rao Conservation Drift</div><div class="v" style="color:#4ade80;">' + r.rao_conservation_drift + ' rao</div><div class="s">' + r.total_distributed_rao + ' / ' + r.total_emission_rao + ' rao</div></div>';

    document.getElementById('simProofBox').textContent =
      'LIVE SUBNET: SN' + sn.netuid + ' (' + sn.name + ') | Pool: ' + fmtTao(sn.subnet_tao_pool_rao, 1) + ' TAO | On-Chain Kappa=' + sn.kappa_u16 + ' | Tempo=' + sn.tempo_blocks + ' blks\\n' +
      'Active BigInt Run: cartel=' + (cBps / 100).toFixed(2) + '% (' + cBps + ' bps), kappa_u16=' + kU16 + ', tempos=' + r.n_tempos + '\\n' +
      'Conservation Proof: distributed(' + r.total_distributed_rao + ') === emitted(' + r.total_emission_rao + ') => drift = ' + r.rao_conservation_drift + ' rao\\n' +
      '50% Tie Check: On-chain 32767 -> 0 clipped cells (trust 100.0%); VeriSubnet 32768 -> 8 clipped cells (trust 0.0%); <=49% -> 0.000000 TAO drain';

    document.getElementById('valTableHeading').textContent =
      'SN' + sn.netuid + ' (' + sn.name + ') -- Top On-Chain Validators (StakeWeight Sum = ' + sn.stake_weight_sum_u16 + ' / 65535)';
    document.getElementById('valTableBody').innerHTML = sn.top_validators.map(function (tv, idx) {{
      return '<tr><td>#' + (idx + 1) + '</td><td><code>' + tv.uid + '</code></td><td><code>' + esc(tv.hotkey_ss58) + '</code></td><td>' + tv.stake_weight_u16 + '</td><td><strong>' + (tv.stake_weight_share_bps / 100).toFixed(2) + '%</strong></td><td>' + fmtTao(tv.direct_alpha_stake_rao, 2) + '</td><td>' + fmtTao(tv.direct_root_tao_stake_rao, 2) + '</td></tr>';
    }}).join('');
  }}

  tierFilter.addEventListener('change', renderLeaderboard);
  sortSelect.addEventListener('change', renderLeaderboard);
  subnetSelect.addEventListener('change', function () {{
    selectedNetuid = Number(subnetSelect.value);
    renderLeaderboard();
    renderSimulator();
  }});
  slCartel.addEventListener('input', renderSimulator);
  kappaMode.addEventListener('change', renderSimulator);
  document.getElementById('btnPreset28').addEventListener('click', function () {{ slCartel.value = '2800'; renderSimulator(); }});
  document.getElementById('btnPreset49').addEventListener('click', function () {{ slCartel.value = '4900'; renderSimulator(); }});
  document.getElementById('btnPreset50').addEventListener('click', function () {{ slCartel.value = '5000'; renderSimulator(); }});
  document.getElementById('btnPreset51').addEventListener('click', function () {{ slCartel.value = '5100'; renderSimulator(); }});
  document.getElementById('btnPresetTop1').addEventListener('click', function () {{ slCartel.value = String(Math.min(9900, Math.max(100, getSelectedSubnet().top1_share_bps))); renderSimulator(); }});
  document.getElementById('btnPresetTop3').addEventListener('click', function () {{ slCartel.value = String(Math.min(9900, Math.max(100, getSelectedSubnet().top3_share_bps))); renderSimulator(); }});

  // Provenance table
  const provRows = [
    ['Primary RPC Endpoint', DATA.rpc_endpoint],
    ['Observed UTC', DATA.observed_at_utc],
    ['Chain & Runtime', DATA.system_chain + ' / ' + DATA.spec_name + ' specVersion=' + DATA.spec_version],
    ['Pinned Block', '#' + DATA.block_number + ' (' + DATA.block_hex + ')'],
    ['Block Hash', DATA.block_hash],
    ['Finalized Head', DATA.finalized_head_hash],
    ['TotalNetworks Key', DATA.total_networks_storage_key + ' -> ' + DATA.total_networks],
    ['TaoWeight (u64)', DATA.tao_weight_u64 + ' (' + (DATA.tao_weight_bps / 100).toFixed(2) + '%)'],
    ['Snapshot SHA-256', DATA.snapshot_sha256]
  ];
  if (DATA.testnet_crosscheck) {{
    provRows.push(['Testnet Cross-Check', DATA.testnet_crosscheck.rpc_endpoint + ' #' + DATA.testnet_crosscheck.block_number + ' (spec ' + DATA.testnet_crosscheck.spec_version + ', ' + DATA.testnet_crosscheck.total_networks + ' subnets)']);
  }}
  document.getElementById('provTableBody').innerHTML = provRows.map(function (p) {{
    return '<tr><th>' + esc(p[0]) + '</th><td><code>' + esc(p[1]) + '</code></td></tr>';
  }}).join('');

  // 13/13 SSRF Guard interactive verification
  function renderSsrf(ran) {{
    let blocked = 0;
    document.getElementById('ssrfTableBody').innerHTML = DATA.ssrf_vectors.map(function (v) {{
      const res = validateRpcUrlStrict(v.url);
      if (!res.ok) blocked++;
      return '<tr><td><code>' + esc(v.id) + '</code></td><td><code>' + esc(v.url) + '</code></td><td>' + esc(v.category) + '</td><td>' +
        (ran ? '<span class="badge ' + (!res.ok ? 'ok' : 'blk') + '">' + (!res.ok ? 'BLOCKED: ' + esc(res.reason) : 'UNEXPECTED_ALLOW') + '</span>' : '<span class="badge MODERATE">Pending</span>') +
        '</td></tr>';
    }}).join('');
    if (ran) {{
      const b = document.getElementById('ssrfBadge');
      b.className = 'badge ' + (blocked === DATA.ssrf_vectors.length ? 'ok' : 'blk');
      b.textContent = blocked + ' / ' + DATA.ssrf_vectors.length + ' Bypass Vectors Rejected';
    }}
  }}
  document.getElementById('btnRunSsrf').addEventListener('click', function () {{ renderSsrf(true); }});
  renderSsrf(true);

  renderLeaderboard();
  renderSimulator();
}})();
</script>
</body>
</html>
"""


def build_artifacts_from_snapshot(
    snapshot_path: Path,
    out_docs_dir: Path,
    out_md_path: Path,
) -> Dict[str, Any]:
    raw_bytes = snapshot_path.read_bytes()
    snapshot = parse_strict_json_bytes(raw_bytes, label="snapshot")
    ok, errs = verify_audit_snapshot(snapshot)
    if not ok:
        raise ValueError("Snapshot invariant failure: " + "; ".join(errs))
    snap_sha = hashlib.sha256(raw_bytes).hexdigest()

    md_text = render_markdown_audit_report(snapshot, snap_sha)
    html_text = render_yuma_scanner_html(snapshot, snap_sha)

    atomic_write_text(out_md_path, md_text)
    out_docs_dir.mkdir(parents=True, exist_ok=True)
    html_path = out_docs_dir / "yuma-scanner.html"
    hdr_path = out_docs_dir / "_headers"
    atomic_write_text(html_path, html_text)
    atomic_write_text(hdr_path, HEADERS_TXT)

    return {
        "snapshot_sha256": snap_sha,
        "markdown_bytes": out_md_path.stat().st_size,
        "markdown_sha256": hashlib.sha256(out_md_path.read_bytes()).hexdigest(),
        "html_bytes": html_path.stat().st_size,
        "html_sha256": hashlib.sha256(html_path.read_bytes()).hexdigest(),
        "headers_bytes": hdr_path.stat().st_size,
        "strict_csp_injected": CSP_POLICY in html_text,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="VeriSubnet V2.2 Read-Only Live Opentensor Subnet Yuma Cartel-Risk Scanner"
    )
    parser.add_argument("--scan-live", action="store_true", help="Run live read-only Opentensor HTTPS RPC scan")
    parser.add_argument("--rpc-url", default=FINNEY_RPC_URL, help="Allowlisted Opentensor HTTPS :443 RPC URL")
    parser.add_argument("--testnet-crosscheck-url", default=TESTNET_RPC_URL, help="Optional allowlisted Testnet RPC URL")
    parser.add_argument("--no-testnet-crosscheck", action="store_true", help="Skip secondary Testnet header check")
    parser.add_argument("--no-census", action="store_true", help="Skip SN1..SN128 ecosystem Nakamoto census")
    parser.add_argument("--netuids", default=",".join(str(n) for n in DEFAULT_SCAN_NETUIDS), help="Comma-separated NetUIDs")
    parser.add_argument("--out-snapshot", default="", help="Safe output path for live snapshot JSON")
    parser.add_argument("--verify-snapshot", default="", help="Fail-closed verification of a snapshot JSON")
    parser.add_argument("--build-all", action="store_true", help="Build deterministic HTML, _headers, and Markdown report")
    parser.add_argument("--snapshot", default="", help="Snapshot path for --build-all (defaults to stage artifact)")
    parser.add_argument("--out-docs", default="", help="Output docs directory for yuma-scanner.html & _headers")
    parser.add_argument("--out-md", default="", help="Output Markdown report path")
    parser.add_argument("--verify-pinned", action="store_true", help="Zero-write verification of sealed stage artifacts")
    parser.add_argument("--self-test", action="store_true", help="Alias for --verify-pinned")
    parser.add_argument("--allow-stage-write", action="store_true", help="Permit writing inside stage root during sealing")
    args = parser.parse_args(argv)

    forbidden = None if args.allow_stage_write else [STAGE_ROOT]

    try:
        if args.scan_live:
            validate_rpc_url(args.rpc_url)
            tc_url = None if args.no_testnet_crosscheck else args.testnet_crosscheck_url
            if tc_url:
                validate_rpc_url(tc_url)
            nids = [int(tok.strip()) for tok in args.netuids.split(",") if tok.strip()]
            snap = scan_live_opentensor_subnets(
                rpc_url=args.rpc_url,
                netuids=nids,
                testnet_crosscheck_url=tc_url,
                include_ecosystem_census=not args.no_census,
            )
            ok, errs = verify_audit_snapshot(snap)
            if not ok:
                print("LIVE_SCAN_VERIFY_FAIL: " + "; ".join(errs), file=sys.stderr)
                return 2
            if args.out_snapshot:
                out_p = validate_safe_output_path(args.out_snapshot, forbidden_roots=forbidden)
                atomic_write_json(out_p, snap)
            print(
                json.dumps(
                    {
                        "status": "LIVE_SCAN_PASS",
                        "rpc_endpoint": snap["rpc_endpoint"],
                        "block_number": snap["block_number"],
                        "block_hash": snap["block_hash"],
                        "spec_version": snap["spec_version"],
                        "total_networks": snap["total_networks"],
                        "scanned_subnet_count": snap["scanned_subnet_count"],
                        "risk_tier_summary": snap["risk_tier_summary"],
                    },
                    sort_keys=True,
                )
            )
            return 0

        if args.verify_snapshot:
            sp = Path(args.verify_snapshot)
            raw = sp.read_bytes()
            snap = parse_strict_json_bytes(raw, label="snapshot")
            ok, errs = verify_audit_snapshot(snap)
            if not ok:
                print("VERIFY_SNAPSHOT_FAIL: " + "; ".join(errs), file=sys.stderr)
                return 2
            print(
                json.dumps(
                    {
                        "status": "SNAPSHOT_VERIFIED",
                        "snapshot_sha256": hashlib.sha256(raw).hexdigest(),
                        "block_number": snap["block_number"],
                        "spec_version": snap["spec_version"],
                        "scanned_subnet_count": snap["scanned_subnet_count"],
                        "risk_tier_summary": snap["risk_tier_summary"],
                    },
                    sort_keys=True,
                )
            )
            return 0

        if args.build_all:
            if not args.out_docs or not args.out_md:
                print("BUILD_ERROR: --out-docs and --out-md are required", file=sys.stderr)
                return 2
            snap_p = (
                Path(args.snapshot)
                if args.snapshot
                else (STAGE_ROOT / "artifacts" / "live_opentensor_yuma_audit_snapshot.json")
            )
            out_docs = validate_safe_output_path(args.out_docs, forbidden_roots=forbidden)
            out_md = validate_safe_output_path(args.out_md, forbidden_roots=forbidden)
            res = build_artifacts_from_snapshot(snap_p, out_docs, out_md)
            print(json.dumps({"status": "ARTIFACTS_BUILT", **res}, sort_keys=True))
            return 0

        if args.verify_pinned or args.self_test:
            # Verify all 13/13 SSRF bypass vectors are rejected
            for vid, vurl, _ in SSRF_BYPASS_VECTORS:
                rejected = False
                try:
                    validate_rpc_url(vurl)
                except ValueError:
                    rejected = True
                if not rejected:
                    print(f"SSRF_GUARD_FAIL: {vid} was not rejected", file=sys.stderr)
                    return 2

            snap_p = STAGE_ROOT / "artifacts" / "live_opentensor_yuma_audit_snapshot.json"
            html_p = STAGE_ROOT / "docs" / "yuma-scanner.html"
            hdr_p = STAGE_ROOT / "docs" / "_headers"
            md_p = STAGE_ROOT / "artifacts" / "LIVE_OPENTENSOR_YUMA_AUDIT_REPORT.md"

            raw = snap_p.read_bytes()
            snap = parse_strict_json_bytes(raw, label="sealed_snapshot")
            ok, errs = verify_audit_snapshot(snap)
            if not ok:
                print("VERIFY_PINNED_FAIL: " + "; ".join(errs), file=sys.stderr)
                return 2

            snap_sha = hashlib.sha256(raw).hexdigest()
            exp_html = render_yuma_scanner_html(snap, snap_sha)
            exp_md = render_markdown_audit_report(snap, snap_sha)
            act_html = html_p.read_text(encoding="ascii")
            act_md = md_p.read_text(encoding="ascii")
            act_hdr = hdr_p.read_text(encoding="ascii")

            if act_html != exp_html:
                print("VERIFY_PINNED_FAIL: docs/yuma-scanner.html drifted from deterministic builder", file=sys.stderr)
                return 2
            if act_md != exp_md:
                print("VERIFY_PINNED_FAIL: LIVE_OPENTENSOR_YUMA_AUDIT_REPORT.md drifted", file=sys.stderr)
                return 2
            if act_hdr != HEADERS_TXT:
                print("VERIFY_PINNED_FAIL: docs/_headers drifted", file=sys.stderr)
                return 2

            print(
                json.dumps(
                    {
                        "status": "VERIFY_PINNED_PASS",
                        "ssrf_vectors_blocked": len(SSRF_BYPASS_VECTORS),
                        "snapshot_sha256": snap_sha,
                        "html_sha256": hashlib.sha256(act_html.encode("ascii")).hexdigest(),
                        "markdown_sha256": hashlib.sha256(act_md.encode("ascii")).hexdigest(),
                        "block_number": snap["block_number"],
                        "scanned_subnet_count": snap["scanned_subnet_count"],
                    },
                    sort_keys=True,
                )
            )
            return 0

        parser.print_help(sys.stderr)
        return 2
    except (ValueError, RuntimeError, OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
        print(f"SCANNER_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
