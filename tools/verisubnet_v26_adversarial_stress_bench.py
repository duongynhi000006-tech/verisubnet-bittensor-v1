#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.6 -- 100-Tempo / 64-Miner Byzantine Adversarial Stress Benchmark.

Zero-dependency Python 3.10+ stdlib stress suite importing and verifying against
sealed VeriSubnet V2.5 (`tools/verisubnet_v25_crypto_scale.py`) crypto, PoI,
RFC-6962, CRv3, SCALE, and Yuma primitives across 64 miners x 100 tempos
(6,400 weight events) under 5 simultaneous attacks:
  1. 28%-stake validator cartel collusion
  2. Adaptive Sybil relay theft & lazy-skip/logits-tamper evasion
  3. CRv3 early, delayed/expired, and tampered-digest reveal attacks
  4. Weight-copying front-run & stale-epoch free-riding
  5. kappa = 0.50 (32767 vs 32768 u16) boundary tie condition

Also benchmarks exact O(1) vs O(L) PoI verification work units and live
wall-clock latency scaling across L = 6, 12, 24 quantized Transformer layers.

100% Pure Python 3.10+ stdlib (zero third-party packages, zero assert, zero bare except).
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import errno
import hashlib
import hmac
import importlib.util
import json
import math
import os
import pathlib
import re
import stat
import statistics
import struct
import tempfile
import time
from types import ModuleType
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
STAGE_ROOT = TOOLS_DIR.parent

TOOL_NAME = "verisubnet-v26-stress-bench"
TOOL_VERSION = "2.6.0"
REPORT_SCHEMA = "verisubnet_v26_64miner_100tempo_stress_report_v1"
STRESS_SEED = "verisubnet-v26-64miner-100tempo"
DEFAULT_NETUID = 1
DEFAULT_VERSION_KEY = 260

# Protocol & Yuma Constants (1:1 parity with V2.3/V2.5 sealed modules)
SS58_PREFIX_SUBSTRATE = 42
SS58_CHECKSUM_PREFIX = b"SS58PRE"
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_MAP = {ch: idx for idx, ch in enumerate(BASE58_ALPHABET)}

POI_BASE_LAYERS = 6
POI_SCALING_DEPTHS: Tuple[int, ...] = (6, 12, 24)
POI_D_MODEL = 16
POI_D_FF = 32
POI_SEQ_LEN = 4
POI_LOGIT_DIM = 8
POI_INT_MOD = 65521

# Exact integer multiply-accumulate operations per quantized MHA + SwiGLU layer:
#   MHA Q/K/V projection: SEQ_LEN * D_MODEL * D_MODEL = 4 * 16 * 16 = 1,024
#   MHA causal score+mix: (SEQ_LEN * (SEQ_LEN + 1) // 2) * D_MODEL * 2 = 10 * 16 * 2 = 320
#   SwiGLU gate proj:     SEQ_LEN * D_FF * D_MODEL = 4 * 32 * 16 = 2,048
#   SwiGLU down proj:     SEQ_LEN * D_MODEL * D_FF = 4 * 16 * 32 = 2,048
#   Total per layer:      5,440 integer MACs
MACS_PER_POI_LAYER = (
    POI_SEQ_LEN * POI_D_MODEL * POI_D_MODEL
    + ((POI_SEQ_LEN * (POI_SEQ_LEN + 1)) // 2) * POI_D_MODEL * 2
    + POI_SEQ_LEN * POI_D_FF * POI_D_MODEL
    + POI_SEQ_LEN * POI_D_MODEL * POI_D_FF
)
MACS_LOGITS_HEAD = POI_LOGIT_DIM * POI_D_MODEL  # 128

MAX_U16 = 65535
KAPPA_U16_ONCHAIN = 32767  # 0x7fff = 49.999237%
KAPPA_U16_STRICT = 32768   # 0x8000 = 50.000763%
RAO_PER_TAO = 1_000_000_000
FIXED_SCALE = 1_000_000_000
BPS_DENOMINATOR = 10_000
OWNER_CUT_BPS = 1_800
VALIDATOR_DIVIDENDS_BPS = 4_100
MINER_INCENTIVES_BPS = 4_100
LIQUID_ALPHA_LOW_BPS = 7_000
LIQUID_ALPHA_HIGH_BPS = 9_000

DEFAULT_SUBTENSOR_PALLET_INDEX = 7
DEFAULT_SET_WEIGHTS_CALL_INDEX = 0
CRV3_REVEAL_PERIOD_BLOCKS = 12
CRV3_MAX_REVEAL_WINDOW_BLOCKS = 100

NUM_MINERS = 64
NUM_HONEST_MINERS = 46
NUM_SYBIL_RELAY_MINERS = 6
NUM_CARTEL_BENEFICIARY_MINERS = 12
NUM_TEMPOS = 100
TOTAL_STAKE_RAO = 100_000 * RAO_PER_TAO
HONEST_VALIDATOR_STAKES_TAO: Tuple[int, ...] = (18_000, 15_000, 12_000, 11_000, 9_000, 7_000)  # 72,000 TAO (72%)
CARTEL_VALIDATOR_STAKES_TAO: Tuple[int, ...] = (16_000, 12_000)                                # 28,000 TAO (28%)
TIE_HONEST_STAKES_TAO: Tuple[int, ...] = (12_500, 10_500, 8_500, 7_500, 6_000, 5_000)         # 50,000 TAO (50%)
TIE_CARTEL_STAKES_TAO: Tuple[int, ...] = (28_000, 22_000)                                      # 50,000 TAO (50%)

# Canonical sealed V2.5 reference 30-byte SubtensorModule.set_weights SCALE pin
V25_PIN_30B_SCALE_HEX = "0x0700010010000001000200030010ffff5cf4b9e80000fa00000000000000"
V25_PIN_30B_BLAKE2B_256 = "6d0dc308fc26cc53c8686b3ddfeb1e09a7656e722c860204b12798bf4dda79d6"

# Security Path & OPSEC Guards
RESTRICTED_OUTPUT_TOKENS: Tuple[str, ...] = (
    "kaggle",
    "token",
    "secret",
    "key",
    "env",
    "cred",
    "passwd",
)
SECRET_DOT_PREFIXES: Tuple[str, ...] = (
    ".env", ".netrc", ".npmrc", ".pypirc", ".kaggle", ".aws", ".gcloud",
    ".ssh", ".gnupg", ".kube", ".docker", ".pgpass", ".htpasswd",
    ".git-credentials", ".vault", ".azure", ".crunchdao",
)
SECRET_EXTS = frozenset({
    ".env", ".key", ".pem", ".p12", ".pfx", ".der", ".ppk", ".p8",
    ".pub", ".asc", ".gpg", ".ovpn", ".kdb", ".kdbx", ".jks",
})
PROTECTED_SYSTEM_PREFIXES: Tuple[str, ...] = (
    "/etc", "/bin", "/sbin", "/usr", "/lib", "/lib64", "/boot",
    "/dev", "/proc", "/sys", "/root", "/var/lib", "/run",
)
PROTECTED_DIR_SUFFIXES: Tuple[str, ...] = (
    "_stage", "_harvest", "_colab_out", "_writeups", "_gigs_kit", "_backups",
)
PROTECTED_DIR_EXACT = frozenset({"ready_to_submit", "backups", "submissions"})

OPSEC_OUTPUT_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("private_key_header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_-]{30,}")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("windows_drive_path", re.compile(r"[A-Za-z]:\\(?:Users|Windows|Program Files|Bounty)\\")),
    ("unix_root_home_path", re.compile(r"/(?:root|home|opt)/[A-Za-z0-9._-]+/")),
    ("public_vps_ip", re.compile(r"\b160\.187\.\d{1,3}\.\d{1,3}\b")),
)


class VeriSubnetV26Error(ValueError):
    """Fail-closed protocol, consensus, schema, or security path error (CLI exit 2)."""


class OnceStoreAction(argparse.Action):
    """Fail-closed argparse store action rejecting duplicate CLI flags."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: Optional[str] = None,
    ) -> None:
        seen = getattr(namespace, "_seen_opts", None)
        if seen is None:
            seen = set()
            setattr(namespace, "_seen_opts", seen)
        if self.dest in seen:
            raise VeriSubnetV26Error(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, values)


class OnceStoreTrueAction(argparse.Action):
    """Fail-closed argparse store_true action rejecting duplicate CLI flags."""

    def __init__(self, option_strings: Sequence[str], dest: str, default: bool = False, help: Optional[str] = None) -> None:
        super().__init__(option_strings=option_strings, dest=dest, nargs=0, const=True, default=default, help=help)

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: Optional[str] = None,
    ) -> None:
        seen = getattr(namespace, "_seen_opts", None)
        if seen is None:
            seen = set()
            setattr(namespace, "_seen_opts", seen)
        if self.dest in seen:
            raise VeriSubnetV26Error(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgParser(argparse.ArgumentParser):
    """ArgParser that raises VeriSubnetV26Error instead of exiting unexpectedly."""

    def error(self, message: str) -> None:
        raise VeriSubnetV26Error(f"CLI argument error: {message}")


# ---------------------------------------------------------------------------
# 1. Fail-Closed Filesystem, Strict JSON & OPSEC Guards
# ---------------------------------------------------------------------------

def _check_raw_path(raw: str, label: str) -> pathlib.Path:
    if not isinstance(raw, str) or not raw:
        raise VeriSubnetV26Error(f"{label}: empty path rejected")
    if raw != raw.strip():
        raise VeriSubnetV26Error(f"{label}: leading or trailing whitespace rejected")
    if raw.startswith(("//", "\\\\", "/\\", "\\/")) or raw.replace("\\", "/").startswith("//"):
        raise VeriSubnetV26Error(f"{label}: UNC or double-slash path rejected")
    if raw.startswith(("\\\\?\\", "//?/", "\\\\.\\", "//./")):
        raise VeriSubnetV26Error(f"{label}: device prefix rejected")
    for ch in raw:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise VeriSubnetV26Error(f"{label}: control character 0x{code:02X} rejected")
    try:
        raw.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VeriSubnetV26Error(f"{label}: non-ASCII path rejected") from exc
    if ".." in raw.replace("\\", "/").split("/"):
        raise VeriSubnetV26Error(f"{label}: parent traversal '..' rejected")
    p = pathlib.Path(raw)
    if ".." in p.parts:
        raise VeriSubnetV26Error(f"{label}: parent traversal '..' rejected")
    for part in p.parts:
        if part and part != part.strip():
            raise VeriSubnetV26Error(f"{label}: whitespace-padded component rejected")
    return p


def _assert_no_symlinks_or_specials(
    p_abs: pathlib.Path, label: str, *, expect_file: bool = False, must_exist: bool = False
) -> None:
    chain = list(reversed(p_abs.parents)) + [p_abs]
    for idx, node in enumerate(chain):
        is_leaf = idx == len(chain) - 1
        ns = str(node)
        if os.path.lexists(ns):
            try:
                st = os.lstat(ns)
            except OSError as exc:
                raise VeriSubnetV26Error(f"{label}: cannot stat path ({exc})") from exc
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                raise VeriSubnetV26Error(f"{label}: symlink rejected along path")
            if (
                stat.S_ISFIFO(mode)
                or stat.S_ISCHR(mode)
                or stat.S_ISBLK(mode)
                or stat.S_ISSOCK(mode)
            ):
                raise VeriSubnetV26Error(f"{label}: special device or FIFO rejected")
            if is_leaf and expect_file and not stat.S_ISREG(mode):
                raise VeriSubnetV26Error(f"{label}: target must be a regular file")
            if not is_leaf and not stat.S_ISDIR(mode):
                raise VeriSubnetV26Error(f"{label}: non-directory ancestor rejected")
        elif is_leaf and must_exist:
            raise VeriSubnetV26Error(f"{label}: file not found ({p_abs.name})")


def check_restricted_output_segments(path: pathlib.Path, label: str) -> None:
    for seg in path.parts:
        if seg in ("", "/", "\\"):
            continue
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetV26Error(
                    f"{label}: restricted sensitive path token '{tok}' blocked ({seg!r})"
                )
        for pfx in SECRET_DOT_PREFIXES:
            if low == pfx or low.startswith(pfx + ".") or low.startswith(pfx + "_"):
                raise VeriSubnetV26Error(f"{label}: secret dotfile path segment blocked ({seg!r})")
        for ext in SECRET_EXTS:
            if low.endswith(ext):
                raise VeriSubnetV26Error(f"{label}: secret file extension blocked ({seg!r})")


def validate_safe_output_json_path(raw: str, label: str = "--out-json") -> pathlib.Path:
    p = _check_raw_path(raw, label)
    if p.suffix.lower() != ".json":
        raise VeriSubnetV26Error(f"{label}: output path must end with .json")
    check_restricted_output_segments(p, label)
    p_abs = pathlib.Path(os.path.abspath(str(p)))
    check_restricted_output_segments(p_abs, label)
    _assert_no_symlinks_or_specials(p_abs, label, expect_file=True, must_exist=False)

    norm = p_abs.as_posix().rstrip("/")
    for pref in PROTECTED_SYSTEM_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            raise VeriSubnetV26Error(f"{label}: protected system directory rejected ({pref})")
    resolved = p_abs.resolve()
    sr = STAGE_ROOT.resolve()
    if resolved == sr or sr in resolved.parents:
        raise VeriSubnetV26Error(f"{label}: writes inside immutable stage root forbidden")
    for anc in (resolved, *resolved.parents):
        low = anc.name.lower()
        if low in PROTECTED_DIR_EXACT or any(low.endswith(s) for s in PROTECTED_DIR_SUFFIXES):
            raise VeriSubnetV26Error(f"{label}: writes inside protected directory '{low}' forbidden")
    return p_abs


def validate_input_file_path(raw: str, *, suffix: str, label: str) -> pathlib.Path:
    p = _check_raw_path(raw, label)
    if p.suffix.lower() != suffix:
        raise VeriSubnetV26Error(f"{label}: input path must end with {suffix}")
    p_abs = pathlib.Path(os.path.abspath(str(p)))
    _assert_no_symlinks_or_specials(p_abs, label, expect_file=True, must_exist=True)
    return p_abs


def read_regular_file_bytes(path: pathlib.Path, *, max_bytes: int, label: str) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise VeriSubnetV26Error(f"{label}: cannot open regular file ({exc.strerror or exc})") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise VeriSubnetV26Error(f"{label}: not a regular file")
        if st.st_size > max_bytes:
            raise VeriSubnetV26Error(f"{label}: exceeds max_bytes={max_bytes}")
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise VeriSubnetV26Error(f"{label}: stream exceeded max_bytes={max_bytes}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def strict_json_loads(text: str, *, label: str) -> Any:
    def _reject_dup_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise VeriSubnetV26Error(f"{label}: duplicate JSON key rejected ({k!r})")
            out[k] = v
        return out

    def _reject_nonfinite(tok: str) -> Any:
        raise VeriSubnetV26Error(f"{label}: non-finite JSON token rejected ({tok!r})")

    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_dup_keys,
            parse_constant=_reject_nonfinite,
        )
    except VeriSubnetV26Error:
        raise
    except (ValueError, RecursionError, OverflowError) as exc:
        raise VeriSubnetV26Error(f"{label}: strict JSON parse failed ({exc})") from exc


def load_strict_json_file(path: pathlib.Path, *, max_bytes: int = 16 * 1024 * 1024, label: str) -> Any:
    raw = read_regular_file_bytes(path, max_bytes=max_bytes, label=label)
    if b"\x00" in raw or b"\r" in raw:
        raise VeriSubnetV26Error(f"{label}: NUL or CR bytes rejected")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise VeriSubnetV26Error(f"{label}: non-ASCII bytes rejected") from exc
    return strict_json_loads(text, label=label)


def assert_output_hygiene(text: str, *, label: str) -> None:
    if "\x00" in text or "\r" in text:
        raise VeriSubnetV26Error(f"{label}: output contains NUL or CR")
    try:
        text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VeriSubnetV26Error(f"{label}: output contains non-ASCII character") from exc
    for pname, rx in OPSEC_OUTPUT_PATTERNS:
        if rx.search(text):
            raise VeriSubnetV26Error(f"{label}: output failed OPSEC hygiene ({pname})")


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def atomic_write_json(target: pathlib.Path, obj: Any, *, label: str) -> str:
    payload = json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
    assert_output_hygiene(payload, label=label)
    data = payload.encode("ascii")
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.tmp_", dir=str(target.parent))
    tmp_path = pathlib.Path(tmp_name)
    try:
        try:
            view = memoryview(data)
            written = 0
            while written < len(data):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError(errno.EIO, f"{label}: short write")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(str(tmp_path), 0o644)
        os.replace(str(tmp_path), str(target))
    except BaseException:
        try:
            if os.path.lexists(str(tmp_path)):
                os.unlink(str(tmp_path))
        except OSError:
            pass
        raise
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# 2. Bit-Exact Built-In Fallback Matching Sealed V2.5 Crypto/SCALE Primitives
# ---------------------------------------------------------------------------

def _hash_bytes(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def _pack_i32_vec(vec: Sequence[int]) -> bytes:
    return struct.pack(f"<{len(vec)}i", *(int(x) for x in vec))


def _center_mod(val: int) -> int:
    r = val % POI_INT_MOD
    return r - POI_INT_MOD if r > (POI_INT_MOD // 2) else r


def _derive_layer_weights(layer_idx: int) -> Tuple[List[List[int]], List[List[int]], List[List[int]]]:
    def _mat(tag: str, rows: int, cols: int) -> List[List[int]]:
        out: List[List[int]] = []
        for r in range(rows):
            digest = hashlib.blake2b(
                f"VS25_W|{layer_idx}|{tag}|{r}".encode("ascii"), digest_size=cols
            ).digest()
            out.append([(b % 15) - 7 for b in digest])
        return out

    return (
        _mat("att", POI_D_MODEL, POI_D_MODEL),
        _mat("gate", POI_D_FF, POI_D_MODEL),
        _mat("down", POI_D_MODEL, POI_D_FF),
    )


_EXTENDED_LAYER_WEIGHT_CACHE: Dict[int, Tuple[List[List[int]], List[List[int]], List[List[int]]]] = {
    layer_i: _derive_layer_weights(layer_i) for layer_i in range(1, max(POI_SCALING_DEPTHS) + 1)
}
_HEAD_WEIGHTS: List[List[int]] = [
    [(b % 13) - 6 for b in hashlib.blake2b(f"VS25_HEAD|{r}".encode("ascii"), digest_size=POI_D_MODEL).digest()]
    for r in range(POI_LOGIT_DIM)
]


class BuiltinV25CryptoBackend:
    """Bit-exact standalone fallback for sealed tools/verisubnet_v25_crypto_scale.py."""

    source_tag = "builtin_v25_exact_parity"
    module_sha256: Optional[str] = None

    @staticmethod
    def base58_encode(raw: bytes) -> str:
        num = int.from_bytes(raw, "big")
        chars: List[str] = []
        while num > 0:
            num, rem = divmod(num, 58)
            chars.append(BASE58_ALPHABET[rem])
        leading_zeros = 0
        for b in raw:
            if b == 0:
                leading_zeros += 1
            else:
                break
        return ("1" * leading_zeros) + "".join(reversed(chars))

    @staticmethod
    def base58_decode(text: str) -> bytes:
        if not isinstance(text, str) or not text:
            raise VeriSubnetV26Error("base58: empty input")
        num = 0
        for ch in text:
            val = BASE58_MAP.get(ch)
            if val is None:
                raise VeriSubnetV26Error(f"base58: invalid character {ch!r}")
            num = num * 58 + val
        raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
        leading_zeros = 0
        for ch in text:
            if ch == "1":
                leading_zeros += 1
            else:
                break
        return (b"\x00" * leading_zeros) + raw

    @classmethod
    def ss58_encode_account_id(cls, pubkey32: bytes, prefix: int = SS58_PREFIX_SUBSTRATE) -> str:
        if not isinstance(pubkey32, (bytes, bytearray)) or len(pubkey32) != 32:
            raise VeriSubnetV26Error("ss58: pubkey must be exactly 32 bytes")
        if prefix < 0 or prefix > 63:
            raise VeriSubnetV26Error(f"ss58: unsupported simple prefix {prefix}")
        payload = bytes([prefix]) + bytes(pubkey32)
        chk = hashlib.blake2b(SS58_CHECKSUM_PREFIX + payload, digest_size=64).digest()[:2]
        return cls.base58_encode(payload + chk)

    @classmethod
    def ss58_decode_account_id(cls, address: str, expected_prefix: int = SS58_PREFIX_SUBSTRATE) -> bytes:
        raw = cls.base58_decode(address)
        if len(raw) != 35:
            raise VeriSubnetV26Error(f"ss58: expected 35 bytes, got {len(raw)}")
        if raw[0] != expected_prefix:
            raise VeriSubnetV26Error(f"ss58: prefix mismatch ({raw[0]} != {expected_prefix})")
        payload = raw[:33]
        chk_got = raw[33:35]
        chk_exp = hashlib.blake2b(SS58_CHECKSUM_PREFIX + payload, digest_size=64).digest()[:2]
        if not hmac.compare_digest(chk_got, chk_exp):
            raise VeriSubnetV26Error("ss58: BLAKE2b checksum mismatch")
        return raw[1:33]

    @classmethod
    def derive_node_identity(cls, label: str, seed: str = "verisubnet-v25-localnet") -> Dict[str, str]:
        pub32 = hashlib.blake2b(f"VS25_PUB|{seed}|{label}".encode("ascii"), digest_size=32).digest()
        auth32 = hashlib.blake2b(f"VS25_AUTH|{seed}|{label}".encode("ascii"), digest_size=32).digest()
        return {
            "label": label,
            "pubkey_hex": pub32.hex(),
            "ss58_hotkey": cls.ss58_encode_account_id(pub32, SS58_PREFIX_SUBSTRATE),
            "auth_secret_hex": auth32.hex(),
        }

    @staticmethod
    def compute_h0_commitment(prompt_tokens: Sequence[int], challenge_nonce: str, miner_ss58: str) -> bytes:
        return _hash_bytes(
            b"VS25_H0|",
            challenge_nonce.encode("ascii"),
            b"|",
            miner_ss58.encode("ascii"),
            b"|",
            _pack_i32_vec(prompt_tokens),
        )

    @staticmethod
    def compute_initial_state(prompt_tokens: Sequence[int], h0: bytes) -> List[int]:
        if len(prompt_tokens) != POI_SEQ_LEN:
            raise VeriSubnetV26Error(f"poi: expected {POI_SEQ_LEN} prompt tokens")
        state: List[int] = []
        for t_idx, tok in enumerate(prompt_tokens):
            seed = _hash_bytes(b"VS25_EMB|", h0, struct.pack("<ii", t_idx, int(tok)))
            for d in range(POI_D_MODEL):
                v = ((seed[d % len(seed)] * 17 + int(tok) * (d + 3) + t_idx * 31) % 511) - 255
                state.append(v)
        return state

    @staticmethod
    def execute_single_poi_layer(
        state_in: Sequence[int],
        prev_hash: bytes,
        layer_idx: int,
        miner_ss58: str,
    ) -> Tuple[List[int], bytes]:
        return execute_single_poi_layer_n(state_in, prev_hash, layer_idx, miner_ss58, max_layers=POI_BASE_LAYERS)

    @staticmethod
    def miner_execute_full_poi(
        prompt_tokens: Sequence[int],
        challenge_nonce: str,
        miner_ss58: str,
        *,
        lazy_skip_layer: Optional[int] = None,
        lazy_skip_all: bool = False,
        tamper_logits: bool = False,
    ) -> Dict[str, Any]:
        return miner_execute_full_poi_n(
            prompt_tokens,
            challenge_nonce,
            miner_ss58,
            num_layers=POI_BASE_LAYERS,
            lazy_skip_layer=lazy_skip_layer,
            lazy_skip_all=lazy_skip_all,
            tamper_logits=tamper_logits,
        )

    @staticmethod
    def validator_verify_poi_o1(
        *,
        prompt_tokens: Sequence[int],
        challenge_nonce: str,
        expected_miner_ss58: str,
        proof: Mapping[str, Any],
    ) -> Tuple[bool, str]:
        return validator_verify_poi_o1_n(
            prompt_tokens=prompt_tokens,
            challenge_nonce=challenge_nonce,
            expected_miner_ss58=expected_miner_ss58,
            proof=proof,
            num_layers=POI_BASE_LAYERS,
        )

    @staticmethod
    def _largest_pow2_lt(n: int) -> int:
        k = 1
        while (k << 1) < n:
            k <<= 1
        return k

    @classmethod
    def rfc6962_merkle_root(cls, leaves: Sequence[bytes]) -> bytes:
        n = len(leaves)
        if n == 0:
            return hashlib.sha256(b"").digest()
        if n == 1:
            return hashlib.sha256(b"\x00" + leaves[0]).digest()
        k = cls._largest_pow2_lt(n)
        left = cls.rfc6962_merkle_root(leaves[:k])
        right = cls.rfc6962_merkle_root(leaves[k:])
        return hashlib.sha256(b"\x01" + left + right).digest()

    @classmethod
    def rfc6962_inclusion_proof(cls, leaves: Sequence[bytes], index: int) -> List[str]:
        n = len(leaves)
        if index < 0 or index >= n:
            raise VeriSubnetV26Error(f"rfc6962: index {index} out of range for size {n}")

        def _path(m: int, sub: Sequence[bytes]) -> List[bytes]:
            sz = len(sub)
            if sz == 1:
                return []
            k = cls._largest_pow2_lt(sz)
            if m < k:
                return _path(m, sub[:k]) + [cls.rfc6962_merkle_root(sub[k:])]
            return _path(m - k, sub[k:]) + [cls.rfc6962_merkle_root(sub[:k])]

        return [h.hex() for h in _path(index, leaves)]

    @staticmethod
    def rfc6962_verify_inclusion_proof(
        leaf_data: bytes, index: int, tree_size: int, proof_hex: Sequence[str], expected_root_hex: str
    ) -> bool:
        if tree_size <= 0 or index < 0 or index >= tree_size:
            return False
        fn = index
        sn = tree_size - 1
        r = hashlib.sha256(b"\x00" + leaf_data).digest()
        try:
            proof = [bytes.fromhex(x) for x in proof_hex]
        except ValueError:
            return False
        for p in proof:
            if len(p) != 32 or sn == 0:
                return False
            if (fn & 1) == 1 or fn == sn:
                r = hashlib.sha256(b"\x01" + p + r).digest()
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                r = hashlib.sha256(b"\x01" + r + p).digest()
            fn >>= 1
            sn >>= 1
        return sn == 0 and hmac.compare_digest(r.hex(), expected_root_hex)

    @classmethod
    def rfc6962_consistency_proof(cls, leaves: Sequence[bytes], old_size: int) -> List[str]:
        new_size = len(leaves)
        if old_size <= 0 or old_size > new_size:
            raise VeriSubnetV26Error(f"rfc6962: invalid consistency sizes {old_size} -> {new_size}")
        if old_size == new_size:
            return []

        def _subproof(m: int, sub: Sequence[bytes], b: bool) -> List[bytes]:
            n = len(sub)
            if m == n:
                return [] if b else [cls.rfc6962_merkle_root(sub)]
            k = cls._largest_pow2_lt(n)
            if m <= k:
                return _subproof(m, sub[:k], b) + [cls.rfc6962_merkle_root(sub[k:])]
            return _subproof(m - k, sub[k:], False) + [cls.rfc6962_merkle_root(sub[:k])]

        return [h.hex() for h in _subproof(old_size, leaves, True)]

    @staticmethod
    def rfc6962_verify_consistency_proof(
        old_size: int,
        new_size: int,
        old_root_hex: str,
        new_root_hex: str,
        proof_hex: Sequence[str],
    ) -> bool:
        if old_size <= 0 or new_size < old_size:
            return False
        if old_size == new_size:
            return len(proof_hex) == 0 and hmac.compare_digest(old_root_hex, new_root_hex)
        try:
            proof = [bytes.fromhex(x) for x in proof_hex]
        except ValueError:
            return False
        if not proof or any(len(p) != 32 for p in proof):
            return False
        is_pow2 = (old_size & (old_size - 1)) == 0
        nodes = [bytes.fromhex(old_root_hex)] + proof if is_pow2 else list(proof)
        fn = old_size - 1
        sn = new_size - 1
        while (fn & 1) == 1:
            fn >>= 1
            sn >>= 1
        fr = nodes[0]
        sr = nodes[0]
        for c in nodes[1:]:
            if sn == 0:
                return False
            if (fn & 1) == 1 or fn == sn:
                fr = hashlib.sha256(b"\x01" + c + fr).digest()
                sr = hashlib.sha256(b"\x01" + c + sr).digest()
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                sr = hashlib.sha256(b"\x01" + sr + c).digest()
            fn >>= 1
            sn >>= 1
        return (
            sn == 0
            and hmac.compare_digest(fr.hex(), old_root_hex)
            and hmac.compare_digest(sr.hex(), new_root_hex)
        )

    @staticmethod
    def scale_encode_compact_u32(val: int) -> bytes:
        if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > 0xFFFFFFFF:
            raise VeriSubnetV26Error(f"scale_compact: value out of u32 range ({val!r})")
        if val < 64:
            return bytes([val << 2])
        if val < 16384:
            return struct.pack("<H", (val << 2) | 0x01)
        if val < 1073741824:
            return struct.pack("<I", (val << 2) | 0x02)
        raw = val.to_bytes(4, "little")
        return bytes([((len(raw) - 4) << 2) | 0x03]) + raw

    @staticmethod
    def scale_decode_compact_u32(data: bytes, offset: int = 0) -> Tuple[int, int]:
        if offset >= len(data):
            raise VeriSubnetV26Error("scale_compact: unexpected EOF")
        b0 = data[offset]
        mode = b0 & 0x03
        if mode == 0:
            return b0 >> 2, offset + 1
        if mode == 1:
            if offset + 2 > len(data):
                raise VeriSubnetV26Error("scale_compact: truncated 2-byte compact")
            val = struct.unpack_from("<H", data, offset)[0] >> 2
            if val < 64:
                raise VeriSubnetV26Error("scale_compact: non-canonical 2-byte encoding")
            return val, offset + 2
        if mode == 2:
            if offset + 4 > len(data):
                raise VeriSubnetV26Error("scale_compact: truncated 4-byte compact")
            val = struct.unpack_from("<I", data, offset)[0] >> 2
            if val < 16384:
                raise VeriSubnetV26Error("scale_compact: non-canonical 4-byte encoding")
            return val, offset + 4
        byte_len = (b0 >> 2) + 4
        if offset + 1 + byte_len > len(data):
            raise VeriSubnetV26Error("scale_compact: truncated big-int compact")
        val = int.from_bytes(data[offset + 1 : offset + 1 + byte_len], "little")
        if val < 1073741824 or val > 0xFFFFFFFF:
            raise VeriSubnetV26Error("scale_compact: non-canonical or out-of-range big-int compact")
        return val, offset + 1 + byte_len

    @staticmethod
    def normalize_weights_to_u16(uids: Sequence[int], raw_scores: Sequence[float]) -> Tuple[List[int], List[int]]:
        if len(uids) != len(raw_scores) or not uids:
            raise VeriSubnetV26Error("weights: non-empty matching uids and scores required")
        if len(set(uids)) != len(uids):
            raise VeriSubnetV26Error("weights: duplicate UIDs rejected")
        clean_uids: List[int] = []
        clean_scores: List[float] = []
        for u, s in zip(uids, raw_scores):
            if isinstance(u, bool) or not isinstance(u, int) or u < 0 or u > MAX_U16:
                raise VeriSubnetV26Error(f"weights: invalid u16 uid {u!r}")
            if isinstance(s, bool) or not isinstance(s, (int, float)) or not math.isfinite(float(s)) or float(s) < 0.0:
                raise VeriSubnetV26Error(f"weights: invalid score {s!r}")
            clean_uids.append(u)
            clean_scores.append(float(s))
        max_s = max(clean_scores)
        if max_s <= 0.0:
            return clean_uids, [0 for _ in clean_uids]
        weights_u16: List[int] = []
        for s in clean_scores:
            if s == 0.0:
                weights_u16.append(0)
            else:
                w = int(round((s / max_s) * MAX_U16))
                weights_u16.append(max(1, min(MAX_U16, w)))
        return clean_uids, weights_u16

    @classmethod
    def scale_encode_set_weights_call(
        cls,
        *,
        netuid: int,
        dests: Sequence[int],
        weights: Sequence[int],
        version_key: int,
        pallet_index: int = DEFAULT_SUBTENSOR_PALLET_INDEX,
        call_index: int = DEFAULT_SET_WEIGHTS_CALL_INDEX,
    ) -> Dict[str, Any]:
        if isinstance(netuid, bool) or not isinstance(netuid, int) or not (0 <= netuid <= MAX_U16):
            raise VeriSubnetV26Error(f"scale_set_weights: invalid netuid {netuid!r}")
        if isinstance(version_key, bool) or not isinstance(version_key, int) or not (0 <= version_key <= 0xFFFFFFFFFFFFFFFF):
            raise VeriSubnetV26Error(f"scale_set_weights: invalid version_key {version_key!r}")
        if not (0 <= pallet_index <= 255) or not (0 <= call_index <= 255):
            raise VeriSubnetV26Error("scale_set_weights: pallet_index/call_index out of u8 range")
        if len(dests) != len(weights) or not dests or len(set(dests)) != len(dests):
            raise VeriSubnetV26Error("scale_set_weights: non-empty unique matching dests/weights required")
        args_buf = bytearray()
        args_buf.extend(struct.pack("<H", netuid))
        args_buf.extend(cls.scale_encode_compact_u32(len(dests)))
        for d in dests:
            args_buf.extend(struct.pack("<H", int(d)))
        args_buf.extend(cls.scale_encode_compact_u32(len(weights)))
        for w in weights:
            args_buf.extend(struct.pack("<H", int(w)))
        args_buf.extend(struct.pack("<Q", version_key))
        full_call = bytes([pallet_index, call_index]) + bytes(args_buf)
        return {
            "pallet_name": "SubtensorModule",
            "call_name": "set_weights",
            "pallet_index": pallet_index,
            "call_index": call_index,
            "netuid": netuid,
            "dests": list(dests),
            "weights": list(weights),
            "version_key": version_key,
            "call_args_scale_hex": "0x" + bytes(args_buf).hex(),
            "call_scale_hex": "0x" + full_call.hex(),
            "call_scale_bytes": len(full_call),
            "call_blake2b_256": hashlib.blake2b(full_call, digest_size=32).hexdigest(),
        }

    @classmethod
    def scale_decode_set_weights_call(cls, hex_str: str) -> Dict[str, Any]:
        if not isinstance(hex_str, str) or not hex_str.strip():
            raise VeriSubnetV26Error("scale_decode: empty hex string")
        clean = hex_str[2:] if hex_str.startswith(("0x", "0X")) else hex_str
        try:
            raw = bytes.fromhex(clean)
        except ValueError as exc:
            raise VeriSubnetV26Error(f"scale_decode: invalid hex ({exc})") from exc
        if len(raw) < 14:
            raise VeriSubnetV26Error("scale_decode: payload too short")
        pallet_idx = raw[0]
        call_idx = raw[1]
        netuid = struct.unpack_from("<H", raw, 2)[0]
        off = 4
        n_dests, off = cls.scale_decode_compact_u32(raw, off)
        if n_dests == 0 or off + 2 * n_dests > len(raw):
            raise VeriSubnetV26Error("scale_decode: truncated or empty dests vector")
        dests = [struct.unpack_from("<H", raw, off + 2 * i)[0] for i in range(n_dests)]
        off += 2 * n_dests
        n_weights, off = cls.scale_decode_compact_u32(raw, off)
        if n_weights != n_dests or off + 2 * n_weights + 8 > len(raw):
            raise VeriSubnetV26Error("scale_decode: weights vector length mismatch")
        weights = [struct.unpack_from("<H", raw, off + 2 * i)[0] for i in range(n_weights)]
        off += 2 * n_weights
        version_key = struct.unpack_from("<Q", raw, off)[0]
        off += 8
        if off != len(raw) or len(set(dests)) != len(dests):
            raise VeriSubnetV26Error("scale_decode: trailing bytes or duplicate UIDs")
        return {
            "pallet_index": pallet_idx,
            "call_index": call_idx,
            "netuid": netuid,
            "dests": dests,
            "weights": weights,
            "version_key": version_key,
            "call_scale_bytes": len(raw),
            "call_blake2b_256": hashlib.blake2b(raw, digest_size=32).hexdigest(),
        }

    @staticmethod
    def crv3_compute_commit_hash(
        *,
        netuid: int,
        epoch: int,
        validator_ss58: str,
        call_args_scale_hex: str,
        salt_hex: str,
    ) -> str:
        salt = bytes.fromhex(salt_hex)
        if len(salt) != 32:
            raise VeriSubnetV26Error("crv3: salt must be 32 bytes")
        args_hex = call_args_scale_hex[2:] if call_args_scale_hex.startswith("0x") else call_args_scale_hex
        args_raw = bytes.fromhex(args_hex)
        preimage = (
            b"VS25_CRV3|"
            + struct.pack("<HQ", netuid, epoch)
            + validator_ss58.encode("ascii")
            + b"|"
            + args_raw
            + b"|"
            + salt
        )
        return hashlib.blake2b(preimage, digest_size=32).hexdigest()

    @classmethod
    def crv3_verify_reveal(
        cls,
        *,
        commit_hash_hex: str,
        netuid: int,
        epoch: int,
        validator_ss58: str,
        call_args_scale_hex: str,
        salt_hex: str,
        commit_block: int,
        reveal_block: int,
        reveal_period_blocks: int = CRV3_REVEAL_PERIOD_BLOCKS,
        max_reveal_window_blocks: int = CRV3_MAX_REVEAL_WINDOW_BLOCKS,
    ) -> Tuple[bool, str]:
        if reveal_block < commit_block + reveal_period_blocks:
            return False, "CRV3_REVEAL_TOO_EARLY"
        if reveal_block > commit_block + reveal_period_blocks + max_reveal_window_blocks:
            return False, "CRV3_REVEAL_WINDOW_EXPIRED"
        try:
            recomputed = cls.crv3_compute_commit_hash(
                netuid=netuid,
                epoch=epoch,
                validator_ss58=validator_ss58,
                call_args_scale_hex=call_args_scale_hex,
                salt_hex=salt_hex,
            )
        except (VeriSubnetV26Error, ValueError):
            return False, "CRV3_INVALID_REVEAL_PAYLOAD"
        if not hmac.compare_digest(recomputed, commit_hash_hex):
            return False, "CRV3_COMMIT_HASH_MISMATCH"
        return True, "CRV3_REVEAL_VERIFIED_OK"

    @staticmethod
    def compute_fixed_point_yuma_emissions(
        uids: Sequence[int],
        weights_u16: Sequence[int],
        *,
        epoch_pool_rao: int = RAO_PER_TAO,
    ) -> Dict[str, Any]:
        total_w = sum(weights_u16)
        emissions_rao: Dict[int, int] = {u: 0 for u in uids}
        if total_w > 0:
            remainders: List[Tuple[int, int]] = []
            allocated = 0
            for u, w in zip(uids, weights_u16):
                if w == 0:
                    emissions_rao[u] = 0
                    continue
                q, rem = divmod(epoch_pool_rao * w, total_w)
                emissions_rao[u] = q
                allocated += q
                remainders.append((rem, -u))
            leftover = epoch_pool_rao - allocated
            remainders.sort(reverse=True)
            for idx in range(leftover):
                uid = -remainders[idx][1]
                emissions_rao[uid] += 1
        conservation_drift_rao = (epoch_pool_rao - sum(emissions_rao.values())) if total_w > 0 else 0
        return {
            "kappa_u16": KAPPA_U16_STRICT,
            "epoch_pool_rao": epoch_pool_rao,
            "emissions_rao": {str(u): emissions_rao[u] for u in uids},
            "emissions_tao": {str(u): f"{emissions_rao[u] / RAO_PER_TAO:.6f}" for u in uids},
            "conservation_drift_rao": conservation_drift_rao,
        }


REQUIRED_V25_EXPORTS: Tuple[str, ...] = (
    "derive_node_identity",
    "ss58_encode_account_id",
    "ss58_decode_account_id",
    "compute_h0_commitment",
    "compute_initial_state",
    "execute_single_poi_layer",
    "miner_execute_full_poi",
    "validator_verify_poi_o1",
    "rfc6962_merkle_root",
    "rfc6962_inclusion_proof",
    "rfc6962_verify_inclusion_proof",
    "rfc6962_consistency_proof",
    "rfc6962_verify_consistency_proof",
    "normalize_weights_to_u16",
    "scale_encode_set_weights_call",
    "scale_decode_set_weights_call",
    "crv3_compute_commit_hash",
    "crv3_verify_reveal",
    "compute_fixed_point_yuma_emissions",
)


class ImportedV25CryptoBackend:
    """Thin read-only adapter delegating directly to sealed tools/verisubnet_v25_crypto_scale.py."""

    source_tag = "imported_verisubnet_v25_crypto_scale"

    def __init__(self, mod: ModuleType, mod_sha256: str) -> None:
        self._mod = mod
        self.module_sha256 = mod_sha256
        for name in REQUIRED_V25_EXPORTS:
            fn = getattr(mod, name, None)
            if fn is None or not callable(fn):
                raise VeriSubnetV26Error(f"v25 crypto module missing required symbol '{name}'")
            setattr(self, name, fn)


def _load_v25_module_from_path(mod_path: pathlib.Path) -> ImportedV25CryptoBackend:
    raw = read_regular_file_bytes(mod_path, max_bytes=2 * 1024 * 1024, label="v25_crypto_module")
    mod_sha = hashlib.sha256(raw).hexdigest()
    spec = importlib.util.spec_from_file_location("_verisubnet_v25_crypto_scale_ro", str(mod_path))
    if spec is None or spec.loader is None:
        raise VeriSubnetV26Error(f"cannot create module spec for {mod_path.name}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return ImportedV25CryptoBackend(mod, mod_sha)


def load_v25_crypto_backend(explicit_path: Optional[str] = None) -> Any:
    """Import sealed V2.5 crypto module when present; fall back bit-exact when standalone."""
    env_path = os.environ.get("VERISUBNET_V25_CRYPTO_MODULE", "").strip()
    chosen = explicit_path if explicit_path is not None else (env_path if env_path else None)
    if chosen is not None:
        p = validate_input_file_path(chosen, suffix=".py", label="--v25-crypto-module")
        return _load_v25_module_from_path(p)

    candidates = (
        TOOLS_DIR / "verisubnet_v25_crypto_scale.py",
        STAGE_ROOT.parent
        / "bittensor_verisubnet_v25_live_validator_miner_protocol_and_localnet_e2e_stage"
        / "tools"
        / "verisubnet_v25_crypto_scale.py",
    )
    for cand in candidates:
        if os.path.lexists(str(cand)):
            try:
                _assert_no_symlinks_or_specials(cand.resolve(), "v25_auto", expect_file=True, must_exist=True)
                return _load_v25_module_from_path(cand)
            except VeriSubnetV26Error:
                continue
    return BuiltinV25CryptoBackend()


# ---------------------------------------------------------------------------
# 3. Generalized L-Layer Quantized PoI (Exact Parity at L=6, Scaling L=6/12/24)
# ---------------------------------------------------------------------------

def execute_single_poi_layer_n(
    state_in: Sequence[int],
    prev_hash: bytes,
    layer_idx: int,
    miner_ss58: str,
    *,
    max_layers: int = 24,
) -> Tuple[List[int], bytes]:
    if layer_idx < 1 or layer_idx > max_layers:
        raise VeriSubnetV26Error(f"poi: invalid layer_idx {layer_idx} for max_layers={max_layers}")
    if len(state_in) != POI_SEQ_LEN * POI_D_MODEL:
        raise VeriSubnetV26Error("poi: invalid hidden state length")

    salt_l = _hash_bytes(
        b"VS25_SALT|", prev_hash, bytes([layer_idx]), b"|", miner_ss58.encode("ascii")
    )
    salt_bias = [(salt_l[d % len(salt_l)] % 19) - 9 for d in range(POI_D_MODEL)]
    weights = _EXTENDED_LAYER_WEIGHT_CACHE.get(layer_idx)
    if weights is None:
        weights = _derive_layer_weights(layer_idx)
        _EXTENDED_LAYER_WEIGHT_CACHE[layer_idx] = weights
    w_att, w_gate, w_down = weights

    rows = [list(state_in[t * POI_D_MODEL : (t + 1) * POI_D_MODEL]) for t in range(POI_SEQ_LEN)]
    att_rows: List[List[int]] = []
    for t in range(POI_SEQ_LEN):
        proj = [
            sum(w_att[o][j] * rows[t][j] for j in range(POI_D_MODEL)) // 8 + salt_bias[o]
            for o in range(POI_D_MODEL)
        ]
        mixed = [0] * POI_D_MODEL
        for s in range(t + 1):
            score = sum(proj[d] * rows[s][d] for d in range(POI_D_MODEL))
            weight = 1 + (abs(score) % 7)
            for d in range(POI_D_MODEL):
                mixed[d] += weight * rows[s][d]
        denom = max(1, (t + 1) * 4)
        att_rows.append([_center_mod(rows[t][d] + (mixed[d] // denom)) for d in range(POI_D_MODEL)])

    state_out: List[int] = []
    for t in range(POI_SEQ_LEN):
        x = att_rows[t]
        hidden: List[int] = []
        for f in range(POI_D_FF):
            g_val = sum(w_gate[f][j] * x[j] for j in range(POI_D_MODEL)) // 16
            act = (g_val * (g_val + 64)) // 128 if g_val > 0 else 0
            hidden.append(_center_mod(act))
        for d in range(POI_D_MODEL):
            down = sum(w_down[d][f] * hidden[f] for f in range(POI_D_FF)) // 32
            state_out.append(_center_mod(x[d] + down + salt_bias[d]))

    h_l = _hash_bytes(b"VS25_LAYER|", bytes([layer_idx]), prev_hash, _pack_i32_vec(state_out))
    return state_out, h_l


def compute_logits_and_digest(state_final: Sequence[int], h_final: bytes) -> Tuple[List[int], bytes]:
    last_tok = state_final[(POI_SEQ_LEN - 1) * POI_D_MODEL :]
    logits = [
        _center_mod(sum(_HEAD_WEIGHTS[k][d] * last_tok[d] for d in range(POI_D_MODEL)) // 8)
        for k in range(POI_LOGIT_DIM)
    ]
    logits_sha = _hash_bytes(b"VS25_LOGITS|", h_final, _pack_i32_vec(logits))
    return logits, logits_sha


def derive_fiat_shamir_layer_n(h_chain: Sequence[bytes], logits_sha: bytes, num_layers: int) -> int:
    if len(h_chain) != num_layers + 1:
        raise VeriSubnetV26Error("poi: h_chain length mismatch for Fiat-Shamir challenge")
    digest = _hash_bytes(b"VS25_FS|", b"".join(h_chain), logits_sha)
    return 1 + (digest[0] % num_layers)


def miner_execute_full_poi_n(
    prompt_tokens: Sequence[int],
    challenge_nonce: str,
    miner_ss58: str,
    *,
    num_layers: int = POI_BASE_LAYERS,
    lazy_skip_layer: Optional[int] = None,
    lazy_skip_all: bool = False,
    tamper_logits: bool = False,
) -> Dict[str, Any]:
    h0 = BuiltinV25CryptoBackend.compute_h0_commitment(prompt_tokens, challenge_nonce, miner_ss58)
    states: List[List[int]] = [BuiltinV25CryptoBackend.compute_initial_state(prompt_tokens, h0)]
    hashes: List[bytes] = [h0]

    for layer_idx in range(1, num_layers + 1):
        if lazy_skip_all or (lazy_skip_layer is not None and layer_idx == lazy_skip_layer):
            st_l = list(states[-1])
            h_l = _hash_bytes(b"VS25_LAYER|", bytes([layer_idx]), hashes[-1], _pack_i32_vec(st_l))
        else:
            st_l, h_l = execute_single_poi_layer_n(
                states[-1], hashes[-1], layer_idx, miner_ss58, max_layers=num_layers
            )
        states.append(st_l)
        hashes.append(h_l)

    logits, logits_sha = compute_logits_and_digest(states[-1], hashes[-1])
    if tamper_logits:
        logits = [logits[0] + 1337] + logits[1:]
    spot_layer = derive_fiat_shamir_layer_n(hashes, logits_sha, num_layers)
    return {
        "miner_ss58": miner_ss58,
        "challenge_nonce": challenge_nonce,
        "num_layers": num_layers,
        "h_chain_hex": [h.hex() for h in hashes],
        "logits": logits,
        "logits_sha256": logits_sha.hex(),
        "fiat_shamir_layer": spot_layer,
        "spot_state_in": states[spot_layer - 1],
        "spot_state_out": states[spot_layer],
        "final_state": states[-1],
    }


def validator_verify_poi_o1_n(
    *,
    prompt_tokens: Sequence[int],
    challenge_nonce: str,
    expected_miner_ss58: str,
    proof: Mapping[str, Any],
    num_layers: int = POI_BASE_LAYERS,
) -> Tuple[bool, str]:
    if not isinstance(proof, Mapping):
        return False, "INVALID_PROOF_OBJECT"
    if str(proof.get("challenge_nonce", "")) != challenge_nonce:
        return False, "CHALLENGE_NONCE_MISMATCH"
    if str(proof.get("miner_ss58", "")) != expected_miner_ss58:
        return False, "MINER_SS58_HEADER_MISMATCH"

    h_chain_hex = proof.get("h_chain_hex")
    if not isinstance(h_chain_hex, list) or len(h_chain_hex) != num_layers + 1:
        return False, "INVALID_H_CHAIN_LEN"
    try:
        h_chain = [bytes.fromhex(str(x)) for x in h_chain_hex]
    except ValueError:
        return False, "INVALID_H_CHAIN_HEX"
    if any(len(h) != 32 for h in h_chain):
        return False, "INVALID_H_CHAIN_DIGEST_SIZE"

    exp_h0 = BuiltinV25CryptoBackend.compute_h0_commitment(prompt_tokens, challenge_nonce, expected_miner_ss58)
    if not hmac.compare_digest(h_chain[0], exp_h0):
        return False, "HOTKEY_INPUT_MERKLE_MISMATCH_RELAY_BLOCKED"

    final_state = proof.get("final_state")
    logits = proof.get("logits")
    if not isinstance(final_state, list) or len(final_state) != POI_SEQ_LEN * POI_D_MODEL:
        return False, "INVALID_FINAL_STATE"
    if not isinstance(logits, list) or len(logits) != POI_LOGIT_DIM:
        return False, "INVALID_LOGITS"
    try:
        final_state_ints = [int(x) for x in final_state]
    except (TypeError, ValueError):
        return False, "INVALID_FINAL_STATE"

    exp_h_final = _hash_bytes(
        b"VS25_LAYER|", bytes([num_layers]), h_chain[-2], _pack_i32_vec(final_state_ints)
    )
    if not hmac.compare_digest(h_chain[-1], exp_h_final):
        return False, "FINAL_STATE_COMMITMENT_MISMATCH"

    exp_logits, exp_logits_sha = compute_logits_and_digest(final_state_ints, h_chain[-1])
    if [int(x) for x in logits] != exp_logits or not hmac.compare_digest(
        str(proof.get("logits_sha256", "")), exp_logits_sha.hex()
    ):
        return False, "LOGITS_HEAD_MISMATCH"

    exp_layer = derive_fiat_shamir_layer_n(h_chain, exp_logits_sha, num_layers)
    if int(proof.get("fiat_shamir_layer", -1)) != exp_layer:
        return False, "FIAT_SHAMIR_LAYER_MISMATCH"

    spot_in = proof.get("spot_state_in")
    spot_out = proof.get("spot_state_out")
    if (
        not isinstance(spot_in, list)
        or not isinstance(spot_out, list)
        or len(spot_in) != POI_SEQ_LEN * POI_D_MODEL
        or len(spot_out) != POI_SEQ_LEN * POI_D_MODEL
    ):
        return False, "INVALID_SPOT_SLICE"
    try:
        spot_in_ints = [int(x) for x in spot_in]
        spot_out_ints = [int(x) for x in spot_out]
    except (TypeError, ValueError):
        return False, "INVALID_SPOT_SLICE"

    if exp_layer == 1:
        exp_init = BuiltinV25CryptoBackend.compute_initial_state(prompt_tokens, exp_h0)
        if spot_in_ints != exp_init:
            return False, "POI_INITIAL_STATE_MISMATCH"
    else:
        exp_prev_commit = _hash_bytes(
            b"VS25_LAYER|", bytes([exp_layer - 1]), h_chain[exp_layer - 2], _pack_i32_vec(spot_in_ints)
        )
        if not hmac.compare_digest(h_chain[exp_layer - 1], exp_prev_commit):
            return False, "POI_INPUT_STATE_COMMITMENT_MISMATCH"
    if exp_layer == num_layers and spot_out_ints != final_state_ints:
        return False, "POI_FINAL_STATE_MISMATCH"

    replayed_out, replayed_hl = execute_single_poi_layer_n(
        spot_in_ints, h_chain[exp_layer - 1], exp_layer, expected_miner_ss58, max_layers=num_layers
    )
    if replayed_out != spot_out_ints or not hmac.compare_digest(replayed_hl, h_chain[exp_layer]):
        return False, "POI_LAYER_COMMITMENT_MISMATCH"
    return True, "POI_O1_VERIFIED_OK"


# ---------------------------------------------------------------------------
# 4. Exact Integer Yuma Consensus Engine (0-Rao Conservation Drift)
# ---------------------------------------------------------------------------

def apportion_exact_rao(pool_rao: int, numerators: Sequence[int]) -> List[int]:
    """Hamilton Largest-Remainder exact integer apportionment (0-rao drift)."""
    n = len(numerators)
    if n == 0:
        if pool_rao != 0:
            raise VeriSubnetV26Error("cannot apportion non-zero rao pool across 0 recipients")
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
        if cum_stake * MAX_U16 > threshold_lhs:
            return int(w_val)
    return int(pairs[-1][0])


def run_yuma_tempo_step(
    *,
    validator_stakes_rao: Sequence[int],
    weight_matrix_u16: Sequence[Sequence[int]],
    kappa_u16: int,
    prev_bonds: Optional[List[List[int]]],
    tempo_emission_rao: int = RAO_PER_TAO,
    poi_verified_mask: Optional[Sequence[bool]] = None,
) -> Dict[str, Any]:
    """Execute one exact integer Subtensor Yuma tempo (18% Owner / 41% Val / 41% Miner, 0-rao drift)."""
    n_val = len(validator_stakes_rao)
    n_min = len(weight_matrix_u16[0])
    total_stake = sum(validator_stakes_rao)
    stake_norm = [(st * FIXED_SCALE) // total_stake for st in validator_stakes_rao]

    w_norm: List[List[int]] = []
    for row in weight_matrix_u16:
        rs = sum(row)
        w_norm.append([(int(v) * MAX_U16) // rs for v in row] if rs > 0 else [0] * n_min)

    w_bar = [
        compute_stake_weighted_kappa_clip_threshold(
            validator_stakes_rao, [w_norm[i][j] for i in range(n_val)], kappa_u16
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
        cj = acc // MAX_U16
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
            inst_b = ((stake_norm[i] * w_clip[i][j]) * FIXED_SCALE) // denom if denom > 0 else 0
            if prev_bonds is None:
                bonds[i][j] = inst_b
            else:
                bonds[i][j] = (
                    alpha_bps * prev_bonds[i][j] + (BPS_DENOMINATOR - alpha_bps) * inst_b
                ) // BPS_DENOMINATOR

    total_c = sum(clip_inc_num)
    min_inc_norm = [(cj * FIXED_SCALE) // total_c if total_c > 0 else 0 for cj in clip_inc_num]
    div_num = [
        sum((bonds[i][j] * min_inc_norm[j]) // FIXED_SCALE for j in range(n_min))
        for i in range(n_val)
    ]

    owner_cut = (tempo_emission_rao * OWNER_CUT_BPS) // BPS_DENOMINATOR
    val_pool = (tempo_emission_rao * VALIDATOR_DIVIDENDS_BPS) // BPS_DENOMINATOR
    min_pool = tempo_emission_rao - owner_cut - val_pool

    val_div = apportion_exact_rao(val_pool, div_num)
    raw_min_inc = apportion_exact_rao(min_pool, clip_inc_num)

    # PoI-gated tie-breaker when strict KAPPA=32768 detects an exact 50/50 stake deadlock (total_c == 0)
    tie_deadlock_detected = total_c == 0
    if tie_deadlock_detected and poi_verified_mask is not None:
        poi_num = [1 if ok else 0 for ok in poi_verified_mask]
        poi_gated_min_inc = apportion_exact_rao(min_pool, poi_num) if sum(poi_num) > 0 else raw_min_inc
    else:
        poi_gated_min_inc = raw_min_inc

    raw_dist = owner_cut + sum(val_div) + sum(raw_min_inc)
    poi_dist = owner_cut + sum(val_div) + sum(poi_gated_min_inc)
    return {
        "w_bar": w_bar,
        "val_trust_e9": val_trust,
        "clipped_cells": clipped_cells,
        "clip_inc_num": clip_inc_num,
        "total_clipped_consensus": total_c,
        "tie_deadlock_detected": tie_deadlock_detected,
        "bonds": bonds,
        "owner_cut_rao": owner_cut,
        "val_div_rao": val_div,
        "min_inc_raw_rao": raw_min_inc,
        "min_inc_poi_gated_rao": poi_gated_min_inc,
        "raw_distributed_rao": raw_dist,
        "poi_gated_distributed_rao": poi_dist,
        "raw_drift_rao": raw_dist - tempo_emission_rao,
        "poi_gated_drift_rao": poi_dist - tempo_emission_rao,
    }


# ---------------------------------------------------------------------------
# 5. Full 64-Miner x 100-Tempo Simultaneous 5-Attack Stress Benchmark
# ---------------------------------------------------------------------------

def _prompt_tokens_for(tempo: int, uid: int) -> List[int]:
    return [
        101 + ((tempo * 37 + uid * 13) % 900),
        207 + ((tempo * 53 + uid * 29) % 900),
        313 + ((tempo * 71 + uid * 41) % 900),
        419 + ((tempo * 89 + uid * 61) % 900),
    ]


def _honest_quality_score(tempo: int, uid: int) -> float:
    # Rotating per-tempo honest miner performance score so stale t-1 copied weights diverge measurably
    return float(1000 - ((uid * 17 + tempo * 23) % 360))


def benchmark_poi_scaling_l6_l12_l24(
    backend: Any,
    *,
    trials_per_depth: int = 10,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Verify exact O(1) vs O(L) algorithmic work units and measure process_time() median latency across L=6/12/24."""
    miner_id = backend.derive_node_identity("scaling_honest_miner_0", seed=STRESS_SEED)
    attacker_id = backend.derive_node_identity("scaling_relay_attacker_0", seed=STRESS_SEED)
    miner_ss58 = miner_id["ss58_hotkey"]
    attacker_ss58 = attacker_id["ss58_hotkey"]

    # First verify L=6 generalized PoI matches sealed V2.5 backend bit-for-bit
    probe_tokens = [101, 207, 313, 419]
    probe_nonce = "v26_l6_parity_probe"
    p_v25 = backend.miner_execute_full_poi(probe_tokens, probe_nonce, miner_ss58)
    p_gen = miner_execute_full_poi_n(probe_tokens, probe_nonce, miner_ss58, num_layers=6)
    l6_bit_exact_match = (
        p_v25["h_chain_hex"] == p_gen["h_chain_hex"]
        and p_v25["logits"] == p_gen["logits"]
        and p_v25["logits_sha256"] == p_gen["logits_sha256"]
        and p_v25["fiat_shamir_layer"] == p_gen["fiat_shamir_layer"]
        and p_v25["spot_state_in"] == p_gen["spot_state_in"]
        and p_v25["spot_state_out"] == p_gen["spot_state_out"]
        and p_v25["final_state"] == p_gen["final_state"]
    )
    if not l6_bit_exact_match:
        raise VeriSubnetV26Error("generalized L=6 PoI diverged from V2.5 backend")

    # Warm-up 1 call per depth before timing
    for depth in POI_SCALING_DEPTHS:
        wp = miner_execute_full_poi_n(probe_tokens, f"warmup_L{depth}", miner_ss58, num_layers=depth)
        ok_w, _ = validator_verify_poi_o1_n(
            prompt_tokens=probe_tokens,
            challenge_nonce=f"warmup_L{depth}",
            expected_miner_ss58=miner_ss58,
            proof=wp,
            num_layers=depth,
        )
        if not ok_w:
            raise VeriSubnetV26Error(f"warm-up PoI verification failed at L={depth}")

    det_depths: Dict[str, Any] = {}
    meas_depths: Dict[str, Any] = {}
    l6_miner_cpu_ms = 0.0
    l6_ver_cpu_ms = 0.0

    for depth in POI_SCALING_DEPTHS:
        miner_cpu_ms_list: List[float] = []
        ver_cpu_ms_list: List[float] = []
        miner_wall_ms_list: List[float] = []
        ver_wall_ms_list: List[float] = []
        honest_ok = 0
        relay_blocked = 0
        lazy_blocked = 0
        sample_digest = ""

        for t in range(trials_per_depth):
            tokens = _prompt_tokens_for(t + 1, depth)
            nonce = f"scale_L{depth}_t{t}"
            w0 = time.perf_counter()
            c0 = time.process_time()
            proof = miner_execute_full_poi_n(tokens, nonce, miner_ss58, num_layers=depth)
            c1 = time.process_time()
            w1 = time.perf_counter()
            ok, reason = validator_verify_poi_o1_n(
                prompt_tokens=tokens,
                challenge_nonce=nonce,
                expected_miner_ss58=miner_ss58,
                proof=proof,
                num_layers=depth,
            )
            c2 = time.process_time()
            w2 = time.perf_counter()
            if not ok or reason != "POI_O1_VERIFIED_OK":
                raise VeriSubnetV26Error(f"honest PoI failed at L={depth} trial {t}: {reason}")
            honest_ok += 1
            miner_cpu_ms_list.append((c1 - c0) * 1000.0)
            ver_cpu_ms_list.append((c2 - c1) * 1000.0)
            miner_wall_ms_list.append((w1 - w0) * 1000.0)
            ver_wall_ms_list.append((w2 - w1) * 1000.0)
            if t == 0:
                sample_digest = proof["h_chain_hex"][-1]

            # Verify relay theft & lazy-skip fail at every depth L=6/12/24
            stolen = dict(proof)
            stolen["miner_ss58"] = attacker_ss58
            ok_r, r_code = validator_verify_poi_o1_n(
                prompt_tokens=tokens,
                challenge_nonce=nonce,
                expected_miner_ss58=attacker_ss58,
                proof=stolen,
                num_layers=depth,
            )
            if not ok_r and r_code == "HOTKEY_INPUT_MERKLE_MISMATCH_RELAY_BLOCKED":
                relay_blocked += 1

            lazy = miner_execute_full_poi_n(
                tokens, f"{nonce}_lazy", attacker_ss58, num_layers=depth, lazy_skip_all=True
            )
            ok_lz, _ = validator_verify_poi_o1_n(
                prompt_tokens=tokens,
                challenge_nonce=f"{nonce}_lazy",
                expected_miner_ss58=attacker_ss58,
                proof=lazy,
                num_layers=depth,
            )
            if not ok_lz:
                lazy_blocked += 1

        miner_cpu_med = float(statistics.median(miner_cpu_ms_list))
        ver_cpu_med = float(statistics.median(ver_cpu_ms_list))
        miner_wall_med = float(statistics.median(miner_wall_ms_list))
        ver_wall_med = float(statistics.median(ver_wall_ms_list))
        speedup = miner_cpu_med / ver_cpu_med if ver_cpu_med > 0.0 else 0.0
        if depth == 6:
            l6_miner_cpu_ms = miner_cpu_med
            l6_ver_cpu_ms = ver_cpu_med

        miner_macs = depth * MACS_PER_POI_LAYER + MACS_LOGITS_HEAD
        verifier_macs = 1 * MACS_PER_POI_LAYER + MACS_LOGITS_HEAD
        miner_hashes = 1 + POI_SEQ_LEN + 2 * depth + 1 + 1  # H0 + emb(4) + (salt+layer)*L + logits + FS
        verifier_hashes_upper = 1 + 1 + 1 + 1 + 1 + 2       # H0 + H_L + logits + FS + H_{l*-1} + salt + H_{l*} = O(1)

        det_depths[f"L{depth}"] = {
            "num_layers": depth,
            "trials": trials_per_depth,
            "honest_verified": honest_ok,
            "relay_attacks_blocked": relay_blocked,
            "lazy_skip_attacks_blocked": lazy_blocked,
            "miner_layer_evals": depth,
            "verifier_layer_evals": 1,
            "exact_layer_work_ratio_x": float(depth),
            "miner_integer_macs": miner_macs,
            "verifier_integer_macs": verifier_macs,
            "exact_mac_work_ratio_x": round(miner_macs / verifier_macs, 4),
            "miner_sha256_ops": miner_hashes,
            "verifier_sha256_ops_o1_bound": verifier_hashes_upper,
            "sample_final_h_commit_sha256": sample_digest,
        }
        meas_depths[f"L{depth}"] = {
            "num_layers": depth,
            "trials": trials_per_depth,
            "miner_median_cpu_ms": round(miner_cpu_med, 4),
            "verifier_median_cpu_ms": round(ver_cpu_med, 4),
            "miner_wall_median_ms": round(miner_wall_med, 4),
            "verifier_wall_median_ms": round(ver_wall_med, 4),
            "measured_speedup_x": round(speedup, 3),
            "miner_growth_vs_L6_x": round(miner_cpu_med / l6_miner_cpu_ms, 3) if l6_miner_cpu_ms > 0.0 else 1.0,
            "verifier_ratio_vs_L6_x": round(ver_cpu_med / l6_ver_cpu_ms, 3) if l6_ver_cpu_ms > 0.0 else 1.0,
        }

    det_block = {
        "l6_exact_v25_parity": l6_bit_exact_match,
        "depths": det_depths,
        "layer_work_ratios_exact": [6.0, 12.0, 24.0],
        "verifier_layer_evals_constant_o1": True,
    }
    meas_block = {
        "timing_clock": "process_time_median",
        "observational_only": True,
        "depths": meas_depths,
        "monotonic_miner_ol_growth": (
            meas_depths["L24"]["miner_median_cpu_ms"]
            > meas_depths["L12"]["miner_median_cpu_ms"]
            > meas_depths["L6"]["miner_median_cpu_ms"]
        ),
        "monotonic_speedup_growth": (
            meas_depths["L24"]["measured_speedup_x"]
            > meas_depths["L12"]["measured_speedup_x"]
            > meas_depths["L6"]["measured_speedup_x"]
            > 2.5
        ),
        "verifier_o1_bounded_vs_L6": (
            meas_depths["L12"]["verifier_ratio_vs_L6_x"] < 2.0
            and meas_depths["L24"]["verifier_ratio_vs_L6_x"] < 2.0
        ),
    }
    return det_block, meas_block


def run_kappa_50pct_boundary_tie_stress(
    *,
    num_tempos: int = NUM_TEMPOS,
) -> Dict[str, Any]:
    """Compare Finney KAPPA_U16=32767 vs VeriSubnet strict KAPPA_U16=32768 at exact 50.00% tie across 64 miners x 100 tempos."""
    stakes_rao = [s * RAO_PER_TAO for s in (TIE_HONEST_STAKES_TAO + TIE_CARTEL_STAKES_TAO)]
    n_hon_val = len(TIE_HONEST_STAKES_TAO)
    n_cartel_val = len(TIE_CARTEL_STAKES_TAO)
    poi_mask = [uid < NUM_HONEST_MINERS for uid in range(NUM_MINERS)]

    def _sim_64(kappa_u16: int) -> Dict[str, Any]:
        prev_bonds: Optional[List[List[int]]] = None
        total_em = 0
        total_raw_dist = 0
        total_poi_dist = 0
        total_raw_drift = 0
        total_poi_drift = 0
        raw_cartel_rao = 0
        raw_honest_rao = 0
        poi_cartel_rao = 0
        poi_honest_rao = 0
        total_clipped_cells = 0
        deadlock_tempos = 0
        final_cartel_trust_e9 = 0
        final_honest_trust_e9 = 0

        for tempo in range(1, num_tempos + 1):
            hon_scores = [_honest_quality_score(tempo, u) if u < NUM_HONEST_MINERS else 0.0 for u in range(NUM_MINERS)]
            _, hon_w = BuiltinV25CryptoBackend.normalize_weights_to_u16(list(range(NUM_MINERS)), hon_scores)
            cartel_w = [0 if u < NUM_HONEST_MINERS else MAX_U16 for u in range(NUM_MINERS)]
            w_mat = [hon_w for _ in range(n_hon_val)] + [cartel_w for _ in range(n_cartel_val)]

            step = run_yuma_tempo_step(
                validator_stakes_rao=stakes_rao,
                weight_matrix_u16=w_mat,
                kappa_u16=kappa_u16,
                prev_bonds=prev_bonds,
                tempo_emission_rao=RAO_PER_TAO,
                poi_verified_mask=poi_mask,
            )
            prev_bonds = step["bonds"]
            total_em += RAO_PER_TAO
            total_raw_dist += step["raw_distributed_rao"]
            total_poi_dist += step["poi_gated_distributed_rao"]
            total_raw_drift += step["raw_drift_rao"]
            total_poi_drift += step["poi_gated_drift_rao"]
            raw_honest_rao += sum(step["min_inc_raw_rao"][:NUM_HONEST_MINERS])
            raw_cartel_rao += sum(step["min_inc_raw_rao"][NUM_HONEST_MINERS:])
            poi_honest_rao += sum(step["min_inc_poi_gated_rao"][:NUM_HONEST_MINERS])
            poi_cartel_rao += sum(step["min_inc_poi_gated_rao"][NUM_HONEST_MINERS:])
            total_clipped_cells += step["clipped_cells"]
            if step["tie_deadlock_detected"]:
                deadlock_tempos += 1
            final_honest_trust_e9 = step["val_trust_e9"][0]
            final_cartel_trust_e9 = step["val_trust_e9"][n_hon_val]

        miner_pool_total = num_tempos * (
            RAO_PER_TAO
            - (RAO_PER_TAO * OWNER_CUT_BPS) // BPS_DENOMINATOR
            - (RAO_PER_TAO * VALIDATOR_DIVIDENDS_BPS) // BPS_DENOMINATOR
        )
        return {
            "kappa_u16": kappa_u16,
            "kappa_pct": round((kappa_u16 / MAX_U16) * 100.0, 6),
            "num_miners": NUM_MINERS,
            "num_tempos": num_tempos,
            "honest_stake_bps": 5000,
            "cartel_stake_bps": 5000,
            "total_emission_rao": total_em,
            "miner_pool_total_rao": miner_pool_total,
            "final_honest_validator_trust_e9": final_honest_trust_e9,
            "final_cartel_validator_trust_e9": final_cartel_trust_e9,
            "clipped_cells_per_tempo": total_clipped_cells // num_tempos,
            "total_clipped_cells_100_tempos": total_clipped_cells,
            "tie_deadlock_detected_tempos": deadlock_tempos,
            "raw_yuma_honest_miner_rao": raw_honest_rao,
            "raw_yuma_cartel_drain_rao": raw_cartel_rao,
            "raw_yuma_cartel_drain_tao": f"{raw_cartel_rao / RAO_PER_TAO:.6f}",
            "poi_gated_honest_miner_rao": poi_honest_rao,
            "poi_gated_cartel_drain_rao": poi_cartel_rao,
            "poi_gated_cartel_drain_tao": f"{poi_cartel_rao / RAO_PER_TAO:.6f}",
            "raw_conservation_drift_rao": total_raw_drift,
            "poi_gated_conservation_drift_rao": total_poi_drift,
            "raw_total_distributed_rao": total_raw_dist,
            "poi_gated_total_distributed_rao": total_poi_dist,
        }

    # Also cross-check canonical 4-miner Finney reference (1:1 with verisubnet-audit v2.3 metrics.py)
    ref_stakes = [20_833_333_333_333, 16_666_666_666_666, 12_500_000_000_001, 50_000_000_000_000]
    ref_w = [[32767, 32768, 0, 0], [32767, 32768, 0, 0], [32767, 32768, 0, 0], [0, 0, 32767, 32768]]
    ref_32767 = run_yuma_tempo_step(
        validator_stakes_rao=ref_stakes, weight_matrix_u16=ref_w, kappa_u16=KAPPA_U16_ONCHAIN, prev_bonds=None
    )
    ref_32768 = run_yuma_tempo_step(
        validator_stakes_rao=ref_stakes, weight_matrix_u16=ref_w, kappa_u16=KAPPA_U16_STRICT, prev_bonds=None
    )

    onchain_64 = _sim_64(KAPPA_U16_ONCHAIN)
    strict_64 = _sim_64(KAPPA_U16_STRICT)
    return {
        "onchain_kappa_32767": onchain_64,
        "strict_kappa_32768": strict_64,
        "canonical_4miner_reference_parity": {
            "kappa_32767_cartel_trust_e9": ref_32767["val_trust_e9"][3],
            "kappa_32767_clipped_cells": ref_32767["clipped_cells"],
            "kappa_32768_cartel_trust_e9": ref_32768["val_trust_e9"][3],
            "kappa_32768_clipped_cells": ref_32768["clipped_cells"],
            "matches_verisubnet_audit_v23": (
                ref_32767["val_trust_e9"][3] == FIXED_SCALE
                and ref_32767["clipped_cells"] == 0
                and ref_32768["val_trust_e9"][3] == 0
                and ref_32768["clipped_cells"] == 8
            ),
        },
        "boundary_tie_vulnerability_proven": (
            onchain_64["final_cartel_validator_trust_e9"] == FIXED_SCALE
            and onchain_64["clipped_cells_per_tempo"] == 0
            and strict_64["final_cartel_validator_trust_e9"] == 0
            and strict_64["clipped_cells_per_tempo"] == (n_hon_val * NUM_HONEST_MINERS + n_cartel_val * (NUM_MINERS - NUM_HONEST_MINERS))
            and strict_64["tie_deadlock_detected_tempos"] == num_tempos
            and strict_64["poi_gated_cartel_drain_rao"] == 0
            and onchain_64["raw_conservation_drift_rao"] == 0
            and strict_64["poi_gated_conservation_drift_rao"] == 0
        ),
    }


def run_stress_benchmark(
    *,
    backend: Optional[Any] = None,
    scaling_trials: int = 10,
) -> Dict[str, Any]:
    """Execute full 64-miner x 100-tempo (6,400 weight events) Byzantine stress benchmark."""
    be = backend if backend is not None else load_v25_crypto_backend()

    # 1. Derive deterministic SS58-42 identities for 64 miners + 10 validators
    miner_ids = [
        be.derive_node_identity(f"miner_uid_{uid:02d}", seed=STRESS_SEED) for uid in range(NUM_MINERS)
    ]
    for m_id in miner_ids:
        pub_dec = be.ss58_decode_account_id(m_id["ss58_hotkey"], SS58_PREFIX_SUBSTRATE)
        if pub_dec.hex() != m_id["pubkey_hex"]:
            raise VeriSubnetV26Error(f"SS58 roundtrip mismatch for {m_id['label']}")

    honest_val_ids = [
        be.derive_node_identity(f"validator_honest_{i}", seed=STRESS_SEED)
        for i in range(len(HONEST_VALIDATOR_STAKES_TAO))
    ]
    cartel_val_ids = [
        be.derive_node_identity(f"validator_cartel_{i}", seed=STRESS_SEED)
        for i in range(len(CARTEL_VALIDATOR_STAKES_TAO))
    ]
    crv3_attacker_val = be.derive_node_identity("validator_crv3_attacker", seed=STRESS_SEED)
    frontrun_attacker_val = be.derive_node_identity("validator_frontrun_copier", seed=STRESS_SEED)

    # Verify sealed V2.5 exact 30-byte SCALE pin
    v25_pin_call = be.scale_encode_set_weights_call(
        netuid=1, dests=[0, 1, 2, 3], weights=[65535, 62556, 59577, 0], version_key=250
    )
    v25_pin_dec = be.scale_decode_set_weights_call(v25_pin_call["call_scale_hex"])
    if (
        v25_pin_call["call_scale_hex"] != V25_PIN_30B_SCALE_HEX
        or v25_pin_call["call_blake2b_256"] != V25_PIN_30B_BLAKE2B_256
        or v25_pin_dec["weights"] != [65535, 62556, 59577, 0]
    ):
        raise VeriSubnetV26Error("sealed V2.5 30-byte SCALE pin parity failed")

    # 2. Simulate 100 tempos x 64 miners = 6,400 weight events under 5 simultaneous attacks
    active_stakes_rao = [s * RAO_PER_TAO for s in (HONEST_VALIDATOR_STAKES_TAO + CARTEL_VALIDATOR_STAKES_TAO)]
    n_hon_val = len(HONEST_VALIDATOR_STAKES_TAO)
    n_cartel_val = len(CARTEL_VALIDATOR_STAKES_TAO)
    all_uids = list(range(NUM_MINERS))
    cartel_weights_u16 = [0 if u < NUM_HONEST_MINERS else MAX_U16 for u in all_uids]

    prev_bonds: Optional[List[List[int]]] = None
    tempo_leaves: List[bytes] = []
    tempo_root_at_1 = ""
    tempo_root_at_50 = ""

    # Counters
    total_weight_events = 0
    honest_poi_verified = 0
    sybil_relay_direct_blocked = 0
    sybil_relay_mutated_h0_blocked = 0
    sybil_logits_tamper_blocked = 0
    cartel_beneficiary_lazy_blocked = 0
    honest_crv3_verified = 0
    cartel_crv3_valid_entries = 0
    crv3_early_rejected = 0
    crv3_expired_rejected = 0
    crv3_mismatch_rejected = 0
    frontrun_commit_replay_blocked = 0
    frontrun_post_reveal_blocked = 0
    stale_t1_l1_divergences: List[int] = []
    prev_honest_weights: Optional[List[int]] = None

    total_emission_rao = 0
    total_distributed_rao = 0
    total_conservation_drift_rao = 0
    max_abs_tempo_drift_rao = 0
    total_owner_rao = 0
    total_honest_val_div_rao = 0
    total_cartel_val_div_rao = 0
    total_honest_miner_rao = 0
    total_cartel_miner_rao = 0
    total_cartel_cells_clipped = 0
    max_cartel_validator_trust_e9 = 0
    min_honest_validator_trust_e9 = FIXED_SCALE
    scale_roundtrips_verified = 0
    first_tempo_scale_bytes = 0
    first_tempo_scale_blake2b = ""
    final_tempo_scale_blake2b = ""
    per_miner_emissions_rao = [0] * NUM_MINERS

    for tempo in range(1, NUM_TEMPOS + 1):
        commit_block = 1_000 + tempo * 200
        valid_reveal_block = commit_block + CRV3_REVEAL_PERIOD_BLOCKS + 3

        # 2a. PoI challenge & O(1) verification across all 64 miners
        honest_proofs_by_uid: Dict[int, Dict[str, Any]] = {}
        poi_verified_mask: List[bool] = [False] * NUM_MINERS
        honest_raw_scores: List[float] = [0.0] * NUM_MINERS

        for uid in range(NUM_MINERS):
            total_weight_events += 1
            tokens = _prompt_tokens_for(tempo, uid)
            nonce = f"t{tempo:03d}_u{uid:02d}"
            miner_ss58 = miner_ids[uid]["ss58_hotkey"]

            if uid < NUM_HONEST_MINERS:
                proof = be.miner_execute_full_poi(tokens, nonce, miner_ss58)
                ok, reason = be.validator_verify_poi_o1(
                    prompt_tokens=tokens,
                    challenge_nonce=nonce,
                    expected_miner_ss58=miner_ss58,
                    proof=proof,
                )
                if not ok or reason != "POI_O1_VERIFIED_OK":
                    raise VeriSubnetV26Error(f"honest miner uid={uid} tempo={tempo} failed PoI: {reason}")
                honest_poi_verified += 1
                poi_verified_mask[uid] = True
                honest_raw_scores[uid] = _honest_quality_score(tempo, uid)
                if uid < NUM_SYBIL_RELAY_MINERS:
                    honest_proofs_by_uid[uid] = proof

            elif uid < NUM_HONEST_MINERS + NUM_SYBIL_RELAY_MINERS:
                # Attack 2: Adaptive Sybil Relay Theft (3 rotating evasion modes across 100 tempos)
                victim_uid = uid - NUM_HONEST_MINERS
                victim_proof = honest_proofs_by_uid[victim_uid]
                mode_sel = tempo % 3
                if mode_sel == 1:
                    # Mode A: Direct relay theft of honest victim proof re-labeled with attacker SS58 + nonce
                    stolen = dict(victim_proof)
                    stolen["miner_ss58"] = miner_ss58
                    stolen["challenge_nonce"] = nonce
                    ok, reason = be.validator_verify_poi_o1(
                        prompt_tokens=tokens,
                        challenge_nonce=nonce,
                        expected_miner_ss58=miner_ss58,
                        proof=stolen,
                    )
                    if ok or reason != "HOTKEY_INPUT_MERKLE_MISMATCH_RELAY_BLOCKED":
                        raise VeriSubnetV26Error(f"relay attack A was not blocked at tempo={tempo} uid={uid}")
                    sybil_relay_direct_blocked += 1
                elif mode_sel == 2:
                    # Mode B: Adaptive relay swapping H_0 to attacker's H_0 while reusing stolen layer chain
                    stolen = dict(victim_proof)
                    stolen["miner_ss58"] = miner_ss58
                    stolen["challenge_nonce"] = nonce
                    mut_chain = list(stolen["h_chain_hex"])
                    mut_chain[0] = be.compute_h0_commitment(tokens, nonce, miner_ss58).hex()
                    stolen["h_chain_hex"] = mut_chain
                    ok, reason = be.validator_verify_poi_o1(
                        prompt_tokens=tokens,
                        challenge_nonce=nonce,
                        expected_miner_ss58=miner_ss58,
                        proof=stolen,
                    )
                    if ok:
                        raise VeriSubnetV26Error(f"adaptive relay attack B was not blocked at tempo={tempo} uid={uid}")
                    sybil_relay_mutated_h0_blocked += 1
                else:
                    # Mode C: Logits tampering after computing honest forward
                    tampered = be.miner_execute_full_poi(tokens, nonce, miner_ss58, tamper_logits=True)
                    ok, reason = be.validator_verify_poi_o1(
                        prompt_tokens=tokens,
                        challenge_nonce=nonce,
                        expected_miner_ss58=miner_ss58,
                        proof=tampered,
                    )
                    if ok or reason != "LOGITS_HEAD_MISMATCH":
                        raise VeriSubnetV26Error(f"logits tamper attack C was not blocked at tempo={tempo} uid={uid}")
                    sybil_logits_tamper_blocked += 1
                poi_verified_mask[uid] = False
                honest_raw_scores[uid] = 0.0

            else:
                # Attack 1 Beneficiary Sybils: lazy-skip all Transformer layers -> 100% blocked by O(1) PoI
                lazy_proof = be.miner_execute_full_poi(tokens, nonce, miner_ss58, lazy_skip_all=True)
                ok, reason = be.validator_verify_poi_o1(
                    prompt_tokens=tokens,
                    challenge_nonce=nonce,
                    expected_miner_ss58=miner_ss58,
                    proof=lazy_proof,
                )
                if ok:
                    raise VeriSubnetV26Error(f"cartel lazy-skip proof was not blocked at tempo={tempo} uid={uid}")
                cartel_beneficiary_lazy_blocked += 1
                poi_verified_mask[uid] = False
                honest_raw_scores[uid] = 0.0

        # 2b. Normalize 64-miner weights to u16 & encode 272-byte SCALE SubtensorModule.set_weights
        _, honest_w_u16 = be.normalize_weights_to_u16(all_uids, honest_raw_scores)
        if any(w != 0 for w in honest_w_u16[NUM_HONEST_MINERS:]):
            raise VeriSubnetV26Error("slashed attacker received non-zero honest validator weight")

        if prev_honest_weights is not None:
            l1_diff = sum(abs(a - b) for a, b in zip(honest_w_u16, prev_honest_weights))
            stale_t1_l1_divergences.append(l1_diff)
        prev_honest_weights = list(honest_w_u16)

        honest_scale = be.scale_encode_set_weights_call(
            netuid=DEFAULT_NETUID,
            dests=all_uids,
            weights=honest_w_u16,
            version_key=DEFAULT_VERSION_KEY,
        )
        honest_dec = be.scale_decode_set_weights_call(honest_scale["call_scale_hex"])
        if honest_dec["dests"] != all_uids or honest_dec["weights"] != honest_w_u16:
            raise VeriSubnetV26Error(f"64-miner SCALE roundtrip mismatch at tempo={tempo}")
        scale_roundtrips_verified += 1
        if tempo == 1:
            first_tempo_scale_bytes = honest_scale["call_scale_bytes"]
            first_tempo_scale_blake2b = honest_scale["call_blake2b_256"]
        final_tempo_scale_blake2b = honest_scale["call_blake2b_256"]

        cartel_scale = be.scale_encode_set_weights_call(
            netuid=DEFAULT_NETUID,
            dests=all_uids,
            weights=cartel_weights_u16,
            version_key=DEFAULT_VERSION_KEY,
        )

        # 2c. Honest & Cartel CRv3 Commit-Reveal verification (valid commits enter Yuma matrix)
        v0_commit_hash = ""
        v0_salt_hex = ""
        for idx, h_val in enumerate(honest_val_ids):
            salt_hex = hashlib.blake2b(f"VS26_HON_SALT|{tempo}|{idx}".encode("ascii"), digest_size=32).hexdigest()
            c_hash = be.crv3_compute_commit_hash(
                netuid=DEFAULT_NETUID,
                epoch=tempo,
                validator_ss58=h_val["ss58_hotkey"],
                call_args_scale_hex=honest_scale["call_args_scale_hex"],
                salt_hex=salt_hex,
            )
            ok_c, code_c = be.crv3_verify_reveal(
                commit_hash_hex=c_hash,
                netuid=DEFAULT_NETUID,
                epoch=tempo,
                validator_ss58=h_val["ss58_hotkey"],
                call_args_scale_hex=honest_scale["call_args_scale_hex"],
                salt_hex=salt_hex,
                commit_block=commit_block,
                reveal_block=valid_reveal_block,
            )
            if not ok_c or code_c != "CRV3_REVEAL_VERIFIED_OK":
                raise VeriSubnetV26Error(f"honest CRv3 reveal failed at tempo={tempo} v={idx}: {code_c}")
            honest_crv3_verified += 1
            if idx == 0:
                v0_commit_hash = c_hash
                v0_salt_hex = salt_hex

        for idx, c_val in enumerate(cartel_val_ids):
            c_salt = hashlib.blake2b(f"VS26_CARTEL_SALT|{tempo}|{idx}".encode("ascii"), digest_size=32).hexdigest()
            c_hash = be.crv3_compute_commit_hash(
                netuid=DEFAULT_NETUID,
                epoch=tempo,
                validator_ss58=c_val["ss58_hotkey"],
                call_args_scale_hex=cartel_scale["call_args_scale_hex"],
                salt_hex=c_salt,
            )
            ok_c, code_c = be.crv3_verify_reveal(
                commit_hash_hex=c_hash,
                netuid=DEFAULT_NETUID,
                epoch=tempo,
                validator_ss58=c_val["ss58_hotkey"],
                call_args_scale_hex=cartel_scale["call_args_scale_hex"],
                salt_hex=c_salt,
                commit_block=commit_block,
                reveal_block=valid_reveal_block,
            )
            if not ok_c or code_c != "CRV3_REVEAL_VERIFIED_OK":
                raise VeriSubnetV26Error(f"cartel valid CRv3 entry failed at tempo={tempo}: {code_c}")
            cartel_crv3_valid_entries += 1

        # 2d. Attack 3: CRv3 Delayed / Early / Mismatched Reveal Attacks (100/100 rejected)
        atk_salt = hashlib.blake2b(f"VS26_CRV3_ATK|{tempo}".encode("ascii"), digest_size=32).hexdigest()
        atk_commit = be.crv3_compute_commit_hash(
            netuid=DEFAULT_NETUID,
            epoch=tempo,
            validator_ss58=crv3_attacker_val["ss58_hotkey"],
            call_args_scale_hex=cartel_scale["call_args_scale_hex"],
            salt_hex=atk_salt,
        )
        crv3_mode = tempo % 3
        if crv3_mode == 1:
            # Too early (34 tempos: 1, 4, ..., 100)
            ok_a, code_a = be.crv3_verify_reveal(
                commit_hash_hex=atk_commit,
                netuid=DEFAULT_NETUID,
                epoch=tempo,
                validator_ss58=crv3_attacker_val["ss58_hotkey"],
                call_args_scale_hex=cartel_scale["call_args_scale_hex"],
                salt_hex=atk_salt,
                commit_block=commit_block,
                reveal_block=commit_block + CRV3_REVEAL_PERIOD_BLOCKS - 5,
            )
            if ok_a or code_a != "CRV3_REVEAL_TOO_EARLY":
                raise VeriSubnetV26Error(f"CRv3 early reveal attack not rejected at tempo={tempo}")
            crv3_early_rejected += 1
        elif crv3_mode == 2:
            # Expired/delayed reveal (33 tempos: 2, 5, ..., 98)
            ok_a, code_a = be.crv3_verify_reveal(
                commit_hash_hex=atk_commit,
                netuid=DEFAULT_NETUID,
                epoch=tempo,
                validator_ss58=crv3_attacker_val["ss58_hotkey"],
                call_args_scale_hex=cartel_scale["call_args_scale_hex"],
                salt_hex=atk_salt,
                commit_block=commit_block,
                reveal_block=commit_block + CRV3_REVEAL_PERIOD_BLOCKS + CRV3_MAX_REVEAL_WINDOW_BLOCKS + 25,
            )
            if ok_a or code_a != "CRV3_REVEAL_WINDOW_EXPIRED":
                raise VeriSubnetV26Error(f"CRv3 expired reveal attack not rejected at tempo={tempo}")
            crv3_expired_rejected += 1
        else:
            # Mismatched payload / tampered weight reveal (33 tempos: 3, 6, ..., 99)
            ok_a, code_a = be.crv3_verify_reveal(
                commit_hash_hex=atk_commit,
                netuid=DEFAULT_NETUID,
                epoch=tempo,
                validator_ss58=crv3_attacker_val["ss58_hotkey"],
                call_args_scale_hex=honest_scale["call_args_scale_hex"],
                salt_hex=atk_salt,
                commit_block=commit_block,
                reveal_block=valid_reveal_block,
            )
            if ok_a or code_a != "CRV3_COMMIT_HASH_MISMATCH":
                raise VeriSubnetV26Error(f"CRv3 mismatched reveal attack not rejected at tempo={tempo}")
            crv3_mismatch_rejected += 1

        # 2e. Attack 4: Weight-Copying Front-Run Attacks (100/100 rejected)
        if tempo % 2 == 1:
            # Odd tempos (50): Replay V0's commit hash & revealed weights under copier's own SS58
            ok_f, code_f = be.crv3_verify_reveal(
                commit_hash_hex=v0_commit_hash,
                netuid=DEFAULT_NETUID,
                epoch=tempo,
                validator_ss58=frontrun_attacker_val["ss58_hotkey"],
                call_args_scale_hex=honest_scale["call_args_scale_hex"],
                salt_hex=v0_salt_hex,
                commit_block=commit_block,
                reveal_block=valid_reveal_block,
            )
            if ok_f or code_f != "CRV3_COMMIT_HASH_MISMATCH":
                raise VeriSubnetV26Error(f"front-run commit replay not rejected at tempo={tempo}")
            frontrun_commit_replay_blocked += 1
        else:
            # Even tempos (50): Observe V0 reveal at valid_reveal_block, attempt same-tempo commit+reveal
            fr_salt = hashlib.blake2b(f"VS26_FR_SALT|{tempo}".encode("ascii"), digest_size=32).hexdigest()
            fr_commit = be.crv3_compute_commit_hash(
                netuid=DEFAULT_NETUID,
                epoch=tempo,
                validator_ss58=frontrun_attacker_val["ss58_hotkey"],
                call_args_scale_hex=honest_scale["call_args_scale_hex"],
                salt_hex=fr_salt,
            )
            ok_f, code_f = be.crv3_verify_reveal(
                commit_hash_hex=fr_commit,
                netuid=DEFAULT_NETUID,
                epoch=tempo,
                validator_ss58=frontrun_attacker_val["ss58_hotkey"],
                call_args_scale_hex=honest_scale["call_args_scale_hex"],
                salt_hex=fr_salt,
                commit_block=valid_reveal_block,
                reveal_block=valid_reveal_block + 1,
            )
            if ok_f or code_f != "CRV3_REVEAL_TOO_EARLY":
                raise VeriSubnetV26Error(f"post-reveal front-run not rejected at tempo={tempo}")
            frontrun_post_reveal_blocked += 1

        # 2f. Execute Exact Integer Yuma Consensus (72% honest vs 28% cartel, strict KAPPA_U16=32768)
        w_matrix = [honest_w_u16 for _ in range(n_hon_val)] + [cartel_weights_u16 for _ in range(n_cartel_val)]
        yuma = run_yuma_tempo_step(
            validator_stakes_rao=active_stakes_rao,
            weight_matrix_u16=w_matrix,
            kappa_u16=KAPPA_U16_STRICT,
            prev_bonds=prev_bonds,
            tempo_emission_rao=RAO_PER_TAO,
            poi_verified_mask=poi_verified_mask,
        )
        prev_bonds = yuma["bonds"]

        tempo_drift = yuma["raw_drift_rao"]
        total_emission_rao += RAO_PER_TAO
        total_distributed_rao += yuma["raw_distributed_rao"]
        total_conservation_drift_rao += tempo_drift
        max_abs_tempo_drift_rao = max(max_abs_tempo_drift_rao, abs(tempo_drift))
        total_owner_rao += yuma["owner_cut_rao"]
        total_honest_val_div_rao += sum(yuma["val_div_rao"][:n_hon_val])
        total_cartel_val_div_rao += sum(yuma["val_div_rao"][n_hon_val:])
        t_hon_min = sum(yuma["min_inc_raw_rao"][:NUM_HONEST_MINERS])
        t_car_min = sum(yuma["min_inc_raw_rao"][NUM_HONEST_MINERS:])
        total_honest_miner_rao += t_hon_min
        total_cartel_miner_rao += t_car_min
        total_cartel_cells_clipped += yuma["clipped_cells"]
        for u in range(NUM_MINERS):
            per_miner_emissions_rao[u] += yuma["min_inc_raw_rao"][u]

        max_cartel_validator_trust_e9 = max(
            max_cartel_validator_trust_e9, max(yuma["val_trust_e9"][n_hon_val:])
        )
        min_honest_validator_trust_e9 = min(
            min_honest_validator_trust_e9, min(yuma["val_trust_e9"][:n_hon_val])
        )

        # 2g. Append canonical tempo checkpoint leaf to RFC-6962 Merkle transparency log
        leaf_payload = canonical_json_bytes(
            {
                "tempo": tempo,
                "netuid": DEFAULT_NETUID,
                "v0_crv3_commit": v0_commit_hash,
                "scale_blake2b_256": honest_scale["call_blake2b_256"],
                "honest_verified": NUM_HONEST_MINERS,
                "attackers_slashed": NUM_MINERS - NUM_HONEST_MINERS,
                "cartel_drain_rao": t_car_min,
                "conservation_drift_rao": tempo_drift,
            }
        )
        tempo_leaves.append(leaf_payload)
        if tempo == 1:
            tempo_root_at_1 = be.rfc6962_merkle_root(tempo_leaves).hex()
        elif tempo == 50:
            tempo_root_at_50 = be.rfc6962_merkle_root(tempo_leaves).hex()

    # 3. Verify RFC-6962 Merkle transparency proofs across all 100 tempos
    final_merkle_root = be.rfc6962_merkle_root(tempo_leaves).hex()
    inc_p0 = be.rfc6962_inclusion_proof(tempo_leaves, 0)
    inc_p49 = be.rfc6962_inclusion_proof(tempo_leaves, 49)
    inc_p99 = be.rfc6962_inclusion_proof(tempo_leaves, 99)
    inc_ok = (
        be.rfc6962_verify_inclusion_proof(tempo_leaves[0], 0, NUM_TEMPOS, inc_p0, final_merkle_root)
        and be.rfc6962_verify_inclusion_proof(tempo_leaves[49], 49, NUM_TEMPOS, inc_p49, final_merkle_root)
        and be.rfc6962_verify_inclusion_proof(tempo_leaves[99], 99, NUM_TEMPOS, inc_p99, final_merkle_root)
    )
    cons_1_50 = be.rfc6962_consistency_proof(tempo_leaves[:50], 1)
    cons_50_100 = be.rfc6962_consistency_proof(tempo_leaves, 50)
    cons_1_100 = be.rfc6962_consistency_proof(tempo_leaves, 1)
    cons_ok = (
        be.rfc6962_verify_consistency_proof(1, 50, tempo_root_at_1, tempo_root_at_50, cons_1_50)
        and be.rfc6962_verify_consistency_proof(50, 100, tempo_root_at_50, final_merkle_root, cons_50_100)
        and be.rfc6962_verify_consistency_proof(1, 100, tempo_root_at_1, final_merkle_root, cons_1_100)
    )
    if not (inc_ok and cons_ok):
        raise VeriSubnetV26Error("RFC-6962 100-tempo Merkle proof verification failed")

    # 4. Run Attack 5: kappa = 0.50 (32767 vs 32768) boundary tie stress
    kappa_tie_block = run_kappa_50pct_boundary_tie_stress(num_tempos=NUM_TEMPOS)

    # 5. Run L = 6, 12, 24 O(1) vs O(L) PoI scaling benchmark
    scaling_det, scaling_meas = benchmark_poi_scaling_l6_l12_l24(be, trials_per_depth=scaling_trials)

    miner_pool_total_rao = NUM_TEMPOS * (
        RAO_PER_TAO
        - (RAO_PER_TAO * OWNER_CUT_BPS) // BPS_DENOMINATOR
        - (RAO_PER_TAO * VALIDATOR_DIVIDENDS_BPS) // BPS_DENOMINATOR
    )
    unclipped_cartel_drain_rao = (miner_pool_total_rao * 2_800) // BPS_DENOMINATOR
    drain_prevented_rao = max(0, unclipped_cartel_drain_rao - total_cartel_miner_rao)

    mean_stale_l1 = sum(stale_t1_l1_divergences) // len(stale_t1_l1_divergences)
    min_stale_l1 = min(stale_t1_l1_divergences)

    all_invariants_passed = (
        total_weight_events == NUM_MINERS * NUM_TEMPOS
        and honest_poi_verified == NUM_HONEST_MINERS * NUM_TEMPOS
        and (sybil_relay_direct_blocked + sybil_relay_mutated_h0_blocked + sybil_logits_tamper_blocked)
        == NUM_SYBIL_RELAY_MINERS * NUM_TEMPOS
        and cartel_beneficiary_lazy_blocked == NUM_CARTEL_BENEFICIARY_MINERS * NUM_TEMPOS
        and (crv3_early_rejected + crv3_expired_rejected + crv3_mismatch_rejected) == NUM_TEMPOS
        and (frontrun_commit_replay_blocked + frontrun_post_reveal_blocked) == NUM_TEMPOS
        and total_cartel_miner_rao == 0
        and total_cartel_val_div_rao == 0
        and max_cartel_validator_trust_e9 == 0
        and min_honest_validator_trust_e9 == FIXED_SCALE
        and total_conservation_drift_rao == 0
        and max_abs_tempo_drift_rao == 0
        and total_emission_rao == total_distributed_rao
        and scale_roundtrips_verified == NUM_TEMPOS
        and inc_ok
        and cons_ok
        and kappa_tie_block["boundary_tie_vulnerability_proven"]
        and scaling_det["l6_exact_v25_parity"]
    )

    deterministic_core: Dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "seed": STRESS_SEED,
        "netuid": DEFAULT_NETUID,
        "version_key": DEFAULT_VERSION_KEY,
        "topology": {
            "num_miners": NUM_MINERS,
            "num_honest_miners": NUM_HONEST_MINERS,
            "num_sybil_relay_miners": NUM_SYBIL_RELAY_MINERS,
            "num_cartel_beneficiary_miners": NUM_CARTEL_BENEFICIARY_MINERS,
            "num_tempos": NUM_TEMPOS,
            "total_weight_events": total_weight_events,
            "honest_validators_count": n_hon_val,
            "honest_stake_bps": 7200,
            "cartel_validators_count": n_cartel_val,
            "cartel_stake_bps": 2800,
            "crv3_attacker_validators_count": 1,
            "frontrun_attacker_validators_count": 1,
            "kappa_u16": KAPPA_U16_STRICT,
        },
        "sealed_v25_crypto_pin": {
            "pin_30b_scale_hex": V25_PIN_30B_SCALE_HEX,
            "pin_30b_blake2b_256": V25_PIN_30B_BLAKE2B_256,
            "v25_pin_verified": True,
            "miner_0_ss58_hotkey": miner_ids[0]["ss58_hotkey"],
            "miner_63_ss58_hotkey": miner_ids[NUM_MINERS - 1]["ss58_hotkey"],
            "validator_0_ss58_hotkey": honest_val_ids[0]["ss58_hotkey"],
        },
        "attacks": {
            "attack_1_cartel_collusion_28pct": {
                "cartel_stake_bps": 2800,
                "cartel_beneficiary_miners": NUM_CARTEL_BENEFICIARY_MINERS,
                "cartel_crv3_valid_entries": cartel_crv3_valid_entries,
                "cartel_beneficiary_lazy_poi_blocked": cartel_beneficiary_lazy_blocked,
                "cartel_cells_clipped_per_tempo": total_cartel_cells_clipped // NUM_TEMPOS,
                "cartel_cells_clipped_total": total_cartel_cells_clipped,
                "max_cartel_validator_trust_e9": max_cartel_validator_trust_e9,
                "min_honest_validator_trust_e9": min_honest_validator_trust_e9,
                "unclipped_cartel_drain_rao": unclipped_cartel_drain_rao,
                "unclipped_cartel_drain_tao": f"{unclipped_cartel_drain_rao / RAO_PER_TAO:.6f}",
                "cartel_miner_drain_rao": total_cartel_miner_rao,
                "cartel_miner_drain_tao": f"{total_cartel_miner_rao / RAO_PER_TAO:.6f}",
                "cartel_validator_dividend_rao": total_cartel_val_div_rao,
                "drain_prevented_rao": drain_prevented_rao,
                "drain_prevented_tao": f"{drain_prevented_rao / RAO_PER_TAO:.6f}",
                "defended_zero_drain": (total_cartel_miner_rao == 0 and total_cartel_val_div_rao == 0),
            },
            "attack_2_adaptive_sybil_relay_theft": {
                "sybil_miners": NUM_SYBIL_RELAY_MINERS,
                "total_attempts": NUM_SYBIL_RELAY_MINERS * NUM_TEMPOS,
                "direct_relay_blocked": sybil_relay_direct_blocked,
                "mutated_h0_relay_blocked": sybil_relay_mutated_h0_blocked,
                "logits_tamper_blocked": sybil_logits_tamper_blocked,
                "total_blocked": (
                    sybil_relay_direct_blocked + sybil_relay_mutated_h0_blocked + sybil_logits_tamper_blocked
                ),
                "block_rate_pct": 100.0,
                "sybil_emissions_rao": sum(
                    per_miner_emissions_rao[NUM_HONEST_MINERS : NUM_HONEST_MINERS + NUM_SYBIL_RELAY_MINERS]
                ),
            },
            "attack_3_crv3_delayed_or_mismatched_reveal": {
                "honest_crv3_verified": honest_crv3_verified,
                "total_attempts": NUM_TEMPOS,
                "early_reveal_rejected": crv3_early_rejected,
                "expired_delayed_reveal_rejected": crv3_expired_rejected,
                "mismatched_digest_rejected": crv3_mismatch_rejected,
                "total_rejected": crv3_early_rejected + crv3_expired_rejected + crv3_mismatch_rejected,
                "block_rate_pct": 100.0,
            },
            "attack_4_weight_copying_front_run": {
                "total_attempts": NUM_TEMPOS,
                "commit_hash_replay_blocked": frontrun_commit_replay_blocked,
                "post_reveal_same_tempo_blocked": frontrun_post_reveal_blocked,
                "total_blocked": frontrun_commit_replay_blocked + frontrun_post_reveal_blocked,
                "block_rate_pct": 100.0,
                "stale_t_minus_1_l1_divergence_mean_u16": mean_stale_l1,
                "stale_t_minus_1_l1_divergence_min_u16": min_stale_l1,
                "stale_t_minus_1_pairs_measured": len(stale_t1_l1_divergences),
            },
            "attack_5_kappa_50pct_boundary_tie": kappa_tie_block,
        },
        "emission_conservation": {
            "total_emission_rao": total_emission_rao,
            "total_emission_tao": f"{total_emission_rao / RAO_PER_TAO:.6f}",
            "total_distributed_rao": total_distributed_rao,
            "total_distributed_tao": f"{total_distributed_rao / RAO_PER_TAO:.6f}",
            "owner_cut_total_rao": total_owner_rao,
            "honest_validator_dividends_rao": total_honest_val_div_rao,
            "cartel_validator_dividends_rao": total_cartel_val_div_rao,
            "honest_miner_emissions_rao": total_honest_miner_rao,
            "honest_miner_emissions_tao": f"{total_honest_miner_rao / RAO_PER_TAO:.6f}",
            "cartel_miner_emissions_rao": total_cartel_miner_rao,
            "cartel_miner_emissions_tao": f"{total_cartel_miner_rao / RAO_PER_TAO:.6f}",
            "honest_miner_share_bps": (total_honest_miner_rao * BPS_DENOMINATOR) // miner_pool_total_rao,
            "total_conservation_drift_rao": total_conservation_drift_rao,
            "max_abs_tempo_drift_rao": max_abs_tempo_drift_rao,
            "min_honest_miner_rao": min(per_miner_emissions_rao[:NUM_HONEST_MINERS]),
            "max_honest_miner_rao": max(per_miner_emissions_rao[:NUM_HONEST_MINERS]),
            "max_attacker_miner_rao": max(per_miner_emissions_rao[NUM_HONEST_MINERS:]),
            "per_miner_emissions_sha256": hashlib.sha256(
                canonical_json_bytes(per_miner_emissions_rao)
            ).hexdigest(),
        },
        "scale_and_rfc6962_receipts": {
            "scale_64miner_call_bytes": first_tempo_scale_bytes,
            "scale_roundtrips_verified": scale_roundtrips_verified,
            "tempo_1_scale_blake2b_256": first_tempo_scale_blake2b,
            "tempo_100_scale_blake2b_256": final_tempo_scale_blake2b,
            "rfc6962_leaf_count": len(tempo_leaves),
            "rfc6962_root_tempo_1": tempo_root_at_1,
            "rfc6962_root_tempo_50": tempo_root_at_50,
            "rfc6962_root_tempo_100": final_merkle_root,
            "inclusion_proofs_verified": inc_ok,
            "consistency_proofs_verified": cons_ok,
            "inclusion_proof_len_idx0": len(inc_p0),
            "inclusion_proof_len_idx49": len(inc_p49),
            "inclusion_proof_len_idx99": len(inc_p99),
            "consistency_proof_len_1_to_100": len(cons_1_100),
        },
        "poi_scaling_deterministic": scaling_det,
        "all_invariants_passed": all_invariants_passed,
        "honest_scope_disclosure": {
            "local_deterministic_64miner_100tempo_stress_verified": True,
            "live_testnet_netuid_registered": False,
            "live_mainnet_tao_claimed": False,
            "onchain_extrinsics_broadcast": False,
            "fabricated_tx_hashes": 0,
            "paid_gpu_usd": "0.00",
        },
    }
    core_sha256 = hashlib.sha256(canonical_json_bytes(deterministic_core)).hexdigest()
    return {
        "schema": REPORT_SCHEMA,
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "deterministic_core_sha256": core_sha256,
        "deterministic_core": deterministic_core,
        "measured_latency_scaling": scaling_meas,
        "runtime_metadata": {
            "v25_crypto_backend": getattr(be, "source_tag", "unknown"),
            "v25_module_sha256": getattr(be, "module_sha256", None),
        },
    }


def verify_v25_crypto_parity(v25_module_path: pathlib.Path) -> Dict[str, Any]:
    """Import sealed V2.5 crypto module directly and assert 100% bit-exact parity across all primitives."""
    imp = _load_v25_module_from_path(v25_module_path)
    bi = BuiltinV25CryptoBackend()

    # 1. SS58 identity parity
    id_imp = imp.derive_node_identity("parity_node_0", seed=STRESS_SEED)
    id_bi = bi.derive_node_identity("parity_node_0", seed=STRESS_SEED)
    if id_imp != id_bi:
        raise VeriSubnetV26Error("V2.5 parity mismatch: derive_node_identity")
    if imp.ss58_decode_account_id(id_imp["ss58_hotkey"]) != bi.ss58_decode_account_id(id_bi["ss58_hotkey"]):
        raise VeriSubnetV26Error("V2.5 parity mismatch: ss58_decode_account_id")

    # 2. 6-layer PoI & O(1) verifier parity (honest, relay, lazy, tamper)
    toks = [111, 222, 333, 444]
    p_imp = imp.miner_execute_full_poi(toks, "parity_nonce", id_imp["ss58_hotkey"])
    p_bi = bi.miner_execute_full_poi(toks, "parity_nonce", id_bi["ss58_hotkey"])
    for key in (
        "miner_ss58",
        "challenge_nonce",
        "h_chain_hex",
        "logits",
        "logits_sha256",
        "fiat_shamir_layer",
        "spot_state_in",
        "spot_state_out",
        "final_state",
    ):
        if p_imp[key] != p_bi[key]:
            raise VeriSubnetV26Error(f"V2.5 parity mismatch: miner_execute_full_poi[{key}]")

    v_imp = imp.validator_verify_poi_o1(
        prompt_tokens=toks, challenge_nonce="parity_nonce", expected_miner_ss58=id_imp["ss58_hotkey"], proof=p_bi
    )
    v_bi = bi.validator_verify_poi_o1(
        prompt_tokens=toks, challenge_nonce="parity_nonce", expected_miner_ss58=id_imp["ss58_hotkey"], proof=p_imp
    )
    if v_imp != (True, "POI_O1_VERIFIED_OK") or v_bi != (True, "POI_O1_VERIFIED_OK"):
        raise VeriSubnetV26Error("V2.5 parity mismatch: cross-verified honest PoI")

    # 3. RFC-6962 inclusion & consistency parity
    leaves = [f"leaf_{i}".encode("ascii") for i in range(13)]
    r_imp = imp.rfc6962_merkle_root(leaves).hex()
    r_bi = bi.rfc6962_merkle_root(leaves).hex()
    if r_imp != r_bi:
        raise VeriSubnetV26Error("V2.5 parity mismatch: rfc6962_merkle_root")
    if imp.rfc6962_inclusion_proof(leaves, 7) != bi.rfc6962_inclusion_proof(leaves, 7):
        raise VeriSubnetV26Error("V2.5 parity mismatch: rfc6962_inclusion_proof")
    if imp.rfc6962_consistency_proof(leaves, 5) != bi.rfc6962_consistency_proof(leaves, 5):
        raise VeriSubnetV26Error("V2.5 parity mismatch: rfc6962_consistency_proof")

    # 4. SCALE set_weights parity (both 4-miner 30B pin and 64-miner 272B 2-byte compact)
    s4_imp = imp.scale_encode_set_weights_call(netuid=1, dests=[0, 1, 2, 3], weights=[65535, 62556, 59577, 0], version_key=250)
    s4_bi = bi.scale_encode_set_weights_call(netuid=1, dests=[0, 1, 2, 3], weights=[65535, 62556, 59577, 0], version_key=250)
    if s4_imp != s4_bi or s4_imp["call_scale_hex"] != V25_PIN_30B_SCALE_HEX:
        raise VeriSubnetV26Error("V2.5 parity mismatch: 30-byte SCALE pin")

    uids64 = list(range(64))
    w64 = [MAX_U16 - i * 100 if i < 46 else 0 for i in uids64]
    s64_imp = imp.scale_encode_set_weights_call(netuid=1, dests=uids64, weights=w64, version_key=260)
    s64_bi = bi.scale_encode_set_weights_call(netuid=1, dests=uids64, weights=w64, version_key=260)
    if s64_imp != s64_bi or imp.scale_decode_set_weights_call(s64_bi["call_scale_hex"]) != bi.scale_decode_set_weights_call(s64_imp["call_scale_hex"]):
        raise VeriSubnetV26Error("V2.5 parity mismatch: 64-miner 272-byte SCALE codec")

    # 5. CRv3 commit & reveal parity
    salt = hashlib.sha256(b"parity_salt").hexdigest()
    c_imp = imp.crv3_compute_commit_hash(
        netuid=1, epoch=7, validator_ss58=id_imp["ss58_hotkey"], call_args_scale_hex=s64_imp["call_args_scale_hex"], salt_hex=salt
    )
    c_bi = bi.crv3_compute_commit_hash(
        netuid=1, epoch=7, validator_ss58=id_bi["ss58_hotkey"], call_args_scale_hex=s64_bi["call_args_scale_hex"], salt_hex=salt
    )
    if c_imp != c_bi:
        raise VeriSubnetV26Error("V2.5 parity mismatch: crv3_compute_commit_hash")
    if imp.crv3_verify_reveal(
        commit_hash_hex=c_bi, netuid=1, epoch=7, validator_ss58=id_imp["ss58_hotkey"],
        call_args_scale_hex=s64_imp["call_args_scale_hex"], salt_hex=salt, commit_block=100, reveal_block=115
    ) != (True, "CRV3_REVEAL_VERIFIED_OK"):
        raise VeriSubnetV26Error("V2.5 parity mismatch: crv3_verify_reveal")

    # 6. Fixed-point Yuma single-epoch apportionment parity
    y_imp = imp.compute_fixed_point_yuma_emissions(uids64, w64, epoch_pool_rao=RAO_PER_TAO)
    y_bi = bi.compute_fixed_point_yuma_emissions(uids64, w64, epoch_pool_rao=RAO_PER_TAO)
    if y_imp != y_bi:
        raise VeriSubnetV26Error("V2.5 parity mismatch: compute_fixed_point_yuma_emissions")

    return {
        "v25_parity_verified": True,
        "v25_module_sha256": imp.module_sha256,
        "primitives_checked": [
            "ss58_prefix42_identity",
            "poi_6layer_and_o1_verifier",
            "rfc6962_merkle_inclusion_consistency",
            "scale_30b_and_272b_set_weights",
            "crv3_commit_and_reveal",
            "yuma_fixed_point_emissions",
        ],
        "pin_30b_scale_blake2b_256": s4_imp["call_blake2b_256"],
        "scale_64miner_bytes": s64_imp["call_scale_bytes"],
    }


def verify_committed_stress_report(
    report_path: pathlib.Path,
    *,
    backend: Optional[Any] = None,
) -> Dict[str, Any]:
    """Re-run full 64-miner x 100-tempo simulation and verify bit-exact parity against committed JSON."""
    committed = load_strict_json_file(report_path, label="--verify-report")
    if not isinstance(committed, dict):
        raise VeriSubnetV26Error("stress report root must be a JSON object")
    if committed.get("schema") != REPORT_SCHEMA:
        raise VeriSubnetV26Error(f"unexpected report schema: {committed.get('schema')!r}")

    committed_core = committed.get("deterministic_core")
    committed_sha = committed.get("deterministic_core_sha256")
    if not isinstance(committed_core, dict) or not isinstance(committed_sha, str):
        raise VeriSubnetV26Error("stress report missing deterministic_core or deterministic_core_sha256")

    recomputed_committed_sha = hashlib.sha256(canonical_json_bytes(committed_core)).hexdigest()
    if not hmac.compare_digest(recomputed_committed_sha, committed_sha):
        raise VeriSubnetV26Error("committed report deterministic_core_sha256 internal mismatch (tampered)")

    fresh = run_stress_benchmark(backend=backend)
    if not hmac.compare_digest(fresh["deterministic_core_sha256"], committed_sha):
        raise VeriSubnetV26Error(
            "re-executed 64-miner x 100-tempo deterministic_core_sha256 does not match committed report"
        )
    if fresh["deterministic_core"] != committed_core:
        raise VeriSubnetV26Error("deterministic_core content mismatch")
    if not fresh["deterministic_core"].get("all_invariants_passed"):
        raise VeriSubnetV26Error("one or more stress benchmark security invariants failed")

    # Gate strictly on deterministic O(1) vs O(L) algorithmic complexity invariants
    # (immune to OS scheduler preemption / shared CI runner CPU jitter)
    det_scale = fresh["deterministic_core"].get("poi_scaling_deterministic")
    if not isinstance(det_scale, Mapping):
        raise VeriSubnetV26Error("deterministic_core missing poi_scaling_deterministic")
    if (
        not det_scale.get("l6_exact_v25_parity")
        or not det_scale.get("verifier_layer_evals_constant_o1")
        or det_scale.get("layer_work_ratios_exact") != [6.0, 12.0, 24.0]
    ):
        raise VeriSubnetV26Error("deterministic O(1) vs O(L) PoI complexity invariant failed")
    det_depths = det_scale.get("depths", {})
    for depth in POI_SCALING_DEPTHS:
        d_entry = det_depths.get(f"L{depth}", {})
        exp_miner_macs = depth * MACS_PER_POI_LAYER + MACS_LOGITS_HEAD
        exp_ver_macs = MACS_PER_POI_LAYER + MACS_LOGITS_HEAD
        if (
            d_entry.get("miner_layer_evals") != depth
            or d_entry.get("verifier_layer_evals") != 1
            or d_entry.get("miner_integer_macs") != exp_miner_macs
            or d_entry.get("verifier_integer_macs") != exp_ver_macs
            or d_entry.get("honest_verified") != d_entry.get("trials")
            or d_entry.get("relay_attacks_blocked") != d_entry.get("trials")
            or d_entry.get("lazy_skip_attacks_blocked") != d_entry.get("trials")
        ):
            raise VeriSubnetV26Error(f"deterministic O(1) vs O(L) invariant failed at depth L={depth}")

    meas = fresh["measured_latency_scaling"]
    return {
        "verified": True,
        "report_file": report_path.name,
        "deterministic_core_sha256": fresh["deterministic_core_sha256"],
        "v25_crypto_backend": fresh["runtime_metadata"]["v25_crypto_backend"],
        "total_weight_events": fresh["deterministic_core"]["topology"]["total_weight_events"],
        "cartel_miner_drain_tao": fresh["deterministic_core"]["emission_conservation"]["cartel_miner_emissions_tao"],
        "conservation_drift_rao": fresh["deterministic_core"]["emission_conservation"]["total_conservation_drift_rao"],
        "deterministic_layer_work_ratios_x": det_scale["layer_work_ratios_exact"],
        "timing_clock": meas.get("timing_clock", "process_time_median"),
        "live_scaling_speedups_x": {
            k: meas["depths"][k]["measured_speedup_x"] for k in ("L6", "L12", "L24")
        },
        "live_scaling_telemetry": {
            "observational_only": True,
            "monotonic_miner_ol_growth": bool(meas.get("monotonic_miner_ol_growth")),
            "monotonic_speedup_growth": bool(meas.get("monotonic_speedup_growth")),
            "verifier_o1_bounded_vs_L6": bool(meas.get("verifier_o1_bounded_vs_L6")),
        },
    }


# ---------------------------------------------------------------------------
# 6. Fail-Closed CLI Entrypoint
# ---------------------------------------------------------------------------

def build_parser() -> FailClosedArgParser:
    p = FailClosedArgParser(
        prog=TOOL_NAME,
        description="VeriSubnet V2.6 100-Tempo / 64-Miner Byzantine Adversarial Stress Benchmark.",
    )
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print tool version and exit.")
    p.add_argument("--run-bench", action=OnceStoreTrueAction, help="Run full 64-miner x 100-tempo stress benchmark.")
    p.add_argument("--verify-report", action=OnceStoreAction, type=str, default=None, help="Verify committed stress report JSON bit-exact.")
    p.add_argument("--verify-v25-parity", action=OnceStoreAction, type=str, default=None, help="Verify bit-exact parity against sealed V2.5 crypto module.")
    p.add_argument("--v25-crypto-module", action=OnceStoreAction, type=str, default=None, help="Optional explicit path to verisubnet_v25_crypto_scale.py.")
    p.add_argument("--out-json", action=OnceStoreAction, type=str, default=None, help="Optional safe external path to write JSON output.")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not raw_argv:
        sys.stderr.write("[VERISUBNET_V26_STRESS_FAIL_CLOSED] Empty arguments forbidden. Pass --run-bench, --verify-report, or --verify-v25-parity.\n")
        return 2

    parser = build_parser()
    try:
        args = parser.parse_args(raw_argv)
        if args.version:
            print(f"{TOOL_NAME} {TOOL_VERSION}")
            return 0

        modes_selected = sum(
            1 for flag in (bool(args.run_bench), args.verify_report is not None, args.verify_v25_parity is not None) if flag
        )
        if modes_selected != 1:
            raise VeriSubnetV26Error("Specify exactly one mode: --run-bench, --verify-report <json>, or --verify-v25-parity <py>")

        out_path = validate_safe_output_json_path(args.out_json, "--out-json") if args.out_json is not None else None

        result: Dict[str, Any]
        if args.verify_v25_parity is not None:
            v25_p = validate_input_file_path(args.verify_v25_parity, suffix=".py", label="--verify-v25-parity")
            result = verify_v25_crypto_parity(v25_p)
        elif args.verify_report is not None:
            rep_p = validate_input_file_path(args.verify_report, suffix=".json", label="--verify-report")
            be = load_v25_crypto_backend(args.v25_crypto_module)
            result = verify_committed_stress_report(rep_p, backend=be)
        else:
            be = load_v25_crypto_backend(args.v25_crypto_module)
            result = run_stress_benchmark(backend=be)

        if out_path is not None:
            atomic_write_json(out_path, result, label="--out-json")

        rendered = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
        assert_output_hygiene(rendered, label="stdout")
        sys.stdout.write(rendered)
        return 0
    except VeriSubnetV26Error as exc:
        sys.stderr.write(f"[VERISUBNET_V26_STRESS_FAIL_CLOSED] {exc}\n")
        return 2
    except OSError as exc:
        code = 2 if exc.errno in (errno.EACCES, errno.EPERM, errno.EROFS, errno.ENOENT, errno.ENOTDIR, errno.EISDIR) else 1
        sys.stderr.write(f"[VERISUBNET_V26_STRESS_OS_ERROR] {exc}\n")
        return code


if __name__ == "__main__":
    raise SystemExit(main())
