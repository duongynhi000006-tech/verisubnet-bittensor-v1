#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""VeriSubnet V2.5 -- Zero-Dependency SS58-42, Quantized PoI, RFC-6962, CRv3, Yuma & Substrate SCALE Codec."""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import errno
import hashlib
import hmac
import json
import math
import os
import pathlib
import re
import stat
import struct
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

STAGE_ROOT = pathlib.Path(__file__).resolve().parent.parent

# Cryptographic & Consensus Constants
SS58_PREFIX_SUBSTRATE = 42
SS58_CHECKSUM_PREFIX = b"SS58PRE"
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_MAP = {ch: idx for idx, ch in enumerate(BASE58_ALPHABET)}

POI_NUM_LAYERS = 6
POI_D_MODEL = 16
POI_D_FF = 32
POI_SEQ_LEN = 4
POI_LOGIT_DIM = 8
POI_INT_MOD = 65521  # prime modulus for deterministic bounded int32/int64 quantized activations

MAX_U16 = 65535
KAPPA_U16_STRICT = 32768  # 0x8000 = 50.000763% strict majority boundary
RAO_PER_TAO = 1_000_000_000

DEFAULT_SUBTENSOR_PALLET_INDEX = 7
DEFAULT_SET_WEIGHTS_CALL_INDEX = 0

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


class VeriSubnetV25Error(ValueError):
    """Fail-closed protocol, SCALE, crypto, or path security error (CLI exit 2)."""


# ---------------------------------------------------------------------------
# 1. Fail-Closed Filesystem, Strict JSON & OPSEC Guards
# ---------------------------------------------------------------------------

def _check_raw_path(raw: str, label: str) -> pathlib.Path:
    if not isinstance(raw, str) or not raw:
        raise VeriSubnetV25Error(f"{label}: empty path rejected")
    if raw != raw.strip():
        raise VeriSubnetV25Error(f"{label}: leading or trailing whitespace rejected")
    if raw.startswith(("//", "\\\\", "/\\", "\\/")) or raw.replace("\\", "/").startswith("//"):
        raise VeriSubnetV25Error(f"{label}: UNC or double-slash path rejected")
    if raw.startswith(("\\\\?\\", "//?/", "\\\\.\\", "//./")):
        raise VeriSubnetV25Error(f"{label}: device prefix rejected")
    for ch in raw:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise VeriSubnetV25Error(f"{label}: control character 0x{code:02X} rejected")
    try:
        raw.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VeriSubnetV25Error(f"{label}: non-ASCII path rejected") from exc
    if ".." in raw.replace("\\", "/").split("/"):
        raise VeriSubnetV25Error(f"{label}: parent traversal '..' rejected")
    p = pathlib.Path(raw)
    if ".." in p.parts:
        raise VeriSubnetV25Error(f"{label}: parent traversal '..' rejected")
    for part in p.parts:
        if part and part != part.strip():
            raise VeriSubnetV25Error(f"{label}: whitespace-padded component rejected")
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
                raise VeriSubnetV25Error(f"{label}: cannot stat path ({exc})") from exc
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                raise VeriSubnetV25Error(f"{label}: symlink rejected along path")
            if (
                stat.S_ISFIFO(mode)
                or stat.S_ISCHR(mode)
                or stat.S_ISBLK(mode)
                or stat.S_ISSOCK(mode)
            ):
                raise VeriSubnetV25Error(f"{label}: special device or FIFO rejected")
            if is_leaf and expect_file and not stat.S_ISREG(mode):
                raise VeriSubnetV25Error(f"{label}: target must be a regular file")
            if not is_leaf and not stat.S_ISDIR(mode):
                raise VeriSubnetV25Error(f"{label}: non-directory ancestor rejected")
        elif is_leaf and must_exist:
            raise VeriSubnetV25Error(f"{label}: file not found ({p_abs.name})")


def check_restricted_output_segments(path: pathlib.Path, label: str) -> None:
    for seg in path.parts:
        if seg in ("", "/", "\\"):
            continue
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetV25Error(
                    f"{label}: restricted sensitive path token '{tok}' blocked ({seg!r})"
                )
        for pfx in SECRET_DOT_PREFIXES:
            if low == pfx or low.startswith(pfx + ".") or low.startswith(pfx + "_"):
                raise VeriSubnetV25Error(f"{label}: secret dotfile path segment blocked ({seg!r})")
        for ext in SECRET_EXTS:
            if low.endswith(ext):
                raise VeriSubnetV25Error(f"{label}: secret file extension blocked ({seg!r})")


def validate_safe_output_json_path(raw: str, label: str = "--out-json") -> pathlib.Path:
    p = _check_raw_path(raw, label)
    if p.suffix.lower() != ".json":
        raise VeriSubnetV25Error(f"{label}: output path must end with .json")
    check_restricted_output_segments(p, label)
    p_abs = pathlib.Path(os.path.abspath(str(p)))
    check_restricted_output_segments(p_abs, label)
    _assert_no_symlinks_or_specials(p_abs, label, expect_file=True, must_exist=False)

    norm = p_abs.as_posix().rstrip("/")
    for pref in PROTECTED_SYSTEM_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            raise VeriSubnetV25Error(f"{label}: protected system directory rejected ({pref})")
    resolved = p_abs.resolve()
    sr = STAGE_ROOT.resolve()
    if resolved == sr or sr in resolved.parents:
        raise VeriSubnetV25Error(f"{label}: writes inside immutable stage root forbidden")
    for anc in (resolved, *resolved.parents):
        low = anc.name.lower()
        if low in PROTECTED_DIR_EXACT or any(low.endswith(s) for s in PROTECTED_DIR_SUFFIXES):
            raise VeriSubnetV25Error(f"{label}: writes inside protected directory '{low}' forbidden")
    return p_abs


def validate_input_json_path(raw: str, label: str = "--verify-receipt") -> pathlib.Path:
    p = _check_raw_path(raw, label)
    if p.suffix.lower() != ".json":
        raise VeriSubnetV25Error(f"{label}: input must end with .json")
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
        raise VeriSubnetV25Error(f"{label}: cannot open regular file ({exc.strerror or exc})") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise VeriSubnetV25Error(f"{label}: not a regular file")
        if st.st_size > max_bytes:
            raise VeriSubnetV25Error(f"{label}: exceeds max_bytes={max_bytes}")
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise VeriSubnetV25Error(f"{label}: stream exceeded max_bytes={max_bytes}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def strict_json_loads(text: str, *, label: str) -> Any:
    def _reject_dup_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise VeriSubnetV25Error(f"{label}: duplicate JSON key rejected ({k!r})")
            out[k] = v
        return out

    def _reject_nonfinite(tok: str) -> Any:
        raise VeriSubnetV25Error(f"{label}: non-finite JSON token rejected ({tok!r})")

    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_dup_keys,
            parse_constant=_reject_nonfinite,
        )
    except VeriSubnetV25Error:
        raise
    except (ValueError, RecursionError, OverflowError) as exc:
        raise VeriSubnetV25Error(f"{label}: strict JSON parse failed ({exc})") from exc


def load_strict_json_file(path: pathlib.Path, *, max_bytes: int = 8 * 1024 * 1024, label: str) -> Any:
    raw = read_regular_file_bytes(path, max_bytes=max_bytes, label=label)
    if b"\x00" in raw or b"\r" in raw:
        raise VeriSubnetV25Error(f"{label}: NUL or CR bytes rejected")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise VeriSubnetV25Error(f"{label}: non-ASCII bytes rejected") from exc
    return strict_json_loads(text, label=label)


def assert_output_hygiene(text: str, *, label: str) -> None:
    if "\x00" in text or "\r" in text:
        raise VeriSubnetV25Error(f"{label}: output contains NUL or CR")
    try:
        text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VeriSubnetV25Error(f"{label}: output contains non-ASCII character") from exc
    for pname, rx in OPSEC_OUTPUT_PATTERNS:
        if rx.search(text):
            raise VeriSubnetV25Error(f"{label}: output failed OPSEC hygiene ({pname})")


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
# 2. SS58 Prefix-42 Identity Codec (Substrate BLAKE2b-512 Checksum)
# ---------------------------------------------------------------------------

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


def base58_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise VeriSubnetV25Error("base58: empty input")
    num = 0
    for ch in text:
        val = BASE58_MAP.get(ch)
        if val is None:
            raise VeriSubnetV25Error(f"base58: invalid character {ch!r}")
        num = num * 58 + val
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    leading_zeros = 0
    for ch in text:
        if ch == "1":
            leading_zeros += 1
        else:
            break
    return (b"\x00" * leading_zeros) + raw


def ss58_encode_account_id(pubkey32: bytes, prefix: int = SS58_PREFIX_SUBSTRATE) -> str:
    if not isinstance(pubkey32, (bytes, bytearray)) or len(pubkey32) != 32:
        raise VeriSubnetV25Error("ss58: pubkey must be exactly 32 bytes")
    if prefix < 0 or prefix > 63:
        raise VeriSubnetV25Error(f"ss58: unsupported simple prefix {prefix}")
    payload = bytes([prefix]) + bytes(pubkey32)
    chk = hashlib.blake2b(SS58_CHECKSUM_PREFIX + payload, digest_size=64).digest()[:2]
    return base58_encode(payload + chk)


def ss58_decode_account_id(address: str, expected_prefix: int = SS58_PREFIX_SUBSTRATE) -> bytes:
    raw = base58_decode(address)
    if len(raw) != 35:
        raise VeriSubnetV25Error(f"ss58: expected 35 bytes, got {len(raw)}")
    if raw[0] != expected_prefix:
        raise VeriSubnetV25Error(f"ss58: prefix mismatch ({raw[0]} != {expected_prefix})")
    payload = raw[:33]
    chk_got = raw[33:35]
    chk_exp = hashlib.blake2b(SS58_CHECKSUM_PREFIX + payload, digest_size=64).digest()[:2]
    if not hmac.compare_digest(chk_got, chk_exp):
        raise VeriSubnetV25Error("ss58: BLAKE2b checksum mismatch")
    return raw[1:33]


def derive_node_identity(label: str, seed: str = "verisubnet-v25-localnet") -> Dict[str, str]:
    """Derive deterministic test SS58-42 hotkey + HMAC auth secret for local loopback nodes."""
    pub32 = hashlib.blake2b(f"VS25_PUB|{seed}|{label}".encode("ascii"), digest_size=32).digest()
    auth32 = hashlib.blake2b(f"VS25_AUTH|{seed}|{label}".encode("ascii"), digest_size=32).digest()
    return {
        "label": label,
        "pubkey_hex": pub32.hex(),
        "ss58_hotkey": ss58_encode_account_id(pub32, SS58_PREFIX_SUBSTRATE),
        "auth_secret_hex": auth32.hex(),
    }


def sign_envelope(secret_hex: str, domain: str, canonical_body: bytes) -> str:
    sec = bytes.fromhex(secret_hex)
    return hmac.new(sec, domain.encode("ascii") + b"|" + canonical_body, hashlib.sha256).hexdigest()


def verify_envelope(secret_hex: str, domain: str, canonical_body: bytes, sig_hex: str) -> bool:
    if not isinstance(sig_hex, str) or len(sig_hex) != 64:
        return False
    expected = sign_envelope(secret_hex, domain, canonical_body)
    return hmac.compare_digest(expected, sig_hex)


# ---------------------------------------------------------------------------
# 3. Deterministic 6-Layer Quantized Transformer PoI + O(1) Fiat-Shamir Spot-Check
# ---------------------------------------------------------------------------

def _hash_bytes(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def _pack_i32_vec(vec: Sequence[int]) -> bytes:
    return struct.pack(f"<{len(vec)}i", *(int(x) for x in vec))


def _derive_layer_weights(layer_idx: int) -> Tuple[List[List[int]], List[List[int]], List[List[int]]]:
    """Deterministic integer weights (W_att: D x D, W_gate: D_FF x D, W_down: D x D_FF)."""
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


_LAYER_WEIGHT_CACHE: Dict[int, Tuple[List[List[int]], List[List[int]], List[List[int]]]] = {
    layer_i: _derive_layer_weights(layer_i) for layer_i in range(1, POI_NUM_LAYERS + 1)
}
_HEAD_WEIGHTS: List[List[int]] = [
    [(b % 13) - 6 for b in hashlib.blake2b(f"VS25_HEAD|{r}".encode("ascii"), digest_size=POI_D_MODEL).digest()]
    for r in range(POI_LOGIT_DIM)
]


def _center_mod(val: int) -> int:
    r = val % POI_INT_MOD
    return r - POI_INT_MOD if r > (POI_INT_MOD // 2) else r


def compute_h0_commitment(prompt_tokens: Sequence[int], challenge_nonce: str, miner_ss58: str) -> bytes:
    tok_bytes = _pack_i32_vec(prompt_tokens)
    return _hash_bytes(
        b"VS25_H0|",
        challenge_nonce.encode("ascii"),
        b"|",
        miner_ss58.encode("ascii"),
        b"|",
        tok_bytes,
    )


def compute_initial_state(prompt_tokens: Sequence[int], h0: bytes) -> List[int]:
    """Initial flattened (POI_SEQ_LEN * POI_D_MODEL) int32 quantized token embedding."""
    if len(prompt_tokens) != POI_SEQ_LEN:
        raise VeriSubnetV25Error(f"poi: expected {POI_SEQ_LEN} prompt tokens, got {len(prompt_tokens)}")
    state: List[int] = []
    for t_idx, tok in enumerate(prompt_tokens):
        seed = _hash_bytes(b"VS25_EMB|", h0, struct.pack("<ii", t_idx, int(tok)))
        for d in range(POI_D_MODEL):
            v = ((seed[d % len(seed)] * 17 + int(tok) * (d + 3) + t_idx * 31) % 511) - 255
            state.append(v)
    return state


def execute_single_poi_layer(
    state_in: Sequence[int],
    prev_hash: bytes,
    layer_idx: int,
    miner_ss58: str,
) -> Tuple[List[int], bytes]:
    """Execute exactly ONE bit-exact quantized MHA + SwiGLU layer bound to (prev_hash, layer_idx, miner_ss58)."""
    if layer_idx < 1 or layer_idx > POI_NUM_LAYERS:
        raise VeriSubnetV25Error(f"poi: invalid layer_idx {layer_idx}")
    if len(state_in) != POI_SEQ_LEN * POI_D_MODEL:
        raise VeriSubnetV25Error("poi: invalid hidden state length")

    salt_l = _hash_bytes(
        b"VS25_SALT|", prev_hash, bytes([layer_idx]), b"|", miner_ss58.encode("ascii")
    )
    salt_bias = [(salt_l[d % len(salt_l)] % 19) - 9 for d in range(POI_D_MODEL)]
    w_att, w_gate, w_down = _LAYER_WEIGHT_CACHE[layer_idx]

    # Reshape into [SEQ_LEN][D_MODEL]
    rows = [list(state_in[t * POI_D_MODEL : (t + 1) * POI_D_MODEL]) for t in range(POI_SEQ_LEN)]

    # 1. Integer Multi-Head Self-Attention mix (4 heads x 4 dims) + Residual
    att_rows: List[List[int]] = []
    for t in range(POI_SEQ_LEN):
        proj = [
            sum(w_att[o][j] * rows[t][j] for j in range(POI_D_MODEL)) // 8 + salt_bias[o]
            for o in range(POI_D_MODEL)
        ]
        # Causal context mix across tokens 0..t
        mixed = [0] * POI_D_MODEL
        for s in range(t + 1):
            score = sum(proj[d] * rows[s][d] for d in range(POI_D_MODEL))
            weight = 1 + (abs(score) % 7)
            for d in range(POI_D_MODEL):
                mixed[d] += weight * rows[s][d]
        denom = max(1, (t + 1) * 4)
        att_rows.append([_center_mod(rows[t][d] + (mixed[d] // denom)) for d in range(POI_D_MODEL)])

    # 2. Integer SwiGLU-style FFN + Residual
    state_out: List[int] = []
    for t in range(POI_SEQ_LEN):
        x = att_rows[t]
        hidden: List[int] = []
        for f in range(POI_D_FF):
            g_val = sum(w_gate[f][j] * x[j] for j in range(POI_D_MODEL)) // 16
            # Integer SiLU-like smooth positive gate: max(0, g_val) * (g_val + 64) // 128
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


def derive_fiat_shamir_layer(h_chain: Sequence[bytes], logits_sha: bytes) -> int:
    if len(h_chain) != POI_NUM_LAYERS + 1:
        raise VeriSubnetV25Error("poi: h_chain length mismatch for Fiat-Shamir challenge")
    digest = _hash_bytes(b"VS25_FS|", b"".join(h_chain), logits_sha)
    return 1 + (digest[0] % POI_NUM_LAYERS)


def miner_execute_full_poi(
    prompt_tokens: Sequence[int],
    challenge_nonce: str,
    miner_ss58: str,
    *,
    lazy_skip_layer: Optional[int] = None,
    lazy_skip_all: bool = False,
    tamper_logits: bool = False,
) -> Dict[str, Any]:
    """Full 6-layer quantized PoI execution returning commitments, logits, and O(1) Fiat-Shamir slice."""
    h0 = compute_h0_commitment(prompt_tokens, challenge_nonce, miner_ss58)
    states: List[List[int]] = [compute_initial_state(prompt_tokens, h0)]
    hashes: List[bytes] = [h0]

    for layer_idx in range(1, POI_NUM_LAYERS + 1):
        if lazy_skip_all or (lazy_skip_layer is not None and layer_idx == lazy_skip_layer):
            # Dishonest lazy miner skips actual layer math and copies previous state
            st_l = list(states[-1])
            h_l = _hash_bytes(b"VS25_LAYER|", bytes([layer_idx]), hashes[-1], _pack_i32_vec(st_l))
        else:
            st_l, h_l = execute_single_poi_layer(states[-1], hashes[-1], layer_idx, miner_ss58)
        states.append(st_l)
        hashes.append(h_l)

    logits, logits_sha = compute_logits_and_digest(states[-1], hashes[-1])
    if tamper_logits:
        logits = [logits[0] + 1337] + logits[1:]

    spot_layer = derive_fiat_shamir_layer(hashes, logits_sha)
    return {
        "miner_ss58": miner_ss58,
        "challenge_nonce": challenge_nonce,
        "h_chain_hex": [h.hex() for h in hashes],
        "logits": logits,
        "logits_sha256": logits_sha.hex(),
        "fiat_shamir_layer": spot_layer,
        "spot_state_in": states[spot_layer - 1],
        "spot_state_out": states[spot_layer],
        "final_state": states[-1],
    }


def validator_verify_poi_o1(
    *,
    prompt_tokens: Sequence[int],
    challenge_nonce: str,
    expected_miner_ss58: str,
    proof: Mapping[str, Any],
) -> Tuple[bool, str]:
    """O(1) single-layer Fiat-Shamir PoI + anti-relay hotkey commitment verifier."""
    if not isinstance(proof, Mapping):
        return False, "INVALID_PROOF_OBJECT"
    if str(proof.get("challenge_nonce", "")) != challenge_nonce:
        return False, "CHALLENGE_NONCE_MISMATCH"
    if str(proof.get("miner_ss58", "")) != expected_miner_ss58:
        return False, "MINER_SS58_HEADER_MISMATCH"

    h_chain_hex = proof.get("h_chain_hex")
    if not isinstance(h_chain_hex, list) or len(h_chain_hex) != POI_NUM_LAYERS + 1:
        return False, "INVALID_H_CHAIN_LEN"
    try:
        h_chain = [bytes.fromhex(str(x)) for x in h_chain_hex]
    except ValueError:
        return False, "INVALID_H_CHAIN_HEX"
    if any(len(h) != 32 for h in h_chain):
        return False, "INVALID_H_CHAIN_DIGEST_SIZE"

    # 1. Hotkey-bound H_0 check blocks relay/copycat attacks 100% deterministically
    exp_h0 = compute_h0_commitment(prompt_tokens, challenge_nonce, expected_miner_ss58)
    if not hmac.compare_digest(h_chain[0], exp_h0):
        return False, "HOTKEY_INPUT_MERKLE_MISMATCH_RELAY_BLOCKED"

    # 2. Final state commitment binding + logits head commitment binding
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
        b"VS25_LAYER|", bytes([POI_NUM_LAYERS]), h_chain[-2], _pack_i32_vec(final_state_ints)
    )
    if not hmac.compare_digest(h_chain[-1], exp_h_final):
        return False, "FINAL_STATE_COMMITMENT_MISMATCH"
    try:
        exp_logits, exp_logits_sha = compute_logits_and_digest(final_state_ints, h_chain[-1])
    except (TypeError, ValueError):
        return False, "INVALID_LOGITS_COMPUTATION"
    if [int(x) for x in logits] != exp_logits or not hmac.compare_digest(
        str(proof.get("logits_sha256", "")), exp_logits_sha.hex()
    ):
        return False, "LOGITS_HEAD_MISMATCH"

    # 3. Fiat-Shamir O(1) single-layer spot-check bound to FULL h_chain[0..6] || logits_sha
    exp_layer = derive_fiat_shamir_layer(h_chain, exp_logits_sha)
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
        exp_init = compute_initial_state(prompt_tokens, exp_h0)
        if spot_in_ints != exp_init:
            return False, "POI_INITIAL_STATE_MISMATCH"
    else:
        exp_prev_commit = _hash_bytes(
            b"VS25_LAYER|", bytes([exp_layer - 1]), h_chain[exp_layer - 2], _pack_i32_vec(spot_in_ints)
        )
        if not hmac.compare_digest(h_chain[exp_layer - 1], exp_prev_commit):
            return False, "POI_INPUT_STATE_COMMITMENT_MISMATCH"
    if exp_layer == POI_NUM_LAYERS:
        if spot_out_ints != final_state_ints:
            return False, "POI_FINAL_STATE_MISMATCH"

    replayed_out, replayed_hl = execute_single_poi_layer(
        spot_in_ints, h_chain[exp_layer - 1], exp_layer, expected_miner_ss58
    )
    if replayed_out != spot_out_ints or not hmac.compare_digest(replayed_hl, h_chain[exp_layer]):
        return False, "POI_LAYER_COMMITMENT_MISMATCH"

    return True, "POI_O1_VERIFIED_OK"


# ---------------------------------------------------------------------------
# 4. RFC-6962 Merkle Transparency Log (0x00 Leaf / 0x01 Interior)
# ---------------------------------------------------------------------------

def rfc6962_leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def rfc6962_merkle_root(leaves: Sequence[bytes]) -> bytes:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return rfc6962_leaf_hash(leaves[0])
    k = _largest_power_of_two_less_than(n)
    return rfc6962_node_hash(rfc6962_merkle_root(leaves[:k]), rfc6962_merkle_root(leaves[k:]))


def rfc6962_inclusion_proof(leaves: Sequence[bytes], index: int) -> List[str]:
    n = len(leaves)
    if index < 0 or index >= n:
        raise VeriSubnetV25Error(f"rfc6962: index {index} out of range for size {n}")

    def _path(m: int, sub: Sequence[bytes]) -> List[bytes]:
        sz = len(sub)
        if sz == 1:
            return []
        k = _largest_power_of_two_less_than(sz)
        if m < k:
            return _path(m, sub[:k]) + [rfc6962_merkle_root(sub[k:])]
        return _path(m - k, sub[k:]) + [rfc6962_merkle_root(sub[:k])]

    return [h.hex() for h in _path(index, leaves)]


def rfc6962_verify_inclusion_proof(
    leaf_data: bytes, index: int, tree_size: int, proof_hex: Sequence[str], expected_root_hex: str
) -> bool:
    if tree_size <= 0 or index < 0 or index >= tree_size:
        return False
    fn = index
    sn = tree_size - 1
    r = rfc6962_leaf_hash(leaf_data)
    try:
        proof = [bytes.fromhex(x) for x in proof_hex]
    except ValueError:
        return False
    for p in proof:
        if len(p) != 32 or sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = rfc6962_node_hash(p, r)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = rfc6962_node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and hmac.compare_digest(r.hex(), expected_root_hex)


def rfc6962_consistency_proof(leaves: Sequence[bytes], old_size: int) -> List[str]:
    new_size = len(leaves)
    if old_size <= 0 or old_size > new_size:
        raise VeriSubnetV25Error(f"rfc6962: invalid consistency sizes {old_size} -> {new_size}")
    if old_size == new_size:
        return []

    def _subproof(m: int, sub: Sequence[bytes], b: bool) -> List[bytes]:
        n = len(sub)
        if m == n:
            return [] if b else [rfc6962_merkle_root(sub)]
        k = _largest_power_of_two_less_than(n)
        if m <= k:
            return _subproof(m, sub[:k], b) + [rfc6962_merkle_root(sub[k:])]
        return _subproof(m - k, sub[k:], False) + [rfc6962_merkle_root(sub[:k])]

    return [h.hex() for h in _subproof(old_size, leaves, True)]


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
            fr = rfc6962_node_hash(c, fr)
            sr = rfc6962_node_hash(c, sr)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = rfc6962_node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return (
        sn == 0
        and hmac.compare_digest(fr.hex(), old_root_hex)
        and hmac.compare_digest(sr.hex(), new_root_hex)
    )


# ---------------------------------------------------------------------------
# 5. Substrate SCALE Codec for SubtensorModule.set_weights(netuid, dests, weights, version_key)
# ---------------------------------------------------------------------------

def scale_encode_compact_u32(val: int) -> bytes:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > 0xFFFFFFFF:
        raise VeriSubnetV25Error(f"scale_compact: value out of u32 range ({val!r})")
    if val < 64:
        return bytes([val << 2])
    if val < 16384:
        return struct.pack("<H", (val << 2) | 0x01)
    if val < 1073741824:
        return struct.pack("<I", (val << 2) | 0x02)
    raw = val.to_bytes(4, "little")
    return bytes([((len(raw) - 4) << 2) | 0x03]) + raw


def scale_decode_compact_u32(data: bytes, offset: int = 0) -> Tuple[int, int]:
    if offset >= len(data):
        raise VeriSubnetV25Error("scale_compact: unexpected EOF")
    b0 = data[offset]
    mode = b0 & 0x03
    if mode == 0:
        return b0 >> 2, offset + 1
    if mode == 1:
        if offset + 2 > len(data):
            raise VeriSubnetV25Error("scale_compact: truncated 2-byte compact")
        val = struct.unpack_from("<H", data, offset)[0] >> 2
        if val < 64:
            raise VeriSubnetV25Error("scale_compact: non-canonical 2-byte encoding")
        return val, offset + 2
    if mode == 2:
        if offset + 4 > len(data):
            raise VeriSubnetV25Error("scale_compact: truncated 4-byte compact")
        val = struct.unpack_from("<I", data, offset)[0] >> 2
        if val < 16384:
            raise VeriSubnetV25Error("scale_compact: non-canonical 4-byte encoding")
        return val, offset + 4
    byte_len = (b0 >> 2) + 4
    if offset + 1 + byte_len > len(data):
        raise VeriSubnetV25Error("scale_compact: truncated big-int compact")
    val = int.from_bytes(data[offset + 1 : offset + 1 + byte_len], "little")
    if val < 1073741824 or val > 0xFFFFFFFF:
        raise VeriSubnetV25Error("scale_compact: non-canonical or out-of-range big-int compact")
    return val, offset + 1 + byte_len


def normalize_weights_to_u16(uids: Sequence[int], raw_scores: Sequence[float]) -> Tuple[List[int], List[int]]:
    """Bittensor-compatible MAX_U16=65535 integer normalization preserving exact 0 for slashed miners."""
    if len(uids) != len(raw_scores) or not uids:
        raise VeriSubnetV25Error("weights: non-empty matching uids and scores required")
    if len(set(uids)) != len(uids):
        raise VeriSubnetV25Error("weights: duplicate UIDs rejected")
    clean_uids: List[int] = []
    clean_scores: List[float] = []
    for u, s in zip(uids, raw_scores):
        if isinstance(u, bool) or not isinstance(u, int) or u < 0 or u > MAX_U16:
            raise VeriSubnetV25Error(f"weights: invalid u16 uid {u!r}")
        if isinstance(s, bool) or not isinstance(s, (int, float)) or not math.isfinite(float(s)) or float(s) < 0.0:
            raise VeriSubnetV25Error(f"weights: invalid score {s!r}")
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


def scale_encode_set_weights_call(
    *,
    netuid: int,
    dests: Sequence[int],
    weights: Sequence[int],
    version_key: int,
    pallet_index: int = DEFAULT_SUBTENSOR_PALLET_INDEX,
    call_index: int = DEFAULT_SET_WEIGHTS_CALL_INDEX,
) -> Dict[str, Any]:
    """Encode SubtensorModule.set_weights(netuid: u16, dests: Vec<u16>, weights: Vec<u16>, version_key: u64)."""
    if isinstance(netuid, bool) or not isinstance(netuid, int) or not (0 <= netuid <= MAX_U16):
        raise VeriSubnetV25Error(f"scale_set_weights: invalid netuid {netuid!r}")
    if isinstance(version_key, bool) or not isinstance(version_key, int) or not (0 <= version_key <= 0xFFFFFFFFFFFFFFFF):
        raise VeriSubnetV25Error(f"scale_set_weights: invalid version_key {version_key!r}")
    if not (0 <= pallet_index <= 255) or not (0 <= call_index <= 255):
        raise VeriSubnetV25Error("scale_set_weights: pallet_index/call_index out of u8 range")
    if len(dests) != len(weights) or not dests:
        raise VeriSubnetV25Error("scale_set_weights: non-empty matching dests and weights required")
    if len(set(dests)) != len(dests):
        raise VeriSubnetV25Error("scale_set_weights: duplicate dest UIDs rejected")
    for d in dests:
        if isinstance(d, bool) or not isinstance(d, int) or not (0 <= d <= MAX_U16):
            raise VeriSubnetV25Error(f"scale_set_weights: invalid dest u16 {d!r}")
    for w in weights:
        if isinstance(w, bool) or not isinstance(w, int) or not (0 <= w <= MAX_U16):
            raise VeriSubnetV25Error(f"scale_set_weights: invalid weight u16 {w!r}")

    args_buf = bytearray()
    args_buf.extend(struct.pack("<H", netuid))
    args_buf.extend(scale_encode_compact_u32(len(dests)))
    for d in dests:
        args_buf.extend(struct.pack("<H", d))
    args_buf.extend(scale_encode_compact_u32(len(weights)))
    for w in weights:
        args_buf.extend(struct.pack("<H", w))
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


def scale_decode_set_weights_call(hex_str: str) -> Dict[str, Any]:
    if not isinstance(hex_str, str) or not hex_str.strip():
        raise VeriSubnetV25Error("scale_decode: empty hex string")
    clean = hex_str[2:] if hex_str.startswith(("0x", "0X")) else hex_str
    try:
        raw = bytes.fromhex(clean)
    except ValueError as exc:
        raise VeriSubnetV25Error(f"scale_decode: invalid hex ({exc})") from exc
    if len(raw) < 14:
        raise VeriSubnetV25Error("scale_decode: payload too short for set_weights call")

    pallet_idx = raw[0]
    call_idx = raw[1]
    netuid = struct.unpack_from("<H", raw, 2)[0]
    off = 4

    n_dests, off = scale_decode_compact_u32(raw, off)
    if n_dests == 0 or off + 2 * n_dests > len(raw):
        raise VeriSubnetV25Error("scale_decode: truncated or empty dests vector")
    dests = [struct.unpack_from("<H", raw, off + 2 * i)[0] for i in range(n_dests)]
    off += 2 * n_dests

    n_weights, off = scale_decode_compact_u32(raw, off)
    if n_weights != n_dests or off + 2 * n_weights + 8 > len(raw):
        raise VeriSubnetV25Error("scale_decode: weights vector length mismatch or truncated")
    weights = [struct.unpack_from("<H", raw, off + 2 * i)[0] for i in range(n_weights)]
    off += 2 * n_weights

    version_key = struct.unpack_from("<Q", raw, off)[0]
    off += 8
    if off != len(raw):
        raise VeriSubnetV25Error(f"scale_decode: trailing unconsumed bytes ({len(raw) - off})")
    if len(set(dests)) != len(dests):
        raise VeriSubnetV25Error("scale_decode: duplicate UIDs in decoded payload")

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


# ---------------------------------------------------------------------------
# 6. CRv3 Commit-Reveal & Fixed-Point Yuma Emission Conservation (0-rao drift)
# ---------------------------------------------------------------------------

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
        raise VeriSubnetV25Error("crv3: salt must be 32 bytes")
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


def crv3_verify_reveal(
    *,
    commit_hash_hex: str,
    netuid: int,
    epoch: int,
    validator_ss58: str,
    call_args_scale_hex: str,
    salt_hex: str,
    commit_block: int,
    reveal_block: int,
    reveal_period_blocks: int = 12,
    max_reveal_window_blocks: int = 100,
) -> Tuple[bool, str]:
    if reveal_block < commit_block + reveal_period_blocks:
        return False, "CRV3_REVEAL_TOO_EARLY"
    if reveal_block > commit_block + reveal_period_blocks + max_reveal_window_blocks:
        return False, "CRV3_REVEAL_WINDOW_EXPIRED"
    try:
        recomputed = crv3_compute_commit_hash(
            netuid=netuid,
            epoch=epoch,
            validator_ss58=validator_ss58,
            call_args_scale_hex=call_args_scale_hex,
            salt_hex=salt_hex,
        )
    except (VeriSubnetV25Error, ValueError):
        return False, "CRV3_INVALID_REVEAL_PAYLOAD"
    if not hmac.compare_digest(recomputed, commit_hash_hex):
        return False, "CRV3_COMMIT_HASH_MISMATCH"
    return True, "CRV3_REVEAL_VERIFIED_OK"


def compute_fixed_point_yuma_emissions(
    uids: Sequence[int],
    weights_u16: Sequence[int],
    *,
    epoch_pool_rao: int = RAO_PER_TAO,
) -> Dict[str, Any]:
    """Exact integer rao distribution with 0-rao conservation drift (slashed 0-weight miner gets strictly 0 rao)."""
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
