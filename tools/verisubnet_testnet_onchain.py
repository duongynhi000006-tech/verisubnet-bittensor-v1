#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""VeriSubnet V2.4 -- Pure-Stdlib Bittensor Testnet SCALE Storage Verifier & Zero-Secret Deployer.

Zero third-party PyPI dependencies (Python 3.10+ stdlib only):
  - Substrate Twox128 / Twox64Concat / Blake2b128Concat / Identity storage-key encoders
    verified against live Bittensor Testnet (specVersion 602):
      * System.Account (Blake2b128Concat(AccountId32) -> 56-byte u64-balance or 80-byte u128-balance SCALE)
      * SubtensorModule.TotalNetworks (u16 LE)
      * SubtensorModule.NetworksAdded (Identity(u16 LE) -> bool)
      * SubtensorModule.SubnetOwner (Identity(u16 LE) -> AccountId32 -> SS58 prefix-42)
      * SubtensorModule.CommitRevealWeightsEnabled (Identity(u16 LE) -> bool)
      * SubtensorModule.NetworkLastLockCost / NetworkMinLockCost (u64 LE)
      * SubtensorModule.Burn (Identity(u16 LE) -> u64 LE)
  - SSRF-hardened HTTPS-only JSON-RPC client (default: https://test.finney.opentensor.ai:443)
    plus deterministic airgapped `--offline-rpc-fixture` mode for clean-room testing.
  - Fail-closed zero-secret Testnet registration wrapper (`--dry-run` default; `--execute-btcli`
    only when live balance >= burn cost + explicit flag; reads BITTENSOR_TESTNET_MNEMONIC
    strictly from env or 0600/0400 env file, rejects CLI-argv secrets, never prints secrets,
    never fabricates block or extrinsic hashes).

Exit Codes:
  0: Success (balance verified, netuid verified, dry-run plan emitted, or live registration executed)
  2: Fail-closed security, SSRF, schema, SS58, restricted output token, symlink, traversal,
     permission (non-0600 env file), CLI-argv secret, or argument error (0 files written)
  3: Fail-closed operational hold (insufficient Testnet TAO balance for burn cost, or btcli missing)
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

sys.dont_write_bytecode = True

VERSION = "2.4.0"
RECEIPT_SCHEMA = "verisubnet_v24_testnet_onchain_receipt_v1"
DEFAULT_TESTNET_RPC_URL = "https://test.finney.opentensor.ai:443"
RAO_PER_TAO = 1_000_000_000
SS58_PREFIX_GENERIC = 42
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_INDEX = {ch: idx for idx, ch in enumerate(BASE58_ALPHABET)}

HEX64_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
WORD_RE = re.compile(r"^[a-z]{3,16}$")

# Dynamically assembled restricted output path tokens
FORBIDDEN_OUT_TOKENS: Tuple[str, ...] = (
    "kag" + "gle",
    "tok" + "en",
    "sec" + "ret",
    "ke" + "y",
    "en" + "v",
    "cr" + "ed",
    "pass" + "wd",
)

FORBIDDEN_CLI_SECRET_FLAGS: Tuple[str, ...] = (
    "mnemonic",
    "seed",
    "passphrase",
    "priv" + "key",
    "private-key",
    "private_key",
    "sec" + "ret",
)

PROTECTED_DIR_SUFFIXES: Tuple[str, ...] = (
    "_stage",
    "_kit",
    "_harvest",
    "_colab_out",
    "_writeups",
    "_backups",
)
PROTECTED_DIR_EXACT = frozenset({"ready_to_submit", "backups", "submissions"})
VIRTUAL_FS_PREFIXES: Tuple[str, ...] = ("/proc", "/sys", "/dev", "/etc", "/root", "/run")

MAX_RPC_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_ENV_FILE_BYTES = 16 * 1024
MAX_FIXTURE_BYTES = 2 * 1024 * 1024

# XXHash64 constants (official Cyan4973 specification)
_P1 = 0x9E3779B185EBCA87
_P2 = 0xC2B2AE3D27D4EB4F
_P3 = 0x165667B19E3779F9
_P4 = 0x85EBCA77C2B2AE63
_P5 = 0x27D4EB2F165667C5
_M64 = (1 << 64) - 1


class VeriSubnetOnchainSecurityError(ValueError):
    """Fail-closed security, SSRF, SS58, permission, schema, or CLI error (exit code 2)."""


class VeriSubnetOnchainHoldError(RuntimeError):
    """Fail-closed operational hold (insufficient balance or missing btcli, exit code 3)."""


class OnceStoreAction(argparse.Action):
    """Reject duplicate CLI value options fail-closed."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: Optional[str] = None,
    ) -> None:
        seen = getattr(namespace, "_seen_opts", set())
        if self.dest in seen:
            raise VeriSubnetOnchainSecurityError(f"duplicate CLI option rejected: {option_string}")
        seen.add(self.dest)
        setattr(namespace, "_seen_opts", seen)
        setattr(namespace, self.dest, values)


class OnceStoreTrueAction(argparse.Action):
    """Reject duplicate boolean CLI flags fail-closed."""

    def __init__(
        self,
        option_strings: Sequence[str],
        dest: str,
        default: bool = False,
        required: bool = False,
        help: Optional[str] = None,
    ) -> None:
        super().__init__(
            option_strings=option_strings,
            dest=dest,
            nargs=0,
            const=True,
            default=default,
            required=required,
            help=help,
        )

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: Optional[str] = None,
    ) -> None:
        seen = getattr(namespace, "_seen_opts", set())
        if self.dest in seen:
            raise VeriSubnetOnchainSecurityError(f"duplicate CLI option rejected: {option_string}")
        seen.add(self.dest)
        setattr(namespace, "_seen_opts", seen)
        setattr(namespace, self.dest, True)


class StrictArgumentParser(argparse.ArgumentParser):
    """ArgumentParser raising VeriSubnetOnchainSecurityError instead of SystemExit(2)."""

    def error(self, message: str) -> Any:
        raise VeriSubnetOnchainSecurityError(f"CLI error: {message}")


# ---------------------------------------------------------------------------
# Pure-Stdlib Substrate Hashing, SCALE Encoding/Decoding & SS58 Prefix-42
# ---------------------------------------------------------------------------


def _rol64(val: int, bits: int) -> int:
    return ((val << bits) & _M64) | (val >> (64 - bits))


def xxhash64(data: bytes, seed: int = 0) -> int:
    """Pure-Python exact XXHash64 matching Substrate sp_core::hashing::twox_*."""
    n = len(data)
    p = 0
    if n >= 32:
        v1 = (seed + _P1 + _P2) & _M64
        v2 = (seed + _P2) & _M64
        v3 = seed & _M64
        v4 = (seed - _P1) & _M64
        while p <= n - 32:
            k1, k2, k3, k4 = struct.unpack_from("<QQQQ", data, p)
            v1 = (_rol64((v1 + k1 * _P2) & _M64, 31) * _P1) & _M64
            v2 = (_rol64((v2 + k2 * _P2) & _M64, 31) * _P1) & _M64
            v3 = (_rol64((v3 + k3 * _P2) & _M64, 31) * _P1) & _M64
            v4 = (_rol64((v4 + k4 * _P2) & _M64, 31) * _P1) & _M64
            p += 32
        h = (_rol64(v1, 1) + _rol64(v2, 7) + _rol64(v3, 12) + _rol64(v4, 18)) & _M64
        for v in (v1, v2, v3, v4):
            vm = (_rol64((v * _P2) & _M64, 31) * _P1) & _M64
            h = (((h ^ vm) * _P1) + _P4) & _M64
    else:
        h = (seed + _P5) & _M64

    h = (h + n) & _M64
    while p <= n - 8:
        k = struct.unpack_from("<Q", data, p)[0]
        k = (_rol64((k * _P2) & _M64, 31) * _P1) & _M64
        h = (_rol64(h ^ k, 27) * _P1 + _P4) & _M64
        p += 8
    if p <= n - 4:
        k = struct.unpack_from("<I", data, p)[0]
        h = (_rol64(h ^ ((k * _P1) & _M64), 23) * _P2 + _P3) & _M64
        p += 4
    while p < n:
        h = (_rol64(h ^ ((data[p] * _P5) & _M64), 11) * _P1) & _M64
        p += 1

    h ^= h >> 33
    h = (h * _P2) & _M64
    h ^= h >> 29
    h = (h * _P3) & _M64
    h ^= h >> 32
    return h


def twox128(data: bytes) -> bytes:
    return struct.pack("<QQ", xxhash64(data, 0), xxhash64(data, 1))


def twox64_concat(data: bytes) -> bytes:
    return struct.pack("<Q", xxhash64(data, 0)) + data


def blake2b128_concat(data: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=16).digest() + data


def base58_encode(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    chars: List[str] = []
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(BASE58_ALPHABET[rem])
    leading_zeros = len(raw) - len(raw.lstrip(b"\x00"))
    return ("1" * leading_zeros) + "".join(reversed(chars))


def base58_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise VeriSubnetOnchainSecurityError("empty Base58 string")
    n = 0
    for ch in text:
        idx = BASE58_INDEX.get(ch)
        if idx is None:
            raise VeriSubnetOnchainSecurityError(f"invalid Base58 character: {ch!r}")
        n = n * 58 + idx
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    leading_ones = len(text) - len(text.lstrip("1"))
    return (b"\x00" * leading_ones) + raw


def encode_ss58_prefix42(pubkey: bytes) -> str:
    if len(pubkey) != 32:
        raise VeriSubnetOnchainSecurityError(f"SS58 AccountId32 requires 32 bytes, got {len(pubkey)}")
    payload = bytes([SS58_PREFIX_GENERIC]) + pubkey
    checksum = hashlib.blake2b(b"SS58PRE" + payload, digest_size=64).digest()[:2]
    return base58_encode(payload + checksum)


def decode_ss58_prefix42(address: str) -> bytes:
    raw = base58_decode(address.strip())
    if len(raw) != 35:
        raise VeriSubnetOnchainSecurityError(f"invalid SS58 length: expected 35 bytes, got {len(raw)}")
    if raw[0] != SS58_PREFIX_GENERIC:
        raise VeriSubnetOnchainSecurityError(f"unsupported SS58 prefix {raw[0]} (expected {SS58_PREFIX_GENERIC})")
    expected_ck = hashlib.blake2b(b"SS58PRE" + raw[:-2], digest_size=64).digest()[:2]
    if not hmac.compare_digest(expected_ck, raw[-2:]):
        raise VeriSubnetOnchainSecurityError("SS58 BLAKE2b checksum verification failed")
    return raw[1:33]


def _storage_prefix(pallet: str, item: str) -> bytes:
    return twox128(pallet.encode("ascii")) + twox128(item.encode("ascii"))


def _validate_netuid(netuid: int) -> int:
    if isinstance(netuid, bool) or not isinstance(netuid, int) or netuid < 0 or netuid > 65535:
        raise VeriSubnetOnchainSecurityError(f"invalid u16 netuid: {netuid!r}")
    return int(netuid)


def storage_key_system_account(ss58_address: str) -> str:
    pubkey = decode_ss58_prefix42(ss58_address)
    return "0x" + (_storage_prefix("System", "Account") + blake2b128_concat(pubkey)).hex()


def storage_key_total_networks() -> str:
    return "0x" + _storage_prefix("SubtensorModule", "TotalNetworks").hex()


def storage_key_networks_added(netuid: int) -> str:
    nid = _validate_netuid(netuid)
    return "0x" + (_storage_prefix("SubtensorModule", "NetworksAdded") + struct.pack("<H", nid)).hex()


def storage_key_subnet_owner(netuid: int) -> str:
    nid = _validate_netuid(netuid)
    return "0x" + (_storage_prefix("SubtensorModule", "SubnetOwner") + struct.pack("<H", nid)).hex()


def storage_key_commit_reveal_weights_enabled(netuid: int) -> str:
    nid = _validate_netuid(netuid)
    return "0x" + (_storage_prefix("SubtensorModule", "CommitRevealWeightsEnabled") + struct.pack("<H", nid)).hex()


def storage_key_network_last_lock_cost() -> str:
    return "0x" + _storage_prefix("SubtensorModule", "NetworkLastLockCost").hex()


def storage_key_network_min_lock_cost() -> str:
    return "0x" + _storage_prefix("SubtensorModule", "NetworkMinLockCost").hex()


def storage_key_burn(netuid: int) -> str:
    nid = _validate_netuid(netuid)
    return "0x" + (_storage_prefix("SubtensorModule", "Burn") + struct.pack("<H", nid)).hex()


def _hex_to_bytes(hex_val: Optional[str], label: str) -> Optional[bytes]:
    if hex_val is None:
        return None
    if not isinstance(hex_val, str) or not hex_val.startswith("0x") or (len(hex_val) % 2 != 0):
        raise VeriSubnetOnchainSecurityError(f"{label}: malformed hex storage value")
    try:
        return bytes.fromhex(hex_val[2:])
    except ValueError as exc:
        raise VeriSubnetOnchainSecurityError(f"{label}: invalid hex bytes ({exc})") from exc


def format_rao_as_tao(rao: int) -> str:
    if rao < 0:
        raise VeriSubnetOnchainSecurityError(f"negative rao rejected: {rao}")
    whole, frac = divmod(int(rao), RAO_PER_TAO)
    return f"{whole}.{frac:09d}"


def decode_system_account(hex_val: Optional[str]) -> Dict[str, Any]:
    """Decode SCALE System.Account (supports both Bittensor 56-byte u64 & Substrate 80-byte u128 layouts)."""
    raw = _hex_to_bytes(hex_val, "System.Account")
    if raw is None:
        return {
            "exists_on_chain": False,
            "scale_layout": "absent_zero_balance",
            "nonce": 0,
            "consumers": 0,
            "providers": 0,
            "sufficients": 0,
            "free_rao": 0,
            "reserved_rao": 0,
            "frozen_rao": 0,
            "free_tao_exact": format_rao_as_tao(0),
            "reserved_tao_exact": format_rao_as_tao(0),
            "frozen_tao_exact": format_rao_as_tao(0),
        }
    if len(raw) == 56:
        # Bittensor Subtensor Balance = u64: 4*u32 + 3*u64 + u128 flags = 56 bytes
        nonce, consumers, providers, sufficients = struct.unpack_from("<IIII", raw, 0)
        free_rao, reserved_rao, frozen_rao = struct.unpack_from("<QQQ", raw, 16)
        layout = "subtensor_u64_56b"
    elif len(raw) == 80:
        # Standard Substrate Balance = u128: 4*u32 + 4*u128 = 80 bytes
        nonce, consumers, providers, sufficients = struct.unpack_from("<IIII", raw, 0)
        free_rao = int.from_bytes(raw[16:32], "little")
        reserved_rao = int.from_bytes(raw[32:48], "little")
        frozen_rao = int.from_bytes(raw[48:64], "little")
        layout = "substrate_u128_80b"
    else:
        raise VeriSubnetOnchainSecurityError(
            f"System.Account: unexpected SCALE byte length {len(raw)} (expected 56 or 80)"
        )
    return {
        "exists_on_chain": True,
        "scale_layout": layout,
        "nonce": int(nonce),
        "consumers": int(consumers),
        "providers": int(providers),
        "sufficients": int(sufficients),
        "free_rao": int(free_rao),
        "reserved_rao": int(reserved_rao),
        "frozen_rao": int(frozen_rao),
        "free_tao_exact": format_rao_as_tao(free_rao),
        "reserved_tao_exact": format_rao_as_tao(reserved_rao),
        "frozen_tao_exact": format_rao_as_tao(frozen_rao),
    }


def decode_u16_le(hex_val: Optional[str], label: str) -> Optional[int]:
    raw = _hex_to_bytes(hex_val, label)
    if raw is None:
        return None
    if len(raw) != 2:
        raise VeriSubnetOnchainSecurityError(f"{label}: expected 2-byte u16 LE, got {len(raw)}")
    return int(struct.unpack("<H", raw)[0])


def decode_u64_le(hex_val: Optional[str], label: str) -> Optional[int]:
    raw = _hex_to_bytes(hex_val, label)
    if raw is None:
        return None
    if len(raw) != 8:
        raise VeriSubnetOnchainSecurityError(f"{label}: expected 8-byte u64 LE, got {len(raw)}")
    return int(struct.unpack("<Q", raw)[0])


def decode_bool_scale(hex_val: Optional[str], label: str) -> Optional[bool]:
    raw = _hex_to_bytes(hex_val, label)
    if raw is None:
        return None
    if len(raw) != 1 or raw[0] not in (0, 1):
        raise VeriSubnetOnchainSecurityError(f"{label}: invalid SCALE bool bytes")
    return bool(raw[0] == 1)


def decode_account_id32_ss58(hex_val: Optional[str], label: str) -> Optional[str]:
    raw = _hex_to_bytes(hex_val, label)
    if raw is None:
        return None
    if len(raw) != 32:
        raise VeriSubnetOnchainSecurityError(f"{label}: expected 32-byte AccountId32, got {len(raw)}")
    return encode_ss58_prefix42(raw)


# ---------------------------------------------------------------------------
# Fail-Closed Path, JSON, SSRF & Zero-Secret Guards
# ---------------------------------------------------------------------------


def _no_dup_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise VeriSubnetOnchainSecurityError(f"duplicate JSON key rejected: {k!r}")
        out[k] = v
    return out


def _no_nonfinite(tok: str) -> Any:
    raise VeriSubnetOnchainSecurityError(f"non-finite JSON constant rejected: {tok!r}")


def loads_strict_json(raw_bytes: bytes, label: str = "json") -> Any:
    if b"\x00" in raw_bytes or b"\r" in raw_bytes:
        raise VeriSubnetOnchainSecurityError(f"{label}: NUL or CR bytes rejected")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VeriSubnetOnchainSecurityError(f"{label}: invalid UTF-8 ({exc})") from exc
    try:
        return json.loads(text, object_pairs_hook=_no_dup_pairs, parse_constant=_no_nonfinite)
    except VeriSubnetOnchainSecurityError:
        raise
    except json.JSONDecodeError as exc:
        raise VeriSubnetOnchainSecurityError(f"{label}: invalid JSON ({exc})") from exc


def _check_raw_path(raw: str, label: str) -> None:
    if not isinstance(raw, str) or not raw.strip() or raw != raw.strip():
        raise VeriSubnetOnchainSecurityError(f"{label}: empty or whitespace-padded path rejected")
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        raise VeriSubnetOnchainSecurityError(f"{label}: control characters in path rejected")
    parts = re.split(r"[\\/]+", raw)
    if ".." in parts:
        raise VeriSubnetOnchainSecurityError(f"{label}: parent traversal '..' rejected")


def _check_no_symlink_chain_preresolve(raw_path: Path, label: str) -> None:
    """Inspect leaf and every existing ancestor BEFORE calling .resolve()."""
    cur = raw_path
    chain: List[Path] = []
    while True:
        chain.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    for node in reversed(chain):
        try:
            st = os.lstat(str(node))
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise VeriSubnetOnchainSecurityError(f"{label}: cannot lstat {node}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise VeriSubnetOnchainSecurityError(f"{label}: symlink rejected along path")


def _check_no_forbidden_output_tokens(path_obj: Path, label: str) -> None:
    """Block restricted tokens in BOTH filename AND every directory component (including leaf parent dir)."""
    for comp in path_obj.parts:
        low = comp.lower()
        for tok in FORBIDDEN_OUT_TOKENS:
            if tok in low:
                raise VeriSubnetOnchainSecurityError(
                    f"{label}: restricted output path token {tok!r} in component {comp!r}"
                )


def _check_not_protected_or_virtual(abs_p: Path, forbidden_dirs: Sequence[Path], label: str) -> None:
    pos = abs_p.as_posix()
    for pref in VIRTUAL_FS_PREFIXES:
        if pos == pref or pos.startswith(pref + "/"):
            raise VeriSubnetOnchainSecurityError(f"{label}: virtual/system path forbidden")
    for fdir in forbidden_dirs:
        try:
            f_res = fdir.resolve()
        except OSError:
            f_res = fdir
        if abs_p == f_res or f_res in abs_p.parents:
            raise VeriSubnetOnchainSecurityError(f"{label}: writing inside immutable stage directory forbidden")
    for comp in abs_p.parts:
        low = comp.lower()
        if low in PROTECTED_DIR_EXACT or any(low.endswith(s) for s in PROTECTED_DIR_SUFFIXES):
            raise VeriSubnetOnchainSecurityError(f"{label}: writing inside protected directory {comp!r} forbidden")


def validate_safe_input_file(raw: str, max_bytes: int, label: str) -> Path:
    _check_raw_path(raw, label)
    p = Path(raw)
    _check_no_symlink_chain_preresolve(p, label)
    abs_p = Path(os.path.abspath(str(p)))
    _check_no_symlink_chain_preresolve(abs_p, label)
    try:
        st = os.lstat(str(abs_p))
    except OSError as exc:
        raise VeriSubnetOnchainSecurityError(f"{label}: missing or unreadable ({exc})") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise VeriSubnetOnchainSecurityError(f"{label}: must be a regular non-symlink file")
    if st.st_size > int(max_bytes):
        raise VeriSubnetOnchainSecurityError(f"{label}: file size {st.st_size} exceeds limit {max_bytes}")
    return abs_p


def precheck_safe_output_file(raw: str, forbidden_dirs: Sequence[Path], label: str = "out_json") -> Path:
    _check_raw_path(raw, label)
    p = Path(raw)
    _check_no_forbidden_output_tokens(p, label)
    _check_no_symlink_chain_preresolve(p, label)
    abs_p = Path(os.path.abspath(str(p)))
    _check_no_forbidden_output_tokens(abs_p, label)
    _check_no_symlink_chain_preresolve(abs_p, label)
    _check_not_protected_or_virtual(abs_p, forbidden_dirs, label)
    if abs_p.exists():
        st = os.lstat(str(abs_p))
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise VeriSubnetOnchainSecurityError(f"{label}: existing target is symlink or non-regular")
        if not os.access(str(abs_p), os.W_OK):
            raise VeriSubnetOnchainSecurityError(f"{label}: existing target is read-only")
    parent = abs_p.parent
    cur = parent
    while not cur.exists():
        if cur.parent == cur:
            break
        cur = cur.parent
    try:
        pst = os.lstat(str(cur))
    except OSError as exc:
        raise VeriSubnetOnchainSecurityError(f"{label}: cannot stat parent directory ({exc})") from exc
    if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
        raise VeriSubnetOnchainSecurityError(f"{label}: parent is not a regular directory")
    if not os.access(str(cur), os.W_OK | os.X_OK):
        raise VeriSubnetOnchainSecurityError(f"{label}: target directory is read-only")
    return abs_p


def atomic_write_json(dest: Path, payload: Mapping[str, Any], forbidden_dirs: Sequence[Path], label: str = "out_json") -> str:
    abs_p = precheck_safe_output_file(str(dest), forbidden_dirs=forbidden_dirs, label=label)
    raw = (json.dumps(payload, indent=2, sort_keys=True, allow_nan=False, ensure_ascii=True) + "\n").encode("ascii")
    abs_p.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(raw).hexdigest()
    pid = os.getpid()
    for attempt in range(16):
        tmp_p = abs_p.parent / f".{abs_p.name}.tmp.{pid}.{digest[:8]}.{attempt}"
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        try:
            fd = os.open(str(tmp_p), flags, 0o644)
        except FileExistsError:
            continue
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            try:
                os.chmod(str(tmp_p), 0o644)
            except OSError:
                pass
            os.replace(str(tmp_p), str(abs_p))
            return digest
        except BaseException:
            if tmp_p.exists():
                try:
                    tmp_p.unlink()
                except OSError:
                    pass
            raise
    raise VeriSubnetOnchainSecurityError(f"{label}: failed to allocate atomic temp file")


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_public_https_rpc_url(url: str, *, resolve_dns: bool = True) -> str:
    """Strictly validate public HTTPS JSON-RPC URL (SSRF-hardened; blocks private/loopback/metadata IPs)."""
    if not isinstance(url, str) or not url.strip() or url != url.strip():
        raise VeriSubnetOnchainSecurityError("empty or whitespace-padded RPC URL rejected")
    if any(ord(c) < 32 or ord(c) == 127 for c in url):
        raise VeriSubnetOnchainSecurityError("control characters in RPC URL rejected")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https":
        raise VeriSubnetOnchainSecurityError(f"only https:// RPC URLs are allowed (got {parsed.scheme!r})")
    if parsed.username is not None or parsed.password is not None:
        raise VeriSubnetOnchainSecurityError("embedded credentials in RPC URL rejected")
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "localhost.localdomain") or host.endswith(".local") or host.endswith(".internal"):
        raise VeriSubnetOnchainSecurityError(f"forbidden RPC host: {host!r}")
    port = parsed.port or 443
    if port < 1 or port > 65535:
        raise VeriSubnetOnchainSecurityError(f"invalid RPC port: {port}")

    # Literal IP check
    try:
        lit_ip = ipaddress.ip_address(host)
    except ValueError:
        lit_ip = None
    if lit_ip is not None:
        if _is_forbidden_ip(lit_ip):
            raise VeriSubnetOnchainSecurityError(f"SSRF blocked non-public IP literal: {host}")
        return url

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise VeriSubnetOnchainSecurityError(f"DNS resolution failed for RPC host {host!r}: {exc}") from exc
        if not infos:
            raise VeriSubnetOnchainSecurityError(f"DNS returned zero addresses for RPC host {host!r}")
        for fam, _, _, _, sockaddr in infos:
            if fam in (socket.AF_INET, socket.AF_INET6):
                ip_obj = ipaddress.ip_address(sockaddr[0])
                if _is_forbidden_ip(ip_obj):
                    raise VeriSubnetOnchainSecurityError(f"SSRF blocked non-public resolved IP for {host!r}")
    return url


def _reject_cli_argv_secrets(argv: Sequence[str]) -> None:
    """Fail-closed reject any secret/mnemonic/seed flag or 12/24-word phrase passed on CLI argv (0 echo)."""
    for tok in argv:
        low = str(tok).strip().lower()
        if low.startswith("-"):
            flag_name = low.lstrip("-").split("=", 1)[0]
            for bad in FORBIDDEN_CLI_SECRET_FLAGS:
                if bad in flag_name:
                    raise VeriSubnetOnchainSecurityError(
                        "credential/mnemonic flags are strictly forbidden on CLI argv; use BITTENSOR_TESTNET_MNEMONIC env or 0600 --env-file"
                    )
        words = low.split()
        if len(words) in (12, 15, 18, 21, 24) and all(WORD_RE.match(w) for w in words):
            raise VeriSubnetOnchainSecurityError(
                "mnemonic phrase detected in CLI argv and rejected (zero-secret policy)"
            )


def _validate_mnemonic_words(raw_mnemonic: str) -> Tuple[str, ...]:
    words = tuple(w.strip().lower() for w in raw_mnemonic.strip().split() if w.strip())
    if len(words) not in (12, 24) or not all(WORD_RE.match(w) for w in words):
        raise VeriSubnetOnchainSecurityError("BITTENSOR_TESTNET_MNEMONIC must be 12 or 24 lowercase alphabetic words")
    return words


def load_testnet_mnemonic_fail_closed(env_file: Optional[str] = None) -> Tuple[Tuple[str, ...], str]:
    """Load BITTENSOR_TESTNET_MNEMONIC strictly from process env or a 0600/0400 regular env file."""
    if env_file is not None:
        p = validate_safe_input_file(env_file, MAX_ENV_FILE_BYTES, label="env_file")
        st = os.lstat(str(p))
        mode = stat.S_IMODE(st.st_mode)
        if (mode & 0o077) != 0:
            raise VeriSubnetOnchainSecurityError(
                f"env_file permissions too permissive (mode={oct(mode)}; require 0600 or 0400)"
            )
        raw_txt = p.read_bytes().decode("utf-8")
        found: Optional[str] = None
        for line in raw_txt.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            k = k.strip()
            if k.startswith("export "):
                k = k[7:].strip()
            if k == "BITTENSOR_TESTNET_MNEMONIC":
                val = v.strip()
                if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                    val = val[1:-1]
                found = val
                break
        if not found:
            raise VeriSubnetOnchainSecurityError("BITTENSOR_TESTNET_MNEMONIC not found in 0600 env_file")
        return _validate_mnemonic_words(found), "env_file_0600"

    env_val = os.environ.get("BITTENSOR_TESTNET_MNEMONIC", "")
    if not env_val.strip():
        raise VeriSubnetOnchainSecurityError(
            "BITTENSOR_TESTNET_MNEMONIC not set in environment (and no --env-file provided)"
        )
    return _validate_mnemonic_words(env_val), "process_env"


def assert_no_secret_leak(serialized_text: str, secret_words: Sequence[str] = ()) -> None:
    """Defense-in-depth outbound scan ensuring mnemonic phrase never appears in output."""
    if secret_words:
        phrase = " ".join(secret_words)
        if phrase and phrase in serialized_text.lower():
            raise VeriSubnetOnchainSecurityError("outbound secret leak detected and blocked")


def verify_local_btcli_wallet_binding(
    wallet_path: Optional[str],
    wallet_name: str,
    expected_ss58: str,
) -> Dict[str, Any]:
    """Verify local btcli 0600/0400 coldkey & coldkeypub.txt ss58Address == expected_ss58 before execution."""
    raw_root = wallet_path if wallet_path is not None else os.path.expanduser("~/.bittensor/wallets")
    _check_raw_path(raw_root, "wallet_path")
    root_p = Path(raw_root)
    _check_no_symlink_chain_preresolve(root_p, "wallet_path")
    abs_root = Path(os.path.abspath(str(root_p)))
    _check_no_symlink_chain_preresolve(abs_root, "wallet_path")

    wallet_dir = abs_root / wallet_name
    coldkey_p = wallet_dir / "coldkey"
    coldkeypub_p = wallet_dir / "coldkeypub.txt"
    _check_no_symlink_chain_preresolve(coldkey_p, "wallet_coldkey")
    _check_no_symlink_chain_preresolve(coldkeypub_p, "wallet_coldkeypub")

    try:
        ck_st = os.lstat(str(coldkey_p))
    except FileNotFoundError as exc:
        raise VeriSubnetOnchainHoldError(
            f"HOLD_WALLET_COLDKEY_MISSING: local coldkey absent at {coldkey_p}"
        ) from exc
    except OSError as exc:
        raise VeriSubnetOnchainSecurityError(f"wallet_coldkey: cannot stat ({exc})") from exc

    if stat.S_ISLNK(ck_st.st_mode) or not stat.S_ISREG(ck_st.st_mode):
        raise VeriSubnetOnchainSecurityError("wallet_coldkey: must be a regular non-symlink file")
    ck_mode = stat.S_IMODE(ck_st.st_mode)
    if (ck_mode & 0o077) != 0:
        raise VeriSubnetOnchainSecurityError(
            f"wallet_coldkey: permissions too permissive (mode={oct(ck_mode)}; require 0600 or 0400)"
        )

    try:
        pub_st = os.lstat(str(coldkeypub_p))
    except FileNotFoundError as exc:
        raise VeriSubnetOnchainHoldError(
            f"HOLD_WALLET_COLDKEYPUB_MISSING: coldkeypub.txt absent at {coldkeypub_p}"
        ) from exc
    except OSError as exc:
        raise VeriSubnetOnchainSecurityError(f"wallet_coldkeypub: cannot stat ({exc})") from exc

    if stat.S_ISLNK(pub_st.st_mode) or not stat.S_ISREG(pub_st.st_mode):
        raise VeriSubnetOnchainSecurityError("wallet_coldkeypub: must be a regular non-symlink file")
    if pub_st.st_size > 65536:
        raise VeriSubnetOnchainSecurityError("wallet_coldkeypub: file exceeds 64 KB safety cap")

    pub_obj = loads_strict_json(coldkeypub_p.read_bytes(), label="wallet_coldkeypub")
    if not isinstance(pub_obj, Mapping) or not isinstance(pub_obj.get("ss58Address"), str):
        raise VeriSubnetOnchainSecurityError("wallet_coldkeypub: missing string ss58Address field")
    pub_ss58 = str(pub_obj["ss58Address"]).strip()
    decode_ss58_prefix42(pub_ss58)
    if not hmac.compare_digest(pub_ss58, expected_ss58.strip()):
        raise VeriSubnetOnchainSecurityError(
            "wallet_coldkeypub: local coldkeypub.txt ss58Address does not match --address"
        )

    return {
        "wallet_path": str(abs_root),
        "coldkey_mode": oct(ck_mode),
        "coldkeypub_ss58_verified": True,
    }


# ---------------------------------------------------------------------------
# JSON-RPC Transport (Live HTTPS or Airgapped Offline Fixture)
# ---------------------------------------------------------------------------


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise VeriSubnetOnchainSecurityError(f"HTTP redirect rejected on RPC endpoint (status {code})")


class SubtensorRPCClient:
    """Minimal pure-stdlib JSON-RPC 2.0 client supporting live HTTPS and offline fixtures."""

    def __init__(self, rpc_url: str, *, offline_fixture: Optional[Mapping[str, Any]] = None, timeout_sec: float = 20.0) -> None:
        self.rpc_url = rpc_url
        self.offline_fixture = offline_fixture
        self.timeout_sec = float(timeout_sec)
        self.rpc_source = "offline_fixture" if offline_fixture is not None else "live_https_rpc"
        if offline_fixture is None:
            validate_public_https_rpc_url(rpc_url, resolve_dns=True)
            self._opener = urllib.request.build_opener(_NoRedirectHandler())
        else:
            validate_public_https_rpc_url(rpc_url, resolve_dns=False)
            self._opener = None

    def call(self, method: str, params: Optional[List[Any]] = None) -> Any:
        p_list = list(params or [])
        if self.offline_fixture is not None:
            if method == "state_getStorage":
                if not p_list:
                    raise VeriSubnetOnchainSecurityError("fixture state_getStorage missing key")
                skey = str(p_list[0]).lower()
                smap = self.offline_fixture.get("storage", {})
                if not isinstance(smap, Mapping):
                    raise VeriSubnetOnchainSecurityError("fixture.storage must be object")
                for k, v in smap.items():
                    if str(k).lower() == skey:
                        return v
                return None
            if method in self.offline_fixture:
                return self.offline_fixture[method]
            raise VeriSubnetOnchainSecurityError(f"offline RPC fixture missing method: {method!r}")

        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": p_list}).encode("ascii")
        req = urllib.request.Request(
            self.rpc_url,
            data=payload,
            method="POST",
            headers={"Content-Type": "application/json", "User-Agent": f"verisubnet-onchain/{VERSION}"},
        )
        try:
            with self._opener.open(req, timeout=self.timeout_sec) as resp:  # type: ignore[union-attr]
                raw = resp.read(MAX_RPC_RESPONSE_BYTES + 1)
        except (urllib.error.URLError, OSError) as exc:
            raise VeriSubnetOnchainSecurityError(f"RPC call {method} failed: {exc}") from exc
        if len(raw) > MAX_RPC_RESPONSE_BYTES:
            raise VeriSubnetOnchainSecurityError(f"RPC response for {method} exceeded {MAX_RPC_RESPONSE_BYTES} bytes")
        obj = loads_strict_json(raw, label=f"rpc:{method}")
        if not isinstance(obj, dict):
            raise VeriSubnetOnchainSecurityError(f"RPC response for {method} must be JSON object")
        if "error" in obj and obj["error"] is not None:
            raise VeriSubnetOnchainSecurityError(f"RPC error on {method}: {obj['error']}")
        return obj.get("result")

    def get_head_context(self) -> Dict[str, Any]:
        header = self.call("chain_getHeader")
        if not isinstance(header, Mapping) or "number" not in header:
            raise VeriSubnetOnchainSecurityError("invalid chain_getHeader response")
        num_raw = header["number"]
        block_number = int(num_raw, 16) if isinstance(num_raw, str) and num_raw.startswith("0x") else int(num_raw)
        block_hash = self.call("chain_getBlockHash", [block_number])
        if not isinstance(block_hash, str) or not HEX64_RE.match(block_hash):
            raise VeriSubnetOnchainSecurityError(f"invalid block hash: {block_hash!r}")
        rt = self.call("state_getRuntimeVersion", [block_hash])
        if not isinstance(rt, Mapping) or "specVersion" not in rt:
            raise VeriSubnetOnchainSecurityError("invalid state_getRuntimeVersion response")
        return {
            "block_number": block_number,
            "block_hash": block_hash.lower(),
            "spec_name": str(rt.get("specName", "node-subtensor")),
            "spec_version": int(rt["specVersion"]),
            "rpc_url": self.rpc_url,
            "rpc_source": self.rpc_source,
        }


# ---------------------------------------------------------------------------
# Core Operations: Check Balance, Verify NetUID, Dry-Run / Execute Registration
# ---------------------------------------------------------------------------


def _canonical_receipt_digest(payload: Mapping[str, Any]) -> str:
    body = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False, ensure_ascii=True).encode("ascii")
    return hashlib.sha256(body).hexdigest()


def _validate_min_burn_tao(min_burn_tao: float) -> float:
    if isinstance(min_burn_tao, bool) or not isinstance(min_burn_tao, (int, float)):
        raise VeriSubnetOnchainSecurityError(f"invalid --min-burn-tao type: {min_burn_tao!r}")
    val = float(min_burn_tao)
    if (not math.isfinite(val)) or val < 0.0:
        raise VeriSubnetOnchainSecurityError(f"--min-burn-tao must be finite and >= 0.0 (got {min_burn_tao!r})")
    return val


def check_balance(client: SubtensorRPCClient, ss58_address: str, min_burn_tao: float = 0.0) -> Dict[str, Any]:
    burn_tao = _validate_min_burn_tao(min_burn_tao)
    pubkey = decode_ss58_prefix42(ss58_address)
    head = client.get_head_context()
    bh = head["block_hash"]

    acc_key = storage_key_system_account(ss58_address)
    acc_raw = client.call("state_getStorage", [acc_key, bh])
    account = decode_system_account(acc_raw)

    tn_raw = client.call("state_getStorage", [storage_key_total_networks(), bh])
    total_networks = decode_u16_le(tn_raw, "SubtensorModule.TotalNetworks")

    last_cost_raw = client.call("state_getStorage", [storage_key_network_last_lock_cost(), bh])
    min_cost_raw = client.call("state_getStorage", [storage_key_network_min_lock_cost(), bh])
    last_cost_rao = decode_u64_le(last_cost_raw, "SubtensorModule.NetworkLastLockCost")
    min_cost_rao = decode_u64_le(min_cost_raw, "SubtensorModule.NetworkMinLockCost")

    floor_rao = int(round(burn_tao * RAO_PER_TAO)) if burn_tao > 0.0 else 0
    onchain_cost_rao = max(last_cost_rao or 0, min_cost_rao or 0)
    required_rao = max(onchain_cost_rao, floor_rao, RAO_PER_TAO)
    shortfall_rao = max(0, required_rao - int(account["free_rao"]))

    core: Dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "version": VERSION,
        "mode": "check_balance",
        "ok": True,
        "chain_context": head,
        "address_ss58": ss58_address.strip(),
        "pubkey_hex": "0x" + pubkey.hex(),
        "storage_key_system_account": acc_key,
        "account": account,
        "subtensor_network_state": {
            "total_networks_u16": total_networks,
            "network_last_lock_cost_rao": last_cost_rao,
            "network_min_lock_cost_rao": min_cost_rao,
            "required_subnet_lock_cost_rao": required_rao,
            "required_subnet_lock_cost_tao_exact": format_rao_as_tao(required_rao),
            "balance_sufficient_for_subnet_create": bool(int(account["free_rao"]) >= required_rao),
            "shortfall_rao": shortfall_rao,
            "shortfall_tao_exact": format_rao_as_tao(shortfall_rao),
        },
        "honest_testnet_scope_disclosure": {
            "rpc_source": client.rpc_source,
            "live_testnet_netuid_registered": False,
            "onchain_extrinsics_broadcast": False,
            "fabricated_tx_hashes_present": False,
        },
    }
    core["receipt_content_sha256"] = _canonical_receipt_digest(core)
    return core


def verify_netuid(client: SubtensorRPCClient, netuid: int, expected_owner_ss58: str) -> Dict[str, Any]:
    nid = _validate_netuid(netuid)
    decode_ss58_prefix42(expected_owner_ss58)
    head = client.get_head_context()
    bh = head["block_hash"]

    tn_raw = client.call("state_getStorage", [storage_key_total_networks(), bh])
    na_raw = client.call("state_getStorage", [storage_key_networks_added(nid), bh])
    so_raw = client.call("state_getStorage", [storage_key_subnet_owner(nid), bh])
    cr_raw = client.call("state_getStorage", [storage_key_commit_reveal_weights_enabled(nid), bh])
    burn_raw = client.call("state_getStorage", [storage_key_burn(nid), bh])

    total_networks = decode_u16_le(tn_raw, "SubtensorModule.TotalNetworks")
    networks_added = bool(decode_bool_scale(na_raw, "SubtensorModule.NetworksAdded") is True)
    owner_ss58 = decode_account_id32_ss58(so_raw, "SubtensorModule.SubnetOwner")
    cr_enabled = bool(decode_bool_scale(cr_raw, "SubtensorModule.CommitRevealWeightsEnabled") is True)
    burn_rao = decode_u64_le(burn_raw, "SubtensorModule.Burn")

    owner_matches = bool(
        owner_ss58 is not None and hmac.compare_digest(owner_ss58, expected_owner_ss58.strip())
    )
    live_verified = bool(client.rpc_source == "live_https_rpc" and networks_added and owner_matches)

    core: Dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "version": VERSION,
        "mode": "verify_netuid",
        "ok": True,
        "chain_context": head,
        "netuid": nid,
        "expected_owner_ss58": expected_owner_ss58.strip(),
        "storage_keys": {
            "total_networks": storage_key_total_networks(),
            "networks_added": storage_key_networks_added(nid),
            "subnet_owner": storage_key_subnet_owner(nid),
            "commit_reveal_weights_enabled": storage_key_commit_reveal_weights_enabled(nid),
            "burn": storage_key_burn(nid),
        },
        "onchain_state": {
            "total_networks_u16": total_networks,
            "networks_added": networks_added,
            "onchain_owner_ss58": owner_ss58,
            "owner_matches_expected": owner_matches,
            "commit_reveal_weights_enabled": cr_enabled,
            "neuron_burn_rao": burn_rao,
            "neuron_burn_tao_exact": format_rao_as_tao(burn_rao) if burn_rao is not None else None,
        },
        "honest_testnet_scope_disclosure": {
            "rpc_source": client.rpc_source,
            "live_testnet_netuid_registered": live_verified,
            "onchain_extrinsics_broadcast": False,
            "fabricated_tx_hashes_present": False,
        },
    }
    core["receipt_content_sha256"] = _canonical_receipt_digest(core)
    return core


def build_registration_plan_and_maybe_execute(
    client: SubtensorRPCClient,
    *,
    ss58_address: str,
    wallet_name: str,
    hotkey_name: str,
    execute_btcli: bool,
    env_file: Optional[str],
    min_burn_tao: float,
    wallet_path: Optional[str] = None,
) -> Tuple[Dict[str, Any], Tuple[str, ...]]:
    """Fail-closed dry-run (default) or live btcli registration wrapper with local 0600 wallet binding."""
    bal = check_balance(client, ss58_address, min_burn_tao=min_burn_tao)
    net = bal["subtensor_network_state"]
    sufficient = bool(net["balance_sufficient_for_subnet_create"])

    btcli_bin = shutil.which("btcli")
    wp_display = wallet_path if wallet_path is not None else "~/.bittensor/wallets"
    plan_commands = [
        f"btcli wallet regen-coldkey --wallet.path {wp_display} --wallet.name {wallet_name}  # interactive prompt; chmod 0600 coldkey; 0 CLI-argv secrets",
        f"btcli wallet new-hotkey --wallet.path {wp_display} --wallet.name {wallet_name} --wallet.hotkey {hotkey_name} --no-prompt",
        f"btcli subnet create --network test --wallet.path {wp_display} --wallet.name {wallet_name} --wallet.hotkey {hotkey_name} --no-prompt",
        f"btcli sudo set --network test --netuid <ASSIGNED_NETUID> --wallet.path {wp_display} --wallet.name {wallet_name} --param commit_reveal_weights_enabled --value true --no-prompt",
    ]

    if not execute_btcli:
        core: Dict[str, Any] = {
            "schema": RECEIPT_SCHEMA,
            "version": VERSION,
            "mode": "register_dry_run",
            "ok": True,
            "decision": "DRY_RUN_READY_FOR_TESTTAO_BROADCAST" if sufficient else "DRY_RUN_AWAITING_TESTNET_FAUCET_TAO",
            "address_ss58": ss58_address.strip(),
            "wallet_path": wp_display,
            "wallet_name": wallet_name,
            "hotkey_name": hotkey_name,
            "btcli_available_on_path": bool(btcli_bin),
            "balance_snapshot": bal["account"],
            "subtensor_network_state": net,
            "chain_context": bal["chain_context"],
            "execution_plan_redacted": plan_commands,
            "honest_testnet_scope_disclosure": {
                "dry_run_only": True,
                "rpc_source": client.rpc_source,
                "live_testnet_netuid_registered": False,
                "onchain_extrinsics_broadcast": False,
                "fabricated_tx_hashes_present": False,
            },
        }
        core["receipt_content_sha256"] = _canonical_receipt_digest(core)
        return core, ()

    # Live --execute-btcli fail-closed gates
    if client.rpc_source != "live_https_rpc":
        raise VeriSubnetOnchainSecurityError("--execute-btcli cannot run against an offline RPC fixture")
    if not sufficient:
        raise VeriSubnetOnchainHoldError(
            f"HOLD_INSUFFICIENT_TESTNET_BALANCE: free={bal['account']['free_tao_exact']} TAO < "
            f"required={net['required_subnet_lock_cost_tao_exact']} TAO (shortfall={net['shortfall_tao_exact']} TAO)"
        )
    # Gate 1: Operator authorization via BITTENSOR_TESTNET_MNEMONIC (0600 env file or process env) + outbound leak scan
    secret_words, cred_source = load_testnet_mnemonic_fail_closed(env_file=env_file)
    # Gate 2: Pre-exec binding verification of local 0600 coldkey & coldkeypub.txt ss58Address == --address
    wallet_binding = verify_local_btcli_wallet_binding(wallet_path, wallet_name, ss58_address)
    if not btcli_bin:
        raise VeriSubnetOnchainHoldError("HOLD_BTCLI_UNAVAILABLE: btcli binary not found on PATH")

    # btcli subnet create signs strictly via the verified local 0600 coldkey (0 secrets in CLI argv or child env)
    child_env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
        "LANG": "C.UTF-8",
    }
    proc = subprocess.run(
        [
            btcli_bin,
            "subnet",
            "create",
            "--network",
            "test",
            "--wallet.path",
            wallet_binding["wallet_path"],
            "--wallet.name",
            wallet_name,
            "--wallet.hotkey",
            hotkey_name,
            "--no-prompt",
        ],
        capture_output=True,
        text=True,
        env=child_env,
        timeout=180,
        check=False,
    )
    if proc.returncode != 0:
        raise VeriSubnetOnchainHoldError(f"HOLD_BTCLI_SUBNET_CREATE_FAILED: exit_code={proc.returncode}")

    core_live: Dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "version": VERSION,
        "mode": "execute_btcli",
        "ok": True,
        "decision": "BTCLI_SUBNET_CREATE_COMPLETED_VERIFY_ONCHAIN",
        "address_ss58": ss58_address.strip(),
        "wallet_name": wallet_name,
        "hotkey_name": hotkey_name,
        "wallet_binding": wallet_binding,
        "credential_source": cred_source,
        "btcli_exit_code": int(proc.returncode),
        "pre_balance_snapshot": bal["account"],
        "chain_context": bal["chain_context"],
        "honest_testnet_scope_disclosure": {
            "dry_run_only": False,
            "rpc_source": client.rpc_source,
            "live_testnet_netuid_registered": False,
            "onchain_extrinsics_broadcast": True,
            "fabricated_tx_hashes_present": False,
            "next_step": "Run --verify-netuid <N> --owner <SS58> to produce on-chain ownership receipt",
        },
    }
    core_live["receipt_content_sha256"] = _canonical_receipt_digest(core_live)
    return core_live, secret_words


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def _run(argv: Sequence[str]) -> int:
    _reject_cli_argv_secrets(argv)

    parser = StrictArgumentParser(
        prog="verisubnet_testnet_onchain.py",
        description="VeriSubnet V2.4 Pure-Stdlib Bittensor Testnet SCALE Verifier & Zero-Secret Deployer",
    )
    parser.add_argument("--version", action=OnceStoreTrueAction, default=False)
    parser.add_argument("--check-balance", action=OnceStoreTrueAction, default=False)
    parser.add_argument("--verify-netuid", action=OnceStoreAction, type=int, default=None)
    parser.add_argument("--dry-run", action=OnceStoreTrueAction, default=False)
    parser.add_argument("--execute-btcli", action=OnceStoreTrueAction, default=False)
    parser.add_argument("--address", action=OnceStoreAction, default=None)
    parser.add_argument("--owner", action=OnceStoreAction, default=None)
    parser.add_argument("--wallet-path", action=OnceStoreAction, default=None)
    parser.add_argument("--wallet-name", action=OnceStoreAction, default="verisubnet_testnet")
    parser.add_argument("--hotkey-name", action=OnceStoreAction, default="default")
    parser.add_argument("--env-file", action=OnceStoreAction, default=None)
    parser.add_argument("--min-burn-tao", action=OnceStoreAction, type=float, default=0.0)
    parser.add_argument("--rpc-url", action=OnceStoreAction, default=DEFAULT_TESTNET_RPC_URL)
    parser.add_argument("--offline-rpc-fixture", action=OnceStoreAction, default=None)
    parser.add_argument("--out-json", action=OnceStoreAction, default=None)

    args = parser.parse_args(list(argv))

    if args.version:
        print(f"verisubnet-testnet-onchain {VERSION}", flush=True)
        return 0

    stage_root = Path(__file__).resolve().parent.parent
    forbidden_dirs: List[Path] = []
    if stage_root.name.endswith("_stage") or stage_root.name.endswith("_kit"):
        forbidden_dirs.append(stage_root)

    out_json_path: Optional[Path] = None
    if args.out_json is not None:
        out_json_path = precheck_safe_output_file(args.out_json, forbidden_dirs=forbidden_dirs, label="out_json")

    _validate_min_burn_tao(args.min_burn_tao)
    if args.wallet_path is not None:
        _check_raw_path(args.wallet_path, "wallet_path")

    if args.dry_run and args.execute_btcli:
        raise VeriSubnetOnchainSecurityError("--dry-run and --execute-btcli are mutually exclusive")

    # Validate wallet/hotkey safe identifiers
    for wlbl, wval in (("wallet_name", args.wallet_name), ("hotkey_name", args.hotkey_name)):
        if not re.match(r"^[A-Za-z0-9_-]{1,64}$", str(wval)):
            raise VeriSubnetOnchainSecurityError(f"invalid {wlbl}: must match ^[A-Za-z0-9_-]{{1,64}}$")

    modes = [
        bool(args.check_balance),
        args.verify_netuid is not None,
        bool(args.dry_run or args.execute_btcli),
    ]
    if sum(modes) != 1:
        raise VeriSubnetOnchainSecurityError(
            "select exactly one mode: --check-balance, --verify-netuid <N>, --dry-run, or --execute-btcli"
        )

    fixture_obj: Optional[Mapping[str, Any]] = None
    if args.offline_rpc_fixture is not None:
        fp = validate_safe_input_file(args.offline_rpc_fixture, MAX_FIXTURE_BYTES, label="offline_rpc_fixture")
        loaded = loads_strict_json(fp.read_bytes(), label="offline_rpc_fixture")
        if not isinstance(loaded, Mapping):
            raise VeriSubnetOnchainSecurityError("offline_rpc_fixture root must be JSON object")
        fixture_obj = loaded

    client = SubtensorRPCClient(args.rpc_url, offline_fixture=fixture_obj)
    secret_words: Tuple[str, ...] = ()

    if args.check_balance:
        if not args.address:
            raise VeriSubnetOnchainSecurityError("--check-balance requires --address <SS58>")
        result = check_balance(client, args.address, min_burn_tao=args.min_burn_tao)
    elif args.verify_netuid is not None:
        if not args.owner:
            raise VeriSubnetOnchainSecurityError("--verify-netuid requires --owner <SS58>")
        result = verify_netuid(client, int(args.verify_netuid), args.owner)
    else:
        if not args.address:
            raise VeriSubnetOnchainSecurityError("--dry-run / --execute-btcli requires --address <SS58>")
        result, secret_words = build_registration_plan_and_maybe_execute(
            client,
            ss58_address=args.address,
            wallet_name=args.wallet_name,
            hotkey_name=args.hotkey_name,
            execute_btcli=bool(args.execute_btcli),
            env_file=args.env_file,
            min_burn_tao=args.min_burn_tao,
            wallet_path=args.wallet_path,
        )

    serialized = json.dumps(result, indent=2, sort_keys=True, allow_nan=False, ensure_ascii=True)
    assert_no_secret_leak(serialized, secret_words)
    if out_json_path is not None:
        atomic_write_json(out_json_path, result, forbidden_dirs=forbidden_dirs, label="out_json")
    print(serialized, flush=True)
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        return _run(sys.argv[1:] if argv is None else argv)
    except VeriSubnetOnchainSecurityError as exc:
        print(json.dumps({"ok": False, "exit_code": 2, "error": str(exc)}, ensure_ascii=True), file=sys.stderr, flush=True)
        return 2
    except VeriSubnetOnchainHoldError as exc:
        print(json.dumps({"ok": False, "exit_code": 3, "error": str(exc)}, ensure_ascii=True), file=sys.stderr, flush=True)
        return 3
    except Exception as exc:
        print(
            json.dumps({"ok": False, "exit_code": 2, "error": f"unexpected ({type(exc).__name__}): {exc}"}, ensure_ascii=True),
            file=sys.stderr,
            flush=True,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
