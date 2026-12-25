#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.1 -- Fail-Closed Bittensor Testnet Pre-Flight & NetUID Registration Verifier.

Zero external dependencies (Python 3 standard library only):
  - Validates Opentensor HTTPS RPC host allowlist (test.finney.opentensor.ai / entrypoint-finney.opentensor.ai)
  - Computes Substrate twox128("SubtensorModule") + twox128("TotalNetworks") storage key
  - Decodes Substrate SCALE compact unsigned integers
  - Validates Substrate SS58 addresses (prefix 42, BLAKE2b-512 checksum over SS58PRE + payload)
  - Verifies pinned offline Opentensor Testnet RPC snapshots OR runs a live read-only HTTPS probe
  - Enforces testTAO balance floor and non-zero NetUID registration invariants before live launch
  - Fail-closed exit code 2 on invalid SS58, disallowed RPC hosts, sensitive output paths, or drift
"""

import sys

sys.dont_write_bytecode = True

import argparse
import datetime
import hashlib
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
TESTNET_RPC_URL = "https://test.finney.opentensor.ai:443"
FINNEY_RPC_URL = "https://entrypoint-finney.opentensor.ai:443"
ALLOWED_RPC_HOSTS = frozenset(
    {
        "test.finney.opentensor.ai",
        "entrypoint-finney.opentensor.ai",
    }
)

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

EXPECTED_TOTAL_NETWORKS_STORAGE_KEY = (
    "0x658faa385070e074c85bf6b568cf05555f3bb7bcd0a076a48abf8c256d221721"
)

_P1 = 0x9E3779B185EBCA87
_P2 = 0xC2B2AE3D27D4EB4F
_P3 = 0x165667B19E3779F9
_P4 = 0x85EBCA77C2B2AE63
_P5 = 0x27D4EB2F165667C5
_MASK64 = 0xFFFFFFFFFFFFFFFF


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


def substrate_storage_key(pallet: str, item: str) -> str:
    return "0x" + substrate_twox128_hex(pallet) + substrate_twox128_hex(item)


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


def verify_ss58_address(address: str, expected_format: int = SUBSTRATE_SS58_FORMAT) -> Tuple[bool, str]:
    """Verifies Substrate SS58 format prefix (42) and BLAKE2b-512 checksum."""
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
    resolved = p.resolve()
    if forbidden_roots:
        for root in forbidden_roots:
            r_res = Path(root).resolve()
            if resolved == r_res or r_res in resolved.parents:
                raise ValueError(f"Protected stage write rejected: {r_res}")
    return resolved


def validate_rpc_url(url: str) -> str:
    if not isinstance(url, str) or not url or any(c.isspace() for c in url):
        raise ValueError(f"Invalid RPC URL: {url!r}")
    sp = urllib.parse.urlsplit(url)
    if sp.scheme != "https":
        raise ValueError(f"Only HTTPS Opentensor RPC URLs are permitted: {url!r}")
    if sp.username is not None or sp.password is not None or "@" in sp.netloc:
        raise ValueError(f"Userinfo / '@' rejected in RPC URL: {url!r}")
    if sp.query or sp.fragment:
        raise ValueError(f"Query/fragment rejected in RPC URL: {url!r}")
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


def json_rpc_call(
    rpc_url: str,
    method: str,
    params: Optional[Sequence[Any]] = None,
    timeout_sec: float = 15.0,
) -> Any:
    safe_url = validate_rpc_url(rpc_url)
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params or [])}
    ).encode("utf-8")
    req = urllib.request.Request(
        safe_url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "VeriSubnet-V2.1/2.1"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        parsed = json.loads(resp.read().decode("utf-8"))
    if parsed.get("error") is not None:
        raise RuntimeError(f"Substrate RPC error on {method}: {parsed['error']}")
    return parsed.get("result")


def probe_live_testnet(rpc_url: str = TESTNET_RPC_URL, timeout_sec: float = 15.0) -> Dict[str, Any]:
    safe_url = validate_rpc_url(rpc_url)
    chain_name = json_rpc_call(safe_url, "system_chain", timeout_sec=timeout_sec)
    health = json_rpc_call(safe_url, "system_health", timeout_sec=timeout_sec)
    props = json_rpc_call(safe_url, "system_properties", timeout_sec=timeout_sec)
    header = json_rpc_call(safe_url, "chain_getHeader", timeout_sec=timeout_sec)
    finalized_hash = json_rpc_call(safe_url, "chain_getFinalizedHead", timeout_sec=timeout_sec)
    runtime = json_rpc_call(safe_url, "state_getRuntimeVersion", timeout_sec=timeout_sec)

    block_hex = str(header.get("number", "0x0"))
    block_number = int(block_hex, 16)
    total_key = substrate_storage_key("SubtensorModule", "TotalNetworks")
    total_raw = json_rpc_call(safe_url, "state_getStorage", [total_key], timeout_sec=timeout_sec)
    total_u16: Optional[int] = None
    if isinstance(total_raw, str) and total_raw.startswith("0x") and len(total_raw) >= 6:
        total_u16 = int.from_bytes(bytes.fromhex(total_raw[2:])[:2], "little")

    return {
        "schema_version": "2.1.0",
        "probe_type": "LIVE_SUBSTRATE_RPC_READONLY",
        "rpc_url": safe_url,
        "observed_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "system_chain": chain_name,
        "system_health": health,
        "system_properties": props,
        "head_block_hex": block_hex,
        "head_block_number": block_number,
        "finalized_head_hash": finalized_hash,
        "runtime_version": {
            "specName": runtime.get("specName"),
            "specVersion": runtime.get("specVersion"),
            "transactionVersion": runtime.get("transactionVersion"),
        },
        "subtensor_storage_probe": {
            "total_networks_storage_key": total_key,
            "total_networks_raw_hex": total_raw,
            "total_networks_u16": total_u16,
        },
    }


def verify_testnet_snapshot(snapshot: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Fail-closed invariant check on a Bittensor Testnet Substrate RPC snapshot."""
    errs: List[str] = []
    if not isinstance(snapshot, dict):
        return False, ["Snapshot must be a JSON object"]
    try:
        validate_rpc_url(str(snapshot.get("rpc_url", "")))
    except ValueError as exc:
        errs.append(str(exc))

    if snapshot.get("system_chain") != "Bittensor":
        errs.append(f"Unexpected system_chain: {snapshot.get('system_chain')!r}")
    props = snapshot.get("system_properties", {})
    if props.get("ss58Format") != 42 or props.get("tokenDecimals") != 9:
        errs.append("Expected ss58Format=42 and tokenDecimals=9")

    block_num = snapshot.get("head_block_number")
    block_hex = str(snapshot.get("head_block_hex", ""))
    if not isinstance(block_num, int) or block_num < 8_000_000:
        errs.append(f"Invalid head_block_number: {block_num!r}")
    elif not block_hex.startswith("0x") or int(block_hex, 16) != block_num:
        errs.append(f"head_block_hex {block_hex!r} mismatches head_block_number {block_num}")

    probe = snapshot.get("subtensor_storage_probe", {})
    computed_key = substrate_storage_key("SubtensorModule", "TotalNetworks")
    if computed_key != EXPECTED_TOTAL_NETWORKS_STORAGE_KEY:
        errs.append("twox128 TotalNetworks key self-check mismatch")
    if probe.get("total_networks_storage_key") != computed_key:
        errs.append("Snapshot storage key does not match twox128(SubtensorModule::TotalNetworks)")
    raw_hex = str(probe.get("total_networks_raw_hex", ""))
    total_u16 = probe.get("total_networks_u16")
    if not raw_hex.startswith("0x") or len(raw_hex) < 6:
        errs.append("Missing total_networks_raw_hex")
    else:
        decoded_u16 = int.from_bytes(bytes.fromhex(raw_hex[2:])[:2], "little")
        if decoded_u16 != total_u16:
            errs.append(f"total_networks_u16 {total_u16} != LE decode {decoded_u16}")
    if probe.get("subnets_info_runtime_api_vec_len") not in (None, total_u16):
        errs.append("TotalNetworks storage disagrees with SubnetInfoRuntimeApi vec length")

    return len(errs) == 0, errs


def verify_registration_readiness(
    coldkey_ss58: str,
    miner_ss58: str,
    validator_ss58: str,
    balance_tao: float,
    min_burn_tao: float = 100.0,
    netuid: Optional[int] = None,
) -> Tuple[bool, List[str]]:
    """Fail-closed gate verifying SS58 identities, distinct hotkeys, balance floor, and NetUID."""
    errs: List[str] = []
    for role, addr in (
        ("coldkey", coldkey_ss58),
        ("miner_hotkey", miner_ss58),
        ("validator_hotkey", validator_ss58),
    ):
        ok, reason = verify_ss58_address(addr)
        if not ok:
            errs.append(f"{role} invalid ({reason})")

    if miner_ss58 and validator_ss58 and miner_ss58 == validator_ss58:
        errs.append("miner_hotkey and validator_hotkey must be distinct SS58 keys")

    if not isinstance(balance_tao, (int, float)) or isinstance(balance_tao, bool) or balance_tao < 0.0:
        errs.append("Invalid testTAO balance")
    elif float(balance_tao) < float(min_burn_tao):
        errs.append(
            f"Insufficient testTAO balance: {balance_tao:.4f} < required floor {min_burn_tao:.4f} "
            "(claim free testTAO from official Bittensor Discord #testnet-faucet)"
        )

    if netuid is not None:
        if not isinstance(netuid, int) or isinstance(netuid, bool) or netuid <= 0 or netuid > 4096:
            errs.append(f"Invalid Testnet NetUID: {netuid!r}")

    return len(errs) == 0, errs


def atomic_write_json(path: Path, obj: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(obj, indent=2, ensure_ascii=True) + "\n")
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="VeriSubnet V2.1 Fail-Closed Testnet Preflight Verifier")
    parser.add_argument("--verify-offline-snapshot", default="", help="Path to pinned manifest or testnet_rpc_receipt.json")
    parser.add_argument("--probe-live-testnet", action="store_true", help="Run live read-only Opentensor Testnet HTTPS probe")
    parser.add_argument("--rpc-url", default=TESTNET_RPC_URL, help="Allowlisted Opentensor HTTPS RPC URL")
    parser.add_argument("--out-json", default="", help="Optional safe output path for JSON receipt")
    parser.add_argument("--check-wallet", action="store_true", help="Validate coldkey/hotkeys SS58 and balance floor")
    parser.add_argument("--coldkey", default="", help="Coldkey SS58 address")
    parser.add_argument("--miner-hotkey", default="", help="Miner hotkey SS58 address")
    parser.add_argument("--validator-hotkey", default="", help="Validator hotkey SS58 address")
    parser.add_argument("--balance-tao", type=float, default=0.0, help="Observed testTAO balance")
    parser.add_argument("--min-burn-tao", type=float, default=100.0, help="Minimum required testTAO floor")
    parser.add_argument("--netuid", type=int, default=0, help="Optional positive Testnet NetUID to validate")
    parser.add_argument("--allow-stage-write", action="store_true", help="Allow writing inside stage directory")
    args = parser.parse_args(argv)

    forbidden = None if args.allow_stage_write else [STAGE_ROOT]

    try:
        if args.verify_offline_snapshot:
            snap_path = Path(args.verify_offline_snapshot)
            raw = json.loads(snap_path.read_text(encoding="utf-8"))
            snap = raw["testnet_rpc_receipt"] if "testnet_rpc_receipt" in raw else raw
            ok, errs = verify_testnet_snapshot(snap)
            if not ok:
                print("PREFLIGHT_FAIL: " + "; ".join(errs), file=sys.stderr)
                return 2
            print(
                json.dumps(
                    {
                        "status": "OFFLINE_SNAPSHOT_VERIFIED",
                        "head_block_number": snap["head_block_number"],
                        "spec_version": snap["runtime_version"]["specVersion"],
                        "total_networks_u16": snap["subtensor_storage_probe"]["total_networks_u16"],
                        "storage_key_verified": True,
                    }
                )
            )
            return 0

        if args.probe_live_testnet:
            rec = probe_live_testnet(args.rpc_url)
            ok, errs = verify_testnet_snapshot(rec)
            if not ok:
                print("LIVE_PROBE_FAIL: " + "; ".join(errs), file=sys.stderr)
                return 2
            if args.out_json:
                out_p = validate_safe_output_path(args.out_json, forbidden_roots=forbidden)
                atomic_write_json(out_p, rec)
            print(json.dumps({"status": "LIVE_TESTNET_PROBE_PASS", **rec}, indent=2))
            return 0

        if args.check_wallet:
            netuid_val = args.netuid if args.netuid > 0 else None
            ok, errs = verify_registration_readiness(
                coldkey_ss58=args.coldkey,
                miner_ss58=args.miner_hotkey,
                validator_ss58=args.validator_hotkey,
                balance_tao=args.balance_tao,
                min_burn_tao=args.min_burn_tao,
                netuid=netuid_val,
            )
            if not ok:
                print("WALLET_GATE_FAIL: " + "; ".join(errs), file=sys.stderr)
                return 2
            out_obj = {
                "status": "WALLET_READY_FOR_TESTNET_REGISTRATION",
                "coldkey": args.coldkey,
                "miner_hotkey": args.miner_hotkey,
                "validator_hotkey": args.validator_hotkey,
                "balance_tao": args.balance_tao,
                "min_burn_tao": args.min_burn_tao,
                "netuid": netuid_val,
            }
            if args.out_json:
                out_p = validate_safe_output_path(args.out_json, forbidden_roots=forbidden)
                atomic_write_json(out_p, out_obj)
            print(json.dumps(out_obj))
            return 0

        parser.print_help(sys.stderr)
        return 2
    except (ValueError, RuntimeError, OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
        print(f"PREFLIGHT_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
