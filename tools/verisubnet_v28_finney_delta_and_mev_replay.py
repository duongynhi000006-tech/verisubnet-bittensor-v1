#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.8 -- Multi-Block Live Finney Mainnet Delta, Reserve-Velocity Auditor
& Deterministic Block-Level dTAO MEV-Sandwich / Slippage-Cap Replay Engine.

100% Pure Python 3.10+ standard library (zero third-party packages, zero GPU,
zero ast.Assert, zero bare except, exact integer rao/bps/e6 arithmetic):
  1. Multi-Block Finney Mainnet Delta & Reserve-Velocity Auditor comparing two real
     read-only Opentensor Finney block snapshots (pinned T0 Block #9,800,186
     0xc4dedf0f... vs committed fresh live T1 Block #9,803,883 0x7c7850c3...,
     +3,697 blocks across all 16 flagship subnets) for exact rao TAO-reserve
     velocity, spot-price drift, Alpha_out/Alpha_in overhang expansion, and
     validator StakeWeight / Nakamoto-50 / Top-1 / Top-3 / HHI / Gini deltas
     (emitting VS-DTAO-003 and VS-YUMA-009 findings).
  2. Deterministic Block-Level dTAO MEV-Sandwich & Slippage-Cap Replay Engine
     replaying 16 adversarial + 16 honest blocks on every real Finney 16-subnet
     pool state (256 adversarial + 256 honest blocks total) across 4 concrete
     on-chain AMM defense policies:
       - P0: Unprotected constant-product AMM baseline
       - P1: Depth-adaptive caller slippage cap (25..150 bps)
       - P2: Dynamic anti-MEV intra-block round-trip volatility fee (LP-retained)
       - P3: Combined VeriSubnet defense (Adaptive Slippage Cap + Dynamic
             Volatility Fee + 200-bps Rolling 8-Block TWAP Circuit Breaker)
     proving exact rao MEV prevented, 100% honest trade liveness, and strict
     k_after >= k_before monotonicity on every swap.
  3. Optional read-only Opentensor HTTPS JSON-RPC live snapshot fetcher
     (--fetch-live) protected by a strict urlsplit SSRF allowlist (ONLY official
     Opentensor HTTPS :443 endpoints, 0 redirects, 0 extrinsics broadcast).
  4. Fail-closed CLI with strict path, symlink, restricted-token (7/7),
     duplicate-flag, stage-root write-lock, and OPSEC output hygiene (exit 2).
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import datetime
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
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
STAGE_ROOT = TOOLS_DIR.parent
DEFAULT_T1_SNAPSHOT_PATH = STAGE_ROOT / "benchmarks" / "finney_block_9803883_live_snapshot.json"

TOOL_NAME = "verisubnet-v28-finney-delta-mev"
TOOL_VERSION = "2.8.0"
REPORT_SCHEMA = "verisubnet_v28_finney_delta_mev_report_v1"
SNAPSHOT_SCHEMA_V22 = "verisubnet-v22-live-yuma-audit-v1"

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
U16_MAX = 65_535
U64_MAX = 0xFFFFFFFFFFFFFFFF
KAPPA_STRICT_U16 = 32_768

# Multi-block delta alert thresholds (exact integer bps)
THIN_POOL_TAO_THRESHOLD_RAO = 10_000 * RAO_PER_TAO
RESERVE_DRAIN_VELOCITY_BPS = -100
THIN_POOL_DRAIN_VELOCITY_BPS = -50
OVERHANG_SURGE_DELTA_BPS = 1_000
OVERHANG_HIGH_FLOOR_BPS = 20_000
TOP1_SURGE_THRESHOLD_BPS = 250
HHI_SURGE_THRESHOLD_BPS = 200

# Block-level MEV replay & defense policy parameters (exact integer bps)
REPLAY_BLOCKS_PER_SUBNET = 16
TWAP_WINDOW_BLOCKS = 8
TWAP_CIRCUIT_BREAKER_BPS = 200
ADAPTIVE_SLIP_MIN_BPS = 25
ADAPTIVE_SLIP_MAX_BPS = 150
DYNAMIC_BASE_FEE_BPS = 30
DYNAMIC_VOL_FEE_CAP_BPS = 450

# Pinned Finney Mainnet T0 (Block #9,800,186) & T1 (Block #9,803,883) metadata
FINNEY_T0_BLOCK_NUMBER = 9_800_186
FINNEY_T0_BLOCK_HASH = "0xc4dedf0fe90244507f3e0156d1642da21bdcbd216608b58479e49395e89e3296"
FINNEY_T0_OBSERVED_UTC = "2026-12-25T13:52:09Z"

FINNEY_T1_BLOCK_NUMBER = 9_803_883
FINNEY_T1_BLOCK_HASH = "0x7c7850c31a8166972be3b11394e623e8fcc82bedaa0d0eb9bb0ab38a65bec6d0"
FINNEY_T1_OBSERVED_UTC = "2026-12-26T02:11:36Z"
FINNEY_T1_SNAPSHOT_SHA256 = "ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972"

# Read-only Opentensor RPC SSRF allowlist
FINNEY_RPC_URL = "https://entrypoint-finney.opentensor.ai:443"
TESTNET_RPC_URL = "https://test.finney.opentensor.ai:443"
ALLOWED_RPC_HOSTS = frozenset({
    "entrypoint-finney.opentensor.ai",
    "test.finney.opentensor.ai",
})
DEFAULT_SCAN_NETUIDS: Tuple[int, ...] = (1, 3, 4, 5, 8, 9, 13, 18, 19, 21, 34, 44, 51, 56, 61, 64)

SS58_PREFIX_BYTES = b"SS58PRE"
SUBSTRATE_SS58_FORMAT = 42
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

_P1 = 0x9E3779B185EBCA87
_P2 = 0xC2B2AE3D27D4EB4F
_P3 = 0x165667B19E3779F9
_P4 = 0x85EBCA77C2B2AE63
_P5 = 0x27D4EB2F165667C5
_MASK64 = 0xFFFFFFFFFFFFFFFF

# Verbatim read-only Finney Mainnet Block #9,800,186 (0xc4dedf0f...) 16-subnet baseline
FINNEY_T0_BLOCK_9800186_SUBNETS: Tuple[Dict[str, Any], ...] = (
    {"netuid": 1, "name": "Apex", "kappa_u16": 32767, "tempo_blocks": 99, "subnet_tao_pool_rao": 19816486018605, "subnet_alpha_in_rao": 4022827067896720, "subnet_alpha_out_rao": 2618807654206126, "top1_direct_alpha_stake_rao": 415860189665473, "top1_hotkey_ss58": "5HbNZ77cXQXbUjXG3YLVBGk6N4WbtKtGQYAWLXd2aWa8fqGe", "stake_weight_nonzero_u16": [49650, 6307, 5659, 1198, 1035, 848, 693, 46, 34, 31, 27]},
    {"netuid": 3, "name": "Teutonic", "kappa_u16": 32767, "tempo_blocks": 360, "subnet_tao_pool_rao": 63003121725541, "subnet_alpha_in_rao": 3152290483668253, "subnet_alpha_out_rao": 3677928622390917, "top1_direct_alpha_stake_rao": 11971457566559, "top1_hotkey_ss58": "5E6yHkmZmSpBT5aa2rNZcmeYa1y3N9jw1h7g53oNPzMUpnqG", "stake_weight_nonzero_u16": [65474, 32, 27]},
    {"netuid": 4, "name": "Targon", "kappa_u16": 32767, "tempo_blocks": 360, "subnet_tao_pool_rao": 128430278502846, "subnet_alpha_in_rao": 2814191118896915, "subnet_alpha_out_rao": 4212349550974383, "top1_direct_alpha_stake_rao": 1239941519208986, "top1_hotkey_ss58": "5ERJLYPFSqWb7pv2NF64AnGjz5dL6DmJrsQ9WjiWy7ANrsJ8", "stake_weight_nonzero_u16": [33102, 13656, 11875, 3531, 1999, 562, 274, 126, 109, 67, 66, 59, 45, 29, 28]},
    {"netuid": 5, "name": "Hone", "kappa_u16": 32767, "tempo_blocks": 360, "subnet_tao_pool_rao": 32801436072924, "subnet_alpha_in_rao": 2831046892117511, "subnet_alpha_out_rao": 3690037899135992, "top1_direct_alpha_stake_rao": 85273876724660, "top1_hotkey_ss58": "5FWFRpkjPCGRmY9H7YiEf6gJ6Ch4dsK5X6cCC4Ry4RZ3dWWn", "stake_weight_nonzero_u16": [48425, 6229, 4613, 1955, 1666, 843, 766, 642, 392]},
    {"netuid": 8, "name": "Vanta", "kappa_u16": 32767, "tempo_blocks": 360, "subnet_tao_pool_rao": 95105199285111, "subnet_alpha_in_rao": 2528877929552657, "subnet_alpha_out_rao": 4329459096892451, "top1_direct_alpha_stake_rao": 1794848483612650, "top1_hotkey_ss58": "5FeNwZ5oAqcJMitNqGx71vxGRWJhsdTqxFGVwPRfg8h2UZmo", "stake_weight_nonzero_u16": [30125, 18985, 7775, 4238, 922, 834, 826, 634, 425, 318, 208, 178, 32, 29]},
    {"netuid": 9, "name": "iota", "kappa_u16": 32767, "tempo_blocks": 360, "subnet_tao_pool_rao": 54343650274912, "subnet_alpha_in_rao": 2270889322798429, "subnet_alpha_out_rao": 4618243077761665, "top1_direct_alpha_stake_rao": 121594998117679, "top1_hotkey_ss58": "5E2LP6EnZ54m3wS8s1yPvD5c3xo71kQroBw7aUVK32TKeZ5u", "stake_weight_nonzero_u16": [29571, 22012, 5601, 3455, 1523, 910, 642, 634, 518, 374, 160, 70, 58]},
    {"netuid": 13, "name": "Data Universe", "kappa_u16": 32767, "tempo_blocks": 360, "subnet_tao_pool_rao": 15326106308980, "subnet_alpha_in_rao": 3833253622291315, "subnet_alpha_out_rao": 2908541756575065, "top1_direct_alpha_stake_rao": 356278684304089, "top1_hotkey_ss58": "5ChzWkapDYgVxT88ZmBQS8QM63V9VWSA3eFpSipsX2xbTNZN", "stake_weight_nonzero_u16": [35347, 8073, 7112, 6496, 4226, 2015, 1149, 1114]},
    {"netuid": 18, "name": "Zeus", "kappa_u16": 32767, "tempo_blocks": 1800, "subnet_tao_pool_rao": 8113128177150, "subnet_alpha_in_rao": 3223204951848026, "subnet_alpha_out_rao": 3265672149513701, "top1_direct_alpha_stake_rao": 1199024382154518, "top1_hotkey_ss58": "5DCSySUE9aubXTpnnwu5hxBUaMJM7G1L2c5yjuSNaTNwoWyG", "stake_weight_nonzero_u16": [48774, 8730, 3740, 3106, 843, 340]},
    {"netuid": 19, "name": "blockmachine", "kappa_u16": 32767, "tempo_blocks": 7200, "subnet_tao_pool_rao": 27405809938261, "subnet_alpha_in_rao": 3938823867167485, "subnet_alpha_out_rao": 2841791143300177, "top1_direct_alpha_stake_rao": 186759052623512, "top1_hotkey_ss58": "5F74XGivtcYHShWybigRAuqFzdUqp4XxwK6G29rsfT6WNBDs", "stake_weight_nonzero_u16": [29210, 14773, 6972, 5175, 5002, 1556, 1094, 803, 635, 151, 45, 44, 42, 26]},
    {"netuid": 21, "name": "AdTAO", "kappa_u16": 32767, "tempo_blocks": 360, "subnet_tao_pool_rao": 5925823938280, "subnet_alpha_in_rao": 2888729074063160, "subnet_alpha_out_rao": 3849730995572637, "top1_direct_alpha_stake_rao": 611985129914218, "top1_hotkey_ss58": "5GuiHBTfciFauoF1XuyvVuWYrQaS7LExrbsqV5EmDU2ibJEz", "stake_weight_nonzero_u16": [34876, 20649, 3195, 1722, 1307, 688, 556, 476, 237, 224, 212, 209, 198, 146, 71, 57, 30, 25, 25, 25, 24, 24, 24, 22, 20, 19, 18, 18, 18, 18, 17, 17, 17, 17, 17, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16]},
    {"netuid": 34, "name": "Yugos", "kappa_u16": 32767, "tempo_blocks": 360, "subnet_tao_pool_rao": 33296418751358, "subnet_alpha_in_rao": 3247496564493063, "subnet_alpha_out_rao": 3204857983630302, "top1_direct_alpha_stake_rao": 1791159197604701, "top1_hotkey_ss58": "5HjBSeeoz52CLfvDWDkzupqrYLHz1oToDPHjdmJjc4TF68LQ", "stake_weight_nonzero_u16": [59748, 3947, 834, 802, 93, 88, 20]},
    {"netuid": 44, "name": "Autonomy", "kappa_u16": 32767, "tempo_blocks": 360, "subnet_tao_pool_rao": 55893592952814, "subnet_alpha_in_rao": 2276814676879574, "subnet_alpha_out_rao": 4495519154582441, "top1_direct_alpha_stake_rao": 97151822829678, "top1_hotkey_ss58": "5DFwFpurRFaT5VtjdsATUnRakGhvUdgCghF61457QbWdsnJp", "stake_weight_nonzero_u16": [17869, 15273, 11806, 8516, 4174, 3371, 2092, 2045, 121, 95, 80, 38, 30, 17]},
    {"netuid": 51, "name": "lium.io", "kappa_u16": 32767, "tempo_blocks": 360, "subnet_tao_pool_rao": 186675204542104, "subnet_alpha_in_rao": 1670134326865019, "subnet_alpha_out_rao": 5045184580625825, "top1_direct_alpha_stake_rao": 8453835946721, "top1_hotkey_ss58": "5F1aH9124FPvDNMWKgPCCJ8WeBBV3B3vpijDCyxZVyZgrEV9", "stake_weight_nonzero_u16": [44560, 7879, 4874, 3906, 1395, 1259, 599, 545, 366, 96, 50]},
    {"netuid": 56, "name": "Gradients", "kappa_u16": 32767, "tempo_blocks": 360, "subnet_tao_pool_rao": 47028015757723, "subnet_alpha_in_rao": 3239693095269086, "subnet_alpha_out_rao": 3573295875100706, "top1_direct_alpha_stake_rao": 682351465599446, "top1_hotkey_ss58": "5Et6iAXpq7n6X1QSEHbup5iwfcrotY4sCJaeju9SnZLc2Nov", "stake_weight_nonzero_u16": [26332, 12997, 8903, 6399, 4819, 2429, 1173, 1164, 604, 504, 97, 44, 39, 25]},
    {"netuid": 61, "name": "RedTeam", "kappa_u16": 32767, "tempo_blocks": 360, "subnet_tao_pool_rao": 8825986347510, "subnet_alpha_in_rao": 2155781126049153, "subnet_alpha_out_rao": 4671821617503094, "top1_direct_alpha_stake_rao": 59856808415, "top1_hotkey_ss58": "5Ft6tUwenn6oeRdBHN4c8NbqBSvCnew2FJqdSQBhC4oWSL61", "stake_weight_nonzero_u16": [17372, 12678, 12364, 12143, 4467, 3579, 1785, 594, 524, 24]},
    {"netuid": 64, "name": "Chutes", "kappa_u16": 32767, "tempo_blocks": 360, "subnet_tao_pool_rao": 181049214552400, "subnet_alpha_in_rao": 3210360155296967, "subnet_alpha_out_rao": 3797714207574240, "top1_direct_alpha_stake_rao": 397549201826234, "top1_hotkey_ss58": "5DU1dvXbvjVRs5omKrbZzLNB6ZL9uNnzQrS1H8MFcSdFS7ww", "stake_weight_nonzero_u16": [18343, 16408, 16272, 6143, 5259, 846, 611, 396, 344, 215, 190, 98, 86, 59, 57, 54, 49, 40, 33, 21]},
)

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


class FinneyDeltaMevError(ValueError):
    """Fail-closed V2.8 multi-block Finney delta, MEV replay, RPC, or path error (CLI exit 2)."""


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
            raise FinneyDeltaMevError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise FinneyDeltaMevError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgParser(argparse.ArgumentParser):
    """ArgParser raising FinneyDeltaMevError instead of direct sys.exit."""

    def error(self, message: str) -> None:
        raise FinneyDeltaMevError(f"CLI argument error: {message}")


# ---------------------------------------------------------------------------
# 1. Fail-Closed Path, JSON, SSRF & OPSEC Guards
# ---------------------------------------------------------------------------

def _check_raw_path(raw: str, label: str) -> pathlib.Path:
    if not isinstance(raw, str) or not raw:
        raise FinneyDeltaMevError(f"{label}: empty path rejected")
    if raw != raw.strip():
        raise FinneyDeltaMevError(f"{label}: leading or trailing whitespace rejected")
    if raw.startswith(("//", "\\\\", "/\\", "\\/")) or raw.replace("\\", "/").startswith("//"):
        raise FinneyDeltaMevError(f"{label}: UNC or double-slash path rejected")
    if raw.startswith(("\\\\?\\", "//?/", "\\\\.\\", "//./")):
        raise FinneyDeltaMevError(f"{label}: device prefix rejected")
    for ch in raw:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise FinneyDeltaMevError(f"{label}: control character 0x{code:02X} rejected")
    try:
        raw.encode("ascii")
    except UnicodeEncodeError as exc:
        raise FinneyDeltaMevError(f"{label}: non-ASCII path rejected") from exc
    if ".." in raw.replace("\\", "/").split("/"):
        raise FinneyDeltaMevError(f"{label}: parent traversal '..' rejected")
    p = pathlib.Path(raw)
    if ".." in p.parts:
        raise FinneyDeltaMevError(f"{label}: parent traversal '..' rejected")
    for part in p.parts:
        if part and part != part.strip():
            raise FinneyDeltaMevError(f"{label}: whitespace-padded component rejected")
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
                raise FinneyDeltaMevError(f"{label}: cannot stat path ({exc})") from exc
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                raise FinneyDeltaMevError(f"{label}: symlink rejected along path")
            if (
                stat.S_ISFIFO(mode)
                or stat.S_ISCHR(mode)
                or stat.S_ISBLK(mode)
                or stat.S_ISSOCK(mode)
            ):
                raise FinneyDeltaMevError(f"{label}: special device or FIFO rejected")
            if is_leaf and expect_file and not stat.S_ISREG(mode):
                raise FinneyDeltaMevError(f"{label}: target must be a regular file")
            if not is_leaf and not stat.S_ISDIR(mode):
                raise FinneyDeltaMevError(f"{label}: non-directory ancestor rejected")
        elif is_leaf and must_exist:
            raise FinneyDeltaMevError(f"{label}: file not found ({p_abs.name})")


def check_restricted_output_segments(path: pathlib.Path, label: str) -> None:
    for seg in path.parts:
        if seg in ("", "/", "\\"):
            continue
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise FinneyDeltaMevError(
                    f"{label}: restricted sensitive path token '{tok}' blocked ({seg!r})"
                )
        for pfx in SECRET_DOT_PREFIXES:
            if low == pfx or low.startswith(pfx + ".") or low.startswith(pfx + "_"):
                raise FinneyDeltaMevError(f"{label}: secret dotfile segment blocked ({seg!r})")
        for ext in SECRET_EXTS:
            if low.endswith(ext):
                raise FinneyDeltaMevError(f"{label}: secret file extension blocked ({seg!r})")


def validate_safe_output_json_path(raw: str, label: str = "--out-json") -> pathlib.Path:
    p = _check_raw_path(raw, label)
    if not p.name.lower().endswith(".json"):
        raise FinneyDeltaMevError(f"{label}: output path must end with .json")
    check_restricted_output_segments(p, label)
    p_abs = pathlib.Path(os.path.abspath(str(p)))
    check_restricted_output_segments(p_abs, label)
    _assert_no_symlinks_or_specials(p_abs, label, expect_file=True, must_exist=False)

    norm = p_abs.as_posix().rstrip("/")
    for pref in PROTECTED_SYSTEM_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            raise FinneyDeltaMevError(f"{label}: protected system directory rejected ({pref})")
    resolved = p_abs.resolve()
    sr = STAGE_ROOT.resolve()
    if resolved == sr or sr in resolved.parents:
        raise FinneyDeltaMevError(f"{label}: writes inside immutable stage root forbidden")
    for anc in (resolved, *resolved.parents):
        low = anc.name.lower()
        if low in PROTECTED_DIR_EXACT or any(low.endswith(s) for s in PROTECTED_DIR_SUFFIXES):
            raise FinneyDeltaMevError(f"{label}: writes inside protected directory '{low}' forbidden")
    return p_abs


def validate_safe_input_json_path(raw: str, label: str) -> pathlib.Path:
    p = _check_raw_path(raw, label)
    if not p.name.lower().endswith(".json"):
        raise FinneyDeltaMevError(f"{label}: input path must end with .json")
    p_abs = pathlib.Path(os.path.abspath(str(p)))
    _assert_no_symlinks_or_specials(p_abs, label, expect_file=True, must_exist=True)
    return p_abs


def validate_rpc_url(url: str) -> str:
    """Strict urlsplit SSRF allowlist: ONLY official Opentensor HTTPS :443 endpoints."""
    if not isinstance(url, str) or not url:
        raise FinneyDeltaMevError(f"invalid RPC URL: {url!r}")
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in url) or "\\" in url:
        raise FinneyDeltaMevError(f"control/whitespace/non-ASCII/backslash rejected in RPC URL: {url!r}")
    sp = urllib.parse.urlsplit(url)
    if sp.scheme != "https":
        raise FinneyDeltaMevError(f"only HTTPS Opentensor RPC URLs are permitted: {url!r}")
    if sp.username is not None or sp.password is not None or "@" in sp.netloc:
        raise FinneyDeltaMevError(f"userinfo / '@' rejected in RPC URL: {url!r}")
    if "[" in sp.netloc or "]" in sp.netloc:
        raise FinneyDeltaMevError(f"IPv6 literal host rejected in RPC URL: {url!r}")
    if sp.query or sp.fragment or "?" in url or "#" in url:
        raise FinneyDeltaMevError(f"query/fragment rejected in RPC URL: {url!r}")
    if sp.path not in ("", "/"):
        raise FinneyDeltaMevError(f"non-root path rejected in RPC URL: {url!r}")
    try:
        port = sp.port
    except ValueError as exc:
        raise FinneyDeltaMevError(f"invalid port in RPC URL: {url!r}") from exc
    if port not in (None, 443):
        raise FinneyDeltaMevError(f"only default HTTPS port 443 is permitted: {url!r}")
    host = (sp.hostname or "").lower()
    if host not in ALLOWED_RPC_HOSTS:
        raise FinneyDeltaMevError(f"RPC host {host!r} not in Opentensor allowlist {sorted(ALLOWED_RPC_HOSTS)}")
    return url


def load_strict_json_file(path: pathlib.Path, *, label: str, max_bytes: int = 16 * 1024 * 1024) -> Any:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise FinneyDeltaMevError(f"{label}: cannot open regular file ({exc.strerror or exc})") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FinneyDeltaMevError(f"{label}: not a regular file")
        if st.st_size > max_bytes:
            raise FinneyDeltaMevError(f"{label}: exceeds max_bytes={max_bytes}")
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise FinneyDeltaMevError(f"{label}: stream exceeded max_bytes={max_bytes}")
            chunks.append(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)

    if b"\x00" in raw or b"\r" in raw:
        raise FinneyDeltaMevError(f"{label}: NUL or CR bytes rejected")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise FinneyDeltaMevError(f"{label}: non-ASCII bytes rejected") from exc

    def _reject_dup_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise FinneyDeltaMevError(f"{label}: duplicate JSON key rejected ({k!r})")
            out[k] = v
        return out

    def _reject_nonfinite(tok: str) -> Any:
        raise FinneyDeltaMevError(f"{label}: non-finite JSON token rejected ({tok!r})")

    try:
        return json.loads(text, object_pairs_hook=_reject_dup_keys, parse_constant=_reject_nonfinite)
    except FinneyDeltaMevError:
        raise
    except (ValueError, RecursionError, OverflowError) as exc:
        raise FinneyDeltaMevError(f"{label}: strict JSON parse failed ({exc})") from exc


def assert_output_hygiene(text: str, *, label: str) -> None:
    if "\x00" in text or "\r" in text:
        raise FinneyDeltaMevError(f"{label}: output contains NUL or CR")
    try:
        text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise FinneyDeltaMevError(f"{label}: output contains non-ASCII character") from exc
    for pname, rx in OPSEC_OUTPUT_PATTERNS:
        if rx.search(text):
            raise FinneyDeltaMevError(f"{label}: output failed OPSEC hygiene ({pname})")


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


def canonical_json_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


def _format_tao(rao: int) -> str:
    sign = "-" if rao < 0 else ""
    mag = abs(int(rao))
    whole = mag // RAO_PER_TAO
    frac = (mag % RAO_PER_TAO) // 1_000
    return f"{sign}{whole}.{frac:06d}"


def _signed_div_trunc(num: int, den: int) -> int:
    """Symmetric exact integer division truncated toward zero (zero float drift)."""
    if den <= 0:
        raise FinneyDeltaMevError("denominator must be strictly positive")
    if num >= 0:
        return num // den
    return -((-num) // den)


def _signed_bps(delta: int, base: int) -> int:
    """Symmetric exact integer basis-points change truncated toward zero."""
    if base <= 0:
        raise FinneyDeltaMevError("base value for bps calculation must be strictly positive")
    return _signed_div_trunc(delta * BPS_DENOMINATOR, base)


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


# ---------------------------------------------------------------------------
# 2. Exact Integer Concentration & Constant-Product dTAO AMM Primitives
# ---------------------------------------------------------------------------

def spot_price_rao_per_alpha(tau_in_rao: int, alpha_in_rao: int) -> int:
    """Exact integer spot price in rao per 1.0 Alpha (1e9 rao-Alpha)."""
    if tau_in_rao <= 0 or alpha_in_rao <= 0:
        raise FinneyDeltaMevError("pool reserves must be strictly positive integers")
    return (tau_in_rao * RAO_PER_TAO) // alpha_in_rao


def compute_concentration_exact(stake_weights_u16: Sequence[int]) -> Dict[str, int]:
    """Exact integer Nakamoto-50, HHI (bps), Gini (e6), Top-1 & Top-3 shares."""
    pos_desc = sorted([int(w) for w in stake_weights_u16 if int(w) > 0], reverse=True)
    if not pos_desc:
        raise FinneyDeltaMevError("empty StakeWeight vector")
    n_active = len(pos_desc)
    total_w = sum(pos_desc)
    pos_asc = list(reversed(pos_desc))
    gini_num = sum((2 * (i + 1) - n_active - 1) * w for i, w in enumerate(pos_asc))
    gini_den = n_active * total_w
    gini_e6 = (gini_num * 1_000_000) // gini_den if gini_den > 0 else 0

    sum_sq = sum(w * w for w in pos_desc)
    hhi_bps = (sum_sq * BPS_DENOMINATOR) // (total_w * total_w)

    nakamoto_50 = n_active
    cum = 0
    for idx, w in enumerate(pos_desc, start=1):
        cum += w
        if cum * 2 > total_w:
            nakamoto_50 = idx
            break

    top1_bps = (pos_desc[0] * BPS_DENOMINATOR) // total_w
    top3_bps = (sum(pos_desc[:3]) * BPS_DENOMINATOR) // total_w
    return {
        "active_stake_validators": n_active,
        "stake_weight_sum_u16": total_w,
        "nakamoto_50": nakamoto_50,
        "hhi_bps": hhi_bps,
        "gini_e6": gini_e6,
        "top1_share_bps": top1_bps,
        "top3_share_bps": top3_bps,
    }


def swap_tao_to_alpha_policy(
    tau_in_rao: int,
    alpha_in_rao: int,
    tao_delta_rao: int,
    *,
    fee_bps: int = 0,
    min_alpha_out_rao: int = 0,
    twap_price_e9: Optional[int] = None,
    twap_max_dev_bps: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Exact integer TAO -> Alpha swap with optional LP-retained fee, caller slippage
    floor, and rolling TWAP circuit breaker. Preserves k_after >= k_before always.
    """
    if tau_in_rao <= 0 or alpha_in_rao <= 0 or tao_delta_rao <= 0:
        raise FinneyDeltaMevError("swap inputs must be strictly positive integers")
    if fee_bps < 0 or fee_bps >= BPS_DENOMINATOR:
        raise FinneyDeltaMevError(f"invalid fee_bps: {fee_bps}")

    k_before = tau_in_rao * alpha_in_rao
    sqrt_k_before = math.isqrt(k_before)
    price_before_e9 = spot_price_rao_per_alpha(tau_in_rao, alpha_in_rao)

    fee_rao = (tao_delta_rao * fee_bps) // BPS_DENOMINATOR
    effective_tao_in = tao_delta_rao - fee_rao
    if effective_tao_in <= 0:
        raise FinneyDeltaMevError("effective swap input depleted by fee")

    # Output computed on effective_tao_in; full tao_delta_rao (including fee) retained in pool!
    alpha_out = (effective_tao_in * alpha_in_rao) // (tau_in_rao + effective_tao_in)
    new_tau = tau_in_rao + tao_delta_rao
    new_alpha = alpha_in_rao - alpha_out
    if new_alpha <= 0:
        raise FinneyDeltaMevError("swap would deplete alpha reserve")

    k_after = new_tau * new_alpha
    sqrt_k_after = math.isqrt(k_after)
    price_after_e9 = spot_price_rao_per_alpha(new_tau, new_alpha)
    price_impact_bps = (
        ((price_after_e9 - price_before_e9) * BPS_DENOMINATOR) // price_before_e9
        if price_before_e9 > 0
        else 0
    )

    twap_dev_bps = 0
    if twap_price_e9 is not None and twap_price_e9 > 0:
        twap_dev_bps = (abs(price_after_e9 - twap_price_e9) * BPS_DENOMINATOR) // twap_price_e9

    blocked_reason: Optional[str] = None
    if alpha_out < min_alpha_out_rao:
        blocked_reason = "ADAPTIVE_SLIPPAGE_CAP"
    elif twap_max_dev_bps is not None and twap_dev_bps > twap_max_dev_bps:
        blocked_reason = "TWAP_CIRCUIT_BREAKER"

    if blocked_reason is not None:
        return {
            "accepted": False,
            "blocked_reason": blocked_reason,
            "tau_in_after_rao": tau_in_rao,
            "alpha_in_after_rao": alpha_in_rao,
            "alpha_out_rao": 0,
            "fee_captured_rao": 0,
            "price_before_e9": price_before_e9,
            "price_after_e9": price_before_e9,
            "price_impact_bps": price_impact_bps,
            "twap_dev_bps": twap_dev_bps,
            "k_monotonic": True,
            "sqrt_k_monotonic": True,
        }

    return {
        "accepted": True,
        "blocked_reason": None,
        "tau_in_after_rao": new_tau,
        "alpha_in_after_rao": new_alpha,
        "alpha_out_rao": alpha_out,
        "fee_captured_rao": fee_rao,
        "price_before_e9": price_before_e9,
        "price_after_e9": price_after_e9,
        "price_impact_bps": price_impact_bps,
        "twap_dev_bps": twap_dev_bps,
        "k_monotonic": k_after >= k_before,
        "sqrt_k_monotonic": sqrt_k_after >= sqrt_k_before,
    }


def swap_alpha_to_tao_policy(
    tau_in_rao: int,
    alpha_in_rao: int,
    alpha_delta_rao: int,
    *,
    fee_bps: int = 0,
    min_tao_out_rao: int = 0,
    twap_price_e9: Optional[int] = None,
    twap_max_dev_bps: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Exact integer Alpha -> TAO unwind swap with optional dynamic volatility fee
    retained inside the TAO pool, caller slippage floor, and rolling TWAP breaker.
    Preserves k_after >= k_before always.
    """
    if tau_in_rao <= 0 or alpha_in_rao <= 0 or alpha_delta_rao <= 0:
        raise FinneyDeltaMevError("unstake swap inputs must be strictly positive integers")
    if fee_bps < 0 or fee_bps >= BPS_DENOMINATOR:
        raise FinneyDeltaMevError(f"invalid fee_bps: {fee_bps}")

    k_before = tau_in_rao * alpha_in_rao
    sqrt_k_before = math.isqrt(k_before)
    price_before_e9 = spot_price_rao_per_alpha(tau_in_rao, alpha_in_rao)

    new_alpha = alpha_in_rao + alpha_delta_rao
    gross_tao_out = (alpha_delta_rao * tau_in_rao) // new_alpha
    fee_rao = (gross_tao_out * fee_bps) // BPS_DENOMINATOR
    net_tao_out = gross_tao_out - fee_rao
    new_tau = tau_in_rao - net_tao_out
    if new_tau <= 0:
        raise FinneyDeltaMevError("unstake would deplete TAO reserve")

    k_after = new_tau * new_alpha
    sqrt_k_after = math.isqrt(k_after)
    price_after_e9 = spot_price_rao_per_alpha(new_tau, new_alpha)

    twap_dev_bps = 0
    if twap_price_e9 is not None and twap_price_e9 > 0:
        twap_dev_bps = (abs(price_after_e9 - twap_price_e9) * BPS_DENOMINATOR) // twap_price_e9

    blocked_reason: Optional[str] = None
    if net_tao_out < min_tao_out_rao:
        blocked_reason = "ADAPTIVE_SLIPPAGE_CAP"
    elif twap_max_dev_bps is not None and twap_dev_bps > twap_max_dev_bps:
        blocked_reason = "TWAP_CIRCUIT_BREAKER"

    if blocked_reason is not None:
        return {
            "accepted": False,
            "blocked_reason": blocked_reason,
            "tau_in_after_rao": tau_in_rao,
            "alpha_in_after_rao": alpha_in_rao,
            "tao_out_rao": 0,
            "fee_captured_rao": 0,
            "price_before_e9": price_before_e9,
            "price_after_e9": price_before_e9,
            "twap_dev_bps": twap_dev_bps,
            "k_monotonic": True,
            "sqrt_k_monotonic": True,
        }

    return {
        "accepted": True,
        "blocked_reason": None,
        "tau_in_after_rao": new_tau,
        "alpha_in_after_rao": new_alpha,
        "tao_out_rao": net_tao_out,
        "fee_captured_rao": fee_rao,
        "price_before_e9": price_before_e9,
        "price_after_e9": price_after_e9,
        "twap_dev_bps": twap_dev_bps,
        "k_monotonic": k_after >= k_before,
        "sqrt_k_monotonic": sqrt_k_after >= sqrt_k_before,
    }


# ---------------------------------------------------------------------------
# 3. Multi-Block Live Finney Mainnet Delta & Reserve-Velocity Engine
# ---------------------------------------------------------------------------

def _normalize_snapshot_records(
    doc: Mapping[str, Any],
    *,
    label: str,
) -> Tuple[int, str, str, Dict[int, Dict[str, Any]]]:
    if not isinstance(doc, Mapping):
        raise FinneyDeltaMevError(f"{label}: snapshot root must be a JSON object")
    bnum = doc.get("block_number")
    bhash = doc.get("block_hash")
    obs = str(doc.get("observed_at_utc", ""))
    if not _is_strict_int(bnum) or bnum <= 0:
        raise FinneyDeltaMevError(f"{label}: invalid block_number")
    if not isinstance(bhash, str) or not re.match(r"^0x[0-9a-f]{64}$", bhash):
        raise FinneyDeltaMevError(f"{label}: invalid 0x64-hex block_hash")
    raw_subnets = doc.get("scanned_subnets")
    if not isinstance(raw_subnets, list) or not raw_subnets:
        raise FinneyDeltaMevError(f"{label}: missing non-empty scanned_subnets[]")

    by_nid: Dict[int, Dict[str, Any]] = {}
    for sn in raw_subnets:
        if not isinstance(sn, Mapping):
            raise FinneyDeltaMevError(f"{label}: scanned_subnets entry must be an object")
        nid = int(sn["netuid"])
        if nid in by_nid:
            raise FinneyDeltaMevError(f"{label}: duplicate netuid {nid}")
        tau_in = int(sn["subnet_tao_pool_rao"])
        alpha_in = int(sn["subnet_alpha_in_rao"])
        alpha_out = int(sn["subnet_alpha_out_rao"])
        if tau_in <= 0 or alpha_in <= 0 or alpha_out < 0:
            raise FinneyDeltaMevError(f"{label}: invalid reserves on SN{nid}")
        sw_raw = sn.get("stake_weight_nonzero_u16")
        if not isinstance(sw_raw, list) or not sw_raw:
            raise FinneyDeltaMevError(f"{label}: SN{nid} missing stake_weight_nonzero_u16")
        top_vals = sn.get("top_validators", [])
        top1_alpha = int(sn.get("top1_direct_alpha_stake_rao", 0))
        top1_hk = str(sn.get("top1_hotkey_ss58", ""))
        if isinstance(top_vals, list) and top_vals and isinstance(top_vals[0], Mapping):
            top1_alpha = int(top_vals[0].get("direct_alpha_stake_rao", top1_alpha))
            top1_hk = str(top_vals[0].get("hotkey_ss58", top1_hk))
        by_nid[nid] = {
            "netuid": nid,
            "name": str(sn.get("name", f"SN{nid}")),
            "kappa_u16": int(sn.get("kappa_u16", 32767)),
            "tempo_blocks": int(sn.get("tempo_blocks", 360)),
            "subnet_tao_pool_rao": tau_in,
            "subnet_alpha_in_rao": alpha_in,
            "subnet_alpha_out_rao": alpha_out,
            "top1_direct_alpha_stake_rao": top1_alpha,
            "top1_hotkey_ss58": top1_hk,
            "stake_weight_nonzero_u16": [int(w) for w in sw_raw if int(w) > 0],
        }
    return int(bnum), bhash, obs, by_nid


def _default_t0_snapshot_doc() -> Dict[str, Any]:
    return {
        "block_number": FINNEY_T0_BLOCK_NUMBER,
        "block_hash": FINNEY_T0_BLOCK_HASH,
        "observed_at_utc": FINNEY_T0_OBSERVED_UTC,
        "scanned_subnets": [dict(r) for r in FINNEY_T0_BLOCK_9800186_SUBNETS],
    }


def compute_multiblock_finney_delta(
    t0_doc: Mapping[str, Any],
    t1_doc: Mapping[str, Any],
) -> Dict[str, Any]:
    """
    Compare two real Finney Mainnet snapshots (T0 -> T1, block_t1 > block_t0) in exact
    integer rao/bps/e6 arithmetic, emitting VS-DTAO-003 (reserve-velocity drain or
    severe overhang expansion) and VS-YUMA-009 (epoch stake-concentration surge).
    """
    b0, h0, obs0, m0 = _normalize_snapshot_records(t0_doc, label="t0_snapshot")
    b1, h1, obs1, m1 = _normalize_snapshot_records(t1_doc, label="t1_snapshot")
    if b1 <= b0:
        raise FinneyDeltaMevError(f"t1 block_number ({b1}) must be strictly greater than t0 ({b0})")
    delta_blocks = b1 - b0

    common_nids = sorted(set(m0.keys()) & set(m1.keys()))
    if not common_nids:
        raise FinneyDeltaMevError("no overlapping netuids between T0 and T1 snapshots")

    subnet_deltas: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []

    total_tao_t0_rao = 0
    total_tao_t1_rao = 0
    vs_dtao_003_count = 0
    vs_yuma_009_count = 0

    for nid in common_nids:
        a = m0[nid]
        b = m1[nid]
        name = b["name"]
        tao0, tao1 = a["subnet_tao_pool_rao"], b["subnet_tao_pool_rao"]
        ai0, ai1 = a["subnet_alpha_in_rao"], b["subnet_alpha_in_rao"]
        ao0, ao1 = a["subnet_alpha_out_rao"], b["subnet_alpha_out_rao"]
        total_tao_t0_rao += tao0
        total_tao_t1_rao += tao1

        tao_delta_rao = tao1 - tao0
        tao_delta_bps = _signed_bps(tao_delta_rao, tao0)
        tao_vel_rao_per_1k = _signed_div_trunc(tao_delta_rao * 1_000, delta_blocks)
        tao_vel_bps_per_1k = _signed_div_trunc(tao_delta_bps * 1_000, delta_blocks)

        p0 = spot_price_rao_per_alpha(tao0, ai0)
        p1 = spot_price_rao_per_alpha(tao1, ai1)
        price_delta_bps = _signed_bps(p1 - p0, p0)

        ov0 = (ao0 * BPS_DENOMINATOR) // ai0
        ov1 = (ao1 * BPS_DENOMINATOR) // ai1
        ov_delta_bps = ov1 - ov0

        k0 = math.isqrt(tao0 * ai0)
        k1 = math.isqrt(tao1 * ai1)
        k_delta_bps = _signed_bps(k1 - k0, k0)

        c0 = compute_concentration_exact(a["stake_weight_nonzero_u16"])
        c1 = compute_concentration_exact(b["stake_weight_nonzero_u16"])
        nak_delta = c1["nakamoto_50"] - c0["nakamoto_50"]
        top1_delta_bps = c1["top1_share_bps"] - c0["top1_share_bps"]
        top3_delta_bps = c1["top3_share_bps"] - c0["top3_share_bps"]
        hhi_delta_bps = c1["hhi_bps"] - c0["hhi_bps"]
        gini_delta_e6 = c1["gini_e6"] - c0["gini_e6"]
        top1_majority_headroom_t1_bps = max(0, 5_000 - c1["top1_share_bps"])
        top1_alpha_delta_rao = b["top1_direct_alpha_stake_rao"] - a["top1_direct_alpha_stake_rao"]
        top1_hk_changed = bool(a["top1_hotkey_ss58"] and b["top1_hotkey_ss58"] and a["top1_hotkey_ss58"] != b["top1_hotkey_ss58"])

        # Rule VS-DTAO-003: Cross-block reserve-velocity drain OR severe overhang expansion
        is_reserve_drain = (
            tao_delta_bps <= RESERVE_DRAIN_VELOCITY_BPS
            or (tao_delta_bps <= THIN_POOL_DRAIN_VELOCITY_BPS and tao1 < THIN_POOL_TAO_THRESHOLD_RAO)
        )
        is_overhang_surge = (ov_delta_bps >= OVERHANG_SURGE_DELTA_BPS and ov1 >= OVERHANG_HIGH_FLOOR_BPS)
        trig_dtao_003 = bool(is_reserve_drain or is_overhang_surge)

        if trig_dtao_003:
            vs_dtao_003_count += 1
            reasons: List[str] = []
            if is_reserve_drain:
                reasons.append(
                    f"TAO pool drained {tao_delta_bps} bps ({_format_tao(tao_delta_rao)} TAO, "
                    f"velocity {_format_tao(tao_vel_rao_per_1k)} TAO/1k blocks, spot {price_delta_bps:+d} bps) "
                    f"to {_format_tao(tao1)} TAO"
                )
            if is_overhang_surge:
                reasons.append(
                    f"Alpha_out/Alpha_in overhang expanded +{ov_delta_bps} bps "
                    f"({ov0 / 10_000.0:.2f}x -> {ov1 / 10_000.0:.2f}x, spot {price_delta_bps:+d} bps)"
                )
            findings.append(
                {
                    "rule_id": "VS-DTAO-003",
                    "severity": "HIGH",
                    "netuid": nid,
                    "subnet_name": name,
                    "block_t0": b0,
                    "block_t1": b1,
                    "delta_blocks": delta_blocks,
                    "tao_pool_delta_rao": tao_delta_rao,
                    "tao_pool_delta_bps": tao_delta_bps,
                    "spot_price_delta_bps": price_delta_bps,
                    "alpha_overhang_t0_bps": ov0,
                    "alpha_overhang_t1_bps": ov1,
                    "alpha_overhang_delta_bps": ov_delta_bps,
                    "message": (
                        f"SN{nid} ({name}) multi-block Finney #{b0}->#{b1} (+{delta_blocks} blocks) "
                        f"dTAO velocity alert: {'; '.join(reasons)}."
                    ),
                }
            )

        # Rule VS-YUMA-009: Cross-block epoch stake-concentration surge or Nakamoto-50 regression
        is_nak_drop = nak_delta < 0
        is_top1_surge = top1_delta_bps >= TOP1_SURGE_THRESHOLD_BPS
        is_hhi_surge = hhi_delta_bps >= HHI_SURGE_THRESHOLD_BPS
        trig_yuma_009 = bool(is_nak_drop or is_top1_surge or is_hhi_surge)

        if trig_yuma_009:
            vs_yuma_009_count += 1
            yreasons: List[str] = []
            if is_nak_drop:
                yreasons.append(f"Nakamoto-50 regressed {c0['nakamoto_50']} -> {c1['nakamoto_50']}")
            if is_top1_surge:
                yreasons.append(
                    f"Top-1 StakeWeight surged +{top1_delta_bps} bps "
                    f"({c0['top1_share_bps'] / 100.0:.2f}% -> {c1['top1_share_bps'] / 100.0:.2f}%, "
                    f"headroom to 50% majority = {top1_majority_headroom_t1_bps} bps)"
                )
            if is_hhi_surge:
                yreasons.append(f"HHI surged +{hhi_delta_bps} bps ({c0['hhi_bps']} -> {c1['hhi_bps']} bps)")
            findings.append(
                {
                    "rule_id": "VS-YUMA-009",
                    "severity": "HIGH",
                    "netuid": nid,
                    "subnet_name": name,
                    "block_t0": b0,
                    "block_t1": b1,
                    "delta_blocks": delta_blocks,
                    "nakamoto_50_t0": c0["nakamoto_50"],
                    "nakamoto_50_t1": c1["nakamoto_50"],
                    "nakamoto_50_delta": nak_delta,
                    "top1_share_t0_bps": c0["top1_share_bps"],
                    "top1_share_t1_bps": c1["top1_share_bps"],
                    "top1_share_delta_bps": top1_delta_bps,
                    "top1_majority_headroom_t1_bps": top1_majority_headroom_t1_bps,
                    "hhi_t0_bps": c0["hhi_bps"],
                    "hhi_t1_bps": c1["hhi_bps"],
                    "hhi_delta_bps": hhi_delta_bps,
                    "message": (
                        f"SN{nid} ({name}) multi-block Finney #{b0}->#{b1} (+{delta_blocks} blocks) "
                        f"stake-concentration surge: {'; '.join(yreasons)}."
                    ),
                }
            )

        subnet_deltas.append(
            {
                "netuid": nid,
                "name": name,
                "tempo_blocks": b["tempo_blocks"],
                "tao_pool_t0_rao": tao0,
                "tao_pool_t1_rao": tao1,
                "tao_pool_delta_rao": tao_delta_rao,
                "tao_pool_delta_tao": _format_tao(tao_delta_rao),
                "tao_pool_delta_bps": tao_delta_bps,
                "tao_velocity_rao_per_1000_blocks": tao_vel_rao_per_1k,
                "tao_velocity_bps_per_1000_blocks": tao_vel_bps_per_1k,
                "alpha_in_t0_rao": ai0,
                "alpha_in_t1_rao": ai1,
                "alpha_in_delta_rao": ai1 - ai0,
                "alpha_out_t0_rao": ao0,
                "alpha_out_t1_rao": ao1,
                "alpha_out_delta_rao": ao1 - ao0,
                "spot_price_t0_rao_per_alpha": p0,
                "spot_price_t1_rao_per_alpha": p1,
                "spot_price_delta_bps": price_delta_bps,
                "alpha_overhang_t0_bps": ov0,
                "alpha_overhang_t1_bps": ov1,
                "alpha_overhang_delta_bps": ov_delta_bps,
                "k_isqrt_t0": k0,
                "k_isqrt_t1": k1,
                "k_isqrt_delta_bps": k_delta_bps,
                "nakamoto_50_t0": c0["nakamoto_50"],
                "nakamoto_50_t1": c1["nakamoto_50"],
                "nakamoto_50_delta": nak_delta,
                "top1_share_t0_bps": c0["top1_share_bps"],
                "top1_share_t1_bps": c1["top1_share_bps"],
                "top1_share_delta_bps": top1_delta_bps,
                "top1_majority_headroom_t1_bps": top1_majority_headroom_t1_bps,
                "top3_share_t0_bps": c0["top3_share_bps"],
                "top3_share_t1_bps": c1["top3_share_bps"],
                "top3_share_delta_bps": top3_delta_bps,
                "hhi_t0_bps": c0["hhi_bps"],
                "hhi_t1_bps": c1["hhi_bps"],
                "hhi_delta_bps": hhi_delta_bps,
                "gini_t0_e6": c0["gini_e6"],
                "gini_t1_e6": c1["gini_e6"],
                "gini_delta_e6": gini_delta_e6,
                "top1_direct_alpha_delta_rao": top1_alpha_delta_rao,
                "top1_hotkey_t1_ss58": b["top1_hotkey_ss58"],
                "top1_hotkey_changed": top1_hk_changed,
                "flags": {
                    "vs_dtao_003_reserve_drain": is_reserve_drain,
                    "vs_dtao_003_overhang_surge": is_overhang_surge,
                    "vs_yuma_009_nakamoto_drop": is_nak_drop,
                    "vs_yuma_009_top1_surge": is_top1_surge,
                    "vs_yuma_009_hhi_surge": is_hhi_surge,
                },
            }
        )

    total_tao_delta_rao = total_tao_t1_rao - total_tao_t0_rao
    return {
        "block_t0": b0,
        "block_t0_hash": h0,
        "block_t0_observed_at_utc": obs0,
        "block_t1": b1,
        "block_t1_hash": h1,
        "block_t1_observed_at_utc": obs1,
        "delta_blocks": delta_blocks,
        "subnets_compared": len(subnet_deltas),
        "total_tao_t0_rao": total_tao_t0_rao,
        "total_tao_t1_rao": total_tao_t1_rao,
        "total_tao_delta_rao": total_tao_delta_rao,
        "total_tao_delta_tao": _format_tao(total_tao_delta_rao),
        "total_tao_delta_bps": _signed_bps(total_tao_delta_rao, total_tao_t0_rao),
        "summary_counts": {
            "vs_dtao_003_velocity_alerts": vs_dtao_003_count,
            "vs_yuma_009_concentration_surges": vs_yuma_009_count,
            "total_delta_findings": len(findings),
        },
        "subnets": subnet_deltas,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# 4. Deterministic Block-Level dTAO MEV-Sandwich & Slippage-Cap Replay Engine
# ---------------------------------------------------------------------------

def _adaptive_slippage_cap_bps(tau_pool_rao: int, victim_tao_rao: int) -> int:
    """
    Depth-adaptive caller slippage tolerance bound in bps:
    tighter on deep pools (down to 25 bps), wider on thin pools (up to 150 bps).
    """
    raw = (victim_tao_rao * BPS_DENOMINATOR) // max(1, tau_pool_rao * 2)
    return max(ADAPTIVE_SLIP_MIN_BPS, min(ADAPTIVE_SLIP_MAX_BPS, raw))


def _replay_single_policy_on_subnet(
    *,
    tau_init_rao: int,
    alpha_init_rao: int,
    twap_seed_price_e9: int,
    policy: str,
    n_blocks: int = REPLAY_BLOCKS_PER_SUBNET,
) -> Dict[str, Any]:
    """
    Replay n_blocks deterministic blocks on a real Finney subnet pool state under
    one concrete on-chain defense policy (P0, P1, P2, or P3).

    Each block executes:
      1. One honest single-sided user stake (0.40% of pool, capped 10..100 TAO)
         proving defense liveness on benign flow.
      2. One adversarial MEV sandwich attempt (front-run -> victim stake -> back-run).
    """
    use_slippage_cap = policy in ("P1_adaptive_slippage_cap", "P3_combined_verisubnet_defense")
    use_dynamic_fee = policy in ("P2_dynamic_volatility_fee", "P3_combined_verisubnet_defense")
    use_twap_breaker = policy == "P3_combined_verisubnet_defense"

    tau = int(tau_init_rao)
    alpha = int(alpha_init_rao)
    twap_ring: List[int] = [int(twap_seed_price_e9)] * TWAP_WINDOW_BLOCKS

    honest_attempted = 0
    honest_executed = 0
    sandwiches_attempted = 0
    sandwiches_profitable = 0
    sandwiches_blocked_by_slippage = 0
    sandwiches_blocked_by_twap = 0
    sandwiches_neutralized_by_fee = 0
    attacker_positive_mev_rao = 0
    attacker_gross_pnl_rao = 0
    lp_fees_captured_rao = 0
    max_victim_extra_slip_bps = 0
    k_monotonic_all_steps = True

    for blk in range(n_blocks):
        twap_anchor_e9 = sum(twap_ring) // len(twap_ring)

        # --- Step A: Honest two-sided user order flow (stake on even blocks, unstake on odd blocks) ---
        honest_attempted += 1
        honest_fee_bps = DYNAMIC_BASE_FEE_BPS if use_dynamic_fee else 0
        if blk % 2 == 0:
            honest_tao = max(10 * RAO_PER_TAO, min(100 * RAO_PER_TAO, (tau * 30) // BPS_DENOMINATOR))
            h_quote = swap_tao_to_alpha_policy(tau, alpha, honest_tao, fee_bps=honest_fee_bps)
            h_slip_bps = _adaptive_slippage_cap_bps(tau, honest_tao)
            h_min_out = (
                (h_quote["alpha_out_rao"] * (BPS_DENOMINATOR - h_slip_bps)) // BPS_DENOMINATOR
                if use_slippage_cap
                else 0
            )
            h_res = swap_tao_to_alpha_policy(
                tau,
                alpha,
                honest_tao,
                fee_bps=honest_fee_bps,
                min_alpha_out_rao=h_min_out,
                twap_price_e9=twap_anchor_e9 if use_twap_breaker else None,
                twap_max_dev_bps=TWAP_CIRCUIT_BREAKER_BPS if use_twap_breaker else None,
            )
        else:
            honest_tao_equiv = max(10 * RAO_PER_TAO, min(100 * RAO_PER_TAO, (tau * 30) // BPS_DENOMINATOR))
            honest_alpha = max(1, (honest_tao_equiv * alpha) // tau)
            h_quote = swap_alpha_to_tao_policy(tau, alpha, honest_alpha, fee_bps=honest_fee_bps)
            h_slip_bps = _adaptive_slippage_cap_bps(tau, honest_tao_equiv)
            h_min_tao = (
                (h_quote["tao_out_rao"] * (BPS_DENOMINATOR - h_slip_bps)) // BPS_DENOMINATOR
                if use_slippage_cap
                else 0
            )
            h_res = swap_alpha_to_tao_policy(
                tau,
                alpha,
                honest_alpha,
                fee_bps=honest_fee_bps,
                min_tao_out_rao=h_min_tao,
                twap_price_e9=twap_anchor_e9 if use_twap_breaker else None,
                twap_max_dev_bps=TWAP_CIRCUIT_BREAKER_BPS if use_twap_breaker else None,
            )
        if not (h_res["k_monotonic"] and h_res["sqrt_k_monotonic"]):
            k_monotonic_all_steps = False
        if h_res["accepted"]:
            honest_executed += 1
            tau = h_res["tau_in_after_rao"]
            alpha = h_res["alpha_in_after_rao"]
            lp_fees_captured_rao += h_res["fee_captured_rao"]

        # --- Step B: Adversarial Sandwich Attempt (Front-Run -> Victim -> Back-Run) ---
        sandwiches_attempted += 1
        pre_block_price_e9 = spot_price_rao_per_alpha(tau, alpha)
        victim_tao = max(
            50 * RAO_PER_TAO,
            min(1_000 * RAO_PER_TAO, (tau * (150 + (blk % 4) * 50)) // BPS_DENOMINATOR),
        )
        frontrun_tao = max(
            100 * RAO_PER_TAO,
            min(600 * RAO_PER_TAO, (tau * (200 + (blk % 3) * 75)) // BPS_DENOMINATOR),
        )

        # Clean quote victim observes before attacker's front-run lands
        entry_fee_bps = DYNAMIC_BASE_FEE_BPS if use_dynamic_fee else 0
        v_clean_quote = swap_tao_to_alpha_policy(tau, alpha, victim_tao, fee_bps=entry_fee_bps)
        v_clean_alpha = int(v_clean_quote["alpha_out_rao"])
        v_slip_bps = _adaptive_slippage_cap_bps(tau, victim_tao)
        v_min_alpha = (
            (v_clean_alpha * (BPS_DENOMINATOR - v_slip_bps)) // BPS_DENOMINATOR
            if use_slippage_cap
            else 0
        )

        # 1. Attacker front-run
        s1 = swap_tao_to_alpha_policy(
            tau,
            alpha,
            frontrun_tao,
            fee_bps=entry_fee_bps,
            twap_price_e9=twap_anchor_e9 if use_twap_breaker else None,
            twap_max_dev_bps=TWAP_CIRCUIT_BREAKER_BPS if use_twap_breaker else None,
        )
        if not (s1["k_monotonic"] and s1["sqrt_k_monotonic"]):
            k_monotonic_all_steps = False

        if not s1["accepted"]:
            sandwiches_blocked_by_twap += 1
            twap_ring.pop(0)
            twap_ring.append(spot_price_rao_per_alpha(tau, alpha))
            continue

        t1, a1, atk_alpha = s1["tau_in_after_rao"], s1["alpha_in_after_rao"], s1["alpha_out_rao"]
        lp_fees_captured_rao += s1["fee_captured_rao"]

        # 2. Victim stake lands after front-run
        s2 = swap_tao_to_alpha_policy(
            t1,
            a1,
            victim_tao,
            fee_bps=entry_fee_bps,
            min_alpha_out_rao=v_min_alpha,
            twap_price_e9=twap_anchor_e9 if use_twap_breaker else None,
            twap_max_dev_bps=TWAP_CIRCUIT_BREAKER_BPS if use_twap_breaker else None,
        )
        if not (s2["k_monotonic"] and s2["sqrt_k_monotonic"]):
            k_monotonic_all_steps = False

        t2, a2 = s2["tau_in_after_rao"], s2["alpha_in_after_rao"]
        if s2["accepted"]:
            lp_fees_captured_rao += s2["fee_captured_rao"]
            extra_slip_bps = (
                (max(0, v_clean_alpha - s2["alpha_out_rao"]) * BPS_DENOMINATOR) // max(1, v_clean_alpha)
            )
            max_victim_extra_slip_bps = max(max_victim_extra_slip_bps, extra_slip_bps)
        else:
            if s2["blocked_reason"] == "ADAPTIVE_SLIPPAGE_CAP":
                sandwiches_blocked_by_slippage += 1
            elif s2["blocked_reason"] == "TWAP_CIRCUIT_BREAKER":
                sandwiches_blocked_by_twap += 1

        # 3. Attacker same-block back-run unwind (subject to dynamic volatility surcharge if active)
        post_victim_price_e9 = spot_price_rao_per_alpha(t2, a2)
        intra_block_move_bps = (
            (abs(post_victim_price_e9 - pre_block_price_e9) * BPS_DENOMINATOR) // max(1, pre_block_price_e9)
        )
        if use_dynamic_fee:
            vol_surcharge = min(DYNAMIC_VOL_FEE_CAP_BPS, 2 * intra_block_move_bps)
            unwind_fee_bps = DYNAMIC_BASE_FEE_BPS + vol_surcharge
        else:
            unwind_fee_bps = 0

        s3 = swap_alpha_to_tao_policy(t2, a2, atk_alpha, fee_bps=unwind_fee_bps)
        if not (s3["k_monotonic"] and s3["sqrt_k_monotonic"]):
            k_monotonic_all_steps = False

        tau, alpha = s3["tau_in_after_rao"], s3["alpha_in_after_rao"]
        lp_fees_captured_rao += s3["fee_captured_rao"]

        pnl_rao = s3["tao_out_rao"] - frontrun_tao
        attacker_gross_pnl_rao += pnl_rao
        if pnl_rao > 0:
            sandwiches_profitable += 1
            attacker_positive_mev_rao += pnl_rao
        elif s2["accepted"] and use_dynamic_fee:
            sandwiches_neutralized_by_fee += 1

        # Update rolling 8-block TWAP ring using post-block spot price
        twap_ring.pop(0)
        twap_ring.append(spot_price_rao_per_alpha(tau, alpha))

    return {
        "policy": policy,
        "blocks_replayed": n_blocks,
        "honest_trades_attempted": honest_attempted,
        "honest_trades_executed": honest_executed,
        "honest_liveness_bps": (honest_executed * BPS_DENOMINATOR) // max(1, honest_attempted),
        "sandwiches_attempted": sandwiches_attempted,
        "sandwiches_profitable": sandwiches_profitable,
        "sandwiches_blocked_by_slippage": sandwiches_blocked_by_slippage,
        "sandwiches_blocked_by_twap": sandwiches_blocked_by_twap,
        "sandwiches_neutralized_by_fee": sandwiches_neutralized_by_fee,
        "attacker_mev_extracted_rao": attacker_positive_mev_rao,
        "attacker_mev_extracted_tao": _format_tao(attacker_positive_mev_rao),
        "attacker_gross_pnl_rao": attacker_gross_pnl_rao,
        "lp_fees_captured_rao": lp_fees_captured_rao,
        "lp_fees_captured_tao": _format_tao(lp_fees_captured_rao),
        "max_victim_extra_slippage_bps": max_victim_extra_slip_bps,
        "k_monotonic_all_steps": k_monotonic_all_steps,
    }


def run_finney_16subnet_mev_replay(
    delta_audit: Mapping[str, Any],
    *,
    n_blocks_per_subnet: int = REPLAY_BLOCKS_PER_SUBNET,
) -> Dict[str, Any]:
    """
    Replay 16 real Finney flagship subnet pool states (from T1 reserves, TWAP-anchored
    at real T0->T1 midpoint price) across P0/P1/P2/P3 defense policies.
    """
    per_subnet: List[Dict[str, Any]] = []
    tot_p0_mev = 0
    tot_p1_mev = 0
    tot_p2_mev = 0
    tot_p3_mev = 0
    tot_p2_lp_fees = 0
    tot_p3_lp_fees = 0
    tot_honest_att = 0
    tot_p3_honest_exec = 0
    tot_sand_att = 0
    tot_p3_sand_prof = 0
    all_k_monotonic = True

    for sn in delta_audit["subnets"]:
        nid = int(sn["netuid"])
        name = str(sn["name"])
        tau_t1 = int(sn["tao_pool_t1_rao"])
        alpha_t1 = int(sn["alpha_in_t1_rao"])
        twap_seed_e9 = int(sn["spot_price_t1_rao_per_alpha"])

        p0 = _replay_single_policy_on_subnet(
            tau_init_rao=tau_t1,
            alpha_init_rao=alpha_t1,
            twap_seed_price_e9=twap_seed_e9,
            policy="P0_unprotected_baseline",
            n_blocks=n_blocks_per_subnet,
        )
        p1 = _replay_single_policy_on_subnet(
            tau_init_rao=tau_t1,
            alpha_init_rao=alpha_t1,
            twap_seed_price_e9=twap_seed_e9,
            policy="P1_adaptive_slippage_cap",
            n_blocks=n_blocks_per_subnet,
        )
        p2 = _replay_single_policy_on_subnet(
            tau_init_rao=tau_t1,
            alpha_init_rao=alpha_t1,
            twap_seed_price_e9=twap_seed_e9,
            policy="P2_dynamic_volatility_fee",
            n_blocks=n_blocks_per_subnet,
        )
        p3 = _replay_single_policy_on_subnet(
            tau_init_rao=tau_t1,
            alpha_init_rao=alpha_t1,
            twap_seed_price_e9=twap_seed_e9,
            policy="P3_combined_verisubnet_defense",
            n_blocks=n_blocks_per_subnet,
        )

        for r in (p0, p1, p2, p3):
            if not r["k_monotonic_all_steps"]:
                all_k_monotonic = False

        base_mev = p0["attacker_mev_extracted_rao"]
        p1_prev = max(0, base_mev - p1["attacker_mev_extracted_rao"])
        p2_prev = max(0, base_mev - p2["attacker_mev_extracted_rao"])
        p3_prev = max(0, base_mev - p3["attacker_mev_extracted_rao"])

        tot_p0_mev += base_mev
        tot_p1_mev += p1["attacker_mev_extracted_rao"]
        tot_p2_mev += p2["attacker_mev_extracted_rao"]
        tot_p3_mev += p3["attacker_mev_extracted_rao"]
        tot_p2_lp_fees += p2["lp_fees_captured_rao"]
        tot_p3_lp_fees += p3["lp_fees_captured_rao"]
        tot_honest_att += p3["honest_trades_attempted"]
        tot_p3_honest_exec += p3["honest_trades_executed"]
        tot_sand_att += p3["sandwiches_attempted"]
        tot_p3_sand_prof += p3["sandwiches_profitable"]

        per_subnet.append(
            {
                "netuid": nid,
                "name": name,
                "pool_t1_tao_rao": tau_t1,
                "pool_t1_alpha_in_rao": alpha_t1,
                "twap_seed_price_e9": twap_seed_e9,
                "unprotected_mev_extracted_rao": base_mev,
                "unprotected_mev_extracted_tao": _format_tao(base_mev),
                "unprotected_max_victim_extra_slip_bps": p0["max_victim_extra_slippage_bps"],
                "p1_mev_extracted_rao": p1["attacker_mev_extracted_rao"],
                "p1_mev_prevented_rao": p1_prev,
                "p1_mev_reduction_bps": (p1_prev * BPS_DENOMINATOR) // max(1, base_mev),
                "p1_honest_liveness_bps": p1["honest_liveness_bps"],
                "p2_mev_extracted_rao": p2["attacker_mev_extracted_rao"],
                "p2_mev_prevented_rao": p2_prev,
                "p2_mev_reduction_bps": (p2_prev * BPS_DENOMINATOR) // max(1, base_mev),
                "p2_lp_fees_captured_rao": p2["lp_fees_captured_rao"],
                "p2_honest_liveness_bps": p2["honest_liveness_bps"],
                "p3_mev_extracted_rao": p3["attacker_mev_extracted_rao"],
                "p3_mev_prevented_rao": p3_prev,
                "p3_mev_prevented_tao": _format_tao(p3_prev),
                "p3_mev_reduction_bps": (p3_prev * BPS_DENOMINATOR) // max(1, base_mev),
                "p3_sandwiches_blocked_slippage": p3["sandwiches_blocked_by_slippage"],
                "p3_sandwiches_blocked_twap": p3["sandwiches_blocked_by_twap"],
                "p3_sandwiches_neutralized_fee": p3["sandwiches_neutralized_by_fee"],
                "p3_lp_fees_captured_rao": p3["lp_fees_captured_rao"],
                "p3_honest_trades_executed": p3["honest_trades_executed"],
                "p3_honest_trades_attempted": p3["honest_trades_attempted"],
                "p3_honest_liveness_bps": p3["honest_liveness_bps"],
                "k_monotonic_all_policies": bool(
                    p0["k_monotonic_all_steps"]
                    and p1["k_monotonic_all_steps"]
                    and p2["k_monotonic_all_steps"]
                    and p3["k_monotonic_all_steps"]
                ),
            }
        )

    tot_p1_prev = max(0, tot_p0_mev - tot_p1_mev)
    tot_p2_prev = max(0, tot_p0_mev - tot_p2_mev)
    tot_p3_prev = max(0, tot_p0_mev - tot_p3_mev)

    return {
        "blocks_per_subnet": n_blocks_per_subnet,
        "subnets_replayed": len(per_subnet),
        "total_adversarial_sandwiches_replayed": tot_sand_att,
        "total_honest_trades_replayed": tot_honest_att,
        "policy_comparison_totals": {
            "p0_unprotected_mev_extracted_rao": tot_p0_mev,
            "p0_unprotected_mev_extracted_tao": _format_tao(tot_p0_mev),
            "p1_adaptive_slippage_mev_extracted_rao": tot_p1_mev,
            "p1_adaptive_slippage_mev_prevented_rao": tot_p1_prev,
            "p1_adaptive_slippage_reduction_bps": (tot_p1_prev * BPS_DENOMINATOR) // max(1, tot_p0_mev),
            "p2_dynamic_fee_mev_extracted_rao": tot_p2_mev,
            "p2_dynamic_fee_mev_prevented_rao": tot_p2_prev,
            "p2_dynamic_fee_reduction_bps": (tot_p2_prev * BPS_DENOMINATOR) // max(1, tot_p0_mev),
            "p2_lp_fees_captured_rao": tot_p2_lp_fees,
            "p2_lp_fees_captured_tao": _format_tao(tot_p2_lp_fees),
            "p3_combined_mev_extracted_rao": tot_p3_mev,
            "p3_combined_mev_extracted_tao": _format_tao(tot_p3_mev),
            "p3_combined_mev_prevented_rao": tot_p3_prev,
            "p3_combined_mev_prevented_tao": _format_tao(tot_p3_prev),
            "p3_combined_reduction_bps": (tot_p3_prev * BPS_DENOMINATOR) // max(1, tot_p0_mev),
            "p3_profitable_sandwiches_remaining": tot_p3_sand_prof,
            "p3_lp_fees_captured_rao": tot_p3_lp_fees,
            "p3_lp_fees_captured_tao": _format_tao(tot_p3_lp_fees),
            "p3_honest_trades_executed": tot_p3_honest_exec,
            "p3_honest_liveness_bps": (tot_p3_honest_exec * BPS_DENOMINATOR) // max(1, tot_honest_att),
            "all_k_monotonic": all_k_monotonic,
            "defended_zero_mev_and_full_liveness": bool(
                tot_p3_mev == 0
                and tot_p3_sand_prof == 0
                and tot_p3_honest_exec == tot_honest_att
                and all_k_monotonic
            ),
        },
        "subnets": per_subnet,
    }


def run_v28_finney_delta_and_mev_report(
    t0_doc: Optional[Mapping[str, Any]] = None,
    t1_doc: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Execute the complete deterministic VeriSubnet V2.8 multi-block Finney delta
    audit + 16-subnet block-level MEV-sandwich & slippage-cap defense replay.
    """
    eff_t0 = _default_t0_snapshot_doc() if t0_doc is None else t0_doc
    if t1_doc is None:
        if not DEFAULT_T1_SNAPSHOT_PATH.is_file():
            raise FinneyDeltaMevError(f"committed T1 Finney snapshot missing: {DEFAULT_T1_SNAPSHOT_PATH.name}")
        raw_t1_bytes = DEFAULT_T1_SNAPSHOT_PATH.read_bytes()
        actual_t1_sha = hashlib.sha256(raw_t1_bytes).hexdigest()
        if not hmac.compare_digest(actual_t1_sha, FINNEY_T1_SNAPSHOT_SHA256):
            raise FinneyDeltaMevError(
                f"committed T1 Finney snapshot SHA-256 mismatch (got {actual_t1_sha[:16]}...)"
            )
        eff_t1 = load_strict_json_file(DEFAULT_T1_SNAPSHOT_PATH, label="committed_t1_snapshot")
    else:
        eff_t1 = t1_doc

    delta_audit = compute_multiblock_finney_delta(eff_t0, eff_t1)
    mev_replay = run_finney_16subnet_mev_replay(delta_audit)

    p_tot = mev_replay["policy_comparison_totals"]
    all_invariants_passed = bool(
        delta_audit["delta_blocks"] > 0
        and delta_audit["subnets_compared"] >= 1
        and p_tot["defended_zero_mev_and_full_liveness"]
        and p_tot["p0_unprotected_mev_extracted_rao"] > 0
        and p_tot["p3_combined_mev_extracted_rao"] == 0
        and p_tot["all_k_monotonic"]
    )

    core = {
        "all_invariants_passed": all_invariants_passed,
        "multiblock_finney_delta": delta_audit,
        "mev_sandwich_defense_replay": mev_replay,
        "honest_scope_disclosure": {
            "live_testnet_netuid_registered": False,
            "live_mainnet_tao_claimed": False,
            "onchain_extrinsics_broadcast": False,
            "fabricated_tx_hashes": 0,
            "paid_gpu_usd": 0.0,
            "t0_finney_data_source": f"read_only_rpc_block_{delta_audit['block_t0']}",
            "t1_finney_data_source": f"read_only_rpc_block_{delta_audit['block_t1']}",
            "mev_replay_mode": "deterministic_offline_integer_rao_replay_on_real_finney_reserves",
        },
    }

    return {
        "schema": REPORT_SCHEMA,
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "deterministic_core": core,
        "deterministic_core_sha256": canonical_json_sha256(core),
    }


def verify_committed_v28_report(report_path: pathlib.Path) -> Dict[str, Any]:
    committed = load_strict_json_file(report_path, label="--verify-report")
    if not isinstance(committed, Mapping) or committed.get("schema") != REPORT_SCHEMA:
        raise FinneyDeltaMevError(f"invalid V2.8 report schema (expected {REPORT_SCHEMA})")
    claimed_sha = committed.get("deterministic_core_sha256")
    committed_core = committed.get("deterministic_core")
    if not isinstance(claimed_sha, str) or not isinstance(committed_core, Mapping):
        raise FinneyDeltaMevError("report missing deterministic_core or deterministic_core_sha256")
    recalc_committed = canonical_json_sha256(committed_core)
    if not hmac.compare_digest(claimed_sha, recalc_committed):
        raise FinneyDeltaMevError("tampered V2.8 report: deterministic_core_sha256 does not match core")

    live = run_v28_finney_delta_and_mev_report()
    if not hmac.compare_digest(claimed_sha, live["deterministic_core_sha256"]):
        raise FinneyDeltaMevError(
            "tampered V2.8 report: deterministic core differs from live deterministic re-execution"
        )
    if not live["deterministic_core"]["all_invariants_passed"]:
        raise FinneyDeltaMevError("V2.8 Finney delta & MEV invariants failed during live re-execution")

    md = live["deterministic_core"]["multiblock_finney_delta"]
    mp = live["deterministic_core"]["mev_sandwich_defense_replay"]["policy_comparison_totals"]
    return {
        "verified": True,
        "schema": REPORT_SCHEMA,
        "deterministic_core_sha256": live["deterministic_core_sha256"],
        "block_t0": md["block_t0"],
        "block_t1": md["block_t1"],
        "delta_blocks": md["delta_blocks"],
        "subnets_compared": md["subnets_compared"],
        "delta_findings": md["summary_counts"]["total_delta_findings"],
        "p3_mev_prevented_tao": mp["p3_combined_mev_prevented_tao"],
        "p3_mev_extracted_rao": mp["p3_combined_mev_extracted_rao"],
        "p3_honest_liveness_bps": mp["p3_honest_liveness_bps"],
        "all_invariants_passed": True,
    }


# ---------------------------------------------------------------------------
# 5. Optional Read-Only Live Opentensor RPC Snapshot Fetcher (Strict SSRF)
# ---------------------------------------------------------------------------

def _rotl64(x: int, r: int) -> int:
    return ((x << r) | (x >> (64 - r))) & _MASK64


def _xxhash64_u64(data: bytes, seed: int = 0) -> int:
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


def _twox128_hex(label: str) -> str:
    raw = label.encode("utf-8")
    return (struct.pack("<Q", _xxhash64_u64(raw, 0)) + struct.pack("<Q", _xxhash64_u64(raw, 1))).hex()


def _blake2_128_concat_hex(raw: bytes) -> str:
    return (hashlib.blake2b(raw, digest_size=16).digest() + raw).hex()


def _storage_key(pallet: str, item: str, suffix_hex: str = "") -> str:
    return "0x" + _twox128_hex(pallet) + _twox128_hex(item) + suffix_hex


def _decode_compact_u32(raw: bytes) -> Tuple[int, int]:
    if not raw:
        raise FinneyDeltaMevError("empty SCALE compact buffer")
    mode = raw[0] & 0x03
    if mode == 0:
        return raw[0] >> 2, 1
    if mode == 1:
        return int.from_bytes(raw[:2], "little") >> 2, 2
    if mode == 2:
        return int.from_bytes(raw[:4], "little") >> 2, 4
    n_bytes = (raw[0] >> 2) + 4
    return int.from_bytes(raw[1 : 1 + n_bytes], "little"), 1 + n_bytes


def _decode_vec_u16(raw: bytes) -> List[int]:
    count, off = _decode_compact_u32(raw)
    return list(struct.unpack_from(f"<{count}H", raw, off))


def _decode_ascii_str(raw: bytes) -> str:
    count, off = _decode_compact_u32(raw)
    text = raw[off : off + count].decode("utf-8", errors="ignore").strip()
    return "".join(ch for ch in text if 32 <= ord(ch) < 127)


def _ss58_encode(account32: bytes) -> str:
    body = bytes([SUBSTRATE_SS58_FORMAT]) + account32
    checksum = hashlib.blake2b(SS58_PREFIX_BYTES + body, digest_size=64).digest()[:2]
    raw = body + checksum
    lz = 0
    for b in raw:
        if b == 0:
            lz += 1
        else:
            break
    num = int.from_bytes(raw, "big")
    chars: List[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(BASE58_ALPHABET[rem])
    chars.reverse()
    return ("1" * lz) + "".join(chars)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect rejected by strict SSRF guard (status={code})",
            headers,
            fp,
        )


def _rpc_call(rpc_url: str, method: str, params: Sequence[Any] = (), timeout_sec: float = 25.0) -> Any:
    safe_url = validate_rpc_url(rpc_url)
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode("utf-8")
    req = urllib.request.Request(
        safe_url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "VeriSubnet-V2.8/2.8.0"},
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    with opener.open(req, timeout=timeout_sec) as resp:
        parsed = json.loads(resp.read().decode("utf-8"))
    if parsed.get("error") is not None:
        raise FinneyDeltaMevError(f"Substrate RPC error on {method}: {parsed['error']}")
    return parsed.get("result")


def fetch_live_finney_snapshot(
    rpc_url: str = FINNEY_RPC_URL,
    netuids: Sequence[int] = DEFAULT_SCAN_NETUIDS,
    timeout_sec: float = 25.0,
) -> Dict[str, Any]:
    """Read-only HTTPS JSON-RPC snapshot fetch at pinned Finney head block (0 extrinsics)."""
    safe_url = validate_rpc_url(rpc_url)
    header = _rpc_call(safe_url, "chain_getHeader", timeout_sec=timeout_sec)
    block_hex = str(header.get("number", "0x0"))
    block_number = int(block_hex, 16)
    block_hash = str(_rpc_call(safe_url, "chain_getBlockHash", [block_number], timeout_sec=timeout_sec))
    finalized_hash = str(_rpc_call(safe_url, "chain_getFinalizedHead", timeout_sec=timeout_sec))
    runtime = _rpc_call(safe_url, "state_getRuntimeVersion", [block_hash], timeout_sec=timeout_sec)

    clean_nids = sorted({int(n) for n in netuids if 1 <= int(n) <= 4096})
    qs: List[str] = []
    for nid in clean_nids:
        nh = struct.pack("<H", nid).hex()
        nb2 = _blake2_128_concat_hex(struct.pack("<H", nid))
        qs.extend([
            _storage_key("SubtensorModule", "Kappa", nh),
            _storage_key("SubtensorModule", "Tempo", nh),
            _storage_key("SubtensorModule", "SubnetTAO", nh),
            _storage_key("SubtensorModule", "SubnetAlphaIn", nh),
            _storage_key("SubtensorModule", "SubnetAlphaOut", nh),
            _storage_key("SubtensorModule", "StakeWeight", nh),
            _storage_key("SubtensorModule", "SubnetIdentitiesV3", nb2),
        ])
    cmap: Dict[str, Optional[str]] = {}
    for off in range(0, len(qs), 70):
        res = _rpc_call(safe_url, "state_queryStorageAt", [qs[off : off + 70], block_hash], timeout_sec=timeout_sec)
        for k, v in res[0]["changes"]:
            cmap[k] = v

    subnets: List[Dict[str, Any]] = []
    for idx, nid in enumerate(clean_nids):
        q = qs[idx * 7 : (idx + 1) * 7]
        kappa_u16 = int.from_bytes(bytes.fromhex(cmap[q[0]][2:]), "little") if cmap.get(q[0]) else 32767
        tempo = int.from_bytes(bytes.fromhex(cmap[q[1]][2:]), "little") if cmap.get(q[1]) else 360
        tau_rao = int.from_bytes(bytes.fromhex(cmap[q[2]][2:]), "little") if cmap.get(q[2]) else 0
        ai_rao = int.from_bytes(bytes.fromhex(cmap[q[3]][2:]), "little") if cmap.get(q[3]) else 0
        ao_rao = int.from_bytes(bytes.fromhex(cmap[q[4]][2:]), "little") if cmap.get(q[4]) else 0
        sw = _decode_vec_u16(bytes.fromhex(cmap[q[5]][2:])) if cmap.get(q[5]) else []
        nm = _decode_ascii_str(bytes.fromhex(cmap[q[6]][2:])) if cmap.get(q[6]) else f"SN{nid}"
        nonzero_pairs = sorted([(u, int(w)) for u, w in enumerate(sw) if int(w) > 0], key=lambda it: (-it[1], it[0]))
        if not nonzero_pairs or tau_rao <= 0 or ai_rao <= 0:
            continue
        top_uid, top_w = nonzero_pairs[0]
        k_q = _storage_key("SubtensorModule", "Keys", struct.pack("<HH", nid, top_uid).hex())
        k_raw = _rpc_call(safe_url, "state_getStorage", [k_q, block_hash], timeout_sec=timeout_sec)
        top_hk = "unknown"
        top_alpha = 0
        if isinstance(k_raw, str) and k_raw.startswith("0x") and len(k_raw) == 66:
            hk_bytes = bytes.fromhex(k_raw[2:])
            top_hk = _ss58_encode(hk_bytes)
            a_q = _storage_key("SubtensorModule", "TotalHotkeyAlpha", _blake2_128_concat_hex(hk_bytes) + struct.pack("<H", nid).hex())
            a_raw = _rpc_call(safe_url, "state_getStorage", [a_q, block_hash], timeout_sec=timeout_sec)
            if isinstance(a_raw, str) and a_raw.startswith("0x"):
                top_alpha = int.from_bytes(bytes.fromhex(a_raw[2:]), "little")
        total_w = sum(w for _, w in nonzero_pairs)
        subnets.append({
            "netuid": nid,
            "name": nm or f"SN{nid}",
            "kappa_u16": kappa_u16,
            "tempo_blocks": tempo,
            "subnet_tao_pool_rao": tau_rao,
            "subnet_alpha_in_rao": ai_rao,
            "subnet_alpha_out_rao": ao_rao,
            "stake_weight_nonzero_u16": [w for _, w in nonzero_pairs],
            "top_validators": [{
                "uid": top_uid,
                "hotkey_ss58": top_hk,
                "stake_weight_u16": top_w,
                "stake_weight_share_bps": (top_w * BPS_DENOMINATOR) // total_w,
                "direct_alpha_stake_rao": top_alpha,
                "direct_root_tao_stake_rao": 0,
            }],
        })

    return {
        "schema_version": SNAPSHOT_SCHEMA_V22,
        "tool": TOOL_NAME,
        "license": "MIT",
        "observed_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "rpc_endpoint": safe_url,
        "network": "finney_mainnet" if "entrypoint-finney" in safe_url else "testnet",
        "block_number": block_number,
        "block_hex": block_hex,
        "block_hash": block_hash,
        "finalized_head_hash": finalized_hash,
        "spec_version": int(runtime.get("specVersion", 0)),
        "scanned_subnet_count": len(subnets),
        "total_scanned_subnet_tao_pool_rao": sum(s["subnet_tao_pool_rao"] for s in subnets),
        "scanned_subnets": subnets,
        "honest_scope_disclosure": {
            "read_only_rpc_audit": True,
            "live_testnet_netuid_registered": False,
            "live_mainnet_tao_claimed": False,
            "onchain_extrinsics_broadcast": False,
            "fabricated_tx_hashes": 0,
        },
    }


# ---------------------------------------------------------------------------
# 6. Fail-Closed CLI
# ---------------------------------------------------------------------------

def build_parser() -> FailClosedArgParser:
    p = FailClosedArgParser(
        prog=TOOL_NAME,
        description="VeriSubnet V2.8 Multi-Block Finney Delta Auditor & Block-Level dTAO MEV-Sandwich Replay Engine.",
    )
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print tool version and exit.")
    p.add_argument("--run-bench", action=OnceStoreTrueAction, help="Run deterministic T0 (#9,800,186) -> T1 (#9,803,883) delta + 16-subnet MEV replay.")
    p.add_argument("--audit-delta", action=OnceStoreAction, nargs=2, metavar=("T0_JSON", "T1_JSON"), default=None, help="Audit multi-block Finney delta + MEV replay across two snapshot JSON files.")
    p.add_argument("--verify-report", action=OnceStoreAction, type=str, default=None, help="Verify bit-exact parity against committed V2.8 delta & MEV report JSON.")
    p.add_argument("--fetch-live", action=OnceStoreTrueAction, help="Fetch one fresh read-only live Opentensor Finney snapshot via allowlisted HTTPS RPC.")
    p.add_argument("--rpc-url", action=OnceStoreAction, type=str, default=FINNEY_RPC_URL, help="Allowlisted Opentensor HTTPS :443 RPC endpoint (for --fetch-live).")
    p.add_argument("--out-json", action=OnceStoreAction, type=str, default=None, help="Safe external output JSON file path.")
    p.add_argument("--quiet", action=OnceStoreTrueAction, help="Emit compact summary JSON to stdout.")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not raw_argv:
        sys.stderr.write("[VERISUBNET_V28_DELTA_FAIL_CLOSED] Empty arguments forbidden. Pass --run-bench, --audit-delta, --verify-report, or --fetch-live.\n")
        return 2

    parser = build_parser()
    try:
        args = parser.parse_args(raw_argv)
        if args.version:
            print(f"{TOOL_NAME} {TOOL_VERSION}")
            return 0

        modes = sum(
            1
            for active in (
                bool(args.run_bench),
                args.audit_delta is not None,
                args.verify_report is not None,
                bool(args.fetch_live),
            )
            if active
        )
        if modes != 1:
            raise FinneyDeltaMevError("Specify exactly one mode: --run-bench, --audit-delta <t0> <t1>, --verify-report <json>, or --fetch-live")

        out_p = validate_safe_output_json_path(args.out_json, "--out-json") if args.out_json is not None else None

        if args.fetch_live:
            validate_rpc_url(args.rpc_url)
            result: Dict[str, Any] = fetch_live_finney_snapshot(rpc_url=args.rpc_url)
        elif args.verify_report is not None:
            rep_p = validate_safe_input_json_path(args.verify_report, "--verify-report")
            result = verify_committed_v28_report(rep_p)
        elif args.audit_delta is not None:
            t0_p = validate_safe_input_json_path(args.audit_delta[0], "--audit-delta[0]")
            t1_p = validate_safe_input_json_path(args.audit_delta[1], "--audit-delta[1]")
            t0_doc = load_strict_json_file(t0_p, label="--audit-delta[0]")
            t1_doc = load_strict_json_file(t1_p, label="--audit-delta[1]")
            result = run_v28_finney_delta_and_mev_report(t0_doc=t0_doc, t1_doc=t1_doc)
        else:
            result = run_v28_finney_delta_and_mev_report()

        if out_p is not None:
            atomic_write_json(out_p, result, label="--out-json")

        if args.quiet and "deterministic_core" in result:
            md = result["deterministic_core"]["multiblock_finney_delta"]
            mp = result["deterministic_core"]["mev_sandwich_defense_replay"]["policy_comparison_totals"]
            stdout_obj: Dict[str, Any] = {
                "schema": result["schema"],
                "deterministic_core_sha256": result["deterministic_core_sha256"],
                "all_invariants_passed": result["deterministic_core"]["all_invariants_passed"],
                "block_t0": md["block_t0"],
                "block_t1": md["block_t1"],
                "delta_blocks": md["delta_blocks"],
                "delta_findings": md["summary_counts"]["total_delta_findings"],
                "p3_mev_prevented_tao": mp["p3_combined_mev_prevented_tao"],
                "p3_mev_extracted_rao": mp["p3_combined_mev_extracted_rao"],
                "p3_honest_liveness_bps": mp["p3_honest_liveness_bps"],
            }
        else:
            stdout_obj = result

        out_txt = json.dumps(stdout_obj, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
        assert_output_hygiene(out_txt, label="stdout")
        sys.stdout.write(out_txt)
        return 0
    except FinneyDeltaMevError as exc:
        sys.stderr.write(f"[VERISUBNET_V28_DELTA_FAIL_CLOSED] {exc}\n")
        return 2
    except OSError as exc:
        code = 2 if exc.errno in (errno.EACCES, errno.EPERM, errno.EROFS, errno.ENOENT, errno.ENOTDIR, errno.EISDIR) else 1
        sys.stderr.write(f"[VERISUBNET_V28_DELTA_OS_ERROR] {exc}\n")
        return code


if __name__ == "__main__":
    raise SystemExit(main())
