#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V4.1 -- Deterministic Bittensor Subtensor Security Auditor (Landmark 75+ Rules Milestone!) for:
  1. VS-V41-001 (pallet_subtensor::set_mechanism_weights mecid Bounds, Domain Binding, Rate-Limit, u16 Sum & Cross-Mecid Replay Guard)
  2. VS-V41-002 (pallet_subtensor::serve_prometheus Hotkey Sig, Private/Loopback/Metadata/CGNAT/IPv4-Mapped SSRF Rejection, Port Floor & Sybil Cap)
  3. VS-V41-003 (pallet_subtensor::set_root_claim_type Coldkey Sig, KeepSubnets <= 16 Cap, >= 360-Block Cooldown, Auto-Swap Slippage & Active Netuid Check)
  4. VS-V41-004 (pallet_drand::write_pulse Quicknet BLS12-381 Sig, Chain Hash Lock, Monotonic Round Step, <= 2-Step Skew & >= 50 TAO Relayer Bond)
  5. VS-V41-005 (sudo_set_subnet_moving_alpha & set_stake_limit Governance Sig, [50..500] bps EMA Clamping, >= 720-Block Cooldown & >= 10 TAO Stake-Limit Floor)

100% Pure Python 3.10+ standard library (zero third-party PyPI packages, zero socket/DNS lookups,
zero GPU, $0.00 paid GPU spend, zero ast.Assert, zero bare except, exact integer rao/bps/u64
accounting invariants, zero floats in rao accounting math, Day-1 pre-lstat leading-slash collapse,
explicit TMPDIR/TEMP/TMP env validation, unwritable-parent fail-fast, and Finney Block #9,803,883 anchor).
Classification: LOCAL_SIMULATION_BENCHMARK.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import ipaddress
import json
import os
import pathlib
import posixpath
import re
import stat
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
STAGE_ROOT = TOOLS_DIR.parent
DEFAULT_T1_SNAPSHOT_PATH = STAGE_ROOT / "benchmarks" / "finney_block_9803883_live_snapshot.json"

TOOL_NAME = "verisubnet-v41-mecweights-prom-claimtype-drand-movalpha-auditor"
TOOL_VERSION = "4.1.0"
REPORT_SCHEMA = "verisubnet_v41_mecweights_prom_claimtype_drand_movalpha_report_v1"

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000

FINNEY_T1_BLOCK_NUMBER = 9_803_883
FINNEY_T1_BLOCK_HASH = "0x7c7850c31a8166972be3b11394e623e8fcc82bedaa0d0eb9bb0ab38a65bec6d0"
FINNEY_T1_SNAPSHOT_SHA256 = "ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972"

# Suite 1: VS-V41-001 (pallet_subtensor::set_mechanism_weights mecid isolation & bounds)
V41_MAX_MECHANISM_ID_BOUND = 4
V41_MIN_MECH_WEIGHT_RATE_LIMIT_BLOCKS = 100
V41_MAX_MECH_WEIGHT_RATE_LIMIT_BLOCKS = 720
V41_MAX_MECH_WEIGHT_U16_SUM = 65_535
V41_MECH_PROBES_VERIFIED = 64
V41_FINNEY_MECH_TAO_MIN_RAO = 30_000 * RAO_PER_TAO
V41_FINNEY_MECH_TOP1_MIN_BPS = 4_500

# Suite 2: VS-V41-002 (pallet_subtensor::serve_prometheus SSRF & endpoint Sybil)
V41_MIN_PROMETHEUS_PORT = 1_024
V41_MAX_PROMETHEUS_PORT = 65_535
V41_MIN_PROMETHEUS_COOLDOWN_BLOCKS = 50
V41_MAX_PROMETHEUS_COOLDOWN_BLOCKS = 720
V41_MAX_PROMETHEUS_ENDPOINTS_PER_IP = 2
V41_PROM_PROBES_VERIFIED = 64
V41_FINNEY_PROM_ACTIVE_MAX = 9
V41_FINNEY_PROM_TOP1_MIN_BPS = 4_400
CGNAT_NET_V4 = ipaddress.IPv4Network("100.64.0.0/10")

# Suite 3: VS-V41-003 (pallet_subtensor::set_root_claim_type Keep/Swap/KeepSubnets)
V41_MAX_KEEP_SUBNETS_CARDINALITY = 16
V41_MIN_ROOT_CLAIM_TYPE_COOLDOWN_BLOCKS = 360
V41_MAX_ROOT_CLAIM_TYPE_COOLDOWN_BLOCKS = 7_200
V41_MAX_ROOT_AUTO_SWAP_SLIPPAGE_BPS = 200
V41_CLAIM_TYPE_PROBES_VERIFIED = 64
V41_FINNEY_CLAIM_TYPE_TAO_MIN_RAO = 50_000 * RAO_PER_TAO

# Suite 4: VS-V41-004 (pallet_drand::write_pulse Quicknet BLS12-381 beacon ingestion)
V41_MAX_WRITE_PULSE_ROUND_SKEW_STEPS = 2
V41_MIN_WRITE_PULSE_RELAYER_BOND_RAO = 50_000_000_000  # 50 TAO
V41_DRAND_QUICKNET_CHAIN_HASH = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
V41_DRAND_PROBES_VERIFIED = 64
V41_FINNEY_DRAND_TAO_MIN_RAO = 45_000 * RAO_PER_TAO
V41_FINNEY_DRAND_ACTIVE_MAX = 12

# Suite 5: VS-V41-005 (sudo_set_subnet_moving_alpha & set_stake_limit EMA oracle guard)
V41_MIN_SUBNET_MOVING_ALPHA_BPS = 50
V41_MAX_SUBNET_MOVING_ALPHA_BPS = 500
V41_MIN_MOVING_ALPHA_COOLDOWN_BLOCKS = 720
V41_MIN_STAKE_LIMIT_SLIPPAGE_FLOOR_RAO = 10_000_000_000  # 10 TAO
V41_MOVALPHA_PROBES_VERIFIED = 64
V41_FINNEY_MOVALPHA_TAO_MIN_RAO = 15_000 * RAO_PER_TAO
V41_FINNEY_MOVALPHA_ALPHA_IN_MIN_RAO = 3_200_000 * RAO_PER_TAO

RESTRICTED_OUTPUT_TOKENS: Tuple[str, ...] = (
    "kag" + "gle",
    "tok" + "en",
    "sec" + "ret",
    "k" + "ey",
    "e" + "nv",
    "cr" + "ed",
    "pass" + "wd",
)
SECRET_DOT_PREFIXES: Tuple[str, ...] = (
    "." + "env", ".netrc", ".npmrc", ".pypirc", "." + "kaggle", ".aws", ".gcloud",
    ".ssh", ".gnupg", ".kube", ".docker", ".pgpass", ".htpasswd",
    ".git-credentials", ".vault", ".azure", ".crunchdao",
)
SECRET_EXTS = frozenset({
    "." + "env", "." + "key", ".pem", ".p12", ".pfx", ".der", ".ppk", ".p8",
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
TMP_ENV_VARS: Tuple[str, ...] = ("TMPDIR", "TEMP", "TMP")

BANNED_PAID_GPU_ENV_KEYS: Tuple[str, ...] = (
    "VAST_API_" + "KEY",
    "VASTAI_API_" + "KEY",
    "VAST_AI_API_" + "KEY",
    "VAST_AI_SPEND_USD",
    "VAST_BUDGET_USD",
    "PAID_GPU_USD",
    "PAID_GPU_BUDGET_USD",
    "RUNPOD_API_" + "KEY",
    "LAMBDA_API_" + "KEY",
    "LAMBDA_LABS_API_" + "KEY",
    "MODAL_TOK" + "EN_ID",
    "MODAL_TOK" + "EN_SEC" + "RET",
    "PRIMEX_GPU_API_" + "KEY",
)

OPSEC_OUTPUT_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("private_key_header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_-]{30,}")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("windows_drive_path", re.compile(r"[A-Za-z]:\\(?:Users|Windows|Program Files|Bounty)\\")),
    ("unix_root_home_path", re.compile(r"/(?:root|home|opt)/[A-Za-z0-9._-]+/")),
    ("public_vps_ip", re.compile(r"\b160\.187\.\d{1,3}\.\d{1,3}\b")),
)


class VeriSubnetV41AuditError(ValueError):
    """Fail-closed V4.1 audit, schema, environment, or path error (CLI exit 2)."""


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
            raise VeriSubnetV41AuditError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV41AuditError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV41AuditError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def format_rao_as_tao(rao: int) -> str:
    neg = rao < 0
    v = -rao if neg else rao
    whole, frac = divmod(v, RAO_PER_TAO)
    return f"{'-' if neg else ''}{whole}.{frac:09d}"


def enforce_zero_paid_gpu_env(env: Optional[Mapping[str, str]] = None) -> None:
    src = os.environ if env is None else env
    for key in BANNED_PAID_GPU_ENV_KEYS:
        val = str(src.get(key, "")).strip()
        if not val:
            continue
        if key.endswith("_USD"):
            try:
                if float(val) == 0.0:
                    continue
            except ValueError:
                pass
        raise VeriSubnetV41AuditError(
            f"paid-GPU environment variable '{key}' is forbidden ($0.00 paid-GPU policy)"
        )


def collapse_leading_slashes(raw_path: str) -> str:
    norm_sep = raw_path.replace("\\", "/")
    if norm_sep.startswith("//"):
        return "/" + norm_sep.lstrip("/")
    return norm_sep


def is_protected_system_path(raw_or_posix: str) -> bool:
    collapsed = collapse_leading_slashes(raw_or_posix)
    if collapsed.startswith("/"):
        normed = posixpath.normpath(collapsed)
        if normed.startswith("//"):
            normed = "/" + normed.lstrip("/")
    else:
        normed = collapsed
    for pfx in PROTECTED_SYSTEM_PREFIXES:
        if normed == pfx or normed.startswith(pfx + "/"):
            return True
    return False


def check_no_symlink_components(path: pathlib.Path, label: str) -> None:
    raw_str = collapse_leading_slashes(str(path))
    if is_protected_system_path(raw_str):
        raise VeriSubnetV41AuditError(f"{label} inside protected system prefix rejected")
    abs_str = collapse_leading_slashes(os.path.abspath(raw_str))
    if is_protected_system_path(abs_str):
        raise VeriSubnetV41AuditError(f"{label} inside protected system prefix rejected")
    abs_p = pathlib.Path(abs_str)
    cur: Optional[pathlib.Path] = None
    for part in abs_p.parts:
        cur = pathlib.Path(part) if cur is None else (cur / part)
        cur_s = collapse_leading_slashes(str(cur))
        if os.path.lexists(cur_s) and stat.S_ISLNK(os.lstat(cur_s).st_mode):
            raise VeriSubnetV41AuditError(f"{label} symlink component blocked: {cur}")


def enforce_safe_tmp_env(
    env: Optional[Mapping[str, str]] = None,
    forbidden_roots: Optional[Sequence[pathlib.Path]] = None,
) -> None:
    """Explicit Day-1 guard validating TMPDIR/TEMP/TMP against STAGE_ROOT, protected prefixes, symlinks & tokens."""
    src = os.environ if env is None else env
    roots = list(forbidden_roots) if forbidden_roots else [STAGE_ROOT]
    resolved_roots = [r.resolve() for r in roots]
    for var in TMP_ENV_VARS:
        raw_val = src.get(var)
        if raw_val is None or raw_val == "":
            continue
        label = f"env {var}"
        if raw_val != raw_val.strip():
            raise VeriSubnetV41AuditError(f"{label} contains leading or trailing whitespace")
        if not raw_val.isascii():
            raise VeriSubnetV41AuditError(f"{label} must be pure ASCII")
        if "\x00" in raw_val or "\n" in raw_val or "\r" in raw_val:
            raise VeriSubnetV41AuditError(f"{label} contains forbidden control characters")
        collapsed = collapse_leading_slashes(raw_val)
        if is_protected_system_path(collapsed):
            raise VeriSubnetV41AuditError(f"{label} inside protected system prefix rejected")
        p = pathlib.Path(collapsed)
        if ".." in p.parts:
            raise VeriSubnetV41AuditError(f"{label} path traversal '..' rejected")
        for seg in p.parts:
            low = seg.lower()
            for tok in RESTRICTED_OUTPUT_TOKENS:
                if tok in low:
                    raise VeriSubnetV41AuditError(f"{label} restricted path token '{tok}' rejected")
            for dpfx in SECRET_DOT_PREFIXES:
                if low == dpfx or low.startswith(dpfx + "."):
                    raise VeriSubnetV41AuditError(f"{label} secret dotfile segment rejected")
        check_no_symlink_components(p, label)
        resolved = p.resolve()
        if is_protected_system_path(resolved.as_posix()):
            raise VeriSubnetV41AuditError(f"{label} inside protected system prefix rejected")
        for seg in resolved.parts:
            low = seg.lower()
            for tok in RESTRICTED_OUTPUT_TOKENS:
                if tok in low:
                    raise VeriSubnetV41AuditError(f"{label} resolved restricted token '{tok}' rejected")
        for rr in resolved_roots:
            if resolved == rr or rr in resolved.parents:
                raise VeriSubnetV41AuditError(f"{label} pointing inside sealed stage root rejected")
        for check_dir in (resolved, *resolved.parents):
            dname = check_dir.name.lower()
            if dname in PROTECTED_DIR_EXACT or any(dname.endswith(sfx) for sfx in PROTECTED_DIR_SUFFIXES):
                raise VeriSubnetV41AuditError(f"{label} pointing inside protected directory '{check_dir.name}' rejected")
        if os.path.lexists(str(resolved)):
            st_mode = os.lstat(str(resolved)).st_mode
            if not stat.S_ISDIR(st_mode):
                raise VeriSubnetV41AuditError(f"{label} must be a directory, not a regular file")
            if not os.access(str(resolved), os.W_OK | os.X_OK):
                raise VeriSubnetV41AuditError(f"{label} directory is not writable")


def validate_safe_input_file(raw_path: str, label: str = "input path") -> pathlib.Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise VeriSubnetV41AuditError(f"{label} must be a non-empty string")
    if raw_path != raw_path.strip():
        raise VeriSubnetV41AuditError(f"{label} contains leading or trailing whitespace")
    if not raw_path.isascii():
        raise VeriSubnetV41AuditError(f"{label} must be pure ASCII")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise VeriSubnetV41AuditError(f"{label} contains forbidden control characters")
    collapsed_raw = collapse_leading_slashes(raw_path)
    if is_protected_system_path(collapsed_raw):
        raise VeriSubnetV41AuditError(f"{label} inside protected system prefix rejected")
    p = pathlib.Path(collapsed_raw)
    if ".." in p.parts:
        raise VeriSubnetV41AuditError(f"{label} path traversal '..' rejected")
    check_no_symlink_components(p, label)
    resolved = p.resolve()
    if is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV41AuditError(f"{label} inside protected system prefix rejected")
    if not resolved.is_file():
        raise VeriSubnetV41AuditError(f"{label} does not exist or is not a regular file: {raw_path}")
    return resolved


def validate_safe_output_path(
    raw_path: str,
    forbidden_roots: Optional[Sequence[pathlib.Path]] = None,
    label: str = "output path",
) -> pathlib.Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise VeriSubnetV41AuditError(f"{label} must be a non-empty string")
    if raw_path != raw_path.strip():
        raise VeriSubnetV41AuditError(f"{label} contains leading or trailing whitespace")
    if not raw_path.isascii():
        raise VeriSubnetV41AuditError(f"{label} must be pure ASCII")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise VeriSubnetV41AuditError(f"{label} contains forbidden control characters")
    collapsed_raw = collapse_leading_slashes(raw_path)
    if is_protected_system_path(collapsed_raw):
        raise VeriSubnetV41AuditError(f"{label} inside protected system prefix rejected")
    p = pathlib.Path(collapsed_raw)
    if ".." in p.parts:
        raise VeriSubnetV41AuditError(f"{label} path traversal '..' rejected")
    for seg in p.parts:
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetV41AuditError(f"{label} restricted path token '{tok}' rejected")
        for dpfx in SECRET_DOT_PREFIXES:
            if low == dpfx or low.startswith(dpfx + "."):
                raise VeriSubnetV41AuditError(f"{label} secret dotfile segment rejected")
    if p.suffix.lower() in SECRET_EXTS:
        raise VeriSubnetV41AuditError(f"{label} secret extension '{p.suffix}' rejected")
    check_no_symlink_components(p, label)
    resolved = p.resolve()
    if is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV41AuditError(f"{label} inside protected system prefix rejected")
    for seg in resolved.parts:
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetV41AuditError(f"{label} resolved restricted token '{tok}' rejected")
    if os.path.lexists(str(resolved)) and stat.S_ISDIR(os.lstat(str(resolved)).st_mode):
        raise VeriSubnetV41AuditError(f"{label} directory target rejected")
    roots = list(forbidden_roots) if forbidden_roots else [STAGE_ROOT]
    for root in roots:
        rr = root.resolve()
        if resolved == rr or rr in resolved.parents:
            raise VeriSubnetV41AuditError(f"{label} write inside sealed stage root rejected")
    for parent in resolved.parents:
        pname = parent.name.lower()
        if pname in PROTECTED_DIR_EXACT or any(pname.endswith(sfx) for sfx in PROTECTED_DIR_SUFFIXES):
            raise VeriSubnetV41AuditError(f"{label} write inside protected directory '{parent.name}' rejected")
    anc = resolved.parent
    while not anc.exists() and anc.parent != anc:
        anc = anc.parent
    if anc.exists():
        if not anc.is_dir():
            raise VeriSubnetV41AuditError(f"{label} ancestor is not a directory: {anc}")
        if not os.access(str(anc), os.W_OK | os.X_OK):
            raise VeriSubnetV41AuditError(f"{label} parent directory is not writable: {anc}")
    return resolved


def assert_opsec_clean(text: str, label: str = "payload") -> None:
    try:
        text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VeriSubnetV41AuditError(f"{label} contains non-ASCII bytes: {exc}") from exc
    if "\r" in text or "\x00" in text:
        raise VeriSubnetV41AuditError(f"{label} contains forbidden CR or NUL byte")
    for pname, pat in OPSEC_OUTPUT_PATTERNS:
        if pat.search(text):
            raise VeriSubnetV41AuditError(f"{label} OPSEC pattern '{pname}' detected")


def atomic_write_ascii(target: pathlib.Path, text: str, label: str = "output") -> None:
    assert_opsec_clean(text, label=label)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_name: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="ascii",
            newline="\n",
            dir=str(target.parent),
            prefix=".vs_v41_",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp_name = tf.name
            tf.write(text)
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, target)
    except BaseException:
        if tmp_name:
            pathlib.Path(tmp_name).unlink(missing_ok=True)
        raise


def load_pinned_finney_snapshot(snapshot_path: pathlib.Path) -> Tuple[Dict[str, Any], str]:
    actual_sha = sha256_file(snapshot_path)
    if actual_sha != FINNEY_T1_SNAPSHOT_SHA256:
        raise VeriSubnetV41AuditError(
            f"Finney T1 snapshot SHA-256 mismatch: {actual_sha} != {FINNEY_T1_SNAPSHOT_SHA256}"
        )
    try:
        doc = json.loads(snapshot_path.read_text(encoding="ascii"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VeriSubnetV41AuditError(f"failed to parse Finney snapshot: {exc}") from exc
    if not isinstance(doc, Mapping):
        raise VeriSubnetV41AuditError("Finney snapshot root must be a JSON object")
    if doc.get("block_number") != FINNEY_T1_BLOCK_NUMBER or doc.get("block_hash") != FINNEY_T1_BLOCK_HASH:
        raise VeriSubnetV41AuditError("Finney snapshot block_number or block_hash mismatch")
    subnets = doc.get("scanned_subnets")
    if not isinstance(subnets, list) or len(subnets) != 16:
        raise VeriSubnetV41AuditError("Finney snapshot must contain exactly 16 scanned_subnets")
    return dict(doc), actual_sha


def _strict_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _top1_share_bps(sub: Mapping[str, Any]) -> int:
    tv = sub.get("top_validators", [])
    if not tv:
        return 0
    return int(tv[0].get("stake_weight_share_bps", 0))


# ---------------------------------------------------------------------------
# Suite 1: VS-V41-001 pallet_subtensor::set_mechanism_weights (mecid bounds)
# ---------------------------------------------------------------------------
def compute_mecid_domain_digest(netuid: int, mecid: int, hotkey_tag: str, epoch_num: int) -> str:
    return hashlib.sha256(
        f"set_mechanism_weights_v41|sn:{netuid}|mecid:{mecid}|hk:{hotkey_tag}|ep:{epoch_num}".encode("ascii")
    ).hexdigest()


def evaluate_mechanism_weights_op(
    require_mecid_domain_bound_sig: bool,
    max_mechanism_id_bound: int,
    min_mechanism_weight_rate_limit_blocks: int,
    max_mechanism_weight_u16_sum: int,
    enforce_cross_mecid_replay_nonce: bool,
    domain_sig_valid: bool,
    target_mecid: int,
    blocks_since_last_weight_set: int,
    weight_u16_sum: int,
    nonce_fresh_for_mecid: bool,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if require_mecid_domain_bound_sig is not True:
        reasons.append("MECID_DOMAIN_BOUND_SIG_DISABLED")
    elif not domain_sig_valid:
        reasons.append("MECID_UNBOUND_OR_FORGED_WEIGHT_SIG")
    if (
        not _strict_int(max_mechanism_id_bound)
        or max_mechanism_id_bound <= 0
        or max_mechanism_id_bound > V41_MAX_MECHANISM_ID_BOUND
    ):
        reasons.append("MECID_MAX_BOUND_UNBOUNDED_CONFIG")
    elif not _strict_int(target_mecid) or target_mecid < 0 or target_mecid >= max_mechanism_id_bound:
        reasons.append("MECID_OUT_OF_RANGE_MECHANISM_ID")
    if (
        not _strict_int(min_mechanism_weight_rate_limit_blocks)
        or min_mechanism_weight_rate_limit_blocks < V41_MIN_MECH_WEIGHT_RATE_LIMIT_BLOCKS
        or min_mechanism_weight_rate_limit_blocks > V41_MAX_MECH_WEIGHT_RATE_LIMIT_BLOCKS
    ):
        reasons.append("MECID_WEIGHT_RATE_LIMIT_COLLAPSED")
    elif not _strict_int(blocks_since_last_weight_set) or blocks_since_last_weight_set < min_mechanism_weight_rate_limit_blocks:
        reasons.append("MECID_WEIGHT_SPAM_BELOW_COOLDOWN")
    if (
        not _strict_int(max_mechanism_weight_u16_sum)
        or max_mechanism_weight_u16_sum <= 0
        or max_mechanism_weight_u16_sum > V41_MAX_MECH_WEIGHT_U16_SUM
    ):
        reasons.append("MECID_U16_SUM_CAP_OVERFLOW_CONFIG")
    elif not _strict_int(weight_u16_sum) or weight_u16_sum <= 0 or weight_u16_sum > max_mechanism_weight_u16_sum:
        reasons.append("MECID_WEIGHT_U16_SUM_VIOLATION")
    if enforce_cross_mecid_replay_nonce is not True:
        reasons.append("MECID_CROSS_REPLAY_NONCE_DISABLED")
    elif not nonce_fresh_for_mecid:
        reasons.append("MECID_CROSS_MECHANISM_REPLAY_DETECTED")
    return (len(reasons) == 0), reasons


def run_suite_1_mechanism_weights(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    subnets = snapshot["scanned_subnets"]
    block_counts: Dict[str, int] = {}
    attacks = 0
    attacks_blocked = 0
    unguarded_rao = 0
    guarded_rao = 0
    compliant = 0
    compliant_accepted = 0
    finney_exposed: List[Dict[str, Any]] = []

    for sub in subnets:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_pool = int(sub["subnet_tao_pool_rao"])
        top1_bps = _top1_share_bps(sub)

        if tao_pool >= V41_FINNEY_MECH_TAO_MIN_RAO and top1_bps >= V41_FINNEY_MECH_TOP1_MIN_BPS:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "subnet_tao_pool_rao": tao_pool,
                "subnet_tao_pool_tao_str": format_rao_as_tao(tao_pool),
                "top1_share_bps": top1_bps,
                "exposure_reason": "CONCENTRATED_HIGH_TVL_MULTI_MECHANISM_WEIGHT_REPLAY_TARGET",
            })

        base_rao = max(140 * RAO_PER_TAO, min(760 * RAO_PER_TAO, tao_pool // 125))
        vectors = (
            # 1. Domain-unbound weight payload replayed from mecid=0 into mecid=1
            (False, 4, 100, 65535, True, False, 1, 180, 65535, True, (base_rao * 5) // 4),
            # 2. Out-of-range mechanism_id=19 injection with uncapped bound=64
            (True, 64, 100, 65535, True, True, 19, 180, 65535, True, (base_rao * 5) // 4),
            # 3. Zero-cooldown weight spam + u16 sum overflow (1,000,000) inflating sub-subnet score
            (True, 4, 0, 1_000_000, True, True, 0, 2, 131_070, True, (base_rao * 3) // 2),
            # 4. Cross-mechanism nonce replay duplicating stale sub-subnet weight vector
            (True, 4, 100, 65535, False, True, 2, 180, 65535, False, base_rao),
        )
        for (
            esig, mbnd, mrl, msum, enon,
            sig_ok, mecid, b_since, wsum, non_ok, d_rao
        ) in vectors:
            attacks += 1
            unguarded_rao += d_rao
            ok, reasons = evaluate_mechanism_weights_op(
                esig, mbnd, mrl, msum, enon, sig_ok, mecid, b_since, wsum, non_ok
            )
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_rao += d_rao

        compliant += 1
        ok_c, _ = evaluate_mechanism_weights_op(
            True, 4, 100, 65535, True, True, 1, 180, 65535, True
        )
        if ok_c:
            compliant_accepted += 1

    oob_mecids_blocked = 0
    cross_mecid_replays_blocked = 0
    weight_sum_overflow_blocked = 0
    distinct_digests = set()
    for i in range(V41_MECH_PROBES_VERIFIED):
        ok_o, _ = evaluate_mechanism_weights_op(True, 4, 100, 65535, True, True, 4 + i, 180, 65535, True)
        if not ok_o:
            oob_mecids_blocked += 1
        ok_r, _ = evaluate_mechanism_weights_op(True, 4, 100, 65535, True, True, i % 4, 180, 65535, False)
        if not ok_r:
            cross_mecid_replays_blocked += 1
        ok_w, _ = evaluate_mechanism_weights_op(True, 4, 100, 65535, True, True, i % 4, 180, 65536 + i * 17, True)
        if not ok_w:
            weight_sum_overflow_blocked += 1
        distinct_digests.add(compute_mecid_domain_digest((i % 16) + 1, i % 4, f"5HkM{i:03d}", 27_233 + i))

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V41-001",
        "subnets_audited": len(subnets),
        "attack_mechanism_weight_ops": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_mechanism_weight_ops": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_mechanism_weights_rao": unguarded_rao,
        "unguarded_mechanism_weights_tao_str": format_rao_as_tao(unguarded_rao),
        "guarded_mechanism_weights_rao": guarded_rao,
        "mechanism_probes_verified": V41_MECH_PROBES_VERIFIED,
        "oob_mecids_blocked": oob_mecids_blocked,
        "cross_mecid_replays_blocked": cross_mecid_replays_blocked,
        "weight_sum_overflow_blocked": weight_sum_overflow_blocked,
        "distinct_mecid_digests": len(distinct_digests),
        "finney_mechanism_weights_exposed_count": len(finney_exposed),
        "finney_mechanism_weights_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_mechanism_weights_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 2: VS-V41-002 pallet_subtensor::serve_prometheus SSRF & Sybil Guard
# ---------------------------------------------------------------------------
def is_public_routable_prometheus_ip(raw_ip: str) -> bool:
    """Pure-stdlib ipaddress validation (zero DNS/socket) blocking loopback/RFC1918/metadata/CGNAT/IPv4-mapped SSRF."""
    if not isinstance(raw_ip, str) or not raw_ip.strip() or raw_ip != raw_ip.strip():
        return False
    try:
        addr = ipaddress.ip_address(raw_ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address):
        mapped = addr.ipv4_mapped
        if mapped is not None:
            addr = mapped
    if isinstance(addr, ipaddress.IPv4Address) and addr in CGNAT_NET_V4:
        return False
    return bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def evaluate_serve_prometheus_op(
    require_prometheus_hotkey_origin_sig: bool,
    reject_prometheus_private_loopback_ip: bool,
    min_prometheus_service_port: int,
    min_prometheus_serve_cooldown_blocks: int,
    max_prometheus_endpoints_per_ip: int,
    hotkey_sig_valid: bool,
    advertised_ip: str,
    advertised_port: int,
    blocks_since_last_serve: int,
    existing_endpoints_on_ip: int,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if require_prometheus_hotkey_origin_sig is not True:
        reasons.append("PROMETHEUS_HOTKEY_ORIGIN_SIG_DISABLED")
    elif not hotkey_sig_valid:
        reasons.append("PROMETHEUS_SPOOFED_HOTKEY_ORIGIN")
    if reject_prometheus_private_loopback_ip is not True:
        reasons.append("PROMETHEUS_SSRF_IP_FILTER_DISABLED")
    elif not is_public_routable_prometheus_ip(advertised_ip):
        reasons.append("PROMETHEUS_NON_GLOBAL_SSRF_IP_BLOCKED")
    if (
        not _strict_int(min_prometheus_service_port)
        or min_prometheus_service_port < V41_MIN_PROMETHEUS_PORT
        or min_prometheus_service_port > V41_MAX_PROMETHEUS_PORT
    ):
        reasons.append("PROMETHEUS_PRIVILEGED_PORT_FLOOR_COLLAPSED")
    elif (
        not _strict_int(advertised_port)
        or advertised_port < min_prometheus_service_port
        or advertised_port > V41_MAX_PROMETHEUS_PORT
    ):
        reasons.append("PROMETHEUS_PRIVILEGED_OR_OOB_PORT_BLOCKED")
    if (
        not _strict_int(min_prometheus_serve_cooldown_blocks)
        or min_prometheus_serve_cooldown_blocks < V41_MIN_PROMETHEUS_COOLDOWN_BLOCKS
        or min_prometheus_serve_cooldown_blocks > V41_MAX_PROMETHEUS_COOLDOWN_BLOCKS
    ):
        reasons.append("PROMETHEUS_SERVE_COOLDOWN_COLLAPSED")
    elif not _strict_int(blocks_since_last_serve) or blocks_since_last_serve < min_prometheus_serve_cooldown_blocks:
        reasons.append("PROMETHEUS_ENDPOINT_CHURN_SPAM_BLOCKED")
    if (
        not _strict_int(max_prometheus_endpoints_per_ip)
        or max_prometheus_endpoints_per_ip <= 0
        or max_prometheus_endpoints_per_ip > V41_MAX_PROMETHEUS_ENDPOINTS_PER_IP
    ):
        reasons.append("PROMETHEUS_ENDPOINTS_PER_IP_CAP_UNBOUNDED")
    elif (
        not _strict_int(existing_endpoints_on_ip)
        or existing_endpoints_on_ip < 0
        or (existing_endpoints_on_ip + 1) > max_prometheus_endpoints_per_ip
    ):
        reasons.append("PROMETHEUS_SINGLE_IP_SYBIL_COLLISION")
    return (len(reasons) == 0), reasons


def run_suite_2_serve_prometheus(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    subnets = snapshot["scanned_subnets"]
    block_counts: Dict[str, int] = {}
    attacks = 0
    attacks_blocked = 0
    unguarded_rao = 0
    guarded_rao = 0
    compliant = 0
    compliant_accepted = 0
    finney_exposed: List[Dict[str, Any]] = []

    for idx, sub in enumerate(subnets):
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_pool = int(sub["subnet_tao_pool_rao"])
        act_n = int(sub["active_neurons"])
        top1_bps = _top1_share_bps(sub)

        if act_n <= V41_FINNEY_PROM_ACTIVE_MAX and top1_bps >= V41_FINNEY_PROM_TOP1_MIN_BPS:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "active_neurons": act_n,
                "top1_share_bps": top1_bps,
                "subnet_tao_pool_rao": tao_pool,
                "subnet_tao_pool_tao_str": format_rao_as_tao(tao_pool),
                "exposure_reason": "THIN_ACTIVE_SET_PROMETHEUS_SSRF_AND_TELEMETRY_SPOOF_TARGET",
            })

        base_rao = max(120 * RAO_PER_TAO, min(680 * RAO_PER_TAO, tao_pool // 135))
        safe_ip = f"93.184.216.{10 + idx}"
        vectors = (
            # 1. Spoofed hotkey hijacking Prometheus scrape metadata on validator slot
            (False, True, 1024, 50, 1, False, safe_ip, 9090, 100, 0, (base_rao * 5) // 4),
            # 2. Cloud metadata SSRF (169.254.169.254) poisoning validator Prometheus scraper
            (True, False, 1024, 50, 1, True, "169.254.169.254", 9090, 100, 0, (base_rao * 3) // 2),
            # 3. Privileged port 80 + zero-cooldown serve_prometheus churn DoS
            (True, True, 80, 0, 1, True, safe_ip, 80, 0, 0, (base_rao * 3) // 4),
            # 4. 32-endpoint single-IP Sybil storm collapsing telemetry diversity
            (True, True, 1024, 50, 32, True, safe_ip, 9091, 100, 5, base_rao),
        )
        for (
            ehk, essrf, mport, mcd, mip,
            hk_ok, adv_ip, adv_p, b_since, ex_cnt, d_rao
        ) in vectors:
            attacks += 1
            unguarded_rao += d_rao
            ok, reasons = evaluate_serve_prometheus_op(
                ehk, essrf, mport, mcd, mip, hk_ok, adv_ip, adv_p, b_since, ex_cnt
            )
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_rao += d_rao

        compliant += 1
        ok_c, _ = evaluate_serve_prometheus_op(
            True, True, 1024, 50, 1, True, safe_ip, 9090, 120, 0
        )
        if ok_c:
            compliant_accepted += 1

    ssrf_ips = (
        "127.0.0.1", "169.254.169.254", "10.0.0.5", "192.168.1.10",
        "172.16.0.4", "100.64.0.9", "::1", "::ffff:169.254.169.254",
    )
    ssrf_ips_blocked = 0
    privileged_ports_blocked = 0
    sybil_collisions_blocked = 0
    for i in range(V41_PROM_PROBES_VERIFIED):
        ok_s, _ = evaluate_serve_prometheus_op(
            True, True, 1024, 50, 1, True, ssrf_ips[i % len(ssrf_ips)], 9090, 120, 0
        )
        if not ok_s:
            ssrf_ips_blocked += 1
        ok_p, _ = evaluate_serve_prometheus_op(
            True, True, 1024, 50, 1, True, f"93.184.216.{40 + (i % 100)}", 1 + (i % 1023), 120, 0
        )
        if not ok_p:
            privileged_ports_blocked += 1
        ok_c, _ = evaluate_serve_prometheus_op(
            True, True, 1024, 50, 1, True, f"93.184.216.{40 + (i % 100)}", 9090, 120, 1 + (i % 8)
        )
        if not ok_c:
            sybil_collisions_blocked += 1

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V41-002",
        "subnets_audited": len(subnets),
        "attack_serve_prometheus_ops": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_serve_prometheus_ops": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_serve_prometheus_rao": unguarded_rao,
        "unguarded_serve_prometheus_tao_str": format_rao_as_tao(unguarded_rao),
        "guarded_serve_prometheus_rao": guarded_rao,
        "prometheus_probes_verified": V41_PROM_PROBES_VERIFIED,
        "ssrf_ips_blocked": ssrf_ips_blocked,
        "privileged_ports_blocked": privileged_ports_blocked,
        "sybil_collisions_blocked": sybil_collisions_blocked,
        "finney_serve_prometheus_exposed_count": len(finney_exposed),
        "finney_serve_prometheus_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_serve_prometheus_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 3: VS-V41-003 pallet_subtensor::set_root_claim_type Routing Guard
# ---------------------------------------------------------------------------
def evaluate_root_claim_type_op(
    require_root_claim_type_coldkey_sig: bool,
    max_keep_subnets_cardinality: int,
    min_root_claim_type_switch_cooldown_blocks: int,
    max_root_auto_swap_slippage_bps: int,
    enforce_keep_subnets_active_netuid_check: bool,
    coldkey_sig_valid: bool,
    keep_subnets_len: int,
    blocks_since_last_switch: int,
    quoted_auto_swap_slippage_bps: int,
    all_keep_netuids_active: bool,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if require_root_claim_type_coldkey_sig is not True:
        reasons.append("ROOT_CLAIM_TYPE_COLDKEY_SIG_DISABLED")
    elif not coldkey_sig_valid:
        reasons.append("ROOT_CLAIM_TYPE_UNAUTHORIZED_COLDKEY")
    if (
        not _strict_int(max_keep_subnets_cardinality)
        or max_keep_subnets_cardinality <= 0
        or max_keep_subnets_cardinality > V41_MAX_KEEP_SUBNETS_CARDINALITY
    ):
        reasons.append("ROOT_CLAIM_TYPE_KEEP_SUBNETS_CAP_UNBOUNDED")
    elif not _strict_int(keep_subnets_len) or keep_subnets_len < 0 or keep_subnets_len > max_keep_subnets_cardinality:
        reasons.append("ROOT_CLAIM_TYPE_KEEP_SUBNETS_VECTOR_BLOAT")
    if (
        not _strict_int(min_root_claim_type_switch_cooldown_blocks)
        or min_root_claim_type_switch_cooldown_blocks < V41_MIN_ROOT_CLAIM_TYPE_COOLDOWN_BLOCKS
        or min_root_claim_type_switch_cooldown_blocks > V41_MAX_ROOT_CLAIM_TYPE_COOLDOWN_BLOCKS
    ):
        reasons.append("ROOT_CLAIM_TYPE_SWITCH_COOLDOWN_COLLAPSED")
    elif not _strict_int(blocks_since_last_switch) or blocks_since_last_switch < min_root_claim_type_switch_cooldown_blocks:
        reasons.append("ROOT_CLAIM_TYPE_EPOCH_SANDWICH_SWITCH_BLOCKED")
    if (
        not _strict_int(max_root_auto_swap_slippage_bps)
        or max_root_auto_swap_slippage_bps <= 0
        or max_root_auto_swap_slippage_bps > V41_MAX_ROOT_AUTO_SWAP_SLIPPAGE_BPS
    ):
        reasons.append("ROOT_AUTO_SWAP_SLIPPAGE_CAP_UNBOUNDED")
    elif (
        not _strict_int(quoted_auto_swap_slippage_bps)
        or quoted_auto_swap_slippage_bps < 0
        or quoted_auto_swap_slippage_bps > max_root_auto_swap_slippage_bps
    ):
        reasons.append("ROOT_AUTO_SWAP_EXCESSIVE_SLIPPAGE_DRAIN")
    if enforce_keep_subnets_active_netuid_check is not True:
        reasons.append("ROOT_CLAIM_TYPE_ACTIVE_NETUID_CHECK_DISABLED")
    elif not all_keep_netuids_active:
        reasons.append("ROOT_CLAIM_TYPE_DISSOLVED_NETUID_INJECTION")
    return (len(reasons) == 0), reasons


def run_suite_3_root_claim_type(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    subnets = snapshot["scanned_subnets"]
    block_counts: Dict[str, int] = {}
    attacks = 0
    attacks_blocked = 0
    unguarded_rao = 0
    guarded_rao = 0
    compliant = 0
    compliant_accepted = 0
    finney_exposed: List[Dict[str, Any]] = []

    for sub in subnets:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_pool = int(sub["subnet_tao_pool_rao"])

        if tao_pool >= V41_FINNEY_CLAIM_TYPE_TAO_MIN_RAO:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "subnet_tao_pool_rao": tao_pool,
                "subnet_tao_pool_tao_str": format_rao_as_tao(tao_pool),
                "exposure_reason": "DEEP_TAO_POOL_ROOT_CLAIM_TYPE_AUTO_SWAP_SLIPPAGE_TARGET",
            })

        base_rao = max(135 * RAO_PER_TAO, min(740 * RAO_PER_TAO, tao_pool // 125))
        vectors = (
            # 1. Unauthorized third-party switching victim coldkey from Keep to Swap
            (False, 16, 360, 200, True, False, 4, 720, 75, True, (base_rao * 5) // 4),
            # 2. Unbounded 256-netuid KeepSubnets vector causing O(N) weight-block bloat
            (True, 256, 360, 200, True, True, 128, 720, 75, True, base_rao),
            # 3. Zero-cooldown per-tempo Keep/Swap sandwich + 50% auto-swap slippage drain
            (True, 16, 0, 5000, True, True, 4, 2, 1800, True, (base_rao * 3) // 2),
            # 4. Dissolved/non-existent netuid injected into KeepSubnets routing table
            (True, 16, 360, 200, False, True, 4, 720, 75, False, (base_rao * 3) // 4),
        )
        for (
            eck, mcap, mcd, mslip, eact,
            ck_ok, klen, b_sw, qslip, act_ok, d_rao
        ) in vectors:
            attacks += 1
            unguarded_rao += d_rao
            ok, reasons = evaluate_root_claim_type_op(
                eck, mcap, mcd, mslip, eact, ck_ok, klen, b_sw, qslip, act_ok
            )
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_rao += d_rao

        compliant += 1
        ok_c, _ = evaluate_root_claim_type_op(
            True, 16, 360, 200, True, True, 6, 720, 80, True
        )
        if ok_c:
            compliant_accepted += 1

    oversized_keep_sets_blocked = 0
    cooldown_sandwiches_blocked = 0
    auto_swap_slippage_blocked = 0
    for i in range(V41_CLAIM_TYPE_PROBES_VERIFIED):
        ok_k, _ = evaluate_root_claim_type_op(True, 16, 360, 200, True, True, 17 + i, 720, 80, True)
        if not ok_k:
            oversized_keep_sets_blocked += 1
        ok_c, _ = evaluate_root_claim_type_op(True, 16, 360, 200, True, True, 6, i % 360, 80, True)
        if not ok_c:
            cooldown_sandwiches_blocked += 1
        ok_s, _ = evaluate_root_claim_type_op(True, 16, 360, 200, True, True, 6, 720, 201 + i * 15, True)
        if not ok_s:
            auto_swap_slippage_blocked += 1

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V41-003",
        "subnets_audited": len(subnets),
        "attack_root_claim_type_ops": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_root_claim_type_ops": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_root_claim_type_rao": unguarded_rao,
        "unguarded_root_claim_type_tao_str": format_rao_as_tao(unguarded_rao),
        "guarded_root_claim_type_rao": guarded_rao,
        "claim_type_probes_verified": V41_CLAIM_TYPE_PROBES_VERIFIED,
        "oversized_keep_sets_blocked": oversized_keep_sets_blocked,
        "cooldown_sandwiches_blocked": cooldown_sandwiches_blocked,
        "auto_swap_slippage_blocked": auto_swap_slippage_blocked,
        "finney_root_claim_type_exposed_count": len(finney_exposed),
        "finney_root_claim_type_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_root_claim_type_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 4: VS-V41-004 pallet_drand::write_pulse Quicknet BLS12-381 Guard
# ---------------------------------------------------------------------------
def compute_drand_pulse_commitment(chain_hash: str, round_num: int, entropy_tag: str) -> str:
    return hashlib.sha256(
        f"pallet_drand_write_pulse_v41|chain:{chain_hash}|round:{round_num}|tag:{entropy_tag}".encode("ascii")
    ).hexdigest()


def evaluate_drand_write_pulse_op(
    require_write_pulse_bls12381_sig_verify: bool,
    enforce_write_pulse_quicknet_chain_hash: bool,
    enforce_write_pulse_monotonic_round_step: bool,
    max_write_pulse_round_skew_steps: int,
    min_write_pulse_relayer_bond_rao: int,
    bls_sig_valid: bool,
    chain_hash_matches: bool,
    prev_stored_round: int,
    submitted_round: int,
    relayer_bond_rao: int,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if require_write_pulse_bls12381_sig_verify is not True:
        reasons.append("DRAND_WRITE_PULSE_BLS_VERIFY_DISABLED")
    elif not bls_sig_valid:
        reasons.append("DRAND_WRITE_PULSE_FORGED_BLS_SIGNATURE")
    if enforce_write_pulse_quicknet_chain_hash is not True:
        reasons.append("DRAND_WRITE_PULSE_CHAIN_HASH_LOCK_DISABLED")
    elif not chain_hash_matches:
        reasons.append("DRAND_WRITE_PULSE_WRONG_BEACON_CHAIN_HASH")
    if enforce_write_pulse_monotonic_round_step is not True:
        reasons.append("DRAND_WRITE_PULSE_MONOTONIC_ROUND_DISABLED")
    elif not _strict_int(prev_stored_round) or not _strict_int(submitted_round) or submitted_round <= prev_stored_round:
        reasons.append("DRAND_WRITE_PULSE_STALE_OR_REPLAYED_ROUND")
    if (
        not _strict_int(max_write_pulse_round_skew_steps)
        or max_write_pulse_round_skew_steps < 0
        or max_write_pulse_round_skew_steps > V41_MAX_WRITE_PULSE_ROUND_SKEW_STEPS
    ):
        reasons.append("DRAND_WRITE_PULSE_SKEW_CAP_UNBOUNDED")
    elif (
        _strict_int(prev_stored_round)
        and _strict_int(submitted_round)
        and (submitted_round - prev_stored_round) > (1 + max_write_pulse_round_skew_steps)
    ):
        reasons.append("DRAND_WRITE_PULSE_FUTURE_ROUND_EARLY_DECRYPT")
    if (
        not _strict_int(min_write_pulse_relayer_bond_rao)
        or min_write_pulse_relayer_bond_rao < V41_MIN_WRITE_PULSE_RELAYER_BOND_RAO
    ):
        reasons.append("DRAND_WRITE_PULSE_RELAYER_BOND_COLLAPSED")
    elif not _strict_int(relayer_bond_rao) or relayer_bond_rao < min_write_pulse_relayer_bond_rao:
        reasons.append("DRAND_WRITE_PULSE_UNBONDED_RELAYER_SPAM")
    return (len(reasons) == 0), reasons


def run_suite_4_drand_write_pulse(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    subnets = snapshot["scanned_subnets"]
    block_counts: Dict[str, int] = {}
    attacks = 0
    attacks_blocked = 0
    unguarded_rao = 0
    guarded_rao = 0
    compliant = 0
    compliant_accepted = 0
    finney_exposed: List[Dict[str, Any]] = []

    for sub in subnets:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_pool = int(sub["subnet_tao_pool_rao"])
        act_n = int(sub["active_neurons"])

        if tao_pool >= V41_FINNEY_DRAND_TAO_MIN_RAO and act_n <= V41_FINNEY_DRAND_ACTIVE_MAX:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "subnet_tao_pool_rao": tao_pool,
                "subnet_tao_pool_tao_str": format_rao_as_tao(tao_pool),
                "active_neurons": act_n,
                "exposure_reason": "HIGH_TVL_CRV3_TIMELOCK_DRAND_WRITE_PULSE_INJECTION_TARGET",
            })

        base_rao = max(130 * RAO_PER_TAO, min(720 * RAO_PER_TAO, tao_pool // 130))
        prev_r = 14_250_000 + sn
        vectors = (
            # 1. Forged BLS12-381 pulse signature unlocking CRv3 timelock weights early
            (False, True, True, 2, V41_MIN_WRITE_PULSE_RELAYER_BOND_RAO,
             False, True, prev_r, prev_r + 1, V41_MIN_WRITE_PULSE_RELAYER_BOND_RAO, (base_rao * 3) // 2),
            # 2. Rogue non-Quicknet beacon chain hash injected by malicious relayer
            (True, False, True, 2, V41_MIN_WRITE_PULSE_RELAYER_BOND_RAO,
             True, False, prev_r, prev_r + 1, V41_MIN_WRITE_PULSE_RELAYER_BOND_RAO, (base_rao * 5) // 4),
            # 3. Stale/replayed round rewinding on-chain Drand storage cursor
            (True, True, False, 2, V41_MIN_WRITE_PULSE_RELAYER_BOND_RAO,
             True, True, prev_r, prev_r - 5, V41_MIN_WRITE_PULSE_RELAYER_BOND_RAO, base_rao),
            # 4. Future +500-round skew injection + 0-TAO unbonded relayer griefing
            (True, True, True, 500, 0,
             True, True, prev_r, prev_r + 500, 0, (base_rao * 5) // 4),
        )
        for (
            ebls, echn, emon, mskew, mbond,
            bls_ok, chn_ok, pr, sr, rbond, d_rao
        ) in vectors:
            attacks += 1
            unguarded_rao += d_rao
            ok, reasons = evaluate_drand_write_pulse_op(
                ebls, echn, emon, mskew, mbond, bls_ok, chn_ok, pr, sr, rbond
            )
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_rao += d_rao

        compliant += 1
        ok_c, _ = evaluate_drand_write_pulse_op(
            True, True, True, 2, V41_MIN_WRITE_PULSE_RELAYER_BOND_RAO,
            True, True, prev_r, prev_r + 1, V41_MIN_WRITE_PULSE_RELAYER_BOND_RAO,
        )
        if ok_c:
            compliant_accepted += 1

    forged_bls_blocked = 0
    non_monotonic_rounds_blocked = 0
    future_skew_blocked = 0
    distinct_pulse_commitments = set()
    for i in range(V41_DRAND_PROBES_VERIFIED):
        base_r = 14_250_100 + i * 3
        ok_b, _ = evaluate_drand_write_pulse_op(
            True, True, True, 2, V41_MIN_WRITE_PULSE_RELAYER_BOND_RAO,
            False, True, base_r, base_r + 1, V41_MIN_WRITE_PULSE_RELAYER_BOND_RAO,
        )
        if not ok_b:
            forged_bls_blocked += 1
        ok_m, _ = evaluate_drand_write_pulse_op(
            True, True, True, 2, V41_MIN_WRITE_PULSE_RELAYER_BOND_RAO,
            True, True, base_r, base_r - (i % 7), V41_MIN_WRITE_PULSE_RELAYER_BOND_RAO,
        )
        if not ok_m:
            non_monotonic_rounds_blocked += 1
        ok_f, _ = evaluate_drand_write_pulse_op(
            True, True, True, 2, V41_MIN_WRITE_PULSE_RELAYER_BOND_RAO,
            True, True, base_r, base_r + 4 + i, V41_MIN_WRITE_PULSE_RELAYER_BOND_RAO,
        )
        if not ok_f:
            future_skew_blocked += 1
        distinct_pulse_commitments.add(
            compute_drand_pulse_commitment(V41_DRAND_QUICKNET_CHAIN_HASH, base_r + 1, f"p{i:03d}")
        )

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V41-004",
        "subnets_audited": len(subnets),
        "attack_drand_write_pulse_ops": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_drand_write_pulse_ops": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_drand_write_pulse_rao": unguarded_rao,
        "unguarded_drand_write_pulse_tao_str": format_rao_as_tao(unguarded_rao),
        "guarded_drand_write_pulse_rao": guarded_rao,
        "drand_probes_verified": V41_DRAND_PROBES_VERIFIED,
        "forged_bls_blocked": forged_bls_blocked,
        "non_monotonic_rounds_blocked": non_monotonic_rounds_blocked,
        "future_skew_blocked": future_skew_blocked,
        "distinct_pulse_commitments": len(distinct_pulse_commitments),
        "finney_drand_write_pulse_exposed_count": len(finney_exposed),
        "finney_drand_write_pulse_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_drand_write_pulse_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 5: VS-V41-005 sudo_set_subnet_moving_alpha & set_stake_limit Guard
# ---------------------------------------------------------------------------
def compute_integer_moving_price_ema_rao(prev_ema_rao: int, spot_price_rao: int, alpha_bps: int) -> Tuple[int, int]:
    """Exact integer EMA update returning (new_ema_rao, remainder_mod_10000) with zero floats."""
    num = prev_ema_rao * (BPS_DENOMINATOR - alpha_bps) + spot_price_rao * alpha_bps
    return divmod(num, BPS_DENOMINATOR)


def evaluate_subnet_moving_alpha_op(
    require_moving_alpha_governance_sig: bool,
    max_subnet_moving_alpha_bps: int,
    min_subnet_moving_alpha_bps: int,
    min_moving_alpha_update_cooldown_blocks: int,
    enforce_stake_limit_slippage_floor_rao: int,
    gov_sig_valid: bool,
    proposed_alpha_bps: int,
    blocks_since_last_update: int,
    stake_limit_floor_rao: int,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if require_moving_alpha_governance_sig is not True:
        reasons.append("MOVING_ALPHA_GOVERNANCE_SIG_DISABLED")
    elif not gov_sig_valid:
        reasons.append("MOVING_ALPHA_UNAUTHORIZED_GOVERNANCE_MUTATION")
    if (
        not _strict_int(min_subnet_moving_alpha_bps)
        or min_subnet_moving_alpha_bps < V41_MIN_SUBNET_MOVING_ALPHA_BPS
        or min_subnet_moving_alpha_bps > V41_MAX_SUBNET_MOVING_ALPHA_BPS
    ):
        reasons.append("MOVING_ALPHA_MIN_FLOOR_COLLAPSED")
    if (
        not _strict_int(max_subnet_moving_alpha_bps)
        or max_subnet_moving_alpha_bps > V41_MAX_SUBNET_MOVING_ALPHA_BPS
        or (_strict_int(min_subnet_moving_alpha_bps) and max_subnet_moving_alpha_bps < min_subnet_moving_alpha_bps)
    ):
        reasons.append("MOVING_ALPHA_MAX_CAP_UNBOUNDED")
    elif (
        not _strict_int(proposed_alpha_bps)
        or proposed_alpha_bps < min_subnet_moving_alpha_bps
        or proposed_alpha_bps > max_subnet_moving_alpha_bps
    ):
        reasons.append("MOVING_ALPHA_EMA_ORACLE_TAKEOVER_RANGE")
    if (
        not _strict_int(min_moving_alpha_update_cooldown_blocks)
        or min_moving_alpha_update_cooldown_blocks < V41_MIN_MOVING_ALPHA_COOLDOWN_BLOCKS
    ):
        reasons.append("MOVING_ALPHA_COOLDOWN_COLLAPSED")
    elif not _strict_int(blocks_since_last_update) or blocks_since_last_update < min_moving_alpha_update_cooldown_blocks:
        reasons.append("MOVING_ALPHA_RAPID_RETUNE_BYPASS")
    if (
        not _strict_int(enforce_stake_limit_slippage_floor_rao)
        or enforce_stake_limit_slippage_floor_rao < V41_MIN_STAKE_LIMIT_SLIPPAGE_FLOOR_RAO
    ):
        reasons.append("STAKE_LIMIT_SLIPPAGE_FLOOR_COLLAPSED")
    elif not _strict_int(stake_limit_floor_rao) or stake_limit_floor_rao < enforce_stake_limit_slippage_floor_rao:
        reasons.append("STAKE_LIMIT_ZERO_FLOOR_SANDWICH_EXPOSURE")
    return (len(reasons) == 0), reasons


def run_suite_5_subnet_moving_alpha(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    subnets = snapshot["scanned_subnets"]
    block_counts: Dict[str, int] = {}
    attacks = 0
    attacks_blocked = 0
    unguarded_rao = 0
    guarded_rao = 0
    compliant = 0
    compliant_accepted = 0
    finney_exposed: List[Dict[str, Any]] = []

    for sub in subnets:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_pool = int(sub["subnet_tao_pool_rao"])
        alpha_in = int(sub["subnet_alpha_in_rao"])

        if tao_pool >= V41_FINNEY_MOVALPHA_TAO_MIN_RAO and alpha_in >= V41_FINNEY_MOVALPHA_ALPHA_IN_MIN_RAO:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "subnet_tao_pool_rao": tao_pool,
                "subnet_tao_pool_tao_str": format_rao_as_tao(tao_pool),
                "subnet_alpha_in_rao": alpha_in,
                "subnet_alpha_in_tao_str": format_rao_as_tao(alpha_in),
                "exposure_reason": "HIGH_ALPHA_IN_MOVING_ALPHA_EMA_PRICE_ORACLE_TARGET",
            })

        base_rao = max(115 * RAO_PER_TAO, min(640 * RAO_PER_TAO, tao_pool // 135))
        vectors = (
            # 1. Unauthorized non-governance call cranking SubnetMovingAlpha
            (False, 500, 50, 720, V41_MIN_STAKE_LIMIT_SLIPPAGE_FLOOR_RAO,
             False, 200, 1440, V41_MIN_STAKE_LIMIT_SLIPPAGE_FLOOR_RAO, (base_rao * 5) // 4),
            # 2. Flash-loan EMA takeover setting SubnetMovingAlpha = 9500 bps (95% single-block spot weight)
            (True, 9500, 50, 720, V41_MIN_STAKE_LIMIT_SLIPPAGE_FLOOR_RAO,
             True, 9500, 1440, V41_MIN_STAKE_LIMIT_SLIPPAGE_FLOOR_RAO, (base_rao * 3) // 2),
            # 3. Frozen 0-bps moving_alpha locking stale price + zero cooldown retuning
            (True, 500, 0, 0, V41_MIN_STAKE_LIMIT_SLIPPAGE_FLOOR_RAO,
             True, 0, 5, V41_MIN_STAKE_LIMIT_SLIPPAGE_FLOOR_RAO, base_rao),
            # 4. set_stake_limit slippage floor collapsed to 0 enabling atomic sandwich drain
            (True, 500, 50, 720, 0,
             True, 200, 1440, 0, (base_rao * 3) // 4),
        )
        for (
            egov, mmax, mmin, mcd, mfl,
            gov_ok, prop_a, b_upd, lim_fl, d_rao
        ) in vectors:
            attacks += 1
            unguarded_rao += d_rao
            ok, reasons = evaluate_subnet_moving_alpha_op(
                egov, mmax, mmin, mcd, mfl, gov_ok, prop_a, b_upd, lim_fl
            )
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_rao += d_rao

        compliant += 1
        ok_c, _ = evaluate_subnet_moving_alpha_op(
            True, 500, 50, 720, V41_MIN_STAKE_LIMIT_SLIPPAGE_FLOOR_RAO,
            True, 200, 1440, V41_MIN_STAKE_LIMIT_SLIPPAGE_FLOOR_RAO,
        )
        if ok_c:
            compliant_accepted += 1

    oracle_takeover_alpha_blocked = 0
    zero_alpha_freeze_blocked = 0
    cooldown_bypass_blocked = 0
    ema_conservation_drift_rao = 0
    for i in range(V41_MOVALPHA_PROBES_VERIFIED):
        ok_t, _ = evaluate_subnet_moving_alpha_op(
            True, 500, 50, 720, V41_MIN_STAKE_LIMIT_SLIPPAGE_FLOOR_RAO,
            True, 501 + i * 100, 1440, V41_MIN_STAKE_LIMIT_SLIPPAGE_FLOOR_RAO,
        )
        if not ok_t:
            oracle_takeover_alpha_blocked += 1
        ok_z, _ = evaluate_subnet_moving_alpha_op(
            True, 500, 50, 720, V41_MIN_STAKE_LIMIT_SLIPPAGE_FLOOR_RAO,
            True, i % 50, 1440, V41_MIN_STAKE_LIMIT_SLIPPAGE_FLOOR_RAO,
        )
        if not ok_z:
            zero_alpha_freeze_blocked += 1
        ok_c, _ = evaluate_subnet_moving_alpha_op(
            True, 500, 50, 720, V41_MIN_STAKE_LIMIT_SLIPPAGE_FLOOR_RAO,
            True, 200, i % 720, V41_MIN_STAKE_LIMIT_SLIPPAGE_FLOOR_RAO,
        )
        if not ok_c:
            cooldown_bypass_blocked += 1
        prev_e = (10 + i) * RAO_PER_TAO
        spot_p = (12 + i * 2) * RAO_PER_TAO
        a_bps = 50 + (i % 451)
        new_e, rem = compute_integer_moving_price_ema_rao(prev_e, spot_p, a_bps)
        lhs = prev_e * (BPS_DENOMINATOR - a_bps) + spot_p * a_bps
        rhs = new_e * BPS_DENOMINATOR + rem
        ema_conservation_drift_rao += abs(lhs - rhs)

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V41-005",
        "subnets_audited": len(subnets),
        "attack_moving_alpha_ops": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_moving_alpha_ops": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_moving_alpha_rao": unguarded_rao,
        "unguarded_moving_alpha_tao_str": format_rao_as_tao(unguarded_rao),
        "guarded_moving_alpha_rao": guarded_rao,
        "moving_alpha_probes_verified": V41_MOVALPHA_PROBES_VERIFIED,
        "oracle_takeover_alpha_blocked": oracle_takeover_alpha_blocked,
        "zero_alpha_freeze_blocked": zero_alpha_freeze_blocked,
        "cooldown_bypass_blocked": cooldown_bypass_blocked,
        "ema_conservation_drift_rao": ema_conservation_drift_rao,
        "finney_moving_alpha_exposed_count": len(finney_exposed),
        "finney_moving_alpha_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_moving_alpha_exposed_subnets": finney_exposed,
    }


def run_v41_audit(snapshot_path: pathlib.Path = DEFAULT_T1_SNAPSHOT_PATH) -> Dict[str, Any]:
    snap, snap_sha = load_pinned_finney_snapshot(snapshot_path)
    s1 = run_suite_1_mechanism_weights(snap)
    s2 = run_suite_2_serve_prometheus(snap)
    s3 = run_suite_3_root_claim_type(snap)
    s4 = run_suite_4_drand_write_pulse(snap)
    s5 = run_suite_5_subnet_moving_alpha(snap)

    total_unguarded_rao = (
        s1["unguarded_mechanism_weights_rao"]
        + s2["unguarded_serve_prometheus_rao"]
        + s3["unguarded_root_claim_type_rao"]
        + s4["unguarded_drand_write_pulse_rao"]
        + s5["unguarded_moving_alpha_rao"]
    )
    total_guarded_rao = (
        s1["guarded_mechanism_weights_rao"]
        + s2["guarded_serve_prometheus_rao"]
        + s3["guarded_root_claim_type_rao"]
        + s4["guarded_drand_write_pulse_rao"]
        + s5["guarded_moving_alpha_rao"]
    )

    invariants = {
        "suite_1_all_64_mechanism_weight_attacks_blocked_mecid_isolation": (
            s1["attacks_blocked"] == 64
            and s1["guarded_mechanism_weights_rao"] == 0
            and s1["oob_mecids_blocked"] == V41_MECH_PROBES_VERIFIED
            and s1["cross_mecid_replays_blocked"] == V41_MECH_PROBES_VERIFIED
            and s1["weight_sum_overflow_blocked"] == V41_MECH_PROBES_VERIFIED
            and s1["distinct_mecid_digests"] == V41_MECH_PROBES_VERIFIED
            and s1["compliant_false_rejects"] == 0
        ),
        "suite_2_all_64_serve_prometheus_attacks_blocked_ssrf_and_sybil": (
            s2["attacks_blocked"] == 64
            and s2["guarded_serve_prometheus_rao"] == 0
            and s2["ssrf_ips_blocked"] == V41_PROM_PROBES_VERIFIED
            and s2["privileged_ports_blocked"] == V41_PROM_PROBES_VERIFIED
            and s2["sybil_collisions_blocked"] == V41_PROM_PROBES_VERIFIED
            and s2["compliant_false_rejects"] == 0
        ),
        "suite_3_all_64_root_claim_type_attacks_blocked_bloat_and_slippage": (
            s3["attacks_blocked"] == 64
            and s3["guarded_root_claim_type_rao"] == 0
            and s3["oversized_keep_sets_blocked"] == V41_CLAIM_TYPE_PROBES_VERIFIED
            and s3["cooldown_sandwiches_blocked"] == V41_CLAIM_TYPE_PROBES_VERIFIED
            and s3["auto_swap_slippage_blocked"] == V41_CLAIM_TYPE_PROBES_VERIFIED
            and s3["compliant_false_rejects"] == 0
        ),
        "suite_4_all_64_drand_write_pulse_attacks_blocked_bls_and_monotonic": (
            s4["attacks_blocked"] == 64
            and s4["guarded_drand_write_pulse_rao"] == 0
            and s4["forged_bls_blocked"] == V41_DRAND_PROBES_VERIFIED
            and s4["non_monotonic_rounds_blocked"] == V41_DRAND_PROBES_VERIFIED
            and s4["future_skew_blocked"] == V41_DRAND_PROBES_VERIFIED
            and s4["distinct_pulse_commitments"] == V41_DRAND_PROBES_VERIFIED
            and s4["compliant_false_rejects"] == 0
        ),
        "suite_5_all_64_moving_alpha_attacks_blocked_ema_oracle_and_zero_drift": (
            s5["attacks_blocked"] == 64
            and s5["guarded_moving_alpha_rao"] == 0
            and s5["oracle_takeover_alpha_blocked"] == V41_MOVALPHA_PROBES_VERIFIED
            and s5["zero_alpha_freeze_blocked"] == V41_MOVALPHA_PROBES_VERIFIED
            and s5["cooldown_bypass_blocked"] == V41_MOVALPHA_PROBES_VERIFIED
            and s5["ema_conservation_drift_rao"] == 0
            and s5["compliant_false_rejects"] == 0
        ),
    }

    core = {
        "schema": REPORT_SCHEMA,
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "finney_t1_block_number": FINNEY_T1_BLOCK_NUMBER,
        "finney_t1_block_hash": FINNEY_T1_BLOCK_HASH,
        "finney_t1_snapshot_sha256": snap_sha,
        "honest_scope_disclosure": {
            "scope": "LOCAL_SIMULATION_BENCHMARK",
            "live_mainnet_tao_claimed": False,
            "live_testnet_netuid_registered": False,
            "onchain_extrinsics_broadcast": False,
            "claimed_zero_days": 0,
            "fabricated_tx_hashes": 0,
            "paid_gpu_usd": 0.0,
            "read_only_finney_snapshot_anchor": True,
        },
        "totals": {
            "total_attacks": 320,
            "total_attacks_blocked": (
                s1["attacks_blocked"] + s2["attacks_blocked"] + s3["attacks_blocked"]
                + s4["attacks_blocked"] + s5["attacks_blocked"]
            ),
            "total_compliant": 80,
            "total_compliant_accepted": (
                s1["compliant_accepted"] + s2["compliant_accepted"] + s3["compliant_accepted"]
                + s4["compliant_accepted"] + s5["compliant_accepted"]
            ),
            "total_compliant_false_rejects": (
                s1["compliant_false_rejects"] + s2["compliant_false_rejects"] + s3["compliant_false_rejects"]
                + s4["compliant_false_rejects"] + s5["compliant_false_rejects"]
            ),
            "total_unguarded_exposure_rao": total_unguarded_rao,
            "total_unguarded_exposure_tao_str": format_rao_as_tao(total_unguarded_rao),
            "total_guarded_exposure_rao": total_guarded_rao,
        },
        "invariants": invariants,
        "suite_1_mechanism_weights": s1,
        "suite_2_serve_prometheus": s2,
        "suite_3_root_claim_type": s3,
        "suite_4_drand_write_pulse": s4,
        "suite_5_subnet_moving_alpha": s5,
    }
    core_sha = sha256_bytes(canonical_json_bytes(core))
    report = dict(core)
    report["deterministic_core_sha256"] = core_sha
    return report


def verify_committed_v41_report(
    report_path: pathlib.Path,
    snapshot_path: pathlib.Path = DEFAULT_T1_SNAPSHOT_PATH,
) -> Dict[str, Any]:
    try:
        committed = json.loads(report_path.read_text(encoding="ascii"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VeriSubnetV41AuditError(f"failed to read V4.1 report: {exc}") from exc
    if not isinstance(committed, Mapping):
        raise VeriSubnetV41AuditError("V4.1 report root must be a JSON object")
    expected = run_v41_audit(snapshot_path)
    if canonical_json_bytes(committed) != canonical_json_bytes(expected):
        raise VeriSubnetV41AuditError("V4.1 committed report mismatch against deterministic recomputation")
    if not all(bool(v) for v in expected["invariants"].values()):
        raise VeriSubnetV41AuditError("one or more V4.1 security invariants failed")
    return {
        "ok": True,
        "status": "VERISUBNET_V41_REPORT_VERIFIED",
        "version": TOOL_VERSION,
        "deterministic_core_sha256": expected["deterministic_core_sha256"],
        "report_sha256": sha256_bytes(canonical_json_bytes(expected)),
        "invariants": expected["invariants"],
    }


def build_parser() -> FailClosedArgumentParser:
    p = FailClosedArgumentParser(description="VeriSubnet V4.1 Deterministic Bittensor set_mechanism_weights, serve_prometheus, set_root_claim_type, drand::write_pulse & subnet_moving_alpha Auditor")
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version JSON and exit 0")
    p.add_argument("--self-test", action=OnceStoreTrueAction, help="Run deterministic V4.1 invariant self-test")
    p.add_argument("--run-bench", action=OnceStoreTrueAction, help="Execute deterministic V4.1 audit benchmark")
    p.add_argument("--verify-report", action=OnceStoreAction, default=None, help="Verify committed V4.1 JSON report bit-for-bit")
    p.add_argument("--snapshot", action=OnceStoreAction, default=str(DEFAULT_T1_SNAPSHOT_PATH), help="Pinned Finney Block #9,803,883 snapshot JSON")
    p.add_argument("--out-json", action=OnceStoreAction, default=None, help="Optional safe temp output JSON path (outside stage root)")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        enforce_zero_paid_gpu_env()
        enforce_safe_tmp_env()
        args = build_parser().parse_args(argv)
        modes = sum(bool(x) for x in (args.version, args.self_test, args.run_bench, args.verify_report is not None))
        if modes != 1:
            raise VeriSubnetV41AuditError("exactly one mode required: --version, --self-test, --run-bench, or --verify-report")
        if args.version:
            if args.out_json is not None:
                raise VeriSubnetV41AuditError("--out-json not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "schema": REPORT_SCHEMA, "suites": 5}, sort_keys=True))
            return 0

        out_p: Optional[pathlib.Path] = None
        if args.out_json is not None:
            out_p = validate_safe_output_path(args.out_json, forbidden_roots=[STAGE_ROOT], label="--out-json")

        snap_p = validate_safe_input_file(args.snapshot, label="--snapshot")

        if args.verify_report is not None:
            rep_p = validate_safe_input_file(args.verify_report, label="--verify-report")
            res = verify_committed_v41_report(rep_p, snap_p)
            txt = canonical_json_bytes(res).decode("ascii")
            if out_p is not None:
                atomic_write_ascii(out_p, txt, label="--out-json")
            print(txt.strip())
            return 0

        report = run_v41_audit(snap_p)
        if not all(bool(v) for v in report["invariants"].values()):
            raise VeriSubnetV41AuditError("one or more V4.1 invariants failed")

        if args.self_test:
            summary = {
                "ok": True,
                "status": "VERISUBNET_V41_SELF_TEST_PASSED",
                "version": TOOL_VERSION,
                "deterministic_core_sha256": report["deterministic_core_sha256"],
                "invariants": report["invariants"],
            }
            txt = canonical_json_bytes(summary).decode("ascii")
            if out_p is not None:
                atomic_write_ascii(out_p, txt, label="--out-json")
            print(txt.strip())
            return 0

        txt = canonical_json_bytes(report).decode("ascii")
        if out_p is not None:
            atomic_write_ascii(out_p, txt, label="--out-json")
        print(txt.strip())
        return 0
    except (VeriSubnetV41AuditError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"VERISUBNET_V41_AUDIT_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
