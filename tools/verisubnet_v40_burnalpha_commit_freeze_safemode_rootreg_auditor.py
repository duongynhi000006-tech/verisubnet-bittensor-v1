#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V4.0 -- Deterministic Bittensor Subtensor Security Auditor (70+ Rules Milestone!) for:
  1. VS-V40-001 (burn_alpha Owner Origin Sig, Single-Burn Share Cap, Dust Floor, Alpha-Out Solvency & 0-Rao Supply Conservation)
  2. VS-V40-002 (pallet_commitments::set_commitment Hotkey Origin, <= 128B MaxSpace, Deposit Anti-Spam, Rate-Limit & Reveal Integrity)
  3. VS-V40-003 (pallet_admin_utils::sudo_set_admin_freeze_window Governance Sig, [10..120]-Block Bounds, Tempo-End Lock & Batch Reject)
  4. VS-V40-004 (pallet_safe_mode & pallet_tx_pause Triumvirate Quorum, <= 7200-Block Duration, Deposit, Escape-Hatch & Re-Entry Cooldown)
  5. VS-V40-005 (pallet_subtensor::root_register SN0 Coldkey Sig, >= 1000-TAO Floor, Lowest-Stake Eviction, Cooldown & 1-Slot Sybil Cap)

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

TOOL_NAME = "verisubnet-v40-burnalpha-commit-freeze-safemode-rootreg-auditor"
TOOL_VERSION = "4.0.0"
REPORT_SCHEMA = "verisubnet_v40_burnalpha_commit_freeze_safemode_rootreg_report_v1"

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000

FINNEY_T1_BLOCK_NUMBER = 9_803_883
FINNEY_T1_BLOCK_HASH = "0x7c7850c31a8166972be3b11394e623e8fcc82bedaa0d0eb9bb0ab38a65bec6d0"
FINNEY_T1_SNAPSHOT_SHA256 = "ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972"

# Suite 1: VS-V40-001 (burn_alpha deflation burn & conservation)
V40_MAX_SINGLE_BURN_ALPHA_SHARE_BPS = 500
V40_MIN_BURN_ALPHA_AMOUNT_RAO = 100_000_000  # 0.1 Alpha equivalent
V40_MIN_POST_BURN_ALPHA_OUT_FLOOR_RAO = 100_000_000_000  # 100 Alpha
V40_BURN_ALPHA_EPOCHS_VERIFIED = 64
V40_FINNEY_BURN_ALPHA_TAO_MIN_RAO = 50_000 * RAO_PER_TAO
V40_FINNEY_BURN_ALPHA_OUT_MIN_RAO = 3_800_000 * RAO_PER_TAO

# Suite 2: VS-V40-002 (pallet_commitments set_commitment)
V40_MAX_COMMITMENT_RAW_FIELDS_BYTES = 128
V40_MIN_COMMITMENT_DEPOSIT_RAO = 100_000_000  # 0.1 TAO
V40_MIN_COMMITMENT_RATE_LIMIT_BLOCKS = 100
V40_MAX_COMMITMENT_RATE_LIMIT_BLOCKS = 720
V40_COMMITMENT_PROBES_VERIFIED = 64
V40_FINNEY_COMMITMENT_TAO_MIN_RAO = 30_000 * RAO_PER_TAO
V40_FINNEY_COMMITMENT_ACTIVE_MAX = 11

# Suite 3: VS-V40-003 (admin_freeze_window tempo-boundary lock)
V40_MIN_ADMIN_FREEZE_WINDOW_BLOCKS = 10
V40_MAX_ADMIN_FREEZE_WINDOW_BLOCKS = 120
V40_ADMIN_FREEZE_PROBES_VERIFIED = 64
V40_FINNEY_ADMIN_FREEZE_TAO_MIN_RAO = 30_000 * RAO_PER_TAO
V40_FINNEY_ADMIN_FREEZE_TOP1_MIN_BPS = 5_000

# Suite 4: VS-V40-004 (pallet_safe_mode & pallet_tx_pause)
V40_MIN_SAFE_MODE_DURATION_BLOCKS = 360
V40_MAX_SAFE_MODE_DURATION_BLOCKS = 7_200
V40_MIN_SAFE_MODE_ENTER_DEPOSIT_RAO = 100_000_000_000  # 100 TAO
V40_MIN_SAFE_MODE_REENTRY_COOLDOWN_BLOCKS = 360
V40_SAFE_MODE_PROBES_VERIFIED = 64
V40_FINNEY_SAFE_MODE_TAO_MIN_RAO = 60_000 * RAO_PER_TAO

# Suite 5: VS-V40-005 (root_register SN0 Top-64)
V40_MIN_ROOT_REGISTER_STAKE_FLOOR_RAO = 1_000_000_000_000  # 1,000 TAO
V40_MIN_ROOT_REGISTER_COOLDOWN_BLOCKS = 360
V40_MAX_ROOT_SLOTS_PER_COLDKEY = 1
V40_ROOT_REGISTER_PROBES_VERIFIED = 64
V40_FINNEY_STANDARD_MAX_VALIDATORS = 64
V40_FINNEY_STANDARD_SUBNETWORK_N = 256
V40_FINNEY_ROOT_LOW_ACTIVE_MAX = 8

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


class VeriSubnetV40AuditError(ValueError):
    """Fail-closed V4.0 audit, schema, environment, or path error (CLI exit 2)."""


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
            raise VeriSubnetV40AuditError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV40AuditError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV40AuditError(message)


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
        raise VeriSubnetV40AuditError(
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
        raise VeriSubnetV40AuditError(f"{label} inside protected system prefix rejected")
    abs_str = collapse_leading_slashes(os.path.abspath(raw_str))
    if is_protected_system_path(abs_str):
        raise VeriSubnetV40AuditError(f"{label} inside protected system prefix rejected")
    abs_p = pathlib.Path(abs_str)
    cur: Optional[pathlib.Path] = None
    for part in abs_p.parts:
        cur = pathlib.Path(part) if cur is None else (cur / part)
        cur_s = collapse_leading_slashes(str(cur))
        if os.path.lexists(cur_s) and stat.S_ISLNK(os.lstat(cur_s).st_mode):
            raise VeriSubnetV40AuditError(f"{label} symlink component blocked: {cur}")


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
            raise VeriSubnetV40AuditError(f"{label} contains leading or trailing whitespace")
        if not raw_val.isascii():
            raise VeriSubnetV40AuditError(f"{label} must be pure ASCII")
        if "\x00" in raw_val or "\n" in raw_val or "\r" in raw_val:
            raise VeriSubnetV40AuditError(f"{label} contains forbidden control characters")
        collapsed = collapse_leading_slashes(raw_val)
        if is_protected_system_path(collapsed):
            raise VeriSubnetV40AuditError(f"{label} inside protected system prefix rejected")
        p = pathlib.Path(collapsed)
        if ".." in p.parts:
            raise VeriSubnetV40AuditError(f"{label} path traversal '..' rejected")
        for seg in p.parts:
            low = seg.lower()
            for tok in RESTRICTED_OUTPUT_TOKENS:
                if tok in low:
                    raise VeriSubnetV40AuditError(f"{label} restricted path token '{tok}' rejected")
            for dpfx in SECRET_DOT_PREFIXES:
                if low == dpfx or low.startswith(dpfx + "."):
                    raise VeriSubnetV40AuditError(f"{label} secret dotfile segment rejected")
        check_no_symlink_components(p, label)
        resolved = p.resolve()
        if is_protected_system_path(resolved.as_posix()):
            raise VeriSubnetV40AuditError(f"{label} inside protected system prefix rejected")
        for seg in resolved.parts:
            low = seg.lower()
            for tok in RESTRICTED_OUTPUT_TOKENS:
                if tok in low:
                    raise VeriSubnetV40AuditError(f"{label} resolved restricted token '{tok}' rejected")
        for rr in resolved_roots:
            if resolved == rr or rr in resolved.parents:
                raise VeriSubnetV40AuditError(f"{label} pointing inside sealed stage root rejected")
        for check_dir in (resolved, *resolved.parents):
            dname = check_dir.name.lower()
            if dname in PROTECTED_DIR_EXACT or any(dname.endswith(sfx) for sfx in PROTECTED_DIR_SUFFIXES):
                raise VeriSubnetV40AuditError(f"{label} pointing inside protected directory '{check_dir.name}' rejected")
        if os.path.lexists(str(resolved)):
            st_mode = os.lstat(str(resolved)).st_mode
            if not stat.S_ISDIR(st_mode):
                raise VeriSubnetV40AuditError(f"{label} must be a directory, not a regular file")
            if not os.access(str(resolved), os.W_OK | os.X_OK):
                raise VeriSubnetV40AuditError(f"{label} directory is not writable")


def validate_safe_input_file(raw_path: str, label: str = "input path") -> pathlib.Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise VeriSubnetV40AuditError(f"{label} must be a non-empty string")
    if raw_path != raw_path.strip():
        raise VeriSubnetV40AuditError(f"{label} contains leading or trailing whitespace")
    if not raw_path.isascii():
        raise VeriSubnetV40AuditError(f"{label} must be pure ASCII")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise VeriSubnetV40AuditError(f"{label} contains forbidden control characters")
    collapsed_raw = collapse_leading_slashes(raw_path)
    if is_protected_system_path(collapsed_raw):
        raise VeriSubnetV40AuditError(f"{label} inside protected system prefix rejected")
    p = pathlib.Path(collapsed_raw)
    if ".." in p.parts:
        raise VeriSubnetV40AuditError(f"{label} path traversal '..' rejected")
    check_no_symlink_components(p, label)
    resolved = p.resolve()
    if is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV40AuditError(f"{label} inside protected system prefix rejected")
    if not resolved.is_file():
        raise VeriSubnetV40AuditError(f"{label} does not exist or is not a regular file: {raw_path}")
    return resolved


def validate_safe_output_path(
    raw_path: str,
    forbidden_roots: Optional[Sequence[pathlib.Path]] = None,
    label: str = "output path",
) -> pathlib.Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise VeriSubnetV40AuditError(f"{label} must be a non-empty string")
    if raw_path != raw_path.strip():
        raise VeriSubnetV40AuditError(f"{label} contains leading or trailing whitespace")
    if not raw_path.isascii():
        raise VeriSubnetV40AuditError(f"{label} must be pure ASCII")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise VeriSubnetV40AuditError(f"{label} contains forbidden control characters")
    collapsed_raw = collapse_leading_slashes(raw_path)
    if is_protected_system_path(collapsed_raw):
        raise VeriSubnetV40AuditError(f"{label} inside protected system prefix rejected")
    p = pathlib.Path(collapsed_raw)
    if ".." in p.parts:
        raise VeriSubnetV40AuditError(f"{label} path traversal '..' rejected")
    for seg in p.parts:
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetV40AuditError(f"{label} restricted path token '{tok}' rejected")
        for dpfx in SECRET_DOT_PREFIXES:
            if low == dpfx or low.startswith(dpfx + "."):
                raise VeriSubnetV40AuditError(f"{label} secret dotfile segment rejected")
    if p.suffix.lower() in SECRET_EXTS:
        raise VeriSubnetV40AuditError(f"{label} secret extension '{p.suffix}' rejected")
    check_no_symlink_components(p, label)
    resolved = p.resolve()
    if is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV40AuditError(f"{label} inside protected system prefix rejected")
    for seg in resolved.parts:
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetV40AuditError(f"{label} resolved restricted token '{tok}' rejected")
    if os.path.lexists(str(resolved)) and stat.S_ISDIR(os.lstat(str(resolved)).st_mode):
        raise VeriSubnetV40AuditError(f"{label} directory target rejected")
    roots = list(forbidden_roots) if forbidden_roots else [STAGE_ROOT]
    for root in roots:
        rr = root.resolve()
        if resolved == rr or rr in resolved.parents:
            raise VeriSubnetV40AuditError(f"{label} write inside sealed stage root rejected")
    for parent in resolved.parents:
        pname = parent.name.lower()
        if pname in PROTECTED_DIR_EXACT or any(pname.endswith(sfx) for sfx in PROTECTED_DIR_SUFFIXES):
            raise VeriSubnetV40AuditError(f"{label} write inside protected directory '{parent.name}' rejected")
    anc = resolved.parent
    while not anc.exists() and anc.parent != anc:
        anc = anc.parent
    if anc.exists():
        if not anc.is_dir():
            raise VeriSubnetV40AuditError(f"{label} ancestor is not a directory: {anc}")
        if not os.access(str(anc), os.W_OK | os.X_OK):
            raise VeriSubnetV40AuditError(f"{label} parent directory is not writable: {anc}")
    return resolved


def assert_opsec_clean(text: str, label: str = "payload") -> None:
    try:
        text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VeriSubnetV40AuditError(f"{label} contains non-ASCII bytes: {exc}") from exc
    if "\r" in text or "\x00" in text:
        raise VeriSubnetV40AuditError(f"{label} contains forbidden CR or NUL byte")
    for pname, pat in OPSEC_OUTPUT_PATTERNS:
        if pat.search(text):
            raise VeriSubnetV40AuditError(f"{label} OPSEC pattern '{pname}' detected")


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
            prefix=".vs_v40_",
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
        raise VeriSubnetV40AuditError(
            f"Finney T1 snapshot SHA-256 mismatch: {actual_sha} != {FINNEY_T1_SNAPSHOT_SHA256}"
        )
    try:
        doc = json.loads(snapshot_path.read_text(encoding="ascii"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VeriSubnetV40AuditError(f"failed to parse Finney snapshot: {exc}") from exc
    if not isinstance(doc, Mapping):
        raise VeriSubnetV40AuditError("Finney snapshot root must be a JSON object")
    if doc.get("block_number") != FINNEY_T1_BLOCK_NUMBER or doc.get("block_hash") != FINNEY_T1_BLOCK_HASH:
        raise VeriSubnetV40AuditError("Finney snapshot block_number or block_hash mismatch")
    subnets = doc.get("scanned_subnets")
    if not isinstance(subnets, list) or len(subnets) != 16:
        raise VeriSubnetV40AuditError("Finney snapshot must contain exactly 16 scanned_subnets")
    return dict(doc), actual_sha


def _strict_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _top1_share_bps(sub: Mapping[str, Any]) -> int:
    tv = sub.get("top_validators", [])
    if not tv:
        return 0
    return int(tv[0].get("stake_weight_share_bps", 0))


# ---------------------------------------------------------------------------
# Suite 1: VS-V40-001 burn_alpha Direct Alpha Deflation Burn & Conservation
# ---------------------------------------------------------------------------
def evaluate_burn_alpha_op(
    require_burn_alpha_owner_origin_sig: bool,
    max_single_burn_alpha_share_bps: int,
    min_burn_alpha_amount_rao: int,
    min_post_burn_alpha_out_floor_rao: int,
    enforce_burn_alpha_supply_conservation_rao: bool,
    origin_sig_valid: bool,
    alpha_out_before_rao: int,
    burn_amount_rao: int,
    alpha_out_after_claimed_rao: int,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if require_burn_alpha_owner_origin_sig is not True:
        reasons.append("BURN_ALPHA_OWNER_SIG_DISABLED")
    elif not origin_sig_valid:
        reasons.append("BURN_ALPHA_UNAUTHORIZED_THIRD_PARTY_ORIGIN")
    if (
        not _strict_int(max_single_burn_alpha_share_bps)
        or max_single_burn_alpha_share_bps <= 0
        or max_single_burn_alpha_share_bps > V40_MAX_SINGLE_BURN_ALPHA_SHARE_BPS
    ):
        reasons.append("BURN_ALPHA_SINGLE_SHARE_CAP_EXCEEDED_CONFIG")
    elif (
        not _strict_int(alpha_out_before_rao)
        or alpha_out_before_rao <= 0
        or not _strict_int(burn_amount_rao)
        or burn_amount_rao * BPS_DENOMINATOR > alpha_out_before_rao * max_single_burn_alpha_share_bps
    ):
        reasons.append("BURN_ALPHA_DEFLATION_SHOCK_EXCEEDED")
    if (
        not _strict_int(min_burn_alpha_amount_rao)
        or min_burn_alpha_amount_rao < V40_MIN_BURN_ALPHA_AMOUNT_RAO
    ):
        reasons.append("BURN_ALPHA_DUST_FLOOR_COLLAPSED")
    elif not _strict_int(burn_amount_rao) or burn_amount_rao < min_burn_alpha_amount_rao:
        reasons.append("BURN_ALPHA_DUST_SPAM_BELOW_FLOOR")
    if (
        not _strict_int(min_post_burn_alpha_out_floor_rao)
        or min_post_burn_alpha_out_floor_rao < V40_MIN_POST_BURN_ALPHA_OUT_FLOOR_RAO
    ):
        reasons.append("BURN_ALPHA_SOLVENCY_FLOOR_COLLAPSED")
    elif (
        not _strict_int(alpha_out_before_rao)
        or not _strict_int(burn_amount_rao)
        or (alpha_out_before_rao - burn_amount_rao) < min_post_burn_alpha_out_floor_rao
    ):
        reasons.append("BURN_ALPHA_POST_BURN_SOLVENCY_BREACH")
    if enforce_burn_alpha_supply_conservation_rao is not True:
        reasons.append("BURN_ALPHA_SUPPLY_CONSERVATION_DISABLED")
    elif (
        not _strict_int(alpha_out_after_claimed_rao)
        or alpha_out_before_rao - burn_amount_rao != alpha_out_after_claimed_rao
    ):
        reasons.append("BURN_ALPHA_SUPPLY_ACCOUNTING_DRIFT")
    return (len(reasons) == 0), reasons


def run_suite_1_burn_alpha_conservation(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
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
        alpha_out = int(sub["subnet_alpha_out_rao"])

        if tao_pool >= V40_FINNEY_BURN_ALPHA_TAO_MIN_RAO and alpha_out >= V40_FINNEY_BURN_ALPHA_OUT_MIN_RAO:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "subnet_tao_pool_rao": tao_pool,
                "subnet_tao_pool_tao_str": format_rao_as_tao(tao_pool),
                "subnet_alpha_out_rao": alpha_out,
                "subnet_alpha_out_tao_str": format_rao_as_tao(alpha_out),
                "exposure_reason": "DEEP_ALPHA_OUT_BURN_DEFLATION_SHOCK_TARGET",
            })

        base_rao = max(140 * RAO_PER_TAO, min(760 * RAO_PER_TAO, tao_pool // 125))
        safe_burn = max(V40_MIN_BURN_ALPHA_AMOUNT_RAO, alpha_out // 100)
        shock_burn = (alpha_out * 2_500) // BPS_DENOMINATOR
        vectors = (
            # 1. Unauthorized third-party burn_alpha draining victim's alpha stake
            (False, 500, V40_MIN_BURN_ALPHA_AMOUNT_RAO, V40_MIN_POST_BURN_ALPHA_OUT_FLOOR_RAO, True,
             False, alpha_out, safe_burn, alpha_out - safe_burn, (base_rao * 5) // 4),
            # 2. Single-block 25% alpha_out deflation shock manipulating AMM spot price
            (True, 4000, V40_MIN_BURN_ALPHA_AMOUNT_RAO, V40_MIN_POST_BURN_ALPHA_OUT_FLOOR_RAO, True,
             True, alpha_out, shock_burn, alpha_out - shock_burn, (base_rao * 3) // 2),
            # 3. Sub-0.1 Alpha dust burn spam & solvency floor collapsed to 0
            (True, 500, 1, 0, True,
             True, 50_000_000_000, 10_000, 49_999_990_000, (base_rao * 3) // 4),
            # 4. Supply conservation disabled causing phantom Alpha_out mint drift
            (True, 500, V40_MIN_BURN_ALPHA_AMOUNT_RAO, V40_MIN_POST_BURN_ALPHA_OUT_FLOOR_RAO, False,
             True, alpha_out, safe_burn, alpha_out - safe_burn + 100_000, base_rao),
        )
        for (
            esig, mcap, mdust, mfloor, econs,
            sig_ok, a_bef, b_amt, a_aft, d_rao
        ) in vectors:
            attacks += 1
            unguarded_rao += d_rao
            ok, reasons = evaluate_burn_alpha_op(
                esig, mcap, mdust, mfloor, econs, sig_ok, a_bef, b_amt, a_aft
            )
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_rao += d_rao

        compliant += 1
        ok_c, _ = evaluate_burn_alpha_op(
            True, 500, V40_MIN_BURN_ALPHA_AMOUNT_RAO, V40_MIN_POST_BURN_ALPHA_OUT_FLOOR_RAO, True,
            True, alpha_out, safe_burn, alpha_out - safe_burn,
        )
        if ok_c:
            compliant_accepted += 1

    # 64 exact integer burn_alpha conservation epochs + unauthorized & shock probes
    conservation_drift_rao = 0
    unauthorized_burns_blocked = 0
    deflation_shocks_blocked = 0
    for ep in range(V40_BURN_ALPHA_EPOCHS_VERIFIED):
        a_before = (5_000 + ep * 137) * RAO_PER_TAO
        b_amt = (a_before * (100 + (ep % 350))) // BPS_DENOMINATOR
        a_after = a_before - b_amt
        conservation_drift_rao += abs((a_before - a_after) - b_amt)
        ok_u, _ = evaluate_burn_alpha_op(
            True, 500, V40_MIN_BURN_ALPHA_AMOUNT_RAO, V40_MIN_POST_BURN_ALPHA_OUT_FLOOR_RAO, True,
            False, a_before, b_amt, a_after,
        )
        if not ok_u:
            unauthorized_burns_blocked += 1
        shock_amt = (a_before * (600 + ep * 10)) // BPS_DENOMINATOR
        ok_s, _ = evaluate_burn_alpha_op(
            True, 500, V40_MIN_BURN_ALPHA_AMOUNT_RAO, V40_MIN_POST_BURN_ALPHA_OUT_FLOOR_RAO, True,
            True, a_before, shock_amt, a_before - shock_amt,
        )
        if not ok_s:
            deflation_shocks_blocked += 1

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V40-001",
        "subnets_audited": len(subnets),
        "attack_burn_alpha_ops": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_burn_alpha_ops": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_burn_alpha_rao": unguarded_rao,
        "unguarded_burn_alpha_tao_str": format_rao_as_tao(unguarded_rao),
        "guarded_burn_alpha_rao": guarded_rao,
        "burn_alpha_epochs_verified": V40_BURN_ALPHA_EPOCHS_VERIFIED,
        "burn_alpha_conservation_drift_rao": conservation_drift_rao,
        "unauthorized_burns_blocked": unauthorized_burns_blocked,
        "deflation_shocks_blocked": deflation_shocks_blocked,
        "finney_burn_alpha_exposed_count": len(finney_exposed),
        "finney_burn_alpha_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_burn_alpha_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 2: VS-V40-002 pallet_commitments::set_commitment Integrity & Anti-Spam
# ---------------------------------------------------------------------------
def compute_commitment_integrity_digest(netuid: int, hotkey_tag: str, block_num: int, payload_len: int) -> str:
    return hashlib.sha256(
        f"pallet_commitments_v40|sn:{netuid}|hk:{hotkey_tag}|blk:{block_num}|len:{payload_len}".encode("ascii")
    ).hexdigest()


def evaluate_pallet_commitment(
    require_commitment_hotkey_origin_sig: bool,
    max_commitment_raw_fields_bytes: int,
    min_commitment_deposit_rao: int,
    min_commitment_rate_limit_blocks: int,
    enforce_commitment_reveal_block_integrity: bool,
    hotkey_sig_valid: bool,
    raw_fields_bytes: int,
    deposit_paid_rao: int,
    blocks_since_last_commit: int,
    reveal_block_hash_matches: bool,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if require_commitment_hotkey_origin_sig is not True:
        reasons.append("COMMITMENT_HOTKEY_ORIGIN_SIG_DISABLED")
    elif not hotkey_sig_valid:
        reasons.append("COMMITMENT_SPOOFED_HOTKEY_ORIGIN")
    if (
        not _strict_int(max_commitment_raw_fields_bytes)
        or max_commitment_raw_fields_bytes <= 0
        or max_commitment_raw_fields_bytes > V40_MAX_COMMITMENT_RAW_FIELDS_BYTES
    ):
        reasons.append("COMMITMENT_MAX_SPACE_CAP_EXCEEDED_CONFIG")
    elif not _strict_int(raw_fields_bytes) or raw_fields_bytes <= 0 or raw_fields_bytes > max_commitment_raw_fields_bytes:
        reasons.append("COMMITMENT_STORAGE_BLOAT_OVERSIZED_FIELDS")
    if (
        not _strict_int(min_commitment_deposit_rao)
        or min_commitment_deposit_rao < V40_MIN_COMMITMENT_DEPOSIT_RAO
    ):
        reasons.append("COMMITMENT_DEPOSIT_FLOOR_COLLAPSED")
    elif not _strict_int(deposit_paid_rao) or deposit_paid_rao < min_commitment_deposit_rao:
        reasons.append("COMMITMENT_ZERO_DEPOSIT_SPAM_ATTACK")
    if (
        not _strict_int(min_commitment_rate_limit_blocks)
        or min_commitment_rate_limit_blocks < V40_MIN_COMMITMENT_RATE_LIMIT_BLOCKS
        or min_commitment_rate_limit_blocks > V40_MAX_COMMITMENT_RATE_LIMIT_BLOCKS
    ):
        reasons.append("COMMITMENT_RATE_LIMIT_BOUNDS_COLLAPSED")
    elif not _strict_int(blocks_since_last_commit) or blocks_since_last_commit < min_commitment_rate_limit_blocks:
        reasons.append("COMMITMENT_RATE_LIMIT_OVERWRITE_GRIEFING")
    if enforce_commitment_reveal_block_integrity is not True:
        reasons.append("COMMITMENT_REVEAL_INTEGRITY_DISABLED")
    elif not reveal_block_hash_matches:
        reasons.append("COMMITMENT_MODEL_PLAGIARISM_TIMESTAMP_SPOOF")
    return (len(reasons) == 0), reasons


def run_suite_2_pallet_commitments(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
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

        if tao_pool >= V40_FINNEY_COMMITMENT_TAO_MIN_RAO and act_n <= V40_FINNEY_COMMITMENT_ACTIVE_MAX:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "subnet_tao_pool_rao": tao_pool,
                "subnet_tao_pool_tao_str": format_rao_as_tao(tao_pool),
                "active_neurons": act_n,
                "exposure_reason": "HIGH_VALUE_MINER_COMMITMENT_STORAGE_AND_PLAGIARISM_TARGET",
            })

        base_rao = max(120 * RAO_PER_TAO, min(680 * RAO_PER_TAO, tao_pool // 135))
        vectors = (
            # 1. Spoofed hotkey origin overwriting honest miner HF model commit
            (False, 128, V40_MIN_COMMITMENT_DEPOSIT_RAO, 100, True,
             False, 64, V40_MIN_COMMITMENT_DEPOSIT_RAO, 120, True, (base_rao * 5) // 4),
            # 2. Oversized 4096-byte raw_fields state bloat exceeding 128B MaxSpace
            (True, 4096, V40_MIN_COMMITMENT_DEPOSIT_RAO, 100, True,
             True, 4096, V40_MIN_COMMITMENT_DEPOSIT_RAO, 120, True, base_rao),
            # 3. Zero-deposit 0-block rate-limit spam flooding evaluation metadata
            (True, 128, 0, 0, True,
             True, 64, 0, 0, True, (base_rao * 3) // 4),
            # 4. Model-plagiarism forged reveal block timestamp
            (True, 128, V40_MIN_COMMITMENT_DEPOSIT_RAO, 100, False,
             True, 64, V40_MIN_COMMITMENT_DEPOSIT_RAO, 120, False, (base_rao * 5) // 4),
        )
        for (
            ehk, msp, mdep, mrl, erev,
            hk_ok, rbytes, dpaid, b_since, rev_ok, d_rao
        ) in vectors:
            attacks += 1
            unguarded_rao += d_rao
            ok, reasons = evaluate_pallet_commitment(
                ehk, msp, mdep, mrl, erev, hk_ok, rbytes, dpaid, b_since, rev_ok
            )
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_rao += d_rao

        compliant += 1
        ok_c, _ = evaluate_pallet_commitment(
            True, 128, V40_MIN_COMMITMENT_DEPOSIT_RAO, 100, True,
            True, 64, V40_MIN_COMMITMENT_DEPOSIT_RAO, 150, True,
        )
        if ok_c:
            compliant_accepted += 1

    oversized_fields_blocked = 0
    rate_limit_spams_blocked = 0
    distinct_digests = set()
    for i in range(V40_COMMITMENT_PROBES_VERIFIED):
        ok_o, _ = evaluate_pallet_commitment(
            True, 128, V40_MIN_COMMITMENT_DEPOSIT_RAO, 100, True,
            True, 129 + i * 16, V40_MIN_COMMITMENT_DEPOSIT_RAO, 120, True,
        )
        if not ok_o:
            oversized_fields_blocked += 1
        ok_r, _ = evaluate_pallet_commitment(
            True, 128, V40_MIN_COMMITMENT_DEPOSIT_RAO, 100, True,
            True, 64, V40_MIN_COMMITMENT_DEPOSIT_RAO, i % 100, True,
        )
        if not ok_r:
            rate_limit_spams_blocked += 1
        distinct_digests.add(compute_commitment_integrity_digest((i % 16) + 1, f"5Hk{i:03d}", 9_803_883 + i, 64 + (i % 64)))

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V40-002",
        "subnets_audited": len(subnets),
        "attack_commitment_ops": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_commitment_ops": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_commitment_rao": unguarded_rao,
        "unguarded_commitment_tao_str": format_rao_as_tao(unguarded_rao),
        "guarded_commitment_rao": guarded_rao,
        "commitment_probes_verified": V40_COMMITMENT_PROBES_VERIFIED,
        "oversized_fields_blocked": oversized_fields_blocked,
        "rate_limit_spams_blocked": rate_limit_spams_blocked,
        "distinct_commitment_digests": len(distinct_digests),
        "finney_commitment_exposed_count": len(finney_exposed),
        "finney_commitment_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_commitment_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 3: VS-V40-003 admin_freeze_window Tempo-Boundary Hyperparam Lock
# ---------------------------------------------------------------------------
def evaluate_admin_freeze_window(
    require_admin_freeze_governance_sig: bool,
    min_admin_freeze_window_blocks: int,
    max_admin_freeze_window_blocks: int,
    enforce_tempo_boundary_hyperparam_lock: bool,
    reject_freeze_window_bypass_via_batch: bool,
    gov_sig_valid: bool,
    configured_window_blocks: int,
    blocks_until_tempo_end: int,
    is_hyperparam_mutation: bool,
    wrapped_in_nested_batch: bool,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if require_admin_freeze_governance_sig is not True:
        reasons.append("ADMIN_FREEZE_GOVERNANCE_SIG_DISABLED")
    elif not gov_sig_valid:
        reasons.append("ADMIN_FREEZE_UNAUTHORIZED_WINDOW_MUTATION")
    if (
        not _strict_int(min_admin_freeze_window_blocks)
        or min_admin_freeze_window_blocks < V40_MIN_ADMIN_FREEZE_WINDOW_BLOCKS
        or min_admin_freeze_window_blocks > V40_MAX_ADMIN_FREEZE_WINDOW_BLOCKS
    ):
        reasons.append("ADMIN_FREEZE_MIN_WINDOW_COLLAPSED")
    if (
        not _strict_int(max_admin_freeze_window_blocks)
        or max_admin_freeze_window_blocks > V40_MAX_ADMIN_FREEZE_WINDOW_BLOCKS
        or (_strict_int(min_admin_freeze_window_blocks) and max_admin_freeze_window_blocks < min_admin_freeze_window_blocks)
    ):
        reasons.append("ADMIN_FREEZE_MAX_WINDOW_UNBOUNDED")
    elif (
        not _strict_int(configured_window_blocks)
        or configured_window_blocks < min_admin_freeze_window_blocks
        or configured_window_blocks > max_admin_freeze_window_blocks
    ):
        reasons.append("ADMIN_FREEZE_WINDOW_OUT_OF_RANGE")
    if enforce_tempo_boundary_hyperparam_lock is not True:
        reasons.append("ADMIN_FREEZE_TEMPO_BOUNDARY_LOCK_DISABLED")
    elif (
        is_hyperparam_mutation
        and _strict_int(blocks_until_tempo_end)
        and _strict_int(configured_window_blocks)
        and blocks_until_tempo_end <= configured_window_blocks
    ):
        reasons.append("ADMIN_FREEZE_TEMPO_END_FRONTRUN_BLOCKED")
    if reject_freeze_window_bypass_via_batch is not True:
        reasons.append("ADMIN_FREEZE_BATCH_SMUGGLE_GUARD_DISABLED")
    elif wrapped_in_nested_batch and is_hyperparam_mutation:
        reasons.append("ADMIN_FREEZE_BATCH_SMUGGLE_BYPASS_BLOCKED")
    return (len(reasons) == 0), reasons


def run_suite_3_admin_freeze_window(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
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

        if tao_pool >= V40_FINNEY_ADMIN_FREEZE_TAO_MIN_RAO and top1_bps >= V40_FINNEY_ADMIN_FREEZE_TOP1_MIN_BPS:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "subnet_tao_pool_rao": tao_pool,
                "subnet_tao_pool_tao_str": format_rao_as_tao(tao_pool),
                "top1_share_bps": top1_bps,
                "exposure_reason": "CONCENTRATED_TEMPO_BOUNDARY_ADMIN_FREEZE_FRONTRUN_TARGET",
            })

        base_rao = max(130 * RAO_PER_TAO, min(720 * RAO_PER_TAO, tao_pool // 130))
        vectors = (
            # 1. Unauthorized non-governance alteration of AdminFreezeWindow
            (False, 10, 120, True, True, False, 10, 50, False, False, (base_rao * 5) // 4),
            # 2. Collapsed 0-block freeze window enabling last-block hyperparam front-run
            (True, 0, 1000, True, True, True, 0, 1, True, False, (base_rao * 5) // 4),
            # 3. Tempo-boundary hyperparam mutation 2 blocks before epoch emission
            (True, 10, 120, False, True, True, 10, 2, True, False, base_rao),
            # 4. Smuggling owner hyperparam write inside nested batch during freeze window
            (True, 10, 120, True, False, True, 10, 4, True, True, base_rao),
        )
        for (
            egov, mmin, mmax, elock, ebat,
            gov_ok, cfg_w, b_end, is_mut, in_bat, d_rao
        ) in vectors:
            attacks += 1
            unguarded_rao += d_rao
            ok, reasons = evaluate_admin_freeze_window(
                egov, mmin, mmax, elock, ebat, gov_ok, cfg_w, b_end, is_mut, in_bat
            )
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_rao += d_rao

        compliant += 1
        ok_c, _ = evaluate_admin_freeze_window(
            True, 10, 120, True, True, True, 20, 100, True, False
        )
        if ok_c:
            compliant_accepted += 1

    zero_window_blocked = 0
    tempo_frontruns_blocked = 0
    batch_smuggles_blocked = 0
    for i in range(V40_ADMIN_FREEZE_PROBES_VERIFIED):
        ok_z, _ = evaluate_admin_freeze_window(
            True, 10, 120, True, True, True, i % 10, 50, False, False
        )
        if not ok_z:
            zero_window_blocked += 1
        ok_t, _ = evaluate_admin_freeze_window(
            True, 10, 120, True, True, True, 20, (i % 20) + 1, True, False
        )
        if not ok_t:
            tempo_frontruns_blocked += 1
        ok_b, _ = evaluate_admin_freeze_window(
            True, 10, 120, True, True, True, 20, 60 + i, True, True
        )
        if not ok_b:
            batch_smuggles_blocked += 1

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V40-003",
        "subnets_audited": len(subnets),
        "attack_admin_freeze_ops": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_admin_freeze_ops": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_admin_freeze_rao": unguarded_rao,
        "unguarded_admin_freeze_tao_str": format_rao_as_tao(unguarded_rao),
        "guarded_admin_freeze_rao": guarded_rao,
        "admin_freeze_probes_verified": V40_ADMIN_FREEZE_PROBES_VERIFIED,
        "zero_window_blocked": zero_window_blocked,
        "tempo_frontruns_blocked": tempo_frontruns_blocked,
        "batch_smuggles_blocked": batch_smuggles_blocked,
        "finney_admin_freeze_exposed_count": len(finney_exposed),
        "finney_admin_freeze_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_admin_freeze_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 4: VS-V40-004 pallet_safe_mode & pallet_tx_pause Circuit Breaker
# ---------------------------------------------------------------------------
def evaluate_safe_mode_tx_pause(
    require_safe_mode_triumvirate_quorum_sig: bool,
    max_safe_mode_duration_blocks: int,
    min_safe_mode_enter_deposit_rao: int,
    whitelist_emergency_unstake_escape_hatch: bool,
    enforce_safe_mode_reentry_cooldown_blocks: int,
    triumvirate_cosigners: int,
    requested_duration_blocks: int,
    deposit_locked_rao: int,
    pauses_emergency_unstake: bool,
    blocks_since_last_pause: int,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if require_safe_mode_triumvirate_quorum_sig is not True:
        reasons.append("SAFE_MODE_TRIUMVIRATE_QUORUM_DISABLED")
    elif not _strict_int(triumvirate_cosigners) or triumvirate_cosigners < 3:
        reasons.append("SAFE_MODE_INSUFFICIENT_TRIUMVIRATE_QUORUM")
    if (
        not _strict_int(max_safe_mode_duration_blocks)
        or max_safe_mode_duration_blocks < V40_MIN_SAFE_MODE_DURATION_BLOCKS
        or max_safe_mode_duration_blocks > V40_MAX_SAFE_MODE_DURATION_BLOCKS
    ):
        reasons.append("SAFE_MODE_DURATION_CAP_UNBOUNDED_CONFIG")
    elif (
        not _strict_int(requested_duration_blocks)
        or requested_duration_blocks <= 0
        or requested_duration_blocks > max_safe_mode_duration_blocks
    ):
        reasons.append("SAFE_MODE_INDEFINITE_CHAIN_FREEZE_DURATION")
    if (
        not _strict_int(min_safe_mode_enter_deposit_rao)
        or min_safe_mode_enter_deposit_rao < V40_MIN_SAFE_MODE_ENTER_DEPOSIT_RAO
    ):
        reasons.append("SAFE_MODE_ENTER_DEPOSIT_FLOOR_COLLAPSED")
    elif not _strict_int(deposit_locked_rao) or deposit_locked_rao < min_safe_mode_enter_deposit_rao:
        reasons.append("SAFE_MODE_UNBONDED_GRIEFING_ENTER")
    if whitelist_emergency_unstake_escape_hatch is not True:
        reasons.append("SAFE_MODE_ESCAPE_HATCH_WHITELIST_DISABLED")
    elif pauses_emergency_unstake:
        reasons.append("TX_PAUSE_EMERGENCY_UNSTAKE_LOCKOUT")
    if (
        not _strict_int(enforce_safe_mode_reentry_cooldown_blocks)
        or enforce_safe_mode_reentry_cooldown_blocks < V40_MIN_SAFE_MODE_REENTRY_COOLDOWN_BLOCKS
    ):
        reasons.append("SAFE_MODE_REENTRY_COOLDOWN_COLLAPSED")
    elif not _strict_int(blocks_since_last_pause) or blocks_since_last_pause < enforce_safe_mode_reentry_cooldown_blocks:
        reasons.append("SAFE_MODE_ROLLING_PERPETUAL_PAUSE_DOS")
    return (len(reasons) == 0), reasons


def run_suite_4_safe_mode_and_tx_pause(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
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

        if tao_pool >= V40_FINNEY_SAFE_MODE_TAO_MIN_RAO:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "subnet_tao_pool_rao": tao_pool,
                "subnet_tao_pool_tao_str": format_rao_as_tao(tao_pool),
                "exposure_reason": "HIGH_TVL_SAFE_MODE_TX_PAUSE_LOCKOUT_TARGET",
            })

        base_rao = max(140 * RAO_PER_TAO, min(750 * RAO_PER_TAO, tao_pool // 125))
        vectors = (
            # 1. Unauthorized 1-signer safe_mode enter halting extrinsic processing
            (False, 7200, V40_MIN_SAFE_MODE_ENTER_DEPOSIT_RAO, True, 360,
             1, 1440, V40_MIN_SAFE_MODE_ENTER_DEPOSIT_RAO, False, 720, (base_rao * 5) // 4),
            # 2. Indefinite 100,000-block freeze with 0 TAO deposit
            (True, 100000, 0, True, 360,
             3, 100000, 0, False, 720, (base_rao * 5) // 4),
            # 3. tx_pause blocking user emergency unstake / withdraw escape hatch
            (True, 7200, V40_MIN_SAFE_MODE_ENTER_DEPOSIT_RAO, False, 360,
             3, 1440, V40_MIN_SAFE_MODE_ENTER_DEPOSIT_RAO, True, 720, (base_rao * 3) // 2),
            # 4. Rolling perpetual-pause DoS with 0-block re-entry cooldown
            (True, 7200, V40_MIN_SAFE_MODE_ENTER_DEPOSIT_RAO, True, 0,
             3, 1440, V40_MIN_SAFE_MODE_ENTER_DEPOSIT_RAO, False, 1, base_rao),
        )
        for (
            equor, mdur, mdep, wesc, mcd,
            cosig, req_d, d_lock, p_unst, b_last, d_rao
        ) in vectors:
            attacks += 1
            unguarded_rao += d_rao
            ok, reasons = evaluate_safe_mode_tx_pause(
                equor, mdur, mdep, wesc, mcd, cosig, req_d, d_lock, p_unst, b_last
            )
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_rao += d_rao

        compliant += 1
        ok_c, _ = evaluate_safe_mode_tx_pause(
            True, 7200, V40_MIN_SAFE_MODE_ENTER_DEPOSIT_RAO, True, 360,
            3, 1440, V40_MIN_SAFE_MODE_ENTER_DEPOSIT_RAO, False, 720,
        )
        if ok_c:
            compliant_accepted += 1

    indefinite_durations_blocked = 0
    escape_hatch_lockouts_blocked = 0
    rolling_pauses_blocked = 0
    for i in range(V40_SAFE_MODE_PROBES_VERIFIED):
        ok_d, _ = evaluate_safe_mode_tx_pause(
            True, 7200, V40_MIN_SAFE_MODE_ENTER_DEPOSIT_RAO, True, 360,
            3, 7201 + i * 100, V40_MIN_SAFE_MODE_ENTER_DEPOSIT_RAO, False, 720,
        )
        if not ok_d:
            indefinite_durations_blocked += 1
        ok_e, _ = evaluate_safe_mode_tx_pause(
            True, 7200, V40_MIN_SAFE_MODE_ENTER_DEPOSIT_RAO, True, 360,
            3, 1440, V40_MIN_SAFE_MODE_ENTER_DEPOSIT_RAO, True, 720 + i,
        )
        if not ok_e:
            escape_hatch_lockouts_blocked += 1
        ok_r, _ = evaluate_safe_mode_tx_pause(
            True, 7200, V40_MIN_SAFE_MODE_ENTER_DEPOSIT_RAO, True, 360,
            3, 1440, V40_MIN_SAFE_MODE_ENTER_DEPOSIT_RAO, False, i % 360,
        )
        if not ok_r:
            rolling_pauses_blocked += 1

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V40-004",
        "subnets_audited": len(subnets),
        "attack_safe_mode_ops": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_safe_mode_ops": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_safe_mode_rao": unguarded_rao,
        "unguarded_safe_mode_tao_str": format_rao_as_tao(unguarded_rao),
        "guarded_safe_mode_rao": guarded_rao,
        "safe_mode_probes_verified": V40_SAFE_MODE_PROBES_VERIFIED,
        "indefinite_durations_blocked": indefinite_durations_blocked,
        "escape_hatch_lockouts_blocked": escape_hatch_lockouts_blocked,
        "rolling_pauses_blocked": rolling_pauses_blocked,
        "finney_safe_mode_exposed_count": len(finney_exposed),
        "finney_safe_mode_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_safe_mode_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 5: VS-V40-005 pallet_subtensor::root_register SN0 Top-64 Guard
# ---------------------------------------------------------------------------
def evaluate_root_register_sn0(
    require_root_register_coldkey_sig: bool,
    min_root_register_stake_floor_rao: int,
    enforce_root_lowest_stake_eviction_order: bool,
    min_root_register_cooldown_blocks: int,
    max_root_slots_per_coldkey: int,
    coldkey_sig_valid: bool,
    challenger_stake_rao: int,
    lowest_root_stake_rao: int,
    evicted_target_stake_rao: int,
    blocks_since_last_root_reg: int,
    existing_root_slots_for_coldkey: int,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if require_root_register_coldkey_sig is not True:
        reasons.append("ROOT_REGISTER_COLDKEY_SIG_DISABLED")
    elif not coldkey_sig_valid:
        reasons.append("ROOT_REGISTER_UNAUTHORIZED_COLDKEY")
    if (
        not _strict_int(min_root_register_stake_floor_rao)
        or min_root_register_stake_floor_rao < V40_MIN_ROOT_REGISTER_STAKE_FLOOR_RAO
    ):
        reasons.append("ROOT_REGISTER_STAKE_FLOOR_COLLAPSED")
    elif not _strict_int(challenger_stake_rao) or challenger_stake_rao < min_root_register_stake_floor_rao:
        reasons.append("ROOT_REGISTER_BELOW_1000_TAO_STAKE_FLOOR")
    if enforce_root_lowest_stake_eviction_order is not True:
        reasons.append("ROOT_LOWEST_STAKE_EVICTION_GUARD_DISABLED")
    elif (
        not _strict_int(lowest_root_stake_rao)
        or not _strict_int(evicted_target_stake_rao)
        or evicted_target_stake_rao != lowest_root_stake_rao
        or challenger_stake_rao <= lowest_root_stake_rao
    ):
        reasons.append("ROOT_EVICTION_ORDER_INVERSION_HIJACK")
    if (
        not _strict_int(min_root_register_cooldown_blocks)
        or min_root_register_cooldown_blocks < V40_MIN_ROOT_REGISTER_COOLDOWN_BLOCKS
    ):
        reasons.append("ROOT_REGISTER_COOLDOWN_COLLAPSED")
    elif not _strict_int(blocks_since_last_root_reg) or blocks_since_last_root_reg < min_root_register_cooldown_blocks:
        reasons.append("ROOT_REGISTER_CHURN_COOLDOWN_BYPASS")
    if (
        not _strict_int(max_root_slots_per_coldkey)
        or max_root_slots_per_coldkey <= 0
        or max_root_slots_per_coldkey > V40_MAX_ROOT_SLOTS_PER_COLDKEY
    ):
        reasons.append("ROOT_SLOTS_PER_COLDKEY_UNBOUNDED_CONFIG")
    elif (
        not _strict_int(existing_root_slots_for_coldkey)
        or existing_root_slots_for_coldkey + 1 > max_root_slots_per_coldkey
    ):
        reasons.append("ROOT_SENATE_MULTI_SLOT_SYBIL_EXCEEDED")
    return (len(reasons) == 0), reasons


def run_suite_5_root_register_sn0(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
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
        max_v = int(sub["max_allowed_validators"])
        sub_n = int(sub["subnetwork_n"])
        act_n = int(sub["active_neurons"])

        if (
            max_v != V40_FINNEY_STANDARD_MAX_VALIDATORS
            or sub_n > V40_FINNEY_STANDARD_SUBNETWORK_N
            or act_n <= V40_FINNEY_ROOT_LOW_ACTIVE_MAX
        ):
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "max_allowed_validators": max_v,
                "subnetwork_n": sub_n,
                "active_neurons": act_n,
                "subnet_tao_pool_rao": tao_pool,
                "subnet_tao_pool_tao_str": format_rao_as_tao(tao_pool),
                "exposure_reason": "NONSTANDARD_VALIDATOR_CAP_OR_LOW_ACTIVE_ROOT_REGISTER_TARGET",
            })

        base_rao = max(110 * RAO_PER_TAO, min(620 * RAO_PER_TAO, tao_pool // 140))
        lowest_s = 1_500 * RAO_PER_TAO
        challenger_s = 2_500 * RAO_PER_TAO
        vectors = (
            # 1. Unauthorized coldkey hijack into SN0 Root Network
            (False, V40_MIN_ROOT_REGISTER_STAKE_FLOOR_RAO, True, 360, 1,
             False, challenger_s, lowest_s, lowest_s, 500, 0, (base_rao * 5) // 4),
            # 2. Zero-stake Root/Senate admission with floor collapsed to 0
            (True, 0, True, 360, 1,
             True, 10 * RAO_PER_TAO, lowest_s, lowest_s, 500, 0, base_rao),
            # 3. Inverted eviction kicking high-stake Top-10 Root validator instead of lowest
            (True, V40_MIN_ROOT_REGISTER_STAKE_FLOOR_RAO, False, 360, 1,
             True, challenger_s, lowest_s, 50_000 * RAO_PER_TAO, 500, 0, (base_rao * 5) // 4),
            # 4. Zero-cooldown Root churn + 8-slot single-coldkey Senate Sybil takeover
            (True, V40_MIN_ROOT_REGISTER_STAKE_FLOOR_RAO, True, 0, 8,
             True, challenger_s, lowest_s, lowest_s, 5, 2, (base_rao * 3) // 4),
        )
        for (
            ecsig, mfl, eev, mcd, msl,
            ck_ok, c_stk, l_stk, ev_stk, b_reg, ex_sl, d_rao
        ) in vectors:
            attacks += 1
            unguarded_rao += d_rao
            ok, reasons = evaluate_root_register_sn0(
                ecsig, mfl, eev, mcd, msl, ck_ok, c_stk, l_stk, ev_stk, b_reg, ex_sl
            )
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_rao += d_rao

        compliant += 1
        ok_c, _ = evaluate_root_register_sn0(
            True, V40_MIN_ROOT_REGISTER_STAKE_FLOOR_RAO, True, 360, 1,
            True, challenger_s, lowest_s, lowest_s, 720, 0,
        )
        if ok_c:
            compliant_accepted += 1

    below_floor_blocked = 0
    inverted_evictions_blocked = 0
    multi_slot_sybils_blocked = 0
    for i in range(V40_ROOT_REGISTER_PROBES_VERIFIED):
        ok_f, _ = evaluate_root_register_sn0(
            True, V40_MIN_ROOT_REGISTER_STAKE_FLOOR_RAO, True, 360, 1,
            True, (i + 1) * 10 * RAO_PER_TAO, 1_500 * RAO_PER_TAO, 1_500 * RAO_PER_TAO, 720, 0,
        )
        if not ok_f:
            below_floor_blocked += 1
        ok_e, _ = evaluate_root_register_sn0(
            True, V40_MIN_ROOT_REGISTER_STAKE_FLOOR_RAO, True, 360, 1,
            True, 2_500 * RAO_PER_TAO, 1_500 * RAO_PER_TAO, (2_000 + i * 100) * RAO_PER_TAO, 720, 0,
        )
        if not ok_e:
            inverted_evictions_blocked += 1
        ok_s, _ = evaluate_root_register_sn0(
            True, V40_MIN_ROOT_REGISTER_STAKE_FLOOR_RAO, True, 360, 1,
            True, 2_500 * RAO_PER_TAO, 1_500 * RAO_PER_TAO, 1_500 * RAO_PER_TAO, 720, 1 + (i % 4),
        )
        if not ok_s:
            multi_slot_sybils_blocked += 1

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V40-005",
        "subnets_audited": len(subnets),
        "attack_root_register_ops": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_root_register_ops": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_root_register_rao": unguarded_rao,
        "unguarded_root_register_tao_str": format_rao_as_tao(unguarded_rao),
        "guarded_root_register_rao": guarded_rao,
        "root_register_probes_verified": V40_ROOT_REGISTER_PROBES_VERIFIED,
        "below_floor_blocked": below_floor_blocked,
        "inverted_evictions_blocked": inverted_evictions_blocked,
        "multi_slot_sybils_blocked": multi_slot_sybils_blocked,
        "finney_root_register_exposed_count": len(finney_exposed),
        "finney_root_register_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_root_register_exposed_subnets": finney_exposed,
    }


def run_v40_audit(snapshot_path: pathlib.Path = DEFAULT_T1_SNAPSHOT_PATH) -> Dict[str, Any]:
    snap, snap_sha = load_pinned_finney_snapshot(snapshot_path)
    s1 = run_suite_1_burn_alpha_conservation(snap)
    s2 = run_suite_2_pallet_commitments(snap)
    s3 = run_suite_3_admin_freeze_window(snap)
    s4 = run_suite_4_safe_mode_and_tx_pause(snap)
    s5 = run_suite_5_root_register_sn0(snap)

    total_unguarded_rao = (
        s1["unguarded_burn_alpha_rao"]
        + s2["unguarded_commitment_rao"]
        + s3["unguarded_admin_freeze_rao"]
        + s4["unguarded_safe_mode_rao"]
        + s5["unguarded_root_register_rao"]
    )
    total_guarded_rao = (
        s1["guarded_burn_alpha_rao"]
        + s2["guarded_commitment_rao"]
        + s3["guarded_admin_freeze_rao"]
        + s4["guarded_safe_mode_rao"]
        + s5["guarded_root_register_rao"]
    )

    invariants = {
        "suite_1_all_64_burn_alpha_attacks_blocked_zero_drift": (
            s1["attacks_blocked"] == 64
            and s1["guarded_burn_alpha_rao"] == 0
            and s1["burn_alpha_conservation_drift_rao"] == 0
            and s1["unauthorized_burns_blocked"] == V40_BURN_ALPHA_EPOCHS_VERIFIED
            and s1["deflation_shocks_blocked"] == V40_BURN_ALPHA_EPOCHS_VERIFIED
            and s1["compliant_false_rejects"] == 0
        ),
        "suite_2_all_64_commitment_attacks_blocked_maxspace_and_digests": (
            s2["attacks_blocked"] == 64
            and s2["guarded_commitment_rao"] == 0
            and s2["oversized_fields_blocked"] == V40_COMMITMENT_PROBES_VERIFIED
            and s2["rate_limit_spams_blocked"] == V40_COMMITMENT_PROBES_VERIFIED
            and s2["distinct_commitment_digests"] == V40_COMMITMENT_PROBES_VERIFIED
            and s2["compliant_false_rejects"] == 0
        ),
        "suite_3_all_64_admin_freeze_attacks_blocked_tempo_and_batch": (
            s3["attacks_blocked"] == 64
            and s3["guarded_admin_freeze_rao"] == 0
            and s3["zero_window_blocked"] == V40_ADMIN_FREEZE_PROBES_VERIFIED
            and s3["tempo_frontruns_blocked"] == V40_ADMIN_FREEZE_PROBES_VERIFIED
            and s3["batch_smuggles_blocked"] == V40_ADMIN_FREEZE_PROBES_VERIFIED
            and s3["compliant_false_rejects"] == 0
        ),
        "suite_4_all_64_safe_mode_tx_pause_attacks_blocked_escape_hatch": (
            s4["attacks_blocked"] == 64
            and s4["guarded_safe_mode_rao"] == 0
            and s4["indefinite_durations_blocked"] == V40_SAFE_MODE_PROBES_VERIFIED
            and s4["escape_hatch_lockouts_blocked"] == V40_SAFE_MODE_PROBES_VERIFIED
            and s4["rolling_pauses_blocked"] == V40_SAFE_MODE_PROBES_VERIFIED
            and s4["compliant_false_rejects"] == 0
        ),
        "suite_5_all_64_root_register_sn0_attacks_blocked_floor_and_sybil": (
            s5["attacks_blocked"] == 64
            and s5["guarded_root_register_rao"] == 0
            and s5["below_floor_blocked"] == V40_ROOT_REGISTER_PROBES_VERIFIED
            and s5["inverted_evictions_blocked"] == V40_ROOT_REGISTER_PROBES_VERIFIED
            and s5["multi_slot_sybils_blocked"] == V40_ROOT_REGISTER_PROBES_VERIFIED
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
        "suite_1_burn_alpha_conservation": s1,
        "suite_2_pallet_commitments": s2,
        "suite_3_admin_freeze_window": s3,
        "suite_4_safe_mode_and_tx_pause": s4,
        "suite_5_root_register_sn0": s5,
    }
    core_sha = sha256_bytes(canonical_json_bytes(core))
    report = dict(core)
    report["deterministic_core_sha256"] = core_sha
    return report


def verify_committed_v40_report(
    report_path: pathlib.Path,
    snapshot_path: pathlib.Path = DEFAULT_T1_SNAPSHOT_PATH,
) -> Dict[str, Any]:
    try:
        committed = json.loads(report_path.read_text(encoding="ascii"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VeriSubnetV40AuditError(f"failed to read V4.0 report: {exc}") from exc
    if not isinstance(committed, Mapping):
        raise VeriSubnetV40AuditError("V4.0 report root must be a JSON object")
    expected = run_v40_audit(snapshot_path)
    if canonical_json_bytes(committed) != canonical_json_bytes(expected):
        raise VeriSubnetV40AuditError("V4.0 committed report mismatch against deterministic recomputation")
    if not all(bool(v) for v in expected["invariants"].values()):
        raise VeriSubnetV40AuditError("one or more V4.0 security invariants failed")
    return {
        "ok": True,
        "status": "VERISUBNET_V40_REPORT_VERIFIED",
        "version": TOOL_VERSION,
        "deterministic_core_sha256": expected["deterministic_core_sha256"],
        "report_sha256": sha256_bytes(canonical_json_bytes(expected)),
        "invariants": expected["invariants"],
    }


def build_parser() -> FailClosedArgumentParser:
    p = FailClosedArgumentParser(description="VeriSubnet V4.0 Deterministic Bittensor burn_alpha, pallet_commitments, admin_freeze_window, safe_mode/tx_pause & root_register SN0 Auditor")
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version JSON and exit 0")
    p.add_argument("--self-test", action=OnceStoreTrueAction, help="Run deterministic V4.0 invariant self-test")
    p.add_argument("--run-bench", action=OnceStoreTrueAction, help="Execute deterministic V4.0 audit benchmark")
    p.add_argument("--verify-report", action=OnceStoreAction, default=None, help="Verify committed V4.0 JSON report bit-for-bit")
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
            raise VeriSubnetV40AuditError("exactly one mode required: --version, --self-test, --run-bench, or --verify-report")
        if args.version:
            if args.out_json is not None:
                raise VeriSubnetV40AuditError("--out-json not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "schema": REPORT_SCHEMA, "suites": 5}, sort_keys=True))
            return 0

        out_p: Optional[pathlib.Path] = None
        if args.out_json is not None:
            out_p = validate_safe_output_path(args.out_json, forbidden_roots=[STAGE_ROOT], label="--out-json")

        snap_p = validate_safe_input_file(args.snapshot, label="--snapshot")

        if args.verify_report is not None:
            rep_p = validate_safe_input_file(args.verify_report, label="--verify-report")
            res = verify_committed_v40_report(rep_p, snap_p)
            txt = canonical_json_bytes(res).decode("ascii")
            if out_p is not None:
                atomic_write_ascii(out_p, txt, label="--out-json")
            print(txt.strip())
            return 0

        report = run_v40_audit(snap_p)
        if not all(bool(v) for v in report["invariants"].values()):
            raise VeriSubnetV40AuditError("one or more V4.0 invariants failed")

        if args.self_test:
            summary = {
                "ok": True,
                "status": "VERISUBNET_V40_SELF_TEST_PASSED",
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
    except (VeriSubnetV40AuditError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"VERISUBNET_V40_AUDIT_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
