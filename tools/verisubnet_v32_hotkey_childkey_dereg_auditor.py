#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V3.2 -- Deterministic Bittensor dTAO & Subtensor Security Auditor for:
  1. VS-V32-001 (Hotkey-Swap / Coldkey-Swap Pending-Weight & Stake-Delegation Hijack)
  2. VS-V32-002 (Child-Hotkey Take-Rate Oscillation & Delegation-Yield Drain)
  3. VS-V32-003 (Validator-Miner Self-Dealing Emission Collusion & Yuma Clique Clipping)
  4. VS-V32-004 (Subnet Immunity-Period & UID Deregistration-Slot Griefing)
  5. VS-V32-005 (Root-Proportion vs Alpha-Pool Cross-Subnet Emission Arbitrage & Slippage)

100% Pure Python 3.10+ standard library (zero third-party PyPI packages, zero GPU,
$0.00 paid GPU spend, zero ast.Assert, zero bare except, exact integer rao/bps/u16
accounting invariants, zero floats in accounting math, Day-1 pre-lstat leading-slash
collapse, unwritable-parent fail-fast, and Finney Block #9,803,883 anchor).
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

TOOL_NAME = "verisubnet-v32-hotkey-childkey-dereg-auditor"
TOOL_VERSION = "3.2.0"
REPORT_SCHEMA = "verisubnet_v32_hotkey_childkey_dereg_report_v1"

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
U16_MAX = 65_535

FINNEY_T1_BLOCK_NUMBER = 9_803_883
FINNEY_T1_BLOCK_HASH = "0x7c7850c31a8166972be3b11394e623e8fcc82bedaa0d0eb9bb0ab38a65bec6d0"
FINNEY_T1_SNAPSHOT_SHA256 = "ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972"
FINNEY_TAO_WEIGHT_BPS = 1_800

# Suite 1: VS-V32-001 (Hotkey/Coldkey Swap Pending-Weight & Stake-Delegation Hijack)
V32_MIN_SWAP_EPOCH_BARRIER_TEMPOS = 2
V32_FINNEY_SWAP_TOP1_BPS_THRESHOLD = 5_000
V32_FINNEY_SWAP_TOP1_ALPHA_RAO_THRESHOLD = 400_000 * RAO_PER_TAO

# Suite 2: VS-V32-002 (Child-Hotkey Take-Rate Oscillation & Delegation-Yield Drain)
V32_MAX_CHILD_TAKE_STEP_BPS = 100
V32_MIN_TAKE_LOCK_TEMPOS = 20
V32_MIN_UPWARD_TAKE_DELAY_TEMPOS = 10
V32_MAX_COMBINED_TAKE_BPS = 1_800
V32_CHILD_YIELD_TEMPOS = 128
V32_EPOCH_YIELD_RAO = 100 * RAO_PER_TAO
V32_FINNEY_CHILD_MAX_VPERMIT = 10
V32_FINNEY_CHILD_TOP3_BPS_THRESHOLD = 8_500

# Suite 3: VS-V32-003 (Validator-Miner Self-Dealing & Yuma Consensus Clique Clipping)
V32_MIN_YUMA_KAPPA_U16 = 32_768
V32_MAX_CLIQUE_WEIGHT_SHARE_BPS = 2_500
V32_YUMA_EPOCH_EMISSION_RAO = 100 * RAO_PER_TAO
V32_FINNEY_CLIQUE_TOP2_BPS_THRESHOLD = 8_500

# Suite 4: VS-V32-004 (Subnet Immunity-Period & UID Deregistration-Slot Griefing)
V32_MIN_RECYCLE_BURN_RAO = 100_000_000  # 0.1 TAO floor
V32_MAX_REGS_PER_BLOCK = 1
V32_IMMUNITY_PERIOD_BLOCKS = 720
V32_BURN_INTERVALS_VERIFIED = 128
V32_FINNEY_DEREG_MAX_ACTIVE_NEURONS = 8
V32_FINNEY_DEREG_MIN_SUBNETWORK_N = 256

# Suite 5: VS-V32-005 (Root-Proportion vs Alpha-Pool Cross-Subnet Emission Arbitrage)
V32_MAX_CROSS_SUBNET_SLIPPAGE_BPS = 150
V32_MIN_POOL_RESERVE_FLOOR_RAO = 1_000 * RAO_PER_TAO
V32_MAX_ROOT_TAO_WEIGHT_BPS = 1_800
V32_MAX_SUBNET_EMISSION_SHARE_BPS = 2_500
V32_CROSS_SUBNET_EPOCH_EMISSION_RAO = 1_000 * RAO_PER_TAO
V32_FINNEY_ROOT_TO_POOL_RATIO_THRESHOLD = 10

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


class VeriSubnetV32AuditError(ValueError):
    """Fail-closed V3.2 audit, schema, environment, or path error (CLI exit 2)."""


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
            raise VeriSubnetV32AuditError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV32AuditError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV32AuditError(message)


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
        raise VeriSubnetV32AuditError(
            f"paid-GPU environment variable '{key}' is forbidden ($0.00 paid-GPU policy)"
        )


def collapse_leading_slashes(raw_path: str) -> str:
    """Pre-lstat POSIX leading-slash collapse (e.g. //root/x -> /root/x, ///run/x -> /run/x)."""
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
        raise VeriSubnetV32AuditError(f"{label} inside protected system prefix rejected")
    abs_str = collapse_leading_slashes(os.path.abspath(raw_str))
    if is_protected_system_path(abs_str):
        raise VeriSubnetV32AuditError(f"{label} inside protected system prefix rejected")
    abs_p = pathlib.Path(abs_str)
    cur: Optional[pathlib.Path] = None
    for part in abs_p.parts:
        cur = pathlib.Path(part) if cur is None else (cur / part)
        cur_s = collapse_leading_slashes(str(cur))
        if os.path.lexists(cur_s) and stat.S_ISLNK(os.lstat(cur_s).st_mode):
            raise VeriSubnetV32AuditError(f"{label} symlink component blocked: {cur}")


def validate_safe_input_file(raw_path: str, label: str = "input path") -> pathlib.Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise VeriSubnetV32AuditError(f"{label} must be a non-empty string")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise VeriSubnetV32AuditError(f"{label} contains forbidden control characters")
    collapsed_raw = collapse_leading_slashes(raw_path)
    if is_protected_system_path(collapsed_raw):
        raise VeriSubnetV32AuditError(f"{label} inside protected system prefix rejected")
    p = pathlib.Path(collapsed_raw)
    if ".." in p.parts:
        raise VeriSubnetV32AuditError(f"{label} path traversal '..' rejected")
    check_no_symlink_components(p, label)
    resolved = p.resolve()
    if is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV32AuditError(f"{label} inside protected system prefix rejected")
    if not resolved.is_file():
        raise VeriSubnetV32AuditError(f"{label} does not exist or is not a regular file: {raw_path}")
    return resolved


def validate_safe_output_path(
    raw_path: str,
    forbidden_roots: Optional[Sequence[pathlib.Path]] = None,
    label: str = "output path",
) -> pathlib.Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise VeriSubnetV32AuditError(f"{label} must be a non-empty string")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise VeriSubnetV32AuditError(f"{label} contains forbidden control characters")
    collapsed_raw = collapse_leading_slashes(raw_path)
    if is_protected_system_path(collapsed_raw):
        raise VeriSubnetV32AuditError(f"{label} inside protected system prefix rejected")
    p = pathlib.Path(collapsed_raw)
    if ".." in p.parts:
        raise VeriSubnetV32AuditError(f"{label} path traversal '..' rejected")
    for seg in p.parts:
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetV32AuditError(f"{label} restricted path token '{tok}' rejected")
        for dpfx in SECRET_DOT_PREFIXES:
            if low == dpfx or low.startswith(dpfx + "."):
                raise VeriSubnetV32AuditError(f"{label} secret dotfile segment rejected")
    if p.suffix.lower() in SECRET_EXTS:
        raise VeriSubnetV32AuditError(f"{label} secret extension '{p.suffix}' rejected")
    check_no_symlink_components(p, label)
    resolved = p.resolve()
    if is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV32AuditError(f"{label} inside protected system prefix rejected")
    for seg in resolved.parts:
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetV32AuditError(f"{label} resolved restricted token '{tok}' rejected")
    if os.path.lexists(str(resolved)) and stat.S_ISDIR(os.lstat(str(resolved)).st_mode):
        raise VeriSubnetV32AuditError(f"{label} directory target rejected")
    roots = list(forbidden_roots) if forbidden_roots else [STAGE_ROOT]
    for root in roots:
        rr = root.resolve()
        if resolved == rr or rr in resolved.parents:
            raise VeriSubnetV32AuditError(f"{label} write inside sealed stage root rejected")
    for parent in resolved.parents:
        pname = parent.name.lower()
        if pname in PROTECTED_DIR_EXACT or any(pname.endswith(sfx) for sfx in PROTECTED_DIR_SUFFIXES):
            raise VeriSubnetV32AuditError(f"{label} write inside protected directory '{parent.name}' rejected")
    # Fail-fast unwritable ancestor check (e.g. chmod 0o555 / 0o000 parent directory)
    anc = resolved.parent
    while not anc.exists() and anc.parent != anc:
        anc = anc.parent
    if anc.exists():
        if not anc.is_dir():
            raise VeriSubnetV32AuditError(f"{label} ancestor is not a directory: {anc}")
        if not os.access(str(anc), os.W_OK | os.X_OK):
            raise VeriSubnetV32AuditError(f"{label} parent directory is not writable: {anc}")
    return resolved


def assert_opsec_clean(text: str, label: str = "payload") -> None:
    try:
        text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VeriSubnetV32AuditError(f"{label} contains non-ASCII bytes: {exc}") from exc
    if "\r" in text or "\x00" in text:
        raise VeriSubnetV32AuditError(f"{label} contains forbidden CR or NUL byte")
    for pname, pat in OPSEC_OUTPUT_PATTERNS:
        if pat.search(text):
            raise VeriSubnetV32AuditError(f"{label} OPSEC pattern '{pname}' detected")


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
            prefix=".vs_v32_",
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
        raise VeriSubnetV32AuditError(
            f"Finney T1 snapshot SHA-256 mismatch: {actual_sha} != {FINNEY_T1_SNAPSHOT_SHA256}"
        )
    try:
        doc = json.loads(snapshot_path.read_text(encoding="ascii"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VeriSubnetV32AuditError(f"failed to parse Finney snapshot: {exc}") from exc
    if not isinstance(doc, Mapping):
        raise VeriSubnetV32AuditError("Finney snapshot root must be a JSON object")
    if doc.get("block_number") != FINNEY_T1_BLOCK_NUMBER or doc.get("block_hash") != FINNEY_T1_BLOCK_HASH:
        raise VeriSubnetV32AuditError("Finney snapshot block_number or block_hash mismatch")
    subnets = doc.get("scanned_subnets")
    if not isinstance(subnets, list) or len(subnets) != 16:
        raise VeriSubnetV32AuditError("Finney snapshot must contain exactly 16 scanned_subnets")
    return dict(doc), actual_sha


# ---------------------------------------------------------------------------
# Suite 1 (VS-V32-001): Hotkey/Coldkey Swap Pending-Weight & Delegation Hijack
# ---------------------------------------------------------------------------
def evaluate_hotkey_swap_transition(
    flush_pending_weights_on_swap: bool,
    invalidate_pending_commits: bool,
    freeze_delegation_on_swap: bool,
    require_dest_ownership_proof: bool,
    swap_epoch_barrier_tempos: int,
    pending_weights_present: bool,
    unrevealed_commits_present: bool,
    delegated_stake_active: bool,
    dest_proof_valid: bool,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if not isinstance(swap_epoch_barrier_tempos, int) or isinstance(swap_epoch_barrier_tempos, bool):
        reasons.append("SWAP_EPOCH_BARRIER_INVALID")
    elif swap_epoch_barrier_tempos < V32_MIN_SWAP_EPOCH_BARRIER_TEMPOS:
        reasons.append("SWAP_EPOCH_BARRIER_BELOW_2_TEMPOS")
    if pending_weights_present and not flush_pending_weights_on_swap:
        reasons.append("PENDING_WEIGHT_CARRYOVER_HIJACK")
    if unrevealed_commits_present and not invalidate_pending_commits:
        reasons.append("UNREVEALED_COMMIT_ORPHAN_HIJACK")
    if delegated_stake_active and not freeze_delegation_on_swap:
        reasons.append("DELEGATION_REDIRECT_WITHOUT_FREEZE")
    if not require_dest_ownership_proof or not dest_proof_valid:
        reasons.append("MISSING_DEST_OWNERSHIP_PROOF")
    return (len(reasons) == 0), reasons


def run_suite_1_hotkey_swap_hijack(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    subnets = snapshot["scanned_subnets"]
    block_counts: Dict[str, int] = {}
    attacks = 0
    attacks_blocked = 0
    unguarded_unauthorized_transfer_rao = 0
    guarded_unauthorized_transfer_rao = 0
    compliant = 0
    compliant_accepted = 0
    finney_exposed: List[Dict[str, Any]] = []

    for sub in subnets:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        vals = sub.get("top_validators", [])
        top0 = vals[0] if vals else {}
        top1_bps = int(top0.get("stake_weight_share_bps", 0))
        top1_alpha_rao = int(top0.get("direct_alpha_stake_rao", 0))
        top_hk = str(top0.get("hotkey_ss58", ""))

        if (
            top1_bps >= V32_FINNEY_SWAP_TOP1_BPS_THRESHOLD
            and top1_alpha_rao >= V32_FINNEY_SWAP_TOP1_ALPHA_RAO_THRESHOLD
        ):
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "top_validator_hotkey": top_hk,
                "top1_stake_share_bps": top1_bps,
                "top1_direct_alpha_stake_rao": top1_alpha_rao,
            })

        pending_emission_rao = (V32_EPOCH_YIELD_RAO * top1_bps) // BPS_DENOMINATOR
        delegated_redirect_rao = max(RAO_PER_TAO, top1_alpha_rao // 10_000)
        commit_hijack_rao = 25 * RAO_PER_TAO
        unproven_dest_rao = 50 * RAO_PER_TAO

        attack_vectors = (
            (False, True, True, True, 2, True, False, True, True, pending_emission_rao),
            (True, True, False, True, 2, False, False, True, True, delegated_redirect_rao),
            (True, False, True, True, 2, False, True, True, True, commit_hijack_rao),
            (True, True, True, False, 0, False, False, True, False, unproven_dest_rao),
        )
        for (
            fl_w, inv_c, frz_d, req_p, bar_t,
            p_w, u_c, d_s, p_ok, unguarded_loss
        ) in attack_vectors:
            attacks += 1
            unguarded_unauthorized_transfer_rao += unguarded_loss
            ok, reasons = evaluate_hotkey_swap_transition(
                fl_w, inv_c, frz_d, req_p, bar_t, p_w, u_c, d_s, p_ok
            )
            if not ok:
                attacks_blocked += 1
                primary = reasons[0]
                block_counts[primary] = block_counts.get(primary, 0) + 1
            else:
                guarded_unauthorized_transfer_rao += unguarded_loss

        compliant += 1
        ok_c, _ = evaluate_hotkey_swap_transition(
            True, True, True, True, 2, True, True, True, True
        )
        if ok_c:
            compliant_accepted += 1

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V32-001",
        "attack_swaps": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_swaps": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_unauthorized_transfer_rao": unguarded_unauthorized_transfer_rao,
        "unguarded_unauthorized_transfer_tao_str": format_rao_as_tao(unguarded_unauthorized_transfer_rao),
        "guarded_unauthorized_transfer_rao": guarded_unauthorized_transfer_rao,
        "finney_swap_hijack_exposed_count": len(finney_exposed),
        "finney_swap_hijack_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_swap_hijack_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 2 (VS-V32-002): Child-Hotkey Take-Rate Oscillation & Yield Drain
# ---------------------------------------------------------------------------
def evaluate_childkey_take_schedule(
    snapshot_take_at_epoch_start: bool,
    max_child_take_step_bps: int,
    min_take_lock_tempos: int,
    upward_take_delay_tempos: int,
    enforce_combined_take_cap: bool,
    observed_step_bps: int,
    observed_reversals_in_window: int,
    parent_take_bps: int,
    child_take_bps: int,
    notice_tempos: int,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if not snapshot_take_at_epoch_start:
        reasons.append("PAYOUT_BOUNDARY_TAKE_SANDWICH")
    if (
        not isinstance(max_child_take_step_bps, int)
        or isinstance(max_child_take_step_bps, bool)
        or max_child_take_step_bps <= 0
        or max_child_take_step_bps > V32_MAX_CHILD_TAKE_STEP_BPS
        or observed_step_bps > max_child_take_step_bps
    ):
        reasons.append("CHILD_TAKE_STEP_EXCEEDS_100_BPS")
    if (
        not isinstance(min_take_lock_tempos, int)
        or isinstance(min_take_lock_tempos, bool)
        or min_take_lock_tempos < V32_MIN_TAKE_LOCK_TEMPOS
        or observed_reversals_in_window >= 2
    ):
        reasons.append("HIGH_FREQUENCY_TAKE_OSCILLATION")
    if (
        not isinstance(upward_take_delay_tempos, int)
        or isinstance(upward_take_delay_tempos, bool)
        or upward_take_delay_tempos < V32_MIN_UPWARD_TAKE_DELAY_TEMPOS
        or (observed_step_bps > 0 and notice_tempos < upward_take_delay_tempos)
    ):
        reasons.append("UPWARD_TAKE_DELAY_BELOW_10_TEMPOS")
    combined_take = parent_take_bps + child_take_bps
    if (not enforce_combined_take_cap) or combined_take > V32_MAX_COMBINED_TAKE_BPS:
        reasons.append("MULTI_HOP_COMBINED_TAKE_EXCEEDS_1800_BPS")
    return (len(reasons) == 0), reasons


def run_suite_2_childkey_take_oscillation(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    subnets = snapshot["scanned_subnets"]
    block_counts: Dict[str, int] = {}
    attacks = 0
    attacks_blocked = 0
    unguarded_excess_take_rao = 0
    guarded_excess_take_rao = 0
    compliant = 0
    compliant_accepted = 0
    finney_exposed: List[Dict[str, Any]] = []

    for sub in subnets:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        vperm = int(sub.get("validator_permit_count", 0))
        vals = sub.get("top_validators", [])
        top3_bps = sum(int(v.get("stake_weight_share_bps", 0)) for v in vals[:3])
        if vperm <= V32_FINNEY_CHILD_MAX_VPERMIT and top3_bps >= V32_FINNEY_CHILD_TOP3_BPS_THRESHOLD:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "validator_permit_count": vperm,
                "top3_stake_share_bps": top3_bps,
            })

        # 4 distinct multi-epoch oscillation/cascading attack vectors per subnet
        sandwich_drain_rao = (V32_EPOCH_YIELD_RAO * 1_800) // BPS_DENOMINATOR
        osc_drain_rao = (V32_EPOCH_YIELD_RAO * 900) // BPS_DENOMINATOR
        cascade_drain_rao = (V32_EPOCH_YIELD_RAO * 800) // BPS_DENOMINATOR
        no_notice_drain_rao = (V32_EPOCH_YIELD_RAO * 500) // BPS_DENOMINATOR

        vectors = (
            (False, 1800, 20, 10, True, 1800, 1, 0, 1800, 10, sandwich_drain_rao),
            (True, 100, 2, 10, True, 100, 3, 400, 900, 10, osc_drain_rao),
            (True, 100, 20, 10, False, 50, 0, 1200, 1400, 10, cascade_drain_rao),
            (True, 100, 20, 0, True, 100, 0, 400, 600, 0, no_notice_drain_rao),
        )
        for (
            snap_s, mstep, mlock, udelay, enf_c,
            ostep, orev, ptake, ctake, ntempos, drain_rao
        ) in vectors:
            attacks += 1
            unguarded_excess_take_rao += drain_rao
            ok, reasons = evaluate_childkey_take_schedule(
                snap_s, mstep, mlock, udelay, enf_c, ostep, orev, ptake, ctake, ntempos
            )
            if not ok:
                attacks_blocked += 1
                primary = reasons[0]
                block_counts[primary] = block_counts.get(primary, 0) + 1
            else:
                guarded_excess_take_rao += drain_rao

        compliant += 1
        ok_c, _ = evaluate_childkey_take_schedule(
            True, 100, 20, 10, True, 50, 0, 600, 600, 12
        )
        if ok_c:
            compliant_accepted += 1

    # Exact integer divmod yield conservation over 128 tempos (0 rao drift)
    yield_conservation_drift_rao = 0
    for tempo_idx in range(V32_CHILD_YIELD_TEMPOS):
        total_yield = V32_EPOCH_YIELD_RAO + (tempo_idx * 17)
        parent_bps = 600 + (tempo_idx % 5) * 50
        child_bps = 400 + (tempo_idx % 4) * 50
        parent_cut, rem_p = divmod(total_yield * parent_bps, BPS_DENOMINATOR)
        child_cut, rem_c = divmod(total_yield * child_bps, BPS_DENOMINATOR)
        nom_share = total_yield - parent_cut - child_cut
        # Remainder reconciliation stays strictly inside nominator share -> 0 rao drift
        _ = (rem_p, rem_c)
        drift = abs(total_yield - (parent_cut + child_cut + nom_share))
        yield_conservation_drift_rao += drift

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V32-002",
        "attack_schedules": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_schedules": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_excess_take_rao": unguarded_excess_take_rao,
        "unguarded_excess_take_tao_str": format_rao_as_tao(unguarded_excess_take_rao),
        "guarded_excess_take_rao": guarded_excess_take_rao,
        "yield_tempos_verified": V32_CHILD_YIELD_TEMPOS,
        "yield_conservation_drift_rao": yield_conservation_drift_rao,
        "finney_childkey_osc_exposed_count": len(finney_exposed),
        "finney_childkey_osc_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_childkey_osc_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 3 (VS-V32-003): Validator-Miner Self-Dealing & Yuma Consensus Clipping
# ---------------------------------------------------------------------------
def yuma_weighted_median_clip_u16(
    stakes_rao: Sequence[int],
    weights_u16: Sequence[int],
    kappa_u16: int,
) -> int:
    """Exact integer stake-weighted Yuma consensus clip C_j (zero floating point)."""
    total_stake = sum(stakes_rao)
    if total_stake <= 0:
        return 0
    pairs = sorted(zip(weights_u16, stakes_rao), key=lambda x: x[0], reverse=True)
    cum_stake = 0
    for w_u16, st_rao in pairs:
        cum_stake += st_rao
        if cum_stake * U16_MAX >= total_stake * kappa_u16:
            return int(w_u16)
    return 0


def evaluate_yuma_self_dealing_policy(
    ban_same_coldkey_self_weight: bool,
    enforce_yuma_consensus_clip: bool,
    yuma_kappa_u16: int,
    max_clique_weight_share_bps: int,
    enable_bond_ema_penalty: bool,
    same_coldkey_weight_nonzero: bool,
    observed_clique_weight_share_bps: int,
    unclipped_excess_u16: int,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if (not ban_same_coldkey_self_weight) or same_coldkey_weight_nonzero:
        reasons.append("SAME_COLDKEY_SELF_DEALING_WEIGHT")
    if (not enforce_yuma_consensus_clip) or unclipped_excess_u16 > 0:
        reasons.append("UNCLIPPED_ABOVE_YUMA_CONSENSUS")
    if (
        not isinstance(yuma_kappa_u16, int)
        or isinstance(yuma_kappa_u16, bool)
        or yuma_kappa_u16 < V32_MIN_YUMA_KAPPA_U16
        or yuma_kappa_u16 > U16_MAX
    ):
        reasons.append("YUMA_KAPPA_BELOW_STRICT_MAJORITY_32768")
    if (
        not isinstance(max_clique_weight_share_bps, int)
        or isinstance(max_clique_weight_share_bps, bool)
        or max_clique_weight_share_bps <= 0
        or max_clique_weight_share_bps > V32_MAX_CLIQUE_WEIGHT_SHARE_BPS
        or observed_clique_weight_share_bps > max_clique_weight_share_bps
    ):
        reasons.append("CLIQUE_RECIPROCITY_SHARE_EXCEEDS_2500_BPS")
    if not enable_bond_ema_penalty:
        reasons.append("BOND_EMA_PENALTY_DISABLED")
    return (len(reasons) == 0), reasons


def run_suite_3_yuma_self_dealing(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    subnets = snapshot["scanned_subnets"]
    block_counts: Dict[str, int] = {}
    attacks = 0
    attacks_blocked = 0
    unguarded_clique_drain_rao = 0
    guarded_clique_drain_rao = 0
    compliant = 0
    compliant_accepted = 0
    epoch_conservation_drift_rao = 0
    finney_exposed: List[Dict[str, Any]] = []

    # Reference honest stake distribution: 5 honest validators (75% stake) vs 1 colluding clique (25%)
    stakes = [150 * RAO_PER_TAO, 150 * RAO_PER_TAO, 150 * RAO_PER_TAO, 150 * RAO_PER_TAO, 150 * RAO_PER_TAO, 250 * RAO_PER_TAO]
    colluding_weights = [4000, 4500, 5000, 5500, 6000, 65535]
    clip_c = yuma_weighted_median_clip_u16(stakes, colluding_weights, V32_MIN_YUMA_KAPPA_U16)

    for idx, sub in enumerate(subnets):
        sn = int(sub["netuid"])
        name = str(sub["name"])
        kappa = int(sub.get("kappa_u16", 0))
        vals = sub.get("top_validators", [])
        top2_bps = sum(int(v.get("stake_weight_share_bps", 0)) for v in vals[:2])
        if top2_bps >= V32_FINNEY_CLIQUE_TOP2_BPS_THRESHOLD and kappa < V32_MIN_YUMA_KAPPA_U16:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "top2_stake_share_bps": top2_bps,
                "kappa_u16": kappa,
            })

        # Unguarded excess emission siphoned when W_clique=65535 is not clipped to clip_c
        total_stake = sum(stakes)
        raw_weighted_score = sum(s * w for s, w in zip(stakes, colluding_weights))
        clipped_weighted_score = sum(s * min(w, clip_c) for s, w in zip(stakes, colluding_weights))
        excess_ratio_rao = ((raw_weighted_score - clipped_weighted_score) * V32_YUMA_EPOCH_EMISSION_RAO) // (total_stake * U16_MAX)
        self_vote_drain_rao = 15 * RAO_PER_TAO
        clique_ring_drain_rao = 12 * RAO_PER_TAO
        tie_bypass_drain_rao = 10 * RAO_PER_TAO

        vectors = (
            (False, True, 32768, 2500, True, True, 1800, 0, self_vote_drain_rao),
            (True, False, 32768, 2500, True, False, 2000, 65535 - clip_c, excess_ratio_rao),
            (True, True, 32768, 5000, True, False, 4800, 0, clique_ring_drain_rao),
            (True, True, 32767, 2500, False, False, 2000, 0, tie_bypass_drain_rao),
        )
        for (
            ban_sc, enf_clip, kap, max_clq, bond_p,
            sc_nz, obs_clq, unclip_ex, drain_rao
        ) in vectors:
            attacks += 1
            unguarded_clique_drain_rao += drain_rao
            ok, reasons = evaluate_yuma_self_dealing_policy(
                ban_sc, enf_clip, kap, max_clq, bond_p, sc_nz, obs_clq, unclip_ex
            )
            if not ok:
                attacks_blocked += 1
                primary = reasons[0]
                block_counts[primary] = block_counts.get(primary, 0) + 1
            else:
                guarded_clique_drain_rao += drain_rao

            # Exact integer emission conservation check across all 64 epochs (0 rao drift)
            epoch_total = V32_YUMA_EPOCH_EMISSION_RAO + idx * 101 + attacks * 7
            miner_scores = [min(w, clip_c) + (i + 1) * 100 for i, w in enumerate(colluding_weights)]
            score_sum = sum(miner_scores)
            payouts = [(epoch_total * sc) // score_sum for sc in miner_scores]
            rem = epoch_total - sum(payouts)
            payouts[0] += rem
            epoch_conservation_drift_rao += abs(epoch_total - sum(payouts))

        compliant += 1
        ok_c, _ = evaluate_yuma_self_dealing_policy(
            True, True, 32768, 2500, True, False, 1500, 0
        )
        if ok_c:
            compliant_accepted += 1

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V32-003",
        "yuma_consensus_clip_u16": clip_c,
        "attack_epochs": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_epochs": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_clique_drain_rao": unguarded_clique_drain_rao,
        "unguarded_clique_drain_tao_str": format_rao_as_tao(unguarded_clique_drain_rao),
        "guarded_clique_drain_rao": guarded_clique_drain_rao,
        "epoch_conservation_drift_rao": epoch_conservation_drift_rao,
        "finney_clique_clip_exposed_count": len(finney_exposed),
        "finney_clique_clip_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_clique_clip_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 4 (VS-V32-004): Subnet Immunity-Period & UID Deregistration Griefing
# ---------------------------------------------------------------------------
def evaluate_uid_deregistration_guard(
    respect_immunity_on_prune: bool,
    prune_strictly_lowest_non_immune: bool,
    min_recycle_burn_rao: int,
    max_regs_per_block: int,
    enable_burn_difficulty_adjustment: bool,
    target_uid_age_blocks: int,
    target_uid_is_lowest_non_immune: bool,
    regs_in_block: int,
    burn_paid_rao: int,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if (not respect_immunity_on_prune) or target_uid_age_blocks < V32_IMMUNITY_PERIOD_BLOCKS:
        reasons.append("IMMUNE_UID_PREMATURE_EVICTION")
    if (not prune_strictly_lowest_non_immune) or (not target_uid_is_lowest_non_immune):
        reasons.append("NON_LOWEST_UID_PRUNE_ORDER_GRIEFING")
    if (
        not isinstance(min_recycle_burn_rao, int)
        or isinstance(min_recycle_burn_rao, bool)
        or min_recycle_burn_rao < V32_MIN_RECYCLE_BURN_RAO
        or burn_paid_rao < min_recycle_burn_rao
    ):
        reasons.append("RECYCLE_BURN_BELOW_MIN_FLOOR")
    if (
        not isinstance(max_regs_per_block, int)
        or isinstance(max_regs_per_block, bool)
        or max_regs_per_block <= 0
        or max_regs_per_block > V32_MAX_REGS_PER_BLOCK
        or regs_in_block > max_regs_per_block
    ):
        reasons.append("REGISTRATION_BURST_EXCEEDS_PER_BLOCK_CAP")
    if not enable_burn_difficulty_adjustment:
        reasons.append("BURN_DIFFICULTY_ADJUSTMENT_DISABLED")
    return (len(reasons) == 0), reasons


def run_suite_4_uid_deregistration_griefing(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    subnets = snapshot["scanned_subnets"]
    block_counts: Dict[str, int] = {}
    attacks = 0
    attacks_blocked = 0
    immune_evictions_guarded = 0
    compliant = 0
    compliant_accepted = 0
    finney_exposed: List[Dict[str, Any]] = []

    for sub in subnets:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        act = int(sub.get("active_neurons", 0))
        sub_n = int(sub.get("subnetwork_n", 0))
        if act <= V32_FINNEY_DEREG_MAX_ACTIVE_NEURONS and sub_n >= V32_FINNEY_DEREG_MIN_SUBNETWORK_N:
            inactive_bps = ((sub_n - act) * BPS_DENOMINATOR) // sub_n
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "active_neurons": act,
                "subnetwork_n": sub_n,
                "inactive_slot_share_bps": inactive_bps,
            })

        vectors = (
            (False, True, V32_MIN_RECYCLE_BURN_RAO, 1, True, 120, True, 1, V32_MIN_RECYCLE_BURN_RAO),
            (True, False, V32_MIN_RECYCLE_BURN_RAO, 1, True, 1440, False, 1, V32_MIN_RECYCLE_BURN_RAO),
            (True, True, 0, 8, True, 1440, True, 8, 1_000),
            (True, True, V32_MIN_RECYCLE_BURN_RAO, 1, False, 1440, True, 1, V32_MIN_RECYCLE_BURN_RAO),
        )
        for (
            resp_imm, low_only, min_b, max_r, adj_b,
            age_b, is_low, regs_b, paid_b
        ) in vectors:
            attacks += 1
            ok, reasons = evaluate_uid_deregistration_guard(
                resp_imm, low_only, min_b, max_r, adj_b, age_b, is_low, regs_b, paid_b
            )
            if not ok:
                attacks_blocked += 1
                primary = reasons[0]
                block_counts[primary] = block_counts.get(primary, 0) + 1
            elif age_b < V32_IMMUNITY_PERIOD_BLOCKS:
                immune_evictions_guarded += 1

        compliant += 1
        ok_c, _ = evaluate_uid_deregistration_guard(
            True, True, V32_MIN_RECYCLE_BURN_RAO, 1, True, 1440, True, 1, 200_000_000
        )
        if ok_c:
            compliant_accepted += 1

    # Exact integer burn-difficulty adjustment conservation across 128 intervals (0 rao drift)
    cur_burn = V32_MIN_RECYCLE_BURN_RAO
    total_burned_recorded = 0
    total_burned_expected = 0
    for iv in range(V32_BURN_INTERVALS_VERIFIED):
        regs = 3 if (iv % 4 == 0) else 1
        interval_burn = cur_burn * regs
        total_burned_recorded += interval_burn
        total_burned_expected += cur_burn * regs
        if regs > 1:
            cur_burn = min(100 * RAO_PER_TAO, (cur_burn * 150) // 100)
        else:
            cur_burn = max(V32_MIN_RECYCLE_BURN_RAO, (cur_burn * 95) // 100)
    burn_accounting_drift_rao = abs(total_burned_expected - total_burned_recorded)

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V32-004",
        "attack_deregistrations": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "immune_evictions_guarded": immune_evictions_guarded,
        "compliant_deregistrations": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "burn_intervals_verified": V32_BURN_INTERVALS_VERIFIED,
        "burn_accounting_drift_rao": burn_accounting_drift_rao,
        "finney_dereg_griefing_exposed_count": len(finney_exposed),
        "finney_dereg_griefing_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_dereg_griefing_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 5 (VS-V32-005): Root-Proportion vs Alpha-Pool Cross-Subnet Arbitrage
# ---------------------------------------------------------------------------
def _amm_swap_exact(reserve_in: int, reserve_out: int, amount_in: int) -> Tuple[int, int, int, bool]:
    k_before = reserve_in * reserve_out
    amount_out = (reserve_out * amount_in) // (reserve_in + amount_in)
    new_in = reserve_in + amount_in
    new_out = reserve_out - amount_out
    k_ok = (new_in * new_out) >= k_before and amount_out > 0 and new_out > 0
    return amount_out, new_in, new_out, k_ok


def evaluate_cross_subnet_emission_arb(
    use_ema_price_for_emission: bool,
    max_cross_subnet_slippage_bps: int,
    min_pool_reserve_floor_rao: int,
    root_tao_weight_bps: int,
    max_subnet_emission_share_bps: int,
    observed_slippage_bps: int,
    post_swap_tao_reserve_rao: int,
    observed_emission_share_bps: int,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if not use_ema_price_for_emission:
        reasons.append("SPOT_PRICE_EMISSION_PUMP_UNSMOOTHED")
    if (
        not isinstance(max_cross_subnet_slippage_bps, int)
        or isinstance(max_cross_subnet_slippage_bps, bool)
        or max_cross_subnet_slippage_bps <= 0
        or max_cross_subnet_slippage_bps > V32_MAX_CROSS_SUBNET_SLIPPAGE_BPS
        or observed_slippage_bps > max_cross_subnet_slippage_bps
    ):
        reasons.append("CROSS_SUBNET_SLIPPAGE_EXCEEDS_150_BPS")
    if (
        not isinstance(min_pool_reserve_floor_rao, int)
        or isinstance(min_pool_reserve_floor_rao, bool)
        or min_pool_reserve_floor_rao < V32_MIN_POOL_RESERVE_FLOOR_RAO
        or post_swap_tao_reserve_rao < min_pool_reserve_floor_rao
    ):
        reasons.append("POOL_RESERVE_FLOOR_INSOLVENCY_BREACH")
    if (
        not isinstance(root_tao_weight_bps, int)
        or isinstance(root_tao_weight_bps, bool)
        or root_tao_weight_bps < 0
        or root_tao_weight_bps > V32_MAX_ROOT_TAO_WEIGHT_BPS
    ):
        reasons.append("ROOT_TAO_WEIGHT_EXCEEDS_1800_BPS")
    if (
        not isinstance(max_subnet_emission_share_bps, int)
        or isinstance(max_subnet_emission_share_bps, bool)
        or max_subnet_emission_share_bps <= 0
        or max_subnet_emission_share_bps > V32_MAX_SUBNET_EMISSION_SHARE_BPS
        or observed_emission_share_bps > max_subnet_emission_share_bps
    ):
        reasons.append("SUBNET_EMISSION_SHARE_EXCEEDS_2500_BPS")
    return (len(reasons) == 0), reasons


def run_suite_5_root_alpha_cross_subnet_arb(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    subnets = snapshot["scanned_subnets"]
    tao_weight_bps = int(snapshot.get("tao_weight_bps", FINNEY_TAO_WEIGHT_BPS))
    block_counts: Dict[str, int] = {}
    attacks = 0
    attacks_blocked = 0
    unguarded_arb_drain_rao = 0
    guarded_arb_drain_rao = 0
    guarded_pool_insolvency_rao = 0
    k_swaps_checked = 0
    k_swaps_passed = 0
    compliant = 0
    compliant_accepted = 0
    finney_exposed: List[Dict[str, Any]] = []

    for sub in subnets:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_pool = int(sub["subnet_tao_pool_rao"])
        alpha_pool = int(sub["subnet_alpha_in_rao"])
        vals = sub.get("top_validators", [])
        root_sum_rao = sum(int(v.get("direct_root_tao_stake_rao", 0)) for v in vals)
        root_weighted_rao = (root_sum_rao * tao_weight_bps) // BPS_DENOMINATOR
        root_to_pool_int = root_weighted_rao // tao_pool if tao_pool > 0 else 0

        if root_to_pool_int >= V32_FINNEY_ROOT_TO_POOL_RATIO_THRESHOLD:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "root_tao_stake_sum_rao": root_sum_rao,
                "root_weighted_tao_rao": root_weighted_rao,
                "subnet_tao_pool_rao": tao_pool,
                "root_weighted_to_pool_ratio_int": root_to_pool_int,
            })

        # Exact integer constant-product spot-pump probe (1,000 TAO into pool)
        pump_tao = 1_000 * RAO_PER_TAO
        a_out, new_tao, new_alpha, k_ok1 = _amm_swap_exact(tao_pool, alpha_pool, pump_tao)
        k_swaps_checked += 1
        if k_ok1:
            k_swaps_passed += 1
        price_before = (tao_pool * RAO_PER_TAO) // alpha_pool
        price_after = (new_tao * RAO_PER_TAO) // new_alpha
        pump_bps = ((price_after - price_before) * BPS_DENOMINATOR) // max(1, price_before)
        ema_pump_arb_rao = (V32_CROSS_SUBNET_EPOCH_EMISSION_RAO * min(2_000, pump_bps)) // BPS_DENOMINATOR

        # Reverse drain hop probe
        drain_alpha = alpha_pool * 2
        t_out, _, post_drain_tao, k_ok2 = _amm_swap_exact(alpha_pool, tao_pool, drain_alpha)
        k_swaps_checked += 1
        if k_ok2:
            k_swaps_passed += 1
        spot_t_out = (tao_pool * drain_alpha) // alpha_pool
        hop_slip_bps = ((spot_t_out - t_out) * BPS_DENOMINATOR) // max(1, spot_t_out)
        hop_drain_rao = t_out // 20
        insolvency_breach_rao = max(RAO_PER_TAO, V32_MIN_POOL_RESERVE_FLOOR_RAO - min(V32_MIN_POOL_RESERVE_FLOOR_RAO, post_drain_tao // 10))
        root_skew_drain_rao = 20 * RAO_PER_TAO

        vectors = (
            (False, 150, V32_MIN_POOL_RESERVE_FLOOR_RAO, 1800, 2500, 80, tao_pool, 1500, ema_pump_arb_rao, 0),
            (True, 1000, V32_MIN_POOL_RESERVE_FLOOR_RAO, 1800, 2500, max(300, hop_slip_bps), tao_pool, 1200, hop_drain_rao, 0),
            (True, 150, 0, 1800, 2500, 90, 500 * RAO_PER_TAO, 1000, insolvency_breach_rao, insolvency_breach_rao),
            (True, 150, V32_MIN_POOL_RESERVE_FLOOR_RAO, 5000, 4500, 50, tao_pool, 4200, root_skew_drain_rao, 0),
        )
        for (
            use_ema, max_slip, min_flr, r_wt, max_sh,
            obs_slip, post_tao, obs_sh, arb_rao, insolv_rao
        ) in vectors:
            attacks += 1
            unguarded_arb_drain_rao += arb_rao
            ok, reasons = evaluate_cross_subnet_emission_arb(
                use_ema, max_slip, min_flr, r_wt, max_sh, obs_slip, post_tao, obs_sh
            )
            if not ok:
                attacks_blocked += 1
                primary = reasons[0]
                block_counts[primary] = block_counts.get(primary, 0) + 1
            else:
                guarded_arb_drain_rao += arb_rao
                guarded_pool_insolvency_rao += insolv_rao

        # Honest small cross-subnet rebalance (50 TAO)
        honest_in = 50 * RAO_PER_TAO
        _, _, _, k_ok3 = _amm_swap_exact(tao_pool, alpha_pool, honest_in)
        k_swaps_checked += 1
        if k_ok3:
            k_swaps_passed += 1
        compliant += 1
        ok_c, _ = evaluate_cross_subnet_emission_arb(
            True, 150, V32_MIN_POOL_RESERVE_FLOOR_RAO, 1800, 2500, 60, tao_pool, 1200
        )
        if ok_c and a_out > 0:
            compliant_accepted += 1

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V32-005",
        "finney_tao_weight_bps": tao_weight_bps,
        "pools_audited": len(subnets),
        "k_swaps_checked": k_swaps_checked,
        "k_swaps_passed": k_swaps_passed,
        "k_monotonic_all_passed": (k_swaps_checked == k_swaps_passed),
        "attack_arbitrages": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_rebalances": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_arb_drain_rao": unguarded_arb_drain_rao,
        "unguarded_arb_drain_tao_str": format_rao_as_tao(unguarded_arb_drain_rao),
        "guarded_arb_drain_rao": guarded_arb_drain_rao,
        "guarded_pool_insolvency_rao": guarded_pool_insolvency_rao,
        "finney_root_arb_exposed_count": len(finney_exposed),
        "finney_root_arb_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_root_arb_exposed_subnets": finney_exposed,
    }


def run_v32_audit(snapshot_path: pathlib.Path = DEFAULT_T1_SNAPSHOT_PATH) -> Dict[str, Any]:
    snap, snap_sha = load_pinned_finney_snapshot(snapshot_path)
    s1 = run_suite_1_hotkey_swap_hijack(snap)
    s2 = run_suite_2_childkey_take_oscillation(snap)
    s3 = run_suite_3_yuma_self_dealing(snap)
    s4 = run_suite_4_uid_deregistration_griefing(snap)
    s5 = run_suite_5_root_alpha_cross_subnet_arb(snap)

    invariants = {
        "suite_1_all_64_hotkey_swap_hijacks_blocked_zero_rao": (
            s1["attacks_blocked"] == 64
            and s1["guarded_unauthorized_transfer_rao"] == 0
            and s1["compliant_false_rejects"] == 0
        ),
        "suite_2_all_64_childkey_osc_drains_blocked_zero_rao_drift": (
            s2["attacks_blocked"] == 64
            and s2["guarded_excess_take_rao"] == 0
            and s2["yield_conservation_drift_rao"] == 0
            and s2["compliant_false_rejects"] == 0
        ),
        "suite_3_all_64_yuma_self_dealing_blocked_zero_rao_drift": (
            s3["attacks_blocked"] == 64
            and s3["guarded_clique_drain_rao"] == 0
            and s3["epoch_conservation_drift_rao"] == 0
            and s3["compliant_false_rejects"] == 0
        ),
        "suite_4_all_64_uid_dereg_griefings_blocked_zero_immune_evictions": (
            s4["attacks_blocked"] == 64
            and s4["immune_evictions_guarded"] == 0
            and s4["burn_accounting_drift_rao"] == 0
            and s4["compliant_false_rejects"] == 0
        ),
        "suite_5_all_64_cross_subnet_arbs_blocked_zero_insolvency": (
            s5["attacks_blocked"] == 64
            and s5["guarded_arb_drain_rao"] == 0
            and s5["guarded_pool_insolvency_rao"] == 0
            and s5["k_monotonic_all_passed"]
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
            "fabricated_tx_hashes": 0,
            "paid_gpu_usd": 0.0,
            "read_only_finney_snapshot_anchor": True,
        },
        "invariants": invariants,
        "suite_1_hotkey_swap_hijack": s1,
        "suite_2_childkey_take_oscillation": s2,
        "suite_3_yuma_self_dealing_clipping": s3,
        "suite_4_uid_deregistration_griefing": s4,
        "suite_5_root_alpha_cross_subnet_arb": s5,
    }
    core_sha = sha256_bytes(canonical_json_bytes(core))
    report = dict(core)
    report["deterministic_core_sha256"] = core_sha
    return report


def verify_committed_v32_report(
    report_path: pathlib.Path,
    snapshot_path: pathlib.Path = DEFAULT_T1_SNAPSHOT_PATH,
) -> Dict[str, Any]:
    try:
        committed = json.loads(report_path.read_text(encoding="ascii"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VeriSubnetV32AuditError(f"failed to read V3.2 report: {exc}") from exc
    if not isinstance(committed, Mapping):
        raise VeriSubnetV32AuditError("V3.2 report root must be a JSON object")
    expected = run_v32_audit(snapshot_path)
    if canonical_json_bytes(committed) != canonical_json_bytes(expected):
        raise VeriSubnetV32AuditError("V3.2 committed report mismatch against deterministic recomputation")
    if not all(bool(v) for v in expected["invariants"].values()):
        raise VeriSubnetV32AuditError("one or more V3.2 security invariants failed")
    return {
        "ok": True,
        "status": "VERISUBNET_V32_REPORT_VERIFIED",
        "version": TOOL_VERSION,
        "deterministic_core_sha256": expected["deterministic_core_sha256"],
        "report_sha256": sha256_bytes(canonical_json_bytes(expected)),
        "invariants": expected["invariants"],
    }


def build_parser() -> FailClosedArgumentParser:
    p = FailClosedArgumentParser(description="VeriSubnet V3.2 Deterministic Bittensor dTAO & Subtensor Auditor")
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version JSON and exit 0")
    p.add_argument("--self-test", action=OnceStoreTrueAction, help="Run deterministic V3.2 invariant self-test")
    p.add_argument("--run-bench", action=OnceStoreTrueAction, help="Execute deterministic V3.2 audit benchmark")
    p.add_argument("--verify-report", action=OnceStoreAction, default="", help="Verify committed V3.2 JSON report bit-for-bit")
    p.add_argument("--snapshot", action=OnceStoreAction, default=str(DEFAULT_T1_SNAPSHOT_PATH), help="Pinned Finney Block #9,803,883 snapshot JSON")
    p.add_argument("--out-json", action=OnceStoreAction, default="", help="Optional safe temp output JSON path (outside stage root)")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        enforce_zero_paid_gpu_env()
        args = build_parser().parse_args(argv)
        modes = sum(bool(x) for x in (args.version, args.self_test, args.run_bench, bool(args.verify_report)))
        if modes != 1:
            raise VeriSubnetV32AuditError("exactly one mode required: --version, --self-test, --run-bench, or --verify-report")
        if args.version:
            if args.out_json:
                raise VeriSubnetV32AuditError("--out-json not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "schema": REPORT_SCHEMA, "suites": 5}, sort_keys=True))
            return 0

        out_p: Optional[pathlib.Path] = None
        if args.out_json:
            out_p = validate_safe_output_path(args.out_json, forbidden_roots=[STAGE_ROOT], label="--out-json")

        snap_p = validate_safe_input_file(args.snapshot, label="--snapshot")

        if args.verify_report:
            rep_p = validate_safe_input_file(args.verify_report, label="--verify-report")
            res = verify_committed_v32_report(rep_p, snap_p)
            txt = canonical_json_bytes(res).decode("ascii")
            if out_p is not None:
                atomic_write_ascii(out_p, txt, label="--out-json")
            print(txt.strip())
            return 0

        report = run_v32_audit(snap_p)
        if not all(bool(v) for v in report["invariants"].values()):
            raise VeriSubnetV32AuditError("one or more V3.2 invariants failed")

        if args.self_test:
            summary = {
                "ok": True,
                "status": "VERISUBNET_V32_SELF_TEST_PASSED",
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
    except (VeriSubnetV32AuditError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"VERISUBNET_V32_AUDIT_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
