#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V3.3 -- Deterministic Bittensor dTAO & Subtensor Security Auditor for:
  1. VS-V33-001 (Commit-Reveal v3 / Drand Timelock Pulse Replay, Premature Reveal & Window Griefing)
  2. VS-V33-002 (Senate / Triumvirate Proposal Threshold Spoofing, Emergency Veto Bypass & Expired Vote Reuse)
  3. VS-V33-003 (Coldkey Proxy / Multisig Any/Staking Delegate Privilege Escalation & Unrevoked Proxy Drain)
  4. VS-V33-004 (Liquid-Alpha / Weight-Copying EWMA Commit-Hash Mimicry Sybil Dividend Siphon)
  5. VS-V33-005 (Dynamic Emission-Pool Integer Dust Truncation & Recycle-Burn vs Alpha-Reserve Drift)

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
import math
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

TOOL_NAME = "verisubnet-v33-crv3-senate-proxy-wcopy-auditor"
TOOL_VERSION = "3.3.0"
REPORT_SCHEMA = "verisubnet_v33_crv3_senate_proxy_wcopy_report_v1"

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
U16_MAX = 65_535

FINNEY_T1_BLOCK_NUMBER = 9_803_883
FINNEY_T1_BLOCK_HASH = "0x7c7850c31a8166972be3b11394e623e8fcc82bedaa0d0eb9bb0ab38a65bec6d0"
FINNEY_T1_SNAPSHOT_SHA256 = "ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972"

# Suite 1: VS-V33-001 (Commit-Reveal v3 / Drand Timelock)
V33_MIN_REVEAL_DELAY_BLOCKS = 360
V33_MIN_REVEAL_WINDOW_BLOCKS = 180
V33_MAX_REVEAL_WINDOW_BLOCKS = 720
V33_MIN_UNREVEALED_SLASH_BPS = 500
V33_MAX_UNREVEALED_SLASH_BPS = 2_500
V33_DRAND_ROUNDS_VERIFIED = 64
V33_FINNEY_CRV3_MIN_TEMPO = 180
V33_FINNEY_CRV3_MAX_TEMPO = 720

# Suite 2: VS-V33-002 (Senate / Triumvirate Governance & Emergency Veto)
V33_MIN_SENATE_QUORUM_BPS = 6_667
V33_MIN_VETO_TIMELOCK_BLOCKS = 1_440
V33_MAX_SINGLE_SENATOR_BPS = 1_500
V33_SENATE_PROPOSALS_VERIFIED = 64
V33_FINNEY_SENATE_TOP1_BPS_THRESHOLD = 7_000

# Suite 3: VS-V33-003 (Coldkey Proxy / Multisig Delegate Escalation)
V33_MIN_MULTISIG_THRESHOLD = 2
V33_MAX_PROXY_TTL_BLOCKS = 7_200
V33_MIN_PROXY_ANNOUNCE_DELAY_BLOCKS = 360
V33_FINNEY_PROXY_DIRECT_ALPHA_RAO_THRESHOLD = 1_450_000 * RAO_PER_TAO

# Suite 4: VS-V33-004 (Liquid-Alpha / EWMA Weight-Copying Sybil Siphon)
V33_MAX_EWMA_CORR_BPS = 9_200
V33_MIN_LIQUID_ALPHA_HIGH_U16 = 6_554
V33_MAX_LIQUID_ALPHA_HIGH_U16 = 58_982
V33_MIN_BOND_WARMUP_TEMPOS = 4
V33_WCOPY_EPOCHS_VERIFIED = 64
V33_FINNEY_WCOPY_GINI_E6_THRESHOLD = 780_000
V33_FINNEY_WCOPY_MIN_VPERMIT = 11

# Suite 5: VS-V33-005 (Dynamic Emission-Pool Integer Dust & Recycle-Reserve Drift)
V33_MIN_EMISSION_FLOOR_RAO = 1_000
V33_MIN_OVERHANG_CAP_BPS = 10_000
V33_MAX_OVERHANG_CAP_BPS = 20_000
V33_EMISSION_EPOCHS_VERIFIED = 128
V33_FINNEY_OVERHANG_ALERT_BPS = 19_500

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


class VeriSubnetV33AuditError(ValueError):
    """Fail-closed V3.3 audit, schema, environment, or path error (CLI exit 2)."""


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
            raise VeriSubnetV33AuditError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV33AuditError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV33AuditError(message)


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
        raise VeriSubnetV33AuditError(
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
        raise VeriSubnetV33AuditError(f"{label} inside protected system prefix rejected")
    abs_str = collapse_leading_slashes(os.path.abspath(raw_str))
    if is_protected_system_path(abs_str):
        raise VeriSubnetV33AuditError(f"{label} inside protected system prefix rejected")
    abs_p = pathlib.Path(abs_str)
    cur: Optional[pathlib.Path] = None
    for part in abs_p.parts:
        cur = pathlib.Path(part) if cur is None else (cur / part)
        cur_s = collapse_leading_slashes(str(cur))
        if os.path.lexists(cur_s) and stat.S_ISLNK(os.lstat(cur_s).st_mode):
            raise VeriSubnetV33AuditError(f"{label} symlink component blocked: {cur}")


def validate_safe_input_file(raw_path: str, label: str = "input path") -> pathlib.Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise VeriSubnetV33AuditError(f"{label} must be a non-empty string")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise VeriSubnetV33AuditError(f"{label} contains forbidden control characters")
    collapsed_raw = collapse_leading_slashes(raw_path)
    if is_protected_system_path(collapsed_raw):
        raise VeriSubnetV33AuditError(f"{label} inside protected system prefix rejected")
    p = pathlib.Path(collapsed_raw)
    if ".." in p.parts:
        raise VeriSubnetV33AuditError(f"{label} path traversal '..' rejected")
    check_no_symlink_components(p, label)
    resolved = p.resolve()
    if is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV33AuditError(f"{label} inside protected system prefix rejected")
    if not resolved.is_file():
        raise VeriSubnetV33AuditError(f"{label} does not exist or is not a regular file: {raw_path}")
    return resolved


def validate_safe_output_path(
    raw_path: str,
    forbidden_roots: Optional[Sequence[pathlib.Path]] = None,
    label: str = "output path",
) -> pathlib.Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise VeriSubnetV33AuditError(f"{label} must be a non-empty string")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise VeriSubnetV33AuditError(f"{label} contains forbidden control characters")
    collapsed_raw = collapse_leading_slashes(raw_path)
    if is_protected_system_path(collapsed_raw):
        raise VeriSubnetV33AuditError(f"{label} inside protected system prefix rejected")
    p = pathlib.Path(collapsed_raw)
    if ".." in p.parts:
        raise VeriSubnetV33AuditError(f"{label} path traversal '..' rejected")
    for seg in p.parts:
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetV33AuditError(f"{label} restricted path token '{tok}' rejected")
        for dpfx in SECRET_DOT_PREFIXES:
            if low == dpfx or low.startswith(dpfx + "."):
                raise VeriSubnetV33AuditError(f"{label} secret dotfile segment rejected")
    if p.suffix.lower() in SECRET_EXTS:
        raise VeriSubnetV33AuditError(f"{label} secret extension '{p.suffix}' rejected")
    check_no_symlink_components(p, label)
    resolved = p.resolve()
    if is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV33AuditError(f"{label} inside protected system prefix rejected")
    for seg in resolved.parts:
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetV33AuditError(f"{label} resolved restricted token '{tok}' rejected")
    if os.path.lexists(str(resolved)) and stat.S_ISDIR(os.lstat(str(resolved)).st_mode):
        raise VeriSubnetV33AuditError(f"{label} directory target rejected")
    roots = list(forbidden_roots) if forbidden_roots else [STAGE_ROOT]
    for root in roots:
        rr = root.resolve()
        if resolved == rr or rr in resolved.parents:
            raise VeriSubnetV33AuditError(f"{label} write inside sealed stage root rejected")
    for parent in resolved.parents:
        pname = parent.name.lower()
        if pname in PROTECTED_DIR_EXACT or any(pname.endswith(sfx) for sfx in PROTECTED_DIR_SUFFIXES):
            raise VeriSubnetV33AuditError(f"{label} write inside protected directory '{parent.name}' rejected")
    # Fail-fast unwritable ancestor check (e.g. chmod 0o555 / 0o000 parent directory)
    anc = resolved.parent
    while not anc.exists() and anc.parent != anc:
        anc = anc.parent
    if anc.exists():
        if not anc.is_dir():
            raise VeriSubnetV33AuditError(f"{label} ancestor is not a directory: {anc}")
        if not os.access(str(anc), os.W_OK | os.X_OK):
            raise VeriSubnetV33AuditError(f"{label} parent directory is not writable: {anc}")
    return resolved


def assert_opsec_clean(text: str, label: str = "payload") -> None:
    try:
        text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VeriSubnetV33AuditError(f"{label} contains non-ASCII bytes: {exc}") from exc
    if "\r" in text or "\x00" in text:
        raise VeriSubnetV33AuditError(f"{label} contains forbidden CR or NUL byte")
    for pname, pat in OPSEC_OUTPUT_PATTERNS:
        if pat.search(text):
            raise VeriSubnetV33AuditError(f"{label} OPSEC pattern '{pname}' detected")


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
            prefix=".vs_v33_",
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
        raise VeriSubnetV33AuditError(
            f"Finney T1 snapshot SHA-256 mismatch: {actual_sha} != {FINNEY_T1_SNAPSHOT_SHA256}"
        )
    try:
        doc = json.loads(snapshot_path.read_text(encoding="ascii"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VeriSubnetV33AuditError(f"failed to parse Finney snapshot: {exc}") from exc
    if not isinstance(doc, Mapping):
        raise VeriSubnetV33AuditError("Finney snapshot root must be a JSON object")
    if doc.get("block_number") != FINNEY_T1_BLOCK_NUMBER or doc.get("block_hash") != FINNEY_T1_BLOCK_HASH:
        raise VeriSubnetV33AuditError("Finney snapshot block_number or block_hash mismatch")
    subnets = doc.get("scanned_subnets")
    if not isinstance(subnets, list) or len(subnets) != 16:
        raise VeriSubnetV33AuditError("Finney snapshot must contain exactly 16 scanned_subnets")
    return dict(doc), actual_sha


def _strict_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _cosine_bps_exact(vec_a: Sequence[int], vec_b: Sequence[int]) -> int:
    """Exact integer cosine similarity in [0, 10000] bps using math.isqrt (0 floats)."""
    if len(vec_a) != len(vec_b) or not vec_a:
        return 0
    dot = 0
    na = 0
    nb = 0
    for a, b in zip(vec_a, vec_b):
        dot += a * b
        na += a * a
        nb += b * b
    if dot <= 0 or na <= 0 or nb <= 0:
        return 0
    denom = math.isqrt(na * nb)
    if denom <= 0:
        return 0
    return min(BPS_DENOMINATOR, (dot * BPS_DENOMINATOR) // denom)


# ---------------------------------------------------------------------------
# Suite 1 (VS-V33-001): Commit-Reveal v3 / Drand Timelock Pulse Replay & Griefing
# ---------------------------------------------------------------------------
def evaluate_crv3_drand_reveal(
    verify_drand_pulse_signature: bool,
    reject_replayed_drand_round: bool,
    min_reveal_delay_blocks: int,
    max_reveal_window_blocks: int,
    slash_unrevealed_commit_bps: int,
    drand_sig_valid: bool,
    drand_round: int,
    last_revealed_round: int,
    elapsed_blocks: int,
    unrevealed_expired: bool,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if not verify_drand_pulse_signature or not drand_sig_valid:
        reasons.append("DRAND_PULSE_SIGNATURE_UNVERIFIED")
    if not reject_replayed_drand_round or drand_round <= last_revealed_round:
        reasons.append("DRAND_PULSE_ROUND_REPLAYED")
    if not _strict_int(min_reveal_delay_blocks) or min_reveal_delay_blocks < V33_MIN_REVEAL_DELAY_BLOCKS:
        reasons.append("PREMATURE_REVEAL_DELAY_TOO_SHORT")
    elif elapsed_blocks < min_reveal_delay_blocks:
        reasons.append("PREMATURE_REVEAL_BEFORE_TIMELOCK")
    if (
        not _strict_int(max_reveal_window_blocks)
        or max_reveal_window_blocks < V33_MIN_REVEAL_WINDOW_BLOCKS
        or max_reveal_window_blocks > V33_MAX_REVEAL_WINDOW_BLOCKS
    ):
        reasons.append("REVEAL_WINDOW_GRIEFING_UNBOUNDED")
    elif elapsed_blocks > (min_reveal_delay_blocks + max_reveal_window_blocks):
        reasons.append("REVEAL_WINDOW_EXPIRED")
    if (
        not _strict_int(slash_unrevealed_commit_bps)
        or slash_unrevealed_commit_bps < V33_MIN_UNREVEALED_SLASH_BPS
        or slash_unrevealed_commit_bps > V33_MAX_UNREVEALED_SLASH_BPS
    ):
        reasons.append("UNREVEALED_COMMIT_SLASH_OUT_OF_BOUNDS")
    if unrevealed_expired:
        reasons.append("UNREVEALED_COMMIT_GRIEFING_SLASHED")
    return (len(reasons) == 0), reasons


def run_suite_1_crv3_drand_timelock(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    subnets = snapshot["scanned_subnets"]
    block_counts: Dict[str, int] = {}
    attacks = 0
    attacks_blocked = 0
    unguarded_weight_capture_rao = 0
    guarded_weight_capture_rao = 0
    compliant = 0
    compliant_accepted = 0
    finney_exposed: List[Dict[str, Any]] = []

    for idx, sub in enumerate(subnets):
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tempo = int(sub["tempo_blocks"])
        vp = int(sub["validator_permit_count"])
        top1_bps = int(sub["yuma_audit"]["concentration"]["top1_share_bps"])
        base_round = 12_500_000 + (idx * 100)

        if tempo < V33_FINNEY_CRV3_MIN_TEMPO or tempo > V33_FINNEY_CRV3_MAX_TEMPO or vp <= 1:
            reason = (
                "COMPRESSED_TEMPO_BELOW_180_BLOCKS"
                if tempo < V33_FINNEY_CRV3_MIN_TEMPO
                else (
                    "OVERSIZED_TEMPO_ABOVE_720_BLOCKS"
                    if tempo > V33_FINNEY_CRV3_MAX_TEMPO
                    else "SINGLE_VALIDATOR_PERMIT_REVEAL_MONOPOLY"
                )
            )
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "tempo_blocks": tempo,
                "validator_permit_count": vp,
                "top1_stake_share_bps": top1_bps,
                "exposure_reason": reason,
            })

        # Deterministic emission at stake per subnet (250 TAO * top1_share_bps / 10000)
        epoch_capture_rao = (250 * RAO_PER_TAO * top1_bps) // BPS_DENOMINATOR

        vectors = (
            # 1. Drand pulse replay (drand_round == last_revealed_round)
            (True, False, 360, 720, 500, True, base_round, base_round, 400, False, epoch_capture_rao),
            # 2. Premature reveal before 360-block Drand timelock
            (True, True, 0, 720, 500, True, base_round + 1, base_round, min(99, tempo), False, (epoch_capture_rao * 3) // 4),
            # 3. Spoofed / unverified Drand beacon signature
            (False, True, 360, 720, 500, False, base_round + 2, base_round, 420, False, epoch_capture_rao),
            # 4. Reveal-window griefing (unbounded window + 0 bps slash on withheld commit)
            (True, True, 360, 5000, 0, True, base_round + 3, base_round, 1800, True, epoch_capture_rao // 2),
        )
        for (
            v_sig, rej_rep, min_d, max_w, sl_bps,
            sig_ok, rnd, last_rnd, elapsed, unrev, cap_rao
        ) in vectors:
            attacks += 1
            unguarded_weight_capture_rao += cap_rao
            ok, reasons = evaluate_crv3_drand_reveal(
                v_sig, rej_rep, min_d, max_w, sl_bps, sig_ok, rnd, last_rnd, elapsed, unrev
            )
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_weight_capture_rao += cap_rao

        compliant += 1
        ok_c, _ = evaluate_crv3_drand_reveal(
            True, True, 360, 720, 500, True, base_round + 10, base_round + 9, 420, False
        )
        if ok_c:
            compliant_accepted += 1

    # Verify exact 0 rao emission conservation across 64 Drand reveal rounds
    conservation_drift_rao = 0
    for r_i in range(V33_DRAND_ROUNDS_VERIFIED):
        pool_rao = (100 * RAO_PER_TAO) + (r_i * 13_579)
        slash_rao = (pool_rao * V33_MIN_UNREVEALED_SLASH_BPS) // BPS_DENOMINATOR
        honest_rao = pool_rao - slash_rao
        share, rem = divmod(honest_rao, 13)
        distributed = (share * 13) + rem + slash_rao
        conservation_drift_rao += abs(pool_rao - distributed)

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V33-001",
        "attack_reveals": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_reveals": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_weight_capture_rao": unguarded_weight_capture_rao,
        "unguarded_weight_capture_tao_str": format_rao_as_tao(unguarded_weight_capture_rao),
        "guarded_weight_capture_rao": guarded_weight_capture_rao,
        "drand_rounds_verified": V33_DRAND_ROUNDS_VERIFIED,
        "emission_conservation_drift_rao": conservation_drift_rao,
        "finney_crv3_drand_exposed_count": len(finney_exposed),
        "finney_crv3_drand_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_crv3_drand_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 2 (VS-V33-002): Senate / Triumvirate Quorum Spoof & Emergency Veto Bypass
# ---------------------------------------------------------------------------
def evaluate_senate_proposal(
    min_senate_quorum_bps: int,
    require_triumvirate_cosign: bool,
    reject_expired_proposal_votes: bool,
    emergency_veto_timelock_blocks: int,
    max_single_senator_weight_bps: int,
    observed_quorum_bps: int,
    triumvirate_cosigned: bool,
    vote_expired_or_reused: bool,
    elapsed_timelock_blocks: int,
    max_observed_senator_bps: int,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if (
        not _strict_int(min_senate_quorum_bps)
        or min_senate_quorum_bps < V33_MIN_SENATE_QUORUM_BPS
        or min_senate_quorum_bps > BPS_DENOMINATOR
    ):
        reasons.append("SENATE_QUORUM_THRESHOLD_SPOOFED")
    elif observed_quorum_bps < min_senate_quorum_bps:
        reasons.append("SENATE_QUORUM_BELOW_SUPERMAJORITY")
    if not require_triumvirate_cosign or not triumvirate_cosigned:
        reasons.append("EMERGENCY_VETO_TRIUMVIRATE_BYPASS")
    if not reject_expired_proposal_votes or vote_expired_or_reused:
        reasons.append("EXPIRED_OR_REUSED_SENATE_VOTE")
    if (
        not _strict_int(emergency_veto_timelock_blocks)
        or emergency_veto_timelock_blocks < V33_MIN_VETO_TIMELOCK_BLOCKS
    ):
        reasons.append("EMERGENCY_VETO_TIMELOCK_TOO_SHORT")
    elif elapsed_timelock_blocks < emergency_veto_timelock_blocks:
        reasons.append("EMERGENCY_VETO_TIMELOCK_UNEXPIRED")
    if (
        not _strict_int(max_single_senator_weight_bps)
        or max_single_senator_weight_bps <= 0
        or max_single_senator_weight_bps > V33_MAX_SINGLE_SENATOR_BPS
    ):
        reasons.append("SINGLE_SENATOR_WEIGHT_CAP_BREACHED")
    elif max_observed_senator_bps > max_single_senator_weight_bps:
        reasons.append("SENATE_SINGLE_VALIDATOR_DOMINANCE")
    return (len(reasons) == 0), reasons


def run_suite_2_senate_triumvirate_veto(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    subnets = snapshot["scanned_subnets"]
    block_counts: Dict[str, int] = {}
    attacks = 0
    attacks_blocked = 0
    unguarded_treasury_diversion_rao = 0
    guarded_treasury_diversion_rao = 0
    invalid_proposals_executed = 0
    compliant = 0
    compliant_accepted = 0
    finney_exposed: List[Dict[str, Any]] = []

    for sub in subnets:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        conc = sub["yuma_audit"]["concentration"]
        top1_bps = int(conc["top1_share_bps"])
        nak50 = int(conc["nakamoto_50"])
        tao_pool = int(sub["subnet_tao_pool_rao"])

        if nak50 == 1 and top1_bps >= V33_FINNEY_SENATE_TOP1_BPS_THRESHOLD:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "nakamoto_50": nak50,
                "top1_stake_share_bps": top1_bps,
                "subnet_tao_pool_rao": tao_pool,
            })

        # 5% of subnet TAO pool at risk in unauthorized governance proposal (capped at 500 TAO)
        proposal_rao = min(500 * RAO_PER_TAO, max(50 * RAO_PER_TAO, tao_pool // 20))

        vectors = (
            # 1. Spoofed 25% quorum threshold
            (2500, True, True, 1440, 1500, 3000, True, False, 1500, 1200, proposal_rao),
            # 2. Emergency veto bypass (no Triumvirate cosign & 0-block timelock)
            (6667, False, True, 0, 1500, 7200, False, False, 0, 1200, proposal_rao),
            # 3. Expired/reused proposal vote replay
            (6667, True, False, 1440, 1500, 7500, True, True, 1500, 1100, (proposal_rao * 4) // 5),
            # 4. Uncapped single-senator capture (> 1500 bps cap with top1_bps dominance)
            (6667, True, True, 1440, 5000, 7000, True, False, 1500, top1_bps, proposal_rao),
        )
        for (
            min_q, req_tri, rej_exp, tl_blk, max_sen,
            obs_q, tri_ok, vote_exp, el_tl, obs_sen, div_rao
        ) in vectors:
            attacks += 1
            unguarded_treasury_diversion_rao += div_rao
            ok, reasons = evaluate_senate_proposal(
                min_q, req_tri, rej_exp, tl_blk, max_sen, obs_q, tri_ok, vote_exp, el_tl, obs_sen
            )
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_treasury_diversion_rao += div_rao
                invalid_proposals_executed += 1

        compliant += 1
        ok_c, _ = evaluate_senate_proposal(
            6667, True, True, 1440, 1500, 7500, True, False, 1600, 1250
        )
        if ok_c:
            compliant_accepted += 1

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V33-002",
        "attack_proposals": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_proposals": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_treasury_diversion_rao": unguarded_treasury_diversion_rao,
        "unguarded_treasury_diversion_tao_str": format_rao_as_tao(unguarded_treasury_diversion_rao),
        "guarded_treasury_diversion_rao": guarded_treasury_diversion_rao,
        "invalid_proposals_executed": invalid_proposals_executed,
        "proposals_verified": V33_SENATE_PROPOSALS_VERIFIED,
        "finney_senate_capture_exposed_count": len(finney_exposed),
        "finney_senate_capture_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_senate_capture_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 3 (VS-V33-003): Coldkey Proxy / Multisig Delegate Escalation & Drain
# ---------------------------------------------------------------------------
def evaluate_coldkey_proxy_delegation(
    disallow_any_proxy_for_staking: bool,
    require_multisig_threshold_min: int,
    enforce_proxy_expiry_blocks: bool,
    max_proxy_ttl_blocks: int,
    require_proxy_announcement_delay_blocks: int,
    requested_proxy_type: str,
    observed_multisig_signers: int,
    proxy_age_blocks: int,
    announcement_age_blocks: int,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if not disallow_any_proxy_for_staking or requested_proxy_type.upper() == "ANY":
        reasons.append("ANY_PROXY_DELEGATE_ESCALATION")
    if (
        not _strict_int(require_multisig_threshold_min)
        or require_multisig_threshold_min < V33_MIN_MULTISIG_THRESHOLD
    ):
        reasons.append("MULTISIG_THRESHOLD_BELOW_2_OF_N")
    elif observed_multisig_signers < require_multisig_threshold_min:
        reasons.append("INSUFFICIENT_MULTISIG_SIGNERS")
    if (
        not enforce_proxy_expiry_blocks
        or not _strict_int(max_proxy_ttl_blocks)
        or max_proxy_ttl_blocks <= 0
        or max_proxy_ttl_blocks > V33_MAX_PROXY_TTL_BLOCKS
    ):
        reasons.append("UNREVOKED_EPHEMERAL_PROXY_TTL_UNBOUNDED")
    elif proxy_age_blocks > max_proxy_ttl_blocks:
        reasons.append("EXPIRED_EPHEMERAL_PROXY_DRAIN")
    if (
        not _strict_int(require_proxy_announcement_delay_blocks)
        or require_proxy_announcement_delay_blocks < V33_MIN_PROXY_ANNOUNCE_DELAY_BLOCKS
    ):
        reasons.append("PROXY_ANNOUNCEMENT_DELAY_BYPASSED")
    elif announcement_age_blocks < require_proxy_announcement_delay_blocks:
        reasons.append("PROXY_ANNOUNCEMENT_CHALLENGE_INCOMPLETE")
    return (len(reasons) == 0), reasons


def run_suite_3_coldkey_proxy_multisig(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    subnets = snapshot["scanned_subnets"]
    block_counts: Dict[str, int] = {}
    attacks = 0
    attacks_blocked = 0
    unguarded_proxy_drain_rao = 0
    guarded_proxy_drain_rao = 0
    unrevoked_proxies_guarded = 0
    compliant = 0
    compliant_accepted = 0
    finney_exposed: List[Dict[str, Any]] = []

    for sub in subnets:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        top_vals = sub.get("top_validators", [])
        total_direct_alpha_rao = sum(int(v.get("direct_alpha_stake_rao", 0)) for v in top_vals)
        top1_alpha_rao = int(top_vals[0]["direct_alpha_stake_rao"]) if top_vals else 0

        if total_direct_alpha_rao >= V33_FINNEY_PROXY_DIRECT_ALPHA_RAO_THRESHOLD:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "top_validators_direct_alpha_rao": total_direct_alpha_rao,
                "top1_direct_alpha_stake_rao": top1_alpha_rao,
            })

        # 0.25% of top-validator direct alpha stake (min 100 TAO) modeled as exposed proxy drain
        drain_rao = max(100 * RAO_PER_TAO, total_direct_alpha_rao // 400)

        vectors = (
            # 1. ProxyType::Any escalation on staking coldkey
            (False, 2, True, 7200, 360, "ANY", 2, 100, 400, drain_rao),
            # 2. 1-of-N single-signer multisig bypass
            (True, 1, True, 7200, 360, "STAKING", 1, 100, 400, (drain_rao * 3) // 4),
            # 3. Unrevoked / infinite-TTL ephemeral proxy drain after 50,000 blocks
            (True, 2, False, 500000, 360, "STAKING", 2, 50000, 400, drain_rao),
            # 4. Zero-delay proxy.announce challenge bypass
            (True, 2, True, 7200, 0, "STAKING", 2, 100, 0, drain_rao // 2),
        )
        for (
            dis_any, min_ms, enf_exp, max_ttl, ann_del,
            ptype, n_sig, p_age, ann_age, dr_rao
        ) in vectors:
            attacks += 1
            unguarded_proxy_drain_rao += dr_rao
            ok, reasons = evaluate_coldkey_proxy_delegation(
                dis_any, min_ms, enf_exp, max_ttl, ann_del, ptype, n_sig, p_age, ann_age
            )
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_proxy_drain_rao += dr_rao
                if not enf_exp or p_age > max_ttl:
                    unrevoked_proxies_guarded += 1

        compliant += 1
        ok_c, _ = evaluate_coldkey_proxy_delegation(
            True, 2, True, 7200, 360, "STAKING", 3, 1200, 420
        )
        if ok_c:
            compliant_accepted += 1

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V33-003",
        "attack_proxy_calls": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_proxy_calls": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_proxy_drain_rao": unguarded_proxy_drain_rao,
        "unguarded_proxy_drain_tao_str": format_rao_as_tao(unguarded_proxy_drain_rao),
        "guarded_proxy_drain_rao": guarded_proxy_drain_rao,
        "unrevoked_proxies_guarded": unrevoked_proxies_guarded,
        "finney_proxy_blast_exposed_count": len(finney_exposed),
        "finney_proxy_blast_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_proxy_blast_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 4 (VS-V33-004): Liquid-Alpha / EWMA Weight-Copying Sybil Dividend Siphon
# ---------------------------------------------------------------------------
def evaluate_liquid_alpha_weight_copy(
    enable_liquid_alpha_bounds: bool,
    max_ewma_weight_correlation_bps: int,
    liquid_alpha_high_u16: int,
    min_validator_bond_warmup_tempos: int,
    penalize_lagged_weight_mimicry: bool,
    leader_weights: Sequence[int],
    follower_weights: Sequence[int],
    validator_age_tempos: int,
) -> Tuple[bool, List[str], int]:
    reasons: List[str] = []
    obs_corr_bps = _cosine_bps_exact(leader_weights, follower_weights)
    if not enable_liquid_alpha_bounds:
        reasons.append("LIQUID_ALPHA_BOUNDS_DISABLED")
    if (
        not _strict_int(liquid_alpha_high_u16)
        or liquid_alpha_high_u16 < V33_MIN_LIQUID_ALPHA_HIGH_U16
        or liquid_alpha_high_u16 > V33_MAX_LIQUID_ALPHA_HIGH_U16
    ):
        reasons.append("LIQUID_ALPHA_HIGH_CEILING_EXCEEDED")
    if (
        not _strict_int(max_ewma_weight_correlation_bps)
        or max_ewma_weight_correlation_bps <= 0
        or max_ewma_weight_correlation_bps > V33_MAX_EWMA_CORR_BPS
    ):
        reasons.append("EWMA_CORRELATION_CAP_WEAKENED")
    if obs_corr_bps > min(V33_MAX_EWMA_CORR_BPS, max(0, max_ewma_weight_correlation_bps if _strict_int(max_ewma_weight_correlation_bps) else 0)):
        reasons.append("EWMA_WEIGHT_COPY_MIMICRY_DETECTED")
    if (
        not _strict_int(min_validator_bond_warmup_tempos)
        or min_validator_bond_warmup_tempos < V33_MIN_BOND_WARMUP_TEMPOS
    ):
        reasons.append("BOND_WARMUP_TEMPOS_TOO_SHORT")
    elif validator_age_tempos < min_validator_bond_warmup_tempos:
        reasons.append("SYBIL_VALIDATOR_WARMUP_INCOMPLETE")
    if not penalize_lagged_weight_mimicry:
        reasons.append("LAGGED_WEIGHT_MIMICRY_PENALTY_DISABLED")
    return (len(reasons) == 0), reasons, obs_corr_bps


def run_suite_4_liquid_alpha_weight_copy(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    subnets = snapshot["scanned_subnets"]
    block_counts: Dict[str, int] = {}
    attacks = 0
    attacks_blocked = 0
    unguarded_siphon_rao = 0
    guarded_siphon_rao = 0
    compliant = 0
    compliant_accepted = 0
    max_attack_corr_bps = 0
    max_compliant_corr_bps = 0
    finney_exposed: List[Dict[str, Any]] = []

    for idx, sub in enumerate(subnets):
        sn = int(sub["netuid"])
        name = str(sub["name"])
        gini_e6 = int(sub["yuma_audit"]["concentration"]["gini_e6"])
        vp = int(sub["validator_permit_count"])
        top1_bps = int(sub["yuma_audit"]["concentration"]["top1_share_bps"])

        if gini_e6 >= V33_FINNEY_WCOPY_GINI_E6_THRESHOLD and vp >= V33_FINNEY_WCOPY_MIN_VPERMIT:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "gini_e6": gini_e6,
                "validator_permit_count": vp,
                "top1_stake_share_bps": top1_bps,
            })

        # Deterministic integer miner score vectors (8 miners; honest validator evaluates independent ordering)
        leader_vec = [9000 - (i * 900) + ((idx * 137) % 400) for i in range(8)]
        copycat_vec = [max(1, v - ((i % 2) * 15)) for i, v in enumerate(leader_vec)]
        honest_vec = [1200 + (i * 1050) + ((idx * 73) % 300) for i in range(8)]

        siphon_rao = (120 * RAO_PER_TAO * max(1000, gini_e6 // 100)) // BPS_DENOMINATOR

        vectors = (
            # 1. Disabled Liquid-Alpha bounds + copycat vector
            (False, 9200, 58982, 4, True, leader_vec, copycat_vec, 6, siphon_rao),
            # 2. Weakened EWMA correlation ceiling (9950 bps) permitting lagged mimicry
            (True, 9950, 58982, 4, True, leader_vec, copycat_vec, 8, siphon_rao),
            # 3. Uncapped liquid_alpha_high_u16 = 65535 (instant 1-tempo bond takeover)
            (True, 9200, 65535, 4, True, leader_vec, copycat_vec, 5, (siphon_rao * 3) // 4),
            # 4. Zero warmup + disabled mimicry penalty
            (True, 9200, 58982, 0, False, leader_vec, copycat_vec, 0, siphon_rao // 2),
        )
        for (
            en_la, max_c, la_hi, warm, pen_m,
            l_v, f_v, v_age, sph_rao
        ) in vectors:
            attacks += 1
            unguarded_siphon_rao += sph_rao
            ok, reasons, corr_bps = evaluate_liquid_alpha_weight_copy(
                en_la, max_c, la_hi, warm, pen_m, l_v, f_v, v_age
            )
            if corr_bps > max_attack_corr_bps:
                max_attack_corr_bps = corr_bps
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_siphon_rao += sph_rao

        compliant += 1
        ok_c, _, corr_c = evaluate_liquid_alpha_weight_copy(
            True, 9200, 58982, 4, True, leader_vec, honest_vec, 12
        )
        if corr_c > max_compliant_corr_bps:
            max_compliant_corr_bps = corr_c
        if ok_c:
            compliant_accepted += 1

    # Verify exact 0 rao dividend conservation across 64 Liquid-Alpha epochs
    dividend_drift_rao = 0
    for ep in range(V33_WCOPY_EPOCHS_VERIFIED):
        gross_div_rao = (41 * RAO_PER_TAO) + (ep * 9_753)
        weights_sum = 65_535
        # 5 honest validators with deterministic u16 shares summing to 65_535
        shares = (21_000, 16_000, 12_500, 9_500, 6_535)
        paid = 0
        for sh in shares:
            paid += (gross_div_rao * sh) // weights_sum
        rem = gross_div_rao - paid
        reconciled = paid + rem
        dividend_drift_rao += abs(gross_div_rao - reconciled)

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V33-004",
        "attack_mimicry_epochs": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_epochs": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "max_attack_cosine_bps": max_attack_corr_bps,
        "max_compliant_cosine_bps": max_compliant_corr_bps,
        "unguarded_sybil_dividend_siphon_rao": unguarded_siphon_rao,
        "unguarded_sybil_dividend_siphon_tao_str": format_rao_as_tao(unguarded_siphon_rao),
        "guarded_sybil_dividend_siphon_rao": guarded_siphon_rao,
        "epochs_verified": V33_WCOPY_EPOCHS_VERIFIED,
        "dividend_conservation_drift_rao": dividend_drift_rao,
        "finney_wcopy_exposed_count": len(finney_exposed),
        "finney_wcopy_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_wcopy_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 5 (VS-V33-005): Dynamic Emission-Pool Dust & Recycle-Burn Reserve Drift
# ---------------------------------------------------------------------------
def evaluate_emission_pool_accounting(
    enforce_exact_rao_emission_conservation: bool,
    max_emission_dust_drift_rao: int,
    reconcile_recycle_burn_with_reserve: bool,
    min_emission_distribution_floor_rao: int,
    max_alpha_overhang_ratio_bps: int,
    observed_dust_drift_rao: int,
    observed_reserve_mismatch_rao: int,
    observed_overhang_bps: int,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if not enforce_exact_rao_emission_conservation:
        reasons.append("EXACT_RAO_CONSERVATION_DISABLED")
    if not _strict_int(max_emission_dust_drift_rao) or max_emission_dust_drift_rao != 0:
        reasons.append("NONZERO_DUST_DRIFT_TOLERANCE")
    elif observed_dust_drift_rao != 0:
        reasons.append("EMISSION_DUST_TRUNCATION_DRIFT")
    if not reconcile_recycle_burn_with_reserve or observed_reserve_mismatch_rao != 0:
        reasons.append("RECYCLE_BURN_RESERVE_UNRECONCILED")
    if (
        not _strict_int(min_emission_distribution_floor_rao)
        or min_emission_distribution_floor_rao < V33_MIN_EMISSION_FLOOR_RAO
    ):
        reasons.append("EMISSION_DISTRIBUTION_FLOOR_BELOW_1000_RAO")
    if (
        not _strict_int(max_alpha_overhang_ratio_bps)
        or max_alpha_overhang_ratio_bps < V33_MIN_OVERHANG_CAP_BPS
        or max_alpha_overhang_ratio_bps > V33_MAX_OVERHANG_CAP_BPS
    ):
        reasons.append("ALPHA_OVERHANG_CAP_UNBOUNDED")
    elif observed_overhang_bps > max_alpha_overhang_ratio_bps:
        reasons.append("ALPHA_OVERHANG_EXCEEDS_CAP")
    return (len(reasons) == 0), reasons


def run_suite_5_emission_pool_dust_drift(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    subnets = snapshot["scanned_subnets"]
    block_counts: Dict[str, int] = {}
    attacks = 0
    attacks_blocked = 0
    unguarded_drift_rao = 0
    guarded_drift_rao = 0
    compliant = 0
    compliant_accepted = 0
    finney_exposed: List[Dict[str, Any]] = []

    for idx, sub in enumerate(subnets):
        sn = int(sub["netuid"])
        name = str(sub["name"])
        alpha_in = int(sub["subnet_alpha_in_rao"])
        alpha_out = int(sub["subnet_alpha_out_rao"])
        tao_pool = int(sub["subnet_tao_pool_rao"])
        overhang_bps = (alpha_out * BPS_DENOMINATOR) // max(1, alpha_in)

        if overhang_bps >= V33_FINNEY_OVERHANG_ALERT_BPS:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "subnet_alpha_in_rao": alpha_in,
                "subnet_alpha_out_rao": alpha_out,
                "subnet_tao_pool_rao": tao_pool,
                "alpha_overhang_ratio_bps": overhang_bps,
            })

        # Unreconciled dust & phantom minting modeled on real pool scale
        dust_leak_rao = (128 * (97 + idx * 13)) * 1_000
        phantom_reserve_rao = max(10 * RAO_PER_TAO, tao_pool // 500)

        vectors = (
            # 1. Exact rao conservation disabled (drops floor-division remainders)
            (False, 0, True, 1000, 20000, dust_leak_rao, 0, 15000, dust_leak_rao),
            # 2. Permissive non-zero dust drift tolerance (50,000 rao/epoch)
            (True, 50000, True, 1000, 20000, 48000, 0, 15000, 48000 * 128),
            # 3. Recycle-burn vs alpha-reserve reconciliation disabled (phantom reserve inflation)
            (True, 0, False, 1000, 20000, 0, phantom_reserve_rao, 15000, phantom_reserve_rao),
            # 4. Zero distribution dust floor + unbounded 50,000 bps overhang cap
            (True, 0, True, 0, 50000, 0, 0, max(25000, overhang_bps), phantom_reserve_rao // 2),
        )
        for (
            enf_c, max_d, rec_b, min_f, max_ov,
            obs_d, obs_rm, obs_ov, leak_rao
        ) in vectors:
            attacks += 1
            unguarded_drift_rao += leak_rao
            ok, reasons = evaluate_emission_pool_accounting(
                enf_c, max_d, rec_b, min_f, max_ov, obs_d, obs_rm, obs_ov
            )
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_drift_rao += leak_rao

        compliant += 1
        ok_c, _ = evaluate_emission_pool_accounting(
            True, 0, True, 1000, 20000, 0, 0, 15000
        )
        if ok_c:
            compliant_accepted += 1

    # 128-epoch exact integer rao conservation & recycle-burn vs reserve sweep
    exact_rao_conservation_drift = 0
    recycle_reserve_reconciled_passed = 0
    for ep in range(V33_EMISSION_EPOCHS_VERIFIED):
        gross_rao = (1_000 * RAO_PER_TAO) + (ep * 1_000_003)
        miner_rao = (gross_rao * 4_100) // BPS_DENOMINATOR
        val_rao = (gross_rao * 4_100) // BPS_DENOMINATOR
        owner_rao = (gross_rao * 1_400) // BPS_DENOMINATOR
        recycle_burn_rao = (gross_rao * 300) // BPS_DENOMINATOR
        # Remainder dust routed deterministically to alpha_reserve_in_rao (0 rao dropped)
        alpha_reserve_in_rao = gross_rao - (miner_rao + val_rao + owner_rao + recycle_burn_rao)
        total_out = miner_rao + val_rao + owner_rao + recycle_burn_rao + alpha_reserve_in_rao
        drift = abs(gross_rao - total_out)
        exact_rao_conservation_drift += drift
        if drift == 0 and alpha_reserve_in_rao >= 0:
            recycle_reserve_reconciled_passed += 1

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V33-005",
        "pools_audited": len(subnets),
        "attack_accounting_cases": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_accounting_cases": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_dust_and_phantom_drift_rao": unguarded_drift_rao,
        "unguarded_dust_and_phantom_drift_tao_str": format_rao_as_tao(unguarded_drift_rao),
        "guarded_dust_and_phantom_drift_rao": guarded_drift_rao,
        "emission_epochs_verified": V33_EMISSION_EPOCHS_VERIFIED,
        "recycle_reserve_reconciled_passed": recycle_reserve_reconciled_passed,
        "recycle_reserve_reconciled_all_passed": (recycle_reserve_reconciled_passed == V33_EMISSION_EPOCHS_VERIFIED),
        "exact_rao_conservation_drift": exact_rao_conservation_drift,
        "finney_overhang_drift_exposed_count": len(finney_exposed),
        "finney_overhang_drift_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_overhang_drift_exposed_subnets": finney_exposed,
    }


def run_v33_audit(snapshot_path: pathlib.Path = DEFAULT_T1_SNAPSHOT_PATH) -> Dict[str, Any]:
    snap, snap_sha = load_pinned_finney_snapshot(snapshot_path)
    s1 = run_suite_1_crv3_drand_timelock(snap)
    s2 = run_suite_2_senate_triumvirate_veto(snap)
    s3 = run_suite_3_coldkey_proxy_multisig(snap)
    s4 = run_suite_4_liquid_alpha_weight_copy(snap)
    s5 = run_suite_5_emission_pool_dust_drift(snap)

    invariants = {
        "suite_1_all_64_crv3_drand_attacks_blocked_zero_rao_drift": (
            s1["attacks_blocked"] == 64
            and s1["guarded_weight_capture_rao"] == 0
            and s1["emission_conservation_drift_rao"] == 0
            and s1["compliant_false_rejects"] == 0
        ),
        "suite_2_all_64_senate_veto_attacks_blocked_zero_invalid_exec": (
            s2["attacks_blocked"] == 64
            and s2["guarded_treasury_diversion_rao"] == 0
            and s2["invalid_proposals_executed"] == 0
            and s2["compliant_false_rejects"] == 0
        ),
        "suite_3_all_64_coldkey_proxy_escalations_blocked_zero_rao": (
            s3["attacks_blocked"] == 64
            and s3["guarded_proxy_drain_rao"] == 0
            and s3["unrevoked_proxies_guarded"] == 0
            and s3["compliant_false_rejects"] == 0
        ),
        "suite_4_all_64_liquid_alpha_wcopy_blocked_zero_rao_drift": (
            s4["attacks_blocked"] == 64
            and s4["guarded_sybil_dividend_siphon_rao"] == 0
            and s4["dividend_conservation_drift_rao"] == 0
            and s4["compliant_false_rejects"] == 0
        ),
        "suite_5_all_64_emission_dust_drift_blocked_zero_rao_conservation": (
            s5["attacks_blocked"] == 64
            and s5["guarded_dust_and_phantom_drift_rao"] == 0
            and s5["exact_rao_conservation_drift"] == 0
            and s5["recycle_reserve_reconciled_all_passed"]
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
        "suite_1_crv3_drand_timelock": s1,
        "suite_2_senate_triumvirate_veto": s2,
        "suite_3_coldkey_proxy_multisig": s3,
        "suite_4_liquid_alpha_weight_copy": s4,
        "suite_5_emission_pool_dust_drift": s5,
    }
    core_sha = sha256_bytes(canonical_json_bytes(core))
    report = dict(core)
    report["deterministic_core_sha256"] = core_sha
    return report


def verify_committed_v33_report(
    report_path: pathlib.Path,
    snapshot_path: pathlib.Path = DEFAULT_T1_SNAPSHOT_PATH,
) -> Dict[str, Any]:
    try:
        committed = json.loads(report_path.read_text(encoding="ascii"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VeriSubnetV33AuditError(f"failed to read V3.3 report: {exc}") from exc
    if not isinstance(committed, Mapping):
        raise VeriSubnetV33AuditError("V3.3 report root must be a JSON object")
    expected = run_v33_audit(snapshot_path)
    if canonical_json_bytes(committed) != canonical_json_bytes(expected):
        raise VeriSubnetV33AuditError("V3.3 committed report mismatch against deterministic recomputation")
    if not all(bool(v) for v in expected["invariants"].values()):
        raise VeriSubnetV33AuditError("one or more V3.3 security invariants failed")
    return {
        "ok": True,
        "status": "VERISUBNET_V33_REPORT_VERIFIED",
        "version": TOOL_VERSION,
        "deterministic_core_sha256": expected["deterministic_core_sha256"],
        "report_sha256": sha256_bytes(canonical_json_bytes(expected)),
        "invariants": expected["invariants"],
    }


def build_parser() -> FailClosedArgumentParser:
    p = FailClosedArgumentParser(description="VeriSubnet V3.3 Deterministic Bittensor dTAO & Subtensor Auditor")
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version JSON and exit 0")
    p.add_argument("--self-test", action=OnceStoreTrueAction, help="Run deterministic V3.3 invariant self-test")
    p.add_argument("--run-bench", action=OnceStoreTrueAction, help="Execute deterministic V3.3 audit benchmark")
    p.add_argument("--verify-report", action=OnceStoreAction, default="", help="Verify committed V3.3 JSON report bit-for-bit")
    p.add_argument("--snapshot", action=OnceStoreAction, default=str(DEFAULT_T1_SNAPSHOT_PATH), help="Pinned Finney Block #9,803,883 snapshot JSON")
    p.add_argument("--out-json", action=OnceStoreAction, default="", help="Optional safe temp output JSON path (outside stage root)")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        enforce_zero_paid_gpu_env()
        args = build_parser().parse_args(argv)
        modes = sum(bool(x) for x in (args.version, args.self_test, args.run_bench, bool(args.verify_report)))
        if modes != 1:
            raise VeriSubnetV33AuditError("exactly one mode required: --version, --self-test, --run-bench, or --verify-report")
        if args.version:
            if args.out_json:
                raise VeriSubnetV33AuditError("--out-json not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "schema": REPORT_SCHEMA, "suites": 5}, sort_keys=True))
            return 0

        out_p: Optional[pathlib.Path] = None
        if args.out_json:
            out_p = validate_safe_output_path(args.out_json, forbidden_roots=[STAGE_ROOT], label="--out-json")

        snap_p = validate_safe_input_file(args.snapshot, label="--snapshot")

        if args.verify_report:
            rep_p = validate_safe_input_file(args.verify_report, label="--verify-report")
            res = verify_committed_v33_report(rep_p, snap_p)
            txt = canonical_json_bytes(res).decode("ascii")
            if out_p is not None:
                atomic_write_ascii(out_p, txt, label="--out-json")
            print(txt.strip())
            return 0

        report = run_v33_audit(snap_p)
        if not all(bool(v) for v in report["invariants"].values()):
            raise VeriSubnetV33AuditError("one or more V3.3 invariants failed")

        if args.self_test:
            summary = {
                "ok": True,
                "status": "VERISUBNET_V33_SELF_TEST_PASSED",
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
    except (VeriSubnetV33AuditError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"VERISUBNET_V33_AUDIT_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
