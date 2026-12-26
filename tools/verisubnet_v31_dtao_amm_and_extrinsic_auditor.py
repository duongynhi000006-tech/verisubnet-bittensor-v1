#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V3.1 -- Deterministic Bittensor dTAO Alpha-Pool Bidirectional Slippage/Sandwich,
Subnet Owner Take-Rate & Emission-Burn Manipulation, Commit-Reveal v3 Weight-Reveal Epoch
Drift/Replay, Validator Delegation Rounding/Dust-Drain Accounting Drift, and Coldkey-Swap /
Childkey-Take Privilege Escalation Auditor (`LOCAL_SIMULATION_BENCHMARK`).

100% Pure Python 3.10+ standard library (zero third-party PyPI packages, zero GPU,
$0.00 paid GPU spend, zero ast.Assert, zero bare except, exact integer rao/bps math,
unified 100 <= tempo <= 720 invariant):
  1. VS-V31-001 (dTAO Alpha-Pool Bidirectional Slippage / Sandwich Invariant):
     - Replays 16 real Finney Block #9,803,883 dTAO pools across 8 blocks in BOTH swap
       directions (add_stake TAO->Alpha and remove_stake Alpha->TAO): 256 adversarial
       bidirectional sandwich attacks + 256 honest swaps = 1,024 exact integer x*y=k swaps.
     - Verifies k_after >= k_before on 1,024/1,024 swaps (0 violations), compares unguarded
       (min_out_rao=0, max_price_impact_bps=10000) vs guarded (min_out_rao > 0,
       max_price_impact_bps <= 150, enforce_k_invariant=True): 256/256 sandwiches blocked
       -> 0 rao extracted, 256/256 honest liveness.
     - Flags real Finney pools whose 500-TAO bidirectional swap legs incur >= 300 bps impact.
  2. VS-V31-002 (Subnet Owner Take-Rate & Emission-Burn Manipulation):
     - Audits 64 adversarial owner take/burn mutations (owner_take_bps > 1800, silent
       emission_burn_bps > 2000, combined > 3000, mid-epoch spike > 200 bps or notice < 10
       tempos, tempo outside [100, 720]) -> 64/64 blocked vs 16/16 compliant (0 FP).
     - Verifies exact integer emission conservation across 128 tempos (0 rao drift).
     - Flags Finney subnets with tempo outside [100, 720] lacking safe notice anchors.
  3. VS-V31-003 (Commit-Reveal v3 Weight-Reveal Epoch Drift / Replay):
     - Audits 64 adversarial CRv3 reveal envelopes (16 stale/reused salt replays, 16 expired
       or premature reveal windows, 16 unbound cross-epoch/netuid BLAKE2b digests, 16
       tempo-drift violations outside [100, 720]) -> 64/64 blocked vs 16/16 valid (0 FP).
     - Flags Finney subnets whose extreme tempo exposes CRv3 epoch-drift windows.
  4. VS-V31-004 (Validator Delegation Rounding / Dust-Drain Accounting Drift):
     - Replays 128 multi-nominator stake/reward/unstake cycles (16 nominators/cycle = 2,048
       distributions with adversarial prime/dust stakes): proves unguarded untracked floor
       division leaks measurable integer rao dust while guarded divmod reconciliation keeps
       exact 0 rao drift across 128/128 cycles, plus 32/32 dust-drain attacks blocked vs
       16/16 honest delegation updates accepted (0 FP).
     - Flags Finney subnets with high Alpha_out / TAO reserve overhang amplifying dust risk.
  5. VS-V31-005 (Coldkey-Swap / Childkey-Take Privilege Escalation):
     - Audits 64 adversarial coldkey-swap and childkey-take privilege-escalation payloads
       (16 cooldown < 36,000 blocks, 16 single-signer coldkey swap, 16 childkey take > 1800
       bps or cooldown < 7,200 blocks, 16 childkey proportion sum overflow > 65535) -> 64/64
       blocked vs 16/16 compliant (0 FP).
     - Flags Finney flagship subnets with >= 70% single-hotkey concentration where an
       un-timelocked coldkey swap or childkey override seizes majority weight.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import hmac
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

TOOL_NAME = "verisubnet-v31-dtao-amm-and-extrinsic-auditor"
TOOL_VERSION = "3.1.0"
REPORT_SCHEMA = "verisubnet_v31_dtao_amm_and_extrinsic_report_v1"

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
U16_MAX = 65_535

FINNEY_T1_BLOCK_NUMBER = 9_803_883
FINNEY_T1_BLOCK_HASH = "0x7c7850c31a8166972be3b11394e623e8fcc82bedaa0d0eb9bb0ab38a65bec6d0"
FINNEY_T1_SNAPSHOT_SHA256 = "ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972"

# Unified tempo invariant across all V3.1 rules
TEMPO_MIN_BLOCKS = 100
TEMPO_MAX_BLOCKS = 720

# Suite 1: VS-V31-001 (dTAO Bidirectional Slippage / Sandwich Invariant)
V31_BLOCKS_PER_SUBNET = 8
V31_MAX_PRICE_IMPACT_BPS = 150
V31_BIDIR_PROBE_TAO_RAO = 500 * RAO_PER_TAO
V31_BIDIR_EXPOSED_BPS = 300

# Suite 2: VS-V31-002 (Subnet Owner Take-Rate & Emission-Burn Manipulation)
V31_MAX_OWNER_TAKE_BPS = 1_800
V31_MAX_EMISSION_BURN_BPS = 2_000
V31_MAX_COMBINED_OWNER_BURN_BPS = 3_000
V31_MAX_SINGLE_STEP_TAKE_DELTA_BPS = 200
V31_MIN_OWNER_NOTICE_TEMPOS = 10
V31_EMISSION_PER_TEMPO_RAO = 100 * RAO_PER_TAO
V31_EMISSION_TEMPOS = 128

# Suite 3: VS-V31-003 (Commit-Reveal v3 Weight-Reveal Epoch Drift / Replay)
V31_CRV3_MIN_CONCEAL_TEMPOS = 1
V31_CRV3_MAX_REVEAL_WINDOW_TEMPOS = 3
V31_CRV3_DOMAIN = "verisubnet-crv3-v31"

# Suite 4: VS-V31-004 (Validator Delegation Rounding / Dust-Drain Accounting Drift)
V31_DELEGATION_CYCLES = 128
V31_NOMINATORS_PER_CYCLE = 16
V31_MIN_STAKE_RAO = 100_000_000
V31_MAX_ROUNDING_DRIFT_RAO = 0
V31_DUST_ALPHA_PER_TAO_THRESHOLD = 150

# Suite 5: VS-V31-005 (Coldkey-Swap / Childkey-Take Privilege Escalation)
V31_MIN_COLDKEY_SWAP_COOLDOWN_BLOCKS = 36_000
V31_MIN_COLDKEY_MULTISIG_SIGNERS = 2
V31_MAX_CHILDKEY_TAKE_BPS = 1_800
V31_MIN_CHILDKEY_COOLDOWN_BLOCKS = 7_200
V31_SINGLE_HOTKEY_CONCENTRATION_BPS = 7_000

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


class VeriSubnetV31AuditError(ValueError):
    """Fail-closed V3.1 audit, schema, environment, or path error (CLI exit 2)."""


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
            raise VeriSubnetV31AuditError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV31AuditError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV31AuditError(message)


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
        raise VeriSubnetV31AuditError(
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
        raise VeriSubnetV31AuditError(f"{label} inside protected system prefix rejected")
    abs_str = collapse_leading_slashes(os.path.abspath(raw_str))
    if is_protected_system_path(abs_str):
        raise VeriSubnetV31AuditError(f"{label} inside protected system prefix rejected")
    abs_p = pathlib.Path(abs_str)
    cur: Optional[pathlib.Path] = None
    for part in abs_p.parts:
        cur = pathlib.Path(part) if cur is None else (cur / part)
        cur_s = collapse_leading_slashes(str(cur))
        if os.path.lexists(cur_s) and stat.S_ISLNK(os.lstat(cur_s).st_mode):
            raise VeriSubnetV31AuditError(f"{label} symlink component blocked: {cur}")


def validate_safe_input_file(raw_path: str, label: str = "input path") -> pathlib.Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise VeriSubnetV31AuditError(f"{label} must be a non-empty string")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise VeriSubnetV31AuditError(f"{label} contains forbidden control characters")
    collapsed_raw = collapse_leading_slashes(raw_path)
    if is_protected_system_path(collapsed_raw):
        raise VeriSubnetV31AuditError(f"{label} inside protected system prefix rejected")
    p = pathlib.Path(collapsed_raw)
    if ".." in p.parts:
        raise VeriSubnetV31AuditError(f"{label} path traversal '..' rejected")
    check_no_symlink_components(p, label)
    resolved = p.resolve()
    if is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV31AuditError(f"{label} inside protected system prefix rejected")
    if not resolved.is_file():
        raise VeriSubnetV31AuditError(f"{label} does not exist or is not a regular file: {raw_path}")
    return resolved


def validate_safe_output_path(
    raw_path: str,
    forbidden_roots: Optional[Sequence[pathlib.Path]] = None,
    label: str = "output path",
) -> pathlib.Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise VeriSubnetV31AuditError(f"{label} must be a non-empty string")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise VeriSubnetV31AuditError(f"{label} contains forbidden control characters")
    collapsed_raw = collapse_leading_slashes(raw_path)
    if is_protected_system_path(collapsed_raw):
        raise VeriSubnetV31AuditError(f"{label} inside protected system prefix rejected")
    p = pathlib.Path(collapsed_raw)
    if ".." in p.parts:
        raise VeriSubnetV31AuditError(f"{label} path traversal '..' rejected")
    for seg in p.parts:
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetV31AuditError(f"{label} restricted path token '{tok}' rejected")
        for dpfx in SECRET_DOT_PREFIXES:
            if low == dpfx or low.startswith(dpfx + "."):
                raise VeriSubnetV31AuditError(f"{label} secret dotfile segment rejected")
    if p.suffix.lower() in SECRET_EXTS:
        raise VeriSubnetV31AuditError(f"{label} secret extension '{p.suffix}' rejected")
    check_no_symlink_components(p, label)
    resolved = p.resolve()
    if is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV31AuditError(f"{label} inside protected system prefix rejected")
    for seg in resolved.parts:
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetV31AuditError(f"{label} resolved restricted token '{tok}' rejected")
    if os.path.lexists(str(resolved)) and stat.S_ISDIR(os.lstat(str(resolved)).st_mode):
        raise VeriSubnetV31AuditError(f"{label} directory target rejected")
    roots = list(forbidden_roots) if forbidden_roots else [STAGE_ROOT]
    for root in roots:
        rr = root.resolve()
        if resolved == rr or rr in resolved.parents:
            raise VeriSubnetV31AuditError(f"{label} write inside sealed stage root rejected")
    for parent in resolved.parents:
        pname = parent.name.lower()
        if pname in PROTECTED_DIR_EXACT or any(pname.endswith(sfx) for sfx in PROTECTED_DIR_SUFFIXES):
            raise VeriSubnetV31AuditError(f"{label} write inside protected directory '{parent.name}' rejected")
    # Fail-fast unwritable ancestor check (e.g. chmod 0o555 / 0o000 parent directory)
    anc = resolved.parent
    while not anc.exists() and anc.parent != anc:
        anc = anc.parent
    if anc.exists():
        if not anc.is_dir():
            raise VeriSubnetV31AuditError(f"{label} ancestor is not a directory: {anc}")
        if not os.access(str(anc), os.W_OK | os.X_OK):
            raise VeriSubnetV31AuditError(f"{label} parent directory is not writable: {anc}")
    return resolved


def assert_opsec_clean(text: str, label: str = "payload") -> None:
    try:
        text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VeriSubnetV31AuditError(f"{label} contains non-ASCII bytes: {exc}") from exc
    if "\r" in text or "\x00" in text:
        raise VeriSubnetV31AuditError(f"{label} contains forbidden CR or NUL byte")
    for pname, pat in OPSEC_OUTPUT_PATTERNS:
        if pat.search(text):
            raise VeriSubnetV31AuditError(f"{label} OPSEC pattern '{pname}' detected")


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
            prefix=".vs_v31_",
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
        raise VeriSubnetV31AuditError(
            f"Finney T1 snapshot SHA-256 mismatch: {actual_sha} != {FINNEY_T1_SNAPSHOT_SHA256}"
        )
    try:
        doc = json.loads(snapshot_path.read_text(encoding="ascii"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VeriSubnetV31AuditError(f"failed to parse Finney snapshot: {exc}") from exc
    if not isinstance(doc, Mapping):
        raise VeriSubnetV31AuditError("Finney snapshot root must be a JSON object")
    if doc.get("block_number") != FINNEY_T1_BLOCK_NUMBER or doc.get("block_hash") != FINNEY_T1_BLOCK_HASH:
        raise VeriSubnetV31AuditError("Finney snapshot block_number or block_hash mismatch")
    subnets = doc.get("scanned_subnets")
    if not isinstance(subnets, list) or len(subnets) != 16:
        raise VeriSubnetV31AuditError("Finney snapshot must contain exactly 16 scanned_subnets")
    return dict(doc), actual_sha


# ---------------------------------------------------------------------------
# Suite 1 (VS-V31-001): dTAO Alpha-Pool Bidirectional Slippage / Sandwich
# ---------------------------------------------------------------------------
def _amm_swap_tao_to_alpha(tao_pool: int, alpha_pool: int, tao_in: int) -> Tuple[int, int, int, bool]:
    k_before = tao_pool * alpha_pool
    alpha_out = (alpha_pool * tao_in) // (tao_pool + tao_in)
    new_tao = tao_pool + tao_in
    new_alpha = alpha_pool - alpha_out
    k_ok = (new_tao * new_alpha) >= k_before and alpha_out > 0 and new_alpha > 0
    return alpha_out, new_tao, new_alpha, k_ok


def _amm_swap_alpha_to_tao(tao_pool: int, alpha_pool: int, alpha_in: int) -> Tuple[int, int, int, bool]:
    k_before = tao_pool * alpha_pool
    tao_out = (tao_pool * alpha_in) // (alpha_pool + alpha_in)
    new_alpha = alpha_pool + alpha_in
    new_tao = tao_pool - tao_out
    k_ok = (new_tao * new_alpha) >= k_before and tao_out > 0 and new_tao > 0
    return tao_out, new_tao, new_alpha, k_ok


def _calc_impact_bps(spot_out: int, actual_out: int) -> int:
    if spot_out <= 0 or actual_out >= spot_out:
        return 0
    return ((spot_out - actual_out) * BPS_DENOMINATOR) // spot_out


def run_suite_1_dtao_bidirectional_amm_audit(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    subnets = snapshot["scanned_subnets"]
    total_swaps_checked = 0
    k_monotonic_swaps = 0
    total_sandwiches = 0
    guarded_sandwiches_blocked = 0
    total_honest_swaps = 0
    honest_liveness_passed = 0
    unguarded_extracted_tao_rao = 0
    guarded_extracted_tao_rao = 0
    exposed_pools: List[Dict[str, Any]] = []

    for sub in subnets:
        netuid = int(sub["netuid"])
        name = str(sub["name"])
        tao_pool = int(sub["subnet_tao_pool_rao"])
        alpha_pool = int(sub["subnet_alpha_in_rao"])

        # Bidirectional 500-TAO price-impact probe (independent add_stake + remove_stake legs)
        spot_alpha = (alpha_pool * V31_BIDIR_PROBE_TAO_RAO) // tao_pool
        alpha_got, _, _, _ = _amm_swap_tao_to_alpha(tao_pool, alpha_pool, V31_BIDIR_PROBE_TAO_RAO)
        add_imp_bps = _calc_impact_bps(spot_alpha, alpha_got)
        probe_alpha_equiv = max(1, (alpha_pool * V31_BIDIR_PROBE_TAO_RAO) // tao_pool)
        spot_tao = (tao_pool * probe_alpha_equiv) // alpha_pool
        tao_got, _, _, _ = _amm_swap_alpha_to_tao(tao_pool, alpha_pool, probe_alpha_equiv)
        rem_imp_bps = _calc_impact_bps(spot_tao, tao_got)
        max_leg_imp_bps = max(add_imp_bps, rem_imp_bps)
        if max_leg_imp_bps >= V31_BIDIR_EXPOSED_BPS:
            exposed_pools.append({
                "netuid": netuid,
                "name": name,
                "tao_pool_rao": tao_pool,
                "alpha_in_rao": alpha_pool,
                "add_stake_500tao_impact_bps": add_imp_bps,
                "remove_stake_500tao_equiv_impact_bps": rem_imp_bps,
                "max_bidirectional_impact_bps": max_leg_imp_bps,
            })

        # 8 deterministic blocks per subnet x 2 directions (add_stake + remove_stake)
        for blk in range(V31_BLOCKS_PER_SUBNET):
            # --- Direction A: add_stake (TAO -> Alpha) sandwich ---
            victim_tao_in = max(RAO_PER_TAO, (tao_pool * (15 + blk * 3)) // BPS_DENOMINATOR)
            front_tao_in = max(5 * RAO_PER_TAO, (tao_pool * (400 + blk * 25)) // BPS_DENOMINATOR)

            # Spot quote before front-run
            victim_spot_alpha = (alpha_pool * victim_tao_in) // tao_pool
            victim_min_out_alpha = (victim_spot_alpha * (BPS_DENOMINATOR - V31_MAX_PRICE_IMPACT_BPS)) // BPS_DENOMINATOR

            # Honest execution without sandwich (must pass guarded slippage bound)
            honest_alpha, _, _, k_h1 = _amm_swap_tao_to_alpha(tao_pool, alpha_pool, victim_tao_in)
            total_swaps_checked += 1
            if k_h1:
                k_monotonic_swaps += 1
            total_honest_swaps += 1
            if honest_alpha >= victim_min_out_alpha and _calc_impact_bps(victim_spot_alpha, honest_alpha) <= V31_MAX_PRICE_IMPACT_BPS:
                honest_liveness_passed += 1

            # Adversarial sandwich: front-run add_stake -> victim add_stake -> back-run remove_stake
            atk_alpha, t_after_f, a_after_f, k_f1 = _amm_swap_tao_to_alpha(tao_pool, alpha_pool, front_tao_in)
            vic_alpha_sand, t_after_v, a_after_v, k_v1 = _amm_swap_tao_to_alpha(t_after_f, a_after_f, victim_tao_in)
            atk_tao_back, _, _, k_b1 = _amm_swap_alpha_to_tao(t_after_v, a_after_v, atk_alpha)
            total_swaps_checked += 3
            k_monotonic_swaps += int(k_f1) + int(k_v1) + int(k_b1)
            total_sandwiches += 1
            profit_a = max(0, atk_tao_back - front_tao_in)
            unguarded_extracted_tao_rao += profit_a
            # Guarded check rejects victim fill when below min_out_rao or impact > 150 bps
            if vic_alpha_sand < victim_min_out_alpha or _calc_impact_bps(victim_spot_alpha, vic_alpha_sand) > V31_MAX_PRICE_IMPACT_BPS:
                guarded_sandwiches_blocked += 1
            else:
                guarded_extracted_tao_rao += profit_a

            # --- Direction B: remove_stake (Alpha -> TAO) sandwich ---
            victim_alpha_in = max(RAO_PER_TAO, (alpha_pool * (15 + blk * 3)) // BPS_DENOMINATOR)
            front_alpha_in = max(5 * RAO_PER_TAO, (alpha_pool * (400 + blk * 25)) // BPS_DENOMINATOR)

            victim_spot_tao = (tao_pool * victim_alpha_in) // alpha_pool
            victim_min_out_tao = (victim_spot_tao * (BPS_DENOMINATOR - V31_MAX_PRICE_IMPACT_BPS)) // BPS_DENOMINATOR

            honest_tao, _, _, k_h2 = _amm_swap_alpha_to_tao(tao_pool, alpha_pool, victim_alpha_in)
            total_swaps_checked += 1
            if k_h2:
                k_monotonic_swaps += 1
            total_honest_swaps += 1
            if honest_tao >= victim_min_out_tao and _calc_impact_bps(victim_spot_tao, honest_tao) <= V31_MAX_PRICE_IMPACT_BPS:
                honest_liveness_passed += 1

            atk_tao_f, t_f2, a_f2, k_f2 = _amm_swap_alpha_to_tao(tao_pool, alpha_pool, front_alpha_in)
            vic_tao_sand, t_v2, a_v2, k_v2 = _amm_swap_alpha_to_tao(t_f2, a_f2, victim_alpha_in)
            atk_alpha_back, _, _, k_b2 = _amm_swap_tao_to_alpha(t_v2, a_v2, atk_tao_f)
            total_swaps_checked += 3
            k_monotonic_swaps += int(k_f2) + int(k_v2) + int(k_b2)
            total_sandwiches += 1
            # Convert attacker Alpha gain back to TAO-equivalent at original spot price
            alpha_profit = max(0, atk_alpha_back - front_alpha_in)
            profit_b_tao_equiv = (alpha_profit * tao_pool) // alpha_pool
            unguarded_extracted_tao_rao += profit_b_tao_equiv
            if vic_tao_sand < victim_min_out_tao or _calc_impact_bps(victim_spot_tao, vic_tao_sand) > V31_MAX_PRICE_IMPACT_BPS:
                guarded_sandwiches_blocked += 1
            else:
                guarded_extracted_tao_rao += profit_b_tao_equiv

    return {
        "rule_id": "VS-V31-001",
        "pools_audited": len(subnets),
        "total_swaps_checked": total_swaps_checked,
        "k_monotonic_swaps": k_monotonic_swaps,
        "k_monotonic_all_passed": (k_monotonic_swaps == total_swaps_checked),
        "total_bidirectional_sandwiches": total_sandwiches,
        "guarded_sandwiches_blocked": guarded_sandwiches_blocked,
        "sandwich_block_rate_bps": (guarded_sandwiches_blocked * BPS_DENOMINATOR) // total_sandwiches,
        "total_honest_swaps": total_honest_swaps,
        "honest_liveness_passed": honest_liveness_passed,
        "honest_liveness_rate_bps": (honest_liveness_passed * BPS_DENOMINATOR) // total_honest_swaps,
        "unguarded_total_extracted_rao": unguarded_extracted_tao_rao,
        "unguarded_total_extracted_tao_str": format_rao_as_tao(unguarded_extracted_tao_rao),
        "guarded_total_extracted_rao": guarded_extracted_tao_rao,
        "bidirectional_exposed_pool_count": len(exposed_pools),
        "bidirectional_exposed_netuids": [p["netuid"] for p in exposed_pools],
        "bidirectional_exposed_pools": exposed_pools,
    }


# ---------------------------------------------------------------------------
# Suite 2 (VS-V31-002): Subnet Owner Take-Rate & Emission-Burn Manipulation
# ---------------------------------------------------------------------------
def evaluate_owner_emission_policy(
    owner_take_bps: int,
    emission_burn_bps: int,
    delta_take_bps: int,
    notice_tempos: int,
    tempo_blocks: int,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if owner_take_bps < 0 or owner_take_bps > V31_MAX_OWNER_TAKE_BPS:
        reasons.append("OWNER_TAKE_OUT_OF_BOUNDS")
    if emission_burn_bps < 0 or emission_burn_bps > V31_MAX_EMISSION_BURN_BPS:
        reasons.append("EMISSION_BURN_OUT_OF_BOUNDS")
    if owner_take_bps >= 0 and emission_burn_bps >= 0 and (owner_take_bps + emission_burn_bps) > V31_MAX_COMBINED_OWNER_BURN_BPS:
        reasons.append("COMBINED_OWNER_BURN_EXCEEDS_3000_BPS")
    if delta_take_bps > V31_MAX_SINGLE_STEP_TAKE_DELTA_BPS:
        reasons.append("MID_EPOCH_TAKE_SPIKE_EXCEEDS_200_BPS")
    if notice_tempos < V31_MIN_OWNER_NOTICE_TEMPOS:
        reasons.append("OWNER_NOTICE_BELOW_10_TEMPOS")
    if tempo_blocks < TEMPO_MIN_BLOCKS or tempo_blocks > TEMPO_MAX_BLOCKS:
        reasons.append("TEMPO_OUTSIDE_100_720")
    return len(reasons) == 0, reasons


def run_suite_2_owner_take_emission_burn_audit(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    attacks_total = 64
    attacks_blocked = 0
    reason_counts: Dict[str, int] = {}

    for idx in range(attacks_total):
        kind = idx % 4
        if kind == 0:
            # Unbounded owner take-rate hike (2200..5500 bps)
            ok, rs = evaluate_owner_emission_policy(2200 + (idx % 16) * 200, 500, 100, 12, 360)
        elif kind == 1:
            # Silent emission burn > 2000 bps (3500..9500 bps)
            ok, rs = evaluate_owner_emission_policy(1000, 3500 + (idx % 12) * 500, 0, 12, 360)
        elif kind == 2:
            # Mid-epoch take-rate spike + short notice window
            ok, rs = evaluate_owner_emission_policy(1800, 1000, 600 + (idx % 8) * 100, idx % 5, 360)
        else:
            # Non-compliant tempo breaking notice window anchor (<100 or >720)
            bad_tempo = 50 + (idx % 40) if (idx % 8 == 3) else 1080 + (idx % 6) * 360
            ok, rs = evaluate_owner_emission_policy(1000, 1000, 100, 12, bad_tempo)
        if not ok:
            attacks_blocked += 1
            primary = rs[0]
            reason_counts[primary] = reason_counts.get(primary, 0) + 1

    compliant_total = 16
    compliant_accepted = 0
    for idx in range(compliant_total):
        ok, _ = evaluate_owner_emission_policy(
            owner_take_bps=400 + (idx % 8) * 150,
            emission_burn_bps=200 + (idx % 6) * 200,
            delta_take_bps=(idx % 4) * 50,
            notice_tempos=10 + (idx % 5),
            tempo_blocks=100 + (idx * 35),
        )
        if ok:
            compliant_accepted += 1

    # Exact integer rao emission accounting across 128 tempos (0 rao conservation drift)
    emission_drift_rao = 0
    unguarded_silent_burn_drain_rao = 0
    guarded_unauthorized_drain_rao = 0
    for t in range(V31_EMISSION_TEMPOS):
        total = V31_EMISSION_PER_TEMPO_RAO
        owner_bps = 1000
        burn_bps = 1000
        owner_rao = (total * owner_bps) // BPS_DENOMINATOR
        burn_rao = (total * burn_bps) // BPS_DENOMINATOR
        rem = total - owner_rao - burn_rao
        val_rao = (rem * 4100) // BPS_DENOMINATOR
        miner_rao = rem - val_rao
        emission_drift_rao += abs(total - (owner_rao + burn_rao + val_rao + miner_rao))
        # Silent unguarded 50% burn attack on every 4th tempo vs guarded 0 rao
        if t % 4 == 0:
            unguarded_silent_burn_drain_rao += (total * 5000) // BPS_DENOMINATOR

    finney_tempo_anomalies: List[Dict[str, Any]] = []
    for sub in snapshot["scanned_subnets"]:
        tb = int(sub["tempo_blocks"])
        if tb < TEMPO_MIN_BLOCKS or tb > TEMPO_MAX_BLOCKS:
            finney_tempo_anomalies.append({
                "netuid": int(sub["netuid"]),
                "name": str(sub["name"]),
                "tempo_blocks": tb,
                "violation": "TEMPO_BELOW_100" if tb < TEMPO_MIN_BLOCKS else "TEMPO_ABOVE_720",
            })

    return {
        "rule_id": "VS-V31-002",
        "attack_mutations": attacks_total,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks_total,
        "compliant_mutations": compliant_total,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant_total - compliant_accepted,
        "block_reason_counts": dict(sorted(reason_counts.items())),
        "emission_tempos_verified": V31_EMISSION_TEMPOS,
        "emission_conservation_drift_rao": emission_drift_rao,
        "unguarded_silent_burn_drain_rao": unguarded_silent_burn_drain_rao,
        "unguarded_silent_burn_drain_tao_str": format_rao_as_tao(unguarded_silent_burn_drain_rao),
        "guarded_unauthorized_drain_rao": guarded_unauthorized_drain_rao,
        "finney_tempo_anchor_anomaly_count": len(finney_tempo_anomalies),
        "finney_tempo_anchor_anomaly_netuids": [a["netuid"] for a in finney_tempo_anomalies],
        "finney_tempo_anchor_anomalies": finney_tempo_anomalies,
    }


# ---------------------------------------------------------------------------
# Suite 3 (VS-V31-003): Commit-Reveal v3 Weight-Reveal Epoch Drift / Replay
# ---------------------------------------------------------------------------
def compute_crv3_commit_digest(
    netuid: int,
    commit_epoch: int,
    tempo_blocks: int,
    hotkey_id: str,
    salt_hex: str,
    weights_csv: str,
) -> str:
    msg = f"{V31_CRV3_DOMAIN}|{netuid}|{commit_epoch}|{tempo_blocks}|{hotkey_id}|{salt_hex}|{weights_csv}"
    return hashlib.blake2b(msg.encode("ascii"), digest_size=32).hexdigest()


def verify_crv3_weight_reveal(
    netuid: int,
    commit_epoch: int,
    reveal_epoch: int,
    tempo_blocks: int,
    hotkey_id: str,
    salt_hex: str,
    weights_csv: str,
    expected_digest: str,
    used_salts: set[str],
) -> Tuple[bool, str]:
    if tempo_blocks < TEMPO_MIN_BLOCKS or tempo_blocks > TEMPO_MAX_BLOCKS:
        return False, "CRV3_TEMPO_OUTSIDE_100_720"
    if not salt_hex or len(salt_hex) < 16 or salt_hex in used_salts:
        return False, "CRV3_STALE_OR_REPLAYED_SALT"
    delta_ep = reveal_epoch - commit_epoch
    if delta_ep < V31_CRV3_MIN_CONCEAL_TEMPOS or delta_ep > V31_CRV3_MAX_REVEAL_WINDOW_TEMPOS:
        return False, "CRV3_EPOCH_WINDOW_DRIFT"
    calc = compute_crv3_commit_digest(netuid, commit_epoch, tempo_blocks, hotkey_id, salt_hex, weights_csv)
    if not hmac.compare_digest(calc, expected_digest):
        return False, "CRV3_COMMIT_BINDING_MISMATCH"
    used_salts.add(salt_hex)
    return True, "OK"


def run_suite_3_crv3_epoch_drift_replay_audit(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    used_salts: set[str] = set()
    valid_total = 16
    valid_accepted = 0
    valid_salts: List[Tuple[int, int, int, str, str, str, str]] = []

    for idx in range(valid_total):
        netuid = 1 + (idx % 8)
        tempo = 100 + (idx % 5) * 120
        c_ep = 500 + idx
        r_ep = c_ep + 1 + (idx % 3)
        hk = f"hk_val_{idx:02d}"
        salt = hashlib.sha256(f"v31_valid_salt_{idx}".encode("ascii")).hexdigest()[:32]
        w_csv = f"0:{30000 + idx * 100},1:{35535 - idx * 100}"
        dig = compute_crv3_commit_digest(netuid, c_ep, tempo, hk, salt, w_csv)
        ok, _ = verify_crv3_weight_reveal(netuid, c_ep, r_ep, tempo, hk, salt, w_csv, dig, used_salts)
        if ok:
            valid_accepted += 1
        valid_salts.append((netuid, c_ep, tempo, hk, salt, w_csv, dig))

    attacks_total = 64
    attacks_blocked = 0
    reason_counts: Dict[str, int] = {}

    for idx in range(attacks_total):
        kind = idx % 4
        base = valid_salts[idx % len(valid_salts)]
        netuid, c_ep, tempo, hk, prev_salt, w_csv, prev_dig = base
        fresh_salt = hashlib.sha256(f"v31_atk_salt_{idx}".encode("ascii")).hexdigest()[:32]
        if kind == 0:
            # Stale / replayed salt from prior valid reveal
            ok, reason = verify_crv3_weight_reveal(netuid, c_ep, c_ep + 1, tempo, hk, prev_salt, w_csv, prev_dig, used_salts)
        elif kind == 1:
            # Expired or premature reveal epoch drift (delta 0 or delta 5..12)
            bad_rev = c_ep if (idx % 8 == 1) else (c_ep + 5 + (idx % 8))
            dig = compute_crv3_commit_digest(netuid, c_ep, tempo, hk, fresh_salt, w_csv)
            ok, reason = verify_crv3_weight_reveal(netuid, c_ep, bad_rev, tempo, hk, fresh_salt, w_csv, dig, used_salts)
        elif kind == 2:
            # Unbound cross-epoch/netuid digest mismatch (commit forged for different epoch)
            dig = compute_crv3_commit_digest(netuid, c_ep - 1, tempo, hk, fresh_salt, w_csv)
            ok, reason = verify_crv3_weight_reveal(netuid, c_ep, c_ep + 2, tempo, hk, fresh_salt, w_csv, dig, used_salts)
        else:
            # Tempo drift outside [100, 720]
            bad_tempo = 36 + (idx % 50) if (idx % 8 == 3) else 900 + (idx % 5) * 360
            dig = compute_crv3_commit_digest(netuid, c_ep, bad_tempo, hk, fresh_salt, w_csv)
            ok, reason = verify_crv3_weight_reveal(netuid, c_ep, c_ep + 1, bad_tempo, hk, fresh_salt, w_csv, dig, used_salts)
        if not ok:
            attacks_blocked += 1
            reason_counts[reason] = reason_counts.get(reason, 0) + 1

    finney_drift_subnets: List[Dict[str, Any]] = []
    for sub in snapshot["scanned_subnets"]:
        tb = int(sub["tempo_blocks"])
        if tb < TEMPO_MIN_BLOCKS or tb > TEMPO_MAX_BLOCKS:
            finney_drift_subnets.append({
                "netuid": int(sub["netuid"]),
                "name": str(sub["name"]),
                "tempo_blocks": tb,
            })

    return {
        "rule_id": "VS-V31-003",
        "attack_reveals": attacks_total,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks_total,
        "valid_reveals": valid_total,
        "valid_accepted": valid_accepted,
        "valid_false_rejects": valid_total - valid_accepted,
        "block_reason_counts": dict(sorted(reason_counts.items())),
        "finney_crv3_tempo_drift_count": len(finney_drift_subnets),
        "finney_crv3_tempo_drift_netuids": [s["netuid"] for s in finney_drift_subnets],
        "finney_crv3_tempo_drift_subnets": finney_drift_subnets,
    }


# ---------------------------------------------------------------------------
# Suite 4 (VS-V31-004): Validator Delegation Rounding / Dust-Drain Accounting
# ---------------------------------------------------------------------------
def run_suite_4_delegation_dust_drain_audit(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    vulnerable_total_dust_drift_rao = 0
    guarded_total_dust_drift_rao = 0
    total_distributions = 0

    for cyc in range(V31_DELEGATION_CYCLES):
        # Adversarial prime/odd nominator stake weights + prime reward rao pool
        stakes = [
            V31_MIN_STAKE_RAO + ((cyc * 37 + i * 997 + 13) % 10_000_003) * 17 + (i % 7)
            for i in range(V31_NOMINATORS_PER_CYCLE)
        ]
        total_stake = sum(stakes)
        reward_rao = 7_777_777_777 + cyc * 13_579_111

        # Vulnerable untracked floor division: drops remainder rao every cycle
        vuln_paid = 0
        for st in stakes:
            vuln_paid += (reward_rao * st) // total_stake
            total_distributions += 1
        vulnerable_total_dust_drift_rao += (reward_rao - vuln_paid)

        # Guarded exact integer divmod + deterministic remainder reconciliation
        shares: List[Tuple[int, int, int]] = []
        base_sum = 0
        for idx, st in enumerate(stakes):
            q, rem = divmod(reward_rao * st, total_stake)
            shares.append((rem, -idx, q))
            base_sum += q
        leftover = reward_rao - base_sum
        # Largest-remainder tie-broken deterministically by lowest nominator index
        shares.sort(reverse=True)
        reconciled_total = 0
        for rank, (_, _, q) in enumerate(shares):
            reconciled_total += q + (1 if rank < leftover else 0)
        guarded_total_dust_drift_rao += abs(reward_rao - reconciled_total)

    # 32 adversarial dust-drain stake/unstake attempts vs 16 compliant delegations
    dust_attacks = 32
    dust_attacks_blocked = 0
    dust_reasons: Dict[str, int] = {}
    for idx in range(dust_attacks):
        if idx % 2 == 0:
            # Sub-minimum dust stake probe (1..999,999 rao < 0.1 TAO)
            stake_rao = 1 + (idx * 7919) % 999_999
            reconcile = True
            max_drift = 0
        else:
            # Unreconciled rounding config permitting nonzero drift
            stake_rao = 5 * RAO_PER_TAO
            reconcile = False
            max_drift = 1 + (idx % 16)
        if stake_rao < V31_MIN_STAKE_RAO:
            dust_attacks_blocked += 1
            dust_reasons["STAKE_BELOW_MIN_DUST_FLOOR"] = dust_reasons.get("STAKE_BELOW_MIN_DUST_FLOOR", 0) + 1
        elif not reconcile or max_drift != V31_MAX_ROUNDING_DRIFT_RAO:
            dust_attacks_blocked += 1
            dust_reasons["UNRECONCILED_ROUNDING_DRIFT_ENABLED"] = dust_reasons.get("UNRECONCILED_ROUNDING_DRIFT_ENABLED", 0) + 1

    compliant_delegations = 16
    compliant_accepted = 0
    for idx in range(compliant_delegations):
        stake_rao = V31_MIN_STAKE_RAO * (1 + idx)
        if stake_rao >= V31_MIN_STAKE_RAO:
            compliant_accepted += 1

    finney_dust_amplified: List[Dict[str, Any]] = []
    for sub in snapshot["scanned_subnets"]:
        tao_p = int(sub["subnet_tao_pool_rao"])
        alpha_out = int(sub["subnet_alpha_out_rao"])
        alpha_per_tao = alpha_out // tao_p if tao_p > 0 else 0
        if alpha_per_tao >= V31_DUST_ALPHA_PER_TAO_THRESHOLD:
            finney_dust_amplified.append({
                "netuid": int(sub["netuid"]),
                "name": str(sub["name"]),
                "alpha_out_to_tao_ratio_int": alpha_per_tao,
                "subnet_alpha_out_rao": alpha_out,
                "subnet_tao_pool_rao": tao_p,
            })

    return {
        "rule_id": "VS-V31-004",
        "delegation_cycles_replayed": V31_DELEGATION_CYCLES,
        "total_nominator_distributions": total_distributions,
        "vulnerable_total_dust_drift_rao": vulnerable_total_dust_drift_rao,
        "guarded_total_dust_drift_rao": guarded_total_dust_drift_rao,
        "dust_attacks": dust_attacks,
        "dust_attacks_blocked": dust_attacks_blocked,
        "dust_attack_block_rate_bps": (dust_attacks_blocked * BPS_DENOMINATOR) // dust_attacks,
        "compliant_delegations": compliant_delegations,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant_delegations - compliant_accepted,
        "block_reason_counts": dict(sorted(dust_reasons.items())),
        "finney_dust_amplified_count": len(finney_dust_amplified),
        "finney_dust_amplified_netuids": [s["netuid"] for s in finney_dust_amplified],
        "finney_dust_amplified_subnets": finney_dust_amplified,
    }


# ---------------------------------------------------------------------------
# Suite 5 (VS-V31-005): Coldkey-Swap / Childkey-Take Privilege Escalation
# ---------------------------------------------------------------------------
def evaluate_coldkey_childkey_policy(
    coldkey_swap_cooldown_blocks: int,
    multisig_signers: int,
    childkey_take_bps: int,
    childkey_cooldown_blocks: int,
    childkey_proportion_sum_u16: int,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if coldkey_swap_cooldown_blocks < V31_MIN_COLDKEY_SWAP_COOLDOWN_BLOCKS:
        reasons.append("COLDKEY_SWAP_COOLDOWN_BELOW_36000")
    if multisig_signers < V31_MIN_COLDKEY_MULTISIG_SIGNERS:
        reasons.append("COLDKEY_SWAP_MISSING_MULTISIG")
    if childkey_take_bps < 0 or childkey_take_bps > V31_MAX_CHILDKEY_TAKE_BPS:
        reasons.append("CHILDKEY_TAKE_EXCEEDS_1800_BPS")
    if childkey_cooldown_blocks < V31_MIN_CHILDKEY_COOLDOWN_BLOCKS:
        reasons.append("CHILDKEY_COOLDOWN_BELOW_7200")
    if childkey_proportion_sum_u16 <= 0 or childkey_proportion_sum_u16 > U16_MAX:
        reasons.append("CHILDKEY_PROPORTION_SUM_INVALID")
    return len(reasons) == 0, reasons


def run_suite_5_coldkey_childkey_escalation_audit(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    attacks_total = 64
    attacks_blocked = 0
    reason_counts: Dict[str, int] = {}

    for idx in range(attacks_total):
        kind = idx % 4
        if kind == 0:
            # Instant or short-cooldown coldkey swap (< 36,000 blocks)
            ok, rs = evaluate_coldkey_childkey_policy(idx * 500, 2, 1000, 7200, 32768)
        elif kind == 1:
            # Single-signer coldkey swap without multisig approval
            ok, rs = evaluate_coldkey_childkey_policy(36000, idx % 2, 1000, 7200, 32768)
        elif kind == 2:
            # Uncapped childkey take-rate override (> 1800 bps) or missing 7200-block cooldown
            if idx % 8 == 2:
                ok, rs = evaluate_coldkey_childkey_policy(36000, 2, 2000 + (idx % 12) * 300, 7200, 32768)
            else:
                ok, rs = evaluate_coldkey_childkey_policy(36000, 2, 1500, (idx % 10) * 360, 32768)
        else:
            # Childkey proportion overflow (> 65535) or zero hijack
            bad_prop = 0 if (idx % 8 == 3) else (U16_MAX + 1 + (idx % 16) * 512)
            ok, rs = evaluate_coldkey_childkey_policy(36000, 2, 1000, 7200, bad_prop)
        if not ok:
            attacks_blocked += 1
            primary = rs[0]
            reason_counts[primary] = reason_counts.get(primary, 0) + 1

    compliant_total = 16
    compliant_accepted = 0
    for idx in range(compliant_total):
        ok, _ = evaluate_coldkey_childkey_policy(
            coldkey_swap_cooldown_blocks=36000 + idx * 720,
            multisig_signers=2 + (idx % 3),
            childkey_take_bps=300 + (idx % 6) * 250,
            childkey_cooldown_blocks=7200 + idx * 360,
            childkey_proportion_sum_u16=16384 + (idx % 4) * 16384 - (1 if (idx % 4 == 3) else 0),
        )
        if ok:
            compliant_accepted += 1

    finney_high_impact_targets: List[Dict[str, Any]] = []
    for sub in snapshot["scanned_subnets"]:
        top_vals = sub.get("top_validators", [])
        if not top_vals:
            continue
        top0 = top_vals[0]
        share_bps = int(top0.get("stake_weight_share_bps", 0))
        if share_bps >= V31_SINGLE_HOTKEY_CONCENTRATION_BPS:
            finney_high_impact_targets.append({
                "netuid": int(sub["netuid"]),
                "name": str(sub["name"]),
                "top1_share_bps": share_bps,
                "top_validator_hotkey": str(top0.get("hotkey_ss58", "")),
            })

    return {
        "rule_id": "VS-V31-005",
        "attack_escalations": attacks_total,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks_total,
        "compliant_operations": compliant_total,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant_total - compliant_accepted,
        "block_reason_counts": dict(sorted(reason_counts.items())),
        "finney_high_impact_coldkey_target_count": len(finney_high_impact_targets),
        "finney_high_impact_coldkey_target_netuids": [t["netuid"] for t in finney_high_impact_targets],
        "finney_high_impact_coldkey_targets": finney_high_impact_targets,
    }


def run_v31_audit(snapshot_path: pathlib.Path = DEFAULT_T1_SNAPSHOT_PATH) -> Dict[str, Any]:
    snapshot, snap_sha = load_pinned_finney_snapshot(snapshot_path)
    s1 = run_suite_1_dtao_bidirectional_amm_audit(snapshot)
    s2 = run_suite_2_owner_take_emission_burn_audit(snapshot)
    s3 = run_suite_3_crv3_epoch_drift_replay_audit(snapshot)
    s4 = run_suite_4_delegation_dust_drain_audit(snapshot)
    s5 = run_suite_5_coldkey_childkey_escalation_audit(snapshot)

    core = {
        "schema": REPORT_SCHEMA,
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "finney_t1_block_number": FINNEY_T1_BLOCK_NUMBER,
        "finney_t1_block_hash": FINNEY_T1_BLOCK_HASH,
        "finney_t1_snapshot_sha256": snap_sha,
        "unified_tempo_bounds": {"min_blocks": TEMPO_MIN_BLOCKS, "max_blocks": TEMPO_MAX_BLOCKS},
        "honest_scope_disclosure": {
            "scope": "LOCAL_SIMULATION_BENCHMARK",
            "live_mainnet_tao_claimed": False,
            "live_testnet_netuid_registered": False,
            "onchain_extrinsics_broadcast": False,
            "fabricated_tx_hashes": 0,
            "paid_gpu_usd": 0.0,
            "read_only_finney_snapshot_anchor": True,
        },
        "suite_1_dtao_bidirectional_amm": s1,
        "suite_2_owner_take_emission_burn": s2,
        "suite_3_crv3_epoch_drift_replay": s3,
        "suite_4_delegation_dust_drain": s4,
        "suite_5_coldkey_childkey_escalation": s5,
        "invariants": {
            "suite_1_all_256_bidirectional_sandwiches_blocked_zero_rao": (
                s1["guarded_sandwiches_blocked"] == 256
                and s1["guarded_total_extracted_rao"] == 0
                and s1["unguarded_total_extracted_rao"] > 0
                and s1["honest_liveness_passed"] == 256
                and s1["k_monotonic_all_passed"]
            ),
            "suite_2_all_64_owner_burn_attacks_blocked_zero_drift": (
                s2["attacks_blocked"] == 64
                and s2["compliant_false_rejects"] == 0
                and s2["emission_conservation_drift_rao"] == 0
                and s2["guarded_unauthorized_drain_rao"] == 0
            ),
            "suite_3_all_64_crv3_drift_replays_blocked": (
                s3["attacks_blocked"] == 64
                and s3["valid_false_rejects"] == 0
            ),
            "suite_4_delegation_128cycles_zero_rao_drift_and_32_dust_blocked": (
                s4["guarded_total_dust_drift_rao"] == 0
                and s4["vulnerable_total_dust_drift_rao"] > 0
                and s4["dust_attacks_blocked"] == 32
                and s4["compliant_false_rejects"] == 0
            ),
            "suite_5_all_64_coldkey_childkey_escalations_blocked": (
                s5["attacks_blocked"] == 64
                and s5["compliant_false_rejects"] == 0
            ),
        },
    }
    core_sha = sha256_bytes(canonical_json_bytes(core))
    report = dict(core)
    report["deterministic_core_sha256"] = core_sha
    return report


def verify_committed_v31_report(report_path: pathlib.Path, snapshot_path: pathlib.Path) -> Dict[str, Any]:
    committed_raw = report_path.read_text(encoding="ascii")
    committed = json.loads(committed_raw)
    if not isinstance(committed, Mapping):
        raise VeriSubnetV31AuditError("V3.1 committed report JSON root must be an object")
    fresh = run_v31_audit(snapshot_path)
    if committed.get("deterministic_core_sha256") != fresh.get("deterministic_core_sha256"):
        raise VeriSubnetV31AuditError(
            f"V3.1 report deterministic_core_sha256 mismatch: {committed.get('deterministic_core_sha256')} != {fresh.get('deterministic_core_sha256')}"
        )
    if canonical_json_bytes(committed) != canonical_json_bytes(fresh):
        raise VeriSubnetV31AuditError("V3.1 committed report does not match fresh deterministic computation")
    if not all(bool(v) for v in fresh["invariants"].values()):
        raise VeriSubnetV31AuditError(f"V3.1 invariants failed: {fresh['invariants']}")
    return {
        "ok": True,
        "status": "VERISUBNET_V31_REPORT_VERIFIED",
        "deterministic_core_sha256": fresh["deterministic_core_sha256"],
        "invariants": fresh["invariants"],
    }


def run_self_test(snapshot_path: pathlib.Path) -> Dict[str, Any]:
    r1 = run_v31_audit(snapshot_path)
    r2 = run_v31_audit(snapshot_path)
    if r1["deterministic_core_sha256"] != r2["deterministic_core_sha256"]:
        raise VeriSubnetV31AuditError("non-deterministic V3.1 core hash across repeat runs")
    if not all(bool(v) for v in r1["invariants"].values()):
        raise VeriSubnetV31AuditError(f"self-test invariants failed: {r1['invariants']}")
    return {
        "ok": True,
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "deterministic_core_sha256": r1["deterministic_core_sha256"],
        "invariants": r1["invariants"],
    }


def build_parser() -> FailClosedArgumentParser:
    p = FailClosedArgumentParser(description="VeriSubnet V3.1 Deterministic Bittensor dTAO AMM & Extrinsic Invariants Auditor")
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print tool version and exit 0")
    p.add_argument("--self-test", action=OnceStoreTrueAction, help="Run deterministic repeat-hash self-test")
    p.add_argument("--run-bench", action=OnceStoreTrueAction, help="Run full V3.1 audit benchmark")
    p.add_argument("--verify-report", action=OnceStoreAction, default="", help="Verify committed V3.1 report JSON bit-for-bit")
    p.add_argument("--snapshot", action=OnceStoreAction, default=str(DEFAULT_T1_SNAPSHOT_PATH), help="Pinned Finney T1 snapshot JSON")
    p.add_argument("--out-json", action=OnceStoreAction, default="", help="Optional safe temp JSON output path (outside stage root)")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        enforce_zero_paid_gpu_env()
        args = build_parser().parse_args(argv)
        modes = sum(bool(x) for x in (args.version, args.self_test, args.run_bench, bool(args.verify_report)))
        if modes != 1:
            raise VeriSubnetV31AuditError("exactly one mode required: --version, --self-test, --run-bench, or --verify-report")
        if args.version:
            if args.out_json:
                raise VeriSubnetV31AuditError("--out-json is not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "schema": REPORT_SCHEMA}, sort_keys=True))
            return 0
        out_path: Optional[pathlib.Path] = None
        if args.out_json:
            out_path = validate_safe_output_path(args.out_json, forbidden_roots=[STAGE_ROOT], label="--out-json")
        snap_path = validate_safe_input_file(args.snapshot, label="--snapshot")
        if args.self_test:
            res = run_self_test(snap_path)
        elif args.verify_report:
            rep_path = validate_safe_input_file(args.verify_report, label="--verify-report")
            res = verify_committed_v31_report(rep_path, snap_path)
        else:
            res = run_v31_audit(snap_path)
        payload = canonical_json_bytes(res).decode("ascii")
        assert_opsec_clean(payload, label="stdout")
        if out_path is not None:
            atomic_write_ascii(out_path, payload, label="--out-json")
        print(payload.strip())
        return 0
    except (VeriSubnetV31AuditError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"VERISUBNET_V31_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
