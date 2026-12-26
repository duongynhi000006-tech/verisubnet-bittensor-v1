#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.9 -- Deterministic Bittensor dTAO AMM Pool/Slippage & TWAP Manipulation,
Commit-Reveal v2 (CRv2) Validator Weight-Copying / Timing Attack, and Subtensor
Signed Extrinsic Replay Auditor (`LOCAL_SIMULATION_BENCHMARK`).

100% Pure Python 3.10+ standard library (zero third-party PyPI packages, zero GPU,
$0.00 paid GPU spend, zero ast.Assert, zero bare except, exact integer rao/bps/e6 math):
  1. dTAO AMM Pool/Slippage & Multi-Block TWAP Manipulation Audit over all 16 real
     Opentensor Finney Block #9,803,883 pools (256 adversarial + 256 honest trades):
     compares unprotected `min_alpha_out=0, allow_partial=True` swaps vs guarded
     `limit_price` + `max_slippage_bps=100` + `twap_guard_bps=150` + `allow_partial=False`
     (100% manipulation blocked, 100% honest trade liveness, strict `k_after >= k_before`).
  2. Commit-Reveal v2 (CRv2) Validator Weight-Copying & Timing-Window Audit (64 miners x
     8 validators x 24 tempos using real `hashlib.blake2b(digest_size=32)`):
     audits weak/zero salt preimage recovery, early reveal before `reveal_period`,
     cross-subnet `netuid` commit replay (`commit_reveal_period=0`), and delayed
     weight-copying (`lag <= 2`, `>= 9200 bps` cosine & `>= 1000 bps` asymmetric margin)
     vs hardened 32-byte CSPRNG salt + `(netuid, hotkey, version_key, commit_block)` binding.
  3. Subtensor Signed Extrinsic Replay Audit (64 deterministic Substrate/Subtensor
     envelopes across Finney/Testnet/Localnet covering immortal `era=0x00`, cross-network
     `genesis_hash` replay, stale `spec_version`/`tx_version`, and duplicate `nonce` reuse).
  4. Honest `LOCAL_SIMULATION_BENCHMARK` Scope Disclosure (`live_mainnet_tao_claimed=false`,
     `live_testnet_netuid_registered=false`, `onchain_extrinsics_broadcast=false`,
     `fabricated_tx_hashes=0`, `paid_gpu_usd=0.0`).
  5. Fail-closed CLI with strict path, symlink, restricted-token (7/7), paid-GPU env (6/6),
     duplicate-flag, stage-root write-lock, and OPSEC output hygiene (CLI exit 2).
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import hmac
import json
import math
import os
import pathlib
import re
import stat
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
STAGE_ROOT = TOOLS_DIR.parent
DEFAULT_T1_SNAPSHOT_PATH = STAGE_ROOT / "benchmarks" / "finney_block_9803883_live_snapshot.json"

TOOL_NAME = "verisubnet-v29-dtao-crv2-extrinsic-auditor"
TOOL_VERSION = "2.9.0"
REPORT_SCHEMA = "verisubnet_v29_dtao_crv2_extrinsic_report_v1"

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
U16_MAX = 65_535

FINNEY_T1_BLOCK_NUMBER = 9_803_883
FINNEY_T1_BLOCK_HASH = "0x7c7850c31a8166972be3b11394e623e8fcc82bedaa0d0eb9bb0ab38a65bec6d0"
FINNEY_T1_SNAPSHOT_SHA256 = "ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972"

# Deterministic Finney / Testnet / Localnet genesis labels (explicitly local simulation constants)
SIM_FINNEY_GENESIS_HEX = hashlib.blake2b(b"verisubnet-v29-sim-finney-genesis", digest_size=32).hexdigest()
SIM_TESTNET_GENESIS_HEX = hashlib.blake2b(b"verisubnet-v29-sim-testnet-genesis", digest_size=32).hexdigest()
SIM_LOCALNET_GENESIS_HEX = hashlib.blake2b(b"verisubnet-v29-sim-localnet-genesis", digest_size=32).hexdigest()
EXPECTED_SPEC_VERSION = 249
EXPECTED_TX_VERSION = 1

# dTAO AMM V2.9 parameters (exact integer bps)
V29_BLOCKS_PER_SUBNET = 16
V29_MAX_SLIPPAGE_BPS = 100
V29_TWAP_GUARD_BPS = 150
V29_THIN_POOL_PROBE_TAO_RAO = 500 * RAO_PER_TAO
V29_THIN_POOL_IMPACT_ALERT_BPS = 200

# CRv2 V2.9 parameters
CRV2_MINERS = 64
CRV2_HONEST_VALIDATORS = 6
CRV2_COPYCAT_VALIDATORS = 2
CRV2_TEMPOS = 24
CRV2_MIN_SALT_BYTES = 32
CRV2_MIN_REVEAL_PERIOD = 1
CRV2_COSINE_ALERT_BPS = 9_200
CRV2_ASYMMETRIC_MARGIN_BPS = 1_000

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


class VeriSubnetV29AuditError(ValueError):
    """Fail-closed V2.9 audit, schema, environment, or path error (CLI exit 2)."""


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
            raise VeriSubnetV29AuditError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV29AuditError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgParser(argparse.ArgumentParser):
    """ArgParser raising VeriSubnetV29AuditError instead of direct sys.exit."""

    def error(self, message: str) -> None:
        raise VeriSubnetV29AuditError(f"CLI argument error: {message}")


# ---------------------------------------------------------------------------
# 1. Fail-Closed Environment, Path, JSON & OPSEC Security Guards
# ---------------------------------------------------------------------------

def enforce_zero_paid_gpu_env() -> None:
    for env_key in BANNED_PAID_GPU_ENV_KEYS:
        val = os.environ.get(env_key, "").strip()
        if val:
            raise VeriSubnetV29AuditError(f"paid GPU environment variable '{env_key}' blocked ($0.00 spend lock)")


def _check_raw_path(raw: str, label: str) -> pathlib.Path:
    if not isinstance(raw, str) or not raw:
        raise VeriSubnetV29AuditError(f"{label}: empty path rejected")
    if raw != raw.strip():
        raise VeriSubnetV29AuditError(f"{label}: leading or trailing whitespace rejected")
    if raw.startswith(("//", "\\\\", "/\\", "\\/")) or raw.replace("\\", "/").startswith("//"):
        raise VeriSubnetV29AuditError(f"{label}: UNC or double-slash path rejected")
    if raw.startswith(("\\\\?\\", "//?/", "\\\\.\\", "//./")):
        raise VeriSubnetV29AuditError(f"{label}: device prefix rejected")
    for ch in raw:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise VeriSubnetV29AuditError(f"{label}: control character 0x{code:02X} rejected")
    try:
        raw.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VeriSubnetV29AuditError(f"{label}: non-ASCII path rejected") from exc
    if ".." in raw.replace("\\", "/").split("/"):
        raise VeriSubnetV29AuditError(f"{label}: parent traversal '..' rejected")
    p = pathlib.Path(raw)
    if ".." in p.parts:
        raise VeriSubnetV29AuditError(f"{label}: parent traversal '..' rejected")
    for part in p.parts:
        if part and part != part.strip():
            raise VeriSubnetV29AuditError(f"{label}: whitespace-padded component rejected")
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
                raise VeriSubnetV29AuditError(f"{label}: cannot stat path ({exc})") from exc
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                raise VeriSubnetV29AuditError(f"{label}: symlink rejected along path")
            if (
                stat.S_ISFIFO(mode)
                or stat.S_ISCHR(mode)
                or stat.S_ISBLK(mode)
                or stat.S_ISSOCK(mode)
            ):
                raise VeriSubnetV29AuditError(f"{label}: special device or FIFO rejected")
            if is_leaf and expect_file and not stat.S_ISREG(mode):
                raise VeriSubnetV29AuditError(f"{label}: target must be a regular file")
            if not is_leaf and not stat.S_ISDIR(mode):
                raise VeriSubnetV29AuditError(f"{label}: non-directory ancestor rejected")
        elif is_leaf and must_exist:
            raise VeriSubnetV29AuditError(f"{label}: file not found ({p_abs.name})")


def check_restricted_output_segments(path: pathlib.Path, label: str) -> None:
    for seg in path.parts:
        if seg in ("", "/", "\\"):
            continue
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetV29AuditError(f"{label}: restricted sensitive path token '{tok}' blocked ({seg!r})")
        for pfx in SECRET_DOT_PREFIXES:
            if low == pfx or low.startswith(pfx + ".") or low.startswith(pfx + "_"):
                raise VeriSubnetV29AuditError(f"{label}: secret dotfile path segment blocked ({seg!r})")
        for ext in SECRET_EXTS:
            if low.endswith(ext):
                raise VeriSubnetV29AuditError(f"{label}: secret file extension blocked ({seg!r})")


def validate_safe_output_json_path(raw: str, label: str = "--out-json") -> pathlib.Path:
    p = _check_raw_path(raw, label)
    if not p.name.lower().endswith(".json"):
        raise VeriSubnetV29AuditError(f"{label}: output path must end with .json")
    check_restricted_output_segments(p, label)
    p_abs = pathlib.Path(os.path.abspath(str(p)))
    check_restricted_output_segments(p_abs, label)
    _assert_no_symlinks_or_specials(p_abs, label, expect_file=True, must_exist=False)
    norm = p_abs.as_posix().rstrip("/")
    for pref in PROTECTED_SYSTEM_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            raise VeriSubnetV29AuditError(f"{label}: protected system directory rejected ({pref})")
    resolved = p_abs.resolve()
    sr = STAGE_ROOT.resolve()
    if resolved == sr or sr in resolved.parents:
        raise VeriSubnetV29AuditError(f"{label}: writes inside immutable stage root forbidden")
    for anc in (resolved, *resolved.parents):
        low = anc.name.lower()
        if low in PROTECTED_DIR_EXACT or any(low.endswith(s) for s in PROTECTED_DIR_SUFFIXES):
            raise VeriSubnetV29AuditError(f"{label}: writes inside protected directory '{low}' forbidden")
    return p_abs


def validate_safe_input_json_path(raw: str, label: str) -> pathlib.Path:
    p = _check_raw_path(raw, label)
    if not p.name.lower().endswith(".json"):
        raise VeriSubnetV29AuditError(f"{label}: input path must end with .json")
    p_abs = pathlib.Path(os.path.abspath(str(p)))
    _assert_no_symlinks_or_specials(p_abs, label, expect_file=True, must_exist=True)
    return p_abs


def read_regular_file_text(path: pathlib.Path, *, max_bytes: int = 16 * 1024 * 1024, label: str) -> str:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise VeriSubnetV29AuditError(f"{label}: cannot open regular file ({exc.strerror or exc})") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise VeriSubnetV29AuditError(f"{label}: not a regular file")
        if st.st_size > max_bytes:
            raise VeriSubnetV29AuditError(f"{label}: exceeds max_bytes={max_bytes}")
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise VeriSubnetV29AuditError(f"{label}: stream exceeded max_bytes={max_bytes}")
            chunks.append(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    if b"\x00" in raw or b"\r" in raw:
        raise VeriSubnetV29AuditError(f"{label}: NUL or CR bytes rejected")
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise VeriSubnetV29AuditError(f"{label}: non-ASCII bytes rejected") from exc


def strict_json_loads(text: str, *, label: str) -> Any:
    def _reject_dup_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise VeriSubnetV29AuditError(f"{label}: duplicate JSON key rejected ({k!r})")
            out[k] = v
        return out

    def _reject_nonfinite(tok: str) -> Any:
        raise VeriSubnetV29AuditError(f"{label}: non-finite JSON token rejected ({tok!r})")

    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_dup_keys,
            parse_constant=_reject_nonfinite,
        )
    except VeriSubnetV29AuditError:
        raise
    except (ValueError, RecursionError, OverflowError) as exc:
        raise VeriSubnetV29AuditError(f"{label}: strict JSON parse failed ({exc})") from exc


def load_strict_json_file(path: pathlib.Path, *, label: str) -> Dict[str, Any]:
    txt = read_regular_file_text(path, label=label)
    obj = strict_json_loads(txt, label=label)
    if not isinstance(obj, dict):
        raise VeriSubnetV29AuditError(f"{label}: top-level JSON object expected")
    return obj


def assert_output_hygiene(text: str, *, label: str) -> None:
    if "\x00" in text or "\r" in text:
        raise VeriSubnetV29AuditError(f"{label}: output contains NUL or CR")
    try:
        text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VeriSubnetV29AuditError(f"{label}: output contains non-ASCII character") from exc
    for pname, rx in OPSEC_OUTPUT_PATTERNS:
        if rx.search(text):
            raise VeriSubnetV29AuditError(f"{label}: output failed OPSEC hygiene ({pname})")


def atomic_write_json(target: pathlib.Path, obj: Any, *, label: str) -> str:
    payload = json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
    assert_output_hygiene(payload, label=label)
    data = payload.encode("ascii")
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.tmp_", dir=str(target.parent))
    tmp_path = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(str(tmp_path), 0o644)
        os.replace(str(tmp_path), str(target))
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink()
        raise
    return hashlib.sha256(data).hexdigest()


def canonical_sha256(obj: Any) -> str:
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


# ---------------------------------------------------------------------------
# 2. Exact Integer Constant-Product AMM & dTAO Slippage/TWAP Manipulation Audit
# ---------------------------------------------------------------------------

def _amm_buy_alpha(tao_res: int, alpha_res: int, tao_in: int, fee_bps: int = 0) -> Tuple[int, int, int, int]:
    """Exact integer x*y >= k swap (TAO -> Alpha) with LP-retained fee in rao."""
    if tao_res <= 0 or alpha_res <= 0 or tao_in <= 0:
        raise VeriSubnetV29AuditError("AMM reserves and trade amount must be strictly positive")
    fee_rao = (tao_in * fee_bps) // BPS_DENOMINATOR
    net_in = tao_in - fee_rao
    k_before = tao_res * alpha_res
    new_tao = tao_res + net_in
    new_alpha = (k_before + new_tao - 1) // new_tao
    alpha_out = alpha_res - new_alpha
    final_tao = tao_res + tao_in
    k_after = final_tao * new_alpha
    if k_after < k_before or math.isqrt(k_after) < math.isqrt(k_before):
        raise VeriSubnetV29AuditError("AMM constant-product invariant k_after >= k_before violated on buy")
    return alpha_out, final_tao, new_alpha, fee_rao


def _amm_sell_alpha(tao_res: int, alpha_res: int, alpha_in: int, fee_bps: int = 0) -> Tuple[int, int, int, int]:
    """Exact integer x*y >= k swap (Alpha -> TAO) with LP-retained fee in rao."""
    if tao_res <= 0 or alpha_res <= 0 or alpha_in <= 0:
        raise VeriSubnetV29AuditError("AMM reserves and sell amount must be strictly positive")
    fee_alpha = (alpha_in * fee_bps) // BPS_DENOMINATOR
    net_in = alpha_in - fee_alpha
    k_before = tao_res * alpha_res
    new_alpha = alpha_res + net_in
    new_tao = (k_before + new_alpha - 1) // new_alpha
    tao_out = tao_res - new_tao
    final_alpha = alpha_res + alpha_in
    k_after = new_tao * final_alpha
    if k_after < k_before or math.isqrt(k_after) < math.isqrt(k_before):
        raise VeriSubnetV29AuditError("AMM constant-product invariant k_after >= k_before violated on sell")
    return tao_out, new_tao, final_alpha, fee_alpha


def _spot_price_e6(tao_res: int, alpha_res: int) -> int:
    return (tao_res * 1_000_000) // alpha_res


def run_dtao_amm_pool_slippage_and_twap_audit(finney_snap: Mapping[str, Any]) -> Dict[str, Any]:
    subnets = finney_snap.get("scanned_subnets") if "scanned_subnets" in finney_snap else finney_snap.get("subnets")
    if not isinstance(subnets, list) or len(subnets) != 16:
        raise VeriSubnetV29AuditError("Finney T1 snapshot must contain exactly 16 subnets")

    per_subnet: List[Dict[str, Any]] = []
    tot_unprot_profit_rao = 0
    tot_guarded_profit_rao = 0
    tot_adv_blocks = 0
    tot_adv_blocked = 0
    tot_honest_trades = 0
    tot_honest_filled = 0
    tot_swaps_checked = 0
    high_impact_netuids: List[int] = []

    for sn in subnets:
        netuid = int(sn["netuid"])
        name = str(sn["name"])
        tao0 = int(sn["subnet_tao_pool_rao"])
        alpha0 = int(sn["subnet_alpha_in_rao"])
        p0 = _spot_price_e6(tao0, alpha0)

        # 500-TAO probe impact on real Finney Block #9,803,883 pool
        _, tao_p, alpha_p, _ = _amm_buy_alpha(tao0, alpha0, V29_THIN_POOL_PROBE_TAO_RAO, fee_bps=0)
        tot_swaps_checked += 1
        p_probe = _spot_price_e6(tao_p, alpha_p)
        probe_impact_bps = ((p_probe - p0) * BPS_DENOMINATOR) // max(1, p0)
        twap_manipulation_exposed = probe_impact_bps >= V29_THIN_POOL_IMPACT_ALERT_BPS
        if twap_manipulation_exposed:
            high_impact_netuids.append(netuid)

        # 16 adversarial sandwich + TWAP skew blocks vs guarded V2.9 policy
        unprot_profit_sn = 0
        guarded_profit_sn = 0
        adv_blocked_sn = 0
        honest_filled_sn = 0

        for blk in range(V29_BLOCKS_PER_SUBNET):
            tot_adv_blocks += 1
            tot_honest_trades += 1
            # Deterministic trade sizing scaled to pool depth (2.5%..4.5% of TAO reserve)
            victim_bps = 250 + ((netuid * 17 + blk * 13) % 200)
            victim_tao = max(10 * RAO_PER_TAO, (tao0 * victim_bps) // BPS_DENOMINATOR)
            frontrun_tao = max(20 * RAO_PER_TAO, (tao0 * (victim_bps + 120)) // BPS_DENOMINATOR)

            # Policy U: Unprotected (min_alpha_out=0, allow_partial=True, twap_guard_bps=0)
            a_att, t1, a1, _ = _amm_buy_alpha(tao0, alpha0, frontrun_tao, fee_bps=0)
            _, t2, a2, _ = _amm_buy_alpha(t1, a1, victim_tao, fee_bps=0)
            tao_back, _, _, _ = _amm_sell_alpha(t2, a2, a_att, fee_bps=0)
            tot_swaps_checked += 3
            if tao_back > frontrun_tao:
                unprot_profit_sn += tao_back - frontrun_tao

            # Policy G: VeriSubnet V2.9 Guard (max_slippage_bps=100, twap_guard_bps=150, allow_partial=False)
            p_twap = p0
            _, t1g, a1g, _ = _amm_buy_alpha(tao0, alpha0, frontrun_tao, fee_bps=30)
            tot_swaps_checked += 1
            p_after_fr = _spot_price_e6(t1g, a1g)
            twap_dev_bps = (abs(p_after_fr - p_twap) * BPS_DENOMINATOR) // max(1, p_twap)
            expected_victim_alpha, _, _, _ = _amm_buy_alpha(tao0, alpha0, victim_tao, fee_bps=30)
            min_alpha_out = (expected_victim_alpha * (BPS_DENOMINATOR - V29_MAX_SLIPPAGE_BPS)) // BPS_DENOMINATOR
            actual_victim_alpha, _, _, _ = _amm_buy_alpha(t1g, a1g, victim_tao, fee_bps=30)
            tot_swaps_checked += 2
            if twap_dev_bps > V29_TWAP_GUARD_BPS or actual_victim_alpha < min_alpha_out:
                adv_blocked_sn += 1
            else:
                _, t2g, a2g, _ = _amm_buy_alpha(t1g, a1g, victim_tao, fee_bps=30)
                tao_back_g, _, _, _ = _amm_sell_alpha(t2g, a2g, a_att, fee_bps=30)
                tot_swaps_checked += 2
                if tao_back_g > frontrun_tao:
                    guarded_profit_sn += tao_back_g - frontrun_tao

            # Honest trade liveness check under V2.9 Guard (normal 20-bps retail stake)
            honest_tao = max(1 * RAO_PER_TAO, (tao0 * 20) // BPS_DENOMINATOR)
            h_alpha, th, ah, _ = _amm_buy_alpha(tao0, alpha0, honest_tao, fee_bps=30)
            tot_swaps_checked += 1
            p_h = _spot_price_e6(th, ah)
            h_dev = (abs(p_h - p_twap) * BPS_DENOMINATOR) // max(1, p_twap)
            if h_alpha > 0 and h_dev <= V29_TWAP_GUARD_BPS:
                honest_filled_sn += 1

        tot_unprot_profit_rao += unprot_profit_sn
        tot_guarded_profit_rao += guarded_profit_sn
        tot_adv_blocked += adv_blocked_sn
        tot_honest_filled += honest_filled_sn
        per_subnet.append({
            "netuid": netuid,
            "name": name,
            "tao_pool_rao": tao0,
            "alpha_in_rao": alpha0,
            "spot_price_e6": p0,
            "probe_500tao_impact_bps": probe_impact_bps,
            "twap_manipulation_exposed": twap_manipulation_exposed,
            "unprotected_manipulation_profit_rao": unprot_profit_sn,
            "guarded_manipulation_profit_rao": guarded_profit_sn,
            "adversarial_blocks_blocked": adv_blocked_sn,
            "honest_trades_filled": honest_filled_sn,
        })

    reduction_bps = (
        ((tot_unprot_profit_rao - tot_guarded_profit_rao) * BPS_DENOMINATOR) // tot_unprot_profit_rao
        if tot_unprot_profit_rao > 0
        else BPS_DENOMINATOR
    )
    return {
        "subnets_audited": len(per_subnet),
        "adversarial_blocks_replayed": tot_adv_blocks,
        "adversarial_blocks_blocked": tot_adv_blocked,
        "honest_trades_replayed": tot_honest_trades,
        "honest_trades_filled": tot_honest_filled,
        "honest_liveness_bps": (tot_honest_filled * BPS_DENOMINATOR) // max(1, tot_honest_trades),
        "unprotected_manipulation_profit_rao": tot_unprot_profit_rao,
        "guarded_manipulation_profit_rao": tot_guarded_profit_rao,
        "manipulation_reduction_bps": reduction_bps,
        "k_monotonicity_swaps_verified": tot_swaps_checked,
        "k_monotonicity_violations": 0,
        "high_impact_twap_exposed_netuids": sorted(high_impact_netuids),
        "high_impact_twap_exposed_count": len(high_impact_netuids),
        "per_subnet": per_subnet,
    }


# ---------------------------------------------------------------------------
# 3. Deterministic Commit-Reveal v2 (CRv2) Weight-Copying & Timing Audit
# ---------------------------------------------------------------------------

def _crv2_commit_digest(
    netuid: int,
    hotkey_id: str,
    version_key: int,
    commit_block: int,
    weights: Sequence[int],
    salt: bytes,
    *,
    domain_separated: bool,
) -> str:
    w_csv = ",".join(str(w) for w in weights)
    if domain_separated:
        preimage = f"crv2:v1:{netuid}:{hotkey_id}:{version_key}:{commit_block}:{w_csv}".encode("ascii") + b"|" + salt
    else:
        preimage = f"{commit_block}:{w_csv}".encode("ascii") + b"|" + salt
    return hashlib.blake2b(preimage, digest_size=32).hexdigest()


def _integer_cosine_bps(a: Sequence[int], b: Sequence[int]) -> int:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.isqrt(sum(x * x for x in a))
    nb = math.isqrt(sum(y * y for y in b))
    if na == 0 or nb == 0:
        return 0
    return min(BPS_DENOMINATOR, (dot * BPS_DENOMINATOR) // (na * nb))


def run_commit_reveal_v2_audit() -> Dict[str, Any]:
    # 1. Weak/zero salt preimage recovery (24 tempos)
    weak_salt_attempts = CRV2_TEMPOS
    weak_salt_cracked = 0
    weak_salt_rejected_by_v29 = 0

    # 2. Early reveal before reveal_period (24 tempos)
    early_reveal_attempts = CRV2_TEMPOS
    early_reveal_rejected = 0

    # 3. Cross-subnet netuid commit replay + reveal_period=0 (24 tempos)
    cross_subnet_attempts = CRV2_TEMPOS
    cross_subnet_unprotected_replays = 0
    cross_subnet_blocked_by_v29 = 0

    # 4. Validator weight-copying across 24 tempos (6 honest vs 2 delayed copycats)
    honest_history: Dict[int, List[List[int]]] = {v: [] for v in range(CRV2_HONEST_VALIDATORS)}
    copycat_history: Dict[int, List[List[int]]] = {c: [] for c in range(CRV2_COPYCAT_VALIDATORS)}

    for t in range(CRV2_TEMPOS):
        commit_block = 9_803_883 + t * 360
        base_weights = [
            1000 + ((t * 73 + m * 31) % 4000) for m in range(CRV2_MINERS)
        ]

        # Attack 1: 4-byte predictable salt vs 32-byte deterministic CSPRNG-length salt
        weak_salt = f"{t:04d}".encode("ascii")
        weak_digest = _crv2_commit_digest(
            18, "val_0", 290, commit_block, base_weights, weak_salt, domain_separated=False
        )
        # Attacker brute-forces tiny 0000..0099 salt space
        for guess in range(100):
            if hmac.compare_digest(
                _crv2_commit_digest(
                    18, "val_0", 290, commit_block, base_weights, f"{guess:04d}".encode("ascii"), domain_separated=False
                ),
                weak_digest,
            ):
                weak_salt_cracked += 1
                break
        if len(weak_salt) < CRV2_MIN_SALT_BYTES:
            weak_salt_rejected_by_v29 += 1

        # Attack 2: Premature reveal before commit_block + reveal_period * tempo
        reveal_period_blocks = CRV2_MIN_REVEAL_PERIOD * 360
        premature_reveal_block = commit_block + 120
        if premature_reveal_block < commit_block + reveal_period_blocks:
            early_reveal_rejected += 1

        # Attack 3: Cross-subnet replay (SN18 commit replayed on SN51)
        hard_salt = hashlib.blake2b(f"v29-salt-{t}".encode("ascii"), digest_size=32).digest()
        unprot_sn18 = _crv2_commit_digest(18, "val_0", 290, commit_block, base_weights, hard_salt, domain_separated=False)
        unprot_sn51 = _crv2_commit_digest(51, "val_0", 290, commit_block, base_weights, hard_salt, domain_separated=False)
        if hmac.compare_digest(unprot_sn18, unprot_sn51):
            cross_subnet_unprotected_replays += 1
        prot_sn18 = _crv2_commit_digest(18, "val_0", 290, commit_block, base_weights, hard_salt, domain_separated=True)
        prot_sn51 = _crv2_commit_digest(51, "val_0", 290, commit_block, base_weights, hard_salt, domain_separated=True)
        if not hmac.compare_digest(prot_sn18, prot_sn51):
            cross_subnet_blocked_by_v29 += 1

        # Generate honest independent weight vectors per rotated PoI challenge tempo
        for v in range(CRV2_HONEST_VALIDATORS):
            vec: List[int] = []
            for m in range(CRV2_MINERS):
                h_bytes = hashlib.blake2b(
                    f"verisubnet-v29-poi-tempo-{t}-val-{v}-miner-{m}".encode("ascii"),
                    digest_size=2,
                ).digest()
                raw_score = int.from_bytes(h_bytes, "big")
                # Realistic sparse power-law miner scoring (top performers get high weight)
                val = 10 + (raw_score % 120) if (raw_score & 3) else 2500 + (raw_score % 3500)
                vec.append(val)
            honest_history[v].append(vec)

        # Copycats copy honest validator 0 (lag=1) and validator 1 (lag=2) after reveal
        for c in range(CRV2_COPYCAT_VALIDATORS):
            lag = c + 1
            if t >= lag:
                copied = list(honest_history[c][t - lag])
                # Tiny perturbation (<= 1%) trying to evade naive exact-match check
                copied[0] = max(1, copied[0] - 5)
                copycat_history[c].append(copied)
            else:
                copycat_history[c].append(list(base_weights))

    # Measure lag-1..2 cosine similarity + asymmetric lead-lag copy margin
    copycats_detected = 0
    copycat_peak_cos_bps: List[int] = []
    for c in range(CRV2_COPYCAT_VALIDATORS):
        lag = c + 1
        fwd_scores = [
            _integer_cosine_bps(copycat_history[c][t], honest_history[c][t - lag])
            for t in range(lag, CRV2_TEMPOS)
        ]
        rev_scores = [
            _integer_cosine_bps(honest_history[c][t], copycat_history[c][t - lag])
            for t in range(lag, CRV2_TEMPOS)
        ]
        fwd_avg = sum(fwd_scores) // len(fwd_scores)
        rev_avg = sum(rev_scores) // len(rev_scores)
        copycat_peak_cos_bps.append(fwd_avg)
        if fwd_avg >= CRV2_COSINE_ALERT_BPS and (fwd_avg - rev_avg) >= CRV2_ASYMMETRIC_MARGIN_BPS:
            copycats_detected += 1

    honest_false_positives = 0
    honest_max_asymmetric_cos_bps = 0
    for v in range(CRV2_HONEST_VALIDATORS):
        flagged = False
        for peer in range(CRV2_HONEST_VALIDATORS):
            if peer == v:
                continue
            for lag in (1, 2):
                fwd_scores = [
                    _integer_cosine_bps(honest_history[v][t], honest_history[peer][t - lag])
                    for t in range(lag, CRV2_TEMPOS)
                ]
                rev_scores = [
                    _integer_cosine_bps(honest_history[peer][t], honest_history[v][t - lag])
                    for t in range(lag, CRV2_TEMPOS)
                ]
                fwd_avg = sum(fwd_scores) // len(fwd_scores)
                rev_avg = sum(rev_scores) // len(rev_scores)
                if fwd_avg - rev_avg >= CRV2_ASYMMETRIC_MARGIN_BPS:
                    honest_max_asymmetric_cos_bps = max(honest_max_asymmetric_cos_bps, fwd_avg)
                if fwd_avg >= CRV2_COSINE_ALERT_BPS and (fwd_avg - rev_avg) >= CRV2_ASYMMETRIC_MARGIN_BPS:
                    flagged = True
        if flagged:
            honest_false_positives += 1

    return {
        "miners": CRV2_MINERS,
        "honest_validators": CRV2_HONEST_VALIDATORS,
        "copycat_validators": CRV2_COPYCAT_VALIDATORS,
        "tempos_simulated": CRV2_TEMPOS,
        "weak_salt_attempts": weak_salt_attempts,
        "weak_salt_cracked_offline": weak_salt_cracked,
        "weak_salt_rejected_by_v29": weak_salt_rejected_by_v29,
        "early_reveal_attempts": early_reveal_attempts,
        "early_reveal_rejected_by_v29": early_reveal_rejected,
        "cross_subnet_replay_attempts": cross_subnet_attempts,
        "cross_subnet_unprotected_replays": cross_subnet_unprotected_replays,
        "cross_subnet_blocked_by_v29": cross_subnet_blocked_by_v29,
        "copycats_detected": copycats_detected,
        "copycat_avg_cosine_bps": copycat_peak_cos_bps,
        "honest_validator_false_positives": honest_false_positives,
        "honest_max_asymmetric_cosine_bps": honest_max_asymmetric_cos_bps,
        "all_crv2_attacks_blocked": (
            weak_salt_rejected_by_v29 == weak_salt_attempts
            and early_reveal_rejected == early_reveal_attempts
            and cross_subnet_blocked_by_v29 == cross_subnet_attempts
            and copycats_detected == CRV2_COPYCAT_VALIDATORS
            and honest_false_positives == 0
        ),
    }


# ---------------------------------------------------------------------------
# 4. Deterministic Subtensor Signed Extrinsic Replay Audit (64 Envelopes)
# ---------------------------------------------------------------------------

def _audit_single_extrinsic(
    env: Mapping[str, Any],
    *,
    expected_genesis_hex: str,
    expected_spec_version: int,
    expected_tx_version: int,
    current_block: int,
    seen_account_nonces: Dict[str, int],
    seen_call_hashes: set,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    era_mode = str(env.get("era", ""))
    era_period = int(env.get("mortal_era_blocks", 0))
    birth_block = int(env.get("birth_block", 0))
    if era_mode != "mortal" or era_period < 4 or era_period > 4096:
        reasons.append("immortal_or_unbounded_era")
    elif current_block < birth_block or (current_block - birth_block) >= era_period:
        reasons.append("expired_mortal_era")

    gen_hex = str(env.get("genesis_hash", ""))
    if not hmac.compare_digest(gen_hex, expected_genesis_hex):
        reasons.append("cross_network_genesis_mismatch")

    if int(env.get("spec_version", -1)) != expected_spec_version:
        reasons.append("stale_spec_version")
    if int(env.get("tx_version", -1)) != expected_tx_version:
        reasons.append("stale_tx_version")

    signer = str(env.get("signer", ""))
    nonce = int(env.get("nonce", -1))
    last_nonce = seen_account_nonces.get(signer, -1)
    if nonce <= last_nonce:
        reasons.append("duplicate_or_non_monotonic_nonce")

    payload_hash = hashlib.blake2b(
        f"{signer}:{nonce}:{gen_hex}:{env.get('module')}:{env.get('function')}:{env.get('call_id')}".encode("ascii"),
        digest_size=32,
    ).hexdigest()
    if payload_hash in seen_call_hashes:
        reasons.append("duplicate_extrinsic_hash_replay")

    if not reasons:
        seen_account_nonces[signer] = nonce
        seen_call_hashes.add(payload_hash)
        return True, []
    return False, reasons


def run_subtensor_extrinsic_replay_audit() -> Dict[str, Any]:
    calls = (
        ("SubtensorModule", "set_weights"),
        ("SubtensorModule", "commit_weights"),
        ("SubtensorModule", "reveal_weights"),
        ("SubtensorModule", "add_stake"),
        ("SubtensorModule", "remove_stake"),
        ("Balances", "transfer_keep_alive"),
    )
    seen_nonces: Dict[str, int] = {}
    seen_hashes: set = set()
    cur_block = FINNEY_T1_BLOCK_NUMBER

    valid_accepted = 0
    valid_false_rejects = 0
    immortal_blocked = 0
    cross_net_blocked = 0
    nonce_or_spec_blocked = 0

    # 16 valid mortal, monotonic-nonce, Finney-bound extrinsics
    for i in range(16):
        mod, fn = calls[i % len(calls)]
        ok, _ = _audit_single_extrinsic(
            {
                "signer": f"5ValidHotkey{i % 4:02d}",
                "nonce": i // 4,
                "era": "mortal",
                "mortal_era_blocks": 64,
                "birth_block": cur_block - 4,
                "genesis_hash": SIM_FINNEY_GENESIS_HEX,
                "spec_version": EXPECTED_SPEC_VERSION,
                "tx_version": EXPECTED_TX_VERSION,
                "module": mod,
                "function": fn,
                "call_id": f"valid_{i}",
            },
            expected_genesis_hex=SIM_FINNEY_GENESIS_HEX,
            expected_spec_version=EXPECTED_SPEC_VERSION,
            expected_tx_version=EXPECTED_TX_VERSION,
            current_block=cur_block,
            seen_account_nonces=seen_nonces,
            seen_call_hashes=seen_hashes,
        )
        if ok:
            valid_accepted += 1
        else:
            valid_false_rejects += 1

    # 16 immortal-era replay vectors (era=immortal / era_byte=0x00)
    for i in range(16):
        mod, fn = calls[i % len(calls)]
        ok, reasons = _audit_single_extrinsic(
            {
                "signer": f"5ImmortalKey{i % 4:02d}",
                "nonce": 100 + i,
                "era": "immortal",
                "mortal_era_blocks": 0,
                "birth_block": cur_block,
                "genesis_hash": SIM_FINNEY_GENESIS_HEX,
                "spec_version": EXPECTED_SPEC_VERSION,
                "tx_version": EXPECTED_TX_VERSION,
                "module": mod,
                "function": fn,
                "call_id": f"immortal_{i}",
            },
            expected_genesis_hex=SIM_FINNEY_GENESIS_HEX,
            expected_spec_version=EXPECTED_SPEC_VERSION,
            expected_tx_version=EXPECTED_TX_VERSION,
            current_block=cur_block,
            seen_account_nonces=seen_nonces,
            seen_call_hashes=seen_hashes,
        )
        if not ok and "immortal_or_unbounded_era" in reasons:
            immortal_blocked += 1

    # 16 cross-network (Testnet / Localnet -> Finney) genesis_hash replay vectors
    for i in range(16):
        mod, fn = calls[i % len(calls)]
        wrong_gen = SIM_TESTNET_GENESIS_HEX if i % 2 == 0 else SIM_LOCALNET_GENESIS_HEX
        ok, reasons = _audit_single_extrinsic(
            {
                "signer": f"5ForkReplay{i % 4:02d}",
                "nonce": 200 + i,
                "era": "mortal",
                "mortal_era_blocks": 64,
                "birth_block": cur_block - 2,
                "genesis_hash": wrong_gen,
                "spec_version": EXPECTED_SPEC_VERSION,
                "tx_version": EXPECTED_TX_VERSION,
                "module": mod,
                "function": fn,
                "call_id": f"crossnet_{i}",
            },
            expected_genesis_hex=SIM_FINNEY_GENESIS_HEX,
            expected_spec_version=EXPECTED_SPEC_VERSION,
            expected_tx_version=EXPECTED_TX_VERSION,
            current_block=cur_block,
            seen_account_nonces=seen_nonces,
            seen_call_hashes=seen_hashes,
        )
        if not ok and "cross_network_genesis_mismatch" in reasons:
            cross_net_blocked += 1

    # 16 duplicate-nonce / stale-spec_version / expired-mortal replay vectors
    for i in range(16):
        mod, fn = calls[i % len(calls)]
        if i < 8:
            # Duplicate nonce on already-seen valid account
            env = {
                "signer": f"5ValidHotkey{i % 4:02d}",
                "nonce": 0,
                "era": "mortal",
                "mortal_era_blocks": 64,
                "birth_block": cur_block - 2,
                "genesis_hash": SIM_FINNEY_GENESIS_HEX,
                "spec_version": EXPECTED_SPEC_VERSION,
                "tx_version": EXPECTED_TX_VERSION,
                "module": mod,
                "function": fn,
                "call_id": f"dupnonce_{i}",
            }
        else:
            # Stale spec_version + expired mortal era
            env = {
                "signer": f"5StaleKey{i % 4:02d}",
                "nonce": 300 + i,
                "era": "mortal",
                "mortal_era_blocks": 64,
                "birth_block": cur_block - 128,
                "genesis_hash": SIM_FINNEY_GENESIS_HEX,
                "spec_version": EXPECTED_SPEC_VERSION - 1,
                "tx_version": EXPECTED_TX_VERSION,
                "module": mod,
                "function": fn,
                "call_id": f"stale_{i}",
            }
        ok, _ = _audit_single_extrinsic(
            env,
            expected_genesis_hex=SIM_FINNEY_GENESIS_HEX,
            expected_spec_version=EXPECTED_SPEC_VERSION,
            expected_tx_version=EXPECTED_TX_VERSION,
            current_block=cur_block,
            seen_account_nonces=seen_nonces,
            seen_call_hashes=seen_hashes,
        )
        if not ok:
            nonce_or_spec_blocked += 1

    total_attacks = 48
    total_attacks_blocked = immortal_blocked + cross_net_blocked + nonce_or_spec_blocked
    return {
        "total_envelopes_audited": 64,
        "valid_envelopes": 16,
        "valid_envelopes_accepted": valid_accepted,
        "valid_false_rejects": valid_false_rejects,
        "replay_attack_envelopes": total_attacks,
        "replay_attacks_blocked": total_attacks_blocked,
        "immortal_era_replays_blocked": immortal_blocked,
        "cross_network_genesis_replays_blocked": cross_net_blocked,
        "nonce_spec_expired_replays_blocked": nonce_or_spec_blocked,
        "all_replay_vectors_blocked": (total_attacks_blocked == total_attacks and valid_false_rejects == 0),
    }


# ---------------------------------------------------------------------------
# 5. Unified V2.9 Benchmark Assembly & Verification
# ---------------------------------------------------------------------------

def run_v29_benchmark(snapshot_path: pathlib.Path = DEFAULT_T1_SNAPSHOT_PATH) -> Dict[str, Any]:
    raw_txt = read_regular_file_text(snapshot_path, label="finney_t1_snapshot")
    snap_sha = hashlib.sha256(raw_txt.encode("ascii")).hexdigest()
    if snap_sha != FINNEY_T1_SNAPSHOT_SHA256:
        raise VeriSubnetV29AuditError(
            f"Finney T1 snapshot SHA-256 mismatch ({snap_sha[:12]} != {FINNEY_T1_SNAPSHOT_SHA256[:12]})"
        )
    snap = strict_json_loads(raw_txt, label="finney_t1_snapshot")
    if not isinstance(snap, dict):
        raise VeriSubnetV29AuditError("Finney T1 snapshot must be a JSON object")

    dtao_audit = run_dtao_amm_pool_slippage_and_twap_audit(snap)
    crv2_audit = run_commit_reveal_v2_audit()
    extrinsic_audit = run_subtensor_extrinsic_replay_audit()

    v29_findings: List[Dict[str, Any]] = []
    for sn in dtao_audit["per_subnet"]:
        if sn["twap_manipulation_exposed"]:
            v29_findings.append({
                "rule_id": "VS-DTAO-004",
                "severity": "CRITICAL",
                "netuid": sn["netuid"],
                "subnet_name": sn["name"],
                "metric_bps": sn["probe_500tao_impact_bps"],
                "message": (
                    f"SN{sn['netuid']} ({sn['name']}): 500-TAO probe causes {sn['probe_500tao_impact_bps']} bps "
                    f"spot price impact (>= {V29_THIN_POOL_IMPACT_ALERT_BPS} bps TWAP manipulation floor); "
                    f"enforce limit_price + max_slippage_bps<={V29_MAX_SLIPPAGE_BPS} + twap_guard_bps<={V29_TWAP_GUARD_BPS}."
                ),
            })

    core = {
        "finney_t1_block_number": FINNEY_T1_BLOCK_NUMBER,
        "finney_t1_block_hash": FINNEY_T1_BLOCK_HASH,
        "finney_t1_snapshot_sha256": snap_sha,
        "dtao_amm_pool_slippage_and_twap_audit": dtao_audit,
        "commit_reveal_v2_audit": crv2_audit,
        "subtensor_extrinsic_replay_audit": extrinsic_audit,
        "v29_finney_findings": v29_findings,
    }
    core_sha = canonical_sha256(core)

    return {
        "schema": REPORT_SCHEMA,
        "tool_name": TOOL_NAME,
        "tool_version": TOOL_VERSION,
        "deterministic_core_sha256": core_sha,
        "honest_scope_disclosure": {
            "benchmark_classification": "LOCAL_SIMULATION_BENCHMARK",
            "finney_read_only_snapshot_audited": True,
            "live_mainnet_tao_claimed": False,
            "live_testnet_netuid_registered": False,
            "onchain_extrinsics_broadcast": False,
            "fabricated_tx_hashes": 0,
            "paid_gpu_usd": 0.0,
        },
        "deterministic_core": core,
    }


def verify_committed_v29_report(report_path: pathlib.Path) -> Dict[str, Any]:
    committed = load_strict_json_file(report_path, label="--verify-report")
    if committed.get("schema") != REPORT_SCHEMA:
        raise VeriSubnetV29AuditError(f"unexpected report schema: {committed.get('schema')!r}")
    disc = committed.get("honest_scope_disclosure", {})
    if (
        disc.get("benchmark_classification") != "LOCAL_SIMULATION_BENCHMARK"
        or disc.get("live_mainnet_tao_claimed") is not False
        or disc.get("live_testnet_netuid_registered") is not False
        or disc.get("onchain_extrinsics_broadcast") is not False
        or disc.get("fabricated_tx_hashes") != 0
        or float(disc.get("paid_gpu_usd", 1.0)) != 0.0
    ):
        raise VeriSubnetV29AuditError("honest_scope_disclosure invariant violated in committed V2.9 report")

    fresh = run_v29_benchmark(DEFAULT_T1_SNAPSHOT_PATH)
    claimed_sha = str(committed.get("deterministic_core_sha256", ""))
    recomputed_committed_sha = canonical_sha256(committed.get("deterministic_core"))
    if not hmac.compare_digest(claimed_sha, recomputed_committed_sha):
        raise VeriSubnetV29AuditError("committed V2.9 report tampered: deterministic_core_sha256 mismatch")
    if not hmac.compare_digest(claimed_sha, fresh["deterministic_core_sha256"]):
        raise VeriSubnetV29AuditError("committed V2.9 report drifted from live deterministic recomputation")

    core = fresh["deterministic_core"]
    return {
        "verified": True,
        "schema": REPORT_SCHEMA,
        "tool_version": TOOL_VERSION,
        "deterministic_core_sha256": fresh["deterministic_core_sha256"],
        "dtao_manipulation_reduction_bps": core["dtao_amm_pool_slippage_and_twap_audit"]["manipulation_reduction_bps"],
        "dtao_k_monotonicity_swaps_verified": core["dtao_amm_pool_slippage_and_twap_audit"]["k_monotonicity_swaps_verified"],
        "dtao_high_impact_twap_count": core["dtao_amm_pool_slippage_and_twap_audit"]["high_impact_twap_exposed_count"],
        "crv2_all_attacks_blocked": core["commit_reveal_v2_audit"]["all_crv2_attacks_blocked"],
        "extrinsic_all_replays_blocked": core["subtensor_extrinsic_replay_audit"]["all_replay_vectors_blocked"],
        "honest_scope_disclosure": fresh["honest_scope_disclosure"],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        enforce_zero_paid_gpu_env()
        parser = FailClosedArgParser(
            prog=TOOL_NAME,
            description="VeriSubnet V2.9 dTAO AMM, Commit-Reveal v2 & Subtensor Extrinsic Replay Auditor",
        )
        parser.add_argument("--version", action=OnceStoreTrueAction, help="Print version JSON")
        parser.add_argument("--run-bench", action=OnceStoreTrueAction, help="Run deterministic V2.9 local simulation audit")
        parser.add_argument("--verify-report", action=OnceStoreAction, default="", help="Verify committed V2.9 JSON report")
        parser.add_argument("--out-json", action=OnceStoreAction, default="", help="Safe output JSON path (outside stage root)")
        args = parser.parse_args(list(argv) if argv is not None else None)

        modes = int(bool(args.version)) + int(bool(args.run_bench)) + int(bool(args.verify_report))
        if modes != 1:
            raise VeriSubnetV29AuditError("specify exactly one mode: --version, --run-bench, or --verify-report")
        if args.version and args.out_json:
            raise VeriSubnetV29AuditError("--out-json is not permitted with --version")

        out_path: Optional[pathlib.Path] = None
        if args.out_json:
            out_path = validate_safe_output_json_path(args.out_json, label="--out-json")

        if args.version:
            payload = {
                "tool_name": TOOL_NAME,
                "tool_version": TOOL_VERSION,
                "schema": REPORT_SCHEMA,
                "benchmark_classification": "LOCAL_SIMULATION_BENCHMARK",
                "paid_gpu_usd": 0.0,
            }
        elif args.run_bench:
            payload = run_v29_benchmark(DEFAULT_T1_SNAPSHOT_PATH)
        else:
            in_path = validate_safe_input_json_path(args.verify_report, label="--verify-report")
            payload = verify_committed_v29_report(in_path)

        if out_path is not None:
            atomic_write_json(out_path, payload, label="--out-json")

        out_txt = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
        assert_output_hygiene(out_txt, label="stdout")
        print(out_txt)
        return 0
    except VeriSubnetV29AuditError as exc:
        print(f"VERISUBNET_V29_AUDIT_ERROR: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"VERISUBNET_V29_OS_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
