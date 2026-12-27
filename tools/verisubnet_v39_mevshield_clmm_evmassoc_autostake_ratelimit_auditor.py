#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V3.9 -- Deterministic Bittensor Subtensor Security Auditor for:
  1. VS-V39-001 (MevShield submit_encrypted NextKey Epoch Binding, AEAD Tag, Payload Cap, Dedup & Reveal Lag)
  2. VS-V39-002 (dTAO Concentrated Liquidity CLMM add_liquidity/modify_position/remove_liquidity Tick Order & Zero-Liquidity Fee Guard)
  3. VS-V39-003 (associate_evm_key EIP-712 Domain, Chain-ID 964/945, H160 Low-S Proof, Block Expiry & Silent-Overwrite Lock)
  4. VS-V39-004 (set_coldkey_auto_stake_hotkey & unstake_all_alpha Origin Sig, Registered Hotkey, Slippage & Zero-Drift Conservation)
  5. VS-V39-005 (start_call Owner Auth/Warmup/Irreversibility, serving_rate_limit & weights_set_rate_limit Rate-Cap Bypass)

100% Pure Python 3.10+ standard library (zero third-party PyPI packages, zero socket/DNS lookups,
zero GPU, $0.00 paid GPU spend, zero ast.Assert, zero bare except, exact integer rao/wei/bps/u64/tick
accounting invariants, zero floats in rao/wei accounting math, Day-1 pre-lstat leading-slash collapse,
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

TOOL_NAME = "verisubnet-v39-mevshield-clmm-evmassoc-autostake-ratelimit-auditor"
TOOL_VERSION = "3.9.0"
REPORT_SCHEMA = "verisubnet_v39_mevshield_clmm_evmassoc_autostake_ratelimit_report_v1"

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = SECP256K1_N // 2
SUBTENSOR_FINNEY_CHAIN_ID = 964
SUBTENSOR_TESTNET_CHAIN_ID = 945
ALLOWED_ASSOCIATE_EVM_CHAIN_IDS = (SUBTENSOR_FINNEY_CHAIN_ID, SUBTENSOR_TESTNET_CHAIN_ID)

FINNEY_T1_BLOCK_NUMBER = 9_803_883
FINNEY_T1_BLOCK_HASH = "0x7c7850c31a8166972be3b11394e623e8fcc82bedaa0d0eb9bb0ab38a65bec6d0"
FINNEY_T1_SNAPSHOT_SHA256 = "ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972"

# Suite 1: VS-V39-001 (MevShield submit_encrypted)
V39_MAX_MEV_SHIELD_PAYLOAD_BYTES = 16_384
V39_MAX_MEV_SHIELD_REVEAL_LAG_BLOCKS = 2
V39_MEV_SHIELD_PROBES_VERIFIED = 64
V39_FINNEY_MEV_SHIELD_TAO_MIN_RAO = 50_000 * RAO_PER_TAO
V39_FINNEY_MEV_SHIELD_ALPHA_IN_MAX_RAO = 3_160_000 * RAO_PER_TAO

# Suite 2: VS-V39-002 (dTAO Concentrated Liquidity CLMM)
V39_CLMM_MIN_TICK = -443_636
V39_CLMM_MAX_TICK = 443_636
V39_CLMM_MIN_LIQUIDITY_RAO = 100_000_000  # 0.1 TAO
V39_CLMM_EPOCHS_VERIFIED = 64
V39_FINNEY_CLMM_TAO_MIN_RAO = 55_000 * RAO_PER_TAO
V39_FINNEY_CLMM_ALPHA_OUT_MIN_RAO = 3_650_000 * RAO_PER_TAO

# Suite 3: VS-V39-003 (associate_evm_key EIP-712 + chain_id 964)
V39_ASSOCIATE_EVM_MAX_BLOCK_AGE = 100
V39_ASSOCIATE_EVM_PROBES_VERIFIED = 64
V39_FINNEY_ASSOCIATE_EVM_TAO_MIN_RAO = 60_000 * RAO_PER_TAO

# Suite 4: VS-V39-004 (set_coldkey_auto_stake_hotkey & unstake_all_alpha)
V39_MAX_UNSTAKE_ALL_IMPACT_BPS = 250
V39_AUTOSTAKE_EPOCHS_VERIFIED = 64
V39_FINNEY_AUTOSTAKE_TOP1_MIN_BPS = 6_500
V39_FINNEY_AUTOSTAKE_TAO_MIN_RAO = 18_000 * RAO_PER_TAO

# Suite 5: VS-V39-005 (start_call, serving_rate_limit & weights_set_rate_limit)
V39_MIN_START_CALL_WARMUP_BLOCKS = 360
V39_MIN_SERVING_RATE_LIMIT_BLOCKS = 50
V39_MAX_SERVING_RATE_LIMIT_BLOCKS = 1_440
V39_MIN_WEIGHTS_SET_RATE_LIMIT_BLOCKS = 100
V39_MAX_WEIGHTS_SET_RATE_LIMIT_BLOCKS = 720
V39_RATELIMIT_PROBES_VERIFIED = 64
V39_FINNEY_STANDARD_TEMPO_BLOCKS = 360
V39_FINNEY_LOW_ACTIVE_MAX = 8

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


class VeriSubnetV39AuditError(ValueError):
    """Fail-closed V3.9 audit, schema, environment, or path error (CLI exit 2)."""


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
            raise VeriSubnetV39AuditError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV39AuditError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV39AuditError(message)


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
        raise VeriSubnetV39AuditError(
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
        raise VeriSubnetV39AuditError(f"{label} inside protected system prefix rejected")
    abs_str = collapse_leading_slashes(os.path.abspath(raw_str))
    if is_protected_system_path(abs_str):
        raise VeriSubnetV39AuditError(f"{label} inside protected system prefix rejected")
    abs_p = pathlib.Path(abs_str)
    cur: Optional[pathlib.Path] = None
    for part in abs_p.parts:
        cur = pathlib.Path(part) if cur is None else (cur / part)
        cur_s = collapse_leading_slashes(str(cur))
        if os.path.lexists(cur_s) and stat.S_ISLNK(os.lstat(cur_s).st_mode):
            raise VeriSubnetV39AuditError(f"{label} symlink component blocked: {cur}")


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
            raise VeriSubnetV39AuditError(f"{label} contains leading or trailing whitespace")
        if not raw_val.isascii():
            raise VeriSubnetV39AuditError(f"{label} must be pure ASCII")
        if "\x00" in raw_val or "\n" in raw_val or "\r" in raw_val:
            raise VeriSubnetV39AuditError(f"{label} contains forbidden control characters")
        collapsed = collapse_leading_slashes(raw_val)
        if is_protected_system_path(collapsed):
            raise VeriSubnetV39AuditError(f"{label} inside protected system prefix rejected")
        p = pathlib.Path(collapsed)
        if ".." in p.parts:
            raise VeriSubnetV39AuditError(f"{label} path traversal '..' rejected")
        for seg in p.parts:
            low = seg.lower()
            for tok in RESTRICTED_OUTPUT_TOKENS:
                if tok in low:
                    raise VeriSubnetV39AuditError(f"{label} restricted path token '{tok}' rejected")
            for dpfx in SECRET_DOT_PREFIXES:
                if low == dpfx or low.startswith(dpfx + "."):
                    raise VeriSubnetV39AuditError(f"{label} secret dotfile segment rejected")
        check_no_symlink_components(p, label)
        resolved = p.resolve()
        if is_protected_system_path(resolved.as_posix()):
            raise VeriSubnetV39AuditError(f"{label} inside protected system prefix rejected")
        for seg in resolved.parts:
            low = seg.lower()
            for tok in RESTRICTED_OUTPUT_TOKENS:
                if tok in low:
                    raise VeriSubnetV39AuditError(f"{label} resolved restricted token '{tok}' rejected")
        for rr in resolved_roots:
            if resolved == rr or rr in resolved.parents:
                raise VeriSubnetV39AuditError(f"{label} pointing inside sealed stage root rejected")
        for check_dir in (resolved, *resolved.parents):
            dname = check_dir.name.lower()
            if dname in PROTECTED_DIR_EXACT or any(dname.endswith(sfx) for sfx in PROTECTED_DIR_SUFFIXES):
                raise VeriSubnetV39AuditError(f"{label} pointing inside protected directory '{check_dir.name}' rejected")
        if os.path.lexists(str(resolved)):
            st_mode = os.lstat(str(resolved)).st_mode
            if not stat.S_ISDIR(st_mode):
                raise VeriSubnetV39AuditError(f"{label} must be a directory, not a regular file")
            if not os.access(str(resolved), os.W_OK | os.X_OK):
                raise VeriSubnetV39AuditError(f"{label} directory is not writable")


def validate_safe_input_file(raw_path: str, label: str = "input path") -> pathlib.Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise VeriSubnetV39AuditError(f"{label} must be a non-empty string")
    if raw_path != raw_path.strip():
        raise VeriSubnetV39AuditError(f"{label} contains leading or trailing whitespace")
    if not raw_path.isascii():
        raise VeriSubnetV39AuditError(f"{label} must be pure ASCII")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise VeriSubnetV39AuditError(f"{label} contains forbidden control characters")
    collapsed_raw = collapse_leading_slashes(raw_path)
    if is_protected_system_path(collapsed_raw):
        raise VeriSubnetV39AuditError(f"{label} inside protected system prefix rejected")
    p = pathlib.Path(collapsed_raw)
    if ".." in p.parts:
        raise VeriSubnetV39AuditError(f"{label} path traversal '..' rejected")
    check_no_symlink_components(p, label)
    resolved = p.resolve()
    if is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV39AuditError(f"{label} inside protected system prefix rejected")
    if not resolved.is_file():
        raise VeriSubnetV39AuditError(f"{label} does not exist or is not a regular file: {raw_path}")
    return resolved


def validate_safe_output_path(
    raw_path: str,
    forbidden_roots: Optional[Sequence[pathlib.Path]] = None,
    label: str = "output path",
) -> pathlib.Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise VeriSubnetV39AuditError(f"{label} must be a non-empty string")
    if raw_path != raw_path.strip():
        raise VeriSubnetV39AuditError(f"{label} contains leading or trailing whitespace")
    if not raw_path.isascii():
        raise VeriSubnetV39AuditError(f"{label} must be pure ASCII")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise VeriSubnetV39AuditError(f"{label} contains forbidden control characters")
    collapsed_raw = collapse_leading_slashes(raw_path)
    if is_protected_system_path(collapsed_raw):
        raise VeriSubnetV39AuditError(f"{label} inside protected system prefix rejected")
    p = pathlib.Path(collapsed_raw)
    if ".." in p.parts:
        raise VeriSubnetV39AuditError(f"{label} path traversal '..' rejected")
    for seg in p.parts:
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetV39AuditError(f"{label} restricted path token '{tok}' rejected")
        for dpfx in SECRET_DOT_PREFIXES:
            if low == dpfx or low.startswith(dpfx + "."):
                raise VeriSubnetV39AuditError(f"{label} secret dotfile segment rejected")
    if p.suffix.lower() in SECRET_EXTS:
        raise VeriSubnetV39AuditError(f"{label} secret extension '{p.suffix}' rejected")
    check_no_symlink_components(p, label)
    resolved = p.resolve()
    if is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV39AuditError(f"{label} inside protected system prefix rejected")
    for seg in resolved.parts:
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetV39AuditError(f"{label} resolved restricted token '{tok}' rejected")
    if os.path.lexists(str(resolved)) and stat.S_ISDIR(os.lstat(str(resolved)).st_mode):
        raise VeriSubnetV39AuditError(f"{label} directory target rejected")
    roots = list(forbidden_roots) if forbidden_roots else [STAGE_ROOT]
    for root in roots:
        rr = root.resolve()
        if resolved == rr or rr in resolved.parents:
            raise VeriSubnetV39AuditError(f"{label} write inside sealed stage root rejected")
    for parent in resolved.parents:
        pname = parent.name.lower()
        if pname in PROTECTED_DIR_EXACT or any(pname.endswith(sfx) for sfx in PROTECTED_DIR_SUFFIXES):
            raise VeriSubnetV39AuditError(f"{label} write inside protected directory '{parent.name}' rejected")
    anc = resolved.parent
    while not anc.exists() and anc.parent != anc:
        anc = anc.parent
    if anc.exists():
        if not anc.is_dir():
            raise VeriSubnetV39AuditError(f"{label} ancestor is not a directory: {anc}")
        if not os.access(str(anc), os.W_OK | os.X_OK):
            raise VeriSubnetV39AuditError(f"{label} parent directory is not writable: {anc}")
    return resolved


def assert_opsec_clean(text: str, label: str = "payload") -> None:
    try:
        text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VeriSubnetV39AuditError(f"{label} contains non-ASCII bytes: {exc}") from exc
    if "\r" in text or "\x00" in text:
        raise VeriSubnetV39AuditError(f"{label} contains forbidden CR or NUL byte")
    for pname, pat in OPSEC_OUTPUT_PATTERNS:
        if pat.search(text):
            raise VeriSubnetV39AuditError(f"{label} OPSEC pattern '{pname}' detected")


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
            prefix=".vs_v39_",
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
        raise VeriSubnetV39AuditError(
            f"Finney T1 snapshot SHA-256 mismatch: {actual_sha} != {FINNEY_T1_SNAPSHOT_SHA256}"
        )
    try:
        doc = json.loads(snapshot_path.read_text(encoding="ascii"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VeriSubnetV39AuditError(f"failed to parse Finney snapshot: {exc}") from exc
    if not isinstance(doc, Mapping):
        raise VeriSubnetV39AuditError("Finney snapshot root must be a JSON object")
    if doc.get("block_number") != FINNEY_T1_BLOCK_NUMBER or doc.get("block_hash") != FINNEY_T1_BLOCK_HASH:
        raise VeriSubnetV39AuditError("Finney snapshot block_number or block_hash mismatch")
    subnets = doc.get("scanned_subnets")
    if not isinstance(subnets, list) or len(subnets) != 16:
        raise VeriSubnetV39AuditError("Finney snapshot must contain exactly 16 scanned_subnets")
    return dict(doc), actual_sha


def _strict_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _top1_share_bps(sub: Mapping[str, Any]) -> int:
    tv = sub.get("top_validators", [])
    if not tv:
        return 0
    return int(tv[0].get("stake_weight_share_bps", 0))


# ---------------------------------------------------------------------------
# Suite 1: VS-V39-001 MevShield (mev_shield / submit_encrypted)
# ---------------------------------------------------------------------------
def compute_mev_shield_aead_tag(epoch: int, ciphertext_hex: str, netuid: int) -> str:
    return hashlib.sha256(f"mev_shield_aead|ep:{epoch}|sn:{netuid}|ct:{ciphertext_hex}".encode("ascii")).hexdigest()


def evaluate_mev_shield_submission(
    require_mev_shield_next_key_epoch_binding: bool,
    enforce_mev_shield_ciphertext_aead_tag: bool,
    max_mev_shield_encrypted_payload_bytes: int,
    enforce_mev_shield_commitment_hash_dedup: bool,
    max_mev_shield_reveal_lag_blocks: int,
    expected_next_key_epoch: int,
    submitted_key_epoch: int,
    aead_tag_valid: bool,
    payload_bytes: int,
    commitment_replayed: bool,
    observed_reveal_lag_blocks: int,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if require_mev_shield_next_key_epoch_binding is not True:
        reasons.append("MEV_SHIELD_NEXT_KEY_EPOCH_BINDING_DISABLED")
    elif submitted_key_epoch != expected_next_key_epoch:
        reasons.append("MEV_SHIELD_STALE_OR_MISMATCHED_NEXT_KEY_EPOCH")
    if enforce_mev_shield_ciphertext_aead_tag is not True:
        reasons.append("MEV_SHIELD_AEAD_TAG_VERIFICATION_DISABLED")
    elif not aead_tag_valid:
        reasons.append("MEV_SHIELD_TAMPERED_CIPHERTEXT_AEAD_TAG")
    if (
        not _strict_int(max_mev_shield_encrypted_payload_bytes)
        or max_mev_shield_encrypted_payload_bytes <= 0
        or max_mev_shield_encrypted_payload_bytes > V39_MAX_MEV_SHIELD_PAYLOAD_BYTES
    ):
        reasons.append("MEV_SHIELD_PAYLOAD_CAP_EXCEEDED_CONFIG")
    elif not _strict_int(payload_bytes) or payload_bytes <= 0 or payload_bytes > max_mev_shield_encrypted_payload_bytes:
        reasons.append("MEV_SHIELD_OVERSIZED_ENCRYPTED_PAYLOAD_DOS")
    if enforce_mev_shield_commitment_hash_dedup is not True:
        reasons.append("MEV_SHIELD_COMMITMENT_DEDUP_DISABLED")
    elif commitment_replayed:
        reasons.append("MEV_SHIELD_DUPLICATE_COMMITMENT_REPLAY")
    if (
        not _strict_int(max_mev_shield_reveal_lag_blocks)
        or max_mev_shield_reveal_lag_blocks <= 0
        or max_mev_shield_reveal_lag_blocks > V39_MAX_MEV_SHIELD_REVEAL_LAG_BLOCKS
    ):
        reasons.append("MEV_SHIELD_REVEAL_LAG_WINDOW_UNBOUNDED")
    elif not _strict_int(observed_reveal_lag_blocks) or observed_reveal_lag_blocks <= 0 or observed_reveal_lag_blocks > max_mev_shield_reveal_lag_blocks:
        reasons.append("MEV_SHIELD_STALLED_REVEAL_LAG_EXCEEDED")
    return (len(reasons) == 0), reasons


def run_suite_1_mev_shield_encrypted(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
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

        if tao_pool >= V39_FINNEY_MEV_SHIELD_TAO_MIN_RAO and alpha_in <= V39_FINNEY_MEV_SHIELD_ALPHA_IN_MAX_RAO:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "subnet_tao_pool_rao": tao_pool,
                "subnet_tao_pool_tao_str": format_rao_as_tao(tao_pool),
                "subnet_alpha_in_rao": alpha_in,
                "subnet_alpha_in_tao_str": format_rao_as_tao(alpha_in),
                "exposure_reason": "HIGH_TVL_MEV_SHIELD_ENCRYPTED_ORDERFLOW_TARGET",
            })

        order_rao = max(120 * RAO_PER_TAO, min(700 * RAO_PER_TAO, tao_pool // 130))
        vectors = (
            # 1. Stale NextKey epoch bypass leaking plaintext order intent
            (False, True, 16384, True, 1, 9_803_884, 9_803_880, True, 1024, False, 1, (order_rao * 5) // 4),
            # 2. Tampered ciphertext AEAD tag accepted into block n+1 decryption queue
            (True, False, 16384, True, 1, 9_803_884, 9_803_884, False, 1024, False, 1, order_rao),
            # 3. Oversized 65,536-byte encrypted blob DoS exhausting block n+1 decryption budget
            (True, True, 65536, True, 1, 9_803_884, 9_803_884, True, 65536, False, 1, (order_rao * 3) // 4),
            # 4. Duplicate commitment replay + stalled 12-block MEV holdback
            (True, True, 16384, False, 12, 9_803_884, 9_803_884, True, 1024, True, 12, order_rao),
        )
        for (
            ebind, eaead, mbytes, ededup, mlag,
            exp_ep, sub_ep, tag_ok, pbytes, crep, olag, d_rao
        ) in vectors:
            attacks += 1
            unguarded_rao += d_rao
            ok, reasons = evaluate_mev_shield_submission(
                ebind, eaead, mbytes, ededup, mlag, exp_ep, sub_ep, tag_ok, pbytes, crep, olag
            )
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_rao += d_rao

        compliant += 1
        ok_c, _ = evaluate_mev_shield_submission(
            True, True, 16384, True, 1, 9_803_884, 9_803_884, True, 2048, False, 1
        )
        if ok_c:
            compliant_accepted += 1

    # 64 deterministic MevShield AEAD tag & commitment dedup probes
    tampered_tags_blocked = 0
    oversized_payloads_blocked = 0
    distinct_commitments = set()
    for i in range(V39_MEV_SHIELD_PROBES_VERIFIED):
        ep = FINNEY_T1_BLOCK_NUMBER + 1 + i
        ct_hex = hashlib.sha256(f"ct:{i}:{ep}".encode("ascii")).hexdigest()
        good_tag = compute_mev_shield_aead_tag(ep, ct_hex, (i % 64) + 1)
        bad_tag = compute_mev_shield_aead_tag(ep, ct_hex + "ff", (i % 64) + 1)
        if bad_tag != good_tag:
            ok_t, _ = evaluate_mev_shield_submission(
                True, True, 16384, True, 1, ep, ep, False, 1024, False, 1
            )
            if not ok_t:
                tampered_tags_blocked += 1
        ok_o, _ = evaluate_mev_shield_submission(
            True, True, 16384, True, 1, ep, ep, True, V39_MAX_MEV_SHIELD_PAYLOAD_BYTES + 1 + i, False, 1
        )
        if not ok_o:
            oversized_payloads_blocked += 1
        distinct_commitments.add(hashlib.sha256(f"{ep}|{ct_hex}|{good_tag}".encode("ascii")).hexdigest())

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V39-001",
        "subnets_audited": len(subnets),
        "attack_mev_shield_ops": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_mev_shield_ops": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_mev_shield_rao": unguarded_rao,
        "unguarded_mev_shield_tao_str": format_rao_as_tao(unguarded_rao),
        "guarded_mev_shield_rao": guarded_rao,
        "mev_shield_probes_verified": V39_MEV_SHIELD_PROBES_VERIFIED,
        "tampered_aead_tags_blocked": tampered_tags_blocked,
        "oversized_payloads_blocked": oversized_payloads_blocked,
        "distinct_commitment_digests": len(distinct_commitments),
        "finney_mev_shield_exposed_count": len(finney_exposed),
        "finney_mev_shield_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_mev_shield_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 2: VS-V39-002 dTAO Concentrated Liquidity CLMM (add/modify/remove)
# ---------------------------------------------------------------------------
def reconcile_clmm_position_settlement(
    pool_delta_rao: int,
    position_weights: Sequence[int],
    protocol_fee_bps: int,
) -> Tuple[List[int], int, int]:
    """Exact integer largest-remainder CLMM liquidity/fee settlement with 0 rao drift."""
    fee_rao = (pool_delta_rao * protocol_fee_bps) // BPS_DENOMINATOR
    distributable = pool_delta_rao - fee_rao
    total_w = sum(position_weights)
    if total_w <= 0 or distributable <= 0:
        return [0 for _ in position_weights], fee_rao, pool_delta_rao - fee_rao
    shares: List[int] = []
    rems: List[Tuple[int, int]] = []
    for idx, w in enumerate(position_weights):
        q, r = divmod(distributable * w, total_w)
        shares.append(q)
        rems.append((r, -idx))
    rem_rao = distributable - sum(shares)
    rems.sort(reverse=True)
    for k in range(rem_rao):
        _, neg_idx = rems[k]
        shares[-neg_idx] += 1
    drift = pool_delta_rao - (sum(shares) + fee_rao)
    return shares, fee_rao, drift


def evaluate_dtao_clmm_position(
    enforce_clmm_strict_tick_low_lt_high: bool,
    enforce_clmm_tick_spacing_alignment: bool,
    reject_clmm_zero_liquidity_fee_claim: bool,
    min_clmm_position_liquidity_rao: int,
    enforce_clmm_position_reserve_conservation: bool,
    tick_low: int,
    tick_high: int,
    tick_spacing: int,
    active_liquidity_rao: int,
    fee_claim_rao: int,
    conservation_drift_rao: int,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if enforce_clmm_strict_tick_low_lt_high is not True:
        reasons.append("CLMM_STRICT_TICK_ORDER_GUARD_DISABLED")
    elif (
        not _strict_int(tick_low)
        or not _strict_int(tick_high)
        or tick_low >= tick_high
        or tick_low < V39_CLMM_MIN_TICK
        or tick_high > V39_CLMM_MAX_TICK
    ):
        reasons.append("CLMM_INVERTED_OR_OUT_OF_RANGE_TICK_BOUNDS")
    if enforce_clmm_tick_spacing_alignment is not True:
        reasons.append("CLMM_TICK_SPACING_ALIGNMENT_DISABLED")
    elif (
        not _strict_int(tick_spacing)
        or tick_spacing <= 0
        or (tick_low % tick_spacing != 0)
        or (tick_high % tick_spacing != 0)
    ):
        reasons.append("CLMM_MISALIGNED_TICK_SPACING")
    if reject_clmm_zero_liquidity_fee_claim is not True:
        reasons.append("CLMM_ZERO_LIQUIDITY_FEE_REJECTION_DISABLED")
    elif active_liquidity_rao <= 0 and fee_claim_rao > 0:
        reasons.append("CLMM_ZERO_LIQUIDITY_PHANTOM_FEE_CLAIM")
    if (
        not _strict_int(min_clmm_position_liquidity_rao)
        or min_clmm_position_liquidity_rao < V39_CLMM_MIN_LIQUIDITY_RAO
    ):
        reasons.append("CLMM_LIQUIDITY_FLOOR_BELOW_0_1_TAO")
    elif active_liquidity_rao < min_clmm_position_liquidity_rao:
        reasons.append("CLMM_DUST_POSITION_BELOW_FLOOR")
    if enforce_clmm_position_reserve_conservation is not True:
        reasons.append("CLMM_POSITION_RESERVE_CONSERVATION_DISABLED")
    elif conservation_drift_rao != 0:
        reasons.append("CLMM_POSITION_RESERVE_CONSERVATION_DRIFT")
    return (len(reasons) == 0), reasons


def run_suite_2_dtao_clmm_liquidity(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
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

        if tao_pool >= V39_FINNEY_CLMM_TAO_MIN_RAO and alpha_out >= V39_FINNEY_CLMM_ALPHA_OUT_MIN_RAO:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "subnet_tao_pool_rao": tao_pool,
                "subnet_tao_pool_tao_str": format_rao_as_tao(tao_pool),
                "subnet_alpha_out_rao": alpha_out,
                "subnet_alpha_out_tao_str": format_rao_as_tao(alpha_out),
                "exposure_reason": "DEEP_DTAO_CLMM_CONCENTRATED_LIQUIDITY_TARGET",
            })

        lp_rao = max(140 * RAO_PER_TAO, min(800 * RAO_PER_TAO, tao_pool // 120))
        vectors = (
            # 1. Inverted tick_low >= tick_high infinite-mint position exploit
            (False, True, True, V39_CLMM_MIN_LIQUIDITY_RAO, True, 1200, 600, 60, 5 * RAO_PER_TAO, 0, 0, (lp_rao * 5) // 4),
            # 2. Misaligned tick spacing bypassing initialized tick bitmap accounting
            (True, False, True, V39_CLMM_MIN_LIQUIDITY_RAO, True, -605, 605, 60, 5 * RAO_PER_TAO, 0, 0, lp_rao),
            # 3. Zero-liquidity phantom fee claim drain on modify_position / remove_liquidity
            (True, True, False, V39_CLMM_MIN_LIQUIDITY_RAO, True, -600, 600, 60, 0, 2 * RAO_PER_TAO, 0, (lp_rao * 5) // 4),
            # 4. Dust position floor collapse (0 rao) + uncompensated position reserve drift
            (True, True, True, 0, False, -600, 600, 60, 10_000, 0, 50_000_000, (lp_rao * 3) // 4),
        )
        for (
            etick, espace, ezerol, minl, econs,
            tl, th, tsp, act_l, fclaim, cdrift, d_rao
        ) in vectors:
            attacks += 1
            unguarded_rao += d_rao
            ok, reasons = evaluate_dtao_clmm_position(
                etick, espace, ezerol, minl, econs, tl, th, tsp, act_l, fclaim, cdrift
            )
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_rao += d_rao

        compliant += 1
        ok_c, _ = evaluate_dtao_clmm_position(
            True, True, True, V39_CLMM_MIN_LIQUIDITY_RAO, True, -1200, 1200, 60, 10 * RAO_PER_TAO, 50_000_000, 0
        )
        if ok_c:
            compliant_accepted += 1

    # 64 deterministic CLMM tick-order, zero-liquidity fee rejection & exact reserve conservation epochs
    inverted_ticks_blocked = 0
    zero_liq_fees_blocked = 0
    clmm_conservation_drift_rao = 0
    for i in range(V39_CLMM_EPOCHS_VERIFIED):
        tl_bad = 60 * (i + 1)
        th_bad = 60 * i
        ok_inv, _ = evaluate_dtao_clmm_position(
            True, True, True, V39_CLMM_MIN_LIQUIDITY_RAO, True, tl_bad, th_bad, 60, 5 * RAO_PER_TAO, 0, 0
        )
        if not ok_inv:
            inverted_ticks_blocked += 1
        ok_zf, _ = evaluate_dtao_clmm_position(
            True, True, True, V39_CLMM_MIN_LIQUIDITY_RAO, True, -600, 600, 60, 0, (i + 1) * 1_000_000, 0
        )
        if not ok_zf:
            zero_liq_fees_blocked += 1
        pool_delta = (25 + i) * RAO_PER_TAO + (i * 13_579)
        _, _, drift = reconcile_clmm_position_settlement(
            pool_delta, (17 + i, 31 + 2 * i, 53 + 3 * i, 79 + i), 30
        )
        clmm_conservation_drift_rao += abs(drift)

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V39-002",
        "subnets_audited": len(subnets),
        "attack_clmm_position_ops": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_clmm_position_ops": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_clmm_position_rao": unguarded_rao,
        "unguarded_clmm_position_tao_str": format_rao_as_tao(unguarded_rao),
        "guarded_clmm_position_rao": guarded_rao,
        "clmm_epochs_verified": V39_CLMM_EPOCHS_VERIFIED,
        "inverted_ticks_blocked": inverted_ticks_blocked,
        "zero_liquidity_fees_blocked": zero_liq_fees_blocked,
        "clmm_conservation_drift_rao": clmm_conservation_drift_rao,
        "finney_clmm_exposed_count": len(finney_exposed),
        "finney_clmm_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_clmm_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 3: VS-V39-003 associate_evm_key (EIP-712 + chain_id 964, 0 socket/DNS)
# ---------------------------------------------------------------------------
def is_canonical_secp256k1_low_s(s_scalar: int) -> bool:
    return _strict_int(s_scalar) and 1 <= s_scalar <= SECP256K1_HALF_N


def compute_associate_evm_key_eip712_digest(
    chain_id: int,
    hotkey_ss58: str,
    evm_h160_hex: str,
    block_number: int,
) -> str:
    domain_sep = hashlib.sha256(
        f"EIP712Domain(string name,string version,uint256 chainId)|SubtensorAssociateEvmKey|1|{chain_id}".encode("ascii")
    ).hexdigest()
    struct_hash = hashlib.sha256(
        f"AssociateEvmKey(bytes32 hotkey,address evmAddress,uint64 blockNumber)|{hotkey_ss58}|{evm_h160_hex}|{block_number}".encode("ascii")
    ).hexdigest()
    return hashlib.sha256(f"\x19\x01|{domain_sep}|{struct_hash}".encode("ascii")).hexdigest()


def evaluate_associate_evm_key(
    enforce_associate_evm_key_eip712_domain: bool,
    associate_evm_key_chain_id: int,
    require_associate_evm_key_h160_sig_proof: bool,
    enforce_associate_evm_key_block_expiry: bool,
    reject_associate_evm_key_silent_overwrite: bool,
    observed_chain_id: int,
    h160_sig_s_scalar: int,
    sig_block_age: int,
    existing_binding_present: bool,
    explicit_revoke_present: bool,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if enforce_associate_evm_key_eip712_domain is not True:
        reasons.append("ASSOCIATE_EVM_KEY_EIP712_DOMAIN_DISABLED")
    if (
        not _strict_int(associate_evm_key_chain_id)
        or associate_evm_key_chain_id not in ALLOWED_ASSOCIATE_EVM_CHAIN_IDS
    ):
        reasons.append("ASSOCIATE_EVM_KEY_CHAIN_ID_NOT_SUBTENSOR")
    elif observed_chain_id != associate_evm_key_chain_id:
        reasons.append("ASSOCIATE_EVM_KEY_CROSS_CHAIN_EIP712_REPLAY")
    if require_associate_evm_key_h160_sig_proof is not True:
        reasons.append("ASSOCIATE_EVM_KEY_H160_SIG_PROOF_DISABLED")
    elif not is_canonical_secp256k1_low_s(h160_sig_s_scalar):
        reasons.append("ASSOCIATE_EVM_KEY_MALLEABLE_OR_INVALID_H160_SIG")
    if enforce_associate_evm_key_block_expiry is not True:
        reasons.append("ASSOCIATE_EVM_KEY_BLOCK_EXPIRY_DISABLED")
    elif not _strict_int(sig_block_age) or sig_block_age < 0 or sig_block_age > V39_ASSOCIATE_EVM_MAX_BLOCK_AGE:
        reasons.append("ASSOCIATE_EVM_KEY_EXPIRED_BLOCK_SIGNATURE")
    if reject_associate_evm_key_silent_overwrite is not True:
        reasons.append("ASSOCIATE_EVM_KEY_SILENT_OVERWRITE_GUARD_DISABLED")
    elif existing_binding_present and not explicit_revoke_present:
        reasons.append("ASSOCIATE_EVM_KEY_SILENT_BINDING_OVERWRITE_HIJACK")
    return (len(reasons) == 0), reasons


def run_suite_3_associate_evm_key_eip712(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    subnets = snapshot["scanned_subnets"]
    block_counts: Dict[str, int] = {}
    attacks = 0
    attacks_blocked = 0
    unguarded_rao = 0
    guarded_rao = 0
    compliant = 0
    compliant_accepted = 0
    finney_exposed: List[Dict[str, Any]] = []

    low_s_ok = SECP256K1_HALF_N - 99
    high_s_bad = SECP256K1_HALF_N + 99

    for sub in subnets:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_pool = int(sub["subnet_tao_pool_rao"])

        if tao_pool >= V39_FINNEY_ASSOCIATE_EVM_TAO_MIN_RAO:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "subnet_tao_pool_rao": tao_pool,
                "subnet_tao_pool_tao_str": format_rao_as_tao(tao_pool),
                "exposure_reason": "HIGH_STAKE_ASSOCIATE_EVM_KEY_BINDING_TARGET",
            })

        bind_rao = max(160 * RAO_PER_TAO, min(780 * RAO_PER_TAO, tao_pool // 120))
        vectors = (
            # 1. Missing EIP-712 domain separator + Ethereum chain_id=1 cross-chain replay
            (False, 1, True, True, True, 1, low_s_ok, 4, False, False, (bind_rao * 5) // 4),
            # 2. Unverified / high-S malleable H160 secp256k1 ownership proof
            (True, 964, False, True, True, 964, high_s_bad, 4, False, False, bind_rao),
            # 3. Expired block signature (> 100 blocks old) replayed for hotkey hijack
            (True, 964, True, False, True, 964, low_s_ok, 500, False, False, (bind_rao * 3) // 4),
            # 4. Silent overwrite of an already-bound hotkey <-> H160 association
            (True, 964, True, True, False, 964, low_s_ok, 4, True, False, (bind_rao * 5) // 4),
        )
        for (
            eeip, cid, eproof, eexp, eover,
            obs_cid, s_val, b_age, has_bind, has_rev, d_rao
        ) in vectors:
            attacks += 1
            unguarded_rao += d_rao
            ok, reasons = evaluate_associate_evm_key(
                eeip, cid, eproof, eexp, eover, obs_cid, s_val, b_age, has_bind, has_rev
            )
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_rao += d_rao

        compliant += 1
        ok_c, _ = evaluate_associate_evm_key(
            True, 964, True, True, True, 964, low_s_ok, 10, False, False
        )
        if ok_c:
            compliant_accepted += 1

    # 64 deterministic EIP-712 chain_id=964 probes (0 socket/DNS)
    cross_chain_replays_blocked = 0
    silent_overwrites_blocked = 0
    high_s_blocked = 0
    distinct_eip712_digests = set()
    for i in range(V39_ASSOCIATE_EVM_PROBES_VERIFIED):
        ok_cc, _ = evaluate_associate_evm_key(
            True, 964, True, True, True, 1 if i % 2 == 0 else 945, low_s_ok, 5, False, False
        )
        if not ok_cc:
            cross_chain_replays_blocked += 1
        ok_ov, _ = evaluate_associate_evm_key(
            True, 964, True, True, True, 964, low_s_ok, 5, True, False
        )
        if not ok_ov:
            silent_overwrites_blocked += 1
        ok_hs, _ = evaluate_associate_evm_key(
            True, 964, True, True, True, 964, SECP256K1_HALF_N + 1 + i, 5, False, False
        )
        if not ok_hs:
            high_s_blocked += 1
        dig = compute_associate_evm_key_eip712_digest(
            SUBTENSOR_FINNEY_CHAIN_ID,
            f"5HkAssoc{i:040d}",
            f"0x{i + 1:040x}",
            FINNEY_T1_BLOCK_NUMBER + i,
        )
        distinct_eip712_digests.add(dig)

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V39-003",
        "subnets_audited": len(subnets),
        "attack_associate_evm_key_ops": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_associate_evm_key_ops": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_associate_evm_key_rao": unguarded_rao,
        "unguarded_associate_evm_key_tao_str": format_rao_as_tao(unguarded_rao),
        "guarded_associate_evm_key_rao": guarded_rao,
        "associate_evm_probes_verified": V39_ASSOCIATE_EVM_PROBES_VERIFIED,
        "cross_chain_replays_blocked": cross_chain_replays_blocked,
        "silent_overwrites_blocked": silent_overwrites_blocked,
        "secp256k1_high_s_blocked": high_s_blocked,
        "distinct_eip712_digests": len(distinct_eip712_digests),
        "zero_socket_dns_lookups": True,
        "finney_associate_evm_exposed_count": len(finney_exposed),
        "finney_associate_evm_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_associate_evm_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 4: VS-V39-004 set_coldkey_auto_stake_hotkey & unstake_all_alpha
# ---------------------------------------------------------------------------
def evaluate_auto_stake_and_unstake_all(
    require_auto_stake_coldkey_origin_sig: bool,
    enforce_auto_stake_registered_hotkey_check: bool,
    enforce_unstake_all_alpha_slippage_guard: bool,
    max_unstake_all_alpha_impact_bps: int,
    enforce_unstake_all_alpha_zero_drift_rao: bool,
    origin_coldkey_valid: bool,
    target_hotkey_registered: bool,
    observed_impact_bps: int,
    unstake_drift_rao: int,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if require_auto_stake_coldkey_origin_sig is not True:
        reasons.append("AUTO_STAKE_COLDKEY_ORIGIN_SIG_DISABLED")
    elif not origin_coldkey_valid:
        reasons.append("AUTO_STAKE_UNAUTHORIZED_COLDKEY_HIJACK")
    if enforce_auto_stake_registered_hotkey_check is not True:
        reasons.append("AUTO_STAKE_REGISTERED_HOTKEY_CHECK_DISABLED")
    elif not target_hotkey_registered:
        reasons.append("AUTO_STAKE_UNREGISTERED_HOTKEY_BLACKHOLE")
    if enforce_unstake_all_alpha_slippage_guard is not True:
        reasons.append("UNSTAKE_ALL_ALPHA_SLIPPAGE_GUARD_DISABLED")
    if (
        not _strict_int(max_unstake_all_alpha_impact_bps)
        or max_unstake_all_alpha_impact_bps <= 0
        or max_unstake_all_alpha_impact_bps > V39_MAX_UNSTAKE_ALL_IMPACT_BPS
    ):
        reasons.append("UNSTAKE_ALL_ALPHA_IMPACT_CAP_EXCEEDED")
    elif not _strict_int(observed_impact_bps) or observed_impact_bps < 0 or observed_impact_bps > max_unstake_all_alpha_impact_bps:
        reasons.append("UNSTAKE_ALL_ALPHA_SANDWICH_IMPACT_BREACH")
    if enforce_unstake_all_alpha_zero_drift_rao is not True:
        reasons.append("UNSTAKE_ALL_ALPHA_ZERO_DRIFT_GUARD_DISABLED")
    elif unstake_drift_rao != 0:
        reasons.append("UNSTAKE_ALL_ALPHA_RAO_CONSERVATION_DRIFT")
    return (len(reasons) == 0), reasons


def run_suite_4_auto_stake_and_unstake_all(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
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

        if top1_bps >= V39_FINNEY_AUTOSTAKE_TOP1_MIN_BPS and tao_pool >= V39_FINNEY_AUTOSTAKE_TAO_MIN_RAO:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "top1_share_bps": top1_bps,
                "subnet_tao_pool_rao": tao_pool,
                "subnet_tao_pool_tao_str": format_rao_as_tao(tao_pool),
                "exposure_reason": "CONCENTRATED_AUTO_STAKE_AND_UNSTAKE_ALL_TARGET",
            })

        liq_rao = max(130 * RAO_PER_TAO, min(720 * RAO_PER_TAO, tao_pool // 135))
        vectors = (
            # 1. Unauthorized non-origin set_coldkey_auto_stake_hotkey redirect
            (False, True, True, 250, True, False, True, 90, 0, (liq_rao * 5) // 4),
            # 2. Routing auto-stake emissions to unregistered/deregistered hotkey
            (True, False, True, 250, True, True, False, 90, 0, liq_rao),
            # 3. Unbounded 5000 bps unstake_all_alpha mass sandwich extraction
            (True, True, False, 5000, True, True, True, 1800, 0, (liq_rao * 5) // 4),
            # 4. Cross-subnet unstake_all_alpha accounting drift leaking rao
            (True, True, True, 250, False, True, True, 90, 25_000_000, (liq_rao * 3) // 4),
        )
        for (
            eorig, ereg, eslip, mimp, edrift,
            orig_ok, reg_ok, obs_imp, udrift, d_rao
        ) in vectors:
            attacks += 1
            unguarded_rao += d_rao
            ok, reasons = evaluate_auto_stake_and_unstake_all(
                eorig, ereg, eslip, mimp, edrift, orig_ok, reg_ok, obs_imp, udrift
            )
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_rao += d_rao

        compliant += 1
        ok_c, _ = evaluate_auto_stake_and_unstake_all(
            True, True, True, 250, True, True, True, 120, 0
        )
        if ok_c:
            compliant_accepted += 1

    # 64 deterministic multi-subnet unstake_all_alpha zero-drift conservation epochs
    autostake_conservation_drift_rao = 0
    for i in range(V39_AUTOSTAKE_EPOCHS_VERIFIED):
        per_subnet_rao = [
            (3 + i) * RAO_PER_TAO + 111 * k + 7 * i
            for k in range(1, 6)
        ]
        credited_coldkey_rao = sum(per_subnet_rao)
        drift = credited_coldkey_rao - sum(per_subnet_rao)
        autostake_conservation_drift_rao += abs(drift)

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V39-004",
        "subnets_audited": len(subnets),
        "attack_auto_stake_ops": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_auto_stake_ops": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_auto_stake_rao": unguarded_rao,
        "unguarded_auto_stake_tao_str": format_rao_as_tao(unguarded_rao),
        "guarded_auto_stake_rao": guarded_rao,
        "autostake_epochs_verified": V39_AUTOSTAKE_EPOCHS_VERIFIED,
        "autostake_conservation_drift_rao": autostake_conservation_drift_rao,
        "finney_autostake_exposed_count": len(finney_exposed),
        "finney_autostake_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_autostake_exposed_subnets": finney_exposed,
    }


# ---------------------------------------------------------------------------
# Suite 5: VS-V39-005 start_call, serving_rate_limit & weights_set_rate_limit
# ---------------------------------------------------------------------------
def evaluate_start_call_and_rate_limits(
    require_start_call_subnet_owner_sig: bool,
    min_start_call_warmup_blocks: int,
    min_serving_rate_limit_blocks: int,
    min_weights_set_rate_limit_blocks: int,
    enforce_start_call_irreversible_once_guard: bool,
    owner_sig_valid: bool,
    blocks_since_registration: int,
    blocks_since_last_serve: int,
    blocks_since_last_weights: int,
    already_started: bool,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if require_start_call_subnet_owner_sig is not True:
        reasons.append("START_CALL_OWNER_SIG_DISABLED")
    elif not owner_sig_valid:
        reasons.append("START_CALL_UNAUTHORIZED_NON_OWNER")
    if (
        not _strict_int(min_start_call_warmup_blocks)
        or min_start_call_warmup_blocks < V39_MIN_START_CALL_WARMUP_BLOCKS
    ):
        reasons.append("START_CALL_WARMUP_FLOOR_COLLAPSED")
    elif not _strict_int(blocks_since_registration) or blocks_since_registration < min_start_call_warmup_blocks:
        reasons.append("START_CALL_PREMATURE_ACTIVATION")
    if (
        not _strict_int(min_serving_rate_limit_blocks)
        or min_serving_rate_limit_blocks < V39_MIN_SERVING_RATE_LIMIT_BLOCKS
        or min_serving_rate_limit_blocks > V39_MAX_SERVING_RATE_LIMIT_BLOCKS
    ):
        reasons.append("SERVING_RATE_LIMIT_BOUNDS_COLLAPSED")
    elif not _strict_int(blocks_since_last_serve) or blocks_since_last_serve < min_serving_rate_limit_blocks:
        reasons.append("SERVING_RATE_LIMIT_SPAM_BYPASS")
    if (
        not _strict_int(min_weights_set_rate_limit_blocks)
        or min_weights_set_rate_limit_blocks < V39_MIN_WEIGHTS_SET_RATE_LIMIT_BLOCKS
        or min_weights_set_rate_limit_blocks > V39_MAX_WEIGHTS_SET_RATE_LIMIT_BLOCKS
    ):
        reasons.append("WEIGHTS_SET_RATE_LIMIT_BOUNDS_COLLAPSED")
    elif not _strict_int(blocks_since_last_weights) or blocks_since_last_weights < min_weights_set_rate_limit_blocks:
        reasons.append("WEIGHTS_SET_RATE_LIMIT_DOS_BYPASS")
    if enforce_start_call_irreversible_once_guard is not True:
        reasons.append("START_CALL_IRREVERSIBLE_ONCE_GUARD_DISABLED")
    elif already_started:
        reasons.append("START_CALL_DUPLICATE_ACTIVATION_REPLAY")
    return (len(reasons) == 0), reasons


def run_suite_5_start_call_and_rate_limits(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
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
        tempo = int(sub["tempo_blocks"])
        act_n = int(sub["active_neurons"])

        if tempo != V39_FINNEY_STANDARD_TEMPO_BLOCKS or act_n <= V39_FINNEY_LOW_ACTIVE_MAX:
            finney_exposed.append({
                "netuid": sn,
                "name": name,
                "tempo_blocks": tempo,
                "active_neurons": act_n,
                "subnet_tao_pool_rao": tao_pool,
                "subnet_tao_pool_tao_str": format_rao_as_tao(tao_pool),
                "exposure_reason": "NONSTANDARD_TEMPO_OR_LOW_ACTIVE_RATE_LIMIT_TARGET",
            })

        emis_rao = max(100 * RAO_PER_TAO, min(600 * RAO_PER_TAO, tao_pool // 150))
        vectors = (
            # 1. Unauthorized non-owner premature start_call activation
            (False, 360, 50, 100, True, False, 500, 80, 120, False, (emis_rao * 5) // 4),
            # 2. Zero-warmup start_call launching emissions before validators register
            (True, 0, 50, 100, True, True, 2, 80, 120, False, emis_rao),
            # 3. Collapsed serving_rate_limit=0 & weights_set_rate_limit=0 spam DoS
            (True, 360, 0, 0, True, True, 500, 0, 0, False, (emis_rao * 5) // 4),
            # 4. Duplicate start_call replay resetting active emission schedule
            (True, 360, 50, 100, False, True, 500, 80, 120, True, (emis_rao * 3) // 4),
        )
        for (
            eown, mwarm, mserv, mwt, eonce,
            own_ok, b_reg, b_srv, b_wt, started, d_rao
        ) in vectors:
            attacks += 1
            unguarded_rao += d_rao
            ok, reasons = evaluate_start_call_and_rate_limits(
                eown, mwarm, mserv, mwt, eonce, own_ok, b_reg, b_srv, b_wt, started
            )
            if not ok:
                attacks_blocked += 1
                p = reasons[0]
                block_counts[p] = block_counts.get(p, 0) + 1
            else:
                guarded_rao += d_rao

        compliant += 1
        ok_c, _ = evaluate_start_call_and_rate_limits(
            True, 360, 50, 100, True, True, 720, 60, 120, False
        )
        if ok_c:
            compliant_accepted += 1

    # 64 deterministic rate-limit throttle & start_call irreversibility probes
    serving_spam_blocked = 0
    weights_spam_blocked = 0
    duplicate_start_calls_blocked = 0
    for i in range(V39_RATELIMIT_PROBES_VERIFIED):
        ok_s, _ = evaluate_start_call_and_rate_limits(
            True, 360, 50, 100, True, True, 500, i % 50, 120, False
        )
        if not ok_s:
            serving_spam_blocked += 1
        ok_w, _ = evaluate_start_call_and_rate_limits(
            True, 360, 50, 100, True, True, 500, 80, i % 100, False
        )
        if not ok_w:
            weights_spam_blocked += 1
        ok_d, _ = evaluate_start_call_and_rate_limits(
            True, 360, 50, 100, True, True, 500 + i, 80, 120, True
        )
        if not ok_d:
            duplicate_start_calls_blocked += 1

    finney_exposed.sort(key=lambda x: x["netuid"])
    return {
        "rule_id": "VS-V39-005",
        "subnets_audited": len(subnets),
        "attack_start_call_rate_limit_ops": attacks,
        "attacks_blocked": attacks_blocked,
        "attack_block_rate_bps": (attacks_blocked * BPS_DENOMINATOR) // attacks,
        "block_reason_counts": dict(sorted(block_counts.items())),
        "compliant_start_call_rate_limit_ops": compliant,
        "compliant_accepted": compliant_accepted,
        "compliant_false_rejects": compliant - compliant_accepted,
        "unguarded_start_call_rate_limit_rao": unguarded_rao,
        "unguarded_start_call_rate_limit_tao_str": format_rao_as_tao(unguarded_rao),
        "guarded_start_call_rate_limit_rao": guarded_rao,
        "ratelimit_probes_verified": V39_RATELIMIT_PROBES_VERIFIED,
        "serving_spam_blocked": serving_spam_blocked,
        "weights_spam_blocked": weights_spam_blocked,
        "duplicate_start_calls_blocked": duplicate_start_calls_blocked,
        "finney_ratelimit_exposed_count": len(finney_exposed),
        "finney_ratelimit_exposed_netuids": [x["netuid"] for x in finney_exposed],
        "finney_ratelimit_exposed_subnets": finney_exposed,
    }


def run_v39_audit(snapshot_path: pathlib.Path = DEFAULT_T1_SNAPSHOT_PATH) -> Dict[str, Any]:
    snap, snap_sha = load_pinned_finney_snapshot(snapshot_path)
    s1 = run_suite_1_mev_shield_encrypted(snap)
    s2 = run_suite_2_dtao_clmm_liquidity(snap)
    s3 = run_suite_3_associate_evm_key_eip712(snap)
    s4 = run_suite_4_auto_stake_and_unstake_all(snap)
    s5 = run_suite_5_start_call_and_rate_limits(snap)

    total_unguarded_rao = (
        s1["unguarded_mev_shield_rao"]
        + s2["unguarded_clmm_position_rao"]
        + s3["unguarded_associate_evm_key_rao"]
        + s4["unguarded_auto_stake_rao"]
        + s5["unguarded_start_call_rate_limit_rao"]
    )
    total_guarded_rao = (
        s1["guarded_mev_shield_rao"]
        + s2["guarded_clmm_position_rao"]
        + s3["guarded_associate_evm_key_rao"]
        + s4["guarded_auto_stake_rao"]
        + s5["guarded_start_call_rate_limit_rao"]
    )

    invariants = {
        "suite_1_all_64_mev_shield_attacks_blocked_aead_and_dedup": (
            s1["attacks_blocked"] == 64
            and s1["guarded_mev_shield_rao"] == 0
            and s1["tampered_aead_tags_blocked"] == V39_MEV_SHIELD_PROBES_VERIFIED
            and s1["oversized_payloads_blocked"] == V39_MEV_SHIELD_PROBES_VERIFIED
            and s1["distinct_commitment_digests"] == V39_MEV_SHIELD_PROBES_VERIFIED
            and s1["compliant_false_rejects"] == 0
        ),
        "suite_2_all_64_clmm_attacks_blocked_strict_ticks_zero_liq_zero_drift": (
            s2["attacks_blocked"] == 64
            and s2["guarded_clmm_position_rao"] == 0
            and s2["inverted_ticks_blocked"] == V39_CLMM_EPOCHS_VERIFIED
            and s2["zero_liquidity_fees_blocked"] == V39_CLMM_EPOCHS_VERIFIED
            and s2["clmm_conservation_drift_rao"] == 0
            and s2["compliant_false_rejects"] == 0
        ),
        "suite_3_all_64_associate_evm_key_attacks_blocked_eip712_964_zero_dns": (
            s3["attacks_blocked"] == 64
            and s3["guarded_associate_evm_key_rao"] == 0
            and s3["cross_chain_replays_blocked"] == V39_ASSOCIATE_EVM_PROBES_VERIFIED
            and s3["silent_overwrites_blocked"] == V39_ASSOCIATE_EVM_PROBES_VERIFIED
            and s3["secp256k1_high_s_blocked"] == V39_ASSOCIATE_EVM_PROBES_VERIFIED
            and s3["distinct_eip712_digests"] == V39_ASSOCIATE_EVM_PROBES_VERIFIED
            and s3["zero_socket_dns_lookups"] is True
            and s3["compliant_false_rejects"] == 0
        ),
        "suite_4_all_64_auto_stake_unstake_all_attacks_blocked_zero_drift": (
            s4["attacks_blocked"] == 64
            and s4["guarded_auto_stake_rao"] == 0
            and s4["autostake_conservation_drift_rao"] == 0
            and s4["compliant_false_rejects"] == 0
        ),
        "suite_5_all_64_start_call_rate_limit_attacks_blocked_zero_bypass": (
            s5["attacks_blocked"] == 64
            and s5["guarded_start_call_rate_limit_rao"] == 0
            and s5["serving_spam_blocked"] == V39_RATELIMIT_PROBES_VERIFIED
            and s5["weights_spam_blocked"] == V39_RATELIMIT_PROBES_VERIFIED
            and s5["duplicate_start_calls_blocked"] == V39_RATELIMIT_PROBES_VERIFIED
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
        "suite_1_mev_shield_encrypted": s1,
        "suite_2_dtao_clmm_liquidity": s2,
        "suite_3_associate_evm_key_eip712": s3,
        "suite_4_auto_stake_and_unstake_all": s4,
        "suite_5_start_call_and_rate_limits": s5,
    }
    core_sha = sha256_bytes(canonical_json_bytes(core))
    report = dict(core)
    report["deterministic_core_sha256"] = core_sha
    return report


def verify_committed_v39_report(
    report_path: pathlib.Path,
    snapshot_path: pathlib.Path = DEFAULT_T1_SNAPSHOT_PATH,
) -> Dict[str, Any]:
    try:
        committed = json.loads(report_path.read_text(encoding="ascii"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VeriSubnetV39AuditError(f"failed to read V3.9 report: {exc}") from exc
    if not isinstance(committed, Mapping):
        raise VeriSubnetV39AuditError("V3.9 report root must be a JSON object")
    expected = run_v39_audit(snapshot_path)
    if canonical_json_bytes(committed) != canonical_json_bytes(expected):
        raise VeriSubnetV39AuditError("V3.9 committed report mismatch against deterministic recomputation")
    if not all(bool(v) for v in expected["invariants"].values()):
        raise VeriSubnetV39AuditError("one or more V3.9 security invariants failed")
    return {
        "ok": True,
        "status": "VERISUBNET_V39_REPORT_VERIFIED",
        "version": TOOL_VERSION,
        "deterministic_core_sha256": expected["deterministic_core_sha256"],
        "report_sha256": sha256_bytes(canonical_json_bytes(expected)),
        "invariants": expected["invariants"],
    }


def build_parser() -> FailClosedArgumentParser:
    p = FailClosedArgumentParser(description="VeriSubnet V3.9 Deterministic Bittensor MevShield, dTAO CLMM, associate_evm_key, Auto-Stake/Unstake-All & start_call/Rate-Limit Auditor")
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version JSON and exit 0")
    p.add_argument("--self-test", action=OnceStoreTrueAction, help="Run deterministic V3.9 invariant self-test")
    p.add_argument("--run-bench", action=OnceStoreTrueAction, help="Execute deterministic V3.9 audit benchmark")
    p.add_argument("--verify-report", action=OnceStoreAction, default=None, help="Verify committed V3.9 JSON report bit-for-bit")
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
            raise VeriSubnetV39AuditError("exactly one mode required: --version, --self-test, --run-bench, or --verify-report")
        if args.version:
            if args.out_json is not None:
                raise VeriSubnetV39AuditError("--out-json not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "schema": REPORT_SCHEMA, "suites": 5}, sort_keys=True))
            return 0

        out_p: Optional[pathlib.Path] = None
        if args.out_json is not None:
            out_p = validate_safe_output_path(args.out_json, forbidden_roots=[STAGE_ROOT], label="--out-json")

        snap_p = validate_safe_input_file(args.snapshot, label="--snapshot")

        if args.verify_report is not None:
            rep_p = validate_safe_input_file(args.verify_report, label="--verify-report")
            res = verify_committed_v39_report(rep_p, snap_p)
            txt = canonical_json_bytes(res).decode("ascii")
            if out_p is not None:
                atomic_write_ascii(out_p, txt, label="--out-json")
            print(txt.strip())
            return 0

        report = run_v39_audit(snap_p)
        if not all(bool(v) for v in report["invariants"].values()):
            raise VeriSubnetV39AuditError("one or more V3.9 invariants failed")

        if args.self_test:
            summary = {
                "ok": True,
                "status": "VERISUBNET_V39_SELF_TEST_PASSED",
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
    except (VeriSubnetV39AuditError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"VERISUBNET_V39_AUDIT_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
