#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.6 -- Strict GitHub Code Scanning OASIS SARIF v2.1.0 Exporter & Validator.

Converts `verisubnet-audit` JSON output, raw Opentensor Finney census snapshots,
legacy V2.3 SARIF documents, VeriSubnet V2.6 adversarial stress reports, or generic
subnet security findings into strict GitHub Code Scanning OASIS SARIF v2.1.0 JSON
complete with:
  - Deterministic `ruleIndex` <-> `tool.driver.rules` alignment
  - Numeric `security-severity` ("0.0" .. "10.0") strings
  - Mandatory `external/cwe/cwe-*` tags and CWE identifiers
  - Strict 1-based physical regions (`startLine`, `startColumn`, `endLine`, `endColumn`)
  - Exact 64-lowercase-hex `partialFingerprints.primaryLocationLineHash`
  - Built-in fail-closed structural validator (`validate_sarif_v2_1_0` / `--validate-sarif`)

100% Pure Python 3.10+ stdlib (zero third-party packages, zero assert, zero bare except).
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import errno
import hashlib
import json
import os
import pathlib
import re
import stat
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
STAGE_ROOT = TOOLS_DIR.parent

TOOL_NAME = "verisubnet-v26-sarif-exporter"
TOOL_VERSION = "2.6.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPO_INFO_URI = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
DOCS_BASE_URI = f"{REPO_INFO_URI}/blob/main/README_V26_STRESS_AND_CI.md"

U16_MAX = 65_535
BPS_DENOMINATOR = 10_000
KAPPA_STRICT_U16 = 32_768

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
CWE_RE = re.compile(r"^CWE-[1-9][0-9]*$")
SEC_SEV_RE = re.compile(r"^(?:10(?:\.0)?|[0-9](?:\.[0-9])?)$")
SAFE_REL_URI_RE = re.compile(r"^[A-Za-z0-9._/@:+-]+$")

SEVERITY_RANK: Dict[str, int] = {
    "NONE": 0,
    "LOW": 1,
    "MODERATE": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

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


class VeriSubnetSarifError(ValueError):
    """Fail-closed SARIF schema, input, or path security error (CLI exit 2)."""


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
            raise VeriSubnetSarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetSarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgParser(argparse.ArgumentParser):
    """ArgParser raising VeriSubnetSarifError instead of direct sys.exit."""

    def error(self, message: str) -> None:
        raise VeriSubnetSarifError(f"CLI argument error: {message}")


# ---------------------------------------------------------------------------
# 1. Strict 8-Rule GitHub Code Scanning OASIS SARIF v2.1.0 Catalog
# ---------------------------------------------------------------------------

SARIF_RULES_V26: List[Dict[str, Any]] = [
    {
        "id": "VS-YUMA-001",
        "name": "UnilateralMajorityCartelRisk",
        "shortDescription": {
            "text": "Single validator controls > 50% of on-chain StakeWeight (Nakamoto-50 == 1), enabling unilateral Yuma consensus capture."
        },
        "fullDescription": {
            "text": "A single validator hotkey holds strictly greater than 50% of subnet StakeWeight, allowing unilateral Yuma clipping control and emission capture."
        },
        "help": {
            "text": "Diversify validator stake delegation below 50% per hotkey, enforce VeriSubnet Neural Proof-of-Inference (PoI), and enable Commit-Reveal v3 (CRv3)."
        },
        "helpUri": f"{DOCS_BASE_URI}#vs-yuma-001",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "category": "YUMA_DECENTRALIZATION",
            "cwe": "CWE-284",
            "severity": "CRITICAL",
            "security-severity": "9.5",
            "precision": "very-high",
            "tags": ["security", "bittensor", "yuma-consensus", "decentralization", "external/cwe/cwe-284"],
        },
    },
    {
        "id": "VS-YUMA-002",
        "name": "DuopolyOrHighHHIConcentration",
        "shortDescription": {
            "text": "Subnet StakeWeight exhibits duopoly control (Nakamoto-50 == 2) or high antitrust concentration (HHI >= 2500 bps)."
        },
        "fullDescription": {
            "text": "Validator StakeWeight concentration leaves the subnet vulnerable to two-validator collusion (Nakamoto-50 == 2) or exceeds the DOJ/FTC high concentration threshold (HHI >= 2500 bps)."
        },
        "help": {
            "text": "Expand the active validator set and cap delegation concentration so Nakamoto-50 >= 3 and HHI < 2500 bps."
        },
        "helpUri": f"{DOCS_BASE_URI}#vs-yuma-002",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "category": "YUMA_DECENTRALIZATION",
            "cwe": "CWE-284",
            "severity": "HIGH",
            "security-severity": "8.2",
            "precision": "very-high",
            "tags": ["security", "bittensor", "yuma-consensus", "decentralization", "external/cwe/cwe-284"],
        },
    },
    {
        "id": "VS-YUMA-003",
        "name": "Top3CoalitionSupermajorityExposure",
        "shortDescription": {
            "text": "Top-3 validators jointly control >= 85.00% of StakeWeight, creating acute multi-validator collusion risk."
        },
        "fullDescription": {
            "text": "Three validators hold at least 85.00% of total subnet StakeWeight, exposing Yuma Consensus weights and dividends to small-coalition cartelization."
        },
        "help": {
            "text": "Reduce Top-3 combined StakeWeight share below 85% and deploy cryptographic PoI verification independent of stake."
        },
        "helpUri": f"{DOCS_BASE_URI}#vs-yuma-003",
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "category": "YUMA_COALITION_RISK",
            "cwe": "CWE-693",
            "severity": "HIGH",
            "security-severity": "7.5",
            "precision": "very-high",
            "tags": ["security", "bittensor", "yuma-consensus", "coalition-risk", "external/cwe/cwe-693"],
        },
    },
    {
        "id": "VS-YUMA-004",
        "name": "OnChainKappa50PctTieBoundaryGap",
        "shortDescription": {
            "text": "Subnet configures Kappa < 32768 (default 32767 = 49.999237%), leaving a 50.00% stake-tie cartel unpenalized (100% validator trust, 0 clipped cells)."
        },
        "fullDescription": {
            "text": "Subtensor default Kappa = 32767 (0x7fff = 49.999237%) satisfies cum_stake * 65535 > total_stake * 32767 at an exact 50.00% split, permitting unclipped cartel weights and 100.0% cartel validator trust."
        },
        "help": {
            "text": "Raise subnet Yuma clipping threshold to strict KAPPA_U16 = 32768 (0x8000 = 50.000763%) so exact 50% ties trigger clipping and zero cartel validator trust."
        },
        "helpUri": f"{DOCS_BASE_URI}#vs-yuma-004",
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "category": "YUMA_CONSENSUS_HYPERPARAM",
            "cwe": "CWE-682",
            "severity": "MODERATE",
            "security-severity": "5.8",
            "precision": "very-high",
            "tags": ["security", "bittensor", "yuma-consensus", "kappa-boundary", "external/cwe/cwe-682"],
        },
    },
    {
        "id": "VS-YUMA-005",
        "name": "WeightCopyingFrontRunExposure",
        "shortDescription": {
            "text": "Validator weight-copying front-run attack bypassed commit-reveal domain separation or timelock window."
        },
        "fullDescription": {
            "text": "A front-running validator successfully replayed or copied an honest validator's weight vector within the same tempo window without executing Proof-of-Inference."
        },
        "help": {
            "text": "Enforce CRv3 validator-hotkey domain-bound BLAKE2b commits and strict commit/reveal block windows alongside Liquid Alpha EMA bond protection."
        },
        "helpUri": f"{DOCS_BASE_URI}#vs-yuma-005",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "category": "CRV3_ANTI_FRONTRUN",
            "cwe": "CWE-362",
            "severity": "HIGH",
            "security-severity": "7.8",
            "precision": "very-high",
            "tags": ["security", "bittensor", "crv3", "front-running", "external/cwe/cwe-362"],
        },
    },
    {
        "id": "VS-YUMA-006",
        "name": "CartelEmissionDrainOrRaoDrift",
        "shortDescription": {
            "text": "Non-zero cartel TAO emission drain or integer rao conservation drift detected in Yuma consensus output."
        },
        "fullDescription": {
            "text": "Fixed-point Yuma consensus leaked non-zero rao to an unverified minority cartel or violated strict 0-rao conservation across epoch emission pools."
        },
        "help": {
            "text": "Enforce strict KAPPA_U16 = 32768 clipping, PoI slashing to u16=0 before weight submission, and exact Hamilton Largest-Remainder integer rao apportionment."
        },
        "helpUri": f"{DOCS_BASE_URI}#vs-yuma-006",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "category": "YUMA_EMISSION_CONSERVATION",
            "cwe": "CWE-682",
            "severity": "CRITICAL",
            "security-severity": "9.8",
            "precision": "very-high",
            "tags": ["security", "bittensor", "yuma-consensus", "emission-conservation", "external/cwe/cwe-682"],
        },
    },
    {
        "id": "VS-POI-001",
        "name": "SybilRelayOrUnverifiedInferenceLeak",
        "shortDescription": {
            "text": "Sybil relay theft, lazy layer-skip, or tampered logits evaded Proof-of-Inference verification."
        },
        "fullDescription": {
            "text": "An adversarial miner proxied inference proofs from an honest miner or skipped Transformer layers without detection by O(1) Fiat-Shamir PoI verification."
        },
        "help": {
            "text": "Bind H_0 and every per-layer salt strictly to (challenge_nonce, miner_ss58) and verify H_0, H_L, logits digest, and Fiat-Shamir spot slice preimages."
        },
        "helpUri": f"{DOCS_BASE_URI}#vs-poi-001",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "category": "POI_ANTI_RELAY",
            "cwe": "CWE-345",
            "severity": "CRITICAL",
            "security-severity": "9.1",
            "precision": "very-high",
            "tags": ["security", "bittensor", "proof-of-inference", "anti-relay", "external/cwe/cwe-345"],
        },
    },
    {
        "id": "VS-CRV3-001",
        "name": "CommitRevealTimelockOrDigestFailure",
        "shortDescription": {
            "text": "Delayed, premature, or mismatched Commit-Reveal v3 weight reveal was not rejected by consensus."
        },
        "fullDescription": {
            "text": "A validator submitted an early, expired, or hash-mismatched CRv3 reveal that bypassed commit-reveal verification checks."
        },
        "help": {
            "text": "Enforce strict reveal block bounds [commit + reveal_period, commit + reveal_period + max_window] and constant-time BLAKE2b-256 digest matching."
        },
        "helpUri": f"{DOCS_BASE_URI}#vs-crv3-001",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "category": "CRV3_TIMELOCK_INTEGRITY",
            "cwe": "CWE-347",
            "severity": "HIGH",
            "security-severity": "8.0",
            "precision": "very-high",
            "tags": ["security", "bittensor", "crv3", "commit-reveal", "external/cwe/cwe-347"],
        },
    },
]

RULE_INDEX_BY_ID: Dict[str, int] = {r["id"]: idx for idx, r in enumerate(SARIF_RULES_V26)}
RULE_BY_ID: Dict[str, Dict[str, Any]] = {r["id"]: r for r in SARIF_RULES_V26}


# ---------------------------------------------------------------------------
# 2. Fail-Closed Path, JSON & OPSEC Security Guards
# ---------------------------------------------------------------------------

def _check_raw_path(raw: str, label: str) -> pathlib.Path:
    if not isinstance(raw, str) or not raw:
        raise VeriSubnetSarifError(f"{label}: empty path rejected")
    if raw != raw.strip():
        raise VeriSubnetSarifError(f"{label}: leading or trailing whitespace rejected")
    if raw.startswith(("//", "\\\\", "/\\", "\\/")) or raw.replace("\\", "/").startswith("//"):
        raise VeriSubnetSarifError(f"{label}: UNC or double-slash path rejected")
    if raw.startswith(("\\\\?\\", "//?/", "\\\\.\\", "//./")):
        raise VeriSubnetSarifError(f"{label}: device prefix rejected")
    for ch in raw:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise VeriSubnetSarifError(f"{label}: control character 0x{code:02X} rejected")
    try:
        raw.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VeriSubnetSarifError(f"{label}: non-ASCII path rejected") from exc
    if ".." in raw.replace("\\", "/").split("/"):
        raise VeriSubnetSarifError(f"{label}: parent traversal '..' rejected")
    p = pathlib.Path(raw)
    if ".." in p.parts:
        raise VeriSubnetSarifError(f"{label}: parent traversal '..' rejected")
    for part in p.parts:
        if part and part != part.strip():
            raise VeriSubnetSarifError(f"{label}: whitespace-padded component rejected")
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
                raise VeriSubnetSarifError(f"{label}: cannot stat path ({exc})") from exc
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                raise VeriSubnetSarifError(f"{label}: symlink rejected along path")
            if (
                stat.S_ISFIFO(mode)
                or stat.S_ISCHR(mode)
                or stat.S_ISBLK(mode)
                or stat.S_ISSOCK(mode)
            ):
                raise VeriSubnetSarifError(f"{label}: special device or FIFO rejected")
            if is_leaf and expect_file and not stat.S_ISREG(mode):
                raise VeriSubnetSarifError(f"{label}: target must be a regular file")
            if not is_leaf and not stat.S_ISDIR(mode):
                raise VeriSubnetSarifError(f"{label}: non-directory ancestor rejected")
        elif is_leaf and must_exist:
            raise VeriSubnetSarifError(f"{label}: file not found ({p_abs.name})")


def check_restricted_output_segments(path: pathlib.Path, label: str) -> None:
    for seg in path.parts:
        if seg in ("", "/", "\\"):
            continue
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetSarifError(
                    f"{label}: restricted sensitive path token '{tok}' blocked ({seg!r})"
                )
        for pfx in SECRET_DOT_PREFIXES:
            if low == pfx or low.startswith(pfx + ".") or low.startswith(pfx + "_"):
                raise VeriSubnetSarifError(f"{label}: secret dotfile path segment blocked ({seg!r})")
        for ext in SECRET_EXTS:
            if low.endswith(ext):
                raise VeriSubnetSarifError(f"{label}: secret file extension blocked ({seg!r})")


def validate_safe_output_sarif_path(raw: str, label: str = "--out-sarif") -> pathlib.Path:
    p = _check_raw_path(raw, label)
    low_name = p.name.lower()
    if not (low_name.endswith(".sarif") or low_name.endswith(".sarif.json") or low_name.endswith(".json")):
        raise VeriSubnetSarifError(f"{label}: output path must end with .sarif, .sarif.json, or .json")
    check_restricted_output_segments(p, label)
    p_abs = pathlib.Path(os.path.abspath(str(p)))
    check_restricted_output_segments(p_abs, label)
    _assert_no_symlinks_or_specials(p_abs, label, expect_file=True, must_exist=False)

    norm = p_abs.as_posix().rstrip("/")
    for pref in PROTECTED_SYSTEM_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            raise VeriSubnetSarifError(f"{label}: protected system directory rejected ({pref})")
    resolved = p_abs.resolve()
    sr = STAGE_ROOT.resolve()
    if resolved == sr or sr in resolved.parents:
        raise VeriSubnetSarifError(f"{label}: writes inside immutable stage root forbidden")
    for anc in (resolved, *resolved.parents):
        low = anc.name.lower()
        if low in PROTECTED_DIR_EXACT or any(low.endswith(s) for s in PROTECTED_DIR_SUFFIXES):
            raise VeriSubnetSarifError(f"{label}: writes inside protected directory '{low}' forbidden")
    return p_abs


def validate_safe_input_json_path(raw: str, label: str) -> pathlib.Path:
    p = _check_raw_path(raw, label)
    low_name = p.name.lower()
    if not (low_name.endswith(".json") or low_name.endswith(".sarif")):
        raise VeriSubnetSarifError(f"{label}: input must end with .json or .sarif")
    p_abs = pathlib.Path(os.path.abspath(str(p)))
    _assert_no_symlinks_or_specials(p_abs, label, expect_file=True, must_exist=True)
    return p_abs


def validate_safe_artifact_uri(uri: str, label: str = "artifactLocation.uri") -> str:
    if not isinstance(uri, str) or not uri or uri != uri.strip():
        raise VeriSubnetSarifError(f"{label}: empty or whitespace-padded URI rejected")
    if uri.startswith("/") or uri.startswith("\\") or ".." in uri.replace("\\", "/").split("/"):
        raise VeriSubnetSarifError(f"{label}: absolute or traversal URI rejected ({uri!r})")
    if "\\" in uri or ":" in uri.split("/")[0]:
        raise VeriSubnetSarifError(f"{label}: drive prefix or backslash URI rejected ({uri!r})")
    if not SAFE_REL_URI_RE.match(uri):
        raise VeriSubnetSarifError(f"{label}: unsafe characters in relative URI ({uri!r})")
    return uri


def read_regular_file_text(path: pathlib.Path, *, max_bytes: int = 16 * 1024 * 1024, label: str) -> str:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise VeriSubnetSarifError(f"{label}: cannot open regular file ({exc.strerror or exc})") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise VeriSubnetSarifError(f"{label}: not a regular file")
        if st.st_size > max_bytes:
            raise VeriSubnetSarifError(f"{label}: exceeds max_bytes={max_bytes}")
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise VeriSubnetSarifError(f"{label}: stream exceeded max_bytes={max_bytes}")
            chunks.append(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    if b"\x00" in raw or b"\r" in raw:
        raise VeriSubnetSarifError(f"{label}: NUL or CR bytes rejected")
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise VeriSubnetSarifError(f"{label}: non-ASCII bytes rejected") from exc


def strict_json_loads(text: str, *, label: str) -> Any:
    def _reject_dup_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise VeriSubnetSarifError(f"{label}: duplicate JSON key rejected ({k!r})")
            out[k] = v
        return out

    def _reject_nonfinite(tok: str) -> Any:
        raise VeriSubnetSarifError(f"{label}: non-finite JSON token rejected ({tok!r})")

    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_dup_keys,
            parse_constant=_reject_nonfinite,
        )
    except VeriSubnetSarifError:
        raise
    except (ValueError, RecursionError, OverflowError) as exc:
        raise VeriSubnetSarifError(f"{label}: strict JSON parse failed ({exc})") from exc


def assert_output_hygiene(text: str, *, label: str) -> None:
    if "\x00" in text or "\r" in text:
        raise VeriSubnetSarifError(f"{label}: output contains NUL or CR")
    try:
        text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VeriSubnetSarifError(f"{label}: output contains non-ASCII character") from exc
    for pname, rx in OPSEC_OUTPUT_PATTERNS:
        if rx.search(text):
            raise VeriSubnetSarifError(f"{label}: output failed OPSEC hygiene ({pname})")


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


# ---------------------------------------------------------------------------
# 3. Exact Integer Concentration Math (1:1 with verisubnet-audit v2.3)
# ---------------------------------------------------------------------------

def _compute_concentration_from_weights(stake_weights_u16: Sequence[int], kappa_u16: int) -> Dict[str, Any]:
    pos_desc = sorted([int(w) for w in stake_weights_u16 if int(w) > 0], reverse=True)
    if not pos_desc:
        raise VeriSubnetSarifError("empty StakeWeight vector in snapshot")
    n_active = len(pos_desc)
    total_w = sum(pos_desc)
    pos_asc = list(reversed(pos_desc))
    gini_num = sum((2 * (i + 1) - n_active - 1) * w for i, w in enumerate(pos_asc))
    gini_den = n_active * total_w
    gini_e6 = (gini_num * 1_000_000) // gini_den if gini_den > 0 else 0

    sum_sq = sum(w * w for w in pos_desc)
    total_sq = total_w * total_w
    hhi_bps = (sum_sq * BPS_DENOMINATOR) // total_sq

    nakamoto_50 = n_active
    cum = 0
    for idx, w in enumerate(pos_desc, start=1):
        cum += w
        if cum * 2 > total_w:
            nakamoto_50 = idx
            break

    top1_bps = (pos_desc[0] * BPS_DENOMINATOR) // total_w
    top3_bps = (sum(pos_desc[:3]) * BPS_DENOMINATOR) // total_w
    if nakamoto_50 <= 1:
        risk_tier = "CRITICAL"
    elif nakamoto_50 == 2:
        risk_tier = "HIGH"
    elif nakamoto_50 <= 5:
        risk_tier = "MODERATE"
    else:
        risk_tier = "LOW"

    return {
        "stake_weight_sum_u16": total_w,
        "nakamoto_50": nakamoto_50,
        "hhi_bps": hhi_bps,
        "gini_e6": gini_e6,
        "top1_share_bps": top1_bps,
        "top3_share_bps": top3_bps,
        "risk_tier": risk_tier,
        "kappa_u16": int(kappa_u16),
    }


def _find_netuid_line_map(raw_text: Optional[str]) -> Dict[int, Tuple[int, int, str]]:
    """Locate 1-based (startLine, endColumn, snippet) for each '\"netuid\": <N>' in JSON source."""
    if not raw_text:
        return {}
    line_map: Dict[int, Tuple[int, int, str]] = {}
    rx = re.compile(r'"netuid"\s*:\s*([0-9]+)')
    for lineno, line in enumerate(raw_text.splitlines(), start=1):
        m = rx.search(line)
        if m:
            nid = int(m.group(1))
            if nid not in line_map:
                stripped = line.strip()
                line_map[nid] = (lineno, max(2, len(line) + 1), stripped[:160])
    return line_map


def _sha256_ascii(text: str) -> str:
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def _make_sarif_result(
    *,
    rule_id: str,
    message_text: str,
    artifact_uri: str,
    fingerprint_hex: str,
    start_line: int = 1,
    start_column: int = 1,
    end_line: Optional[int] = None,
    end_column: Optional[int] = None,
    snippet_text: Optional[str] = None,
    extra_properties: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    if rule_id not in RULE_INDEX_BY_ID:
        raise VeriSubnetSarifError(f"unknown SARIF rule_id: {rule_id!r}")
    rule_idx = RULE_INDEX_BY_ID[rule_id]
    rule = SARIF_RULES_V26[rule_idx]
    rule_props = rule["properties"]
    level = rule["defaultConfiguration"]["level"]

    safe_uri = validate_safe_artifact_uri(artifact_uri)
    if not HEX64_RE.match(fingerprint_hex):
        raise VeriSubnetSarifError(f"invalid 64-hex fingerprint: {fingerprint_hex!r}")

    sl = max(1, int(start_line))
    sc = max(1, int(start_column))
    el = max(sl, int(end_line) if end_line is not None else sl)
    ec = int(end_column) if end_column is not None else (sc + 1 if el == sl else 2)
    if el == sl and ec < sc:
        ec = sc + 1

    region: Dict[str, Any] = {
        "startLine": sl,
        "startColumn": sc,
        "endLine": el,
        "endColumn": ec,
    }
    if snippet_text:
        region["snippet"] = {"text": str(snippet_text)[:200]}

    props: Dict[str, Any] = {
        "category": rule_props["category"],
        "cwe": rule_props["cwe"],
        "severity": rule_props["severity"],
        "security-severity": rule_props["security-severity"],
    }
    if extra_properties:
        for k, v in extra_properties.items():
            if k not in ("category", "cwe", "severity", "security-severity"):
                props[k] = v

    return {
        "ruleId": rule_id,
        "ruleIndex": rule_idx,
        "level": level,
        "message": {"text": message_text},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": safe_uri},
                    "region": region,
                }
            }
        ],
        "partialFingerprints": {
            "primaryLocationLineHash": fingerprint_hex,
        },
        "properties": props,
    }


# ---------------------------------------------------------------------------
# 4. Multi-Format Conversion into Strict OASIS SARIF v2.1.0
# ---------------------------------------------------------------------------

def _emit_subnet_results(
    *,
    subnets: Sequence[Mapping[str, Any]],
    block_number: int,
    artifact_uri: str,
    line_map: Mapping[int, Tuple[int, int, str]],
) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for sn in sorted(subnets, key=lambda r: int(r["netuid"])):
        nid = int(sn["netuid"])
        nm = str(sn.get("name", f"SN{nid}"))
        kappa_u16 = int(sn.get("kappa_u16", 32767))
        if "concentration" in sn and isinstance(sn["concentration"], Mapping) and "hhi_bps" in sn["concentration"]:
            conc = dict(sn["concentration"])
            kappa_gap = bool(sn.get("kappa_50pct_boundary_gap", kappa_u16 < KAPPA_STRICT_U16))
        elif "stake_weight_nonzero_u16" in sn:
            conc = _compute_concentration_from_weights(sn["stake_weight_nonzero_u16"], kappa_u16)
            yuma_a = sn.get("yuma_audit")
            if isinstance(yuma_a, Mapping) and "kappa_50pct_boundary_gap" in yuma_a:
                kappa_gap = bool(yuma_a["kappa_50pct_boundary_gap"])
            else:
                kappa_gap = kappa_u16 < KAPPA_STRICT_U16
        else:
            raise VeriSubnetSarifError(f"subnet SN{nid} missing concentration or stake_weight_nonzero_u16")

        sl, ec, snip = line_map.get(nid, (1, 2, f'"netuid": {nid}'))

        def _push(rule_id: str, msg: str) -> None:
            fp_seed = f"{rule_id}|SN{nid}|{block_number}|{conc['stake_weight_sum_u16']}|{conc['hhi_bps']}"
            results.append(
                _make_sarif_result(
                    rule_id=rule_id,
                    message_text=msg,
                    artifact_uri=artifact_uri,
                    fingerprint_hex=_sha256_ascii(fp_seed),
                    start_line=sl,
                    start_column=1,
                    end_line=sl,
                    end_column=ec,
                    snippet_text=snip,
                    extra_properties={
                        "netuid": nid,
                        "subnet_name": nm,
                        "block_number": block_number,
                        "risk_tier": str(conc["risk_tier"]),
                        "nakamoto_50": int(conc["nakamoto_50"]),
                        "hhi_bps": int(conc["hhi_bps"]),
                        "gini_e6": int(conc["gini_e6"]),
                        "top1_share_bps": int(conc["top1_share_bps"]),
                        "top3_share_bps": int(conc["top3_share_bps"]),
                        "kappa_u16": kappa_u16,
                        "kappa_50pct_boundary_gap": kappa_gap,
                    },
                )
            )

        if int(conc["nakamoto_50"]) <= 1:
            _push(
                "VS-YUMA-001",
                (
                    f"SN{nid} ({nm}) has Nakamoto-50=1 (Top-1={conc['top1_share_bps'] / 100.0:.2f}%, "
                    f"HHI={conc['hhi_bps']} bps, Gini={conc['gini_e6'] / 1_000_000.0:.4f}): "
                    "single validator exceeds 50% StakeWeight majority."
                ),
            )
        elif int(conc["nakamoto_50"]) == 2 or int(conc["hhi_bps"]) >= 2_500:
            _push(
                "VS-YUMA-002",
                (
                    f"SN{nid} ({nm}) has Nakamoto-50={conc['nakamoto_50']} and HHI={conc['hhi_bps']} bps "
                    f"(Top-1={conc['top1_share_bps'] / 100.0:.2f}%, Top-3={conc['top3_share_bps'] / 100.0:.2f}%): "
                    "duopoly or highly concentrated StakeWeight."
                ),
            )

        if int(conc["top3_share_bps"]) >= 8_500:
            _push(
                "VS-YUMA-003",
                (
                    f"SN{nid} ({nm}) Top-3 validators jointly control {conc['top3_share_bps'] / 100.0:.2f}% "
                    "of StakeWeight (>= 85.00% coalition threshold)."
                ),
            )

        if kappa_gap:
            _push(
                "VS-YUMA-004",
                (
                    f"SN{nid} ({nm}) runs Kappa={kappa_u16} (< 32768): at an exact 50.00% tie, "
                    "cartel validator trust remains 100.0% (0 clipped cells) vs 0.0% under strict KAPPA=32768."
                ),
            )
    return results


def _emit_stress_report_results(doc: Mapping[str, Any], artifact_uri: str) -> List[Dict[str, Any]]:
    core = doc.get("deterministic_core")
    if not isinstance(core, Mapping):
        raise VeriSubnetSarifError("stress report missing deterministic_core object")
    attacks = core.get("attacks", {})
    cons = core.get("emission_conservation", {})
    results: List[Dict[str, Any]] = []

    cartel_drain = int(cons.get("cartel_miner_emissions_rao", 0))
    drift_rao = int(cons.get("total_conservation_drift_rao", 0))
    if cartel_drain != 0 or drift_rao != 0:
        results.append(
            _make_sarif_result(
                rule_id="VS-YUMA-006",
                message_text=(
                    f"Yuma emission invariant breached: cartel_miner_emissions_rao={cartel_drain}, "
                    f"total_conservation_drift_rao={drift_rao}."
                ),
                artifact_uri=artifact_uri,
                fingerprint_hex=_sha256_ascii(f"VS-YUMA-006|{cartel_drain}|{drift_rao}"),
                extra_properties={"cartel_drain_rao": cartel_drain, "conservation_drift_rao": drift_rao},
            )
        )

    atk2 = attacks.get("attack_2_adaptive_sybil_relay_theft", {})
    if int(atk2.get("total_blocked", 0)) < int(atk2.get("total_attempts", 0)) or int(atk2.get("sybil_emissions_rao", 0)) != 0:
        results.append(
            _make_sarif_result(
                rule_id="VS-POI-001",
                message_text=(
                    f"Sybil relay defense leak: blocked={atk2.get('total_blocked')}/{atk2.get('total_attempts')}, "
                    f"sybil_emissions_rao={atk2.get('sybil_emissions_rao')}."
                ),
                artifact_uri=artifact_uri,
                fingerprint_hex=_sha256_ascii(f"VS-POI-001|{atk2.get('total_blocked')}|{atk2.get('total_attempts')}"),
            )
        )

    atk3 = attacks.get("attack_3_crv3_delayed_or_mismatched_reveal", {})
    if int(atk3.get("total_rejected", 0)) < int(atk3.get("total_attempts", 0)):
        results.append(
            _make_sarif_result(
                rule_id="VS-CRV3-001",
                message_text=(
                    f"CRv3 reveal gate leak: rejected={atk3.get('total_rejected')}/{atk3.get('total_attempts')}."
                ),
                artifact_uri=artifact_uri,
                fingerprint_hex=_sha256_ascii(f"VS-CRV3-001|{atk3.get('total_rejected')}|{atk3.get('total_attempts')}"),
            )
        )

    atk4 = attacks.get("attack_4_weight_copying_front_run", {})
    if int(atk4.get("total_blocked", 0)) < int(atk4.get("total_attempts", 0)):
        results.append(
            _make_sarif_result(
                rule_id="VS-YUMA-005",
                message_text=(
                    f"Weight-copying front-run leak: blocked={atk4.get('total_blocked')}/{atk4.get('total_attempts')}."
                ),
                artifact_uri=artifact_uri,
                fingerprint_hex=_sha256_ascii(f"VS-YUMA-005|{atk4.get('total_blocked')}|{atk4.get('total_attempts')}"),
            )
        )
    return results


def _upgrade_legacy_sarif_results(doc: Mapping[str, Any], default_artifact_uri: str) -> List[Dict[str, Any]]:
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        raise VeriSubnetSarifError("legacy SARIF document missing non-empty runs[]")
    raw_results = runs[0].get("results")
    if not isinstance(raw_results, list):
        raise VeriSubnetSarifError("legacy SARIF document missing runs[0].results[]")

    upgraded: List[Dict[str, Any]] = []
    for idx, res in enumerate(raw_results):
        if not isinstance(res, Mapping):
            raise VeriSubnetSarifError(f"legacy SARIF result[{idx}] is not an object")
        rule_id = str(res.get("ruleId", ""))
        if rule_id not in RULE_INDEX_BY_ID:
            raise VeriSubnetSarifError(f"unsupported ruleId in legacy SARIF: {rule_id!r}")
        msg_obj = res.get("message")
        msg_text = str(msg_obj.get("text", "")) if isinstance(msg_obj, Mapping) else ""
        if not msg_text:
            raise VeriSubnetSarifError(f"legacy SARIF result[{idx}] missing message.text")

        art_uri = default_artifact_uri
        sl, sc, el, ec = 1, 1, 1, 2
        snip: Optional[str] = None
        locs = res.get("locations")
        if isinstance(locs, list) and locs and isinstance(locs[0], Mapping):
            pl = locs[0].get("physicalLocation")
            if isinstance(pl, Mapping):
                al = pl.get("artifactLocation")
                if isinstance(al, Mapping) and isinstance(al.get("uri"), str) and al["uri"].strip():
                    art_uri = al["uri"].strip()
                reg = pl.get("region")
                if isinstance(reg, Mapping):
                    sl = max(1, int(reg.get("startLine", 1)))
                    sc = max(1, int(reg.get("startColumn", 1)))
                    el = max(sl, int(reg.get("endLine", sl)))
                    ec = int(reg.get("endColumn", sc + 1))
                    sn_obj = reg.get("snippet")
                    if isinstance(sn_obj, Mapping) and isinstance(sn_obj.get("text"), str):
                        snip = sn_obj["text"]

        fp_obj = res.get("partialFingerprints")
        fp_hex = ""
        if isinstance(fp_obj, Mapping) and isinstance(fp_obj.get("primaryLocationLineHash"), str):
            cand = fp_obj["primaryLocationLineHash"].lower()
            if HEX64_RE.match(cand):
                fp_hex = cand
        if not fp_hex:
            fp_hex = _sha256_ascii(f"{rule_id}|{art_uri}|{sl}|{msg_text}")

        extra_props = res.get("properties") if isinstance(res.get("properties"), Mapping) else None
        upgraded.append(
            _make_sarif_result(
                rule_id=rule_id,
                message_text=msg_text,
                artifact_uri=art_uri,
                fingerprint_hex=fp_hex,
                start_line=sl,
                start_column=sc,
                end_line=el,
                end_column=ec,
                snippet_text=snip,
                extra_properties=extra_props,
            )
        )
    return upgraded


def _emit_generic_findings_results(findings: Sequence[Mapping[str, Any]], default_artifact_uri: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for idx, f in enumerate(findings):
        if not isinstance(f, Mapping):
            raise VeriSubnetSarifError(f"findings[{idx}] must be a JSON object")
        rule_id = str(f.get("rule_id", f.get("ruleId", "")))
        msg = str(f.get("message", "")).strip()
        if not msg:
            raise VeriSubnetSarifError(f"findings[{idx}] missing non-empty message")
        uri = str(f.get("artifact_uri", default_artifact_uri))
        sl = max(1, int(f.get("start_line", 1)))
        sc = max(1, int(f.get("start_column", 1)))
        el = max(sl, int(f.get("end_line", sl)))
        ec = int(f.get("end_column", sc + 1))
        fp_hex = str(f.get("fingerprint", "")).lower()
        if not HEX64_RE.match(fp_hex):
            fp_hex = _sha256_ascii(f"{rule_id}|{uri}|{sl}|{msg}")
        extra = {k: v for k, v in f.items() if k not in ("rule_id", "ruleId", "message", "artifact_uri", "start_line", "start_column", "end_line", "end_column", "fingerprint")}
        out.append(
            _make_sarif_result(
                rule_id=rule_id,
                message_text=msg,
                artifact_uri=uri,
                fingerprint_hex=fp_hex,
                start_line=sl,
                start_column=sc,
                end_line=el,
                end_column=ec,
                extra_properties=extra,
            )
        )
    return out


def export_to_sarif_v2_1_0(
    doc: Mapping[str, Any],
    *,
    artifact_uri: str = "artifacts/live_opentensor_yuma_audit_snapshot.json",
    raw_source_text: Optional[str] = None,
) -> Dict[str, Any]:
    """Convert any supported VeriSubnet audit/snapshot/stress/SARIF JSON into strict GitHub Code Scanning SARIF 2.1.0."""
    if not isinstance(doc, Mapping):
        raise VeriSubnetSarifError("input JSON root must be an object")

    safe_uri = validate_safe_artifact_uri(artifact_uri)
    line_map = _find_netuid_line_map(raw_source_text)

    if "snapshot_audit" in doc and isinstance(doc["snapshot_audit"], Mapping):
        inner = doc["snapshot_audit"]
        results = _emit_subnet_results(
            subnets=inner["subnets"],
            block_number=int(inner["block_number"]),
            artifact_uri=safe_uri,
            line_map=line_map,
        )
    elif "subnets" in doc and isinstance(doc["subnets"], list) and "block_number" in doc:
        results = _emit_subnet_results(
            subnets=doc["subnets"],
            block_number=int(doc["block_number"]),
            artifact_uri=safe_uri,
            line_map=line_map,
        )
    elif "scanned_subnets" in doc and isinstance(doc["scanned_subnets"], list) and "block_number" in doc:
        results = _emit_subnet_results(
            subnets=doc["scanned_subnets"],
            block_number=int(doc["block_number"]),
            artifact_uri=safe_uri,
            line_map=line_map,
        )
    elif doc.get("schema") == "verisubnet_v26_64miner_100tempo_stress_report_v1":
        results = _emit_stress_report_results(doc, safe_uri)
    elif doc.get("version") == SARIF_VERSION and isinstance(doc.get("runs"), list):
        results = _upgrade_legacy_sarif_results(doc, safe_uri)
    elif isinstance(doc.get("findings"), list):
        results = _emit_generic_findings_results(doc["findings"], safe_uri)
    else:
        raise VeriSubnetSarifError("unrecognized input JSON format for SARIF 2.1.0 export")

    sarif_doc: Dict[str, Any] = {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "verisubnet-audit",
                        "version": TOOL_VERSION,
                        "semanticVersion": TOOL_VERSION,
                        "informationUri": REPO_INFO_URI,
                        "rules": SARIF_RULES_V26,
                    }
                },
                "results": results,
            }
        ],
    }

    ok, errs = validate_sarif_v2_1_0(sarif_doc)
    if not ok:
        raise VeriSubnetSarifError(f"internal SARIF validation failed: {'; '.join(errs[:5])}")
    return sarif_doc


# ---------------------------------------------------------------------------
# 5. Strict OASIS SARIF v2.1.0 + GitHub Code Scanning Structural Validator
# ---------------------------------------------------------------------------

def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def validate_sarif_v2_1_0(doc: Any) -> Tuple[bool, List[str]]:
    """Strict structural validator for GitHub Code Scanning OASIS SARIF v2.1.0 documents."""
    errors: List[str] = []
    if not isinstance(doc, Mapping):
        return False, ["SARIF root must be a JSON object"]

    if doc.get("$schema") != SARIF_SCHEMA_URI:
        errors.append(f"$schema must equal '{SARIF_SCHEMA_URI}'")
    if doc.get("version") != SARIF_VERSION:
        errors.append(f"version must equal '{SARIF_VERSION}'")

    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) == 0:
        errors.append("runs must be a non-empty array")
        return False, errors

    for r_idx, run in enumerate(runs):
        if not isinstance(run, Mapping):
            errors.append(f"runs[{r_idx}] must be an object")
            continue
        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, Mapping) else None
        if not isinstance(driver, Mapping):
            errors.append(f"runs[{r_idx}].tool.driver must be an object")
            continue

        for req_str in ("name", "version", "semanticVersion", "informationUri"):
            val = driver.get(req_str)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"runs[{r_idx}].tool.driver.{req_str} must be a non-empty string")
        info_uri = driver.get("informationUri")
        if isinstance(info_uri, str) and not info_uri.startswith("https://"):
            errors.append(f"runs[{r_idx}].tool.driver.informationUri must start with https://")

        rules = driver.get("rules")
        if not isinstance(rules, list) or len(rules) == 0:
            errors.append(f"runs[{r_idx}].tool.driver.rules must be a non-empty array")
            continue

        rule_map: Dict[str, Tuple[int, Mapping[str, Any]]] = {}
        for idx, rule in enumerate(rules):
            if not isinstance(rule, Mapping):
                errors.append(f"rules[{idx}] must be an object")
                continue
            rid = rule.get("id")
            if not isinstance(rid, str) or not rid.strip():
                errors.append(f"rules[{idx}].id must be a non-empty string")
                continue
            if rid in rule_map:
                errors.append(f"duplicate rule id '{rid}'")
            rule_map[rid] = (idx, rule)

            for field in ("name", "helpUri"):
                v = rule.get(field)
                if not isinstance(v, str) or not v.strip():
                    errors.append(f"rules[{idx}]({rid}).{field} must be a non-empty string")
            if isinstance(rule.get("helpUri"), str) and not rule["helpUri"].startswith("https://"):
                errors.append(f"rules[{idx}]({rid}).helpUri must start with https://")

            for desc_k in ("shortDescription", "fullDescription", "help"):
                d_obj = rule.get(desc_k)
                if not isinstance(d_obj, Mapping) or not isinstance(d_obj.get("text"), str) or not d_obj["text"].strip():
                    errors.append(f"rules[{idx}]({rid}).{desc_k}.text must be a non-empty string")

            dcfg = rule.get("defaultConfiguration")
            if not isinstance(dcfg, Mapping) or dcfg.get("level") not in ("error", "warning", "note"):
                errors.append(f"rules[{idx}]({rid}).defaultConfiguration.level must be error|warning|note")

            rprops = rule.get("properties")
            if not isinstance(rprops, Mapping):
                errors.append(f"rules[{idx}]({rid}).properties must be an object")
                continue
            cwe = rprops.get("cwe")
            if not isinstance(cwe, str) or not CWE_RE.match(cwe):
                errors.append(f"rules[{idx}]({rid}).properties.cwe invalid ({cwe!r})")
            sev = rprops.get("severity")
            if sev not in ("CRITICAL", "HIGH", "MODERATE", "LOW"):
                errors.append(f"rules[{idx}]({rid}).properties.severity invalid ({sev!r})")
            sec_sev = rprops.get("security-severity")
            if not isinstance(sec_sev, str) or not SEC_SEV_RE.match(sec_sev):
                errors.append(f"rules[{idx}]({rid}).properties.security-severity must be '0.0'..'10.0' ({sec_sev!r})")
            tags = rprops.get("tags")
            if not isinstance(tags, list) or not tags or not all(isinstance(t, str) and t.strip() for t in tags):
                errors.append(f"rules[{idx}]({rid}).properties.tags must be a non-empty string array")
            else:
                if len(set(tags)) != len(tags):
                    errors.append(f"rules[{idx}]({rid}).properties.tags contains duplicates")
                if "security" not in tags:
                    errors.append(f"rules[{idx}]({rid}).properties.tags missing 'security'")
                if isinstance(cwe, str) and CWE_RE.match(cwe):
                    exp_tag = f"external/cwe/{cwe.lower()}"
                    if exp_tag not in tags:
                        errors.append(f"rules[{idx}]({rid}).properties.tags missing '{exp_tag}'")

        results = run.get("results")
        if not isinstance(results, list):
            errors.append(f"runs[{r_idx}].results must be an array")
            continue

        for res_i, res in enumerate(results):
            if not isinstance(res, Mapping):
                errors.append(f"results[{res_i}] must be an object")
                continue
            rid = res.get("ruleId")
            rindex = res.get("ruleIndex")
            if not isinstance(rid, str) or rid not in rule_map:
                errors.append(f"results[{res_i}].ruleId '{rid}' not found in driver.rules")
            elif not _is_strict_int(rindex) or rindex < 0 or rindex >= len(rules):
                errors.append(f"results[{res_i}].ruleIndex invalid ({rindex!r})")
            elif rule_map[rid][0] != rindex:
                errors.append(f"results[{res_i}].ruleIndex={rindex} mismatches rule '{rid}' at index {rule_map[rid][0]}")

            if res.get("level") not in ("error", "warning", "note"):
                errors.append(f"results[{res_i}].level must be error|warning|note")
            msg = res.get("message")
            if not isinstance(msg, Mapping) or not isinstance(msg.get("text"), str) or not msg["text"].strip():
                errors.append(f"results[{res_i}].message.text must be a non-empty string")

            locs = res.get("locations")
            if not isinstance(locs, list) or len(locs) == 0:
                errors.append(f"results[{res_i}].locations must be a non-empty array")
            else:
                pl = locs[0].get("physicalLocation") if isinstance(locs[0], Mapping) else None
                al = pl.get("artifactLocation") if isinstance(pl, Mapping) else None
                reg = pl.get("region") if isinstance(pl, Mapping) else None
                uri = al.get("uri") if isinstance(al, Mapping) else None
                try:
                    validate_safe_artifact_uri(uri, f"results[{res_i}].artifactLocation.uri")
                except VeriSubnetSarifError as exc:
                    errors.append(str(exc))
                if not isinstance(reg, Mapping):
                    errors.append(f"results[{res_i}].region must be an object")
                else:
                    sl = reg.get("startLine")
                    sc = reg.get("startColumn")
                    el = reg.get("endLine")
                    ec = reg.get("endColumn")
                    if not (_is_strict_int(sl) and _is_strict_int(sc) and _is_strict_int(el) and _is_strict_int(ec)):
                        errors.append(f"results[{res_i}].region line/col bounds must be strict integers")
                    elif sl < 1 or sc < 1 or el < sl or (el == sl and ec < sc):
                        errors.append(
                            f"results[{res_i}].region invalid 1-based span ({sl}:{sc}-{el}:{ec})"
                        )

            fp = res.get("partialFingerprints")
            lh = fp.get("primaryLocationLineHash") if isinstance(fp, Mapping) else None
            if not isinstance(lh, str) or not HEX64_RE.match(lh):
                errors.append(f"results[{res_i}].partialFingerprints.primaryLocationLineHash must be 64 lowercase hex")

            res_props = res.get("properties")
            if not isinstance(res_props, Mapping):
                errors.append(f"results[{res_i}].properties must be an object")
            elif isinstance(rid, str) and rid in rule_map:
                exp_rprops = rule_map[rid][1].get("properties", {})
                if res_props.get("cwe") != exp_rprops.get("cwe"):
                    errors.append(f"results[{res_i}].properties.cwe mismatches rule '{rid}'")
                if res_props.get("severity") != exp_rprops.get("severity"):
                    errors.append(f"results[{res_i}].properties.severity mismatches rule '{rid}'")
                if res_props.get("security-severity") != exp_rprops.get("security-severity"):
                    errors.append(f"results[{res_i}].properties.security-severity mismatches rule '{rid}'")

    return len(errors) == 0, errors


def max_sarif_severity_rank(sarif_doc: Mapping[str, Any]) -> int:
    best = 0
    for res in sarif_doc["runs"][0]["results"]:
        sev = str(res.get("properties", {}).get("severity", "LOW")).upper()
        best = max(best, SEVERITY_RANK.get(sev, 0))
    return best


def summarize_sarif(sarif_doc: Mapping[str, Any]) -> Dict[str, Any]:
    results = sarif_doc["runs"][0]["results"]
    by_rule: Dict[str, int] = {}
    by_sev: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    by_level: Dict[str, int] = {"error": 0, "warning": 0, "note": 0}
    for res in results:
        rid = str(res["ruleId"])
        by_rule[rid] = by_rule.get(rid, 0) + 1
        sev = str(res["properties"]["severity"])
        if sev in by_sev:
            by_sev[sev] += 1
        lvl = str(res["level"])
        if lvl in by_level:
            by_level[lvl] += 1
    payload = json.dumps(sarif_doc, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
    return {
        "valid_sarif_v2_1_0": True,
        "rules_count": len(sarif_doc["runs"][0]["tool"]["driver"]["rules"]),
        "results_count": len(results),
        "by_rule": by_rule,
        "by_severity": by_sev,
        "by_level": by_level,
        "sarif_sha256": hashlib.sha256(payload.encode("ascii")).hexdigest(),
    }


# ---------------------------------------------------------------------------
# 6. Fail-Closed CLI Entrypoint
# ---------------------------------------------------------------------------

def build_parser() -> FailClosedArgParser:
    p = FailClosedArgParser(
        prog=TOOL_NAME,
        description="VeriSubnet V2.6 Strict GitHub Code Scanning OASIS SARIF v2.1.0 Exporter & Validator.",
    )
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version and exit.")
    p.add_argument("--input", action=OnceStoreAction, type=str, default=None, help="Input verisubnet-audit, Finney snapshot, stress report, or legacy SARIF JSON.")
    p.add_argument("--artifact-uri", action=OnceStoreAction, type=str, default=None, help="Safe relative artifactLocation.uri for SARIF locations.")
    p.add_argument("--out-sarif", action=OnceStoreAction, type=str, default=None, help="Safe external output path for strict SARIF 2.1.0 JSON.")
    p.add_argument("--validate-sarif", action=OnceStoreAction, type=str, default=None, help="Strictly validate an existing SARIF 2.1.0 JSON file.")
    p.add_argument(
        "--fail-on",
        action=OnceStoreAction,
        type=str,
        default="none",
        choices=("none", "low", "moderate", "high", "critical"),
        help="CI severity gate (exits 1 if findings meet/exceed threshold; default: none).",
    )
    p.add_argument("--quiet", action=OnceStoreTrueAction, help="Emit compact JSON summary to stdout instead of full SARIF.")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not raw_argv:
        sys.stderr.write("[VERISUBNET_V26_SARIF_FAIL_CLOSED] Empty arguments forbidden. Pass --input or --validate-sarif.\n")
        return 2

    parser = build_parser()
    try:
        args = parser.parse_args(raw_argv)
        if args.version:
            print(f"{TOOL_NAME} {TOOL_VERSION}")
            return 0

        modes = sum(1 for m in (args.input is not None, args.validate_sarif is not None) if m)
        if modes != 1:
            raise VeriSubnetSarifError("Specify exactly one mode: --input <json> or --validate-sarif <sarif>")

        if args.validate_sarif is not None:
            if args.out_sarif is not None or args.artifact_uri is not None:
                raise VeriSubnetSarifError("--validate-sarif cannot be combined with --out-sarif or --artifact-uri")
            in_p = validate_safe_input_json_path(args.validate_sarif, "--validate-sarif")
            raw_text = read_regular_file_text(in_p, label="--validate-sarif")
            doc = strict_json_loads(raw_text, label="--validate-sarif")
            ok, errs = validate_sarif_v2_1_0(doc)
            if not ok:
                raise VeriSubnetSarifError(f"SARIF 2.1.0 validation failed ({len(errs)} errors): {'; '.join(errs[:5])}")
            summary = summarize_sarif(doc)
            gate_rank = SEVERITY_RANK[args.fail_on.upper()]
            rc = 1 if (gate_rank > 0 and max_sarif_severity_rank(doc) >= gate_rank) else 0
            out_txt = json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
            assert_output_hygiene(out_txt, label="stdout")
            sys.stdout.write(out_txt)
            return rc

        in_p = validate_safe_input_json_path(args.input, "--input")
        out_p = validate_safe_output_sarif_path(args.out_sarif, "--out-sarif") if args.out_sarif is not None else None
        raw_text = read_regular_file_text(in_p, label="--input")
        doc = strict_json_loads(raw_text, label="--input")

        eff_uri = args.artifact_uri if args.artifact_uri is not None else in_p.name
        sarif_doc = export_to_sarif_v2_1_0(doc, artifact_uri=eff_uri, raw_source_text=raw_text)

        if out_p is not None:
            atomic_write_json(out_p, sarif_doc, label="--out-sarif")

        gate_rank = SEVERITY_RANK[args.fail_on.upper()]
        rc = 1 if (gate_rank > 0 and max_sarif_severity_rank(sarif_doc) >= gate_rank) else 0
        stdout_obj: Any = summarize_sarif(sarif_doc) if args.quiet else sarif_doc
        out_txt = json.dumps(stdout_obj, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
        assert_output_hygiene(out_txt, label="stdout")
        sys.stdout.write(out_txt)
        return rc
    except VeriSubnetSarifError as exc:
        sys.stderr.write(f"[VERISUBNET_V26_SARIF_FAIL_CLOSED] {exc}\n")
        return 2
    except OSError as exc:
        code = 2 if exc.errno in (errno.EACCES, errno.EPERM, errno.EROFS, errno.ENOENT, errno.ENOTDIR, errno.EISDIR) else 1
        sys.stderr.write(f"[VERISUBNET_V26_SARIF_OS_ERROR] {exc}\n")
        return code


if __name__ == "__main__":
    raise SystemExit(main())
