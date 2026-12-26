#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.8 -- Strict 14-Rule GitHub Code Scanning OASIS SARIF v2.1.0 Exporter & Validator.

Preserves all 12/12 VeriSubnet V2.6 + V2.7 rules (indices 0..11) and adds 2 V2.8 multi-block
Finney delta & MEV-replay rules (indices 12..13):
  - VS-DTAO-003: Dynamic-TAO Reserve-Velocity Drain, Overhang Surge or MEV Replay Breach (HIGH, CWE-682)
  - VS-YUMA-009: Multi-Block Epoch Stake-Concentration Surge or Nakamoto-50 Regression (HIGH, CWE-284)

Converts real Opentensor Finney snapshots (Block #9,800,186 or Block #9,803,883), V2.8
multi-block Finney delta & MEV-replay reports, V2.7 dTAO AMM & CRv3 collusion reports, V2.6
stress reports, verisubnet-audit JSON, legacy V2.3/V2.6/V2.7 SARIF, or generic findings JSON
into strict GitHub Code Scanning OASIS SARIF v2.1.0 with built-in fail-closed validation.

100% Pure Python 3.10+ stdlib (zero third-party packages, zero ast.Assert, zero bare except).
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
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
STAGE_ROOT = TOOLS_DIR.parent

TOOL_NAME = "verisubnet-v28-sarif-exporter"
TOOL_VERSION = "2.8.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPO_INFO_URI = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
DOCS_BASE_URI = f"{REPO_INFO_URI}/blob/main/README_V28_FINNEY_DELTA_MEV_AND_CI.md"

RAO_PER_TAO = 1_000_000_000
U16_MAX = 65_535
BPS_DENOMINATOR = 10_000
KAPPA_STRICT_U16 = 32_768

THIN_POOL_TAO_THRESHOLD_RAO = 10_000 * RAO_PER_TAO
WHALE_TRADE_TAO_RAO = 1_000 * RAO_PER_TAO
SANDWICH_FRONTRUN_TAO_RAO = 500 * RAO_PER_TAO
WHALE_IMPACT_THRESHOLD_BPS = 1_000
SINGLE_VAL_DRAIN_THRESHOLD_BPS = 2_500
ALPHA_OVERHANG_THRESHOLD_BPS = 20_000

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


class VeriSubnetV28SarifError(ValueError):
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
            raise VeriSubnetV28SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV28SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgParser(argparse.ArgumentParser):
    """ArgParser raising VeriSubnetV28SarifError instead of direct sys.exit."""

    def error(self, message: str) -> None:
        raise VeriSubnetV28SarifError(f"CLI argument error: {message}")


# ---------------------------------------------------------------------------
# 1. Strict 14-Rule GitHub Code Scanning OASIS SARIF v2.1.0 Catalog
# ---------------------------------------------------------------------------

SARIF_RULES_V28: List[Dict[str, Any]] = [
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
    {
        "id": "VS-DTAO-001",
        "name": "DynamicTaoAmmSlippageAndSandwichExposure",
        "shortDescription": {
            "text": "dTAO alpha-pool has thin TAO reserves (< 10,000 TAO), >= 10% whale stake price impact, or unprotected sandwich MEV extraction."
        },
        "fullDescription": {
            "text": "The subnet's Dynamic-TAO constant-product pool (k = tau_in * alpha_in) exposes stakers to severe price impact (>= 10% on 1,000 TAO) or profitable front-run/back-run sandwich extraction."
        },
        "help": {
            "text": "Enforce caller-supplied min-alpha-out slippage floors (<= 150 bps) and per-block price-impact circuit breakers (<= 200 bps) on all dTAO stake/unstake transactions."
        },
        "helpUri": f"{DOCS_BASE_URI}#vs-dtao-001",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "category": "DTAO_AMM_SLIPPAGE_MEV",
            "cwe": "CWE-682",
            "severity": "HIGH",
            "security-severity": "8.4",
            "precision": "very-high",
            "tags": ["security", "bittensor", "dtao", "amm-slippage", "mev", "external/cwe/cwe-682"],
        },
    },
    {
        "id": "VS-DTAO-002",
        "name": "DynamicTaoReserveDrainOrRoundingLeak",
        "shortDescription": {
            "text": "dTAO pool exhibits >= 25% single-validator unstake drain shock, >= 2.0x Alpha_out/Alpha_in overhang, or AMM k-invariant rounding/emission drain."
        },
        "fullDescription": {
            "text": "A single validator's direct Alpha stake can drain >= 25% of the subnet TAO pool in one unstake, circulating Alpha overhang exceeds 2.0x pool reserves, or constant-product k monotonicity / emission conservation was breached."
        },
        "help": {
            "text": "Enforce exact floor-output constant-product swaps (k_after >= k_before), per-block reserve-drain circuit breakers (<= 500 bps), and PoI-gated emission minting."
        },
        "helpUri": f"{DOCS_BASE_URI}#vs-dtao-002",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "category": "DTAO_AMM_RESERVE_DRAIN",
            "cwe": "CWE-682",
            "severity": "CRITICAL",
            "security-severity": "9.2",
            "precision": "very-high",
            "tags": ["security", "bittensor", "dtao", "reserve-drain", "amm-invariant", "external/cwe/cwe-682"],
        },
    },
    {
        "id": "VS-CRV3-002",
        "name": "CommitRevealCrossTempoDelayedWeightCopying",
        "shortDescription": {
            "text": "Validator mirrors another validator's revealed CRv3 weights across tempos (lag = 1..3) with significant asymmetric lead-lag copy margin."
        },
        "fullDescription": {
            "text": "Cross-tempo cosine and exact tie-aware Spearman rank correlation analysis detected a validator copying a peer's post-reveal weights at lag 1..3 tempos without executing independent Proof-of-Inference."
        },
        "help": {
            "text": "Slash validator bond/dividend weights when lag-1..3 cosine or Spearman correlation >= 9200 bps with >= 1000 bps asymmetric lead-lag margin, and rotate PoI challenges every tempo."
        },
        "helpUri": f"{DOCS_BASE_URI}#vs-crv3-002",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "category": "CRV3_DELAYED_WEIGHT_COPYING",
            "cwe": "CWE-345",
            "severity": "HIGH",
            "security-severity": "8.1",
            "precision": "very-high",
            "tags": ["security", "bittensor", "crv3", "weight-copying", "external/cwe/cwe-345"],
        },
    },
    {
        "id": "VS-CRV3-003",
        "name": "SybilCartelWeightCliqueCollusion",
        "shortDescription": {
            "text": "Synchronized validator clique exhibits lockstep weight cloning (>= 9850 bps cosine) with concentrated beneficiary self-voting."
        },
        "fullDescription": {
            "text": "Two or more validators submit lockstep weight vectors (pairwise cosine >= 9850 bps, Spearman >= 9750 bps) concentrated >= 80% onto a narrow miner cohort while diverging sharply from honest PoI consensus."
        },
        "help": {
            "text": "Apply VeriSubnet O(1) PoI miner gating, strict KAPPA_U16=32768 clipping, and multi-tempo Sybil clique bond slashing to reduce cartel capture to 0 rao."
        },
        "helpUri": f"{DOCS_BASE_URI}#vs-crv3-003",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "category": "CRV3_SYBIL_CARTEL_COLLUSION",
            "cwe": "CWE-284",
            "severity": "CRITICAL",
            "security-severity": "9.3",
            "precision": "very-high",
            "tags": ["security", "bittensor", "crv3", "sybil-cartel", "external/cwe/cwe-284"],
        },
    },
    {
        "id": "VS-DTAO-003",
        "name": "DynamicTaoReserveVelocityDrainOrOverhangSurge",
        "shortDescription": {
            "text": "Multi-block Finney audit detected rapid dTAO reserve drain (<= -100 bps, or <= -50 bps on a thin pool), severe Alpha_out/Alpha_in overhang expansion (>= +1000 bps on >= 2.00x), or MEV defense breach."
        },
        "fullDescription": {
            "text": "Cross-block comparison of real Finney dTAO reserves surfaced acute TAO liquidity drain velocity, rapid overhang expansion compounding reserve-drain fragility, or a failure in adaptive slippage / dynamic fee / TWAP circuit-breaker MEV defenses."
        },
        "help": {
            "text": "Enable VeriSubnet V2.8 combined dTAO defense (depth-adaptive 25..150 bps slippage cap, LP-retained dynamic volatility fee, and 200-bps rolling 8-block TWAP circuit breaker) and monitor multi-block reserve velocity."
        },
        "helpUri": f"{DOCS_BASE_URI}#vs-dtao-003",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "category": "DTAO_RESERVE_VELOCITY_AND_MEV",
            "cwe": "CWE-682",
            "severity": "HIGH",
            "security-severity": "8.3",
            "precision": "very-high",
            "tags": ["security", "bittensor", "dtao", "reserve-velocity", "mev", "external/cwe/cwe-682"],
        },
    },
    {
        "id": "VS-YUMA-009",
        "name": "EpochStakeConcentrationSurge",
        "shortDescription": {
            "text": "Multi-block Finney audit detected a Nakamoto-50 regression, >= +250 bps single-validator Top-1 StakeWeight surge, or >= +200 bps HHI concentration jump across epochs."
        },
        "fullDescription": {
            "text": "Validator StakeWeight concentration accelerated sharply across blocks, pushing the subnet toward or past the 50% unilateral Yuma consensus capture threshold (Nakamoto-50 == 1)."
        },
        "help": {
            "text": "Trigger early decentralization alerts before Top-1 StakeWeight crosses 50.00%, rebalance validator delegation, and enforce strict KAPPA_U16=32768 + O(1) PoI verification."
        },
        "helpUri": f"{DOCS_BASE_URI}#vs-yuma-009",
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "category": "YUMA_CONCENTRATION_VELOCITY",
            "cwe": "CWE-284",
            "severity": "HIGH",
            "security-severity": "8.5",
            "precision": "very-high",
            "tags": ["security", "bittensor", "yuma-consensus", "stake-concentration-delta", "decentralization", "external/cwe/cwe-284"],
        },
    },
]

RULE_INDEX_BY_ID: Dict[str, int] = {r["id"]: idx for idx, r in enumerate(SARIF_RULES_V28)}
RULE_BY_ID: Dict[str, Dict[str, Any]] = {r["id"]: r for r in SARIF_RULES_V28}


# ---------------------------------------------------------------------------
# 2. Fail-Closed Path, JSON & OPSEC Security Guards
# ---------------------------------------------------------------------------

def _check_raw_path(raw: str, label: str) -> pathlib.Path:
    if not isinstance(raw, str) or not raw:
        raise VeriSubnetV28SarifError(f"{label}: empty path rejected")
    if raw != raw.strip():
        raise VeriSubnetV28SarifError(f"{label}: leading or trailing whitespace rejected")
    if raw.startswith(("//", "\\\\", "/\\", "\\/")) or raw.replace("\\", "/").startswith("//"):
        raise VeriSubnetV28SarifError(f"{label}: UNC or double-slash path rejected")
    if raw.startswith(("\\\\?\\", "//?/", "\\\\.\\", "//./")):
        raise VeriSubnetV28SarifError(f"{label}: device prefix rejected")
    for ch in raw:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise VeriSubnetV28SarifError(f"{label}: control character 0x{code:02X} rejected")
    try:
        raw.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VeriSubnetV28SarifError(f"{label}: non-ASCII path rejected") from exc
    if ".." in raw.replace("\\", "/").split("/"):
        raise VeriSubnetV28SarifError(f"{label}: parent traversal '..' rejected")
    p = pathlib.Path(raw)
    if ".." in p.parts:
        raise VeriSubnetV28SarifError(f"{label}: parent traversal '..' rejected")
    for part in p.parts:
        if part and part != part.strip():
            raise VeriSubnetV28SarifError(f"{label}: whitespace-padded component rejected")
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
                raise VeriSubnetV28SarifError(f"{label}: cannot stat path ({exc})") from exc
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                raise VeriSubnetV28SarifError(f"{label}: symlink rejected along path")
            if (
                stat.S_ISFIFO(mode)
                or stat.S_ISCHR(mode)
                or stat.S_ISBLK(mode)
                or stat.S_ISSOCK(mode)
            ):
                raise VeriSubnetV28SarifError(f"{label}: special device or FIFO rejected")
            if is_leaf and expect_file and not stat.S_ISREG(mode):
                raise VeriSubnetV28SarifError(f"{label}: target must be a regular file")
            if not is_leaf and not stat.S_ISDIR(mode):
                raise VeriSubnetV28SarifError(f"{label}: non-directory ancestor rejected")
        elif is_leaf and must_exist:
            raise VeriSubnetV28SarifError(f"{label}: file not found ({p_abs.name})")


def check_restricted_output_segments(path: pathlib.Path, label: str) -> None:
    for seg in path.parts:
        if seg in ("", "/", "\\"):
            continue
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetV28SarifError(
                    f"{label}: restricted sensitive path token '{tok}' blocked ({seg!r})"
                )
        for pfx in SECRET_DOT_PREFIXES:
            if low == pfx or low.startswith(pfx + ".") or low.startswith(pfx + "_"):
                raise VeriSubnetV28SarifError(f"{label}: secret dotfile path segment blocked ({seg!r})")
        for ext in SECRET_EXTS:
            if low.endswith(ext):
                raise VeriSubnetV28SarifError(f"{label}: secret file extension blocked ({seg!r})")


def validate_safe_output_sarif_path(raw: str, label: str = "--out-sarif") -> pathlib.Path:
    p = _check_raw_path(raw, label)
    low_name = p.name.lower()
    if not (low_name.endswith(".sarif") or low_name.endswith(".sarif.json") or low_name.endswith(".json")):
        raise VeriSubnetV28SarifError(f"{label}: output path must end with .sarif, .sarif.json, or .json")
    check_restricted_output_segments(p, label)
    p_abs = pathlib.Path(os.path.abspath(str(p)))
    check_restricted_output_segments(p_abs, label)
    _assert_no_symlinks_or_specials(p_abs, label, expect_file=True, must_exist=False)

    norm = p_abs.as_posix().rstrip("/")
    for pref in PROTECTED_SYSTEM_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            raise VeriSubnetV28SarifError(f"{label}: protected system directory rejected ({pref})")
    resolved = p_abs.resolve()
    sr = STAGE_ROOT.resolve()
    if resolved == sr or sr in resolved.parents:
        raise VeriSubnetV28SarifError(f"{label}: writes inside immutable stage root forbidden")
    for anc in (resolved, *resolved.parents):
        low = anc.name.lower()
        if low in PROTECTED_DIR_EXACT or any(low.endswith(s) for s in PROTECTED_DIR_SUFFIXES):
            raise VeriSubnetV28SarifError(f"{label}: writes inside protected directory '{low}' forbidden")
    return p_abs


def validate_safe_input_json_path(raw: str, label: str) -> pathlib.Path:
    p = _check_raw_path(raw, label)
    low_name = p.name.lower()
    if not (low_name.endswith(".json") or low_name.endswith(".sarif")):
        raise VeriSubnetV28SarifError(f"{label}: input must end with .json or .sarif")
    p_abs = pathlib.Path(os.path.abspath(str(p)))
    _assert_no_symlinks_or_specials(p_abs, label, expect_file=True, must_exist=True)
    return p_abs


def validate_safe_artifact_uri(uri: str, label: str = "artifactLocation.uri") -> str:
    if not isinstance(uri, str) or not uri or uri != uri.strip():
        raise VeriSubnetV28SarifError(f"{label}: empty or whitespace-padded URI rejected")
    if uri.startswith("/") or uri.startswith("\\") or ".." in uri.replace("\\", "/").split("/"):
        raise VeriSubnetV28SarifError(f"{label}: absolute or traversal URI rejected ({uri!r})")
    if "\\" in uri or ":" in uri.split("/")[0]:
        raise VeriSubnetV28SarifError(f"{label}: drive prefix or backslash URI rejected ({uri!r})")
    if not SAFE_REL_URI_RE.match(uri):
        raise VeriSubnetV28SarifError(f"{label}: unsafe characters in relative URI ({uri!r})")
    return uri


def read_regular_file_text(path: pathlib.Path, *, max_bytes: int = 16 * 1024 * 1024, label: str) -> str:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise VeriSubnetV28SarifError(f"{label}: cannot open regular file ({exc.strerror or exc})") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise VeriSubnetV28SarifError(f"{label}: not a regular file")
        if st.st_size > max_bytes:
            raise VeriSubnetV28SarifError(f"{label}: exceeds max_bytes={max_bytes}")
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise VeriSubnetV28SarifError(f"{label}: stream exceeded max_bytes={max_bytes}")
            chunks.append(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    if b"\x00" in raw or b"\r" in raw:
        raise VeriSubnetV28SarifError(f"{label}: NUL or CR bytes rejected")
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise VeriSubnetV28SarifError(f"{label}: non-ASCII bytes rejected") from exc


def strict_json_loads(text: str, *, label: str) -> Any:
    def _reject_dup_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise VeriSubnetV28SarifError(f"{label}: duplicate JSON key rejected ({k!r})")
            out[k] = v
        return out

    def _reject_nonfinite(tok: str) -> Any:
        raise VeriSubnetV28SarifError(f"{label}: non-finite JSON token rejected ({tok!r})")

    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_dup_keys,
            parse_constant=_reject_nonfinite,
        )
    except VeriSubnetV28SarifError:
        raise
    except (ValueError, RecursionError, OverflowError) as exc:
        raise VeriSubnetV28SarifError(f"{label}: strict JSON parse failed ({exc})") from exc


def assert_output_hygiene(text: str, *, label: str) -> None:
    if "\x00" in text or "\r" in text:
        raise VeriSubnetV28SarifError(f"{label}: output contains NUL or CR")
    try:
        text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VeriSubnetV28SarifError(f"{label}: output contains non-ASCII character") from exc
    for pname, rx in OPSEC_OUTPUT_PATTERNS:
        if rx.search(text):
            raise VeriSubnetV28SarifError(f"{label}: output failed OPSEC hygiene ({pname})")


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
# 3. Exact Integer Yuma + dTAO AMM + Multi-Block Delta Finding Builders
# ---------------------------------------------------------------------------

def _format_tao(rao: int) -> str:
    sign = "-" if rao < 0 else ""
    mag = abs(int(rao))
    whole = mag // RAO_PER_TAO
    frac = (mag % RAO_PER_TAO) // 1_000
    return f"{sign}{whole}.{frac:06d}"


def _compute_concentration_from_weights(stake_weights_u16: Sequence[int], kappa_u16: int) -> Dict[str, Any]:
    pos_desc = sorted([int(w) for w in stake_weights_u16 if int(w) > 0], reverse=True)
    if not pos_desc:
        raise VeriSubnetV28SarifError("empty StakeWeight vector in snapshot")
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
        raise VeriSubnetV28SarifError(f"unknown SARIF rule_id: {rule_id!r}")
    rule_idx = RULE_INDEX_BY_ID[rule_id]
    rule = SARIF_RULES_V28[rule_idx]
    rule_props = rule["properties"]
    level = rule["defaultConfiguration"]["level"]

    safe_uri = validate_safe_artifact_uri(artifact_uri)
    if not HEX64_RE.match(fingerprint_hex):
        raise VeriSubnetV28SarifError(f"invalid 64-hex fingerprint: {fingerprint_hex!r}")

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
            raise VeriSubnetV28SarifError(f"subnet SN{nid} missing concentration or stake_weight_nonzero_u16")

        sl, ec, snip = line_map.get(nid, (1, 2, f'"netuid": {nid}'))

        def _push(rule_id: str, msg: str, fp_extra: str = "", extra_p: Optional[Mapping[str, Any]] = None) -> None:
            fp_seed = f"{rule_id}|SN{nid}|{block_number}|{conc['stake_weight_sum_u16']}|{conc['hhi_bps']}{fp_extra}"
            base_props: Dict[str, Any] = {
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
            }
            if extra_p:
                base_props.update(extra_p)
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
                    extra_properties=base_props,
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

        if "subnet_tao_pool_rao" in sn and "subnet_alpha_in_rao" in sn and "subnet_alpha_out_rao" in sn:
            tau_in = int(sn["subnet_tao_pool_rao"])
            alpha_in = int(sn["subnet_alpha_in_rao"])
            alpha_out = int(sn["subnet_alpha_out_rao"])
            if tau_in > 0 and alpha_in > 0:
                price_before = (tau_in * RAO_PER_TAO) // alpha_in
                new_tau = tau_in + WHALE_TRADE_TAO_RAO
                a_out = (WHALE_TRADE_TAO_RAO * alpha_in) // new_tau
                price_after = (new_tau * RAO_PER_TAO) // max(1, alpha_in - a_out)
                whale_impact_bps = ((price_after - price_before) * BPS_DENOMINATOR) // max(1, price_before)

                t1 = tau_in + SANDWICH_FRONTRUN_TAO_RAO
                atk_a = (SANDWICH_FRONTRUN_TAO_RAO * alpha_in) // t1
                a1 = alpha_in - atk_a
                t2 = t1 + WHALE_TRADE_TAO_RAO
                v_a = (WHALE_TRADE_TAO_RAO * a1) // t2
                a2 = a1 - v_a
                tao_back = (atk_a * t2) // (a2 + atk_a)
                sand_profit_rao = max(0, tao_back - SANDWICH_FRONTRUN_TAO_RAO)

                if tau_in < THIN_POOL_TAO_THRESHOLD_RAO or whale_impact_bps >= WHALE_IMPACT_THRESHOLD_BPS:
                    _push(
                        "VS-DTAO-001",
                        (
                            f"SN{nid} ({nm}) dTAO pool holds {_format_tao(tau_in)} TAO: a 1,000-TAO stake "
                            f"induces {whale_impact_bps / 100.0:.2f}% price impact and exposes "
                            f"{_format_tao(sand_profit_rao)} TAO to unprotected 500-TAO sandwich MEV."
                        ),
                        fp_extra=f"|{tau_in}|{whale_impact_bps}",
                        extra_p={
                            "subnet_tao_pool_rao": tau_in,
                            "whale_1000tao_price_impact_bps": whale_impact_bps,
                            "unprotected_sandwich_profit_rao": sand_profit_rao,
                        },
                    )

                overhang_bps = (alpha_out * BPS_DENOMINATOR) // alpha_in
                top_vals = sn.get("top_validators", [])
                top1_alpha = 0
                if isinstance(top_vals, list) and top_vals and isinstance(top_vals[0], Mapping):
                    top1_alpha = int(top_vals[0].get("direct_alpha_stake_rao", 0))
                top1_drain_rao = (top1_alpha * tau_in) // (alpha_in + top1_alpha) if top1_alpha > 0 else 0
                top1_drain_bps = (top1_drain_rao * BPS_DENOMINATOR) // tau_in
                p_after_drain = ((tau_in - top1_drain_rao) * RAO_PER_TAO) // (alpha_in + top1_alpha) if top1_alpha > 0 else price_before
                top1_crash_bps = ((price_before - p_after_drain) * BPS_DENOMINATOR) // max(1, price_before) if top1_alpha > 0 else 0

                if top1_drain_bps >= SINGLE_VAL_DRAIN_THRESHOLD_BPS or overhang_bps >= ALPHA_OVERHANG_THRESHOLD_BPS:
                    reasons: List[str] = []
                    if top1_drain_bps >= SINGLE_VAL_DRAIN_THRESHOLD_BPS:
                        reasons.append(
                            f"top-1 validator unstake drains {top1_drain_bps / 100.0:.2f}% of TAO pool "
                            f"({_format_tao(top1_drain_rao)} TAO, -{top1_crash_bps / 100.0:.2f}% spot price)"
                        )
                    if overhang_bps >= ALPHA_OVERHANG_THRESHOLD_BPS:
                        reasons.append(
                            f"circulating Alpha_out/Alpha_in overhang reaches {overhang_bps / 10_000.0:.2f}x (>= 2.00x)"
                        )
                    _push(
                        "VS-DTAO-002",
                        f"SN{nid} ({nm}) dTAO reserve-drain exposure: {'; '.join(reasons)}.",
                        fp_extra=f"|{top1_drain_bps}|{overhang_bps}",
                        extra_p={
                            "top1_pool_drain_bps": top1_drain_bps,
                            "top1_price_crash_bps": top1_crash_bps,
                            "alpha_overhang_bps": overhang_bps,
                        },
                    )
    return results


def _emit_v28_delta_mev_results(doc: Mapping[str, Any], artifact_uri: str, line_map: Mapping[int, Tuple[int, int, str]]) -> List[Dict[str, Any]]:
    core = doc.get("deterministic_core")
    if not isinstance(core, Mapping):
        raise VeriSubnetV28SarifError("v2.8 delta/MEV report missing deterministic_core object")
    md = core.get("multiblock_finney_delta")
    mev = core.get("mev_sandwich_defense_replay")
    if not isinstance(md, Mapping) or not isinstance(mev, Mapping):
        raise VeriSubnetV28SarifError("v2.8 report missing multiblock_finney_delta or mev_sandwich_defense_replay")

    results: List[Dict[str, Any]] = []
    for f in md.get("findings", []):
        rid = str(f.get("rule_id", ""))
        msg = str(f.get("message", ""))
        nid = int(f.get("netuid", 0))
        b0 = int(f.get("block_t0", md.get("block_t0", 0)))
        b1 = int(f.get("block_t1", md.get("block_t1", 0)))
        sl, ec, snip = line_map.get(nid, (1, 2, f'"netuid": {nid}'))
        extra = {k: v for k, v in f.items() if k not in ("rule_id", "message", "severity")}
        results.append(
            _make_sarif_result(
                rule_id=rid,
                message_text=msg,
                artifact_uri=artifact_uri,
                fingerprint_hex=_sha256_ascii(f"{rid}|SN{nid}|{b0}->{b1}|{msg}"),
                start_line=sl,
                start_column=1,
                end_line=sl,
                end_column=ec,
                snippet_text=snip,
                extra_properties=extra,
            )
        )

    pt = mev.get("policy_comparison_totals", {})
    if not pt.get("defended_zero_mev_and_full_liveness", False) or int(pt.get("p3_combined_mev_extracted_rao", 1)) != 0:
        results.append(
            _make_sarif_result(
                rule_id="VS-DTAO-003",
                message_text=(
                    f"V2.8 combined MEV defense invariant breached: "
                    f"p3_mev_extracted_rao={pt.get('p3_combined_mev_extracted_rao')}, "
                    f"liveness_bps={pt.get('p3_honest_liveness_bps')}, "
                    f"all_k_monotonic={pt.get('all_k_monotonic')}."
                ),
                artifact_uri=artifact_uri,
                fingerprint_hex=_sha256_ascii(
                    f"VS-DTAO-003|mev_breach|{pt.get('p3_combined_mev_extracted_rao')}|{pt.get('p3_honest_liveness_bps')}"
                ),
                extra_properties={
                    "p3_combined_mev_extracted_rao": int(pt.get("p3_combined_mev_extracted_rao", 0)),
                    "p3_honest_liveness_bps": int(pt.get("p3_honest_liveness_bps", 0)),
                },
            )
        )
    return results


def _emit_v26_stress_results(doc: Mapping[str, Any], artifact_uri: str) -> List[Dict[str, Any]]:
    core = doc.get("deterministic_core")
    if not isinstance(core, Mapping):
        raise VeriSubnetV28SarifError("v2.6 stress report missing deterministic_core object")
    attacks = core.get("attacks", {})
    cons = core.get("emission_conservation", {})
    results: List[Dict[str, Any]] = []

    cartel_drain = int(cons.get("cartel_miner_emissions_rao", 0))
    drift_rao = int(cons.get("total_conservation_drift_rao", 0))
    if cartel_drain != 0 or drift_rao != 0:
        results.append(
            _make_sarif_result(
                rule_id="VS-YUMA-006",
                message_text=f"Yuma emission invariant breached: cartel={cartel_drain}, drift={drift_rao}.",
                artifact_uri=artifact_uri,
                fingerprint_hex=_sha256_ascii(f"VS-YUMA-006|{cartel_drain}|{drift_rao}"),
            )
        )
    atk2 = attacks.get("attack_2_adaptive_sybil_relay_theft", {})
    if int(atk2.get("total_blocked", 0)) < int(atk2.get("total_attempts", 0)) or int(atk2.get("sybil_emissions_rao", 0)) != 0:
        results.append(
            _make_sarif_result(
                rule_id="VS-POI-001",
                message_text=f"Sybil relay leak: blocked={atk2.get('total_blocked')}/{atk2.get('total_attempts')}.",
                artifact_uri=artifact_uri,
                fingerprint_hex=_sha256_ascii(f"VS-POI-001|{atk2.get('total_blocked')}|{atk2.get('total_attempts')}"),
            )
        )
    atk3 = attacks.get("attack_3_crv3_delayed_or_mismatched_reveal", {})
    if int(atk3.get("total_rejected", 0)) < int(atk3.get("total_attempts", 0)):
        results.append(
            _make_sarif_result(
                rule_id="VS-CRV3-001",
                message_text=f"CRv3 reveal gate leak: rejected={atk3.get('total_rejected')}/{atk3.get('total_attempts')}.",
                artifact_uri=artifact_uri,
                fingerprint_hex=_sha256_ascii(f"VS-CRV3-001|{atk3.get('total_rejected')}|{atk3.get('total_attempts')}"),
            )
        )
    atk4 = attacks.get("attack_4_weight_copying_front_run", {})
    if int(atk4.get("total_blocked", 0)) < int(atk4.get("total_attempts", 0)):
        results.append(
            _make_sarif_result(
                rule_id="VS-YUMA-005",
                message_text=f"Weight-copying front-run leak: blocked={atk4.get('total_blocked')}/{atk4.get('total_attempts')}.",
                artifact_uri=artifact_uri,
                fingerprint_hex=_sha256_ascii(f"VS-YUMA-005|{atk4.get('total_blocked')}|{atk4.get('total_attempts')}"),
            )
        )
    return results


def _emit_v27_dtao_report_results(doc: Mapping[str, Any], artifact_uri: str) -> List[Dict[str, Any]]:
    core = doc.get("deterministic_core")
    if not isinstance(core, Mapping):
        raise VeriSubnetV28SarifError("v2.7 dTAO report missing deterministic_core object")
    attacks = core.get("attacks", {})
    results: List[Dict[str, Any]] = []

    a1 = attacks.get("attack_1_dust_swap_rounding_drain_1000_trades", {})
    if not a1.get("exact_floor_k_preserved", False) or int(a1.get("exact_floor_rounding_leak_rao", 1)) != 0:
        results.append(
            _make_sarif_result(
                rule_id="VS-DTAO-002",
                message_text="dTAO constant-product k monotonicity breached during dust-swap probe.",
                artifact_uri=artifact_uri,
                fingerprint_hex=_sha256_ascii(f"VS-DTAO-002|dust|{a1.get('exact_floor_rounding_leak_rao')}"),
            )
        )
    a2 = attacks.get("attack_2_sandwich_mev_frontrun_100_tempos", {})
    if not a2.get("defended_zero_mev_extraction", False):
        results.append(
            _make_sarif_result(
                rule_id="VS-DTAO-001",
                message_text=f"dTAO sandwich MEV protection breached: profit_rao={a2.get('protected_attacker_net_profit_rao')}.",
                artifact_uri=artifact_uri,
                fingerprint_hex=_sha256_ascii(f"VS-DTAO-001|sand|{a2.get('protected_attacker_net_profit_rao')}"),
            )
        )
    fa = core.get("finney_block_9800186_dtao_audit", {})
    for f in fa.get("findings", []):
        rid = str(f.get("rule_id", ""))
        msg = str(f.get("message", ""))
        nid = int(f.get("netuid", 0))
        blk = int(f.get("block_number", fa.get("block_number", 9800186)))
        results.append(
            _make_sarif_result(
                rule_id=rid,
                message_text=msg,
                artifact_uri=artifact_uri,
                fingerprint_hex=_sha256_ascii(f"{rid}|SN{nid}|{blk}|{msg}"),
                extra_properties={k: v for k, v in f.items() if k not in ("rule_id", "message", "severity")},
            )
        )
    return results


def _emit_v27_crv3_report_results(doc: Mapping[str, Any], artifact_uri: str) -> List[Dict[str, Any]]:
    if "deterministic_core" in doc and isinstance(doc["deterministic_core"], Mapping):
        analysis = doc["deterministic_core"].get("analysis", {})
    elif "analysis" in doc and isinstance(doc["analysis"], Mapping):
        analysis = doc["analysis"]
    else:
        raise VeriSubnetV28SarifError("v2.7 CRv3 report missing analysis object")
    results: List[Dict[str, Any]] = []
    for idx, f in enumerate(analysis.get("findings", [])):
        rid = str(f.get("rule_id", ""))
        msg = str(f.get("message", ""))
        extra = {k: v for k, v in f.items() if k not in ("rule_id", "message", "severity")}
        results.append(
            _make_sarif_result(
                rule_id=rid,
                message_text=msg,
                artifact_uri=artifact_uri,
                fingerprint_hex=_sha256_ascii(f"{rid}|{idx}|{msg}"),
                extra_properties=extra,
            )
        )
    return results


def _upgrade_legacy_sarif_results(doc: Mapping[str, Any], default_artifact_uri: str) -> List[Dict[str, Any]]:
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        raise VeriSubnetV28SarifError("legacy SARIF document missing non-empty runs[]")
    raw_results = runs[0].get("results")
    if not isinstance(raw_results, list):
        raise VeriSubnetV28SarifError("legacy SARIF document missing runs[0].results[]")

    upgraded: List[Dict[str, Any]] = []
    for idx, res in enumerate(raw_results):
        if not isinstance(res, Mapping):
            raise VeriSubnetV28SarifError(f"legacy SARIF result[{idx}] is not an object")
        rule_id = str(res.get("ruleId", ""))
        if rule_id not in RULE_INDEX_BY_ID:
            raise VeriSubnetV28SarifError(f"unsupported ruleId in legacy SARIF: {rule_id!r}")
        msg_obj = res.get("message")
        msg_text = str(msg_obj.get("text", "")) if isinstance(msg_obj, Mapping) else ""
        if not msg_text:
            raise VeriSubnetV28SarifError(f"legacy SARIF result[{idx}] missing message.text")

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
            raise VeriSubnetV28SarifError(f"findings[{idx}] must be a JSON object")
        rule_id = str(f.get("rule_id", f.get("ruleId", "")))
        msg = str(f.get("message", "")).strip()
        if not msg:
            raise VeriSubnetV28SarifError(f"findings[{idx}] missing non-empty message")
        uri = str(f.get("artifact_uri", default_artifact_uri))
        sl = max(1, int(f.get("start_line", 1)))
        sc = max(1, int(f.get("start_column", 1)))
        el = max(sl, int(f.get("end_line", sl)))
        ec = int(f.get("end_column", sc + 1))
        fp_hex = str(f.get("fingerprint", "")).lower()
        if not HEX64_RE.match(fp_hex):
            fp_hex = _sha256_ascii(f"{rule_id}|{uri}|{sl}|{msg}")
        extra = {
            k: v
            for k, v in f.items()
            if k not in ("rule_id", "ruleId", "message", "artifact_uri", "start_line", "start_column", "end_line", "end_column", "fingerprint")
        }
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


def _convert_single_doc(
    doc: Mapping[str, Any],
    *,
    artifact_uri: str,
    raw_source_text: Optional[str] = None,
) -> List[Dict[str, Any]]:
    if not isinstance(doc, Mapping):
        raise VeriSubnetV28SarifError("input JSON root must be an object")
    safe_uri = validate_safe_artifact_uri(artifact_uri)
    line_map = _find_netuid_line_map(raw_source_text)

    if doc.get("schema") == "verisubnet_v28_finney_delta_mev_report_v1":
        return _emit_v28_delta_mev_results(doc, safe_uri, line_map)
    if "snapshot_audit" in doc and isinstance(doc["snapshot_audit"], Mapping):
        inner = doc["snapshot_audit"]
        return _emit_subnet_results(
            subnets=inner["subnets"],
            block_number=int(inner["block_number"]),
            artifact_uri=safe_uri,
            line_map=line_map,
        )
    if "subnets" in doc and isinstance(doc["subnets"], list) and "block_number" in doc:
        return _emit_subnet_results(
            subnets=doc["subnets"],
            block_number=int(doc["block_number"]),
            artifact_uri=safe_uri,
            line_map=line_map,
        )
    if "scanned_subnets" in doc and isinstance(doc["scanned_subnets"], list) and "block_number" in doc:
        return _emit_subnet_results(
            subnets=doc["scanned_subnets"],
            block_number=int(doc["block_number"]),
            artifact_uri=safe_uri,
            line_map=line_map,
        )
    if doc.get("schema") == "verisubnet_v26_64miner_100tempo_stress_report_v1":
        return _emit_v26_stress_results(doc, safe_uri)
    if doc.get("schema") == "verisubnet_v27_dtao_amm_report_v1":
        return _emit_v27_dtao_report_results(doc, safe_uri)
    if doc.get("schema") in ("verisubnet_v27_crv3_collusion_report_v1", "verisubnet_v27_crv3_custom_audit_v1"):
        return _emit_v27_crv3_report_results(doc, safe_uri)
    if doc.get("version") == SARIF_VERSION and isinstance(doc.get("runs"), list):
        return _upgrade_legacy_sarif_results(doc, safe_uri)
    if isinstance(doc.get("findings"), list):
        return _emit_generic_findings_results(doc["findings"], safe_uri)
    raise VeriSubnetV28SarifError("unrecognized input JSON format for V2.8 SARIF 2.1.0 export")


def export_to_sarif_v2_1_0(
    doc: Mapping[str, Any],
    *,
    artifact_uri: str = "benchmarks/finney_block_9803883_live_snapshot.json",
    raw_source_text: Optional[str] = None,
    extra_docs: Sequence[Tuple[Mapping[str, Any], str, Optional[str]]] = (),
) -> Dict[str, Any]:
    """Convert one or more VeriSubnet V2.6/V2.7/V2.8/Finney docs into unified 14-rule SARIF 2.1.0."""
    results = _convert_single_doc(doc, artifact_uri=artifact_uri, raw_source_text=raw_source_text)
    seen_fps: Set[str] = {r["partialFingerprints"]["primaryLocationLineHash"] for r in results}

    for extra_doc, extra_uri, extra_raw in extra_docs:
        for res in _convert_single_doc(extra_doc, artifact_uri=extra_uri, raw_source_text=extra_raw):
            fp = res["partialFingerprints"]["primaryLocationLineHash"]
            if fp not in seen_fps:
                seen_fps.add(fp)
                results.append(res)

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
                        "rules": SARIF_RULES_V28,
                    }
                },
                "results": results,
            }
        ],
    }

    ok, errs = validate_sarif_v2_1_0(sarif_doc)
    if not ok:
        raise VeriSubnetV28SarifError(f"internal SARIF validation failed: {'; '.join(errs[:5])}")
    return sarif_doc


# ---------------------------------------------------------------------------
# 4. Strict OASIS SARIF v2.1.0 Structural Validator
# ---------------------------------------------------------------------------

def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def validate_sarif_v2_1_0(doc: Any) -> Tuple[bool, List[str]]:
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
                errors.append(f"rules[{idx}]({rid}).properties.security-severity invalid ({sec_sev!r})")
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
                except VeriSubnetV28SarifError as exc:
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
                        errors.append(f"results[{res_i}].region invalid 1-based span ({sl}:{sc}-{el}:{ec})")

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
# 5. Fail-Closed CLI Entrypoint
# ---------------------------------------------------------------------------

def build_parser() -> FailClosedArgParser:
    p = FailClosedArgParser(
        prog=TOOL_NAME,
        description="VeriSubnet V2.8 Strict 14-Rule GitHub Code Scanning OASIS SARIF v2.1.0 Exporter & Validator.",
    )
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version and exit.")
    p.add_argument("--input", action=OnceStoreAction, type=str, default=None, help="Primary input JSON or legacy SARIF.")
    p.add_argument("--delta-report", action=OnceStoreAction, type=str, default=None, help="Optional V2.8 Finney delta & MEV-replay report JSON to merge.")
    p.add_argument("--dtao-report", action=OnceStoreAction, type=str, default=None, help="Optional V2.7 dTAO AMM report JSON to merge.")
    p.add_argument("--crv3-report", action=OnceStoreAction, type=str, default=None, help="Optional V2.7 CRv3 collusion report JSON to merge.")
    p.add_argument("--artifact-uri", action=OnceStoreAction, type=str, default=None, help="Safe relative artifactLocation.uri override.")
    p.add_argument("--delta-artifact-uri", action=OnceStoreAction, type=str, default=None, help="Optional safe relative URI for --delta-report locations.")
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
        sys.stderr.write("[VERISUBNET_V28_SARIF_FAIL_CLOSED] Empty arguments forbidden. Pass --input or --validate-sarif.\n")
        return 2

    parser = build_parser()
    try:
        args = parser.parse_args(raw_argv)
        if args.version:
            print(f"{TOOL_NAME} {TOOL_VERSION}")
            return 0

        modes = sum(1 for m in (args.input is not None, args.validate_sarif is not None) if m)
        if modes != 1:
            raise VeriSubnetV28SarifError("Specify exactly one mode: --input <json> or --validate-sarif <sarif>")

        if args.validate_sarif is not None:
            if (
                args.out_sarif is not None
                or args.artifact_uri is not None
                or args.delta_artifact_uri is not None
                or args.delta_report is not None
                or args.dtao_report is not None
                or args.crv3_report is not None
            ):
                raise VeriSubnetV28SarifError(
                    "--validate-sarif cannot be combined with export or merge flags"
                )
            in_p = validate_safe_input_json_path(args.validate_sarif, "--validate-sarif")
            raw_text = read_regular_file_text(in_p, label="--validate-sarif")
            doc = strict_json_loads(raw_text, label="--validate-sarif")
            ok, errs = validate_sarif_v2_1_0(doc)
            if not ok:
                raise VeriSubnetV28SarifError(f"SARIF 2.1.0 validation failed ({len(errs)} errors): {'; '.join(errs[:5])}")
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

        extras: List[Tuple[Mapping[str, Any], str, Optional[str]]] = []
        if args.delta_report is not None:
            delp = validate_safe_input_json_path(args.delta_report, "--delta-report")
            del_raw = read_regular_file_text(delp, label="--delta-report")
            del_doc = strict_json_loads(del_raw, label="--delta-report")
            del_uri = args.delta_artifact_uri if args.delta_artifact_uri is not None else delp.name
            extras.append((del_doc, del_uri, del_raw))
        if args.dtao_report is not None:
            dp = validate_safe_input_json_path(args.dtao_report, "--dtao-report")
            d_raw = read_regular_file_text(dp, label="--dtao-report")
            d_doc = strict_json_loads(d_raw, label="--dtao-report")
            extras.append((d_doc, dp.name, d_raw))
        if args.crv3_report is not None:
            cp = validate_safe_input_json_path(args.crv3_report, "--crv3-report")
            c_raw = read_regular_file_text(cp, label="--crv3-report")
            c_doc = strict_json_loads(c_raw, label="--crv3-report")
            extras.append((c_doc, cp.name, c_raw))

        eff_uri = args.artifact_uri if args.artifact_uri is not None else in_p.name
        sarif_doc = export_to_sarif_v2_1_0(
            doc,
            artifact_uri=eff_uri,
            raw_source_text=raw_text,
            extra_docs=extras,
        )

        if out_p is not None:
            atomic_write_json(out_p, sarif_doc, label="--out-sarif")

        gate_rank = SEVERITY_RANK[args.fail_on.upper()]
        rc = 1 if (gate_rank > 0 and max_sarif_severity_rank(sarif_doc) >= gate_rank) else 0
        stdout_obj: Any = summarize_sarif(sarif_doc) if args.quiet else sarif_doc
        out_txt = json.dumps(stdout_obj, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
        assert_output_hygiene(out_txt, label="stdout")
        sys.stdout.write(out_txt)
        return rc
    except VeriSubnetV28SarifError as exc:
        sys.stderr.write(f"[VERISUBNET_V28_SARIF_FAIL_CLOSED] {exc}\n")
        return 2
    except OSError as exc:
        code = 2 if exc.errno in (errno.EACCES, errno.EPERM, errno.EROFS, errno.ENOENT, errno.ENOTDIR, errno.EISDIR) else 1
        sys.stderr.write(f"[VERISUBNET_V28_SARIF_OS_ERROR] {exc}\n")
        return code


if __name__ == "__main__":
    raise SystemExit(main())
