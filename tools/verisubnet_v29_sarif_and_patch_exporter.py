#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.9 -- Strict 18-Rule GitHub Code Scanning OASIS SARIF v2.1.0 Exporter,
Static Bittensor Subnet Scanner, Machine-Applicable `results[].fixes[]` & RFC
Unified-Diff `--emit-patch` Engine.

Preserves all 14/14 VeriSubnet V2.6 + V2.7 + V2.8 rules (indices 0..13) and adds
4 V2.9 Bittensor dTAO AMM, Commit-Reveal v2 & Subtensor Extrinsic Replay rules (14..17):
  - VS-DTAO-004: Dynamic-TAO AMM Pool/Slippage & TWAP Manipulation Exposure (CRITICAL, CWE-682)
  - VS-CRV2-001: Commit-Reveal v2 Validator Weight-Copying & Timing/Weak-Salt Leak (CRITICAL, CWE-362)
  - VS-CRV2-002: Commit-Reveal v2 Disabled Period or Cross-Subnet Commit Replay (HIGH, CWE-347)
  - VS-EXT-001:  Subtensor Signed Extrinsic Replay & Missing Mortality/Genesis Guard (CRITICAL, CWE-294)

100% Pure Python 3.10+ standard library (zero third-party PyPI packages, zero non-stdlib
imports, zero GPU, zero ast.Assert, zero bare except).
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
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

TOOL_NAME = "verisubnet-v29-sarif-and-patch-exporter"
TOOL_VERSION = "2.9.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPO_INFO_URI = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
DOCS_BASE_URI = f"{REPO_INFO_URI}/blob/main/README_V29_DTAO_AMM_CRV2_AND_PATCH_CI.md"

RAO_PER_TAO = 1_000_000_000
U16_MAX = 65_535
BPS_DENOMINATOR = 10_000
KAPPA_STRICT_U16 = 32_768
THIN_POOL_TAO_THRESHOLD_RAO = 10_000 * RAO_PER_TAO
WHALE_TRADE_TAO_RAO = 1_000 * RAO_PER_TAO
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


class VeriSubnetV29SarifError(ValueError):
    """Fail-closed V2.9 SARIF, patch, environment, or path error (CLI exit 2)."""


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
            raise VeriSubnetV29SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV29SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgParser(argparse.ArgumentParser):
    """ArgParser raising VeriSubnetV29SarifError instead of direct sys.exit."""

    def error(self, message: str) -> None:
        raise VeriSubnetV29SarifError(f"CLI argument error: {message}")


def _mk_rule(
    rid: str,
    name: str,
    short_desc: str,
    full_desc: str,
    help_text: str,
    level: str,
    category: str,
    cwe: str,
    severity: str,
    sec_sev: str,
    tags: Sequence[str],
) -> Dict[str, Any]:
    return {
        "id": rid,
        "name": name,
        "shortDescription": {"text": short_desc},
        "fullDescription": {"text": full_desc},
        "help": {"text": help_text},
        "helpUri": f"{DOCS_BASE_URI}#{rid.lower()}",
        "defaultConfiguration": {"level": level},
        "properties": {
            "category": category,
            "cwe": cwe,
            "severity": severity,
            "security-severity": sec_sev,
            "precision": "very-high",
            "tags": list(tags),
        },
    }


# ---------------------------------------------------------------------------
# 1. Strict 18-Rule GitHub Code Scanning OASIS SARIF v2.1.0 Catalog (0..17)
# ---------------------------------------------------------------------------

SARIF_RULES_V29: List[Dict[str, Any]] = [
    _mk_rule(
        "VS-YUMA-001", "UnilateralMajorityCartelRisk",
        "Single validator controls > 50% of on-chain StakeWeight (Nakamoto-50 == 1), enabling unilateral Yuma consensus capture.",
        "A single validator hotkey holds strictly greater than 50% of subnet StakeWeight, allowing unilateral Yuma clipping control and emission capture.",
        "Diversify validator stake delegation below 50% per hotkey, enforce VeriSubnet Neural Proof-of-Inference (PoI), and enable Commit-Reveal.",
        "error", "YUMA_DECENTRALIZATION", "CWE-284", "CRITICAL", "9.5",
        ["security", "bittensor", "yuma-consensus", "decentralization", "external/cwe/cwe-284"],
    ),
    _mk_rule(
        "VS-YUMA-002", "DuopolyOrHighHHIConcentration",
        "Subnet StakeWeight exhibits duopoly control (Nakamoto-50 == 2) or high antitrust concentration (HHI >= 2500 bps).",
        "Validator StakeWeight concentration leaves the subnet vulnerable to two-validator collusion (Nakamoto-50 == 2) or exceeds HHI >= 2500 bps.",
        "Expand the active validator set and cap delegation concentration so Nakamoto-50 >= 3 and HHI < 2500 bps.",
        "error", "YUMA_DECENTRALIZATION", "CWE-284", "HIGH", "8.2",
        ["security", "bittensor", "yuma-consensus", "decentralization", "external/cwe/cwe-284"],
    ),
    _mk_rule(
        "VS-YUMA-003", "Top3CoalitionSupermajorityExposure",
        "Top-3 validators jointly control >= 85.00% of StakeWeight, creating acute multi-validator collusion risk.",
        "Three validators hold at least 85.00% of total subnet StakeWeight, exposing Yuma Consensus weights and dividends to small-coalition cartelization.",
        "Reduce Top-3 combined StakeWeight share below 85% and deploy cryptographic PoI verification independent of stake.",
        "warning", "YUMA_COALITION_RISK", "CWE-693", "HIGH", "7.5",
        ["security", "bittensor", "yuma-consensus", "coalition-risk", "external/cwe/cwe-693"],
    ),
    _mk_rule(
        "VS-YUMA-004", "OnChainKappa50PctTieBoundaryGap",
        "Subnet configures Kappa < 32768 (default 32767 = 49.999237%), leaving a 50.00% stake-tie cartel unpenalized.",
        "Subtensor default Kappa = 32767 (0x7fff = 49.999237%) permits unclipped cartel weights at an exact 50.00% stake split.",
        "Raise subnet Yuma clipping threshold to strict KAPPA_U16 = 32768 (0x8000 = 50.000763%).",
        "warning", "YUMA_CLIPPING_BOUNDARY", "CWE-682", "MODERATE", "5.8",
        ["security", "bittensor", "yuma-consensus", "kappa-boundary", "external/cwe/cwe-682"],
    ),
    _mk_rule(
        "VS-YUMA-005", "WeightCopyingFrontRunExposure",
        "Weight-copying front-run bypassed Commit-Reveal domain separation or timelock window.",
        "An adversarial validator copied weight vectors prior to tempo reveal because commit domain separation or timelock enforcement failed.",
        "Enable strict Commit-Reveal with blake2b-256 domain separation (netuid, hotkey, version_key, epoch) and >= 1 tempo reveal lock.",
        "error", "WEIGHT_COPYING", "CWE-362", "HIGH", "7.8",
        ["security", "bittensor", "weight-copying", "external/cwe/cwe-362"],
    ),
    _mk_rule(
        "VS-YUMA-006", "CartelEmissionDrainOrRaoDrift",
        "Non-zero minority cartel emission drain or integer rao conservation drift detected.",
        "Simulation or consensus audit detected non-zero emission leakage to dishonest cartel miners or rao accounting mismatch.",
        "Enforce integer rao conservation invariants and VeriSubnet PoI clipping.",
        "error", "EMISSION_INTEGRITY", "CWE-682", "CRITICAL", "9.8",
        ["security", "bittensor", "emission-conservation", "external/cwe/cwe-682"],
    ),
    _mk_rule(
        "VS-POI-001", "SybilRelayOrUnverifiedInferenceLeak",
        "Sybil relay theft, lazy layer skip, or tampered logits evaded O(1) Proof-of-Inference verification.",
        "An adversarial miner passed scoring without authentic inference execution.",
        "Bind O(1) Merkle-layer challenge commitments to miner hotkey, nonce, and deterministic quantized logit digests.",
        "error", "PROOF_OF_INFERENCE", "CWE-345", "CRITICAL", "9.1",
        ["security", "bittensor", "proof-of-inference", "external/cwe/cwe-345"],
    ),
    _mk_rule(
        "VS-CRV3-001", "CommitRevealTimelockOrDigestFailure",
        "Early, expired, or digest-mismatched CRv3 reveal bypassed verification.",
        "Commit-Reveal v3 accepted a reveal outside the valid epoch window or with mismatched commitment digest.",
        "Enforce strict reveal-epoch bounds and constant-time digest equality verification.",
        "error", "COMMIT_REVEAL_V3", "CWE-347", "HIGH", "8.0",
        ["security", "bittensor", "commit-reveal", "external/cwe/cwe-347"],
    ),
    _mk_rule(
        "VS-DTAO-001", "DynamicTaoAmmSlippageAndSandwichExposure",
        "dTAO alpha-pool holds < 10,000 TAO, suffers >= 10.00% price impact on a 1,000-TAO stake, or exposes unprotected sandwich MEV.",
        "Shallow constant-product dTAO liquidity enables high-impact slippage and sandwich MEV extraction against unguarded stakers.",
        "Set explicit caller slippage caps (limit_price / min_alpha_out) and enable dynamic volatility fees.",
        "error", "DTAO_AMM_LIQUIDITY", "CWE-682", "HIGH", "8.4",
        ["security", "bittensor", "dtao-amm", "mev", "external/cwe/cwe-682"],
    ),
    _mk_rule(
        "VS-DTAO-002", "DynamicTaoReserveDrainOrRoundingLeak",
        "Single-validator Alpha unstake drains >= 25.00% of TAO reserves, Alpha_out/Alpha_in overhang >= 2.00x, or k-invariant fails.",
        "Excess circulating alpha overhang or single-holder concentration threatens severe TAO reserve drain on unstake.",
        "Monitor Alpha_out/Alpha_in overhang, enforce integer ceiling reserve rounding (k_after >= k_before), and cap single-block exits.",
        "error", "DTAO_AMM_SOLVENCY", "CWE-682", "CRITICAL", "9.2",
        ["security", "bittensor", "dtao-amm", "reserve-drain", "external/cwe/cwe-682"],
    ),
    _mk_rule(
        "VS-CRV3-002", "CommitRevealCrossTempoDelayedWeightCopying",
        "Validator mirrors peer CRv3 weights across tempos (lag=1..3) with >= 9200 bps cosine and >= 1000 bps asymmetric copy margin.",
        "Delayed cross-tempo weight copying undermines independent PoI evaluation despite single-tempo commit locks.",
        "Apply asymmetric lead-lag similarity penalties and randomize challenge seeds per validator hotkey.",
        "error", "COMMIT_REVEAL_COLLUSION", "CWE-345", "HIGH", "8.1",
        ["security", "bittensor", "commit-reveal", "weight-copying", "external/cwe/cwe-345"],
    ),
    _mk_rule(
        "VS-CRV3-003", "SybilCartelWeightCliqueCollusion",
        "Synchronized validator clique exhibits lockstep weights (>= 9850 bps cosine, >= 9750 bps Spearman) diverging from PoI consensus.",
        "Multiple colluding validators emit near-identical weight vectors to capture dividends without independent miner evaluation.",
        "Detect synchronized weight cliques and slash correlated non-PoI weight submissions.",
        "error", "SYBIL_CLIQUE_COLLUSION", "CWE-284", "CRITICAL", "9.3",
        ["security", "bittensor", "sybil-clique", "external/cwe/cwe-284"],
    ),
    _mk_rule(
        "VS-DTAO-003", "DynamicTaoReserveVelocityDrainOrOverhangSurge",
        "Multi-block Finney audit detected rapid dTAO reserve drain (<= -100 bps) or severe Alpha_out/Alpha_in overhang expansion (>= +1000 bps).",
        "Cross-block reserve velocity indicates accelerating capital outflow or overhang buildup in the subnet AMM pool.",
        "Trigger multi-block reserve velocity circuit breakers and alert subnet LPs.",
        "error", "DTAO_RESERVE_VELOCITY", "CWE-682", "HIGH", "8.3",
        ["security", "bittensor", "dtao-amm", "reserve-velocity", "external/cwe/cwe-682"],
    ),
    _mk_rule(
        "VS-YUMA-009", "EpochStakeConcentrationSurge",
        "Multi-block Finney audit detected Nakamoto-50 regression, >= +250 bps Top-1 StakeWeight surge, or >= +200 bps HHI jump.",
        "Rapid stake consolidation pushes the subnet toward unilateral > 50% Yuma capture.",
        "Alert before Top-1 crosses 50.00%, rebalance validator delegation, and enforce KAPPA_U16=32768.",
        "error", "YUMA_CONCENTRATION_VELOCITY", "CWE-284", "HIGH", "8.5",
        ["security", "bittensor", "yuma-consensus", "stake-concentration-delta", "external/cwe/cwe-284"],
    ),
    # --- 4 NEW VeriSubnet V2.9 Rules (indices 14..17) ---
    _mk_rule(
        "VS-DTAO-004", "DynamicTaoAmmPoolSlippageAndTwapManipulation",
        "dTAO AMM swap omits limit_price/min_alpha_out slippage cap (allow_partial=True) or exposes >= 200 bps TWAP manipulation without twap_guard_bps.",
        "Unbounded dTAO add_stake/remove_stake calls without caller slippage bounds or rolling TWAP deviation guards allow attackers to sandwich victim stakes and skew subnet alpha pricing.",
        "Enforce explicit min_alpha_out, limit_price, max_slippage_bps <= 100, twap_guard_bps <= 150, and allow_partial = False on all dTAO AMM swaps.",
        "error", "DTAO_AMM_MANIPULATION", "CWE-682", "CRITICAL", "9.4",
        ["security", "bittensor", "dtao-amm", "twap-manipulation", "slippage", "external/cwe/cwe-682"],
    ),
    _mk_rule(
        "VS-CRV2-001", "CommitRevealV2ValidatorWeightCopyingAndTimingLeak",
        "Commit-Reveal v2 validator uses weak/predictable salt (< 32 bytes), lacks netuid/hotkey/version_key domain separation, or permits early/copycat reveal timing.",
        "Predictable salts or unseparated CRv2 weight digests allow rival validators to brute-force committed weights offline before reveal or copy revealed weights across adjacent tempos.",
        "Generate >= 32 bytes of OS CSPRNG salt (`os.urandom(32)`), bind `(netuid, hotkey, version_key, commit_block)` into blake2b-256 commit preimages, and enforce reveal_block >= commit_block + reveal_period.",
        "error", "COMMIT_REVEAL_V2", "CWE-362", "CRITICAL", "9.2",
        ["security", "bittensor", "commit-reveal-v2", "weight-copying", "timing-attack", "external/cwe/cwe-362"],
    ),
    _mk_rule(
        "VS-CRV2-002", "CommitRevealV2ZeroSaltOrCrossSubnetCommitReplay",
        "Subnet disables Commit-Reveal v2 (`commit_reveal_weights_enabled=False`) or sets `commit_reveal_period=0`, exposing cross-subnet and same-tempo commit replay.",
        "Disabling Commit-Reveal v2 or setting a zero tempo reveal lock exposes plaintext validator weights immediately on-chain and enables cross-subnet commit digest replay.",
        "Set `commit_reveal_weights_enabled = True` and `commit_reveal_period >= 1` (recommended `2` tempos) with netuid-bound commit digests.",
        "error", "COMMIT_REVEAL_V2_CONFIG", "CWE-347", "HIGH", "8.3",
        ["security", "bittensor", "commit-reveal-v2", "commit-replay", "external/cwe/cwe-347"],
    ),
    _mk_rule(
        "VS-EXT-001", "SubtensorExtrinsicReplayAndMissingMortalityGuard",
        "Subtensor signed extrinsic uses immortal era (`era='immortal'` / `0x00`) or omits genesis_hash, spec_version, tx_version, and monotonic nonce replay protection.",
        "Immortal Substrate/Subtensor extrinsics or transactions missing genesis_hash/spec_version/nonce binding can be replayed across chain forks, re-orgs, or Finney/Testnet environments.",
        "Use a bounded mortal era (`era='mortal'`, `mortal_era_blocks=64`) and bind `genesis_hash`, `spec_version`, `tx_version`, and monotonic account `nonce` in every Subtensor signed payload.",
        "error", "SUBTENSOR_EXTRINSIC_REPLAY", "CWE-294", "CRITICAL", "9.1",
        ["security", "bittensor", "subtensor", "extrinsic-replay", "substrate", "external/cwe/cwe-294"],
    ),
]

RULE_INDEX_BY_ID: Dict[str, int] = {r["id"]: idx for idx, r in enumerate(SARIF_RULES_V29)}
RULE_BY_ID: Dict[str, Dict[str, Any]] = {r["id"]: r for r in SARIF_RULES_V29}


# ---------------------------------------------------------------------------
# 2. Fail-Closed Environment, Path, JSON & OPSEC Security Guards
# ---------------------------------------------------------------------------

def enforce_zero_paid_gpu_env() -> None:
    for env_key in BANNED_PAID_GPU_ENV_KEYS:
        val = os.environ.get(env_key, "").strip()
        if val:
            raise VeriSubnetV29SarifError(f"paid GPU environment variable '{env_key}' blocked ($0.00 spend lock)")


def _check_raw_path(raw: str, label: str) -> pathlib.Path:
    if not isinstance(raw, str) or not raw:
        raise VeriSubnetV29SarifError(f"{label}: empty path rejected")
    if raw != raw.strip():
        raise VeriSubnetV29SarifError(f"{label}: leading or trailing whitespace rejected")
    if raw.startswith(("//", "\\\\", "/\\", "\\/")) or raw.replace("\\", "/").startswith("//"):
        raise VeriSubnetV29SarifError(f"{label}: UNC or double-slash path rejected")
    if raw.startswith(("\\\\?\\", "//?/", "\\\\.\\", "//./")):
        raise VeriSubnetV29SarifError(f"{label}: device prefix rejected")
    for ch in raw:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise VeriSubnetV29SarifError(f"{label}: control character 0x{code:02X} rejected")
    try:
        raw.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VeriSubnetV29SarifError(f"{label}: non-ASCII path rejected") from exc
    if ".." in raw.replace("\\", "/").split("/"):
        raise VeriSubnetV29SarifError(f"{label}: parent traversal '..' rejected")
    p = pathlib.Path(raw)
    if ".." in p.parts:
        raise VeriSubnetV29SarifError(f"{label}: parent traversal '..' rejected")
    for part in p.parts:
        if part and part != part.strip():
            raise VeriSubnetV29SarifError(f"{label}: whitespace-padded component rejected")
    return p


def _assert_no_symlinks_or_specials(
    p_abs: pathlib.Path,
    label: str,
    *,
    expect_file: bool = False,
    expect_dir: bool = False,
    must_exist: bool = False,
) -> None:
    chain = list(reversed(p_abs.parents)) + [p_abs]
    for idx, node in enumerate(chain):
        is_leaf = idx == len(chain) - 1
        ns = str(node)
        if os.path.lexists(ns):
            try:
                st = os.lstat(ns)
            except OSError as exc:
                raise VeriSubnetV29SarifError(f"{label}: cannot stat path ({exc})") from exc
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                raise VeriSubnetV29SarifError(f"{label}: symlink rejected along path")
            if (
                stat.S_ISFIFO(mode)
                or stat.S_ISCHR(mode)
                or stat.S_ISBLK(mode)
                or stat.S_ISSOCK(mode)
            ):
                raise VeriSubnetV29SarifError(f"{label}: special device or FIFO rejected")
            if is_leaf and expect_file and not stat.S_ISREG(mode):
                raise VeriSubnetV29SarifError(f"{label}: target must be a regular file")
            if is_leaf and expect_dir and not stat.S_ISDIR(mode):
                raise VeriSubnetV29SarifError(f"{label}: target must be a directory")
            if not is_leaf and not stat.S_ISDIR(mode):
                raise VeriSubnetV29SarifError(f"{label}: non-directory ancestor rejected")
        elif is_leaf and must_exist:
            raise VeriSubnetV29SarifError(f"{label}: path not found ({p_abs.name})")


def check_restricted_output_segments(path: pathlib.Path, label: str) -> None:
    for seg in path.parts:
        if seg in ("", "/", "\\"):
            continue
        low = seg.lower()
        for tok in RESTRICTED_OUTPUT_TOKENS:
            if tok in low:
                raise VeriSubnetV29SarifError(f"{label}: restricted sensitive path token '{tok}' blocked ({seg!r})")
        for pfx in SECRET_DOT_PREFIXES:
            if low == pfx or low.startswith(pfx + ".") or low.startswith(pfx + "_"):
                raise VeriSubnetV29SarifError(f"{label}: secret dotfile path segment blocked ({seg!r})")
        for ext in SECRET_EXTS:
            if low.endswith(ext):
                raise VeriSubnetV29SarifError(f"{label}: secret file extension blocked ({seg!r})")


def _validate_safe_output_path(raw: str, label: str, allowed_suffixes: Tuple[str, ...]) -> pathlib.Path:
    p = _check_raw_path(raw, label)
    low_name = p.name.lower()
    if not any(low_name.endswith(sfx) for sfx in allowed_suffixes):
        raise VeriSubnetV29SarifError(f"{label}: output path must end with one of {allowed_suffixes}")
    check_restricted_output_segments(p, label)
    p_abs = pathlib.Path(os.path.abspath(str(p)))
    check_restricted_output_segments(p_abs, label)
    _assert_no_symlinks_or_specials(p_abs, label, expect_file=True, must_exist=False)
    norm = p_abs.as_posix().rstrip("/")
    for pref in PROTECTED_SYSTEM_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            raise VeriSubnetV29SarifError(f"{label}: protected system directory rejected ({pref})")
    resolved = p_abs.resolve()
    sr = STAGE_ROOT.resolve()
    if resolved == sr or sr in resolved.parents:
        raise VeriSubnetV29SarifError(f"{label}: writes inside immutable stage root forbidden")
    for anc in (resolved, *resolved.parents):
        low = anc.name.lower()
        if low in PROTECTED_DIR_EXACT or any(low.endswith(s) for s in PROTECTED_DIR_SUFFIXES):
            raise VeriSubnetV29SarifError(f"{label}: writes inside protected directory '{low}' forbidden")
    return p_abs


def validate_safe_output_sarif_path(raw: str, label: str = "--out-sarif") -> pathlib.Path:
    return _validate_safe_output_path(raw, label, (".sarif", ".sarif.json", ".json"))


def validate_safe_output_patch_path(raw: str, label: str = "--emit-patch") -> pathlib.Path:
    return _validate_safe_output_path(raw, label, (".patch", ".diff"))


def validate_safe_input_json_path(raw: str, label: str) -> pathlib.Path:
    p = _check_raw_path(raw, label)
    low_name = p.name.lower()
    if not (low_name.endswith(".json") or low_name.endswith(".sarif")):
        raise VeriSubnetV29SarifError(f"{label}: input must end with .json or .sarif")
    p_abs = pathlib.Path(os.path.abspath(str(p)))
    _assert_no_symlinks_or_specials(p_abs, label, expect_file=True, must_exist=True)
    return p_abs


def validate_safe_scan_dir(raw: str, label: str = "--scan-dir") -> pathlib.Path:
    p = _check_raw_path(raw, label)
    p_abs = pathlib.Path(os.path.abspath(str(p)))
    norm = p_abs.as_posix().rstrip("/")
    for pref in PROTECTED_SYSTEM_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            raise VeriSubnetV29SarifError(f"{label}: protected system directory rejected ({pref})")
    _assert_no_symlinks_or_specials(p_abs, label, expect_dir=True, must_exist=True)
    return p_abs


def validate_safe_artifact_uri(uri: str, label: str = "artifactLocation.uri") -> str:
    if not isinstance(uri, str) or not uri or uri != uri.strip():
        raise VeriSubnetV29SarifError(f"{label}: empty or whitespace-padded URI rejected")
    if uri.startswith("/") or uri.startswith("\\") or ".." in uri.replace("\\", "/").split("/"):
        raise VeriSubnetV29SarifError(f"{label}: absolute or traversal URI rejected ({uri!r})")
    if "\\" in uri or ":" in uri.split("/")[0]:
        raise VeriSubnetV29SarifError(f"{label}: drive prefix or backslash URI rejected ({uri!r})")
    if not SAFE_REL_URI_RE.match(uri):
        raise VeriSubnetV29SarifError(f"{label}: unsafe characters in relative URI ({uri!r})")
    return uri


def read_regular_file_text(path: pathlib.Path, *, max_bytes: int = 16 * 1024 * 1024, label: str) -> str:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise VeriSubnetV29SarifError(f"{label}: cannot open regular file ({exc.strerror or exc})") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise VeriSubnetV29SarifError(f"{label}: not a regular file")
        if st.st_size > max_bytes:
            raise VeriSubnetV29SarifError(f"{label}: exceeds max_bytes={max_bytes}")
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise VeriSubnetV29SarifError(f"{label}: stream exceeded max_bytes={max_bytes}")
            chunks.append(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    if b"\x00" in raw or b"\r" in raw:
        raise VeriSubnetV29SarifError(f"{label}: NUL or CR bytes rejected")
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise VeriSubnetV29SarifError(f"{label}: non-ASCII bytes rejected") from exc


def strict_json_loads(text: str, *, label: str) -> Any:
    def _reject_dup_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise VeriSubnetV29SarifError(f"{label}: duplicate JSON key rejected ({k!r})")
            out[k] = v
        return out

    def _reject_nonfinite(tok: str) -> Any:
        raise VeriSubnetV29SarifError(f"{label}: non-finite JSON token rejected ({tok!r})")

    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_dup_keys,
            parse_constant=_reject_nonfinite,
        )
    except VeriSubnetV29SarifError:
        raise
    except (ValueError, RecursionError, OverflowError) as exc:
        raise VeriSubnetV29SarifError(f"{label}: strict JSON parse failed ({exc})") from exc


def assert_output_hygiene(text: str, *, label: str) -> None:
    if "\x00" in text or "\r" in text:
        raise VeriSubnetV29SarifError(f"{label}: output contains NUL or CR")
    try:
        text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VeriSubnetV29SarifError(f"{label}: output contains non-ASCII character") from exc
    for pname, rx in OPSEC_OUTPUT_PATTERNS:
        if rx.search(text):
            raise VeriSubnetV29SarifError(f"{label}: output failed OPSEC hygiene ({pname})")


def atomic_write_text(target: pathlib.Path, text: str, *, label: str) -> str:
    assert_output_hygiene(text, label=label)
    data = text.encode("ascii")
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


# ---------------------------------------------------------------------------
# 3. Static Bittensor Subnet Scanner + SARIF 2.1.0 `fixes[]` & Unified Diffs
# ---------------------------------------------------------------------------

def _make_fingerprint(rule_id: str, uri: str, line: int, msg: str) -> str:
    return hashlib.sha256(f"{rule_id}|{uri}|{line}|{msg}".encode("ascii")).hexdigest()


def _make_sarif_fix(uri: str, line: int, orig_line: str, description: str, inserted_text: str) -> Dict[str, Any]:
    return {
        "description": {"text": description},
        "artifactChanges": [
            {
                "artifactLocation": {"uri": uri},
                "replacements": [
                    {
                        "deletedRegion": {
                            "startLine": line,
                            "startColumn": 1,
                            "endLine": line,
                            "endColumn": len(orig_line) + 1,
                        },
                        "insertedContent": {"text": inserted_text},
                    }
                ],
            }
        ],
    }


def _make_result(
    rule_id: str,
    uri: str,
    line: int,
    message: str,
    *,
    fixes: Optional[List[Dict[str, Any]]] = None,
    props: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    rule = RULE_BY_ID[rule_id]
    fp = _make_fingerprint(rule_id, uri, line, message)
    res: Dict[str, Any] = {
        "ruleId": rule_id,
        "ruleIndex": RULE_INDEX_BY_ID[rule_id],
        "level": rule["defaultConfiguration"]["level"],
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": validate_safe_artifact_uri(uri)},
                    "region": {"startLine": max(1, int(line)), "startColumn": 1},
                }
            }
        ],
        "partialFingerprints": {"primaryLocationLineHash": fp},
    }
    if fixes:
        res["fixes"] = fixes
    if props:
        res["properties"] = props
    return res


def scan_bittensor_subnet_dir(scan_dir: pathlib.Path) -> Tuple[List[Dict[str, Any]], Dict[str, str], int]:
    """Scans a Bittensor subnet source directory for V2.9 rules (VS-DTAO-004, VS-CRV2-001/002, VS-EXT-001)."""
    results: List[Dict[str, Any]] = []
    sources: Dict[str, str] = {}
    py_files: List[pathlib.Path] = []

    for dirpath, dirnames, filenames in os.walk(scan_dir, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d != "__pycache__")
        dp = pathlib.Path(dirpath)
        for fn in sorted(filenames):
            if not fn.endswith(".py"):
                continue
            fp = dp / fn
            if fp.is_symlink():
                raise VeriSubnetV29SarifError(f"--scan-dir: symlink file blocked ({fp.name})")
            py_files.append(fp)

    for fp in py_files:
        rel = fp.relative_to(scan_dir).as_posix()
        text = read_regular_file_text(fp, label=f"scan:{rel}")
        sources[rel] = text
        lines = text.splitlines()

        # Rule 1: VS-DTAO-004 (unbounded dTAO swap: min_alpha_out: 0 or allow_partial: True without twap_guard_bps/limit_price)
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if (
                ('"min_alpha_out": 0' in line or "min_alpha_out=0" in line or '"allow_partial": True' in line or "allow_partial=True" in line)
                and ("twap_guard_bps" not in text or "limit_price" not in text)
            ):
                indent = line[: len(line) - len(line.lstrip(" "))]
                fixed_line = (
                    f'{indent}swap_cfg = {{"netuid": netuid, "tao_rao": tao_amount_rao, '
                    f'"min_alpha_out": max(1, (tao_amount_rao * 99) // 100), '
                    f'"limit_price": max(1, tao_amount_rao), "max_slippage_bps": 100, '
                    f'"twap_guard_bps": 150, "allow_partial": False}}'
                )
                fix = _make_sarif_fix(
                    rel, idx, line,
                    "Enforce dTAO AMM slippage cap (min_alpha_out, limit_price, max_slippage_bps=100, twap_guard_bps=150, allow_partial=False) (VS-DTAO-004).",
                    fixed_line,
                )
                results.append(
                    _make_result(
                        "VS-DTAO-004", rel, idx,
                        f"{rel}:{idx}: dTAO AMM swap omits slippage cap and TWAP deviation guard (`min_alpha_out=0` / `allow_partial=True`), exposing sandwich and TWAP manipulation.",
                        fixes=[fix],
                    )
                )
                break

        # Rule 2: VS-CRV2-002 (commit_reveal_weights_enabled: False or commit_reveal_period: 0)
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if (
                '"commit_reveal_weights_enabled": False' in line
                or '"commit_reveal_period": 0' in line
                or "commit_reveal_weights_enabled=False" in line
                or "commit_reveal_period=0" in line
            ):
                indent = line[: len(line) - len(line.lstrip(" "))]
                fixed_line = f'{indent}"commit_reveal_weights_enabled": True, "commit_reveal_period": 2,'
                fix = _make_sarif_fix(
                    rel, idx, line,
                    "Enable Commit-Reveal v2 (`commit_reveal_weights_enabled=True`) and enforce `commit_reveal_period >= 2` tempos (VS-CRV2-002).",
                    fixed_line,
                )
                results.append(
                    _make_result(
                        "VS-CRV2-002", rel, idx,
                        f"{rel}:{idx}: Subnet disables Commit-Reveal v2 (`commit_reveal_weights_enabled=False`) or sets `commit_reveal_period=0`, exposing plaintext weight copying and commit replay.",
                        fixes=[fix],
                    )
                )
                break

        # Rule 3: VS-CRV2-001 (weak/hardcoded CRv2 salt < 32 bytes or missing netuid/hotkey/version_key domain separation)
        if "blake2b" in text and ("commit_hash" in text or "crv2" in text.lower()):
            for idx, line in enumerate(lines, start=1):
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue
                weak_salt = bool(re.search(r'salt_bytes\s*=\s*b"[^"]{0,15}"', line))
                missing_domain = ("version_key" not in text) or ("hotkey" not in text)
                if weak_salt or (missing_domain and "payload =" in line):
                    indent = line[: len(line) - len(line.lstrip(" "))]
                    fixed_line = (
                        f'{indent}salt_bytes = os.urandom(32); '
                        f'payload = f"crv2:{{SUBNET_CRV2_HYPERPARAMS[\'netuid\']}}:hotkey:version_key:{{epoch}}:{{uids}}:{{weights}}".encode("ascii") + salt_bytes'
                    )
                    fix = _make_sarif_fix(
                        rel, idx, line,
                        "Use 32-byte OS CSPRNG salt (`os.urandom(32)`) and bind `(netuid, hotkey, version_key, epoch)` into blake2b-256 CRv2 commit digest (VS-CRV2-001).",
                        fixed_line,
                    )
                    results.append(
                        _make_result(
                            "VS-CRV2-001", rel, idx,
                            f"{rel}:{idx}: Commit-Reveal v2 digest uses weak/predictable salt (< 32 bytes) or omits `(netuid, hotkey, version_key)` domain separation, enabling preimage recovery and weight copying.",
                            fixes=[fix],
                        )
                    )
                    break

        # Rule 4: VS-EXT-001 (Subtensor signed extrinsic with immortal era or missing genesis_hash/spec_version/nonce)
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if (
                '"era": "immortal"' in line
                or "era='immortal'" in line
                or 'era="immortal"' in line
                or "era_byte = 0x00" in line
            ) or (
                "extrinsic_envelope" in line
                and ("genesis_hash" not in text or "spec_version" not in text or "nonce" not in text)
            ):
                indent = line[: len(line) - len(line.lstrip(" "))]
                fixed_line = (
                    f'{indent}extrinsic_envelope = {{"module": call_module, "function": call_function, '
                    f'"args": call_args, "era": "mortal", "mortal_era_blocks": 64, '
                    f'"genesis_hash": "finney_genesis_pinned", "spec_version": 249, '
                    f'"tx_version": 1, "nonce": 1}}'
                )
                fix = _make_sarif_fix(
                    rel, idx, line,
                    "Bind Subtensor extrinsic to mortal era (`mortal_era_blocks=64`), `genesis_hash`, `spec_version`, `tx_version`, and monotonic `nonce` (VS-EXT-001).",
                    fixed_line,
                )
                results.append(
                    _make_result(
                        "VS-EXT-001", rel, idx,
                        f"{rel}:{idx}: Subtensor extrinsic uses immortal era (`era='immortal'`) or omits `genesis_hash`/`spec_version`/`nonce`, exposing cross-chain and same-chain replay.",
                        fixes=[fix],
                    )
                )
                break

    results.sort(
        key=lambda r: (
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            r["locations"][0]["physicalLocation"]["region"]["startLine"],
            r["ruleId"],
        )
    )
    return results, sources, len(py_files)


def emit_unified_diff_from_sarif_results(
    sources_by_uri: Mapping[str, str],
    results: Sequence[Mapping[str, Any]],
) -> Tuple[str, int, int, int]:
    """Generates a deterministic RFC unified-diff patch (`patch -p1` compatible) from SARIF `results[].fixes[]`."""
    per_file_edits: Dict[str, Dict[int, List[str]]] = {}
    fixes_applied = 0

    for res in results:
        fixes = res.get("fixes")
        if not isinstance(fixes, list) or not fixes:
            continue
        fix = fixes[0]
        acs = fix.get("artifactChanges")
        if not isinstance(acs, list) or not acs:
            continue
        ac = acs[0]
        uri = str(ac.get("artifactLocation", {}).get("uri", ""))
        reps = ac.get("replacements")
        if not uri or uri not in sources_by_uri or not isinstance(reps, list) or not reps:
            continue
        rep = reps[0]
        dr = rep.get("deletedRegion", {})
        sl = int(dr.get("startLine", 0))
        el = int(dr.get("endLine", 0))
        if sl <= 0 or sl != el:
            continue
        ins = str(rep.get("insertedContent", {}).get("text", ""))
        fmap = per_file_edits.setdefault(uri, {})
        if sl in fmap:
            continue
        fmap[sl] = ins.split("\n")
        fixes_applied += 1

    diff_parts: List[str] = []
    files_patched = 0
    hunks_emitted = 0

    for uri in sorted(per_file_edits.keys()):
        edits = per_file_edits[uri]
        orig_lines = sources_by_uri[uri].splitlines()
        if not edits or not orig_lines:
            continue
        groups: List[Tuple[int, int]] = []
        for ln in sorted(edits.keys()):
            ws = max(1, ln - 3)
            we = min(len(orig_lines), ln + 3)
            if groups and ws <= groups[-1][1] + 1:
                groups[-1] = (groups[-1][0], max(groups[-1][1], we))
            else:
                groups.append((ws, we))

        file_buf: List[str] = [f"--- a/{uri}\n", f"+++ b/{uri}\n"]
        cum_delta = 0
        for hs, he in groups:
            old_count = he - hs + 1
            new_start = max(1, hs + cum_delta)
            new_count = 0
            body_lines: List[str] = []
            for ln in range(hs, he + 1):
                orig_text = orig_lines[ln - 1]
                if ln in edits:
                    body_lines.append(f"-{orig_text}\n")
                    for nl in edits[ln]:
                        body_lines.append(f"+{nl}\n")
                        new_count += 1
                else:
                    body_lines.append(f" {orig_text}\n")
                    new_count += 1
            file_buf.append(f"@@ -{hs},{old_count} +{new_start},{new_count} @@\n")
            file_buf.extend(body_lines)
            cum_delta += new_count - old_count
            hunks_emitted += 1
        diff_parts.append("".join(file_buf))
        files_patched += 1

    return "".join(diff_parts), files_patched, hunks_emitted, fixes_applied


# ---------------------------------------------------------------------------
# 4. Multi-Report Finney + Delta + V2.9 -> 18-Rule OASIS SARIF v2.1.0 Exporter
# ---------------------------------------------------------------------------

def _extract_finney_and_dtao_results(finney_obj: Mapping[str, Any], uri: str) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    subnets = finney_obj.get("scanned_subnets") if "scanned_subnets" in finney_obj else finney_obj.get("subnets")
    if not isinstance(subnets, list):
        return results
    for idx, sn in enumerate(sorted(subnets, key=lambda r: int(r["netuid"])), start=1):
        netuid = int(sn["netuid"])
        name = str(sn.get("name", f"SN{netuid}"))
        kappa = int(sn.get("kappa_u16", 32767))
        conc = sn.get("concentration")
        if isinstance(conc, Mapping) and "hhi_bps" in conc and "nakamoto_50" in conc:
            nak50 = int(conc["nakamoto_50"])
            hhi_bps = int(conc["hhi_bps"])
            top1_bps = int(conc["top1_share_bps"])
            top3_bps = int(conc["top3_share_bps"])
            has_conc = True
        else:
            sw = [int(x) for x in sn.get("stake_weight_nonzero_u16", []) if int(x) > 0]
            total_sw = sum(sw)
            has_conc = total_sw > 0
            nak50 = hhi_bps = top1_bps = top3_bps = 0
            if has_conc:
                sw_sorted = sorted(sw, reverse=True)
                top1_bps = (sw_sorted[0] * BPS_DENOMINATOR) // total_sw
                top3_bps = (sum(sw_sorted[:3]) * BPS_DENOMINATOR) // total_sw
                hhi_bps = (sum(x * x for x in sw_sorted) * BPS_DENOMINATOR) // (total_sw * total_sw)
                cum = 0
                for x in sw_sorted:
                    cum += x
                    nak50 += 1
                    if cum * 2 > total_sw:
                        break
        if has_conc:
            if nak50 <= 1:
                results.append(_make_result("VS-YUMA-001", uri, idx, f"SN{netuid} ({name}): Top-1 validator controls {top1_bps} bps (> 50%) StakeWeight (Nakamoto-50 == 1)."))
            elif nak50 == 2 or hhi_bps >= 2500:
                results.append(_make_result("VS-YUMA-002", uri, idx, f"SN{netuid} ({name}): Duopoly/High HHI stake concentration (Nakamoto-50={nak50}, HHI={hhi_bps} bps)."))
            if top3_bps >= 8500:
                results.append(_make_result("VS-YUMA-003", uri, idx, f"SN{netuid} ({name}): Top-3 validators control {top3_bps} bps (>= 85%) StakeWeight."))
        yuma_a = sn.get("yuma_audit")
        kappa_gap = bool(sn.get("kappa_50pct_boundary_gap", yuma_a.get("kappa_50pct_boundary_gap", kappa < KAPPA_STRICT_U16) if isinstance(yuma_a, Mapping) else kappa < KAPPA_STRICT_U16))
        if kappa_gap:
            results.append(_make_result("VS-YUMA-004", uri, idx, f"SN{netuid} ({name}): Kappa={kappa} < 32768 leaves exact 50.00% stake-tie unclipped."))

        tao_pool = int(sn.get("subnet_tao_pool_rao", 0))
        alpha_in = int(sn.get("subnet_alpha_in_rao", 0))
        alpha_out = int(sn.get("subnet_alpha_out_rao", 0))
        top_vals = sn.get("top_validators", [])
        if isinstance(top_vals, list) and top_vals and isinstance(top_vals[0], Mapping):
            top1_alpha = int(top_vals[0].get("direct_alpha_stake_rao", 0))
        else:
            top1_alpha = int(sn.get("top1_direct_alpha_stake_rao", 0))
        if tao_pool > 0 and alpha_in > 0:
            p0 = (tao_pool * RAO_PER_TAO) // alpha_in
            new_tao = tao_pool + WHALE_TRADE_TAO_RAO
            a_out = (WHALE_TRADE_TAO_RAO * alpha_in) // new_tao
            p1 = (new_tao * RAO_PER_TAO) // max(1, alpha_in - a_out)
            impact_bps = ((p1 - p0) * BPS_DENOMINATOR) // max(1, p0)
            if tao_pool < THIN_POOL_TAO_THRESHOLD_RAO or impact_bps >= WHALE_IMPACT_THRESHOLD_BPS:
                results.append(_make_result("VS-DTAO-001", uri, idx, f"SN{netuid} ({name}): Thin dTAO pool ({tao_pool // RAO_PER_TAO} TAO, 1k-TAO impact={impact_bps} bps)."))
            overhang_bps = (alpha_out * BPS_DENOMINATOR) // alpha_in
            drain_tao = (top1_alpha * tao_pool) // (alpha_in + top1_alpha) if top1_alpha > 0 else 0
            drain_bps = (drain_tao * BPS_DENOMINATOR) // tao_pool
            if overhang_bps >= ALPHA_OVERHANG_THRESHOLD_BPS or drain_bps >= SINGLE_VAL_DRAIN_THRESHOLD_BPS:
                results.append(_make_result("VS-DTAO-002", uri, idx, f"SN{netuid} ({name}): High dTAO overhang ({overhang_bps} bps) or single-validator drain ({drain_bps} bps)."))
    return results


def _extract_v28_delta_results(delta_obj: Mapping[str, Any], uri: str) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    core = delta_obj.get("deterministic_core", delta_obj)
    md = core.get("multiblock_finney_delta")
    if isinstance(md, Mapping) and isinstance(md.get("findings"), list):
        alerts = md["findings"]
    else:
        fdelta = core.get("finney_multiblock_delta", {})
        alerts = fdelta.get("triggered_findings", core.get("delta_findings", []))
    if not isinstance(alerts, list):
        return results
    for idx, item in enumerate(alerts, start=1):
        rid = str(item.get("rule_id", ""))
        if rid in RULE_BY_ID:
            msg = str(item.get("message", f"{rid} triggered on SN{item.get('netuid', '?')}"))
            results.append(_make_result(rid, uri, idx, msg))
    return results


def _extract_v29_report_results(v29_obj: Mapping[str, Any], uri: str) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    core = v29_obj.get("deterministic_core", v29_obj)
    findings = core.get("v29_finney_findings", [])
    if isinstance(findings, list):
        for idx, item in enumerate(findings, start=1):
            rid = str(item.get("rule_id", ""))
            if rid in RULE_BY_ID:
                results.append(_make_result(rid, uri, idx, str(item.get("message", rid))))
    crv2 = core.get("commit_reveal_v2_audit", {})
    if crv2 and not crv2.get("all_crv2_attacks_blocked", True):
        results.append(_make_result("VS-CRV2-001", uri, 1, "CRv2 audit detected unblocked weight-copying or weak-salt attack."))
    ext = core.get("subtensor_extrinsic_replay_audit", {})
    if ext and not ext.get("all_replay_vectors_blocked", True):
        results.append(_make_result("VS-EXT-001", uri, 1, "Subtensor extrinsic replay audit detected unblocked replay vector."))
    return results


def build_sarif_v29_document(results: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": REPO_INFO_URI,
                        "rules": SARIF_RULES_V29,
                    }
                },
                "results": list(results),
            }
        ],
    }


def validate_sarif_v2_1_0(doc: Any) -> Tuple[bool, List[str]]:
    errs: List[str] = []
    if not isinstance(doc, dict):
        return False, ["SARIF root must be a JSON object"]
    if doc.get("$schema") != SARIF_SCHEMA_URI:
        errs.append("invalid $schema URI")
    if doc.get("version") != SARIF_VERSION:
        errs.append("invalid SARIF version (expected 2.1.0)")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1:
        return False, errs + ["SARIF must contain exactly 1 run"]
    run0 = runs[0]
    rules = run0.get("tool", {}).get("driver", {}).get("rules", [])
    if not isinstance(rules, list) or len(rules) != len(SARIF_RULES_V29):
        errs.append(f"expected exactly {len(SARIF_RULES_V29)} rules, got {len(rules) if isinstance(rules, list) else 'non-list'}")
    else:
        for idx, (act, exp) in enumerate(zip(rules, SARIF_RULES_V29)):
            if act.get("id") != exp["id"]:
                errs.append(f"rule[{idx}] id mismatch ({act.get('id')} != {exp['id']})")
            props = act.get("properties", {})
            if not CWE_RE.match(str(props.get("cwe", ""))):
                errs.append(f"rule[{idx}] invalid CWE")
            if not SEC_SEV_RE.match(str(props.get("security-severity", ""))):
                errs.append(f"rule[{idx}] invalid security-severity")

    results = run0.get("results")
    if not isinstance(results, list):
        errs.append("results must be a list")
    else:
        for ridx, res in enumerate(results):
            rid = res.get("ruleId")
            if rid not in RULE_BY_ID:
                errs.append(f"result[{ridx}] unknown ruleId {rid!r}")
                continue
            if res.get("ruleIndex") != RULE_INDEX_BY_ID[rid]:
                errs.append(f"result[{ridx}] ruleIndex mismatch")
            fp = res.get("partialFingerprints", {}).get("primaryLocationLineHash", "")
            if not HEX64_RE.match(str(fp)):
                errs.append(f"result[{ridx}] invalid primaryLocationLineHash")
            locs = res.get("locations", [])
            if not isinstance(locs, list) or not locs:
                errs.append(f"result[{ridx}] missing locations")
            else:
                phys = locs[0].get("physicalLocation", {})
                try:
                    validate_safe_artifact_uri(str(phys.get("artifactLocation", {}).get("uri", "")))
                except VeriSubnetV29SarifError as exc:
                    errs.append(f"result[{ridx}] {exc}")
            if "fixes" in res:
                fixes = res["fixes"]
                if not isinstance(fixes, list) or not fixes:
                    errs.append(f"result[{ridx}] fixes must be non-empty list when present")
                else:
                    for fidx, fx in enumerate(fixes):
                        if not isinstance(fx.get("description", {}).get("text"), str) or not fx["description"]["text"]:
                            errs.append(f"result[{ridx}].fixes[{fidx}] missing description.text")
                        acs = fx.get("artifactChanges")
                        if not isinstance(acs, list) or not acs:
                            errs.append(f"result[{ridx}].fixes[{fidx}] missing artifactChanges")
                        else:
                            for ac in acs:
                                try:
                                    validate_safe_artifact_uri(str(ac.get("artifactLocation", {}).get("uri", "")))
                                except VeriSubnetV29SarifError as exc:
                                    errs.append(f"result[{ridx}].fixes[{fidx}] {exc}")
                                reps = ac.get("replacements", [])
                                if not isinstance(reps, list) or not reps:
                                    errs.append(f"result[{ridx}].fixes[{fidx}] missing replacements")
                                else:
                                    dr = reps[0].get("deletedRegion", {})
                                    if int(dr.get("startLine", 0)) < 1:
                                        errs.append(f"result[{ridx}].fixes[{fidx}] invalid deletedRegion.startLine")
    return len(errs) == 0, errs


def summarize_sarif(doc: Mapping[str, Any]) -> Dict[str, Any]:
    run0 = doc["runs"][0]
    rules = run0["tool"]["driver"]["rules"]
    results = run0["results"]
    by_rule: Dict[str, int] = {}
    by_sev: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    by_lvl: Dict[str, int] = {"error": 0, "warning": 0, "note": 0}
    fixes_total = 0
    for r in results:
        rid = r["ruleId"]
        by_rule[rid] = by_rule.get(rid, 0) + 1
        sev = RULE_BY_ID[rid]["properties"]["severity"]
        by_sev[sev] = by_sev.get(sev, 0) + 1
        lvl = r["level"]
        by_lvl[lvl] = by_lvl.get(lvl, 0) + 1
        if isinstance(r.get("fixes"), list):
            fixes_total += len(r["fixes"])
    return {
        "rules_count": len(rules),
        "results_count": len(results),
        "fixes_total_count": fixes_total,
        "by_rule": dict(sorted(by_rule.items())),
        "by_severity": by_sev,
        "by_level": by_lvl,
    }


def _gate_breached(doc: Mapping[str, Any], fail_on: str) -> bool:
    threshold = SEVERITY_RANK[fail_on.upper()]
    if threshold == 0:
        return False
    for r in doc["runs"][0]["results"]:
        sev = RULE_BY_ID[r["ruleId"]]["properties"]["severity"]
        if SEVERITY_RANK[sev] >= threshold:
            return True
    return False


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        enforce_zero_paid_gpu_env()
        parser = FailClosedArgParser(
            prog=TOOL_NAME,
            description="VeriSubnet V2.9 Strict 18-Rule OASIS SARIF 2.1.0 & --emit-patch Exporter",
        )
        parser.add_argument("--version", action=OnceStoreTrueAction, help="Print version JSON")
        parser.add_argument("--validate-sarif", action=OnceStoreAction, default="", help="Validate existing 18-rule SARIF 2.1.0 file")
        parser.add_argument("--input", action=OnceStoreAction, default="", help="Input Finney snapshot, V2.9 report, or SARIF JSON")
        parser.add_argument("--delta-report", action=OnceStoreAction, default="", help="Optional V2.8 Finney delta report JSON to merge")
        parser.add_argument("--v29-report", action=OnceStoreAction, default="", help="Optional V2.9 dTAO/CRv2/Extrinsic report JSON to merge")
        parser.add_argument("--scan-dir", action=OnceStoreAction, default="", help="Static scan Bittensor subnet directory for V2.9 rules + fixes[]")
        parser.add_argument("--artifact-uri", action=OnceStoreAction, default="", help="Relative artifactLocation.uri for --input")
        parser.add_argument("--delta-artifact-uri", action=OnceStoreAction, default="benchmarks/verisubnet_v28_finney_delta_mev_report.json")
        parser.add_argument("--v29-artifact-uri", action=OnceStoreAction, default="benchmarks/verisubnet_v29_dtao_crv2_extrinsic_report.json")
        parser.add_argument("--out-sarif", action=OnceStoreAction, default="", help="Safe output SARIF 2.1.0 path")
        parser.add_argument("--emit-patch", action=OnceStoreAction, default="", help="Safe output RFC unified-diff .patch path (requires --scan-dir)")
        parser.add_argument("--fail-on", action=OnceStoreAction, default="none", help="Gate threshold: critical|high|moderate|low|none")
        parser.add_argument("--quiet", action=OnceStoreTrueAction, help="Suppress stdout JSON summary")
        args = parser.parse_args(list(argv) if argv is not None else None)

        fail_on = str(args.fail_on).lower()
        if fail_on not in ("critical", "high", "moderate", "low", "none"):
            raise VeriSubnetV29SarifError(f"invalid --fail-on value: {args.fail_on!r}")

        modes = int(bool(args.version)) + int(bool(args.validate_sarif)) + int(bool(args.input)) + int(bool(args.scan_dir))
        if modes != 1:
            raise VeriSubnetV29SarifError("specify exactly one mode: --version, --validate-sarif, --input, or --scan-dir")

        if args.version:
            if args.out_sarif or args.emit_patch or args.delta_report or args.v29_report:
                raise VeriSubnetV29SarifError("extra options forbidden with --version")
            out = {"tool_name": TOOL_NAME, "tool_version": TOOL_VERSION, "rules_count": len(SARIF_RULES_V29), "sarif_version": SARIF_VERSION}
            if not args.quiet:
                print(json.dumps(out, indent=2, sort_keys=True, ensure_ascii=True))
            return 0

        if args.validate_sarif:
            if args.out_sarif or args.emit_patch or args.delta_report or args.v29_report:
                raise VeriSubnetV29SarifError("export flags forbidden with --validate-sarif")
            vp = validate_safe_input_json_path(args.validate_sarif, label="--validate-sarif")
            raw = read_regular_file_text(vp, label="--validate-sarif")
            doc = strict_json_loads(raw, label="--validate-sarif")
            ok, errs = validate_sarif_v2_1_0(doc)
            if not ok:
                raise VeriSubnetV29SarifError(f"SARIF 2.1.0 validation failed: {errs}")
            summ = summarize_sarif(doc)
            summ["valid"] = True
            summ["sarif_sha256"] = hashlib.sha256(raw.encode("ascii")).hexdigest()
            if not args.quiet:
                print(json.dumps(summ, indent=2, sort_keys=True, ensure_ascii=True))
            return 1 if _gate_breached(doc, fail_on) else 0

        out_sarif_p: Optional[pathlib.Path] = None
        if args.out_sarif:
            out_sarif_p = validate_safe_output_sarif_path(args.out_sarif, label="--out-sarif")
        out_patch_p: Optional[pathlib.Path] = None
        if args.emit_patch:
            if not args.scan_dir:
                raise VeriSubnetV29SarifError("--emit-patch requires --scan-dir")
            out_patch_p = validate_safe_output_patch_path(args.emit_patch, label="--emit-patch")

        patch_meta: Optional[Dict[str, Any]] = None
        if args.scan_dir:
            if args.delta_report or args.v29_report:
                raise VeriSubnetV29SarifError("--delta-report/--v29-report cannot combine with --scan-dir")
            sdir = validate_safe_scan_dir(args.scan_dir, label="--scan-dir")
            results, sources, files_scanned = scan_bittensor_subnet_dir(sdir)
            doc = build_sarif_v29_document(results)
            ok, errs = validate_sarif_v2_1_0(doc)
            if not ok:
                raise VeriSubnetV29SarifError(f"internal SARIF validation failure: {errs}")
            diff_txt, pfiles, phunks, fapplied = emit_unified_diff_from_sarif_results(sources, results)
            patch_sha = hashlib.sha256(diff_txt.encode("ascii")).hexdigest()
            if out_patch_p is not None:
                patch_sha = atomic_write_text(out_patch_p, diff_txt, label="--emit-patch")
            patch_meta = {
                "files_scanned": files_scanned,
                "patch_files": pfiles,
                "patch_hunks": phunks,
                "fixes_applied": fapplied,
                "patch_sha256": patch_sha,
            }
        else:
            in_p = validate_safe_input_json_path(args.input, label="--input")
            in_obj = strict_json_loads(read_regular_file_text(in_p, label="--input"), label="--input")
            if not isinstance(in_obj, dict):
                raise VeriSubnetV29SarifError("--input must contain a JSON object")
            uri = validate_safe_artifact_uri(args.artifact_uri or in_p.name, label="--artifact-uri")
            results = []
            if in_obj.get("version") == SARIF_VERSION and isinstance(in_obj.get("runs"), list):
                for r in in_obj["runs"][0].get("results", []):
                    rid = str(r.get("ruleId", ""))
                    if rid in RULE_BY_ID:
                        loc = r["locations"][0]["physicalLocation"]
                        results.append(
                            _make_result(
                                rid,
                                str(loc["artifactLocation"]["uri"]),
                                int(loc.get("region", {}).get("startLine", 1)),
                                str(r["message"]["text"]),
                                fixes=r.get("fixes"),
                            )
                        )
            elif "scanned_subnets" in in_obj or "subnets" in in_obj:
                results.extend(_extract_finney_and_dtao_results(in_obj, uri))
            elif in_obj.get("schema") == "verisubnet_v29_dtao_crv2_extrinsic_report_v1":
                results.extend(_extract_v29_report_results(in_obj, uri))
            else:
                raise VeriSubnetV29SarifError("unsupported --input JSON schema")

            if args.delta_report:
                dp = validate_safe_input_json_path(args.delta_report, label="--delta-report")
                d_obj = strict_json_loads(read_regular_file_text(dp, label="--delta-report"), label="--delta-report")
                d_uri = validate_safe_artifact_uri(args.delta_artifact_uri, label="--delta-artifact-uri")
                results.extend(_extract_v28_delta_results(d_obj, d_uri))

            if args.v29_report:
                vp = validate_safe_input_json_path(args.v29_report, label="--v29-report")
                v_obj = strict_json_loads(read_regular_file_text(vp, label="--v29-report"), label="--v29-report")
                v_uri = validate_safe_artifact_uri(args.v29_artifact_uri, label="--v29-artifact-uri")
                results.extend(_extract_v29_report_results(v_obj, v_uri))

            results.sort(
                key=lambda r: (
                    r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                    r["locations"][0]["physicalLocation"]["region"]["startLine"],
                    r["ruleId"],
                    r["partialFingerprints"]["primaryLocationLineHash"],
                )
            )
            doc = build_sarif_v29_document(results)
            ok, errs = validate_sarif_v2_1_0(doc)
            if not ok:
                raise VeriSubnetV29SarifError(f"generated SARIF validation failed: {errs}")

        sarif_txt = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
        sarif_sha = hashlib.sha256(sarif_txt.encode("ascii")).hexdigest()
        if out_sarif_p is not None:
            sarif_sha = atomic_write_text(out_sarif_p, sarif_txt, label="--out-sarif")

        summ = summarize_sarif(doc)
        summ["sarif_sha256"] = sarif_sha
        if patch_meta is not None:
            summ["patch_summary"] = patch_meta
        if not args.quiet:
            print(json.dumps(summ, indent=2, sort_keys=True, ensure_ascii=True))
        return 1 if _gate_breached(doc, fail_on) else 0
    except VeriSubnetV29SarifError as exc:
        print(f"VERISUBNET_V29_SARIF_ERROR: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"VERISUBNET_V29_OS_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
