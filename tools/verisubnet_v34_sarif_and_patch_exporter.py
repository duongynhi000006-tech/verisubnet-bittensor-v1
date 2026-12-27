#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V3.4 -- 42-Rule OASIS SARIF v2.1.0 Code Scanning Exporter,
Pure-AST Static Bittensor dTAO & Emissions Scanner (SARIF results[].fixes[]),
and Deterministic RFC Unified-Diff `--emit-patch` Generator.

Extends the sealed V2.6..V3.3 37-rule catalog with 5 strictly zero-overlap Bittensor rules:
  - VS-V34-001 (CRITICAL, 9.5, CWE-362): dTAO Pool Liquidity Sniping & Front-Run add_stake_limit Without Limit-Price / Commit-Window Lock
  - VS-V34-002 (CRITICAL, 9.4, CWE-682): Alpha-Stake Unwinding Slippage Drain via Unguarded Pool Reserve Ratio & Post-Swap k-Invariant
  - VS-V34-003 (CRITICAL, 9.5, CWE-269): Coldkey-Swap Schedule & Proxy Delegate Hijack Lacking Timelock, Multisig Quorum & Stake Freeze
  - VS-V34-004 (HIGH, 8.8, CWE-345): Neuron Weight-Set Bribery, Commit-Reveal Bypass & Copy-Weighting Collusion Divergence
  - VS-V34-005 (HIGH, 8.7, CWE-682): Cross-Subnet Root/Alpha Emissions Manipulation & Stale Tempo Checkpoint Exploit

100% Pure Python 3.10+ standard library (zero third-party PyPI, zero ast.Assert,
zero bare except, fail-closed exit code 2, Day-1 pre-lstat leading-slash collapse,
unwritable-parent fail-fast, and strict JSON Mapping root validation).
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import ast
import difflib
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import stat
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
STAGE_ROOT = TOOLS_DIR.parent

TOOL_NAME = "verisubnet-v34-sarif-and-patch-exporter"
TOOL_VERSION = "3.4.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPO_INFO_URI = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
DOCS_BASE_URI = f"{REPO_INFO_URI}/blob/main/README_V34_DTAO_AND_EMISSIONS.md"

SEVERITY_RANK: Dict[str, int] = {
    "NONE": 0,
    "LOW": 1,
    "MODERATE": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}
CWE_RE = re.compile(r"^CWE-[1-9][0-9]*$")
SEC_SEV_RE = re.compile(r"^(?:10\.0|[0-9]\.[0-9])$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _load_sibling_tool(module_name: str, filename: str) -> Any:
    path = TOOLS_DIR / filename
    spec = importlib.util.spec_from_file_location(module_name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load sibling tool: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


v30_aud = _load_sibling_tool("verisubnet_v30_aud_for_v34", "verisubnet_v30_gov_slippage_epistula_auditor.py")
v31_aud = _load_sibling_tool("verisubnet_v31_aud_for_v34", "verisubnet_v31_dtao_amm_and_extrinsic_auditor.py")
v32_aud = _load_sibling_tool("verisubnet_v32_aud_for_v34", "verisubnet_v32_hotkey_childkey_dereg_auditor.py")
v33_aud = _load_sibling_tool("verisubnet_v33_aud_for_v34", "verisubnet_v33_crv3_senate_proxy_wcopy_auditor.py")
v33_sarif = _load_sibling_tool("verisubnet_v33_sarif_for_v34", "verisubnet_v33_sarif_and_patch_exporter.py")
v34_aud = _load_sibling_tool("verisubnet_v34_aud_for_sarif", "verisubnet_v34_dtao_and_emissions_auditor.py")


class VeriSubnetV34SarifError(ValueError):
    """Fail-closed V3.4 SARIF/patch exporter error (CLI exit 2)."""


class OnceStoreAction(argparse.Action):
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
            raise VeriSubnetV34SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, values)


class OnceStoreTrueAction(argparse.Action):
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
            raise VeriSubnetV34SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV34SarifError(message)


def build_v34_42rule_catalog() -> List[Dict[str, Any]]:
    base37 = v33_sarif.build_v33_37rule_catalog()
    rules: List[Dict[str, Any]] = []
    for r in base37:
        copied = json.loads(json.dumps(r))
        rid = str(copied["id"])
        copied["helpUri"] = f"{DOCS_BASE_URI}#{rid.lower()}"
        rules.append(copied)

    new_v34_rules: List[Dict[str, Any]] = [
        {
            "id": "VS-V34-001",
            "name": "DtaoPoolLiquiditySnipingFrontRunAndCommitWindowLock",
            "shortDescription": {"text": "dTAO add_stake_limit omits limit_price enforcement, exceeds 100 bps snipe slippage, allows partial fills, skips >= 2-block commit window, or accepts < 20,000 TAO pools."},
            "fullDescription": {
                "text": "Detects Bittensor dTAO pool stake-entry routines exposed to liquidity sniping and front-run sandwich attacks where add_stake_limit price bounds are disabled, slippage exceeds 100 bps, partial fills are permitted, same-block entry lacks a >= 2-block commit window, or shallow pools (< 20,000 TAO) are unguarded, plus Finney >= 450 bps 1,000-TAO impact pools."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v34-001",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.5",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-362", "bittensor", "dtao", "liquidity-sniping"],
                "cwe": "CWE-362",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V34-002",
            "name": "AlphaStakeUnwindingSlippageDrainAndReserveKInvariant",
            "shortDescription": {"text": "Alpha remove_stake_limit omits price floor, skips post-unwind k_after>=k_before invariant, allows > 1500 bps reserve shock, < 360-block cooldown, or > 1000 bps tempo share."},
            "fullDescription": {
                "text": "Detects Bittensor dTAO alpha-stake unwinding routines vulnerable to whale slippage drains and constant-product rounding leaks where remove_stake_limit floors are disabled, post-swap k-invariant checks are omitted, single unwinds exceed 1500 bps of alpha reserves, cooldowns drop below 360 blocks, or per-tempo unwind quotas exceed 1000 bps, plus Finney >= 2000 bps Top-1 unwind shock subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v34-002",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.4",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-682", "bittensor", "alpha-unwind", "k-invariant"],
                "cwe": "CWE-682",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V34-003",
            "name": "ColdkeySwapScheduleTimelockAndMultisigQuorumHijack",
            "shortDescription": {"text": "schedule_swap_coldkey allows < 36000-block timelock, < 2-of-N multisig quorum, missing quorum proof, unfrozen stake during arbitration, or proxy-initiated coldkey swaps."},
            "fullDescription": {
                "text": "Detects Bittensor schedule_swap_coldkey handlers vulnerable to coldkey takeover where the 5-day (>= 36,000-block) timelock is shortened, multisig quorum falls below 2-of-N or omits proof verification, stake transfers remain unfrozen during the timelock window, or proxy delegates can schedule coldkey swaps, plus Finney >= 1M direct-Alpha or >= 85% Top-1 takeover blast-radius subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v34-003",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.5",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-269", "bittensor", "coldkey-swap", "timelock"],
                "cwe": "CWE-269",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V34-004",
            "name": "NeuronWeightSetBriberyCommitRevealBypassAndCopyCollusion",
            "shortDescription": {"text": "Validator set_weights bypasses commit_weights, permits > 1500 bps PoI bribe divergence, > 9000 bps copy-weight cosine, < 256-bit salt, or omits [500..2500] bps bribe slash."},
            "fullDescription": {
                "text": "Detects Bittensor neuron weight-setting handlers exposed to off-chain miner bribery and copy-weighting collusion where direct set_weights bypasses commit_weights, PoI benchmark divergence exceeds 1500 bps, peer copy-weighting cosine exceeds 9000 bps, commit salt entropy falls below 256 bits, or bribed validator slashing is disabled, plus Finney >= 85% Top-2 collusion subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v34-004",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "8.8",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-345", "bittensor", "weight-bribery", "commit-weights"],
                "cwe": "CWE-345",
                "verisubnet_severity": "HIGH",
            },
        },
        {
            "id": "VS-V34-005",
            "name": "CrossSubnetRootAlphaEmissionsManipulationAndStaleTempoCheckpoint",
            "shortDescription": {"text": "Cross-subnet emission router uses spot price instead of EMA, allows > 360-block stale tempo checkpoints, > 1800 bps root prop, > 500 bps epoch swing, or nonzero checkpoint drift."},
            "fullDescription": {
                "text": "Detects Bittensor cross-subnet root/alpha emission schedulers vulnerable to spot-price manipulation and stale tempo checkpoint exploits where EMA pricing is disabled, tempo checkpoints exceed 360 blocks in age, root emission proportion exceeds 1800 bps, single-epoch swings exceed 500 bps, or exact 0 rao checkpoint reconciliation is skipped, plus Finney >= 50x root-leverage or extended-tempo subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v34-005",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "8.7",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-682", "bittensor", "cross-subnet-emissions", "tempo-checkpoint"],
                "cwe": "CWE-682",
                "verisubnet_severity": "HIGH",
            },
        },
    ]
    rules.extend(new_v34_rules)
    return rules


def _make_fingerprint(rule_id: str, uri: str, line: int, key: str) -> str:
    return hashlib.sha256(f"{rule_id}|{uri}|{line}|{key}".encode("ascii")).hexdigest()


def _make_sarif_envelope(rules: List[Dict[str, Any]], results: List[Dict[str, Any]], run_props: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VeriSubnet",
                        "semanticVersion": TOOL_VERSION,
                        "informationUri": REPO_INFO_URI,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": run_props,
            }
        ],
    }


def _validate_artifact_uri(artifact_uri: str) -> str:
    if not isinstance(artifact_uri, str) or not artifact_uri.strip():
        raise VeriSubnetV34SarifError("artifact_uri must be a non-empty relative ASCII path")
    if "\x00" in artifact_uri or "\n" in artifact_uri or "\r" in artifact_uri:
        raise VeriSubnetV34SarifError("artifact_uri contains forbidden control characters")
    if not artifact_uri.isascii():
        raise VeriSubnetV34SarifError("artifact_uri must be pure ASCII")
    if artifact_uri.startswith(("/", "\\")) or ":" in artifact_uri or "\\" in artifact_uri:
        raise VeriSubnetV34SarifError(f"artifact_uri must be a relative POSIX path: {artifact_uri}")
    parts = artifact_uri.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise VeriSubnetV34SarifError(f"unsafe path segment in artifact_uri: {artifact_uri}")
    lowered = artifact_uri.lower()
    for tok in v34_aud.RESTRICTED_OUTPUT_TOKENS:
        if tok in lowered:
            raise VeriSubnetV34SarifError(f"restricted token '{tok}' blocked in artifact_uri: {artifact_uri}")
    return artifact_uri


def validate_safe_scan_dir(raw_dir: str) -> pathlib.Path:
    if not isinstance(raw_dir, str) or not raw_dir.strip():
        raise VeriSubnetV34SarifError("--scan-dir must be a non-empty directory path")
    if "\x00" in raw_dir or "\n" in raw_dir or "\r" in raw_dir:
        raise VeriSubnetV34SarifError("--scan-dir contains forbidden control characters")
    collapsed = v34_aud.collapse_leading_slashes(raw_dir)
    if v34_aud.is_protected_system_path(collapsed):
        raise VeriSubnetV34SarifError("--scan-dir inside protected system prefix rejected")
    p = pathlib.Path(collapsed)
    if ".." in p.parts:
        raise VeriSubnetV34SarifError("--scan-dir traversal '..' rejected")
    try:
        v34_aud.check_no_symlink_components(p, "--scan-dir")
    except v34_aud.VeriSubnetV34AuditError as exc:
        raise VeriSubnetV34SarifError(str(exc)) from exc
    resolved = p.resolve()
    if v34_aud.is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV34SarifError("--scan-dir inside protected system prefix rejected")
    if not resolved.is_dir():
        raise VeriSubnetV34SarifError(f"--scan-dir is not an existing directory: {raw_dir}")
    for dp, dns, fns in os.walk(resolved, followlinks=False):
        dpath = pathlib.Path(dp)
        for dn in dns:
            sub = dpath / dn
            if stat.S_ISLNK(os.lstat(str(sub)).st_mode):
                raise VeriSubnetV34SarifError(f"symlink directory rejected inside --scan-dir: {sub.name}")
        for fn in fns:
            fp = dpath / fn
            if stat.S_ISLNK(os.lstat(str(fp)).st_mode):
                raise VeriSubnetV34SarifError(f"symlink file rejected inside --scan-dir: {fp.name}")
    return resolved


def build_v34_finney_42rule_sarif(
    snapshot_path: pathlib.Path,
    v28_delta_path: pathlib.Path,
    v29_report_path: pathlib.Path,
    v30_report: Mapping[str, Any],
    v31_report: Mapping[str, Any],
    v32_report: Mapping[str, Any],
    v33_report: Mapping[str, Any],
    v34_report: Mapping[str, Any],
    artifact_uri: str = "benchmarks/finney_block_9803883_live_snapshot.json",
) -> Dict[str, Any]:
    artifact_uri = _validate_artifact_uri(artifact_uri)
    v33_doc = v33_sarif.build_v33_finney_37rule_sarif(
        snapshot_path, v28_delta_path, v29_report_path,
        v30_report, v31_report, v32_report, v33_report,
        artifact_uri=artifact_uri,
    )
    v33_results = v33_doc["runs"][0]["results"]
    rules42 = build_v34_42rule_catalog()
    rule_idx = {str(r["id"]): idx for idx, r in enumerate(rules42)}

    results: List[Dict[str, Any]] = []
    for res in v33_results:
        copied = json.loads(json.dumps(res))
        copied["ruleIndex"] = rule_idx[str(copied["ruleId"])]
        results.append(copied)

    # Suite 1 (VS-V34-001): Finney shallow-pool dTAO add_stake_limit sniping exposure
    for sub in v34_report["suite_1_dtao_liquidity_sniping"]["finney_snipe_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        imp_bps = int(sub["probe_1000tao_snipe_impact_bps"])
        tao_rao = int(sub["subnet_tao_pool_rao"])
        line = 8100 + sn
        results.append({
            "ruleId": "VS-V34-001",
            "ruleIndex": rule_idx["VS-V34-001"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) holds {v34_aud.format_rao_as_tao(tao_rao)} TAO pool depth "
                    f"with {imp_bps} bps 1,000-TAO add_stake_limit impact (>= 450 bps), exposing liquidity sniping and front-run "
                    "sandwiches; enforce limit_price, <= 100 bps snipe slippage, reject partial fills, and >= 2-block commit window."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V34-001", artifact_uri, line, f"sn{sn}_dtao_snipe")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-362", "netuid": sn},
        })

    # Suite 2 (VS-V34-002): Finney >= 2000 bps Top-1 alpha-stake unwinding reserve shock
    for sub in v34_report["suite_2_alpha_stake_unwinding"]["finney_whale_unwind_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        shock_bps = int(sub["top1_unwind_reserve_shock_bps"])
        t1_alpha = int(sub["top1_direct_alpha_stake_rao"])
        line = 8200 + sn
        results.append({
            "ruleId": "VS-V34-002",
            "ruleIndex": rule_idx["VS-V34-002"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) Top-1 validator holds {v34_aud.format_rao_as_tao(t1_alpha)} direct Alpha "
                    f"({shock_bps} bps >= 2000 bps single-block unwind reserve shock), exposing remove_stake_limit slippage drain; "
                    "enforce remove_stake_limit floor, post-unwind k_after>=k_before invariant, <= 1500 bps ratio cap, and >= 360-block cooldown."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V34-002", artifact_uri, line, f"sn{sn}_alpha_unwind")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-682", "netuid": sn},
        })

    # Suite 3 (VS-V34-003): Finney >= 1M Alpha / >= 85% Top-1 coldkey-swap takeover blast radius
    for sub in v34_report["suite_3_coldkey_swap_timelock_hijack"]["finney_swap_hijack_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        top1_bps = int(sub["top1_stake_share_bps"])
        t1_alpha = int(sub["top1_direct_alpha_stake_rao"])
        reason = str(sub["exposure_reason"])
        line = 8300 + sn
        results.append({
            "ruleId": "VS-V34-003",
            "ruleIndex": rule_idx["VS-V34-003"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) exhibits high coldkey-swap hijack blast radius "
                    f"({reason}: top1_share={top1_bps} bps, top1_alpha={v34_aud.format_rao_as_tao(t1_alpha)} Alpha); "
                    "enforce >= 36,000-block schedule_swap_coldkey timelock, >= 2-of-N multisig proof, stake freeze, and block proxy swaps."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V34-003", artifact_uri, line, f"sn{sn}_swap_timelock")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-269", "netuid": sn},
        })

    # Suite 4 (VS-V34-004): Finney >= 85% Top-2 neuron weight-set bribery & copy-weighting collusion surface
    for sub in v34_report["suite_4_weight_bribery_and_collusion"]["finney_bribe_collusion_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        top2_bps = int(sub["top2_stake_share_bps"])
        vp = int(sub["validator_permit_count"])
        line = 8400 + sn
        results.append({
            "ruleId": "VS-V34-004",
            "ruleIndex": rule_idx["VS-V34-004"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) Top-2 validators control {top2_bps} bps StakeWeight (>= 8500 bps "
                    f"across {vp} permits), amplifying neuron weight-set bribery and copy-weighting collusion; enforce commit_weights "
                    "before set_weights, <= 1500 bps PoI divergence, <= 9000 bps copy cosine, >= 256-bit salt, and [500..2500] bps slash."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V34-004", artifact_uri, line, f"sn{sn}_weight_bribery")},
            "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-345", "netuid": sn},
        })

    # Suite 5 (VS-V34-005): Finney >= 50x root-leverage / extended-tempo cross-subnet emission checkpoint surface
    for sub in v34_report["suite_5_cross_subnet_emissions_checkpoint"]["finney_emissions_checkpoint_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tempo = int(sub["tempo_blocks"])
        rl_bps = int(sub["root_to_pool_leverage_bps"])
        reason = str(sub["exposure_reason"])
        line = 8500 + sn
        results.append({
            "ruleId": "VS-V34-005",
            "ruleIndex": rule_idx["VS-V34-005"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) exposes cross-subnet root/alpha emission distortion "
                    f"({reason}: tempo={tempo} blocks, root_leverage={rl_bps} bps); enforce EMA cross-subnet pricing, "
                    "<= 360-block tempo checkpoint freshness, <= 1800 bps root prop, <= 500 bps epoch delta, and 0 rao checkpoint drift."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V34-005", artifact_uri, line, f"sn{sn}_emissions_checkpoint")},
            "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-682", "netuid": sn},
        })

    run_props = {
        "schema": "verisubnet_v34_finney_42rule_sarif_v1",
        "scope": "LOCAL_SIMULATION_BENCHMARK",
        "finney_block_number": v34_aud.FINNEY_T1_BLOCK_NUMBER,
        "finney_snapshot_sha256": v34_aud.FINNEY_T1_SNAPSHOT_SHA256,
        "v34_deterministic_core_sha256": str(v34_report["deterministic_core_sha256"]),
        "rules_count": len(rules42),
        "results_count": len(results),
        "v33_preserved_results": len(v33_results),
        "v34_added_results": len(results) - len(v33_results),
    }
    return _make_sarif_envelope(rules42, results, run_props)


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _eval_default_literal(d_node: ast.expr) -> Tuple[bool, Any]:
    if isinstance(d_node, ast.Constant):
        return True, d_node.value
    if (
        isinstance(d_node, ast.UnaryOp)
        and isinstance(d_node.op, (ast.USub, ast.UAdd))
        and isinstance(d_node.operand, ast.Constant)
        and isinstance(d_node.operand.value, (int, float))
        and not isinstance(d_node.operand.value, bool)
    ):
        num = d_node.operand.value
        return True, (-num if isinstance(d_node.op, ast.USub) else +num)
    return False, None


def _extract_fn_defaults(fn_node: ast.AST) -> Dict[str, Tuple[ast.expr, Any]]:
    out: Dict[str, Tuple[ast.expr, Any]] = {}
    if not isinstance(fn_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return out
    pos_args = list(getattr(fn_node.args, "posonlyargs", [])) + list(fn_node.args.args)
    defs = list(fn_node.args.defaults)
    offset = len(pos_args) - len(defs)
    for i, d_node in enumerate(defs):
        arg_name = pos_args[offset + i].arg
        ok, val = _eval_default_literal(d_node)
        if ok:
            out[arg_name] = (d_node, val)
    for kw_arg, kw_def in zip(fn_node.args.kwonlyargs, fn_node.args.kw_defaults):
        if kw_def is not None:
            ok, val = _eval_default_literal(kw_def)
            if ok:
                out[kw_arg.arg] = (kw_def, val)
    return out


def _patch_named_default(
    lines: List[str],
    file_line_edits: Dict[int, str],
    arg_name: str,
    val_node: ast.expr,
    safe_rhs: str,
    allow_bool: bool = False,
) -> Tuple[int, str]:
    ln = val_node.lineno
    cur = file_line_edits.get(ln, lines[ln - 1])
    val_pat = r"(?:True|False|[+-]?\d[\d_]*)" if allow_bool else r"[+-]?\d[\d_]*"
    named_rx = rf"(\b{re.escape(arg_name)}\b[^=,)]*?=\s*){val_pat}"
    patched, n_sub = re.subn(named_rx, rf"\g<1>{safe_rhs}", cur, count=1)
    if n_sub == 0:
        patched = re.sub(rf"=\s*{val_pat}", f"= {safe_rhs}", cur, count=1)
    file_line_edits[ln] = patched
    return ln, patched


def _make_line_range_fix(rel_uri: str, start_line: int, end_line: int, old_lines: List[str], new_lines: List[str], desc: str) -> Dict[str, Any]:
    return {
        "description": {"text": desc},
        "artifactChanges": [
            {
                "artifactLocation": {"uri": rel_uri},
                "replacements": [
                    {
                        "deletedRegion": {
                            "startLine": start_line,
                            "startColumn": 1,
                            "endLine": end_line,
                            "endColumn": len(old_lines[end_line - 1]) + 1 if end_line <= len(old_lines) else 1,
                        },
                        "insertedContent": {"text": "\n".join(new_lines)},
                    }
                ],
            }
        ],
    }


def _build_line_replacement(lines: List[str], edits: List[Tuple[int, str]]) -> Tuple[int, int, List[str]]:
    sorted_edits = sorted(edits, key=lambda x: x[0])
    s_ln = sorted_edits[0][0]
    e_ln = sorted_edits[-1][0]
    edit_map = dict(sorted_edits)
    new_block = [edit_map.get(ln, lines[ln - 1]) for ln in range(s_ln, e_ln + 1)]
    return s_ln, e_ln, new_block


def scan_subnet_directory_v34(scan_dir: pathlib.Path) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
    rules42 = build_v34_42rule_catalog()
    rule_idx = {str(r["id"]): i for i, r in enumerate(rules42)}
    results: List[Dict[str, Any]] = []
    patch_chunks: List[str] = []
    files_scanned = 0
    files_patched = 0
    hunks_emitted = 0

    py_files = sorted(
        p for p in scan_dir.rglob("*.py")
        if p.is_file() and "__pycache__" not in p.parts
    )
    for fp in py_files:
        files_scanned += 1
        rel_uri = fp.relative_to(scan_dir).as_posix()
        raw_text = fp.read_text(encoding="ascii")
        lines = raw_text.splitlines()
        try:
            tree = ast.parse(raw_text, filename=rel_uri)
        except SyntaxError as exc:
            raise VeriSubnetV34SarifError(f"syntax error in {rel_uri}: {exc}") from exc

        file_line_edits: Dict[int, str] = {}

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            defs = _extract_fn_defaults(node)

            # Rule 1: VS-V34-001 (dTAO Pool Liquidity Sniping / add_stake_limit Front-Run)
            if {
                "enforce_add_stake_limit_price",
                "max_snipe_slippage_bps",
                "reject_partial_snipe_fill",
                "min_entry_commit_window_blocks",
                "min_pool_tao_depth_rao",
            }.issubset(defs.keys()):
                lp_node, lp_val = defs["enforce_add_stake_limit_price"]
                ms_node, ms_val = defs["max_snipe_slippage_bps"]
                pf_node, pf_val = defs["reject_partial_snipe_fill"]
                cw_node, cw_val = defs["min_entry_commit_window_blocks"]
                dp_node, dp_val = defs["min_pool_tao_depth_rao"]
                bad = (
                    (lp_val is not True)
                    or (not _is_strict_int(ms_val) or ms_val <= 0 or ms_val > v34_aud.V34_MAX_SNIPE_SLIPPAGE_BPS)
                    or (pf_val is not True)
                    or (not _is_strict_int(cw_val) or cw_val < v34_aud.V34_MIN_ENTRY_COMMIT_WINDOW_BLOCKS)
                    or (not _is_strict_int(dp_val) or dp_val < v34_aud.V34_MIN_POOL_TAO_DEPTH_RAO)
                )
                if bad:
                    edit_map_rule: Dict[int, str] = {}
                    for aname, anode, safe_v in (
                        ("enforce_add_stake_limit_price", lp_node, "True"),
                        ("max_snipe_slippage_bps", ms_node, "100"),
                        ("reject_partial_snipe_fill", pf_node, "True"),
                        ("min_entry_commit_window_blocks", cw_node, "2"),
                        ("min_pool_tao_depth_rao", dp_node, "20000000000000"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce add_stake_limit price, <= 100 bps snipe slippage, reject partial fills, >= 2-block commit window, and >= 20,000 TAO pool depth in {node.name} (VS-V34-001).",
                    )
                    results.append({
                        "ruleId": "VS-V34-001",
                        "ruleIndex": rule_idx["VS-V34-001"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` exposes dTAO add_stake_limit liquidity sniping without limit_price, slippage cap, commit window, or pool depth lock."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V34-001", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-362"},
                    })

            # Rule 2: VS-V34-002 (Alpha-Stake Unwinding Slippage Drain & Reserve k-Invariant)
            if {
                "enforce_remove_stake_limit_floor",
                "verify_post_unwind_k_invariant",
                "max_unwind_reserve_ratio_bps",
                "min_unwind_cooldown_blocks",
                "max_tempo_unwind_share_bps",
            }.issubset(defs.keys()):
                fl_node, fl_val = defs["enforce_remove_stake_limit_floor"]
                vk_node, vk_val = defs["verify_post_unwind_k_invariant"]
                rr_node, rr_val = defs["max_unwind_reserve_ratio_bps"]
                cd_node, cd_val = defs["min_unwind_cooldown_blocks"]
                ts_node, ts_val = defs["max_tempo_unwind_share_bps"]
                bad = (
                    (fl_val is not True)
                    or (vk_val is not True)
                    or (not _is_strict_int(rr_val) or rr_val <= 0 or rr_val > v34_aud.V34_MAX_UNWIND_RESERVE_RATIO_BPS)
                    or (not _is_strict_int(cd_val) or cd_val < v34_aud.V34_MIN_UNWIND_COOLDOWN_BLOCKS)
                    or (not _is_strict_int(ts_val) or ts_val <= 0 or ts_val > v34_aud.V34_MAX_TEMPO_UNWIND_SHARE_BPS)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("enforce_remove_stake_limit_floor", fl_node, "True"),
                        ("verify_post_unwind_k_invariant", vk_node, "True"),
                        ("max_unwind_reserve_ratio_bps", rr_node, "1500"),
                        ("min_unwind_cooldown_blocks", cd_node, "360"),
                        ("max_tempo_unwind_share_bps", ts_node, "1000"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce remove_stake_limit floor, post-unwind k_after>=k_before invariant, <= 1500 bps reserve ratio cap, >= 360-block cooldown, and <= 1000 bps tempo unwind cap in {node.name} (VS-V34-002).",
                    )
                    results.append({
                        "ruleId": "VS-V34-002",
                        "ruleIndex": rule_idx["VS-V34-002"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` allows unguarded alpha-stake unwinding slippage drain, k-invariant bypass, or rapid split unwinds."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V34-002", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-682"},
                    })

            # Rule 3: VS-V34-003 (Coldkey-Swap Schedule Timelock & Multisig Quorum Hijack)
            if {
                "min_swap_schedule_timelock_blocks",
                "min_swap_multisig_quorum",
                "require_swap_multisig_quorum_proof",
                "freeze_stake_during_swap_timelock",
                "block_proxy_initiated_coldkey_swap",
            }.issubset(defs.keys()):
                tl_node, tl_val = defs["min_swap_schedule_timelock_blocks"]
                mq_node, mq_val = defs["min_swap_multisig_quorum"]
                qp_node, qp_val = defs["require_swap_multisig_quorum_proof"]
                fz_node, fz_val = defs["freeze_stake_during_swap_timelock"]
                bp_node, bp_val = defs["block_proxy_initiated_coldkey_swap"]
                bad = (
                    (not _is_strict_int(tl_val) or tl_val < v34_aud.V34_MIN_SWAP_TIMELOCK_BLOCKS)
                    or (not _is_strict_int(mq_val) or mq_val < v34_aud.V34_MIN_SWAP_MULTISIG_QUORUM)
                    or (qp_val is not True)
                    or (fz_val is not True)
                    or (bp_val is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("min_swap_schedule_timelock_blocks", tl_node, "36000"),
                        ("min_swap_multisig_quorum", mq_node, "2"),
                        ("require_swap_multisig_quorum_proof", qp_node, "True"),
                        ("freeze_stake_during_swap_timelock", fz_node, "True"),
                        ("block_proxy_initiated_coldkey_swap", bp_node, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce >= 36000-block schedule_swap_coldkey timelock, >= 2-of-N multisig quorum proof, stake freeze, and block proxy swaps in {node.name} (VS-V34-003).",
                    )
                    results.append({
                        "ruleId": "VS-V34-003",
                        "ruleIndex": rule_idx["VS-V34-003"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits coldkey-swap hijack via shortened timelock, missing multisig quorum proof, unfrozen stake, or proxy delegate."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V34-003", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-269"},
                    })

            # Rule 4: VS-V34-004 (Neuron Weight-Set Bribery, Commit-Reveal Bypass & Copy-Weighting)
            if {
                "require_commit_weights_before_set",
                "max_bribe_weight_divergence_bps",
                "max_copy_weight_cosine_bps",
                "min_commit_salt_entropy_bits",
                "slash_bribed_validator_stake_bps",
            }.issubset(defs.keys()):
                cw_node, cw_val = defs["require_commit_weights_before_set"]
                dv_node, dv_val = defs["max_bribe_weight_divergence_bps"]
                cs_node, cs_val = defs["max_copy_weight_cosine_bps"]
                sb_node, sb_val = defs["min_commit_salt_entropy_bits"]
                sl_node, sl_val = defs["slash_bribed_validator_stake_bps"]
                bad = (
                    (cw_val is not True)
                    or (not _is_strict_int(dv_val) or dv_val <= 0 or dv_val > v34_aud.V34_MAX_BRIBE_DIVERGENCE_BPS)
                    or (not _is_strict_int(cs_val) or cs_val <= 0 or cs_val > v34_aud.V34_MAX_COPY_WEIGHT_COSINE_BPS)
                    or (not _is_strict_int(sb_val) or sb_val < v34_aud.V34_MIN_COMMIT_SALT_ENTROPY_BITS)
                    or (
                        not _is_strict_int(sl_val)
                        or sl_val < v34_aud.V34_MIN_BRIBE_SLASH_BPS
                        or sl_val > v34_aud.V34_MAX_BRIBE_SLASH_BPS
                    )
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("require_commit_weights_before_set", cw_node, "True"),
                        ("max_bribe_weight_divergence_bps", dv_node, "1500"),
                        ("max_copy_weight_cosine_bps", cs_node, "9000"),
                        ("min_commit_salt_entropy_bits", sb_node, "256"),
                        ("slash_bribed_validator_stake_bps", sl_node, "1000"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Require commit_weights before set_weights, <= 1500 bps PoI divergence, <= 9000 bps copy cosine, >= 256-bit salt, and 1000 bps bribe slash in {node.name} (VS-V34-004).",
                    )
                    results.append({
                        "ruleId": "VS-V34-004",
                        "ruleIndex": rule_idx["VS-V34-004"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits neuron weight-set bribery, commit_weights bypass, copy-weighting collusion, or weak commit salt entropy."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V34-004", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-345"},
                    })

            # Rule 5: VS-V34-005 (Cross-Subnet Root/Alpha Emissions Manipulation & Stale Tempo Checkpoint)
            if {
                "use_ema_cross_subnet_emission_price",
                "max_tempo_checkpoint_age_blocks",
                "max_root_emission_prop_bps",
                "max_epoch_emission_delta_bps",
                "enforce_zero_drift_checkpoint_rao",
            }.issubset(defs.keys()):
                em_node, em_val = defs["use_ema_cross_subnet_emission_price"]
                ag_node, ag_val = defs["max_tempo_checkpoint_age_blocks"]
                rp_node, rp_val = defs["max_root_emission_prop_bps"]
                dl_node, dl_val = defs["max_epoch_emission_delta_bps"]
                zd_node, zd_val = defs["enforce_zero_drift_checkpoint_rao"]
                bad = (
                    (em_val is not True)
                    or (not _is_strict_int(ag_val) or ag_val <= 0 or ag_val > v34_aud.V34_MAX_TEMPO_CHECKPOINT_AGE_BLOCKS)
                    or (not _is_strict_int(rp_val) or rp_val <= 0 or rp_val > v34_aud.V34_MAX_ROOT_EMISSION_PROP_BPS)
                    or (not _is_strict_int(dl_val) or dl_val <= 0 or dl_val > v34_aud.V34_MAX_EPOCH_EMISSION_DELTA_BPS)
                    or (zd_val is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("use_ema_cross_subnet_emission_price", em_node, "True"),
                        ("max_tempo_checkpoint_age_blocks", ag_node, "360"),
                        ("max_root_emission_prop_bps", rp_node, "1800"),
                        ("max_epoch_emission_delta_bps", dl_node, "500"),
                        ("enforce_zero_drift_checkpoint_rao", zd_node, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce EMA cross-subnet emission pricing, <= 360-block tempo checkpoint freshness, <= 1800 bps root prop, <= 500 bps epoch delta, and exact 0 rao checkpoint conservation in {node.name} (VS-V34-005).",
                    )
                    results.append({
                        "ruleId": "VS-V34-005",
                        "ruleIndex": rule_idx["VS-V34-005"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits cross-subnet root/alpha emission manipulation, stale tempo checkpoint replay, or unverified checkpoint rao drift."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V34-005", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-682"},
                    })

        if file_line_edits:
            new_lines = [file_line_edits.get(i + 1, ln) for i, ln in enumerate(lines)]
            diff_lines = list(
                difflib.unified_diff(
                    [ln + "\n" for ln in lines],
                    [ln + "\n" for ln in new_lines],
                    fromfile=f"a/{rel_uri}",
                    tofile=f"b/{rel_uri}",
                    n=3,
                )
            )
            if diff_lines:
                files_patched += 1
                hunks_emitted += sum(1 for dl in diff_lines if dl.startswith("@@ "))
                patch_chunks.append("".join(diff_lines))

    patch_text = "".join(patch_chunks)
    run_props = {
        "schema": "verisubnet_v34_static_autofix_42rule_sarif_v1",
        "rules_count": len(rules42),
        "results_count": len(results),
        "files_scanned": files_scanned,
        "files_patched": files_patched,
        "patch_hunks": hunks_emitted,
        "patch_sha256": hashlib.sha256(patch_text.encode("ascii")).hexdigest(),
    }
    sarif_doc = _make_sarif_envelope(rules42, results, run_props)
    meta = {
        "files_scanned": files_scanned,
        "total_findings": len(results),
        "fixes_emitted": sum(len(r.get("fixes", [])) for r in results),
        "files_patched": files_patched,
        "patch_hunks": hunks_emitted,
        "patch_sha256": run_props["patch_sha256"],
        "by_rule": {rid: sum(1 for r in results if r["ruleId"] == rid) for rid in sorted({r["ruleId"] for r in results})},
    }
    return sarif_doc, patch_text, meta


def validate_v34_sarif_doc(doc: Any, expected_rules: int = 42) -> Dict[str, Any]:
    if not isinstance(doc, Mapping):
        raise VeriSubnetV34SarifError("SARIF JSON root must be an object")
    if doc.get("version") != SARIF_VERSION or doc.get("$schema") != SARIF_SCHEMA_URI:
        raise VeriSubnetV34SarifError("SARIF version or $schema mismatch")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1 or not isinstance(runs[0], Mapping):
        raise VeriSubnetV34SarifError("SARIF must contain exactly 1 valid run object")
    run0 = runs[0]
    tool_obj = run0.get("tool")
    driver_obj = tool_obj.get("driver") if isinstance(tool_obj, Mapping) else None
    rules = driver_obj.get("rules") if isinstance(driver_obj, Mapping) else None
    if not isinstance(rules, list) or len(rules) != expected_rules:
        raise VeriSubnetV34SarifError(f"expected {expected_rules} SARIF rules, got {len(rules) if isinstance(rules, list) else 'invalid'}")
    rule_ids: Dict[str, int] = {}
    for idx, r in enumerate(rules):
        if not isinstance(r, Mapping):
            raise VeriSubnetV34SarifError(f"rule[{idx}] must be an object")
        rid = str(r.get("id", ""))
        if not rid or rid in rule_ids:
            raise VeriSubnetV34SarifError(f"duplicate or empty SARIF rule id: {rid}")
        props = r.get("properties", {})
        if not isinstance(props, Mapping):
            raise VeriSubnetV34SarifError(f"rule {rid} properties must be an object")
        if not CWE_RE.match(str(props.get("cwe", ""))):
            raise VeriSubnetV34SarifError(f"invalid CWE on rule {rid}")
        if not SEC_SEV_RE.match(str(props.get("security-severity", ""))):
            raise VeriSubnetV34SarifError(f"invalid security-severity on rule {rid}")
        huri = str(r.get("helpUri", ""))
        if not huri.endswith(f"#{rid.lower()}"):
            raise VeriSubnetV34SarifError(f"rule {rid} helpUri anchor mismatch: {huri}")
        rule_ids[rid] = idx

    results = run0.get("results")
    if not isinstance(results, list):
        raise VeriSubnetV34SarifError("SARIF results must be a list")
    sev_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    fixes_total = 0
    for i, res in enumerate(results):
        if not isinstance(res, Mapping):
            raise VeriSubnetV34SarifError(f"result[{i}] must be an object")
        rid = str(res.get("ruleId", ""))
        if rid not in rule_ids:
            raise VeriSubnetV34SarifError(f"result[{i}] unknown ruleId: {rid}")
        if res.get("ruleIndex") != rule_ids[rid]:
            raise VeriSubnetV34SarifError(f"result[{i}] ruleIndex mismatch for {rid}")
        pfp = res.get("partialFingerprints", {})
        fp = str(pfp.get("primaryLocationLineHash", "")) if isinstance(pfp, Mapping) else ""
        if not HEX64_RE.match(fp):
            raise VeriSubnetV34SarifError(f"result[{i}] invalid primaryLocationLineHash")
        rprops = rules[rule_ids[rid]].get("properties", {})
        res_props = res.get("properties", {})
        sev_raw = (
            (res_props.get("verisubnet_severity") if isinstance(res_props, Mapping) else None)
            or rprops.get("verisubnet_severity")
            or rprops.get("severity")
            or "MODERATE"
        )
        sev = str(sev_raw).upper()
        if sev in sev_counts:
            sev_counts[sev] += 1
        fixes = res.get("fixes", [])
        if isinstance(fixes, list):
            fixes_total += len(fixes)

    return {
        "ok": True,
        "status": "VERISUBNET_V34_SARIF_VALID",
        "rules_count": len(rules),
        "results_count": len(results),
        "fixes_total": fixes_total,
        "severity_counts": sev_counts,
        "sarif_sha256": v34_aud.sha256_bytes(v34_aud.canonical_json_bytes(doc)),
    }


def compute_gate_exit(
    results: Sequence[Mapping[str, Any]],
    fail_on: str,
    rules: Optional[Sequence[Mapping[str, Any]]] = None,
) -> int:
    thresh = SEVERITY_RANK.get(fail_on.upper())
    if thresh is None:
        raise VeriSubnetV34SarifError(f"invalid --fail-on threshold: {fail_on}")
    if thresh == 0:
        return 0
    rule_sev: Dict[str, str] = {}
    if rules is not None:
        for rl in rules:
            rid = str(rl.get("id", ""))
            rp = rl.get("properties", {})
            rsev = str(rp.get("verisubnet_severity") or rp.get("severity") or "MODERATE").upper()
            if rid:
                rule_sev[rid] = rsev
    for r in results:
        rp = r.get("properties", {})
        sev_raw = rp.get("verisubnet_severity") if isinstance(rp, Mapping) else None
        if not sev_raw:
            sev_raw = rule_sev.get(str(r.get("ruleId", "")), "MODERATE")
        sev = str(sev_raw).upper()
        if SEVERITY_RANK.get(sev, 0) >= thresh:
            return 1
    return 0


def build_parser() -> FailClosedArgumentParser:
    p = FailClosedArgumentParser(description="VeriSubnet V3.4 42-Rule SARIF 2.1.0 & Static Patch Exporter")
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version and exit 0")
    p.add_argument("--export-finney-sarif", action=OnceStoreTrueAction, help="Export 42-rule Finney SARIF 2.1.0")
    p.add_argument("--scan-dir", action=OnceStoreAction, default="", help="Static AST scan Bittensor subnet directory")
    p.add_argument("--validate-sarif", action=OnceStoreAction, default="", help="Validate an OASIS SARIF v2.1.0 JSON file")
    p.add_argument("--snapshot", action=OnceStoreAction, default=str(v34_aud.DEFAULT_T1_SNAPSHOT_PATH), help="Pinned Finney T1 snapshot JSON")
    p.add_argument("--v28-delta", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v28_finney_delta_mev_report.json"), help="Committed V2.8 delta report JSON")
    p.add_argument("--v29-report", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v29_dtao_crv2_extrinsic_report.json"), help="Committed V2.9 report JSON")
    p.add_argument("--out-sarif", action=OnceStoreAction, default="", help="Optional safe temp SARIF output path (outside stage root)")
    p.add_argument("--emit-patch", action=OnceStoreAction, default="", help="Optional safe temp RFC unified-diff patch path (outside stage root)")
    p.add_argument("--fail-on", action=OnceStoreAction, default="none", help="Gate threshold: critical|high|moderate|low|none")
    p.add_argument("--artifact-uri", action=OnceStoreAction, default="benchmarks/finney_block_9803883_live_snapshot.json", help="Safe relative artifactLocation.uri")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        v34_aud.enforce_zero_paid_gpu_env()
        args = build_parser().parse_args(argv)
        modes = sum(bool(x) for x in (args.version, args.export_finney_sarif, bool(args.scan_dir), bool(args.validate_sarif)))
        if modes != 1:
            raise VeriSubnetV34SarifError("exactly one mode required: --version, --export-finney-sarif, --scan-dir, or --validate-sarif")
        if args.fail_on.upper() not in SEVERITY_RANK:
            raise VeriSubnetV34SarifError(f"invalid --fail-on value: {args.fail_on}")
        if args.version:
            if args.out_sarif or args.emit_patch:
                raise VeriSubnetV34SarifError("--out-sarif/--emit-patch not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "rules": 42}, sort_keys=True))
            return 0

        out_sarif_p: Optional[pathlib.Path] = None
        if args.out_sarif:
            try:
                out_sarif_p = v34_aud.validate_safe_output_path(args.out_sarif, forbidden_roots=[STAGE_ROOT], label="--out-sarif")
            except v34_aud.VeriSubnetV34AuditError as exc:
                raise VeriSubnetV34SarifError(str(exc)) from exc

        emit_patch_p: Optional[pathlib.Path] = None
        if args.emit_patch:
            try:
                emit_patch_p = v34_aud.validate_safe_output_path(args.emit_patch, forbidden_roots=[STAGE_ROOT], label="--emit-patch")
            except v34_aud.VeriSubnetV34AuditError as exc:
                raise VeriSubnetV34SarifError(str(exc)) from exc

        if args.validate_sarif:
            if out_sarif_p or emit_patch_p:
                raise VeriSubnetV34SarifError("--out-sarif/--emit-patch not allowed with --validate-sarif")
            sp = v34_aud.validate_safe_input_file(args.validate_sarif, label="--validate-sarif")
            doc = json.loads(sp.read_text(encoding="ascii"))
            val = validate_v34_sarif_doc(doc, expected_rules=42)
            print(v34_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        if args.export_finney_sarif:
            if emit_patch_p:
                raise VeriSubnetV34SarifError("--emit-patch is only valid with --scan-dir")
            safe_uri = _validate_artifact_uri(args.artifact_uri)
            snap_p = v34_aud.validate_safe_input_file(args.snapshot, label="--snapshot")
            v28_p = v34_aud.validate_safe_input_file(args.v28_delta, label="--v28-delta")
            v29_p = v34_aud.validate_safe_input_file(args.v29_report, label="--v29-report")
            v30_rep = v30_aud.run_v30_audit(snap_p)
            v31_rep = v31_aud.run_v31_audit(snap_p)
            v32_rep = v32_aud.run_v32_audit(snap_p)
            v33_rep = v33_aud.run_v33_audit(snap_p)
            v34_rep = v34_aud.run_v34_audit(snap_p)
            sarif_doc = build_v34_finney_42rule_sarif(
                snap_p, v28_p, v29_p, v30_rep, v31_rep, v32_rep, v33_rep, v34_rep, artifact_uri=safe_uri
            )
            val = validate_v34_sarif_doc(sarif_doc, expected_rules=42)
            sarif_txt = v34_aud.canonical_json_bytes(sarif_doc).decode("ascii")
            if out_sarif_p is not None:
                v34_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
            print(v34_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = sarif_doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        # --scan-dir mode
        sdir = validate_safe_scan_dir(args.scan_dir)
        sarif_doc, patch_text, meta = scan_subnet_directory_v34(sdir)
        val = validate_v34_sarif_doc(sarif_doc, expected_rules=42)
        sarif_txt = v34_aud.canonical_json_bytes(sarif_doc).decode("ascii")
        if out_sarif_p is not None:
            v34_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
        if emit_patch_p is not None:
            v34_aud.atomic_write_ascii(emit_patch_p, patch_text, label="--emit-patch")
        out_obj = dict(meta)
        out_obj["sarif_validation"] = val
        print(v34_aud.canonical_json_bytes(out_obj).decode("ascii").strip())
        run0 = sarif_doc["runs"][0]
        return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])
    except (
        VeriSubnetV34SarifError,
        v34_aud.VeriSubnetV34AuditError,
        v33_aud.VeriSubnetV33AuditError,
        v33_sarif.VeriSubnetV33SarifError,
        v32_aud.VeriSubnetV32AuditError,
        v31_aud.VeriSubnetV31AuditError,
        v30_aud.VeriSubnetV30AuditError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as exc:
        print(f"VERISUBNET_V34_SARIF_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
