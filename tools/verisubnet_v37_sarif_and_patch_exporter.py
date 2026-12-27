#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V3.7 -- 57-Rule OASIS SARIF v2.1.0 Code Scanning Exporter,
Pure-AST Static Bittensor TAO-Flow/Mechanism Split, Root-Dividend/recycle_alpha,
Neuron-Pruning/registration_burn, hotkey_swap_schedule/childkey_take_rate &
Substrate multisig_call/ed25519_precompile/subnet_identity Scanner (SARIF results[].fixes[]),
and Deterministic RFC Unified-Diff `--emit-patch` Generator.

Extends the sealed V2.6..V3.6 52-rule catalog to 57 rules with 5 strictly zero-overlap rules:
  - VS-V37-001 (CRITICAL, 9.6, CWE-682): TAO-Flow / Multi-Mechanism (mechanism_id) Sub-Subnet Emission Split Hijack
  - VS-V37-002 (CRITICAL, 9.5, CWE-682): Root Dividend Claim & recycle_alpha Reserve Accounting Drain
  - VS-V37-003 (HIGH, 8.9, CWE-400): Neuron Pruning & registration_burn Immunity-Window / Burn-Cap Race
  - VS-V37-004 (CRITICAL, 9.4, CWE-269): hotkey_swap_schedule Cooldown & childkey_take_rate Ceiling Bypass
  - VS-V37-005 (CRITICAL, 9.6, CWE-347): Substrate multisig_call / ed25519_precompile Threshold Replay & subnet_identity Hijack

100% Pure Python 3.10+ standard library (zero third-party PyPI, zero socket/DNS,
zero ast.Assert, zero bare except, fail-closed exit code 2, Day-1 pre-lstat
leading-slash collapse, unwritable-parent fail-fast, and strict JSON Mapping root validation).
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

TOOL_NAME = "verisubnet-v37-sarif-and-patch-exporter"
TOOL_VERSION = "3.7.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPO_INFO_URI = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
DOCS_BASE_URI = f"{REPO_INFO_URI}/blob/main/README_V37_TAOFLOW_ROOT_PRUNE_SWAP_MSIG.md"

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


v30_aud = _load_sibling_tool("verisubnet_v30_aud_for_v37", "verisubnet_v30_gov_slippage_epistula_auditor.py")
v31_aud = _load_sibling_tool("verisubnet_v31_aud_for_v37", "verisubnet_v31_dtao_amm_and_extrinsic_auditor.py")
v32_aud = _load_sibling_tool("verisubnet_v32_aud_for_v37", "verisubnet_v32_hotkey_childkey_dereg_auditor.py")
v33_aud = _load_sibling_tool("verisubnet_v33_aud_for_v37", "verisubnet_v33_crv3_senate_proxy_wcopy_auditor.py")
v34_aud = _load_sibling_tool("verisubnet_v34_aud_for_v37", "verisubnet_v34_dtao_and_emissions_auditor.py")
v35_aud = _load_sibling_tool("verisubnet_v35_aud_for_v37", "verisubnet_v35_immunity_axon_and_take_auditor.py")
v36_aud = _load_sibling_tool("verisubnet_v36_aud_for_v37", "verisubnet_v36_evm_synapse_batch_lease_vpermit_auditor.py")
v36_sarif = _load_sibling_tool("verisubnet_v36_sarif_for_v37", "verisubnet_v36_sarif_and_patch_exporter.py")
v37_aud = _load_sibling_tool("verisubnet_v37_aud_for_sarif", "verisubnet_v37_taoflow_root_prune_swap_msig_auditor.py")


class VeriSubnetV37SarifError(ValueError):
    """Fail-closed V3.7 SARIF/patch exporter error (CLI exit 2)."""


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
            raise VeriSubnetV37SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV37SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV37SarifError(message)


def build_v37_57rule_catalog() -> List[Dict[str, Any]]:
    base52 = v36_sarif.build_v36_52rule_catalog()
    rules: List[Dict[str, Any]] = []
    for r in base52:
        copied = json.loads(json.dumps(r))
        rid = str(copied["id"])
        copied["helpUri"] = f"{DOCS_BASE_URI}#{rid.lower()}"
        rules.append(copied)

    new_v37_rules: List[Dict[str, Any]] = [
        {
            "id": "VS-V37-001",
            "name": "TaoFlowMultiMechanismSubSubnetEmissionSplitHijack",
            "shortDescription": {"text": "TAO-Flow multi-mechanism (mechanism_id) split omits u16=65535 sum check, <= 4 mechanism cap, >= 7200-block notice, domain sep, or <= 8000 bps cap."},
            "fullDescription": {
                "text": "Detects Bittensor TAO-Flow and multi-mechanism (mechanism_id) sub-subnet emission split handlers vulnerable to non-65535 u16 split drift, phantom sub-subnet bloat (> 4 mechanisms), zero-notice mid-tempo split rug-pulls, cross-mechanism weight replay, or unilateral > 8000 bps emission hijacks, plus high-TVL multi-validator Finney subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v37-001",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.6",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-682", "bittensor", "tao-flow", "mechanism-id"],
                "cwe": "CWE-682",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V37-002",
            "name": "RootDividendClaimAndRecycleAlphaReserveAccountingDrain",
            "shortDescription": {"text": "root_dividend claim & recycle_alpha handler omits RootClaimType lock, >= 0.1 TAO floor, exact burn reconciliation, <= 1000 bps cap, or monotonic cursor."},
            "fullDescription": {
                "text": "Detects Bittensor root_dividend claim and recycle_alpha reserve controllers permitting unsolicited forced Keep->Swap slippage drains, sub-0.1 TAO micro-claim spam, unreconciled recycle_alpha supply-conservation drift, > 1000 bps per-epoch supply-shock burns, or stale-cursor historical dividend replays, plus high direct-root-stake Finney subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v37-002",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.5",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-682", "bittensor", "root-dividend", "recycle-alpha"],
                "cwe": "CWE-682",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V37-003",
            "name": "NeuronPruningAndRegistrationBurnImmunityCapRace",
            "shortDescription": {"text": "neuron_pruning & registration_burn handler drops immune-UID shield, [0.1..100 TAO] burn clamp bounds, or <= 2 evictions/block rate cap."},
            "fullDescription": {
                "text": "Detects Subtensor neuron_pruning and registration_burn handlers allowing immune-UID premature eviction during pruning races, collapsed (< 0.1 TAO) or lockout (> 100 TAO) registration_burn bounds, or > 2 evictions per block wiping honest cohorts, plus low-utilization Finney subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v37-003",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "8.9",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-400", "bittensor", "neuron-pruning", "registration-burn"],
                "cwe": "CWE-400",
                "verisubnet_severity": "HIGH",
            },
        },
        {
            "id": "VS-V37-004",
            "name": "HotkeySwapScheduleCooldownAndChildkeyTakeRateCeilingBypass",
            "shortDescription": {"text": "hotkey_swap_schedule & childkey_take_rate handler weakens >= 7200-block cooldowns, coldkey auth, <= 1800 bps ceiling, or next-epoch activation."},
            "fullDescription": {
                "text": "Detects Bittensor hotkey_swap_schedule and childkey_take_rate controllers permitting rapid < 7200-block hotkey rotation evasion, non-coldkey swap authorization, > 1800 bps childkey_take_rate siphons, < 7200-block take oscillation, or retroactive mid-epoch dividend skimming, plus dominant-validator Finney subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v37-004",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.4",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-269", "bittensor", "hotkey-swap-schedule", "childkey-take-rate"],
                "cwe": "CWE-269",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V37-005",
            "name": "SubstrateMultisigCallEd25519PrecompileReplayAndSubnetIdentityHijack",
            "shortDescription": {"text": "multisig_call / ed25519_precompile / subnet_identity handler allows 1-of-N downgrade, timepoint replay, high-S malleability, or phishing URIs."},
            "fullDescription": {
                "text": "Detects Substrate multisig_call, ed25519_precompile, and subnet_identity handlers vulnerable to 1-of-N threshold downgrade, (height, index) timepoint replay, non-canonical S >= L ed25519 signature malleability, unauthorized non-owner subnet_identity overwrites, or javascript:/http: phishing URI injection, plus high-TVL Finney targets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v37-005",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.6",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-347", "bittensor", "multisig-call", "ed25519-precompile", "subnet-identity"],
                "cwe": "CWE-347",
                "verisubnet_severity": "CRITICAL",
            },
        },
    ]
    rules.extend(new_v37_rules)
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
        raise VeriSubnetV37SarifError("artifact_uri must be a non-empty relative ASCII path")
    if "\x00" in artifact_uri or "\n" in artifact_uri or "\r" in artifact_uri:
        raise VeriSubnetV37SarifError("artifact_uri contains forbidden control characters")
    if not artifact_uri.isascii():
        raise VeriSubnetV37SarifError("artifact_uri must be pure ASCII")
    if artifact_uri.startswith(("/", "\\")) or ":" in artifact_uri or "\\" in artifact_uri:
        raise VeriSubnetV37SarifError(f"artifact_uri must be a relative POSIX path: {artifact_uri}")
    parts = artifact_uri.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise VeriSubnetV37SarifError(f"unsafe path segment in artifact_uri: {artifact_uri}")
    lowered = artifact_uri.lower()
    for tok in v37_aud.RESTRICTED_OUTPUT_TOKENS:
        if tok in lowered:
            raise VeriSubnetV37SarifError(f"restricted token '{tok}' blocked in artifact_uri: {artifact_uri}")
    return artifact_uri


def validate_safe_scan_dir(raw_dir: str) -> pathlib.Path:
    if not isinstance(raw_dir, str) or not raw_dir.strip():
        raise VeriSubnetV37SarifError("--scan-dir must be a non-empty directory path")
    if raw_dir != raw_dir.strip():
        raise VeriSubnetV37SarifError("--scan-dir contains leading or trailing whitespace")
    if not raw_dir.isascii():
        raise VeriSubnetV37SarifError("--scan-dir must be pure ASCII")
    if "\x00" in raw_dir or "\n" in raw_dir or "\r" in raw_dir:
        raise VeriSubnetV37SarifError("--scan-dir contains forbidden control characters")
    collapsed = v37_aud.collapse_leading_slashes(raw_dir)
    if v37_aud.is_protected_system_path(collapsed):
        raise VeriSubnetV37SarifError("--scan-dir inside protected system prefix rejected")
    p = pathlib.Path(collapsed)
    if ".." in p.parts:
        raise VeriSubnetV37SarifError("--scan-dir traversal '..' rejected")
    try:
        v37_aud.check_no_symlink_components(p, "--scan-dir")
    except v37_aud.VeriSubnetV37AuditError as exc:
        raise VeriSubnetV37SarifError(str(exc)) from exc
    resolved = p.resolve()
    if v37_aud.is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV37SarifError("--scan-dir inside protected system prefix rejected")
    if not resolved.is_dir():
        raise VeriSubnetV37SarifError(f"--scan-dir is not an existing directory: {raw_dir}")
    for dp, dns, fns in os.walk(resolved, followlinks=False):
        dpath = pathlib.Path(dp)
        for dn in dns:
            sub = dpath / dn
            if stat.S_ISLNK(os.lstat(str(sub)).st_mode):
                raise VeriSubnetV37SarifError(f"symlink directory rejected inside --scan-dir: {sub.name}")
        for fn in fns:
            fp = dpath / fn
            if stat.S_ISLNK(os.lstat(str(fp)).st_mode):
                raise VeriSubnetV37SarifError(f"symlink file rejected inside --scan-dir: {fp.name}")
    return resolved


def build_v37_finney_57rule_sarif(
    snapshot_path: pathlib.Path,
    v28_delta_path: pathlib.Path,
    v29_report_path: pathlib.Path,
    v30_report: Mapping[str, Any],
    v31_report: Mapping[str, Any],
    v32_report: Mapping[str, Any],
    v33_report: Mapping[str, Any],
    v34_report: Mapping[str, Any],
    v35_report: Mapping[str, Any],
    v36_report: Mapping[str, Any],
    v37_report: Mapping[str, Any],
    artifact_uri: str = "benchmarks/finney_block_9803883_live_snapshot.json",
) -> Dict[str, Any]:
    artifact_uri = _validate_artifact_uri(artifact_uri)
    v36_doc = v36_sarif.build_v36_finney_52rule_sarif(
        snapshot_path, v28_delta_path, v29_report_path,
        v30_report, v31_report, v32_report, v33_report, v34_report, v35_report, v36_report,
        artifact_uri=artifact_uri,
    )
    v36_results = v36_doc["runs"][0]["results"]
    rules57 = build_v37_57rule_catalog()
    rule_idx = {str(r["id"]): idx for idx, r in enumerate(rules57)}

    results: List[Dict[str, Any]] = []
    for res in v36_results:
        copied = json.loads(json.dumps(res))
        copied["ruleIndex"] = rule_idx[str(copied["ruleId"])]
        results.append(copied)

    # Suite 1 (VS-V37-001): Finney TAO-Flow / Multi-Mechanism sub-subnet emission targets
    for sub in v37_report["suite_1_tao_flow_mechanism_split"]["finney_tao_flow_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_s = str(sub["subnet_tao_pool_tao_str"])
        permits = int(sub["validator_permit_count"])
        line = 10100 + sn
        results.append({
            "ruleId": "VS-V37-001",
            "ruleIndex": rule_idx["VS-V37-001"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) holds {tao_s} TAO pool TVL with {permits} validator permits; "
                    "TAO-Flow multi-mechanism (mechanism_id) sub-subnet splits must enforce u16=65535 sum conservation, "
                    "<= 4 mechanisms, >= 7200-block notice, mechanism_id weight domain separation, and <= 8000 bps single-mechanism cap."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V37-001", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-682", "netuid": sn},
        })

    # Suite 2 (VS-V37-002): Finney high direct-root-stake root_dividend & recycle_alpha targets
    for sub in v37_report["suite_2_root_dividend_recycle_alpha"]["finney_root_recycle_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        rt_s = str(sub["direct_root_tao_stake_tao_str"])
        line = 10200 + sn
        results.append({
            "ruleId": "VS-V37-002",
            "ruleIndex": rule_idx["VS-V37-002"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) aggregates {rt_s} TAO direct root stake across top validators; "
                    "root_dividend claims and recycle_alpha burns must enforce RootClaimType lock, >= 0.1 TAO claim floor, "
                    "exact 0-rao reserve reconciliation, <= 1000 bps per-epoch burn cap, and monotonic epoch cursors."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V37-002", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-682", "netuid": sn},
        })

    # Suite 3 (VS-V37-003): Finney low-utilization neuron_pruning & registration_burn race targets
    for sub in v37_report["suite_3_neuron_pruning_reg_burn"]["finney_pruning_burn_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        act = int(sub["active_neurons"])
        sub_n = int(sub["subnetwork_n"])
        line = 10300 + sn
        results.append({
            "ruleId": "VS-V37-003",
            "ruleIndex": rule_idx["VS-V37-003"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) has low utilization ({act}/{sub_n} active neurons), elevating "
                    "neuron_pruning and registration_burn cap race exposure; enforce immune-UID pruning shield, "
                    "[0.1..100 TAO] registration_burn bounds, and <= 2 evictions per block."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V37-003", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-400", "netuid": sn},
        })

    # Suite 4 (VS-V37-004): Finney dominant-validator hotkey_swap_schedule & childkey_take_rate targets
    for sub in v37_report["suite_4_hotkey_swap_childkey_take"]["finney_swap_take_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        top1 = int(sub["top1_share_bps"])
        line = 10400 + sn
        results.append({
            "ruleId": "VS-V37-004",
            "ruleIndex": rule_idx["VS-V37-004"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) has dominant top-1 validator share ({top1} bps); "
                    "hotkey_swap_schedule and childkey_take_rate updates must enforce >= 7200-block cooldowns, "
                    "owning coldkey authentication, <= 1800 bps take ceiling, and next-epoch activation."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V37-004", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-269", "netuid": sn},
        })

    # Suite 5 (VS-V37-005): Finney high-TVL multisig_call / ed25519_precompile / subnet_identity targets
    for sub in v37_report["suite_5_multisig_ed25519_identity"]["finney_multisig_identity_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_s = str(sub["subnet_tao_pool_tao_str"])
        line = 10500 + sn
        results.append({
            "ruleId": "VS-V37-005",
            "ruleIndex": rule_idx["VS-V37-005"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) secures {tao_s} TAO pool TVL; Substrate multisig_call, "
                    "ed25519_precompile, and subnet_identity handlers must enforce >= 2-of-N thresholds, timepoint nonce "
                    "locks, canonical S < L scalar checks, owner coldkey signing, and pure-ASCII HTTPS URI allowlists."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V37-005", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-347", "netuid": sn},
        })

    run_props = {
        "schema": "verisubnet_v37_finney_57rule_sarif_v1",
        "scope": "LOCAL_SIMULATION_BENCHMARK",
        "finney_block_number": v37_aud.FINNEY_T1_BLOCK_NUMBER,
        "finney_snapshot_sha256": v37_aud.FINNEY_T1_SNAPSHOT_SHA256,
        "v37_deterministic_core_sha256": str(v37_report["deterministic_core_sha256"]),
        "rules_count": len(rules57),
        "results_count": len(results),
        "v36_preserved_results": len(v36_results),
        "v37_added_results": len(results) - len(v36_results),
    }
    return _make_sarif_envelope(rules57, results, run_props)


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


def scan_subnet_directory_v37(scan_dir: pathlib.Path) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
    rules57 = build_v37_57rule_catalog()
    rule_idx = {str(r["id"]): i for i, r in enumerate(rules57)}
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
            raise VeriSubnetV37SarifError(f"syntax error in {rel_uri}: {exc}") from exc

        file_line_edits: Dict[int, str] = {}

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            defs = _extract_fn_defaults(node)

            # Rule 1: VS-V37-001 (TAO-Flow / Multi-Mechanism Sub-Subnet Emission Split)
            if {
                "enforce_mechanism_split_u16_sum_65535",
                "max_sub_subnet_mechanism_count",
                "min_tao_flow_split_notice_blocks",
                "enforce_mechanism_id_weight_domain_sep",
                "max_single_mechanism_emission_bps",
            }.issubset(defs.keys()):
                su_n, su_v = defs["enforce_mechanism_split_u16_sum_65535"]
                mc_n, mc_v = defs["max_sub_subnet_mechanism_count"]
                nb_n, nb_v = defs["min_tao_flow_split_notice_blocks"]
                ds_n, ds_v = defs["enforce_mechanism_id_weight_domain_sep"]
                mb_n, mb_v = defs["max_single_mechanism_emission_bps"]
                bad = (
                    (su_v is not True)
                    or (not _is_strict_int(mc_v) or mc_v <= 0 or mc_v > v37_aud.V37_MAX_SUB_SUBNET_MECHANISM_COUNT)
                    or (not _is_strict_int(nb_v) or nb_v < v37_aud.V37_MIN_TAO_FLOW_SPLIT_NOTICE_BLOCKS)
                    or (ds_v is not True)
                    or (not _is_strict_int(mb_v) or mb_v <= 0 or mb_v > v37_aud.V37_MAX_SINGLE_MECHANISM_EMISSION_BPS)
                )
                if bad:
                    edit_map_rule: Dict[int, str] = {}
                    for aname, anode, safe_v in (
                        ("enforce_mechanism_split_u16_sum_65535", su_n, "True"),
                        ("max_sub_subnet_mechanism_count", mc_n, "4"),
                        ("min_tao_flow_split_notice_blocks", nb_n, "7200"),
                        ("enforce_mechanism_id_weight_domain_sep", ds_n, "True"),
                        ("max_single_mechanism_emission_bps", mb_n, "8000"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce u16=65535 mechanism split conservation, <= 4 mechanisms, >= 7200-block notice, domain sep, and <= 8000 bps cap in {node.name} (VS-V37-001).",
                    )
                    results.append({
                        "ruleId": "VS-V37-001",
                        "ruleIndex": rule_idx["VS-V37-001"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` exposes TAO-Flow multi-mechanism (mechanism_id) sub-subnet emission split hijacking or u16 conservation drift."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V37-001", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-682"},
                    })

            # Rule 2: VS-V37-002 (Root Dividend Claim & recycle_alpha Reserve Accounting)
            if {
                "enforce_root_dividend_claim_type_lock",
                "min_root_dividend_claim_rao",
                "enforce_recycle_alpha_burn_reconciliation",
                "max_recycle_alpha_per_epoch_bps",
                "require_root_dividend_epoch_monotonic_cursor",
            }.issubset(defs.keys()):
                ct_n, ct_v = defs["enforce_root_dividend_claim_type_lock"]
                mc_n, mc_v = defs["min_root_dividend_claim_rao"]
                rb_n, rb_v = defs["enforce_recycle_alpha_burn_reconciliation"]
                mr_n, mr_v = defs["max_recycle_alpha_per_epoch_bps"]
                mo_n, mo_v = defs["require_root_dividend_epoch_monotonic_cursor"]
                bad = (
                    (ct_v is not True)
                    or (not _is_strict_int(mc_v) or mc_v < v37_aud.V37_MIN_ROOT_DIVIDEND_CLAIM_RAO)
                    or (rb_v is not True)
                    or (not _is_strict_int(mr_v) or mr_v <= 0 or mr_v > v37_aud.V37_MAX_RECYCLE_ALPHA_PER_EPOCH_BPS)
                    or (mo_v is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("enforce_root_dividend_claim_type_lock", ct_n, "True"),
                        ("min_root_dividend_claim_rao", mc_n, "100000000"),
                        ("enforce_recycle_alpha_burn_reconciliation", rb_n, "True"),
                        ("max_recycle_alpha_per_epoch_bps", mr_n, "1000"),
                        ("require_root_dividend_epoch_monotonic_cursor", mo_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce RootClaimType lock, >= 0.1 TAO claim floor, exact recycle_alpha reconciliation, <= 1000 bps cap, and monotonic cursor in {node.name} (VS-V37-002).",
                    )
                    results.append({
                        "ruleId": "VS-V37-002",
                        "ruleIndex": rule_idx["VS-V37-002"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits forced root_dividend swap drains, unreconciled recycle_alpha burns, or stale-cursor epoch replay."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V37-002", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-682"},
                    })

            # Rule 3: VS-V37-003 (Neuron Pruning & registration_burn Immunity / Cap Race)
            if {
                "enforce_neuron_pruning_immunity_shield",
                "enforce_registration_burn_cap_bounds",
                "min_registration_burn_floor_rao",
                "max_registration_burn_ceiling_rao",
                "max_neuron_pruning_evictions_per_block",
            }.issubset(defs.keys()):
                is_n, is_v = defs["enforce_neuron_pruning_immunity_shield"]
                cb_n, cb_v = defs["enforce_registration_burn_cap_bounds"]
                fl_n, fl_v = defs["min_registration_burn_floor_rao"]
                cl_n, cl_v = defs["max_registration_burn_ceiling_rao"]
                ev_n, ev_v = defs["max_neuron_pruning_evictions_per_block"]
                bad = (
                    (is_v is not True)
                    or (cb_v is not True)
                    or (not _is_strict_int(fl_v) or fl_v < v37_aud.V37_MIN_REGISTRATION_BURN_FLOOR_RAO)
                    or (not _is_strict_int(cl_v) or cl_v <= 0 or cl_v > v37_aud.V37_MAX_REGISTRATION_BURN_CEILING_RAO)
                    or (_is_strict_int(fl_v) and _is_strict_int(cl_v) and fl_v > cl_v)
                    or (not _is_strict_int(ev_v) or ev_v <= 0 or ev_v > v37_aud.V37_MAX_NEURON_PRUNING_EVICTIONS_PER_BLOCK)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("enforce_neuron_pruning_immunity_shield", is_n, "True"),
                        ("enforce_registration_burn_cap_bounds", cb_n, "True"),
                        ("min_registration_burn_floor_rao", fl_n, "100000000"),
                        ("max_registration_burn_ceiling_rao", cl_n, "100000000000"),
                        ("max_neuron_pruning_evictions_per_block", ev_n, "2"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce immune-UID pruning shield, [0.1..100 TAO] registration_burn bounds, and <= 2 evictions/block in {node.name} (VS-V37-003).",
                    )
                    results.append({
                        "ruleId": "VS-V37-003",
                        "ruleIndex": rule_idx["VS-V37-003"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits immune-UID neuron_pruning eviction races, uncapped registration_burn bounds, or eviction bursts."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V37-003", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-400"},
                    })

            # Rule 4: VS-V37-004 (hotkey_swap_schedule Cooldown & childkey_take_rate Ceiling)
            if {
                "min_hotkey_swap_schedule_cooldown_blocks",
                "require_hotkey_swap_schedule_coldkey_auth",
                "max_childkey_take_rate_bps",
                "min_childkey_take_rate_cooldown_blocks",
                "enforce_childkey_take_rate_effective_next_epoch",
            }.issubset(defs.keys()):
                sc_n, sc_v = defs["min_hotkey_swap_schedule_cooldown_blocks"]
                ca_n, ca_v = defs["require_hotkey_swap_schedule_coldkey_auth"]
                tk_n, tk_v = defs["max_childkey_take_rate_bps"]
                tc_n, tc_v = defs["min_childkey_take_rate_cooldown_blocks"]
                ne_n, ne_v = defs["enforce_childkey_take_rate_effective_next_epoch"]
                bad = (
                    (not _is_strict_int(sc_v) or sc_v < v37_aud.V37_MIN_HOTKEY_SWAP_SCHEDULE_COOLDOWN_BLOCKS)
                    or (ca_v is not True)
                    or (not _is_strict_int(tk_v) or tk_v < 0 or tk_v > v37_aud.V37_MAX_CHILDKEY_TAKE_RATE_BPS)
                    or (not _is_strict_int(tc_v) or tc_v < v37_aud.V37_MIN_CHILDKEY_TAKE_RATE_COOLDOWN_BLOCKS)
                    or (ne_v is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("min_hotkey_swap_schedule_cooldown_blocks", sc_n, "7200"),
                        ("require_hotkey_swap_schedule_coldkey_auth", ca_n, "True"),
                        ("max_childkey_take_rate_bps", tk_n, "1800"),
                        ("min_childkey_take_rate_cooldown_blocks", tc_n, "7200"),
                        ("enforce_childkey_take_rate_effective_next_epoch", ne_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce >= 7200-block hotkey_swap_schedule & childkey_take_rate cooldowns, coldkey auth, <= 1800 bps ceiling, and next-epoch activation in {node.name} (VS-V37-004).",
                    )
                    results.append({
                        "ruleId": "VS-V37-004",
                        "ruleIndex": rule_idx["VS-V37-004"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` weakens hotkey_swap_schedule cooldowns/coldkey auth or permits > 1800 bps retroactive childkey_take_rate skims."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V37-004", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-269"},
                    })

            # Rule 5: VS-V37-005 (Substrate multisig_call / ed25519_precompile & subnet_identity)
            if {
                "min_multisig_call_threshold",
                "enforce_multisig_call_timepoint_nonce_lock",
                "enforce_ed25519_precompile_canonical_s_check",
                "require_subnet_identity_owner_coldkey_sig",
                "enforce_subnet_identity_ascii_uri_allowlist",
            }.issubset(defs.keys()):
                th_n, th_v = defs["min_multisig_call_threshold"]
                tp_n, tp_v = defs["enforce_multisig_call_timepoint_nonce_lock"]
                ed_n, ed_v = defs["enforce_ed25519_precompile_canonical_s_check"]
                ow_n, ow_v = defs["require_subnet_identity_owner_coldkey_sig"]
                ur_n, ur_v = defs["enforce_subnet_identity_ascii_uri_allowlist"]
                bad = (
                    (not _is_strict_int(th_v) or th_v < v37_aud.V37_MIN_MULTISIG_CALL_THRESHOLD)
                    or (tp_v is not True)
                    or (ed_v is not True)
                    or (ow_v is not True)
                    or (ur_v is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("min_multisig_call_threshold", th_n, "2"),
                        ("enforce_multisig_call_timepoint_nonce_lock", tp_n, "True"),
                        ("enforce_ed25519_precompile_canonical_s_check", ed_n, "True"),
                        ("require_subnet_identity_owner_coldkey_sig", ow_n, "True"),
                        ("enforce_subnet_identity_ascii_uri_allowlist", ur_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce >= 2-of-N multisig_call threshold, timepoint nonce lock, canonical ed25519_precompile S < L check, owner coldkey sig, and HTTPS URI allowlist in {node.name} (VS-V37-005).",
                    )
                    results.append({
                        "ruleId": "VS-V37-005",
                        "ruleIndex": rule_idx["VS-V37-005"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` allows 1-of-N multisig_call downgrade, timepoint replay, malleable ed25519_precompile scalars, or phishing subnet_identity URIs."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V37-005", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-347"},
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
        "schema": "verisubnet_v37_static_autofix_57rule_sarif_v1",
        "rules_count": len(rules57),
        "results_count": len(results),
        "files_scanned": files_scanned,
        "files_patched": files_patched,
        "patch_hunks": hunks_emitted,
        "patch_sha256": hashlib.sha256(patch_text.encode("ascii")).hexdigest(),
    }
    sarif_doc = _make_sarif_envelope(rules57, results, run_props)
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


def validate_v37_sarif_doc(doc: Any, expected_rules: int = 57) -> Dict[str, Any]:
    if not isinstance(doc, Mapping):
        raise VeriSubnetV37SarifError("SARIF JSON root must be an object")
    if doc.get("version") != SARIF_VERSION or doc.get("$schema") != SARIF_SCHEMA_URI:
        raise VeriSubnetV37SarifError("SARIF version or $schema mismatch")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1 or not isinstance(runs[0], Mapping):
        raise VeriSubnetV37SarifError("SARIF must contain exactly 1 valid run object")
    run0 = runs[0]
    tool_obj = run0.get("tool")
    driver_obj = tool_obj.get("driver") if isinstance(tool_obj, Mapping) else None
    rules = driver_obj.get("rules") if isinstance(driver_obj, Mapping) else None
    if not isinstance(rules, list) or len(rules) != expected_rules:
        raise VeriSubnetV37SarifError(f"expected {expected_rules} SARIF rules, got {len(rules) if isinstance(rules, list) else 'invalid'}")
    rule_ids: Dict[str, int] = {}
    for idx, r in enumerate(rules):
        if not isinstance(r, Mapping):
            raise VeriSubnetV37SarifError(f"rule[{idx}] must be an object")
        rid = str(r.get("id", ""))
        if not rid or rid in rule_ids:
            raise VeriSubnetV37SarifError(f"duplicate or empty SARIF rule id: {rid}")
        props = r.get("properties", {})
        if not isinstance(props, Mapping):
            raise VeriSubnetV37SarifError(f"rule {rid} properties must be an object")
        if not CWE_RE.match(str(props.get("cwe", ""))):
            raise VeriSubnetV37SarifError(f"invalid CWE on rule {rid}")
        if not SEC_SEV_RE.match(str(props.get("security-severity", ""))):
            raise VeriSubnetV37SarifError(f"invalid security-severity on rule {rid}")
        huri = str(r.get("helpUri", ""))
        if not huri.endswith(f"#{rid.lower()}"):
            raise VeriSubnetV37SarifError(f"rule {rid} helpUri anchor mismatch: {huri}")
        rule_ids[rid] = idx

    results = run0.get("results")
    if not isinstance(results, list):
        raise VeriSubnetV37SarifError("SARIF results must be a list")
    sev_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    fixes_total = 0
    for i, res in enumerate(results):
        if not isinstance(res, Mapping):
            raise VeriSubnetV37SarifError(f"result[{i}] must be an object")
        rid = str(res.get("ruleId", ""))
        if rid not in rule_ids:
            raise VeriSubnetV37SarifError(f"result[{i}] unknown ruleId: {rid}")
        if res.get("ruleIndex") != rule_ids[rid]:
            raise VeriSubnetV37SarifError(f"result[{i}] ruleIndex mismatch for {rid}")
        pfp = res.get("partialFingerprints", {})
        fp = str(pfp.get("primaryLocationLineHash", "")) if isinstance(pfp, Mapping) else ""
        if not HEX64_RE.match(fp):
            raise VeriSubnetV37SarifError(f"result[{i}] invalid primaryLocationLineHash")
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
        "status": "VERISUBNET_V37_SARIF_VALID",
        "rules_count": len(rules),
        "results_count": len(results),
        "fixes_total": fixes_total,
        "severity_counts": sev_counts,
        "sarif_sha256": v37_aud.sha256_bytes(v37_aud.canonical_json_bytes(doc)),
    }


def compute_gate_exit(
    results: Sequence[Mapping[str, Any]],
    fail_on: str,
    rules: Optional[Sequence[Mapping[str, Any]]] = None,
) -> int:
    thresh = SEVERITY_RANK.get(fail_on.upper())
    if thresh is None:
        raise VeriSubnetV37SarifError(f"invalid --fail-on threshold: {fail_on}")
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
    p = FailClosedArgumentParser(description="VeriSubnet V3.7 57-Rule SARIF 2.1.0 & Static Patch Exporter")
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version and exit 0")
    p.add_argument("--export-finney-sarif", action=OnceStoreTrueAction, help="Export 57-rule Finney SARIF 2.1.0")
    p.add_argument("--scan-dir", action=OnceStoreAction, default=None, help="Static AST scan Bittensor subnet directory")
    p.add_argument("--validate-sarif", action=OnceStoreAction, default=None, help="Validate an OASIS SARIF v2.1.0 JSON file")
    p.add_argument("--snapshot", action=OnceStoreAction, default=str(v37_aud.DEFAULT_T1_SNAPSHOT_PATH), help="Pinned Finney T1 snapshot JSON")
    p.add_argument("--v28-delta", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v28_finney_delta_mev_report.json"), help="Committed V2.8 delta report JSON")
    p.add_argument("--v29-report", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v29_dtao_crv2_extrinsic_report.json"), help="Committed V2.9 report JSON")
    p.add_argument("--out-sarif", action=OnceStoreAction, default=None, help="Optional safe temp SARIF output path (outside stage root)")
    p.add_argument("--emit-patch", action=OnceStoreAction, default=None, help="Optional safe temp RFC unified-diff patch path (outside stage root)")
    p.add_argument("--fail-on", action=OnceStoreAction, default="none", help="Gate threshold: critical|high|moderate|low|none")
    p.add_argument("--artifact-uri", action=OnceStoreAction, default="benchmarks/finney_block_9803883_live_snapshot.json", help="Safe relative artifactLocation.uri")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        v37_aud.enforce_zero_paid_gpu_env()
        args = build_parser().parse_args(argv)
        modes = sum(
            bool(x)
            for x in (args.version, args.export_finney_sarif, args.scan_dir is not None, args.validate_sarif is not None)
        )
        if modes != 1:
            raise VeriSubnetV37SarifError("exactly one mode required: --version, --export-finney-sarif, --scan-dir, or --validate-sarif")
        if args.fail_on.upper() not in SEVERITY_RANK:
            raise VeriSubnetV37SarifError(f"invalid --fail-on value: {args.fail_on}")
        if args.version:
            if args.out_sarif is not None or args.emit_patch is not None:
                raise VeriSubnetV37SarifError("--out-sarif/--emit-patch not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "rules": 57}, sort_keys=True))
            return 0

        out_sarif_p: Optional[pathlib.Path] = None
        if args.out_sarif is not None:
            try:
                out_sarif_p = v37_aud.validate_safe_output_path(args.out_sarif, forbidden_roots=[STAGE_ROOT], label="--out-sarif")
            except v37_aud.VeriSubnetV37AuditError as exc:
                raise VeriSubnetV37SarifError(str(exc)) from exc

        emit_patch_p: Optional[pathlib.Path] = None
        if args.emit_patch is not None:
            try:
                emit_patch_p = v37_aud.validate_safe_output_path(args.emit_patch, forbidden_roots=[STAGE_ROOT], label="--emit-patch")
            except v37_aud.VeriSubnetV37AuditError as exc:
                raise VeriSubnetV37SarifError(str(exc)) from exc

        if args.validate_sarif is not None:
            if out_sarif_p or emit_patch_p:
                raise VeriSubnetV37SarifError("--out-sarif/--emit-patch not allowed with --validate-sarif")
            sp = v37_aud.validate_safe_input_file(args.validate_sarif, label="--validate-sarif")
            doc = json.loads(sp.read_text(encoding="ascii"))
            val = validate_v37_sarif_doc(doc, expected_rules=57)
            print(v37_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        if args.export_finney_sarif:
            if emit_patch_p:
                raise VeriSubnetV37SarifError("--emit-patch is only valid with --scan-dir")
            safe_uri = _validate_artifact_uri(args.artifact_uri)
            snap_p = v37_aud.validate_safe_input_file(args.snapshot, label="--snapshot")
            v28_p = v37_aud.validate_safe_input_file(args.v28_delta, label="--v28-delta")
            v29_p = v37_aud.validate_safe_input_file(args.v29_report, label="--v29-report")
            v30_rep = v30_aud.run_v30_audit(snap_p)
            v31_rep = v31_aud.run_v31_audit(snap_p)
            v32_rep = v32_aud.run_v32_audit(snap_p)
            v33_rep = v33_aud.run_v33_audit(snap_p)
            v34_rep = v34_aud.run_v34_audit(snap_p)
            v35_rep = v35_aud.run_v35_audit(snap_p)
            v36_rep = v36_aud.run_v36_audit(snap_p)
            v37_rep = v37_aud.run_v37_audit(snap_p)
            sarif_doc = build_v37_finney_57rule_sarif(
                snap_p, v28_p, v29_p,
                v30_rep, v31_rep, v32_rep, v33_rep, v34_rep, v35_rep, v36_rep, v37_rep,
                artifact_uri=safe_uri,
            )
            val = validate_v37_sarif_doc(sarif_doc, expected_rules=57)
            sarif_txt = v37_aud.canonical_json_bytes(sarif_doc).decode("ascii")
            if out_sarif_p is not None:
                v37_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
            print(v37_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = sarif_doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        # --scan-dir mode
        sdir = validate_safe_scan_dir(args.scan_dir)
        sarif_doc, patch_text, meta = scan_subnet_directory_v37(sdir)
        val = validate_v37_sarif_doc(sarif_doc, expected_rules=57)
        sarif_txt = v37_aud.canonical_json_bytes(sarif_doc).decode("ascii")
        if out_sarif_p is not None:
            v37_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
        if emit_patch_p is not None:
            v37_aud.atomic_write_ascii(emit_patch_p, patch_text, label="--emit-patch")
        out_obj = dict(meta)
        out_obj["sarif_validation"] = val
        print(v37_aud.canonical_json_bytes(out_obj).decode("ascii").strip())
        run0 = sarif_doc["runs"][0]
        return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])
    except (
        VeriSubnetV37SarifError,
        v37_aud.VeriSubnetV37AuditError,
        v36_aud.VeriSubnetV36AuditError,
        v36_sarif.VeriSubnetV36SarifError,
        v35_aud.VeriSubnetV35AuditError,
        v34_aud.VeriSubnetV34AuditError,
        v33_aud.VeriSubnetV33AuditError,
        v32_aud.VeriSubnetV32AuditError,
        v31_aud.VeriSubnetV31AuditError,
        v30_aud.VeriSubnetV30AuditError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as exc:
        print(f"VERISUBNET_V37_SARIF_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
