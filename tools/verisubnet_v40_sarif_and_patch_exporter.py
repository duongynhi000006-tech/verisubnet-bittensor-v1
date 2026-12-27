#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V4.0 -- 72-Rule OASIS SARIF v2.1.0 Code Scanning Exporter (Landmark 70+ Rules Milestone!),
Pure-AST Static Bittensor burn_alpha, pallet_commitments::set_commitment, admin_freeze_window,
pallet_safe_mode / pallet_tx_pause, and pallet_subtensor::root_register SN0 Scanner (SARIF
results[].fixes[]) & Deterministic RFC Unified-Diff `--emit-patch` Generator.

Extends the sealed V2.6..V3.9 67-rule catalog to 72 rules (333 Finney Mainnet findings!) with 5 zero-overlap rules:
  - VS-V40-001 (CRITICAL, 9.6, CWE-682): burn_alpha Owner Origin, Single-Burn Share Cap, Dust Floor, Solvency & 0-Rao Supply Conservation Bypass
  - VS-V40-002 (CRITICAL, 9.5, CWE-400): pallet_commitments::set_commitment Hotkey Origin, <= 128B MaxSpace, Deposit, Rate-Limit & Reveal Integrity Bypass
  - VS-V40-003 (CRITICAL, 9.5, CWE-362): admin_freeze_window Governance Sig, [10..120]-Block Bounds, Tempo-Boundary Lock & Batch Smuggle Bypass
  - VS-V40-004 (CRITICAL, 9.6, CWE-284): pallet_safe_mode & pallet_tx_pause Triumvirate Quorum, <= 7200-Block Cap, Deposit, Escape-Hatch & Re-Entry Cooldown Bypass
  - VS-V40-005 (HIGH, 8.9, CWE-285): root_register SN0 Coldkey Sig, >= 1000-TAO Floor, Lowest-Stake Eviction, Cooldown & 1-Slot Sybil Cap Bypass

100% Pure Python 3.10+ standard library (zero third-party PyPI, zero socket/DNS,
zero ast.Assert, zero bare except, fail-closed exit code 2, Day-1 pre-lstat
leading-slash collapse, explicit TMPDIR/TEMP/TMP env validation, unwritable-parent
fail-fast, and strict JSON Mapping root validation).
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

TOOL_NAME = "verisubnet-v40-sarif-and-patch-exporter"
TOOL_VERSION = "4.0.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPO_INFO_URI = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
DOCS_BASE_URI = f"{REPO_INFO_URI}/blob/main/README_V40_BURNALPHA_COMMIT_FREEZE_SAFEMODE_ROOTREG.md"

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


v30_aud = _load_sibling_tool("verisubnet_v30_aud_for_v40", "verisubnet_v30_gov_slippage_epistula_auditor.py")
v31_aud = _load_sibling_tool("verisubnet_v31_aud_for_v40", "verisubnet_v31_dtao_amm_and_extrinsic_auditor.py")
v32_aud = _load_sibling_tool("verisubnet_v32_aud_for_v40", "verisubnet_v32_hotkey_childkey_dereg_auditor.py")
v33_aud = _load_sibling_tool("verisubnet_v33_aud_for_v40", "verisubnet_v33_crv3_senate_proxy_wcopy_auditor.py")
v34_aud = _load_sibling_tool("verisubnet_v34_aud_for_v40", "verisubnet_v34_dtao_and_emissions_auditor.py")
v35_aud = _load_sibling_tool("verisubnet_v35_aud_for_v40", "verisubnet_v35_immunity_axon_and_take_auditor.py")
v36_aud = _load_sibling_tool("verisubnet_v36_aud_for_v40", "verisubnet_v36_evm_synapse_batch_lease_vpermit_auditor.py")
v37_aud = _load_sibling_tool("verisubnet_v37_aud_for_v40", "verisubnet_v37_taoflow_root_prune_swap_msig_auditor.py")
v38_aud = _load_sibling_tool("verisubnet_v38_aud_for_v40", "verisubnet_v38_xstake_pow_dissolve_hyper_evm_auditor.py")
v39_aud = _load_sibling_tool("verisubnet_v39_aud_for_v40", "verisubnet_v39_mevshield_clmm_evmassoc_autostake_ratelimit_auditor.py")
v39_sarif = _load_sibling_tool("verisubnet_v39_sarif_for_v40", "verisubnet_v39_sarif_and_patch_exporter.py")
v40_aud = _load_sibling_tool("verisubnet_v40_aud_for_sarif", "verisubnet_v40_burnalpha_commit_freeze_safemode_rootreg_auditor.py")


class VeriSubnetV40SarifError(ValueError):
    """Fail-closed V4.0 SARIF/patch exporter error (CLI exit 2)."""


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
            raise VeriSubnetV40SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV40SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV40SarifError(message)


def build_v40_72rule_catalog() -> List[Dict[str, Any]]:
    base67 = v39_sarif.build_v39_67rule_catalog()
    rules: List[Dict[str, Any]] = []
    for r in base67:
        copied = json.loads(json.dumps(r))
        rid = str(copied["id"])
        copied["helpUri"] = f"{DOCS_BASE_URI}#{rid.lower()}"
        rules.append(copied)

    new_v40_rules: List[Dict[str, Any]] = [
        {
            "id": "VS-V40-001",
            "name": "BurnAlphaDeflationShockSolvencyFloorAndSupplyConservationBypass",
            "shortDescription": {"text": "burn_alpha omits owner origin sig, <= 500 bps single-burn cap, >= 0.1 Alpha dust floor, >= 100 Alpha solvency floor, or 0-rao supply conservation."},
            "fullDescription": {
                "text": "Detects Bittensor pallet_subtensor::burn_alpha handlers vulnerable to unauthorized third-party alpha burns, > 500 bps single-block deflation shocks manipulating AMM spot price, sub-0.1 Alpha dust burn spam, post-burn solvency floor collapse below 100 Alpha, or supply accounting drift, plus deep alpha_out Finney targets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v40-001",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.6",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-682", "bittensor", "burn-alpha", "supply-conservation"],
                "cwe": "CWE-682",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V40-002",
            "name": "PalletCommitmentsMaxSpaceDepositRateLimitAndRevealSpoofBypass",
            "shortDescription": {"text": "pallet_commitments::set_commitment omits hotkey origin sig, <= 128B MaxSpace cap, >= 0.1 TAO deposit, [100..720] rate-limit, or reveal-block integrity."},
            "fullDescription": {
                "text": "Detects Bittensor pallet_commitments::set_commitment and timelocked reveal handlers vulnerable to spoofed hotkey overwrites, > 128-byte raw_fields on-chain state bloat, zero-deposit metadata spam, collapsed rate-limit griefing, or forged reveal timestamps enabling miner model plagiarism, plus high-value Finney targets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v40-002",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.5",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-400", "bittensor", "pallet-commitments", "set-commitment"],
                "cwe": "CWE-400",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V40-003",
            "name": "AdminFreezeWindowTempoBoundaryHyperparamFrontRunBypass",
            "shortDescription": {"text": "admin_freeze_window omits governance sig, [10..120]-block freeze bounds, tempo-boundary hyperparam lock, or nested batch smuggle rejection."},
            "fullDescription": {
                "text": "Detects Bittensor pallet_admin_utils::sudo_set_admin_freeze_window controllers vulnerable to unauthorized freeze-window collapse, last-block subnet owner hyperparameter front-running prior to tempo emission settlement, permanent > 120-block freeze DoS, or nested batch call smuggling across the freeze boundary."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v40-003",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.5",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-362", "bittensor", "admin-freeze-window", "tempo-lock"],
                "cwe": "CWE-362",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V40-004",
            "name": "SafeModeAndTxPauseCircuitBreakerDurationAndEscapeHatchBypass",
            "shortDescription": {"text": "pallet_safe_mode / pallet_tx_pause omits >= 3/5 Triumvirate quorum, [360..7200]-block duration cap, >= 100 TAO deposit, emergency unstake whitelist, or >= 360-block cooldown."},
            "fullDescription": {
                "text": "Detects Subtensor pallet_safe_mode and pallet_tx_pause emergency circuit-breaker controllers vulnerable to unauthorized single-signer chain halts, indefinite > 7200-block pauses, unbonded griefing, tx_pause lockouts blocking user emergency unstake escape hatches, or zero-cooldown rolling perpetual pause DoS."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v40-004",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.6",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-284", "bittensor", "safe-mode", "tx-pause"],
                "cwe": "CWE-284",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V40-005",
            "name": "RootRegisterTop64StakeFloorEvictionOrderAndSybilCapBypass",
            "shortDescription": {"text": "pallet_subtensor::root_register omits coldkey sig, >= 1000-TAO stake floor, lowest-stake eviction order, >= 360-block cooldown, or 1-slot-per-coldkey Sybil cap."},
            "fullDescription": {
                "text": "Detects Bittensor SN0 root_register Top-64 validator admission handlers vulnerable to unauthorized coldkey hijack, sub-1000 TAO zero-stake Senate admission, inverted eviction targeting high-stake Root validators, zero-cooldown Root slot churning, or multi-slot single-coldkey Senate Sybil takeover."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v40-005",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "8.9",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-285", "bittensor", "root-register", "sn0-root"],
                "cwe": "CWE-285",
                "verisubnet_severity": "HIGH",
            },
        },
    ]
    rules.extend(new_v40_rules)
    return rules


def _make_fingerprint(rule_id: str, uri: str, line: int, tag: str) -> str:
    return hashlib.sha256(f"{rule_id}|{uri}|{line}|{tag}".encode("ascii")).hexdigest()


def _make_sarif_envelope(rules: List[Dict[str, Any]], results: List[Dict[str, Any]], run_props: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VeriSubnet",
                        "version": TOOL_VERSION,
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
        raise VeriSubnetV40SarifError("artifact_uri must be a non-empty relative ASCII path")
    if "\x00" in artifact_uri or "\n" in artifact_uri or "\r" in artifact_uri:
        raise VeriSubnetV40SarifError("artifact_uri contains forbidden control characters")
    if not artifact_uri.isascii():
        raise VeriSubnetV40SarifError("artifact_uri must be pure ASCII")
    if artifact_uri.startswith(("/", "\\")) or ":" in artifact_uri or "\\" in artifact_uri:
        raise VeriSubnetV40SarifError(f"artifact_uri must be a relative POSIX path: {artifact_uri}")
    parts = artifact_uri.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise VeriSubnetV40SarifError(f"unsafe path segment in artifact_uri: {artifact_uri}")
    lowered = artifact_uri.lower()
    for tok in v40_aud.RESTRICTED_OUTPUT_TOKENS:
        if tok in lowered:
            raise VeriSubnetV40SarifError(f"restricted token '{tok}' blocked in artifact_uri: {artifact_uri}")
    return artifact_uri


def validate_safe_scan_dir(raw_dir: str) -> pathlib.Path:
    if not isinstance(raw_dir, str) or not raw_dir.strip():
        raise VeriSubnetV40SarifError("--scan-dir must be a non-empty directory path")
    if raw_dir != raw_dir.strip():
        raise VeriSubnetV40SarifError("--scan-dir contains leading or trailing whitespace")
    if not raw_dir.isascii():
        raise VeriSubnetV40SarifError("--scan-dir must be pure ASCII")
    if "\x00" in raw_dir or "\n" in raw_dir or "\r" in raw_dir:
        raise VeriSubnetV40SarifError("--scan-dir contains forbidden control characters")
    collapsed = v40_aud.collapse_leading_slashes(raw_dir)
    if v40_aud.is_protected_system_path(collapsed):
        raise VeriSubnetV40SarifError("--scan-dir inside protected system prefix rejected")
    p = pathlib.Path(collapsed)
    if ".." in p.parts:
        raise VeriSubnetV40SarifError("--scan-dir traversal '..' rejected")
    try:
        v40_aud.check_no_symlink_components(p, "--scan-dir")
    except v40_aud.VeriSubnetV40AuditError as exc:
        raise VeriSubnetV40SarifError(str(exc)) from exc
    resolved = p.resolve()
    if v40_aud.is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV40SarifError("--scan-dir inside protected system prefix rejected")
    if not resolved.is_dir():
        raise VeriSubnetV40SarifError(f"--scan-dir is not an existing directory: {raw_dir}")
    for dp, dns, fns in os.walk(resolved, followlinks=False):
        dpath = pathlib.Path(dp)
        for dn in dns:
            sub = dpath / dn
            if stat.S_ISLNK(os.lstat(str(sub)).st_mode):
                raise VeriSubnetV40SarifError(f"symlink directory rejected inside --scan-dir: {sub.name}")
        for fn in fns:
            fp = dpath / fn
            if stat.S_ISLNK(os.lstat(str(fp)).st_mode):
                raise VeriSubnetV40SarifError(f"symlink file rejected inside --scan-dir: {fp.name}")
    return resolved


def build_v40_finney_72rule_sarif(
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
    v38_report: Mapping[str, Any],
    v39_report: Mapping[str, Any],
    v40_report: Mapping[str, Any],
    artifact_uri: str = "benchmarks/finney_block_9803883_live_snapshot.json",
) -> Dict[str, Any]:
    artifact_uri = _validate_artifact_uri(artifact_uri)
    v39_doc = v39_sarif.build_v39_finney_67rule_sarif(
        snapshot_path, v28_delta_path, v29_report_path,
        v30_report, v31_report, v32_report, v33_report, v34_report, v35_report,
        v36_report, v37_report, v38_report, v39_report,
        artifact_uri=artifact_uri,
    )
    v39_results = v39_doc["runs"][0]["results"]
    rules72 = build_v40_72rule_catalog()
    rule_idx = {str(r["id"]): idx for idx, r in enumerate(rules72)}

    results: List[Dict[str, Any]] = []
    for res in v39_results:
        copied = json.loads(json.dumps(res))
        copied["ruleIndex"] = rule_idx[str(copied["ruleId"])]
        results.append(copied)

    # Suite 1 (VS-V40-001): Finney deep alpha_out burn_alpha targets
    for sub in v40_report["suite_1_burn_alpha_conservation"]["finney_burn_alpha_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_s = str(sub["subnet_tao_pool_tao_str"])
        aout_s = str(sub["subnet_alpha_out_tao_str"])
        line = 12100 + sn
        results.append({
            "ruleId": "VS-V40-001",
            "ruleIndex": rule_idx["VS-V40-001"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): deep alpha_out burn_alpha target "
                    f"(TAO pool={tao_s} TAO, alpha_out={aout_s} alpha) requires owner origin sig, "
                    "<= 500 bps single-burn cap, >= 0.1 Alpha dust floor, >= 100 Alpha solvency floor, and 0-rao conservation (VS-V40-001)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V40-001", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-682", "netuid": sn},
        })

    # Suite 2 (VS-V40-002): Finney high-value pallet_commitments targets
    for sub in v40_report["suite_2_pallet_commitments"]["finney_commitment_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_s = str(sub["subnet_tao_pool_tao_str"])
        act_n = int(sub["active_neurons"])
        line = 12200 + sn
        results.append({
            "ruleId": "VS-V40-002",
            "ruleIndex": rule_idx["VS-V40-002"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): high-value pallet_commitments target "
                    f"(TAO pool={tao_s} TAO, active_neurons={act_n}) requires hotkey origin sig, "
                    "<= 128B MaxSpace cap, >= 0.1 TAO deposit, [100..720] rate-limit, and reveal-block integrity (VS-V40-002)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V40-002", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-400", "netuid": sn},
        })

    # Suite 3 (VS-V40-003): Finney concentrated admin_freeze_window targets
    for sub in v40_report["suite_3_admin_freeze_window"]["finney_admin_freeze_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_s = str(sub["subnet_tao_pool_tao_str"])
        top1_bps = int(sub["top1_share_bps"])
        line = 12300 + sn
        results.append({
            "ruleId": "VS-V40-003",
            "ruleIndex": rule_idx["VS-V40-003"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): concentrated tempo-boundary admin_freeze_window target "
                    f"(top1={top1_bps} bps, TAO pool={tao_s} TAO) requires governance sig, [10..120]-block freeze bounds, "
                    "tempo-end hyperparam lock, and nested batch smuggle rejection (VS-V40-003)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V40-003", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-362", "netuid": sn},
        })

    # Suite 4 (VS-V40-004): Finney high-TVL safe_mode / tx_pause lockout targets
    for sub in v40_report["suite_4_safe_mode_and_tx_pause"]["finney_safe_mode_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_s = str(sub["subnet_tao_pool_tao_str"])
        line = 12400 + sn
        results.append({
            "ruleId": "VS-V40-004",
            "ruleIndex": rule_idx["VS-V40-004"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): high-TVL safe_mode / tx_pause lockout target "
                    f"(TAO pool={tao_s} TAO) requires >= 3/5 Triumvirate quorum, [360..7200]-block duration cap, "
                    ">= 100 TAO deposit, emergency unstake whitelist, and >= 360-block re-entry cooldown (VS-V40-004)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V40-004", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-284", "netuid": sn},
        })

    # Suite 5 (VS-V40-005): Finney non-standard validator cap / low-active SN0 root_register targets
    for sub in v40_report["suite_5_root_register_sn0"]["finney_root_register_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        max_v = int(sub["max_allowed_validators"])
        act_n = int(sub["active_neurons"])
        line = 12500 + sn
        results.append({
            "ruleId": "VS-V40-005",
            "ruleIndex": rule_idx["VS-V40-005"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): SN0 root_register admission exposure "
                    f"(max_allowed_validators={max_v}, active_neurons={act_n}) requires coldkey sig, >= 1000-TAO floor, "
                    "lowest-stake eviction order, >= 360-block cooldown, and 1-slot-per-coldkey Sybil cap (VS-V40-005)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V40-005", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-285", "netuid": sn},
        })

    run_props = {
        "schema": "verisubnet_v40_finney_72rule_sarif_v1",
        "scope": "LOCAL_SIMULATION_BENCHMARK",
        "finney_block_number": v40_aud.FINNEY_T1_BLOCK_NUMBER,
        "finney_snapshot_sha256": v40_aud.FINNEY_T1_SNAPSHOT_SHA256,
        "v40_deterministic_core_sha256": str(v40_report["deterministic_core_sha256"]),
        "rules_count": len(rules72),
        "results_count": len(results),
        "v39_preserved_results": len(v39_results),
        "v40_added_results": len(results) - len(v39_results),
    }
    return _make_sarif_envelope(rules72, results, run_props)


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


def scan_subnet_directory_v40(scan_dir: pathlib.Path) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
    rules72 = build_v40_72rule_catalog()
    rule_idx = {str(r["id"]): i for i, r in enumerate(rules72)}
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
            raise VeriSubnetV40SarifError(f"syntax error in {rel_uri}: {exc}") from exc

        file_line_edits: Dict[int, str] = {}

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            defs = _extract_fn_defaults(node)

            # Rule 1: VS-V40-001 (burn_alpha deflation burn & supply conservation)
            if {
                "require_burn_alpha_owner_origin_sig",
                "max_single_burn_alpha_share_bps",
                "min_burn_alpha_amount_rao",
                "min_post_burn_alpha_out_floor_rao",
                "enforce_burn_alpha_supply_conservation_rao",
            }.issubset(defs.keys()):
                os_n, os_v = defs["require_burn_alpha_owner_origin_sig"]
                ms_n, ms_v = defs["max_single_burn_alpha_share_bps"]
                ma_n, ma_v = defs["min_burn_alpha_amount_rao"]
                mf_n, mf_v = defs["min_post_burn_alpha_out_floor_rao"]
                ec_n, ec_v = defs["enforce_burn_alpha_supply_conservation_rao"]
                bad = (
                    (os_v is not True)
                    or (not _is_strict_int(ms_v) or ms_v <= 0 or ms_v > v40_aud.V40_MAX_SINGLE_BURN_ALPHA_SHARE_BPS)
                    or (not _is_strict_int(ma_v) or ma_v < v40_aud.V40_MIN_BURN_ALPHA_AMOUNT_RAO)
                    or (not _is_strict_int(mf_v) or mf_v < v40_aud.V40_MIN_POST_BURN_ALPHA_OUT_FLOOR_RAO)
                    or (ec_v is not True)
                )
                if bad:
                    edit_map_rule: Dict[int, str] = {}
                    for aname, anode, safe_v in (
                        ("require_burn_alpha_owner_origin_sig", os_n, "True"),
                        ("max_single_burn_alpha_share_bps", ms_n, "500"),
                        ("min_burn_alpha_amount_rao", ma_n, "100000000"),
                        ("min_post_burn_alpha_out_floor_rao", mf_n, "100000000000"),
                        ("enforce_burn_alpha_supply_conservation_rao", ec_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce burn_alpha owner origin sig, <= 500 bps cap, >= 0.1 Alpha dust floor, >= 100 Alpha solvency floor, and 0-rao conservation in {node.name} (VS-V40-001).",
                    )
                    results.append({
                        "ruleId": "VS-V40-001",
                        "ruleIndex": rule_idx["VS-V40-001"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` weakens burn_alpha origin auth, deflation share cap, dust/solvency floors, or supply conservation."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V40-001", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-682"},
                    })

            # Rule 2: VS-V40-002 (pallet_commitments::set_commitment)
            if {
                "require_commitment_hotkey_origin_sig",
                "max_commitment_raw_fields_bytes",
                "min_commitment_deposit_rao",
                "min_commitment_rate_limit_blocks",
                "enforce_commitment_reveal_block_integrity",
            }.issubset(defs.keys()):
                hk_n, hk_v = defs["require_commitment_hotkey_origin_sig"]
                mb_n, mb_v = defs["max_commitment_raw_fields_bytes"]
                md_n, md_v = defs["min_commitment_deposit_rao"]
                mr_n, mr_v = defs["min_commitment_rate_limit_blocks"]
                ri_n, ri_v = defs["enforce_commitment_reveal_block_integrity"]
                bad = (
                    (hk_v is not True)
                    or (not _is_strict_int(mb_v) or mb_v <= 0 or mb_v > v40_aud.V40_MAX_COMMITMENT_RAW_FIELDS_BYTES)
                    or (not _is_strict_int(md_v) or md_v < v40_aud.V40_MIN_COMMITMENT_DEPOSIT_RAO)
                    or (not _is_strict_int(mr_v) or mr_v < v40_aud.V40_MIN_COMMITMENT_RATE_LIMIT_BLOCKS or mr_v > v40_aud.V40_MAX_COMMITMENT_RATE_LIMIT_BLOCKS)
                    or (ri_v is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("require_commitment_hotkey_origin_sig", hk_n, "True"),
                        ("max_commitment_raw_fields_bytes", mb_n, "128"),
                        ("min_commitment_deposit_rao", md_n, "100000000"),
                        ("min_commitment_rate_limit_blocks", mr_n, "100"),
                        ("enforce_commitment_reveal_block_integrity", ri_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce pallet_commitments hotkey origin sig, <= 128B MaxSpace, >= 0.1 TAO deposit, [100..720] rate-limit, and reveal-block integrity in {node.name} (VS-V40-002).",
                    )
                    results.append({
                        "ruleId": "VS-V40-002",
                        "ruleIndex": rule_idx["VS-V40-002"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits spoofed commitments, > 128B state bloat, zero-deposit spam, or forged reveal timestamps."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V40-002", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-400"},
                    })

            # Rule 3: VS-V40-003 (admin_freeze_window tempo-boundary lock)
            if {
                "require_admin_freeze_governance_sig",
                "min_admin_freeze_window_blocks",
                "max_admin_freeze_window_blocks",
                "enforce_tempo_boundary_hyperparam_lock",
                "reject_freeze_window_bypass_via_batch",
            }.issubset(defs.keys()):
                gs_n, gs_v = defs["require_admin_freeze_governance_sig"]
                mn_n, mn_v = defs["min_admin_freeze_window_blocks"]
                mx_n, mx_v = defs["max_admin_freeze_window_blocks"]
                tl_n, tl_v = defs["enforce_tempo_boundary_hyperparam_lock"]
                rb_n, rb_v = defs["reject_freeze_window_bypass_via_batch"]
                bad = (
                    (gs_v is not True)
                    or (not _is_strict_int(mn_v) or mn_v < v40_aud.V40_MIN_ADMIN_FREEZE_WINDOW_BLOCKS or mn_v > v40_aud.V40_MAX_ADMIN_FREEZE_WINDOW_BLOCKS)
                    or (not _is_strict_int(mx_v) or mx_v > v40_aud.V40_MAX_ADMIN_FREEZE_WINDOW_BLOCKS or (_is_strict_int(mn_v) and mx_v < mn_v))
                    or (tl_v is not True)
                    or (rb_v is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("require_admin_freeze_governance_sig", gs_n, "True"),
                        ("min_admin_freeze_window_blocks", mn_n, "10"),
                        ("max_admin_freeze_window_blocks", mx_n, "120"),
                        ("enforce_tempo_boundary_hyperparam_lock", tl_n, "True"),
                        ("reject_freeze_window_bypass_via_batch", rb_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce admin_freeze_window governance sig, [10..120]-block bounds, tempo-end hyperparam lock, and batch smuggle rejection in {node.name} (VS-V40-003).",
                    )
                    results.append({
                        "ruleId": "VS-V40-003",
                        "ruleIndex": rule_idx["VS-V40-003"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` weakens admin_freeze_window bounds, tempo-boundary hyperparam locking, or batch smuggle protection."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V40-003", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-362"},
                    })

            # Rule 4: VS-V40-004 (pallet_safe_mode & pallet_tx_pause)
            if {
                "require_safe_mode_triumvirate_quorum_sig",
                "max_safe_mode_duration_blocks",
                "min_safe_mode_enter_deposit_rao",
                "whitelist_emergency_unstake_escape_hatch",
                "enforce_safe_mode_reentry_cooldown_blocks",
            }.issubset(defs.keys()):
                tq_n, tq_v = defs["require_safe_mode_triumvirate_quorum_sig"]
                md_n, md_v = defs["max_safe_mode_duration_blocks"]
                dp_n, dp_v = defs["min_safe_mode_enter_deposit_rao"]
                we_n, we_v = defs["whitelist_emergency_unstake_escape_hatch"]
                rc_n, rc_v = defs["enforce_safe_mode_reentry_cooldown_blocks"]
                bad = (
                    (tq_v is not True)
                    or (not _is_strict_int(md_v) or md_v < v40_aud.V40_MIN_SAFE_MODE_DURATION_BLOCKS or md_v > v40_aud.V40_MAX_SAFE_MODE_DURATION_BLOCKS)
                    or (not _is_strict_int(dp_v) or dp_v < v40_aud.V40_MIN_SAFE_MODE_ENTER_DEPOSIT_RAO)
                    or (we_v is not True)
                    or (not _is_strict_int(rc_v) or rc_v < v40_aud.V40_MIN_SAFE_MODE_REENTRY_COOLDOWN_BLOCKS)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("require_safe_mode_triumvirate_quorum_sig", tq_n, "True"),
                        ("max_safe_mode_duration_blocks", md_n, "7200"),
                        ("min_safe_mode_enter_deposit_rao", dp_n, "100000000000"),
                        ("whitelist_emergency_unstake_escape_hatch", we_n, "True"),
                        ("enforce_safe_mode_reentry_cooldown_blocks", rc_n, "360"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce Triumvirate quorum, <= 7200-block safe_mode cap, >= 100 TAO deposit, emergency unstake escape hatch, and >= 360-block cooldown in {node.name} (VS-V40-004).",
                    )
                    results.append({
                        "ruleId": "VS-V40-004",
                        "ruleIndex": rule_idx["VS-V40-004"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits unauthorized safe_mode halts, indefinite pause durations, escape-hatch lockouts, or rolling pauses."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V40-004", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-284"},
                    })

            # Rule 5: VS-V40-005 (pallet_subtensor::root_register SN0)
            if {
                "require_root_register_coldkey_sig",
                "min_root_register_stake_floor_rao",
                "enforce_root_lowest_stake_eviction_order",
                "min_root_register_cooldown_blocks",
                "max_root_slots_per_coldkey",
            }.issubset(defs.keys()):
                cs_n, cs_v = defs["require_root_register_coldkey_sig"]
                sf_n, sf_v = defs["min_root_register_stake_floor_rao"]
                ev_n, ev_v = defs["enforce_root_lowest_stake_eviction_order"]
                cd_n, cd_v = defs["min_root_register_cooldown_blocks"]
                ms_n, ms_v = defs["max_root_slots_per_coldkey"]
                bad = (
                    (cs_v is not True)
                    or (not _is_strict_int(sf_v) or sf_v < v40_aud.V40_MIN_ROOT_REGISTER_STAKE_FLOOR_RAO)
                    or (ev_v is not True)
                    or (not _is_strict_int(cd_v) or cd_v < v40_aud.V40_MIN_ROOT_REGISTER_COOLDOWN_BLOCKS)
                    or (not _is_strict_int(ms_v) or ms_v <= 0 or ms_v > v40_aud.V40_MAX_ROOT_SLOTS_PER_COLDKEY)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("require_root_register_coldkey_sig", cs_n, "True"),
                        ("min_root_register_stake_floor_rao", sf_n, "1000000000000"),
                        ("enforce_root_lowest_stake_eviction_order", ev_n, "True"),
                        ("min_root_register_cooldown_blocks", cd_n, "360"),
                        ("max_root_slots_per_coldkey", ms_n, "1"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce SN0 root_register coldkey sig, >= 1000-TAO floor, lowest-stake eviction, >= 360-block cooldown, and 1-slot-per-coldkey cap in {node.name} (VS-V40-005).",
                    )
                    results.append({
                        "ruleId": "VS-V40-005",
                        "ruleIndex": rule_idx["VS-V40-005"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits zero-stake Root admission, inverted eviction, churn cooldown bypass, or multi-slot Senate Sybil."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V40-005", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-285"},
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
        "schema": "verisubnet_v40_static_autofix_72rule_sarif_v1",
        "rules_count": len(rules72),
        "results_count": len(results),
        "files_scanned": files_scanned,
        "files_patched": files_patched,
        "patch_hunks": hunks_emitted,
        "patch_sha256": hashlib.sha256(patch_text.encode("ascii")).hexdigest(),
    }
    sarif_doc = _make_sarif_envelope(rules72, results, run_props)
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


def validate_v40_sarif_doc(doc: Any, expected_rules: int = 72) -> Dict[str, Any]:
    if not isinstance(doc, Mapping):
        raise VeriSubnetV40SarifError("SARIF JSON root must be an object")
    if doc.get("version") != SARIF_VERSION or doc.get("$schema") != SARIF_SCHEMA_URI:
        raise VeriSubnetV40SarifError("SARIF version or $schema mismatch")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1 or not isinstance(runs[0], Mapping):
        raise VeriSubnetV40SarifError("SARIF must contain exactly 1 valid run object")
    run0 = runs[0]
    tool_obj = run0.get("tool")
    driver_obj = tool_obj.get("driver") if isinstance(tool_obj, Mapping) else None
    rules = driver_obj.get("rules") if isinstance(driver_obj, Mapping) else None
    if not isinstance(rules, list) or len(rules) != expected_rules:
        raise VeriSubnetV40SarifError(f"expected {expected_rules} SARIF rules, got {len(rules) if isinstance(rules, list) else 'invalid'}")
    rule_ids: Dict[str, int] = {}
    for idx, r in enumerate(rules):
        if not isinstance(r, Mapping):
            raise VeriSubnetV40SarifError(f"rule[{idx}] must be an object")
        rid = str(r.get("id", ""))
        if not rid or rid in rule_ids:
            raise VeriSubnetV40SarifError(f"duplicate or empty SARIF rule id: {rid}")
        props = r.get("properties", {})
        if not isinstance(props, Mapping):
            raise VeriSubnetV40SarifError(f"rule {rid} properties must be an object")
        if not CWE_RE.match(str(props.get("cwe", ""))):
            raise VeriSubnetV40SarifError(f"invalid CWE on rule {rid}")
        if not SEC_SEV_RE.match(str(props.get("security-severity", ""))):
            raise VeriSubnetV40SarifError(f"invalid security-severity on rule {rid}")
        huri = str(r.get("helpUri", ""))
        if not huri.endswith(f"#{rid.lower()}"):
            raise VeriSubnetV40SarifError(f"rule {rid} helpUri anchor mismatch: {huri}")
        rule_ids[rid] = idx

    results = run0.get("results")
    if not isinstance(results, list):
        raise VeriSubnetV40SarifError("SARIF results must be a list")
    sev_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    fixes_total = 0
    for i, res in enumerate(results):
        if not isinstance(res, Mapping):
            raise VeriSubnetV40SarifError(f"result[{i}] must be an object")
        rid = str(res.get("ruleId", ""))
        if rid not in rule_ids:
            raise VeriSubnetV40SarifError(f"result[{i}] unknown ruleId: {rid}")
        if res.get("ruleIndex") != rule_ids[rid]:
            raise VeriSubnetV40SarifError(f"result[{i}] ruleIndex mismatch for {rid}")
        pfp = res.get("partialFingerprints", {})
        fp = str(pfp.get("primaryLocationLineHash", "")) if isinstance(pfp, Mapping) else ""
        if not HEX64_RE.match(fp):
            raise VeriSubnetV40SarifError(f"result[{i}] invalid primaryLocationLineHash")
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
        "status": "VERISUBNET_V40_SARIF_VALID",
        "rules_count": len(rules),
        "results_count": len(results),
        "fixes_total": fixes_total,
        "severity_counts": sev_counts,
        "sarif_sha256": v40_aud.sha256_bytes(v40_aud.canonical_json_bytes(doc)),
    }


def compute_gate_exit(
    results: Sequence[Mapping[str, Any]],
    fail_on: str,
    rules: Optional[Sequence[Mapping[str, Any]]] = None,
) -> int:
    thresh = SEVERITY_RANK.get(fail_on.upper())
    if thresh is None:
        raise VeriSubnetV40SarifError(f"invalid --fail-on threshold: {fail_on}")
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
    p = FailClosedArgumentParser(description="VeriSubnet V4.0 72-Rule SARIF 2.1.0 & Static Patch Exporter")
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version and exit 0")
    p.add_argument("--export-finney-sarif", action=OnceStoreTrueAction, help="Export 72-rule Finney SARIF 2.1.0")
    p.add_argument("--scan-dir", action=OnceStoreAction, default=None, help="Static AST scan Bittensor subnet directory")
    p.add_argument("--validate-sarif", action=OnceStoreAction, default=None, help="Validate an OASIS SARIF v2.1.0 JSON file")
    p.add_argument("--snapshot", action=OnceStoreAction, default=str(v40_aud.DEFAULT_T1_SNAPSHOT_PATH), help="Pinned Finney T1 snapshot JSON")
    p.add_argument("--v28-delta", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v28_finney_delta_mev_report.json"), help="Committed V2.8 delta report JSON")
    p.add_argument("--v29-report", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v29_dtao_crv2_extrinsic_report.json"), help="Committed V2.9 report JSON")
    p.add_argument("--out-sarif", action=OnceStoreAction, default=None, help="Optional safe temp SARIF output path (outside stage root)")
    p.add_argument("--emit-patch", action=OnceStoreAction, default=None, help="Optional safe temp RFC unified-diff patch path (outside stage root)")
    p.add_argument("--fail-on", action=OnceStoreAction, default="none", help="Gate threshold: critical|high|moderate|low|none")
    p.add_argument("--artifact-uri", action=OnceStoreAction, default="benchmarks/finney_block_9803883_live_snapshot.json", help="Safe relative artifactLocation.uri")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        v40_aud.enforce_zero_paid_gpu_env()
        v40_aud.enforce_safe_tmp_env()
        args = build_parser().parse_args(argv)
        modes = sum(
            bool(x)
            for x in (args.version, args.export_finney_sarif, args.scan_dir is not None, args.validate_sarif is not None)
        )
        if modes != 1:
            raise VeriSubnetV40SarifError("exactly one mode required: --version, --export-finney-sarif, --scan-dir, or --validate-sarif")
        if args.fail_on.upper() not in SEVERITY_RANK:
            raise VeriSubnetV40SarifError(f"invalid --fail-on value: {args.fail_on}")
        if args.version:
            if args.out_sarif is not None or args.emit_patch is not None:
                raise VeriSubnetV40SarifError("--out-sarif/--emit-patch not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "rules": 72}, sort_keys=True))
            return 0

        out_sarif_p: Optional[pathlib.Path] = None
        if args.out_sarif is not None:
            try:
                out_sarif_p = v40_aud.validate_safe_output_path(args.out_sarif, forbidden_roots=[STAGE_ROOT], label="--out-sarif")
            except v40_aud.VeriSubnetV40AuditError as exc:
                raise VeriSubnetV40SarifError(str(exc)) from exc

        emit_patch_p: Optional[pathlib.Path] = None
        if args.emit_patch is not None:
            try:
                emit_patch_p = v40_aud.validate_safe_output_path(args.emit_patch, forbidden_roots=[STAGE_ROOT], label="--emit-patch")
            except v40_aud.VeriSubnetV40AuditError as exc:
                raise VeriSubnetV40SarifError(str(exc)) from exc

        if args.validate_sarif is not None:
            if out_sarif_p or emit_patch_p:
                raise VeriSubnetV40SarifError("--out-sarif/--emit-patch not allowed with --validate-sarif")
            sp = v40_aud.validate_safe_input_file(args.validate_sarif, label="--validate-sarif")
            doc = json.loads(sp.read_text(encoding="ascii"))
            val = validate_v40_sarif_doc(doc, expected_rules=72)
            print(v40_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        if args.export_finney_sarif:
            if emit_patch_p:
                raise VeriSubnetV40SarifError("--emit-patch is only valid with --scan-dir")
            safe_uri = _validate_artifact_uri(args.artifact_uri)
            snap_p = v40_aud.validate_safe_input_file(args.snapshot, label="--snapshot")
            v28_p = v40_aud.validate_safe_input_file(args.v28_delta, label="--v28-delta")
            v29_p = v40_aud.validate_safe_input_file(args.v29_report, label="--v29-report")
            v30_rep = v30_aud.run_v30_audit(snap_p)
            v31_rep = v31_aud.run_v31_audit(snap_p)
            v32_rep = v32_aud.run_v32_audit(snap_p)
            v33_rep = v33_aud.run_v33_audit(snap_p)
            v34_rep = v34_aud.run_v34_audit(snap_p)
            v35_rep = v35_aud.run_v35_audit(snap_p)
            v36_rep = v36_aud.run_v36_audit(snap_p)
            v37_rep = v37_aud.run_v37_audit(snap_p)
            v38_rep = v38_aud.run_v38_audit(snap_p)
            v39_rep = v39_aud.run_v39_audit(snap_p)
            v40_rep = v40_aud.run_v40_audit(snap_p)
            sarif_doc = build_v40_finney_72rule_sarif(
                snap_p, v28_p, v29_p,
                v30_rep, v31_rep, v32_rep, v33_rep, v34_rep, v35_rep,
                v36_rep, v37_rep, v38_rep, v39_rep, v40_rep,
                artifact_uri=safe_uri,
            )
            val = validate_v40_sarif_doc(sarif_doc, expected_rules=72)
            sarif_txt = v40_aud.canonical_json_bytes(sarif_doc).decode("ascii")
            if out_sarif_p is not None:
                v40_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
            print(v40_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = sarif_doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        # --scan-dir mode
        sdir = validate_safe_scan_dir(args.scan_dir)
        sarif_doc, patch_text, meta = scan_subnet_directory_v40(sdir)
        val = validate_v40_sarif_doc(sarif_doc, expected_rules=72)
        sarif_txt = v40_aud.canonical_json_bytes(sarif_doc).decode("ascii")
        if out_sarif_p is not None:
            v40_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
        if emit_patch_p is not None:
            v40_aud.atomic_write_ascii(emit_patch_p, patch_text, label="--emit-patch")
        out_obj = dict(meta)
        out_obj["sarif_validation"] = val
        print(v40_aud.canonical_json_bytes(out_obj).decode("ascii").strip())
        run0 = sarif_doc["runs"][0]
        return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])
    except (
        VeriSubnetV40SarifError,
        v40_aud.VeriSubnetV40AuditError,
        v39_aud.VeriSubnetV39AuditError,
        v39_sarif.VeriSubnetV39SarifError,
        v38_aud.VeriSubnetV38AuditError,
        v37_aud.VeriSubnetV37AuditError,
        v36_aud.VeriSubnetV36AuditError,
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
        print(f"VERISUBNET_V40_SARIF_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
