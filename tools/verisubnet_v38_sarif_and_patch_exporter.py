#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V3.8 -- 62-Rule OASIS SARIF v2.1.0 Code Scanning Exporter,
Pure-AST Static Bittensor transfer_stake/swap_stake, pow_register, dissolve_network/set_subnet_locked,
Subnet Hyperparameters (weights_version_key/bonds_moving_avg/activity_cutoff), and
Subtensor EVM evm_withdraw/eth_chain_id/secp256k1-low-S/wei->rao Scanner (SARIF results[].fixes[]),
and Deterministic RFC Unified-Diff `--emit-patch` Generator.

Extends the sealed V2.6..V3.7 57-rule catalog to 62 rules (60+ Rules Milestone!) with 5 zero-overlap rules:
  - VS-V38-001 (CRITICAL, 9.6, CWE-284): transfer_stake / swap_stake Cross-Coldkey Slippage & Conservation Bypass
  - VS-V38-002 (CRITICAL, 9.5, CWE-682): pow_register Difficulty Floor, Nonce-Replay & Block-Rate Cap Bypass
  - VS-V38-003 (CRITICAL, 9.6, CWE-285): dissolve_network / set_subnet_locked Owner, Timelock & Refund Bypass
  - VS-V38-004 (HIGH, 8.9, CWE-400): weights_version_key / bonds_moving_avg / activity_cutoff Poisoning
  - VS-V38-005 (CRITICAL, 9.6, CWE-345): Subtensor EVM evm_withdraw / eth_chain_id EIP-155, Low-S & wei->rao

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

TOOL_NAME = "verisubnet-v38-sarif-and-patch-exporter"
TOOL_VERSION = "3.8.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPO_INFO_URI = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
DOCS_BASE_URI = f"{REPO_INFO_URI}/blob/main/README_V38_XSTAKE_POW_DISSOLVE_HYPER_EVM.md"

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


v30_aud = _load_sibling_tool("verisubnet_v30_aud_for_v38", "verisubnet_v30_gov_slippage_epistula_auditor.py")
v31_aud = _load_sibling_tool("verisubnet_v31_aud_for_v38", "verisubnet_v31_dtao_amm_and_extrinsic_auditor.py")
v32_aud = _load_sibling_tool("verisubnet_v32_aud_for_v38", "verisubnet_v32_hotkey_childkey_dereg_auditor.py")
v33_aud = _load_sibling_tool("verisubnet_v33_aud_for_v38", "verisubnet_v33_crv3_senate_proxy_wcopy_auditor.py")
v34_aud = _load_sibling_tool("verisubnet_v34_aud_for_v38", "verisubnet_v34_dtao_and_emissions_auditor.py")
v35_aud = _load_sibling_tool("verisubnet_v35_aud_for_v38", "verisubnet_v35_immunity_axon_and_take_auditor.py")
v36_aud = _load_sibling_tool("verisubnet_v36_aud_for_v38", "verisubnet_v36_evm_synapse_batch_lease_vpermit_auditor.py")
v37_aud = _load_sibling_tool("verisubnet_v37_aud_for_v38", "verisubnet_v37_taoflow_root_prune_swap_msig_auditor.py")
v37_sarif = _load_sibling_tool("verisubnet_v37_sarif_for_v38", "verisubnet_v37_sarif_and_patch_exporter.py")
v38_aud = _load_sibling_tool("verisubnet_v38_aud_for_sarif", "verisubnet_v38_xstake_pow_dissolve_hyper_evm_auditor.py")


class VeriSubnetV38SarifError(ValueError):
    """Fail-closed V3.8 SARIF/patch exporter error (CLI exit 2)."""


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
            raise VeriSubnetV38SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV38SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV38SarifError(message)


def build_v38_62rule_catalog() -> List[Dict[str, Any]]:
    base57 = v37_sarif.build_v37_57rule_catalog()
    rules: List[Dict[str, Any]] = []
    for r in base57:
        copied = json.loads(json.dumps(r))
        rid = str(copied["id"])
        copied["helpUri"] = f"{DOCS_BASE_URI}#{rid.lower()}"
        rules.append(copied)

    new_v38_rules: List[Dict[str, Any]] = [
        {
            "id": "VS-V38-001",
            "name": "TransferStakeAndSwapStakeCrossColdkeySlippageOriginBypass",
            "shortDescription": {"text": "transfer_stake / swap_stake omits origin coldkey sig, <= 300 bps slippage cap, >= 0.1 TAO output floor, or cross-subnet conservation."},
            "fullDescription": {
                "text": "Detects Bittensor Subtensor transfer_stake and swap_stake handlers vulnerable to unauthorized cross-coldkey origin transfers, unbounded > 300 bps swap_stake sandwich slippage drains, sub-0.1 TAO min-output floor collapse, or unreconciled cross-subnet stake migration accounting drift, plus high-liquidity Finney alpha-out subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v38-001",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.6",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-284", "bittensor", "transfer-stake", "swap-stake"],
                "cwe": "CWE-284",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V38-002",
            "name": "PowRegisterDifficultyNonceReplayAndRateCapBypass",
            "shortDescription": {"text": "pow_register omits >= 10^7 difficulty floor, nonce-replay lock, <= 3 regs/block cap, or exact 256-bit work-target verification."},
            "fullDescription": {
                "text": "Detects Bittensor Subtensor pow_register handlers allowing difficulty-floor collapse (< 10,000,000), reused PoW nonce seal replays across blocks/hotkeys, > 3 registrations/block Sybil waves, or unverified 256-bit work-target seals, plus elevated-slot or low-active Finney subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v38-002",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.5",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-682", "bittensor", "pow-register", "work-target"],
                "cwe": "CWE-682",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V38-003",
            "name": "DissolveNetworkAndSubnetLockedTimelockPoolRefundBypass",
            "shortDescription": {"text": "dissolve_network / set_subnet_locked omits owner coldkey sig, >= 7200-block timelock, >= 100 TAO lock deposit, or exact pool refund conservation."},
            "fullDescription": {
                "text": "Detects Bittensor Subtensor dissolve_network and set_subnet_locked handlers permitting unauthorized non-owner dissolution calls, < 7200-block instant rug-pull dissolutions, collapsed < 100 TAO subnet lock deposits, or unreconciled pro-rata pool refund drift, plus concentrated high-TVL Finney subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v38-003",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.6",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-285", "bittensor", "dissolve-network", "set-subnet-locked"],
                "cwe": "CWE-285",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V38-004",
            "name": "SubnetHyperparamWeightsVersionBondsAvgActivityCutoffPoisoning",
            "shortDescription": {"text": "Subnet hyperparam handler omits weights_version_key monotonicity, [500k..975k] bonds_moving_avg bounds, >= 360 activity_cutoff, or >= 360 cooldown."},
            "fullDescription": {
                "text": "Detects Bittensor Subtensor weights_version_key, bonds_moving_avg, and activity_cutoff controllers vulnerable to validator lockout jumps, frozen 100% bonds_moving_avg cartel lock-in, single-block activity_cutoff deactivation attacks, or zero-cooldown hyperparameter whiplash, plus non-standard tempo or high-Top3 Finney subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v38-004",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "8.9",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-400", "bittensor", "weights-version-key", "bonds-moving-avg", "activity-cutoff"],
                "cwe": "CWE-400",
                "verisubnet_severity": "HIGH",
            },
        },
        {
            "id": "VS-V38-005",
            "name": "EvmWithdrawEthChainIdEip155LowSReplayAndWeiToRaoConservationBypass",
            "shortDescription": {"text": "evm_withdraw / eth_chain_id omits EIP-155 chain ID (964/945), secp256k1 low-S (<= N/2), nonce-replay lock, or exact 10^9 wei->rao conservation."},
            "fullDescription": {
                "text": "Detects Bittensor Subtensor EVM evm_withdraw and eth_chain_id bridge handlers vulnerable to cross-chain EIP-155 signature replay (Finney 964 vs Testnet 945), non-canonical secp256k1 high-S signature malleability, nonce-replay double withdrawals, or silent sub-rao wei dust truncation losses, plus high-TVL Finney subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v38-005",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.6",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-345", "bittensor", "evm-withdraw", "eth-chain-id", "eip-155"],
                "cwe": "CWE-345",
                "verisubnet_severity": "CRITICAL",
            },
        },
    ]
    rules.extend(new_v38_rules)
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
        raise VeriSubnetV38SarifError("artifact_uri must be a non-empty relative ASCII path")
    if "\x00" in artifact_uri or "\n" in artifact_uri or "\r" in artifact_uri:
        raise VeriSubnetV38SarifError("artifact_uri contains forbidden control characters")
    if not artifact_uri.isascii():
        raise VeriSubnetV38SarifError("artifact_uri must be pure ASCII")
    if artifact_uri.startswith(("/", "\\")) or ":" in artifact_uri or "\\" in artifact_uri:
        raise VeriSubnetV38SarifError(f"artifact_uri must be a relative POSIX path: {artifact_uri}")
    parts = artifact_uri.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise VeriSubnetV38SarifError(f"unsafe path segment in artifact_uri: {artifact_uri}")
    lowered = artifact_uri.lower()
    for tok in v38_aud.RESTRICTED_OUTPUT_TOKENS:
        if tok in lowered:
            raise VeriSubnetV38SarifError(f"restricted token '{tok}' blocked in artifact_uri: {artifact_uri}")
    return artifact_uri


def validate_safe_scan_dir(raw_dir: str) -> pathlib.Path:
    if not isinstance(raw_dir, str) or not raw_dir.strip():
        raise VeriSubnetV38SarifError("--scan-dir must be a non-empty directory path")
    if raw_dir != raw_dir.strip():
        raise VeriSubnetV38SarifError("--scan-dir contains leading or trailing whitespace")
    if not raw_dir.isascii():
        raise VeriSubnetV38SarifError("--scan-dir must be pure ASCII")
    if "\x00" in raw_dir or "\n" in raw_dir or "\r" in raw_dir:
        raise VeriSubnetV38SarifError("--scan-dir contains forbidden control characters")
    collapsed = v38_aud.collapse_leading_slashes(raw_dir)
    if v38_aud.is_protected_system_path(collapsed):
        raise VeriSubnetV38SarifError("--scan-dir inside protected system prefix rejected")
    p = pathlib.Path(collapsed)
    if ".." in p.parts:
        raise VeriSubnetV38SarifError("--scan-dir traversal '..' rejected")
    try:
        v38_aud.check_no_symlink_components(p, "--scan-dir")
    except v38_aud.VeriSubnetV38AuditError as exc:
        raise VeriSubnetV38SarifError(str(exc)) from exc
    resolved = p.resolve()
    if v38_aud.is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV38SarifError("--scan-dir inside protected system prefix rejected")
    if not resolved.is_dir():
        raise VeriSubnetV38SarifError(f"--scan-dir is not an existing directory: {raw_dir}")
    for dp, dns, fns in os.walk(resolved, followlinks=False):
        dpath = pathlib.Path(dp)
        for dn in dns:
            sub = dpath / dn
            if stat.S_ISLNK(os.lstat(str(sub)).st_mode):
                raise VeriSubnetV38SarifError(f"symlink directory rejected inside --scan-dir: {sub.name}")
        for fn in fns:
            fp = dpath / fn
            if stat.S_ISLNK(os.lstat(str(fp)).st_mode):
                raise VeriSubnetV38SarifError(f"symlink file rejected inside --scan-dir: {fp.name}")
    return resolved


def build_v38_finney_62rule_sarif(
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
    artifact_uri: str = "benchmarks/finney_block_9803883_live_snapshot.json",
) -> Dict[str, Any]:
    artifact_uri = _validate_artifact_uri(artifact_uri)
    v37_doc = v37_sarif.build_v37_finney_57rule_sarif(
        snapshot_path, v28_delta_path, v29_report_path,
        v30_report, v31_report, v32_report, v33_report, v34_report, v35_report, v36_report, v37_report,
        artifact_uri=artifact_uri,
    )
    v37_results = v37_doc["runs"][0]["results"]
    rules62 = build_v38_62rule_catalog()
    rule_idx = {str(r["id"]): idx for idx, r in enumerate(rules62)}

    results: List[Dict[str, Any]] = []
    for res in v37_results:
        copied = json.loads(json.dumps(res))
        copied["ruleIndex"] = rule_idx[str(copied["ruleId"])]
        results.append(copied)

    # Suite 1 (VS-V38-001): Finney cross-subnet transfer_stake & swap_stake high-liquidity targets
    for sub in v38_report["suite_1_transfer_swap_stake"]["finney_xstake_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_s = str(sub["subnet_tao_pool_tao_str"])
        aout_s = str(sub["subnet_alpha_out_tao_str"])
        line = 10600 + sn
        results.append({
            "ruleId": "VS-V38-001",
            "ruleIndex": rule_idx["VS-V38-001"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): high cross-subnet swap_stake liquidity "
                    f"(TAO pool={tao_s} TAO, alpha_out={aout_s} alpha) requires strict origin coldkey sig, "
                    "<= 300 bps slippage cap, >= 0.1 TAO output floor, and exact conservation (VS-V38-001)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V38-001", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-284", "netuid": sn},
        })

    # Suite 2 (VS-V38-002): Finney pow_register elevated-slot / low-active Sybil targets
    for sub in v38_report["suite_2_pow_register_difficulty"]["finney_pow_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        n_slots = int(sub["subnetwork_n"])
        act_n = int(sub["active_neurons"])
        line = 10700 + sn
        results.append({
            "ruleId": "VS-V38-002",
            "ruleIndex": rule_idx["VS-V38-002"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): pow_register Sybil exposure "
                    f"(subnetwork_n={n_slots}, active_neurons={act_n}) requires >= 10^7 difficulty floor, "
                    "nonce-replay lock, <= 3 regs/block cap, and exact 256-bit work verification (VS-V38-002)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V38-002", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-682", "netuid": sn},
        })

    # Suite 3 (VS-V38-003): Finney concentrated high-TVL dissolve_network & set_subnet_locked targets
    for sub in v38_report["suite_3_dissolve_network_subnet_locked"]["finney_dissolve_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        top1_bps = int(sub["top1_share_bps"])
        tao_s = str(sub["subnet_tao_pool_tao_str"])
        line = 10800 + sn
        results.append({
            "ruleId": "VS-V38-003",
            "ruleIndex": rule_idx["VS-V38-003"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): concentrated high-TVL dissolve_network target "
                    f"(top1={top1_bps} bps, TAO pool={tao_s} TAO) requires owner coldkey auth, >= 7200-block "
                    "timelock, >= 100 TAO lock deposit floor, and 0-rao pool refund conservation (VS-V38-003)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V38-003", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-285", "netuid": sn},
        })

    # Suite 4 (VS-V38-004): Finney non-standard tempo / high-Top3 hyperparam poisoning targets
    for sub in v38_report["suite_4_subnet_hyperparam_poisoning"]["finney_hyperparam_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tempo = int(sub["tempo_blocks"])
        top3_bps = int(sub["top3_share_bps"])
        line = 10900 + sn
        results.append({
            "ruleId": "VS-V38-004",
            "ruleIndex": rule_idx["VS-V38-004"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): hyperparameter poisoning sensitivity "
                    f"(tempo={tempo} blocks, top3={top3_bps} bps) requires weights_version_key monotonicity, "
                    "[500000..975000] bonds_moving_avg bounds, >= 360 activity_cutoff, and >= 360-block cooldown (VS-V38-004)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V38-004", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-400", "netuid": sn},
        })

    # Suite 5 (VS-V38-005): Finney high-TVL Subtensor EVM evm_withdraw bridge targets
    for sub in v38_report["suite_5_evm_withdraw_eip155_wei_rao"]["finney_evm_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_s = str(sub["subnet_tao_pool_tao_str"])
        line = 11000 + sn
        results.append({
            "ruleId": "VS-V38-005",
            "ruleIndex": rule_idx["VS-V38-005"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): high-TVL Subtensor EVM withdraw bridge target "
                    f"(TAO pool={tao_s} TAO) requires EIP-155 eth_chain_id binding (964/945), secp256k1 low-S "
                    "check (<= N/2), nonce-replay lock, and exact 10^9 wei->rao conservation (VS-V38-005)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V38-005", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-345", "netuid": sn},
        })

    run_props = {
        "schema": "verisubnet_v38_finney_62rule_sarif_v1",
        "scope": "LOCAL_SIMULATION_BENCHMARK",
        "finney_block_number": v38_aud.FINNEY_T1_BLOCK_NUMBER,
        "finney_snapshot_sha256": v38_aud.FINNEY_T1_SNAPSHOT_SHA256,
        "v38_deterministic_core_sha256": str(v38_report["deterministic_core_sha256"]),
        "rules_count": len(rules62),
        "results_count": len(results),
        "v37_preserved_results": len(v37_results),
        "v38_added_results": len(results) - len(v37_results),
    }
    return _make_sarif_envelope(rules62, results, run_props)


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


def scan_subnet_directory_v38(scan_dir: pathlib.Path) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
    rules62 = build_v38_62rule_catalog()
    rule_idx = {str(r["id"]): i for i, r in enumerate(rules62)}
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
            raise VeriSubnetV38SarifError(f"syntax error in {rel_uri}: {exc}") from exc

        file_line_edits: Dict[int, str] = {}

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            defs = _extract_fn_defaults(node)

            # Rule 1: VS-V38-001 (transfer_stake & swap_stake Cross-Coldkey Slippage & Conservation)
            if {
                "require_transfer_stake_origin_coldkey_sig",
                "enforce_swap_stake_slippage_limit_bps",
                "max_swap_stake_slippage_bps",
                "min_swap_stake_output_floor_rao",
                "enforce_cross_subnet_stake_conservation",
            }.issubset(defs.keys()):
                os_n, os_v = defs["require_transfer_stake_origin_coldkey_sig"]
                sl_n, sl_v = defs["enforce_swap_stake_slippage_limit_bps"]
                ms_n, ms_v = defs["max_swap_stake_slippage_bps"]
                mo_n, mo_v = defs["min_swap_stake_output_floor_rao"]
                cs_n, cs_v = defs["enforce_cross_subnet_stake_conservation"]
                bad = (
                    (os_v is not True)
                    or (sl_v is not True)
                    or (not _is_strict_int(ms_v) or ms_v <= 0 or ms_v > v38_aud.V38_MAX_SWAP_STAKE_SLIPPAGE_BPS)
                    or (not _is_strict_int(mo_v) or mo_v < v38_aud.V38_MIN_SWAP_STAKE_OUTPUT_FLOOR_RAO)
                    or (cs_v is not True)
                )
                if bad:
                    edit_map_rule: Dict[int, str] = {}
                    for aname, anode, safe_v in (
                        ("require_transfer_stake_origin_coldkey_sig", os_n, "True"),
                        ("enforce_swap_stake_slippage_limit_bps", sl_n, "True"),
                        ("max_swap_stake_slippage_bps", ms_n, "300"),
                        ("min_swap_stake_output_floor_rao", mo_n, "100000000"),
                        ("enforce_cross_subnet_stake_conservation", cs_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce origin coldkey sig, <= 300 bps slippage cap, >= 0.1 TAO output floor, and cross-subnet stake conservation in {node.name} (VS-V38-001).",
                    )
                    results.append({
                        "ruleId": "VS-V38-001",
                        "ruleIndex": rule_idx["VS-V38-001"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` exposes transfer_stake/swap_stake origin bypass, unbounded slippage, or cross-subnet conservation drift."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V38-001", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-284"},
                    })

            # Rule 2: VS-V38-002 (pow_register Difficulty Floor, Nonce-Replay & Block-Rate Cap)
            if {
                "enforce_pow_register_difficulty_floor",
                "min_pow_register_difficulty",
                "enforce_pow_register_nonce_replay_lock",
                "max_pow_registers_per_block",
                "enforce_pow_register_work_target_check",
            }.issubset(defs.keys()):
                df_n, df_v = defs["enforce_pow_register_difficulty_floor"]
                md_n, md_v = defs["min_pow_register_difficulty"]
                nr_n, nr_v = defs["enforce_pow_register_nonce_replay_lock"]
                mr_n, mr_v = defs["max_pow_registers_per_block"]
                wt_n, wt_v = defs["enforce_pow_register_work_target_check"]
                bad = (
                    (df_v is not True)
                    or (not _is_strict_int(md_v) or md_v < v38_aud.V38_MIN_POW_REGISTER_DIFFICULTY)
                    or (nr_v is not True)
                    or (not _is_strict_int(mr_v) or mr_v <= 0 or mr_v > v38_aud.V38_MAX_POW_REGISTERS_PER_BLOCK)
                    or (wt_v is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("enforce_pow_register_difficulty_floor", df_n, "True"),
                        ("min_pow_register_difficulty", md_n, "10000000"),
                        ("enforce_pow_register_nonce_replay_lock", nr_n, "True"),
                        ("max_pow_registers_per_block", mr_n, "3"),
                        ("enforce_pow_register_work_target_check", wt_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce >= 10^7 pow_register difficulty floor, nonce-replay lock, <= 3 regs/block cap, and 256-bit work-target check in {node.name} (VS-V38-002).",
                    )
                    results.append({
                        "ruleId": "VS-V38-002",
                        "ruleIndex": rule_idx["VS-V38-002"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` weakens pow_register difficulty floor, nonce-replay protection, block-rate cap, or 256-bit work verification."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V38-002", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-682"},
                    })

            # Rule 3: VS-V38-003 (dissolve_network & set_subnet_locked Timelock, Deposit & Refund)
            if {
                "require_dissolve_network_owner_coldkey_sig",
                "min_dissolve_network_timelock_blocks",
                "enforce_set_subnet_locked_deposit_floor",
                "min_subnet_locked_deposit_rao",
                "enforce_dissolve_pool_refund_conservation",
            }.issubset(defs.keys()):
                ow_n, ow_v = defs["require_dissolve_network_owner_coldkey_sig"]
                tl_n, tl_v = defs["min_dissolve_network_timelock_blocks"]
                df_n, df_v = defs["enforce_set_subnet_locked_deposit_floor"]
                dp_n, dp_v = defs["min_subnet_locked_deposit_rao"]
                rc_n, rc_v = defs["enforce_dissolve_pool_refund_conservation"]
                bad = (
                    (ow_v is not True)
                    or (not _is_strict_int(tl_v) or tl_v < v38_aud.V38_MIN_DISSOLVE_TIMELOCK_BLOCKS)
                    or (df_v is not True)
                    or (not _is_strict_int(dp_v) or dp_v < v38_aud.V38_MIN_SUBNET_LOCKED_DEPOSIT_RAO)
                    or (rc_v is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("require_dissolve_network_owner_coldkey_sig", ow_n, "True"),
                        ("min_dissolve_network_timelock_blocks", tl_n, "7200"),
                        ("enforce_set_subnet_locked_deposit_floor", df_n, "True"),
                        ("min_subnet_locked_deposit_rao", dp_n, "100000000000"),
                        ("enforce_dissolve_pool_refund_conservation", rc_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce owner coldkey sig, >= 7200-block dissolve timelock, >= 100 TAO lock deposit floor, and 0-rao refund conservation in {node.name} (VS-V38-003).",
                    )
                    results.append({
                        "ruleId": "VS-V38-003",
                        "ruleIndex": rule_idx["VS-V38-003"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits unauthorized dissolve_network calls, zero-timelock rug-pulls, collapsed lock deposits, or refund drift."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V38-003", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-285"},
                    })

            # Rule 4: VS-V38-004 (weights_version_key, bonds_moving_avg & activity_cutoff Poisoning)
            if {
                "enforce_weights_version_key_monotonic_guard",
                "min_bonds_moving_avg_u64",
                "max_bonds_moving_avg_u64",
                "min_activity_cutoff_blocks",
                "min_subnet_hyperparam_update_cooldown_blocks",
            }.issubset(defs.keys()):
                wv_n, wv_v = defs["enforce_weights_version_key_monotonic_guard"]
                mn_n, mn_v = defs["min_bonds_moving_avg_u64"]
                mx_n, mx_v = defs["max_bonds_moving_avg_u64"]
                ac_n, ac_v = defs["min_activity_cutoff_blocks"]
                cd_n, cd_v = defs["min_subnet_hyperparam_update_cooldown_blocks"]
                bad = (
                    (wv_v is not True)
                    or (not _is_strict_int(mn_v) or mn_v < v38_aud.V38_MIN_BONDS_MOVING_AVG_U64 or mn_v > v38_aud.V38_MAX_BONDS_MOVING_AVG_U64)
                    or (not _is_strict_int(mx_v) or mx_v < v38_aud.V38_MIN_BONDS_MOVING_AVG_U64 or mx_v > v38_aud.V38_MAX_BONDS_MOVING_AVG_U64)
                    or (_is_strict_int(mn_v) and _is_strict_int(mx_v) and mn_v > mx_v)
                    or (not _is_strict_int(ac_v) or ac_v < v38_aud.V38_MIN_ACTIVITY_CUTOFF_BLOCKS or ac_v > v38_aud.V38_MAX_ACTIVITY_CUTOFF_BLOCKS)
                    or (not _is_strict_int(cd_v) or cd_v < v38_aud.V38_MIN_HYPERPARAM_COOLDOWN_BLOCKS)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("enforce_weights_version_key_monotonic_guard", wv_n, "True"),
                        ("min_bonds_moving_avg_u64", mn_n, "500000"),
                        ("max_bonds_moving_avg_u64", mx_n, "975000"),
                        ("min_activity_cutoff_blocks", ac_n, "360"),
                        ("min_subnet_hyperparam_update_cooldown_blocks", cd_n, "360"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce weights_version_key monotonicity, [500000..975000] bonds_moving_avg bounds, >= 360 activity_cutoff, and >= 360-block cooldown in {node.name} (VS-V38-004).",
                    )
                    results.append({
                        "ruleId": "VS-V38-004",
                        "ruleIndex": rule_idx["VS-V38-004"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits weights_version_key lockout jumps, unbounded bonds_moving_avg freeze, or activity_cutoff poisoning."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V38-004", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-400"},
                    })

            # Rule 5: VS-V38-005 (Subtensor EVM evm_withdraw, eth_chain_id, secp256k1 low-S & wei->rao)
            if {
                "enforce_eth_chain_id_eip155_binding",
                "expected_subtensor_eth_chain_id",
                "enforce_secp256k1_low_s_canonical_check",
                "enforce_evm_withdraw_nonce_replay_lock",
                "enforce_exact_wei_to_rao_conservation",
            }.issubset(defs.keys()):
                eb_n, eb_v = defs["enforce_eth_chain_id_eip155_binding"]
                ec_n, ec_v = defs["expected_subtensor_eth_chain_id"]
                ls_n, ls_v = defs["enforce_secp256k1_low_s_canonical_check"]
                nr_n, nr_v = defs["enforce_evm_withdraw_nonce_replay_lock"]
                wc_n, wc_v = defs["enforce_exact_wei_to_rao_conservation"]
                bad = (
                    (eb_v is not True)
                    or (not _is_strict_int(ec_v) or ec_v not in v38_aud.ALLOWED_SUBTENSOR_ETH_CHAIN_IDS)
                    or (ls_v is not True)
                    or (nr_v is not True)
                    or (wc_v is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("enforce_eth_chain_id_eip155_binding", eb_n, "True"),
                        ("expected_subtensor_eth_chain_id", ec_n, "964"),
                        ("enforce_secp256k1_low_s_canonical_check", ls_n, "True"),
                        ("enforce_evm_withdraw_nonce_replay_lock", nr_n, "True"),
                        ("enforce_exact_wei_to_rao_conservation", wc_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce EIP-155 eth_chain_id (964), secp256k1 low-S check (<= N/2), nonce-replay lock, and exact 10^9 wei->rao conservation in {node.name} (VS-V38-005).",
                    )
                    results.append({
                        "ruleId": "VS-V38-005",
                        "ruleIndex": rule_idx["VS-V38-005"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits cross-chain EIP-155 replay, malleable high-S secp256k1 signatures, nonce replay, or wei->rao truncation."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V38-005", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-345"},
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
        "schema": "verisubnet_v38_static_autofix_62rule_sarif_v1",
        "rules_count": len(rules62),
        "results_count": len(results),
        "files_scanned": files_scanned,
        "files_patched": files_patched,
        "patch_hunks": hunks_emitted,
        "patch_sha256": hashlib.sha256(patch_text.encode("ascii")).hexdigest(),
    }
    sarif_doc = _make_sarif_envelope(rules62, results, run_props)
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


def validate_v38_sarif_doc(doc: Any, expected_rules: int = 62) -> Dict[str, Any]:
    if not isinstance(doc, Mapping):
        raise VeriSubnetV38SarifError("SARIF JSON root must be an object")
    if doc.get("version") != SARIF_VERSION or doc.get("$schema") != SARIF_SCHEMA_URI:
        raise VeriSubnetV38SarifError("SARIF version or $schema mismatch")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1 or not isinstance(runs[0], Mapping):
        raise VeriSubnetV38SarifError("SARIF must contain exactly 1 valid run object")
    run0 = runs[0]
    tool_obj = run0.get("tool")
    driver_obj = tool_obj.get("driver") if isinstance(tool_obj, Mapping) else None
    rules = driver_obj.get("rules") if isinstance(driver_obj, Mapping) else None
    if not isinstance(rules, list) or len(rules) != expected_rules:
        raise VeriSubnetV38SarifError(f"expected {expected_rules} SARIF rules, got {len(rules) if isinstance(rules, list) else 'invalid'}")
    rule_ids: Dict[str, int] = {}
    for idx, r in enumerate(rules):
        if not isinstance(r, Mapping):
            raise VeriSubnetV38SarifError(f"rule[{idx}] must be an object")
        rid = str(r.get("id", ""))
        if not rid or rid in rule_ids:
            raise VeriSubnetV38SarifError(f"duplicate or empty SARIF rule id: {rid}")
        props = r.get("properties", {})
        if not isinstance(props, Mapping):
            raise VeriSubnetV38SarifError(f"rule {rid} properties must be an object")
        if not CWE_RE.match(str(props.get("cwe", ""))):
            raise VeriSubnetV38SarifError(f"invalid CWE on rule {rid}")
        if not SEC_SEV_RE.match(str(props.get("security-severity", ""))):
            raise VeriSubnetV38SarifError(f"invalid security-severity on rule {rid}")
        huri = str(r.get("helpUri", ""))
        if not huri.endswith(f"#{rid.lower()}"):
            raise VeriSubnetV38SarifError(f"rule {rid} helpUri anchor mismatch: {huri}")
        rule_ids[rid] = idx

    results = run0.get("results")
    if not isinstance(results, list):
        raise VeriSubnetV38SarifError("SARIF results must be a list")
    sev_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    fixes_total = 0
    for i, res in enumerate(results):
        if not isinstance(res, Mapping):
            raise VeriSubnetV38SarifError(f"result[{i}] must be an object")
        rid = str(res.get("ruleId", ""))
        if rid not in rule_ids:
            raise VeriSubnetV38SarifError(f"result[{i}] unknown ruleId: {rid}")
        if res.get("ruleIndex") != rule_ids[rid]:
            raise VeriSubnetV38SarifError(f"result[{i}] ruleIndex mismatch for {rid}")
        pfp = res.get("partialFingerprints", {})
        fp = str(pfp.get("primaryLocationLineHash", "")) if isinstance(pfp, Mapping) else ""
        if not HEX64_RE.match(fp):
            raise VeriSubnetV38SarifError(f"result[{i}] invalid primaryLocationLineHash")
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
        "status": "VERISUBNET_V38_SARIF_VALID",
        "rules_count": len(rules),
        "results_count": len(results),
        "fixes_total": fixes_total,
        "severity_counts": sev_counts,
        "sarif_sha256": v38_aud.sha256_bytes(v38_aud.canonical_json_bytes(doc)),
    }


def compute_gate_exit(
    results: Sequence[Mapping[str, Any]],
    fail_on: str,
    rules: Optional[Sequence[Mapping[str, Any]]] = None,
) -> int:
    thresh = SEVERITY_RANK.get(fail_on.upper())
    if thresh is None:
        raise VeriSubnetV38SarifError(f"invalid --fail-on threshold: {fail_on}")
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
    p = FailClosedArgumentParser(description="VeriSubnet V3.8 62-Rule SARIF 2.1.0 & Static Patch Exporter")
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version and exit 0")
    p.add_argument("--export-finney-sarif", action=OnceStoreTrueAction, help="Export 62-rule Finney SARIF 2.1.0")
    p.add_argument("--scan-dir", action=OnceStoreAction, default=None, help="Static AST scan Bittensor subnet directory")
    p.add_argument("--validate-sarif", action=OnceStoreAction, default=None, help="Validate an OASIS SARIF v2.1.0 JSON file")
    p.add_argument("--snapshot", action=OnceStoreAction, default=str(v38_aud.DEFAULT_T1_SNAPSHOT_PATH), help="Pinned Finney T1 snapshot JSON")
    p.add_argument("--v28-delta", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v28_finney_delta_mev_report.json"), help="Committed V2.8 delta report JSON")
    p.add_argument("--v29-report", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v29_dtao_crv2_extrinsic_report.json"), help="Committed V2.9 report JSON")
    p.add_argument("--out-sarif", action=OnceStoreAction, default=None, help="Optional safe temp SARIF output path (outside stage root)")
    p.add_argument("--emit-patch", action=OnceStoreAction, default=None, help="Optional safe temp RFC unified-diff patch path (outside stage root)")
    p.add_argument("--fail-on", action=OnceStoreAction, default="none", help="Gate threshold: critical|high|moderate|low|none")
    p.add_argument("--artifact-uri", action=OnceStoreAction, default="benchmarks/finney_block_9803883_live_snapshot.json", help="Safe relative artifactLocation.uri")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        v38_aud.enforce_zero_paid_gpu_env()
        v38_aud.enforce_safe_tmp_env()
        args = build_parser().parse_args(argv)
        modes = sum(
            bool(x)
            for x in (args.version, args.export_finney_sarif, args.scan_dir is not None, args.validate_sarif is not None)
        )
        if modes != 1:
            raise VeriSubnetV38SarifError("exactly one mode required: --version, --export-finney-sarif, --scan-dir, or --validate-sarif")
        if args.fail_on.upper() not in SEVERITY_RANK:
            raise VeriSubnetV38SarifError(f"invalid --fail-on value: {args.fail_on}")
        if args.version:
            if args.out_sarif is not None or args.emit_patch is not None:
                raise VeriSubnetV38SarifError("--out-sarif/--emit-patch not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "rules": 62}, sort_keys=True))
            return 0

        out_sarif_p: Optional[pathlib.Path] = None
        if args.out_sarif is not None:
            try:
                out_sarif_p = v38_aud.validate_safe_output_path(args.out_sarif, forbidden_roots=[STAGE_ROOT], label="--out-sarif")
            except v38_aud.VeriSubnetV38AuditError as exc:
                raise VeriSubnetV38SarifError(str(exc)) from exc

        emit_patch_p: Optional[pathlib.Path] = None
        if args.emit_patch is not None:
            try:
                emit_patch_p = v38_aud.validate_safe_output_path(args.emit_patch, forbidden_roots=[STAGE_ROOT], label="--emit-patch")
            except v38_aud.VeriSubnetV38AuditError as exc:
                raise VeriSubnetV38SarifError(str(exc)) from exc

        if args.validate_sarif is not None:
            if out_sarif_p or emit_patch_p:
                raise VeriSubnetV38SarifError("--out-sarif/--emit-patch not allowed with --validate-sarif")
            sp = v38_aud.validate_safe_input_file(args.validate_sarif, label="--validate-sarif")
            doc = json.loads(sp.read_text(encoding="ascii"))
            val = validate_v38_sarif_doc(doc, expected_rules=62)
            print(v38_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        if args.export_finney_sarif:
            if emit_patch_p:
                raise VeriSubnetV38SarifError("--emit-patch is only valid with --scan-dir")
            safe_uri = _validate_artifact_uri(args.artifact_uri)
            snap_p = v38_aud.validate_safe_input_file(args.snapshot, label="--snapshot")
            v28_p = v38_aud.validate_safe_input_file(args.v28_delta, label="--v28-delta")
            v29_p = v38_aud.validate_safe_input_file(args.v29_report, label="--v29-report")
            v30_rep = v30_aud.run_v30_audit(snap_p)
            v31_rep = v31_aud.run_v31_audit(snap_p)
            v32_rep = v32_aud.run_v32_audit(snap_p)
            v33_rep = v33_aud.run_v33_audit(snap_p)
            v34_rep = v34_aud.run_v34_audit(snap_p)
            v35_rep = v35_aud.run_v35_audit(snap_p)
            v36_rep = v36_aud.run_v36_audit(snap_p)
            v37_rep = v37_aud.run_v37_audit(snap_p)
            v38_rep = v38_aud.run_v38_audit(snap_p)
            sarif_doc = build_v38_finney_62rule_sarif(
                snap_p, v28_p, v29_p,
                v30_rep, v31_rep, v32_rep, v33_rep, v34_rep, v35_rep, v36_rep, v37_rep, v38_rep,
                artifact_uri=safe_uri,
            )
            val = validate_v38_sarif_doc(sarif_doc, expected_rules=62)
            sarif_txt = v38_aud.canonical_json_bytes(sarif_doc).decode("ascii")
            if out_sarif_p is not None:
                v38_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
            print(v38_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = sarif_doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        # --scan-dir mode
        sdir = validate_safe_scan_dir(args.scan_dir)
        sarif_doc, patch_text, meta = scan_subnet_directory_v38(sdir)
        val = validate_v38_sarif_doc(sarif_doc, expected_rules=62)
        sarif_txt = v38_aud.canonical_json_bytes(sarif_doc).decode("ascii")
        if out_sarif_p is not None:
            v38_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
        if emit_patch_p is not None:
            v38_aud.atomic_write_ascii(emit_patch_p, patch_text, label="--emit-patch")
        out_obj = dict(meta)
        out_obj["sarif_validation"] = val
        print(v38_aud.canonical_json_bytes(out_obj).decode("ascii").strip())
        run0 = sarif_doc["runs"][0]
        return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])
    except (
        VeriSubnetV38SarifError,
        v38_aud.VeriSubnetV38AuditError,
        v37_aud.VeriSubnetV37AuditError,
        v37_sarif.VeriSubnetV37SarifError,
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
        print(f"VERISUBNET_V38_SARIF_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
