#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V3.6 -- 52-Rule OASIS SARIF v2.1.0 Code Scanning Exporter,
Pure-AST Static Bittensor EVM Precompile, Dendrite/Synapse, Utility::batch,
Subnet-Lease/Crowdloan & vpermit/Metagraph-NaN Scanner (SARIF results[].fixes[]),
and Deterministic RFC Unified-Diff `--emit-patch` Generator.

Extends the sealed V2.6..V3.5 47-rule catalog across the 50+ rules milestone with
5 strictly zero-overlap Bittensor/Subtensor rules:
  - VS-V36-001 (CRITICAL, 9.7, CWE-345): Subtensor EVM Precompile (0x0800..0x0805) H160<->SS58 Mapping, DELEGATECALL & Reentrancy Bypass
  - VS-V36-002 (CRITICAL, 9.4, CWE-400): Dendrite/Synapse bt_header_nonce Replay, Hotkey Spoofing & Streaming Payload OOM DoS
  - VS-V36-003 (HIGH, 8.9, CWE-362): Subtensor Utility::batch Non-Atomic Partial Failure & Unbounded Priority-Tip MEV Ordering
  - VS-V36-004 (CRITICAL, 9.5, CWE-284): Subnet-Lease & Crowdloan Mutable Beneficiary Refund Hijack & Indefinite Lockup
  - VS-V36-005 (HIGH, 9.0, CWE-682): Validator-Permit Top-64 Tie-Break, Stale Metagraph Sync & NaN/Inf Weight Normalization Bypass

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

TOOL_NAME = "verisubnet-v36-sarif-and-patch-exporter"
TOOL_VERSION = "3.6.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPO_INFO_URI = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
DOCS_BASE_URI = f"{REPO_INFO_URI}/blob/main/README_V36_EVM_SYNAPSE_BATCH_LEASE_VPERMIT.md"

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


v30_aud = _load_sibling_tool("verisubnet_v30_aud_for_v36", "verisubnet_v30_gov_slippage_epistula_auditor.py")
v31_aud = _load_sibling_tool("verisubnet_v31_aud_for_v36", "verisubnet_v31_dtao_amm_and_extrinsic_auditor.py")
v32_aud = _load_sibling_tool("verisubnet_v32_aud_for_v36", "verisubnet_v32_hotkey_childkey_dereg_auditor.py")
v33_aud = _load_sibling_tool("verisubnet_v33_aud_for_v36", "verisubnet_v33_crv3_senate_proxy_wcopy_auditor.py")
v34_aud = _load_sibling_tool("verisubnet_v34_aud_for_v36", "verisubnet_v34_dtao_and_emissions_auditor.py")
v35_aud = _load_sibling_tool("verisubnet_v35_aud_for_v36", "verisubnet_v35_immunity_axon_and_take_auditor.py")
v35_sarif = _load_sibling_tool("verisubnet_v35_sarif_for_v36", "verisubnet_v35_sarif_and_patch_exporter.py")
v36_aud = _load_sibling_tool("verisubnet_v36_aud_for_sarif", "verisubnet_v36_evm_synapse_batch_lease_vpermit_auditor.py")


class VeriSubnetV36SarifError(ValueError):
    """Fail-closed V3.6 SARIF/patch exporter error (CLI exit 2)."""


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
            raise VeriSubnetV36SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV36SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV36SarifError(message)


def build_v36_52rule_catalog() -> List[Dict[str, Any]]:
    base47 = v35_sarif.build_v35_47rule_catalog()
    rules: List[Dict[str, Any]] = []
    for r in base47:
        copied = json.loads(json.dumps(r))
        rid = str(copied["id"])
        copied["helpUri"] = f"{DOCS_BASE_URI}#{rid.lower()}"
        rules.append(copied)

    new_v36_rules: List[Dict[str, Any]] = [
        {
            "id": "VS-V36-001",
            "name": "SubtensorEvmPrecompileAddressMappingAndDelegatecallBypass",
            "shortDescription": {"text": "EVM precompile (0x0800..0x0805) omits canonical Blake2b('evm:'||H160) mapping, DELEGATECALL block, reentrancy lock, chain-id 964 check, or <= 8 batch cap."},
            "fullDescription": {
                "text": "Detects Subtensor Frontier EVM precompile (0x0800..0x0805) bridge handlers vulnerable to H160 zero-pad truncation collisions against 32-byte SS58 keys, DELEGATECALL msg.sender spoofing, cross-VM EVM<->Substrate staking reentrancy, cross-chain Testnet-945 replay into Mainnet-964, or unbounded precompile batch loops, plus high-TVL Finney subnets (>= 55,000 TAO)."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v36-001",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.7",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-345", "bittensor", "evm-precompile", "delegatecall"],
                "cwe": "CWE-345",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V36-002",
            "name": "DendriteSynapseHeaderNonceReplayAndStreamingPayloadDos",
            "shortDescription": {"text": "Dendrite/Synapse handler allows bt_header_nonce replay, spoofed axon hotkey responses, > 4 MiB streaming OOM bombs, > 30s timeouts, or body-hash tampering."},
            "fullDescription": {
                "text": "Detects Bittensor Dendrite/Synapse RPC client-server exchanges lacking monotonic bt_header_nonce replay protection, bt_header_axon_hotkey response binding, <= 4 MiB streaming byte caps, <= 30s slowloris timeouts, or SHA-256 computed_body_hash verification, plus high-concurrency Finney subnets (>= 20 active neurons or >= 20 validator permits)."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v36-002",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.4",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-400", "bittensor", "dendrite-synapse", "streaming-dos"],
                "cwe": "CWE-400",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V36-003",
            "name": "SubtensorUtilityBatchNonAtomicRevertAndPriorityTipMev",
            "shortDescription": {"text": "Utility::batch permits non-atomic partial commits, nesting depth > 2, > 16 calls, > 0.01 TAO priority-tip MEV, or cross-epoch tempo-boundary straddling."},
            "fullDescription": {
                "text": "Detects Subtensor multi-call batch dispatchers using non-atomic Utility::batch instead of Utility::batch_all (allowing partial stake/weight commits when downstream guard calls revert), deep recursive nesting > 2, > 16 calls/batch, > 0.01 TAO priority-tip front-running, or cross-epoch mortality, plus competitive Finney validator-boundary subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v36-003",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "8.9",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-362", "bittensor", "utility-batch", "priority-tip-mev"],
                "cwe": "CWE-362",
                "verisubnet_severity": "HIGH",
            },
        },
        {
            "id": "VS-V36-004",
            "name": "SubnetLeaseAndCrowdloanBeneficiaryRefundHijack",
            "shortDescription": {"text": "Subnet lease/crowdloan allows mutable beneficiary hijack, admin escrow sweeps, < 0.1 TAO dust deposits, > 1-year lease duration, or nonzero-escrow dissolve."},
            "fullDescription": {
                "text": "Detects Bittensor subnet-lease and pallet_crowdloan escrow controllers permitting mutable beneficiary reassignment, non-pro-rata admin refund sweeps, sub-0.1 TAO dust contributor bloat DoS, indefinite > 2,628,000-block lockups, or premature dissolve with unrefunded escrow, plus Finney >= 1.70x external Alpha overhang subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v36-004",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.5",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-284", "bittensor", "subnet-lease", "crowdloan"],
                "cwe": "CWE-284",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V36-005",
            "name": "ValidatorPermitTop64TieBreakAndStaleMetagraphNanBypass",
            "shortDescription": {"text": "vpermit/weight pipeline permits NaN/Inf scores, non-deterministic Top-64 ties, > 100-block stale metagraphs, < 1000 TAO stake floor, or non-65535 u16 sum."},
            "fullDescription": {
                "text": "Detects Bittensor validator-permit and weight-normalization pipelines vulnerable to NaN/Inf score poisoning, non-deterministic Top-64 vpermit tie-break eviction oscillation, > 100-block stale UID-to-hotkey metagraphs, sub-1,000 TAO dust permit flapping, or unnormalized u16 weights diverging from 65535, plus Finney dust-weight vpermit congestion subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v36-005",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.0",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-682", "bittensor", "vpermit", "nan-weights"],
                "cwe": "CWE-682",
                "verisubnet_severity": "HIGH",
            },
        },
    ]
    rules.extend(new_v36_rules)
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
        raise VeriSubnetV36SarifError("artifact_uri must be a non-empty relative ASCII path")
    if "\x00" in artifact_uri or "\n" in artifact_uri or "\r" in artifact_uri:
        raise VeriSubnetV36SarifError("artifact_uri contains forbidden control characters")
    if not artifact_uri.isascii():
        raise VeriSubnetV36SarifError("artifact_uri must be pure ASCII")
    if artifact_uri.startswith(("/", "\\")) or ":" in artifact_uri or "\\" in artifact_uri:
        raise VeriSubnetV36SarifError(f"artifact_uri must be a relative POSIX path: {artifact_uri}")
    parts = artifact_uri.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise VeriSubnetV36SarifError(f"unsafe path segment in artifact_uri: {artifact_uri}")
    lowered = artifact_uri.lower()
    for tok in v36_aud.RESTRICTED_OUTPUT_TOKENS:
        if tok in lowered:
            raise VeriSubnetV36SarifError(f"restricted token '{tok}' blocked in artifact_uri: {artifact_uri}")
    return artifact_uri


def validate_safe_scan_dir(raw_dir: str) -> pathlib.Path:
    if not isinstance(raw_dir, str) or not raw_dir.strip():
        raise VeriSubnetV36SarifError("--scan-dir must be a non-empty directory path")
    if "\x00" in raw_dir or "\n" in raw_dir or "\r" in raw_dir:
        raise VeriSubnetV36SarifError("--scan-dir contains forbidden control characters")
    collapsed = v36_aud.collapse_leading_slashes(raw_dir)
    if v36_aud.is_protected_system_path(collapsed):
        raise VeriSubnetV36SarifError("--scan-dir inside protected system prefix rejected")
    p = pathlib.Path(collapsed)
    if ".." in p.parts:
        raise VeriSubnetV36SarifError("--scan-dir traversal '..' rejected")
    try:
        v36_aud.check_no_symlink_components(p, "--scan-dir")
    except v36_aud.VeriSubnetV36AuditError as exc:
        raise VeriSubnetV36SarifError(str(exc)) from exc
    resolved = p.resolve()
    if v36_aud.is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV36SarifError("--scan-dir inside protected system prefix rejected")
    if not resolved.is_dir():
        raise VeriSubnetV36SarifError(f"--scan-dir is not an existing directory: {raw_dir}")
    for dp, dns, fns in os.walk(resolved, followlinks=False):
        dpath = pathlib.Path(dp)
        for dn in dns:
            sub = dpath / dn
            if stat.S_ISLNK(os.lstat(str(sub)).st_mode):
                raise VeriSubnetV36SarifError(f"symlink directory rejected inside --scan-dir: {sub.name}")
        for fn in fns:
            fp = dpath / fn
            if stat.S_ISLNK(os.lstat(str(fp)).st_mode):
                raise VeriSubnetV36SarifError(f"symlink file rejected inside --scan-dir: {fp.name}")
    return resolved


def build_v36_finney_52rule_sarif(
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
    artifact_uri: str = "benchmarks/finney_block_9803883_live_snapshot.json",
) -> Dict[str, Any]:
    artifact_uri = _validate_artifact_uri(artifact_uri)
    v35_doc = v35_sarif.build_v35_finney_47rule_sarif(
        snapshot_path, v28_delta_path, v29_report_path,
        v30_report, v31_report, v32_report, v33_report, v34_report, v35_report,
        artifact_uri=artifact_uri,
    )
    v35_results = v35_doc["runs"][0]["results"]
    rules52 = build_v36_52rule_catalog()
    rule_idx = {str(r["id"]): idx for idx, r in enumerate(rules52)}

    results: List[Dict[str, Any]] = []
    for res in v35_results:
        copied = json.loads(json.dumps(res))
        copied["ruleIndex"] = rule_idx[str(copied["ruleId"])]
        results.append(copied)

    # Suite 1 (VS-V36-001): Finney high-TVL EVM 0x0805 Staking Precompile targets
    for sub in v36_report["suite_1_evm_precompile_bridge"]["finney_evm_precompile_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_s = str(sub["subnet_tao_pool_tao_str"])
        line = 9600 + sn
        results.append({
            "ruleId": "VS-V36-001",
            "ruleIndex": rule_idx["VS-V36-001"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) secures {tao_s} TAO pool TVL; EVM 0x0800..0x0805 "
                    "precompile bridges must enforce canonical Blake2b('evm:'||H160) mapping, reject DELEGATECALL, "
                    "lock cross-VM reentrancy, verify chain-id 964, and cap <= 8 batch precompile calls/tx."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V36-001", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-345", "netuid": sn},
        })

    # Suite 2 (VS-V36-002): Finney high-concurrency Dendrite/Synapse streaming fanout subnets
    for sub in v36_report["suite_2_dendrite_synapse_dos"]["finney_synapse_dos_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        act = int(sub["active_neurons"])
        permits = int(sub["validator_permit_count"])
        reason = str(sub["exposure_reason"])
        line = 9700 + sn
        results.append({
            "ruleId": "VS-V36-002",
            "ruleIndex": rule_idx["VS-V36-002"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) runs {act} active neurons and {permits} validator permits "
                    f"({reason}), exposing Dendrite/Synapse bt_header_nonce replay and streaming OOM DoS; enforce "
                    "monotonic nonces, axon hotkey response binding, <= 4 MiB streaming cap, <= 30s timeout, and SHA-256 body hash checks."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V36-002", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-400", "netuid": sn},
        })

    # Suite 3 (VS-V36-003): Finney competitive multi-validator batch/tip MEV subnets
    for sub in v36_report["suite_3_utility_batch_mev"]["finney_batch_mev_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        top1 = int(sub["top1_share_bps"])
        permits = int(sub["validator_permit_count"])
        line = 9800 + sn
        results.append({
            "ruleId": "VS-V36-003",
            "ruleIndex": rule_idx["VS-V36-003"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) has competitive multi-validator contention (top1={top1} bps, "
                    f"permits={permits}); enforce Utility::batch_all atomicity, <= 2 depth, <= 16 calls, <= 0.01 TAO tip cap, "
                    "and same-epoch batch mortality."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V36-003", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-362", "netuid": sn},
        })

    # Suite 4 (VS-V36-004): Finney >= 1.70x external Alpha overhang lease/crowdloan subnets
    for sub in v36_report["suite_4_subnet_lease_crowdloan"]["finney_lease_crowdloan_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        ovh = int(sub["alpha_overhang_bps"])
        line = 9900 + sn
        results.append({
            "ruleId": "VS-V36-004",
            "ruleIndex": rule_idx["VS-V36-004"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) carries {ovh} bps external Alpha_out/Alpha_in overhang; "
                    "subnet leases and crowdloans must enforce immutable beneficiaries, exact integer pro-rata refunds, "
                    ">= 0.1 TAO deposit floors, <= 2,628,000-block duration, and empty-escrow dissolve verification."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V36-004", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-284", "netuid": sn},
        })

    # Suite 5 (VS-V36-005): Finney dust-weight vpermit boundary congestion subnets
    for sub in v36_report["suite_5_vpermit_metagraph_nan"]["finney_vpermit_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        dust_n = int(sub["dust_weight_validators_lt_100"])
        min_w = int(sub["min_nonzero_stake_weight_u16"])
        line = 10000 + sn
        results.append({
            "ruleId": "VS-V36-005",
            "ruleIndex": rule_idx["VS-V36-005"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) has {dust_n} dust-weight validators (< 100 u16, min={min_w}) "
                    "at the vpermit cutoff; enforce finite weight validation (0 NaN/Inf), deterministic Top-64 (stake DESC, uid ASC) "
                    "tie-break, <= 100-block metagraph freshness, >= 1,000 TAO vpermit floor, and exact u16=65535 renormalization."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V36-005", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-682", "netuid": sn},
        })

    run_props = {
        "schema": "verisubnet_v36_finney_52rule_sarif_v1",
        "scope": "LOCAL_SIMULATION_BENCHMARK",
        "finney_block_number": v36_aud.FINNEY_T1_BLOCK_NUMBER,
        "finney_snapshot_sha256": v36_aud.FINNEY_T1_SNAPSHOT_SHA256,
        "v36_deterministic_core_sha256": str(v36_report["deterministic_core_sha256"]),
        "rules_count": len(rules52),
        "results_count": len(results),
        "v35_preserved_results": len(v35_results),
        "v36_added_results": len(results) - len(v35_results),
    }
    return _make_sarif_envelope(rules52, results, run_props)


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


def scan_subnet_directory_v36(scan_dir: pathlib.Path) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
    rules52 = build_v36_52rule_catalog()
    rule_idx = {str(r["id"]): i for i, r in enumerate(rules52)}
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
            raise VeriSubnetV36SarifError(f"syntax error in {rel_uri}: {exc}") from exc

        file_line_edits: Dict[int, str] = {}

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            defs = _extract_fn_defaults(node)

            # Rule 1: VS-V36-001 (Subtensor EVM Precompile Mapping & DELEGATECALL Bypass)
            if {
                "enforce_canonical_h160_to_ss58_prefix",
                "reject_precompile_delegatecall_context",
                "enforce_precompile_reentrancy_lock",
                "verify_evm_chain_id_964_domain",
                "max_precompile_batch_calls_per_tx",
            }.issubset(defs.keys()):
                cp_n, cp_v = defs["enforce_canonical_h160_to_ss58_prefix"]
                dc_n, dc_v = defs["reject_precompile_delegatecall_context"]
                rl_n, rl_v = defs["enforce_precompile_reentrancy_lock"]
                ci_n, ci_v = defs["verify_evm_chain_id_964_domain"]
                mb_n, mb_v = defs["max_precompile_batch_calls_per_tx"]
                bad = (
                    (cp_v is not True)
                    or (dc_v is not True)
                    or (rl_v is not True)
                    or (ci_v is not True)
                    or (not _is_strict_int(mb_v) or mb_v <= 0 or mb_v > v36_aud.V36_MAX_PRECOMPILE_BATCH_CALLS)
                )
                if bad:
                    edit_map_rule: Dict[int, str] = {}
                    for aname, anode, safe_v in (
                        ("enforce_canonical_h160_to_ss58_prefix", cp_n, "True"),
                        ("reject_precompile_delegatecall_context", dc_n, "True"),
                        ("enforce_precompile_reentrancy_lock", rl_n, "True"),
                        ("verify_evm_chain_id_964_domain", ci_n, "True"),
                        ("max_precompile_batch_calls_per_tx", mb_n, "8"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce canonical Blake2b('evm:'||H160) mapping, DELEGATECALL rejection, reentrancy lock, chain-id 964 check, and <= 8 precompile calls/tx in {node.name} (VS-V36-001).",
                    )
                    results.append({
                        "ruleId": "VS-V36-001",
                        "ruleIndex": rule_idx["VS-V36-001"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` exposes Subtensor EVM precompile (0x0800..0x0805) H160 truncation collisions, DELEGATECALL spoofing, or cross-VM reentrancy."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V36-001", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-345"},
                    })

            # Rule 2: VS-V36-002 (Dendrite/Synapse bt_header_nonce Replay & Streaming Payload OOM DoS)
            if {
                "require_synapse_bt_header_nonce_monotonic",
                "verify_synapse_response_hotkey_binding",
                "max_synapse_streaming_bytes",
                "max_synapse_timeout_seconds",
                "reject_synapse_body_hash_mismatch",
            }.issubset(defs.keys()):
                nm_n, nm_v = defs["require_synapse_bt_header_nonce_monotonic"]
                hb_n, hb_v = defs["verify_synapse_response_hotkey_binding"]
                sb_n, sb_v = defs["max_synapse_streaming_bytes"]
                ts_n, ts_v = defs["max_synapse_timeout_seconds"]
                bh_n, bh_v = defs["reject_synapse_body_hash_mismatch"]
                bad = (
                    (nm_v is not True)
                    or (hb_v is not True)
                    or (not _is_strict_int(sb_v) or sb_v <= 0 or sb_v > v36_aud.V36_MAX_SYNAPSE_STREAMING_BYTES)
                    or (not _is_strict_int(ts_v) or ts_v <= 0 or ts_v > v36_aud.V36_MAX_SYNAPSE_TIMEOUT_SECONDS)
                    or (bh_v is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("require_synapse_bt_header_nonce_monotonic", nm_n, "True"),
                        ("verify_synapse_response_hotkey_binding", hb_n, "True"),
                        ("max_synapse_streaming_bytes", sb_n, "4194304"),
                        ("max_synapse_timeout_seconds", ts_n, "30"),
                        ("reject_synapse_body_hash_mismatch", bh_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce monotonic bt_header_nonce, axon hotkey response binding, <= 4 MiB streaming cap, <= 30s timeout, and SHA-256 body-hash verification in {node.name} (VS-V36-002).",
                    )
                    results.append({
                        "ruleId": "VS-V36-002",
                        "ruleIndex": rule_idx["VS-V36-002"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits Dendrite/Synapse bt_header_nonce replay, axon hotkey spoofing, or unbounded streaming OOM DoS."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V36-002", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-400"},
                    })

            # Rule 3: VS-V36-003 (Subtensor Utility::batch Non-Atomic Partial Failure & Priority-Tip MEV)
            if {
                "require_utility_batch_all_atomicity",
                "max_batch_call_depth",
                "max_batch_calls_count",
                "max_extrinsic_priority_tip_rao",
                "reject_cross_epoch_batch_mortality",
            }.issubset(defs.keys()):
                ba_n, ba_v = defs["require_utility_batch_all_atomicity"]
                bd_n, bd_v = defs["max_batch_call_depth"]
                bc_n, bc_v = defs["max_batch_calls_count"]
                pt_n, pt_v = defs["max_extrinsic_priority_tip_rao"]
                ce_n, ce_v = defs["reject_cross_epoch_batch_mortality"]
                bad = (
                    (ba_v is not True)
                    or (not _is_strict_int(bd_v) or bd_v <= 0 or bd_v > v36_aud.V36_MAX_BATCH_CALL_DEPTH)
                    or (not _is_strict_int(bc_v) or bc_v <= 0 or bc_v > v36_aud.V36_MAX_BATCH_CALLS_COUNT)
                    or (not _is_strict_int(pt_v) or pt_v < 0 or pt_v > v36_aud.V36_MAX_EXTRINSIC_PRIORITY_TIP_RAO)
                    or (ce_v is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("require_utility_batch_all_atomicity", ba_n, "True"),
                        ("max_batch_call_depth", bd_n, "2"),
                        ("max_batch_calls_count", bc_n, "16"),
                        ("max_extrinsic_priority_tip_rao", pt_n, "10000000"),
                        ("reject_cross_epoch_batch_mortality", ce_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce Utility::batch_all atomicity, <= 2 nesting depth, <= 16 calls, <= 0.01 TAO tip cap, and same-epoch batch mortality in {node.name} (VS-V36-003).",
                    )
                    results.append({
                        "ruleId": "VS-V36-003",
                        "ruleIndex": rule_idx["VS-V36-003"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits non-atomic Utility::batch partial commits, recursive nesting DoS, or priority-tip MEV front-running."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V36-003", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-362"},
                    })

            # Rule 4: VS-V36-004 (Subnet-Lease & Crowdloan Mutable Beneficiary Refund Hijack)
            if {
                "enforce_immutable_lease_beneficiary",
                "enforce_crowdloan_pro_rata_refund_only",
                "min_crowdloan_deposit_cap_rao",
                "max_lease_duration_blocks",
                "require_lease_dissolve_escrow_check",
            }.issubset(defs.keys()):
                ib_n, ib_v = defs["enforce_immutable_lease_beneficiary"]
                pr_n, pr_v = defs["enforce_crowdloan_pro_rata_refund_only"]
                dc_n, dc_v = defs["min_crowdloan_deposit_cap_rao"]
                ld_n, ld_v = defs["max_lease_duration_blocks"]
                ec_n, ec_v = defs["require_lease_dissolve_escrow_check"]
                bad = (
                    (ib_v is not True)
                    or (pr_v is not True)
                    or (not _is_strict_int(dc_v) or dc_v < v36_aud.V36_MIN_CROWDLOAN_DEPOSIT_CAP_RAO)
                    or (not _is_strict_int(ld_v) or ld_v <= 0 or ld_v > v36_aud.V36_MAX_LEASE_DURATION_BLOCKS)
                    or (ec_v is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("enforce_immutable_lease_beneficiary", ib_n, "True"),
                        ("enforce_crowdloan_pro_rata_refund_only", pr_n, "True"),
                        ("min_crowdloan_deposit_cap_rao", dc_n, "100000000"),
                        ("max_lease_duration_blocks", ld_n, "2628000"),
                        ("require_lease_dissolve_escrow_check", ec_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce immutable lease beneficiary, exact pro-rata refunds, >= 0.1 TAO deposit floor, <= 2,628,000-block duration, and empty-escrow dissolve in {node.name} (VS-V36-004).",
                    )
                    results.append({
                        "ruleId": "VS-V36-004",
                        "ruleIndex": rule_idx["VS-V36-004"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits subnet-lease mutable beneficiary hijack, admin crowdloan refund sweeps, or premature dissolve."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V36-004", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-284"},
                    })

            # Rule 5: VS-V36-005 (Validator-Permit Top-64 Tie-Break, Stale Metagraph & NaN Bypass)
            if {
                "reject_non_finite_weight_values",
                "enforce_deterministic_vpermit_tie_break",
                "max_metagraph_sync_staleness_blocks",
                "min_vpermit_alpha_stake_floor_rao",
                "require_u16_max_weight_renormalization",
            }.issubset(defs.keys()):
                nf_n, nf_v = defs["reject_non_finite_weight_values"]
                tb_n, tb_v = defs["enforce_deterministic_vpermit_tie_break"]
                ms_n, ms_v = defs["max_metagraph_sync_staleness_blocks"]
                sf_n, sf_v = defs["min_vpermit_alpha_stake_floor_rao"]
                rn_n, rn_v = defs["require_u16_max_weight_renormalization"]
                bad = (
                    (nf_v is not True)
                    or (tb_v is not True)
                    or (not _is_strict_int(ms_v) or ms_v <= 0 or ms_v > v36_aud.V36_MAX_METAGRAPH_SYNC_STALENESS_BLOCKS)
                    or (not _is_strict_int(sf_v) or sf_v < v36_aud.V36_MIN_VPERMIT_ALPHA_STAKE_FLOOR_RAO)
                    or (rn_v is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("reject_non_finite_weight_values", nf_n, "True"),
                        ("enforce_deterministic_vpermit_tie_break", tb_n, "True"),
                        ("max_metagraph_sync_staleness_blocks", ms_n, "100"),
                        ("min_vpermit_alpha_stake_floor_rao", sf_n, "1000000000000"),
                        ("require_u16_max_weight_renormalization", rn_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Reject NaN/Inf weights, enforce deterministic Top-64 vpermit tie-break, <= 100-block metagraph freshness, >= 1,000 TAO floor, and u16=65535 renormalization in {node.name} (VS-V36-005).",
                    )
                    results.append({
                        "ruleId": "VS-V36-005",
                        "ruleIndex": rule_idx["VS-V36-005"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits NaN/Inf weight poisoning, non-deterministic Top-64 vpermit tie-breaks, or stale-metagraph scoring."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V36-005", rel_uri, s_ln, node.name)},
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
        "schema": "verisubnet_v36_static_autofix_52rule_sarif_v1",
        "rules_count": len(rules52),
        "results_count": len(results),
        "files_scanned": files_scanned,
        "files_patched": files_patched,
        "patch_hunks": hunks_emitted,
        "patch_sha256": hashlib.sha256(patch_text.encode("ascii")).hexdigest(),
    }
    sarif_doc = _make_sarif_envelope(rules52, results, run_props)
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


def validate_v36_sarif_doc(doc: Any, expected_rules: int = 52) -> Dict[str, Any]:
    if not isinstance(doc, Mapping):
        raise VeriSubnetV36SarifError("SARIF JSON root must be an object")
    if doc.get("version") != SARIF_VERSION or doc.get("$schema") != SARIF_SCHEMA_URI:
        raise VeriSubnetV36SarifError("SARIF version or $schema mismatch")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1 or not isinstance(runs[0], Mapping):
        raise VeriSubnetV36SarifError("SARIF must contain exactly 1 valid run object")
    run0 = runs[0]
    tool_obj = run0.get("tool")
    driver_obj = tool_obj.get("driver") if isinstance(tool_obj, Mapping) else None
    rules = driver_obj.get("rules") if isinstance(driver_obj, Mapping) else None
    if not isinstance(rules, list) or len(rules) != expected_rules:
        raise VeriSubnetV36SarifError(f"expected {expected_rules} SARIF rules, got {len(rules) if isinstance(rules, list) else 'invalid'}")
    rule_ids: Dict[str, int] = {}
    for idx, r in enumerate(rules):
        if not isinstance(r, Mapping):
            raise VeriSubnetV36SarifError(f"rule[{idx}] must be an object")
        rid = str(r.get("id", ""))
        if not rid or rid in rule_ids:
            raise VeriSubnetV36SarifError(f"duplicate or empty SARIF rule id: {rid}")
        props = r.get("properties", {})
        if not isinstance(props, Mapping):
            raise VeriSubnetV36SarifError(f"rule {rid} properties must be an object")
        if not CWE_RE.match(str(props.get("cwe", ""))):
            raise VeriSubnetV36SarifError(f"invalid CWE on rule {rid}")
        if not SEC_SEV_RE.match(str(props.get("security-severity", ""))):
            raise VeriSubnetV36SarifError(f"invalid security-severity on rule {rid}")
        huri = str(r.get("helpUri", ""))
        if not huri.endswith(f"#{rid.lower()}"):
            raise VeriSubnetV36SarifError(f"rule {rid} helpUri anchor mismatch: {huri}")
        rule_ids[rid] = idx

    results = run0.get("results")
    if not isinstance(results, list):
        raise VeriSubnetV36SarifError("SARIF results must be a list")
    sev_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    fixes_total = 0
    for i, res in enumerate(results):
        if not isinstance(res, Mapping):
            raise VeriSubnetV36SarifError(f"result[{i}] must be an object")
        rid = str(res.get("ruleId", ""))
        if rid not in rule_ids:
            raise VeriSubnetV36SarifError(f"result[{i}] unknown ruleId: {rid}")
        if res.get("ruleIndex") != rule_ids[rid]:
            raise VeriSubnetV36SarifError(f"result[{i}] ruleIndex mismatch for {rid}")
        pfp = res.get("partialFingerprints", {})
        fp = str(pfp.get("primaryLocationLineHash", "")) if isinstance(pfp, Mapping) else ""
        if not HEX64_RE.match(fp):
            raise VeriSubnetV36SarifError(f"result[{i}] invalid primaryLocationLineHash")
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
        "status": "VERISUBNET_V36_SARIF_VALID",
        "rules_count": len(rules),
        "results_count": len(results),
        "fixes_total": fixes_total,
        "severity_counts": sev_counts,
        "sarif_sha256": v36_aud.sha256_bytes(v36_aud.canonical_json_bytes(doc)),
    }


def compute_gate_exit(
    results: Sequence[Mapping[str, Any]],
    fail_on: str,
    rules: Optional[Sequence[Mapping[str, Any]]] = None,
) -> int:
    thresh = SEVERITY_RANK.get(fail_on.upper())
    if thresh is None:
        raise VeriSubnetV36SarifError(f"invalid --fail-on threshold: {fail_on}")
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
    p = FailClosedArgumentParser(description="VeriSubnet V3.6 52-Rule SARIF 2.1.0 & Static Patch Exporter")
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version and exit 0")
    p.add_argument("--export-finney-sarif", action=OnceStoreTrueAction, help="Export 52-rule Finney SARIF 2.1.0")
    p.add_argument("--scan-dir", action=OnceStoreAction, default=None, help="Static AST scan Bittensor subnet directory")
    p.add_argument("--validate-sarif", action=OnceStoreAction, default=None, help="Validate an OASIS SARIF v2.1.0 JSON file")
    p.add_argument("--snapshot", action=OnceStoreAction, default=str(v36_aud.DEFAULT_T1_SNAPSHOT_PATH), help="Pinned Finney T1 snapshot JSON")
    p.add_argument("--v28-delta", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v28_finney_delta_mev_report.json"), help="Committed V2.8 delta report JSON")
    p.add_argument("--v29-report", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v29_dtao_crv2_extrinsic_report.json"), help="Committed V2.9 report JSON")
    p.add_argument("--out-sarif", action=OnceStoreAction, default=None, help="Optional safe temp SARIF output path (outside stage root)")
    p.add_argument("--emit-patch", action=OnceStoreAction, default=None, help="Optional safe temp RFC unified-diff patch path (outside stage root)")
    p.add_argument("--fail-on", action=OnceStoreAction, default="none", help="Gate threshold: critical|high|moderate|low|none")
    p.add_argument("--artifact-uri", action=OnceStoreAction, default="benchmarks/finney_block_9803883_live_snapshot.json", help="Safe relative artifactLocation.uri")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        v36_aud.enforce_zero_paid_gpu_env()
        args = build_parser().parse_args(argv)
        modes = sum(
            bool(x)
            for x in (args.version, args.export_finney_sarif, args.scan_dir is not None, args.validate_sarif is not None)
        )
        if modes != 1:
            raise VeriSubnetV36SarifError("exactly one mode required: --version, --export-finney-sarif, --scan-dir, or --validate-sarif")
        if args.fail_on.upper() not in SEVERITY_RANK:
            raise VeriSubnetV36SarifError(f"invalid --fail-on value: {args.fail_on}")
        if args.version:
            if args.out_sarif is not None or args.emit_patch is not None:
                raise VeriSubnetV36SarifError("--out-sarif/--emit-patch not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "rules": 52}, sort_keys=True))
            return 0

        out_sarif_p: Optional[pathlib.Path] = None
        if args.out_sarif is not None:
            try:
                out_sarif_p = v36_aud.validate_safe_output_path(args.out_sarif, forbidden_roots=[STAGE_ROOT], label="--out-sarif")
            except v36_aud.VeriSubnetV36AuditError as exc:
                raise VeriSubnetV36SarifError(str(exc)) from exc

        emit_patch_p: Optional[pathlib.Path] = None
        if args.emit_patch is not None:
            try:
                emit_patch_p = v36_aud.validate_safe_output_path(args.emit_patch, forbidden_roots=[STAGE_ROOT], label="--emit-patch")
            except v36_aud.VeriSubnetV36AuditError as exc:
                raise VeriSubnetV36SarifError(str(exc)) from exc

        if args.validate_sarif is not None:
            if out_sarif_p or emit_patch_p:
                raise VeriSubnetV36SarifError("--out-sarif/--emit-patch not allowed with --validate-sarif")
            sp = v36_aud.validate_safe_input_file(args.validate_sarif, label="--validate-sarif")
            doc = json.loads(sp.read_text(encoding="ascii"))
            val = validate_v36_sarif_doc(doc, expected_rules=52)
            print(v36_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        if args.export_finney_sarif:
            if emit_patch_p:
                raise VeriSubnetV36SarifError("--emit-patch is only valid with --scan-dir")
            safe_uri = _validate_artifact_uri(args.artifact_uri)
            snap_p = v36_aud.validate_safe_input_file(args.snapshot, label="--snapshot")
            v28_p = v36_aud.validate_safe_input_file(args.v28_delta, label="--v28-delta")
            v29_p = v36_aud.validate_safe_input_file(args.v29_report, label="--v29-report")
            v30_rep = v30_aud.run_v30_audit(snap_p)
            v31_rep = v31_aud.run_v31_audit(snap_p)
            v32_rep = v32_aud.run_v32_audit(snap_p)
            v33_rep = v33_aud.run_v33_audit(snap_p)
            v34_rep = v34_aud.run_v34_audit(snap_p)
            v35_rep = v35_aud.run_v35_audit(snap_p)
            v36_rep = v36_aud.run_v36_audit(snap_p)
            sarif_doc = build_v36_finney_52rule_sarif(
                snap_p, v28_p, v29_p,
                v30_rep, v31_rep, v32_rep, v33_rep, v34_rep, v35_rep, v36_rep,
                artifact_uri=safe_uri,
            )
            val = validate_v36_sarif_doc(sarif_doc, expected_rules=52)
            sarif_txt = v36_aud.canonical_json_bytes(sarif_doc).decode("ascii")
            if out_sarif_p is not None:
                v36_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
            print(v36_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = sarif_doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        # --scan-dir mode
        sdir = validate_safe_scan_dir(args.scan_dir)
        sarif_doc, patch_text, meta = scan_subnet_directory_v36(sdir)
        val = validate_v36_sarif_doc(sarif_doc, expected_rules=52)
        sarif_txt = v36_aud.canonical_json_bytes(sarif_doc).decode("ascii")
        if out_sarif_p is not None:
            v36_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
        if emit_patch_p is not None:
            v36_aud.atomic_write_ascii(emit_patch_p, patch_text, label="--emit-patch")
        out_obj = dict(meta)
        out_obj["sarif_validation"] = val
        print(v36_aud.canonical_json_bytes(out_obj).decode("ascii").strip())
        run0 = sarif_doc["runs"][0]
        return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])
    except (
        VeriSubnetV36SarifError,
        v36_aud.VeriSubnetV36AuditError,
        v35_aud.VeriSubnetV35AuditError,
        v35_sarif.VeriSubnetV35SarifError,
        v34_aud.VeriSubnetV34AuditError,
        v33_aud.VeriSubnetV33AuditError,
        v32_aud.VeriSubnetV32AuditError,
        v31_aud.VeriSubnetV31AuditError,
        v30_aud.VeriSubnetV30AuditError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as exc:
        print(f"VERISUBNET_V36_SARIF_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
