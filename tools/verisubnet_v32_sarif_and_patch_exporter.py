#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V3.2 -- 32-Rule OASIS SARIF v2.1.0 Code Scanning Exporter,
Pure-AST Static Bittensor dTAO/Subtensor Scanner (SARIF results[].fixes[]),
and Deterministic RFC Unified-Diff `--emit-patch` Generator.

Extends the sealed V2.6..V3.1 27-rule catalog with 5 strictly zero-overlap Bittensor rules:
  - VS-V32-001 (CRITICAL, 9.5, CWE-362): Hotkey-Swap / Coldkey-Swap Pending-Weight & Stake-Delegation Hijack
  - VS-V32-002 (CRITICAL, 9.3, CWE-682): Child-Hotkey Take-Rate Oscillation & Delegation-Yield Drain
  - VS-V32-003 (CRITICAL, 9.4, CWE-284): Validator-Miner Self-Dealing Emission Collusion & Yuma Clique Clipping
  - VS-V32-004 (HIGH, 8.7, CWE-400): Subnet Immunity-Period & UID Deregistration-Slot Griefing
  - VS-V32-005 (CRITICAL, 9.5, CWE-682): Root-Proportion vs Alpha-Pool Cross-Subnet Emission Arbitrage & Slippage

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
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
STAGE_ROOT = TOOLS_DIR.parent

TOOL_NAME = "verisubnet-v32-sarif-and-patch-exporter"
TOOL_VERSION = "3.2.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPO_INFO_URI = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
DOCS_BASE_URI = f"{REPO_INFO_URI}/blob/main/README_V32_HOTKEY_SWAP_CHILDKEY_DEREG_AND_ROOT_ARB.md"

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


v30_aud = _load_sibling_tool("verisubnet_v30_aud_for_v32", "verisubnet_v30_gov_slippage_epistula_auditor.py")
v31_aud = _load_sibling_tool("verisubnet_v31_aud_for_v32", "verisubnet_v31_dtao_amm_and_extrinsic_auditor.py")
v31_sarif = _load_sibling_tool("verisubnet_v31_sarif_for_v32", "verisubnet_v31_sarif_and_patch_exporter.py")
v32_aud = _load_sibling_tool("verisubnet_v32_aud_for_sarif", "verisubnet_v32_hotkey_childkey_dereg_auditor.py")


class VeriSubnetV32SarifError(ValueError):
    """Fail-closed V3.2 SARIF/patch exporter error (CLI exit 2)."""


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
            raise VeriSubnetV32SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV32SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV32SarifError(message)


def build_v32_32rule_catalog() -> List[Dict[str, Any]]:
    base27 = v31_sarif.build_v31_27rule_catalog()
    rules: List[Dict[str, Any]] = []
    for r in base27:
        copied = json.loads(json.dumps(r))
        rid = str(copied["id"])
        copied["helpUri"] = f"{DOCS_BASE_URI}#{rid.lower()}"
        rules.append(copied)

    new_v32_rules: List[Dict[str, Any]] = [
        {
            "id": "VS-V32-001",
            "name": "HotkeyColdkeySwapPendingWeightAndStakeHijack",
            "shortDescription": {"text": "Hotkey/coldkey swap carries over pending weights/commits or redirects active delegation without freeze, ownership proof, or >= 2-tempo barrier."},
            "fullDescription": {
                "text": "Detects Bittensor hotkey-swap and coldkey-swap transition handlers that fail to flush pending weights, invalidate unrevealed commits, freeze active delegation during swap windows, verify destination ownership proofs, or enforce >= 2-tempo swap epoch barriers, plus high-stake Finney swap-carryover targets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v32-001",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.5",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-362", "bittensor", "hotkey-swap", "delegation"],
                "cwe": "CWE-362",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V32-002",
            "name": "ChildHotkeyTakeRateOscillationAndYieldDrain",
            "shortDescription": {"text": "Child-hotkey take scheduler allows payout-boundary sandwiching, > 100 bps step jumps, < 20-tempo lock, < 10-tempo upward delay, or > 1800 bps multi-hop cascade."},
            "fullDescription": {
                "text": "Detects multi-epoch child-hotkey take-rate oscillation and delegation-yield drain patterns where child take is not snapshotted at epoch start, steps exceed 100 bps, lock duration is under 20 tempos, upward hikes lack >= 10-tempo notice, or parent+child take cascades past 1800 bps, plus Finney low-permit high-concentration yield targets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v32-002",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.3",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-682", "bittensor", "childkey-take", "oscillation"],
                "cwe": "CWE-682",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V32-003",
            "name": "ValidatorMinerSelfDealingAndCliqueWeightClipping",
            "shortDescription": {"text": "Yuma scoring permits same-coldkey self-voting, skips consensus C_j clipping, sets kappa < 32768, exceeds 2500 bps clique share, or disables bond EMA penalty."},
            "fullDescription": {
                "text": "Detects validator-miner self-dealing emission collusion and clique weight inflation where same-coldkey self-weights are unmasked, Yuma consensus median clipping C_j is disabled, kappa_u16 falls below strict majority 32768, reciprocal clique share exceeds 2500 bps, or bond EMA penalization is disabled, plus Finney top-2 supermajority kappa<32768 subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v32-003",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.4",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-284", "bittensor", "yuma", "self-dealing"],
                "cwe": "CWE-284",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V32-004",
            "name": "SubnetImmunityPeriodAndUidDeregistrationGriefing",
            "shortDescription": {"text": "UID registration/pruning allows immune-UID eviction, non-lowest prune ordering, < 0.1 TAO recycle burn, > 1 reg/block, or disabled burn-difficulty adjustment."},
            "fullDescription": {
                "text": "Detects Bittensor subnet immunity-period and UID deregistration-slot griefing surfaces where immune UIDs can be prematurely pruned, prune order violates strictly-lowest non-immune incentive, recycle burn falls below 100,000,000 rao, burst registrations exceed 1/block, or burn-difficulty adjustment is disabled, plus Finney high-churn inactive-slot subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v32-004",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "8.7",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-400", "bittensor", "immunity-period", "deregistration"],
                "cwe": "CWE-400",
                "verisubnet_severity": "HIGH",
            },
        },
        {
            "id": "VS-V32-005",
            "name": "RootProportionVsAlphaPoolCrossSubnetEmissionArbitrage",
            "shortDescription": {"text": "Cross-subnet emission router uses unsmoothed spot price, > 150 bps hop slippage, < 1,000 TAO reserve floor, > 1800 bps root weight, or > 2500 bps emission share."},
            "fullDescription": {
                "text": "Detects Root-proportion vs dTAO Alpha-pool cross-subnet emission arbitrage and pool-insolvency flaws where emission relies on manipulable spot prices rather than EMA prices, cross-subnet slippage exceeds 150 bps, pool reserve floors drop below 1,000 TAO, root_tao_weight_bps exceeds 1800, or subnet emission share exceeds 2500 bps, plus Finney >= 10x root-weighted-to-pool leverage subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v32-005",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.5",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-682", "bittensor", "root-proportion", "arbitrage"],
                "cwe": "CWE-682",
                "verisubnet_severity": "CRITICAL",
            },
        },
    ]
    rules.extend(new_v32_rules)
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
        raise VeriSubnetV32SarifError("artifact_uri must be a non-empty relative ASCII path")
    if "\x00" in artifact_uri or "\n" in artifact_uri or "\r" in artifact_uri:
        raise VeriSubnetV32SarifError("artifact_uri contains forbidden control characters")
    if not artifact_uri.isascii():
        raise VeriSubnetV32SarifError("artifact_uri must be pure ASCII")
    if artifact_uri.startswith(("/", "\\")) or ":" in artifact_uri or "\\" in artifact_uri:
        raise VeriSubnetV32SarifError(f"artifact_uri must be a relative POSIX path: {artifact_uri}")
    parts = artifact_uri.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise VeriSubnetV32SarifError(f"unsafe path segment in artifact_uri: {artifact_uri}")
    lowered = artifact_uri.lower()
    for tok in v32_aud.RESTRICTED_OUTPUT_TOKENS:
        if tok in lowered:
            raise VeriSubnetV32SarifError(f"restricted token '{tok}' blocked in artifact_uri: {artifact_uri}")
    return artifact_uri


def build_v32_finney_32rule_sarif(
    snapshot_path: pathlib.Path,
    v28_delta_path: pathlib.Path,
    v29_report_path: pathlib.Path,
    v30_report: Mapping[str, Any],
    v31_report: Mapping[str, Any],
    v32_report: Mapping[str, Any],
    artifact_uri: str = "benchmarks/finney_block_9803883_live_snapshot.json",
) -> Dict[str, Any]:
    artifact_uri = _validate_artifact_uri(artifact_uri)
    v31_doc = v31_sarif.build_v31_finney_27rule_sarif(
        snapshot_path, v28_delta_path, v29_report_path, v30_report, v31_report, artifact_uri=artifact_uri
    )
    v31_results = v31_doc["runs"][0]["results"]
    rules32 = build_v32_32rule_catalog()
    rule_idx = {str(r["id"]): idx for idx, r in enumerate(rules32)}

    results: List[Dict[str, Any]] = []
    for res in v31_results:
        copied = json.loads(json.dumps(res))
        copied["ruleIndex"] = rule_idx[str(copied["ruleId"])]
        results.append(copied)

    # Suite 1 (VS-V32-001): Finney high-stake hotkey-swap carryover exposure
    for sub in v32_report["suite_1_hotkey_swap_hijack"]["finney_swap_hijack_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        top1 = int(sub["top1_stake_share_bps"])
        alpha_rao = int(sub["top1_direct_alpha_stake_rao"])
        line = 6100 + sn
        results.append({
            "ruleId": "VS-V32-001",
            "ruleIndex": rule_idx["VS-V32-001"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney SN{sn} ({name}) top hotkey {sub['top_validator_hotkey']} controls {top1} bps "
                    f"and {alpha_rao} rao direct Alpha stake (>= 400,000 Alpha); mid-epoch hotkey/coldkey swap "
                    "without flushing pending weights, invalidating unrevealed commits, freezing delegation, and "
                    "enforcing >= 2-tempo barrier risks pending-weight and delegation hijack."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V32-001", artifact_uri, line, f"sn{sn}:hk{top1}")},
            "properties": {"netuid": sn, "verisubnet_severity": "CRITICAL", "cwe": "CWE-362"},
        })

    # Suite 2 (VS-V32-002): Finney low-permit high-concentration child-hotkey take oscillation surface
    for sub in v32_report["suite_2_childkey_take_oscillation"]["finney_childkey_osc_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        vperm = int(sub["validator_permit_count"])
        top3 = int(sub["top3_stake_share_bps"])
        line = 6200 + sn
        results.append({
            "ruleId": "VS-V32-002",
            "ruleIndex": rule_idx["VS-V32-002"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney SN{sn} ({name}) has only {vperm} validator permits with {top3} bps top-3 stake share; "
                    "multi-epoch child-hotkey take oscillation or payout-boundary take sandwiching captures dominant "
                    "delegated yield. Enforce epoch-start take snapshotting, <= 100 bps step, >= 20-tempo lock, and <= 1800 bps combined cap."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V32-002", artifact_uri, line, f"sn{sn}:vp{vperm}:t3{top3}")},
            "properties": {"netuid": sn, "verisubnet_severity": "CRITICAL", "cwe": "CWE-682"},
        })

    # Suite 3 (VS-V32-003): Finney top-2 clique >= 85% with kappa < 32768 Yuma clipping gap
    for sub in v32_report["suite_3_yuma_self_dealing_clipping"]["finney_clique_clip_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        top2 = int(sub["top2_stake_share_bps"])
        kappa = int(sub["kappa_u16"])
        line = 6300 + sn
        results.append({
            "ruleId": "VS-V32-003",
            "ruleIndex": rule_idx["VS-V32-003"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney SN{sn} ({name}) top-2 validators hold {top2} bps (>= 8500 bps) while kappa_u16={kappa} (< 32768), "
                    "exposing validator-miner self-dealing and clique weight inflation past Yuma consensus clipping. "
                    "Enforce same-coldkey self-weight masking, Yuma C_j clipping, kappa_u16 >= 32768, and bond EMA penalty."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V32-003", artifact_uri, line, f"sn{sn}:t2{top2}:k{kappa}")},
            "properties": {"netuid": sn, "verisubnet_severity": "CRITICAL", "cwe": "CWE-284"},
        })

    # Suite 4 (VS-V32-004): Finney high-churn inactive UID slots exposing immunity/deregistration griefing
    for sub in v32_report["suite_4_uid_deregistration_griefing"]["finney_dereg_griefing_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        act = int(sub["active_neurons"])
        sub_n = int(sub["subnetwork_n"])
        inact_bps = int(sub["inactive_slot_share_bps"])
        line = 6400 + sn
        results.append({
            "ruleId": "VS-V32-004",
            "ruleIndex": rule_idx["VS-V32-004"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney SN{sn} ({name}) has only {act}/{sub_n} active neurons ({inact_bps} bps inactive UID slots), "
                    "amplifying UID deregistration-slot griefing and immunity-period churn pressure. "
                    "Enforce strict immunity protection, lowest non-immune prune order, >= 0.1 TAO burn floor, <= 1 reg/block, and burn difficulty adjustment."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V32-004", artifact_uri, line, f"sn{sn}:act{act}:n{sub_n}")},
            "properties": {"netuid": sn, "verisubnet_severity": "HIGH", "cwe": "CWE-400"},
        })

    # Suite 5 (VS-V32-005): Finney >= 10x Root-weighted-to-pool cross-subnet emission arbitrage leverage
    for sub in v32_report["suite_5_root_alpha_cross_subnet_arb"]["finney_root_arb_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        ratio = int(sub["root_weighted_to_pool_ratio_int"])
        line = 6500 + sn
        results.append({
            "ruleId": "VS-V32-005",
            "ruleIndex": rule_idx["VS-V32-005"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney SN{sn} ({name}) root-weighted TAO stake is {ratio}x (>= 10x) its dTAO TAO reserve "
                    f"(subnet_tao_pool_rao={sub['subnet_tao_pool_rao']}), creating acute cross-subnet emission and "
                    "Root-proportion arbitrage leverage. Enforce EMA emission pricing, <= 150 bps hop slippage, >= 1,000 TAO reserve floor, and <= 1800 bps root weight."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V32-005", artifact_uri, line, f"sn{sn}:rt{ratio}")},
            "properties": {"netuid": sn, "verisubnet_severity": "CRITICAL", "cwe": "CWE-682"},
        })

    run_props = {
        "schema": "verisubnet_v32_finney_32rule_sarif_v1",
        "rules_count": len(rules32),
        "results_count": len(results),
        "v31_preserved_findings": len(v31_results),
        "v32_new_findings": len(results) - len(v31_results),
        "finney_t1_block_number": v32_report["finney_t1_block_number"],
        "v32_deterministic_core_sha256": v32_report["deterministic_core_sha256"],
        "honest_scope_disclosure": v32_report["honest_scope_disclosure"],
    }
    return _make_sarif_envelope(rules32, results, run_props)


# ---------------------------------------------------------------------------
# Pure-AST Static Bittensor V3.2 Scanner + SARIF fixes[] + --emit-patch
# ---------------------------------------------------------------------------
def validate_safe_scan_dir(raw_path: str) -> pathlib.Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise VeriSubnetV32SarifError("--scan-dir must be a non-empty directory path")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise VeriSubnetV32SarifError("--scan-dir contains forbidden control characters")
    collapsed = v32_aud.collapse_leading_slashes(raw_path)
    if v32_aud.is_protected_system_path(collapsed):
        raise VeriSubnetV32SarifError(f"--scan-dir inside protected system prefix rejected: {raw_path}")
    p = pathlib.Path(collapsed)
    if ".." in p.parts:
        raise VeriSubnetV32SarifError("--scan-dir traversal '..' rejected")
    try:
        v32_aud.check_no_symlink_components(p, "--scan-dir")
    except v32_aud.VeriSubnetV32AuditError as exc:
        raise VeriSubnetV32SarifError(str(exc)) from exc
    resolved = p.resolve()
    if v32_aud.is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV32SarifError(f"--scan-dir inside protected system prefix rejected: {resolved}")
    if not resolved.is_dir():
        raise VeriSubnetV32SarifError(f"--scan-dir does not exist or is not a directory: {raw_path}")
    for dp, dns, fns in os.walk(resolved, followlinks=False):
        for dn in dns:
            if (pathlib.Path(dp) / dn).is_symlink():
                raise VeriSubnetV32SarifError(f"symlink directory inside --scan-dir rejected: {dn}")
        for fn in fns:
            if (pathlib.Path(dp) / fn).is_symlink():
                raise VeriSubnetV32SarifError(f"symlink file inside --scan-dir rejected: {fn}")
    return resolved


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


def scan_subnet_directory_v32(scan_dir: pathlib.Path) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
    rules32 = build_v32_32rule_catalog()
    rule_idx = {str(r["id"]): i for i, r in enumerate(rules32)}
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
            raise VeriSubnetV32SarifError(f"syntax error in {rel_uri}: {exc}") from exc

        file_line_edits: Dict[int, str] = {}

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            defs = _extract_fn_defaults(node)

            # Rule 1: VS-V32-001 (Hotkey/Coldkey Swap Pending-Weight & Stake-Delegation Hijack)
            if {
                "flush_pending_weights_on_swap",
                "invalidate_pending_commits",
                "freeze_delegation_on_swap",
                "require_dest_ownership_proof",
                "swap_epoch_barrier_tempos",
            }.issubset(defs.keys()):
                fw_node, fw_val = defs["flush_pending_weights_on_swap"]
                ic_node, ic_val = defs["invalidate_pending_commits"]
                fd_node, fd_val = defs["freeze_delegation_on_swap"]
                rp_node, rp_val = defs["require_dest_ownership_proof"]
                sb_node, sb_val = defs["swap_epoch_barrier_tempos"]
                bad = (
                    (fw_val is not True)
                    or (ic_val is not True)
                    or (fd_val is not True)
                    or (rp_val is not True)
                    or (not _is_strict_int(sb_val) or sb_val < v32_aud.V32_MIN_SWAP_EPOCH_BARRIER_TEMPOS)
                )
                if bad:
                    edit_map_rule: Dict[int, str] = {}
                    for aname, anode, safe_v in (
                        ("flush_pending_weights_on_swap", fw_node, "True"),
                        ("invalidate_pending_commits", ic_node, "True"),
                        ("freeze_delegation_on_swap", fd_node, "True"),
                        ("require_dest_ownership_proof", rp_node, "True"),
                        ("swap_epoch_barrier_tempos", sb_node, "2"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce swap pending-weight flush, commit invalidation, delegation freeze, ownership proof, and >= 2-tempo barrier in {node.name} (VS-V32-001).",
                    )
                    results.append({
                        "ruleId": "VS-V32-001",
                        "ruleIndex": rule_idx["VS-V32-001"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits hotkey/coldkey swap pending-weight carryover or unguarded stake-delegation redirect."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V32-001", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-362"},
                    })

            # Rule 2: VS-V32-002 (Child-Hotkey Take-Rate Oscillation & Delegation-Yield Drain)
            if {
                "snapshot_take_at_epoch_start",
                "max_child_take_step_bps",
                "min_take_lock_tempos",
                "upward_take_delay_tempos",
                "enforce_combined_take_cap",
            }.issubset(defs.keys()):
                st_node, st_val = defs["snapshot_take_at_epoch_start"]
                ms_node, ms_val = defs["max_child_take_step_bps"]
                ml_node, ml_val = defs["min_take_lock_tempos"]
                ud_node, ud_val = defs["upward_take_delay_tempos"]
                ec_node, ec_val = defs["enforce_combined_take_cap"]
                bad = (
                    (st_val is not True)
                    or (not _is_strict_int(ms_val) or ms_val <= 0 or ms_val > v32_aud.V32_MAX_CHILD_TAKE_STEP_BPS)
                    or (not _is_strict_int(ml_val) or ml_val < v32_aud.V32_MIN_TAKE_LOCK_TEMPOS)
                    or (not _is_strict_int(ud_val) or ud_val < v32_aud.V32_MIN_UPWARD_TAKE_DELAY_TEMPOS)
                    or (ec_val is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("snapshot_take_at_epoch_start", st_node, "True"),
                        ("max_child_take_step_bps", ms_node, "100"),
                        ("min_take_lock_tempos", ml_node, "20"),
                        ("upward_take_delay_tempos", ud_node, "10"),
                        ("enforce_combined_take_cap", ec_node, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce epoch-start take snapshotting, <= 100 bps step, >= 20-tempo lock, >= 10-tempo upward delay, and combined take cap in {node.name} (VS-V32-002).",
                    )
                    results.append({
                        "ruleId": "VS-V32-002",
                        "ruleIndex": rule_idx["VS-V32-002"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits child-hotkey take-rate oscillation, payout-boundary sandwiching, or multi-hop take cascade."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V32-002", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-682"},
                    })

            # Rule 3: VS-V32-003 (Validator-Miner Self-Dealing & Yuma Consensus Clique Clipping)
            if {
                "ban_same_coldkey_self_weight",
                "enforce_yuma_consensus_clip",
                "yuma_kappa_u16",
                "max_clique_weight_share_bps",
                "enable_bond_ema_penalty",
            }.issubset(defs.keys()):
                bs_node, bs_val = defs["ban_same_coldkey_self_weight"]
                yc_node, yc_val = defs["enforce_yuma_consensus_clip"]
                yk_node, yk_val = defs["yuma_kappa_u16"]
                mc_node, mc_val = defs["max_clique_weight_share_bps"]
                bp_node, bp_val = defs["enable_bond_ema_penalty"]
                bad = (
                    (bs_val is not True)
                    or (yc_val is not True)
                    or (not _is_strict_int(yk_val) or yk_val < v32_aud.V32_MIN_YUMA_KAPPA_U16 or yk_val > v32_aud.U16_MAX)
                    or (not _is_strict_int(mc_val) or mc_val <= 0 or mc_val > v32_aud.V32_MAX_CLIQUE_WEIGHT_SHARE_BPS)
                    or (bp_val is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("ban_same_coldkey_self_weight", bs_node, "True"),
                        ("enforce_yuma_consensus_clip", yc_node, "True"),
                        ("yuma_kappa_u16", yk_node, "32768"),
                        ("max_clique_weight_share_bps", mc_node, "2500"),
                        ("enable_bond_ema_penalty", bp_node, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce same-coldkey self-weight ban, Yuma consensus clipping, kappa=32768, <= 2500 bps clique cap, and bond EMA penalty in {node.name} (VS-V32-003).",
                    )
                    results.append({
                        "ruleId": "VS-V32-003",
                        "ruleIndex": rule_idx["VS-V32-003"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` weakens Yuma consensus clipping, same-coldkey self-dealing masking, clique cap, or bond EMA penalty."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V32-003", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-284"},
                    })

            # Rule 4: VS-V32-004 (Subnet Immunity-Period & UID Deregistration-Slot Griefing)
            if {
                "respect_immunity_on_prune",
                "prune_strictly_lowest_non_immune",
                "min_recycle_burn_rao",
                "max_regs_per_block",
                "enable_burn_difficulty_adjustment",
            }.issubset(defs.keys()):
                ri_node, ri_val = defs["respect_immunity_on_prune"]
                pl_node, pl_val = defs["prune_strictly_lowest_non_immune"]
                mb_node, mb_val = defs["min_recycle_burn_rao"]
                mr_node, mr_val = defs["max_regs_per_block"]
                bd_node, bd_val = defs["enable_burn_difficulty_adjustment"]
                bad = (
                    (ri_val is not True)
                    or (pl_val is not True)
                    or (not _is_strict_int(mb_val) or mb_val < v32_aud.V32_MIN_RECYCLE_BURN_RAO)
                    or (not _is_strict_int(mr_val) or mr_val <= 0 or mr_val > v32_aud.V32_MAX_REGS_PER_BLOCK)
                    or (bd_val is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("respect_immunity_on_prune", ri_node, "True"),
                        ("prune_strictly_lowest_non_immune", pl_node, "True"),
                        ("min_recycle_burn_rao", mb_node, "100000000"),
                        ("max_regs_per_block", mr_node, "1"),
                        ("enable_burn_difficulty_adjustment", bd_node, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce immunity protection, strictly-lowest non-immune pruning, >= 0.1 TAO burn floor, <= 1 reg/block, and burn difficulty adjustment in {node.name} (VS-V32-004).",
                    )
                    results.append({
                        "ruleId": "VS-V32-004",
                        "ruleIndex": rule_idx["VS-V32-004"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits immune-UID eviction, inverted prune ordering, cheap registration flooding, or static burn difficulty."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V32-004", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-400"},
                    })

            # Rule 5: VS-V32-005 (Root-Proportion vs Alpha-Pool Cross-Subnet Emission Arbitrage)
            if {
                "use_ema_price_for_emission",
                "max_cross_subnet_slippage_bps",
                "min_pool_reserve_floor_rao",
                "root_tao_weight_bps",
                "max_subnet_emission_share_bps",
            }.issubset(defs.keys()):
                em_node, em_val = defs["use_ema_price_for_emission"]
                cs_node, cs_val = defs["max_cross_subnet_slippage_bps"]
                pf_node, pf_val = defs["min_pool_reserve_floor_rao"]
                rw_node, rw_val = defs["root_tao_weight_bps"]
                es_node, es_val = defs["max_subnet_emission_share_bps"]
                bad = (
                    (em_val is not True)
                    or (not _is_strict_int(cs_val) or cs_val <= 0 or cs_val > v32_aud.V32_MAX_CROSS_SUBNET_SLIPPAGE_BPS)
                    or (not _is_strict_int(pf_val) or pf_val < v32_aud.V32_MIN_POOL_RESERVE_FLOOR_RAO)
                    or (not _is_strict_int(rw_val) or rw_val < 0 or rw_val > v32_aud.V32_MAX_ROOT_TAO_WEIGHT_BPS)
                    or (not _is_strict_int(es_val) or es_val <= 0 or es_val > v32_aud.V32_MAX_SUBNET_EMISSION_SHARE_BPS)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("use_ema_price_for_emission", em_node, "True"),
                        ("max_cross_subnet_slippage_bps", cs_node, "150"),
                        ("min_pool_reserve_floor_rao", pf_node, "1000000000000"),
                        ("root_tao_weight_bps", rw_node, "1800"),
                        ("max_subnet_emission_share_bps", es_node, "2500"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce EMA emission pricing, <= 150 bps cross-subnet slippage, >= 1,000 TAO reserve floor, <= 1800 bps root weight, and <= 2500 bps emission cap in {node.name} (VS-V32-005).",
                    )
                    results.append({
                        "ruleId": "VS-V32-005",
                        "ruleIndex": rule_idx["VS-V32-005"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` exposes Root-proportion vs Alpha-pool cross-subnet emission arbitrage or pool-reserve insolvency."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V32-005", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-682"},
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
        "schema": "verisubnet_v32_static_autofix_32rule_sarif_v1",
        "rules_count": len(rules32),
        "results_count": len(results),
        "files_scanned": files_scanned,
        "files_patched": files_patched,
        "patch_hunks": hunks_emitted,
        "patch_sha256": hashlib.sha256(patch_text.encode("ascii")).hexdigest(),
    }
    sarif_doc = _make_sarif_envelope(rules32, results, run_props)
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


def validate_v32_sarif_doc(doc: Any, expected_rules: int = 32) -> Dict[str, Any]:
    if not isinstance(doc, Mapping):
        raise VeriSubnetV32SarifError("SARIF JSON root must be an object")
    if doc.get("version") != SARIF_VERSION or doc.get("$schema") != SARIF_SCHEMA_URI:
        raise VeriSubnetV32SarifError("SARIF version or $schema mismatch")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1 or not isinstance(runs[0], Mapping):
        raise VeriSubnetV32SarifError("SARIF must contain exactly 1 valid run object")
    run0 = runs[0]
    tool_obj = run0.get("tool")
    driver_obj = tool_obj.get("driver") if isinstance(tool_obj, Mapping) else None
    rules = driver_obj.get("rules") if isinstance(driver_obj, Mapping) else None
    if not isinstance(rules, list) or len(rules) != expected_rules:
        raise VeriSubnetV32SarifError(f"expected {expected_rules} SARIF rules, got {len(rules) if isinstance(rules, list) else 'invalid'}")
    rule_ids: Dict[str, int] = {}
    for idx, r in enumerate(rules):
        if not isinstance(r, Mapping):
            raise VeriSubnetV32SarifError(f"rule[{idx}] must be an object")
        rid = str(r.get("id", ""))
        if not rid or rid in rule_ids:
            raise VeriSubnetV32SarifError(f"duplicate or empty SARIF rule id: {rid}")
        props = r.get("properties", {})
        if not isinstance(props, Mapping):
            raise VeriSubnetV32SarifError(f"rule {rid} properties must be an object")
        if not CWE_RE.match(str(props.get("cwe", ""))):
            raise VeriSubnetV32SarifError(f"invalid CWE on rule {rid}")
        if not SEC_SEV_RE.match(str(props.get("security-severity", ""))):
            raise VeriSubnetV32SarifError(f"invalid security-severity on rule {rid}")
        huri = str(r.get("helpUri", ""))
        if not huri.endswith(f"#{rid.lower()}"):
            raise VeriSubnetV32SarifError(f"rule {rid} helpUri anchor mismatch: {huri}")
        rule_ids[rid] = idx

    results = run0.get("results")
    if not isinstance(results, list):
        raise VeriSubnetV32SarifError("SARIF results must be a list")
    sev_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    fixes_total = 0
    for i, res in enumerate(results):
        if not isinstance(res, Mapping):
            raise VeriSubnetV32SarifError(f"result[{i}] must be an object")
        rid = str(res.get("ruleId", ""))
        if rid not in rule_ids:
            raise VeriSubnetV32SarifError(f"result[{i}] unknown ruleId: {rid}")
        if res.get("ruleIndex") != rule_ids[rid]:
            raise VeriSubnetV32SarifError(f"result[{i}] ruleIndex mismatch for {rid}")
        pfp = res.get("partialFingerprints", {})
        fp = str(pfp.get("primaryLocationLineHash", "")) if isinstance(pfp, Mapping) else ""
        if not HEX64_RE.match(fp):
            raise VeriSubnetV32SarifError(f"result[{i}] invalid primaryLocationLineHash")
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
        "status": "VERISUBNET_V32_SARIF_VALID",
        "rules_count": len(rules),
        "results_count": len(results),
        "fixes_total": fixes_total,
        "severity_counts": sev_counts,
        "sarif_sha256": v32_aud.sha256_bytes(v32_aud.canonical_json_bytes(doc)),
    }


def compute_gate_exit(
    results: Sequence[Mapping[str, Any]],
    fail_on: str,
    rules: Optional[Sequence[Mapping[str, Any]]] = None,
) -> int:
    thresh = SEVERITY_RANK.get(fail_on.upper())
    if thresh is None:
        raise VeriSubnetV32SarifError(f"invalid --fail-on threshold: {fail_on}")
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
    p = FailClosedArgumentParser(description="VeriSubnet V3.2 32-Rule SARIF 2.1.0 & Static Patch Exporter")
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version and exit 0")
    p.add_argument("--export-finney-sarif", action=OnceStoreTrueAction, help="Export 32-rule Finney SARIF 2.1.0")
    p.add_argument("--scan-dir", action=OnceStoreAction, default="", help="Static AST scan Bittensor subnet directory")
    p.add_argument("--validate-sarif", action=OnceStoreAction, default="", help="Validate an OASIS SARIF v2.1.0 JSON file")
    p.add_argument("--snapshot", action=OnceStoreAction, default=str(v32_aud.DEFAULT_T1_SNAPSHOT_PATH), help="Pinned Finney T1 snapshot JSON")
    p.add_argument("--v28-delta", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v28_finney_delta_mev_report.json"), help="Committed V2.8 delta report JSON")
    p.add_argument("--v29-report", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v29_dtao_crv2_extrinsic_report.json"), help="Committed V2.9 report JSON")
    p.add_argument("--out-sarif", action=OnceStoreAction, default="", help="Optional safe temp SARIF output path (outside stage root)")
    p.add_argument("--emit-patch", action=OnceStoreAction, default="", help="Optional safe temp RFC unified-diff patch path (outside stage root)")
    p.add_argument("--fail-on", action=OnceStoreAction, default="none", help="Gate threshold: critical|high|moderate|low|none")
    p.add_argument("--artifact-uri", action=OnceStoreAction, default="benchmarks/finney_block_9803883_live_snapshot.json", help="Safe relative artifactLocation.uri")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        v32_aud.enforce_zero_paid_gpu_env()
        args = build_parser().parse_args(argv)
        modes = sum(bool(x) for x in (args.version, args.export_finney_sarif, bool(args.scan_dir), bool(args.validate_sarif)))
        if modes != 1:
            raise VeriSubnetV32SarifError("exactly one mode required: --version, --export-finney-sarif, --scan-dir, or --validate-sarif")
        if args.fail_on.upper() not in SEVERITY_RANK:
            raise VeriSubnetV32SarifError(f"invalid --fail-on value: {args.fail_on}")
        if args.version:
            if args.out_sarif or args.emit_patch:
                raise VeriSubnetV32SarifError("--out-sarif/--emit-patch not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "rules": 32}, sort_keys=True))
            return 0

        out_sarif_p: Optional[pathlib.Path] = None
        if args.out_sarif:
            try:
                out_sarif_p = v32_aud.validate_safe_output_path(args.out_sarif, forbidden_roots=[STAGE_ROOT], label="--out-sarif")
            except v32_aud.VeriSubnetV32AuditError as exc:
                raise VeriSubnetV32SarifError(str(exc)) from exc

        emit_patch_p: Optional[pathlib.Path] = None
        if args.emit_patch:
            try:
                emit_patch_p = v32_aud.validate_safe_output_path(args.emit_patch, forbidden_roots=[STAGE_ROOT], label="--emit-patch")
            except v32_aud.VeriSubnetV32AuditError as exc:
                raise VeriSubnetV32SarifError(str(exc)) from exc

        if args.validate_sarif:
            if out_sarif_p or emit_patch_p:
                raise VeriSubnetV32SarifError("--out-sarif/--emit-patch not allowed with --validate-sarif")
            sp = v32_aud.validate_safe_input_file(args.validate_sarif, label="--validate-sarif")
            doc = json.loads(sp.read_text(encoding="ascii"))
            val = validate_v32_sarif_doc(doc, expected_rules=32)
            print(v32_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        if args.export_finney_sarif:
            if emit_patch_p:
                raise VeriSubnetV32SarifError("--emit-patch is only valid with --scan-dir")
            safe_uri = _validate_artifact_uri(args.artifact_uri)
            snap_p = v32_aud.validate_safe_input_file(args.snapshot, label="--snapshot")
            v28_p = v32_aud.validate_safe_input_file(args.v28_delta, label="--v28-delta")
            v29_p = v32_aud.validate_safe_input_file(args.v29_report, label="--v29-report")
            v30_rep = v30_aud.run_v30_audit(snap_p)
            v31_rep = v31_aud.run_v31_audit(snap_p)
            v32_rep = v32_aud.run_v32_audit(snap_p)
            sarif_doc = build_v32_finney_32rule_sarif(snap_p, v28_p, v29_p, v30_rep, v31_rep, v32_rep, artifact_uri=safe_uri)
            val = validate_v32_sarif_doc(sarif_doc, expected_rules=32)
            sarif_txt = v32_aud.canonical_json_bytes(sarif_doc).decode("ascii")
            if out_sarif_p is not None:
                v32_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
            print(v32_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = sarif_doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        # --scan-dir mode
        sdir = validate_safe_scan_dir(args.scan_dir)
        sarif_doc, patch_text, meta = scan_subnet_directory_v32(sdir)
        val = validate_v32_sarif_doc(sarif_doc, expected_rules=32)
        sarif_txt = v32_aud.canonical_json_bytes(sarif_doc).decode("ascii")
        if out_sarif_p is not None:
            v32_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
        if emit_patch_p is not None:
            v32_aud.atomic_write_ascii(emit_patch_p, patch_text, label="--emit-patch")
        out_obj = dict(meta)
        out_obj["sarif_validation"] = val
        print(v32_aud.canonical_json_bytes(out_obj).decode("ascii").strip())
        run0 = sarif_doc["runs"][0]
        return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])
    except (
        VeriSubnetV32SarifError,
        v32_aud.VeriSubnetV32AuditError,
        v31_aud.VeriSubnetV31AuditError,
        v31_sarif.VeriSubnetV31SarifError,
        v30_aud.VeriSubnetV30AuditError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as exc:
        print(f"VERISUBNET_V32_SARIF_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
