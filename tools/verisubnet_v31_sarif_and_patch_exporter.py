#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V3.1 -- 27-Rule OASIS SARIF v2.1.0 Code Scanning Exporter,
Pure-AST Static Bittensor dTAO/Extrinsic Scanner (SARIF results[].fixes[]),
and Deterministic RFC Unified-Diff `--emit-patch` Generator.

Extends the sealed V2.6..V3.0 22-rule catalog with 5 new Bittensor-native rules:
  - VS-V31-001 (CRITICAL, 9.5, CWE-682): dTAO Alpha-Pool Bidirectional Slippage / Sandwich Invariant Violation
  - VS-V31-002 (CRITICAL, 9.2, CWE-284): Subnet Owner Take-Rate & Emission-Burn Manipulation
  - VS-V31-003 (HIGH, 8.6, CWE-294): Commit-Reveal v3 Weight-Reveal Epoch Drift / Replay
  - VS-V31-004 (HIGH, 8.4, CWE-682): Validator Delegation Rounding / Dust-Drain Accounting Drift
  - VS-V31-005 (CRITICAL, 9.4, CWE-269): Coldkey-Swap / Childkey-Take Privilege Escalation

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

TOOL_NAME = "verisubnet-v31-sarif-and-patch-exporter"
TOOL_VERSION = "3.1.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPO_INFO_URI = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
DOCS_BASE_URI = f"{REPO_INFO_URI}/blob/main/README_V31_DTAO_AMM_AND_EXTRINSIC_INVARIANTS.md"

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


v30_aud = _load_sibling_tool("verisubnet_v30_aud_for_v31", "verisubnet_v30_gov_slippage_epistula_auditor.py")
v30_sarif = _load_sibling_tool("verisubnet_v30_sarif_for_v31", "verisubnet_v30_sarif_and_patch_exporter.py")
v31_aud = _load_sibling_tool("verisubnet_v31_aud_for_sarif", "verisubnet_v31_dtao_amm_and_extrinsic_auditor.py")


class VeriSubnetV31SarifError(ValueError):
    """Fail-closed V3.1 SARIF/patch exporter error (CLI exit 2)."""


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
            raise VeriSubnetV31SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV31SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV31SarifError(message)


def build_v31_27rule_catalog() -> List[Dict[str, Any]]:
    base22 = v30_sarif.build_v30_22rule_catalog()
    rules: List[Dict[str, Any]] = []
    for r in base22:
        copied = json.loads(json.dumps(r))
        rid = str(copied["id"])
        copied["helpUri"] = f"{DOCS_BASE_URI}#{rid.lower()}"
        rules.append(copied)

    new_v31_rules: List[Dict[str, Any]] = [
        {
            "id": "VS-V31-001",
            "name": "DtaoAlphaPoolBidirectionalSlippageSandwichInvariant",
            "shortDescription": {"text": "dTAO alpha-pool add_stake/remove_stake omits positive min_out_rao, <=150 bps price-impact bound, or x*y=k invariant check."},
            "fullDescription": {
                "text": "Detects Bittensor dTAO bidirectional alpha-pool swap handlers permitting zero/negative min_out_rao, unbounded price impact (> 150 bps), or disabled x*y=k monotonicity enforcement, plus Finney thin-liquidity pools with >= 300 bps 500-TAO bidirectional swap impact."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v31-001",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.5",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-682", "bittensor", "dtao", "amm", "slippage"],
                "cwe": "CWE-682",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V31-002",
            "name": "SubnetOwnerTakeRateAndEmissionBurnManipulation",
            "shortDescription": {"text": "Subnet owner take-rate (> 1800 bps), silent emission burn (> 2000 bps), short notice (< 10 tempos), or unsafe tempo outside [100, 720]."},
            "fullDescription": {
                "text": "Detects subnet owner fee/emission policies allowing owner_take_bps > 1800, silent emission_burn_bps > 2000, combined > 3000 bps, notice_tempos < 10, or tempo_blocks outside [100, 720], plus Finney subnets whose tempo breaks safe owner-policy notice windows."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v31-002",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.2",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-284", "bittensor", "emission-burn", "owner-take"],
                "cwe": "CWE-284",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V31-003",
            "name": "CommitRevealV3WeightRevealEpochDriftReplay",
            "shortDescription": {"text": "CRv3 weight-reveal handler allows stale salt replay, expired reveal window (> 3 tempos), unbound epoch commitment, or tempo outside [100, 720]."},
            "fullDescription": {
                "text": "Detects Bittensor Commit-Reveal v3 weight reveal logic missing min_conceal_tempos >= 1, max_reveal_window_tempos <= 3, tempo-aligned epoch/salt commitment binding, or replay-salt rejection, plus Finney subnets with extreme tempo drift."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v31-003",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "8.6",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-294", "bittensor", "crv3", "replay"],
                "cwe": "CWE-294",
                "verisubnet_severity": "HIGH",
            },
        },
        {
            "id": "VS-V31-004",
            "name": "ValidatorDelegationRoundingDustDrainAccountingDrift",
            "shortDescription": {"text": "Validator delegation accounting omits >= 0.1 TAO dust floor or exact integer divmod remainder reconciliation (nonzero rao drift)."},
            "fullDescription": {
                "text": "Detects multi-nominator stake/unstake reward accounting routines permitting sub-0.1-TAO dust probes (< 100,000,000 rao), disabled remainder reconciliation, or nonzero max_rounding_drift_rao, plus Finney high-overhang subnets amplifying integer dust risk."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v31-004",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "8.4",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-682", "bittensor", "delegation", "dust-drain"],
                "cwe": "CWE-682",
                "verisubnet_severity": "HIGH",
            },
        },
        {
            "id": "VS-V31-005",
            "name": "ColdkeySwapAndChildkeyTakePrivilegeEscalation",
            "shortDescription": {"text": "Coldkey swap lacks >= 36,000-block cooldown / multisig, or childkey take (> 1800 bps) / proportion (> 65535) lacks guardrails."},
            "fullDescription": {
                "text": "Detects Bittensor coldkey-swap and childkey-take administrative handlers missing >= 36,000-block swap cooldown, multisig approval, <= 1800 bps childkey take cap, >= 7,200-block childkey cooldown, or u16 proportion bounds, plus Finney >= 70% single-hotkey escalation surfaces."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v31-005",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.4",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-269", "bittensor", "coldkey-swap", "childkey-take"],
                "cwe": "CWE-269",
                "verisubnet_severity": "CRITICAL",
            },
        },
    ]
    rules.extend(new_v31_rules)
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
        raise VeriSubnetV31SarifError("artifact_uri must be a non-empty relative ASCII path")
    if "\x00" in artifact_uri or "\n" in artifact_uri or "\r" in artifact_uri:
        raise VeriSubnetV31SarifError("artifact_uri contains forbidden control characters")
    if not artifact_uri.isascii():
        raise VeriSubnetV31SarifError("artifact_uri must be pure ASCII")
    if artifact_uri.startswith(("/", "\\")) or ":" in artifact_uri or "\\" in artifact_uri:
        raise VeriSubnetV31SarifError(f"artifact_uri must be a relative POSIX path: {artifact_uri}")
    parts = artifact_uri.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise VeriSubnetV31SarifError(f"unsafe path segment in artifact_uri: {artifact_uri}")
    lowered = artifact_uri.lower()
    for tok in v31_aud.RESTRICTED_OUTPUT_TOKENS:
        if tok in lowered:
            raise VeriSubnetV31SarifError(f"restricted token '{tok}' blocked in artifact_uri: {artifact_uri}")
    return artifact_uri


def build_v31_finney_27rule_sarif(
    snapshot_path: pathlib.Path,
    v28_delta_path: pathlib.Path,
    v29_report_path: pathlib.Path,
    v30_report: Mapping[str, Any],
    v31_report: Mapping[str, Any],
    artifact_uri: str = "benchmarks/finney_block_9803883_live_snapshot.json",
) -> Dict[str, Any]:
    artifact_uri = _validate_artifact_uri(artifact_uri)
    v30_doc = v30_sarif.build_v30_finney_22rule_sarif(
        snapshot_path, v28_delta_path, v29_report_path, v30_report, artifact_uri=artifact_uri
    )
    v30_results = v30_doc["runs"][0]["results"]
    rules27 = build_v31_27rule_catalog()
    rule_idx = {str(r["id"]): idx for idx, r in enumerate(rules27)}

    results: List[Dict[str, Any]] = []
    for res in v30_results:
        copied = json.loads(json.dumps(res))
        copied["ruleIndex"] = rule_idx[str(copied["ruleId"])]
        results.append(copied)

    # Suite 1 (VS-V31-001): Finney 500-TAO bidirectional slippage exposed pools
    for pool in v31_report["suite_1_dtao_bidirectional_amm"]["bidirectional_exposed_pools"]:
        sn = int(pool["netuid"])
        name = str(pool["name"])
        imp_bps = int(pool["max_bidirectional_impact_bps"])
        line = 5100 + sn
        results.append({
            "ruleId": "VS-V31-001",
            "ruleIndex": rule_idx["VS-V31-001"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney SN{sn} ({name}) dTAO pool incurs {imp_bps} bps (>= 300 bps) bidirectional "
                    f"price impact on a 500-TAO add_stake/remove_stake probe (tao_pool_rao={pool['tao_pool_rao']}). "
                    "Enforce positive min_out_rao, max_price_impact_bps <= 150, and x*y=k invariant verification."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V31-001", artifact_uri, line, f"sn{sn}:imp{imp_bps}")},
            "properties": {"netuid": sn, "verisubnet_severity": "CRITICAL", "cwe": "CWE-682"},
        })

    # Suite 2 (VS-V31-002): Finney tempo anomalies breaking owner take-rate/emission-burn notice windows
    for anom in v31_report["suite_2_owner_take_emission_burn"]["finney_tempo_anchor_anomalies"]:
        sn = int(anom["netuid"])
        name = str(anom["name"])
        tb = int(anom["tempo_blocks"])
        line = 5200 + sn
        results.append({
            "ruleId": "VS-V31-002",
            "ruleIndex": rule_idx["VS-V31-002"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney SN{sn} ({name}) tempo_blocks={tb} falls outside [100, 720] ({anom['violation']}), "
                    "destabilizing tempo-aligned notice windows for subnet owner take-rate (<= 1800 bps) and emission-burn (<= 2000 bps) governance."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V31-002", artifact_uri, line, f"sn{sn}:tb{tb}")},
            "properties": {"netuid": sn, "verisubnet_severity": "CRITICAL", "cwe": "CWE-284"},
        })

    # Suite 3 (VS-V31-003): Finney CRv3 epoch-drift tempo anomalies
    for sub in v31_report["suite_3_crv3_epoch_drift_replay"]["finney_crv3_tempo_drift_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tb = int(sub["tempo_blocks"])
        line = 5300 + sn
        results.append({
            "ruleId": "VS-V31-003",
            "ruleIndex": rule_idx["VS-V31-003"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney SN{sn} ({name}) tempo_blocks={tb} violates [100, 720] CRv3 epoch cadence, "
                    "expanding Commit-Reveal v3 weight-reveal epoch drift and salt-replay exposure."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V31-003", artifact_uri, line, f"sn{sn}:crv3:{tb}")},
            "properties": {"netuid": sn, "verisubnet_severity": "HIGH", "cwe": "CWE-294"},
        })

    # Suite 4 (VS-V31-004): Finney high-overhang dust-amplification subnets
    for sub in v31_report["suite_4_delegation_dust_drain"]["finney_dust_amplified_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        ratio = int(sub["alpha_out_to_tao_ratio_int"])
        line = 5400 + sn
        results.append({
            "ruleId": "VS-V31-004",
            "ruleIndex": rule_idx["VS-V31-004"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney SN{sn} ({name}) exhibits high Alpha_out/TAO ratio ({ratio}x >= 150x), "
                    "amplifying integer delegation rounding dust across rapid multi-nominator cycles. "
                    "Enforce min_stake_rao >= 100,000,000 and exact divmod zero-drift reconciliation."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V31-004", artifact_uri, line, f"sn{sn}:dust:{ratio}")},
            "properties": {"netuid": sn, "verisubnet_severity": "HIGH", "cwe": "CWE-682"},
        })

    # Suite 5 (VS-V31-005): Finney >= 70% single-hotkey coldkey-swap / childkey-take escalation targets
    for tgt in v31_report["suite_5_coldkey_childkey_escalation"]["finney_high_impact_coldkey_targets"]:
        sn = int(tgt["netuid"])
        name = str(tgt["name"])
        top1 = int(tgt["top1_share_bps"])
        line = 5500 + sn
        results.append({
            "ruleId": "VS-V31-005",
            "ruleIndex": rule_idx["VS-V31-005"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney SN{sn} ({name}) single hotkey {tgt['top_validator_hotkey']} holds {top1} bps (>= 7000 bps) "
                    "of subnet stake weight; an un-timelocked coldkey swap or uncapped childkey take override seizes majority weight. "
                    "Require >= 36,000-block coldkey swap cooldown, multisig approval, and <= 1800 bps childkey take cap."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V31-005", artifact_uri, line, f"sn{sn}:ck:{top1}")},
            "properties": {"netuid": sn, "verisubnet_severity": "CRITICAL", "cwe": "CWE-269"},
        })

    run_props = {
        "schema": "verisubnet_v31_finney_27rule_sarif_v1",
        "rules_count": len(rules27),
        "results_count": len(results),
        "v30_preserved_findings": len(v30_results),
        "v31_new_findings": len(results) - len(v30_results),
        "finney_t1_block_number": v31_report["finney_t1_block_number"],
        "v31_deterministic_core_sha256": v31_report["deterministic_core_sha256"],
        "honest_scope_disclosure": v31_report["honest_scope_disclosure"],
    }
    return _make_sarif_envelope(rules27, results, run_props)


# ---------------------------------------------------------------------------
# Pure-AST Static Bittensor V3.1 Scanner + SARIF fixes[] + --emit-patch
# ---------------------------------------------------------------------------
def validate_safe_scan_dir(raw_path: str) -> pathlib.Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise VeriSubnetV31SarifError("--scan-dir must be a non-empty directory path")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise VeriSubnetV31SarifError("--scan-dir contains forbidden control characters")
    collapsed = v31_aud.collapse_leading_slashes(raw_path)
    if v31_aud.is_protected_system_path(collapsed):
        raise VeriSubnetV31SarifError(f"--scan-dir inside protected system prefix rejected: {raw_path}")
    p = pathlib.Path(collapsed)
    if ".." in p.parts:
        raise VeriSubnetV31SarifError("--scan-dir traversal '..' rejected")
    try:
        v31_aud.check_no_symlink_components(p, "--scan-dir")
    except v31_aud.VeriSubnetV31AuditError as exc:
        raise VeriSubnetV31SarifError(str(exc)) from exc
    resolved = p.resolve()
    if v31_aud.is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV31SarifError(f"--scan-dir inside protected system prefix rejected: {resolved}")
    if not resolved.is_dir():
        raise VeriSubnetV31SarifError(f"--scan-dir does not exist or is not a directory: {raw_path}")
    for dp, dns, fns in os.walk(resolved, followlinks=False):
        for dn in dns:
            if (pathlib.Path(dp) / dn).is_symlink():
                raise VeriSubnetV31SarifError(f"symlink directory inside --scan-dir rejected: {dn}")
        for fn in fns:
            if (pathlib.Path(dp) / fn).is_symlink():
                raise VeriSubnetV31SarifError(f"symlink file inside --scan-dir rejected: {fn}")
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


def scan_subnet_directory_v31(scan_dir: pathlib.Path) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
    rules27 = build_v31_27rule_catalog()
    rule_idx = {str(r["id"]): i for i, r in enumerate(rules27)}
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
            raise VeriSubnetV31SarifError(f"syntax error in {rel_uri}: {exc}") from exc

        file_line_edits: Dict[int, str] = {}

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            defs = _extract_fn_defaults(node)

            # Rule 1: VS-V31-001 (dTAO Bidirectional Slippage / Sandwich Invariant)
            if {"min_out_rao", "max_price_impact_bps", "enforce_k_invariant"}.issubset(defs.keys()):
                mo_node, mo_val = defs["min_out_rao"]
                mp_node, mp_val = defs["max_price_impact_bps"]
                ek_node, ek_val = defs["enforce_k_invariant"]
                bad = (
                    (not _is_strict_int(mo_val) or mo_val <= 0)
                    or (not _is_strict_int(mp_val) or mp_val <= 0 or mp_val > v31_aud.V31_MAX_PRICE_IMPACT_BPS)
                    or (ek_val is not True)
                )
                if bad:
                    edit_map_rule: Dict[int, str] = {}
                    for aname, anode, safe_v in (
                        ("min_out_rao", mo_node, "1"),
                        ("max_price_impact_bps", mp_node, "150"),
                        ("enforce_k_invariant", ek_node, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce min_out_rao=1, max_price_impact_bps=150, and enforce_k_invariant=True in {node.name} (VS-V31-001).",
                    )
                    results.append({
                        "ruleId": "VS-V31-001",
                        "ruleIndex": rule_idx["VS-V31-001"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` omits dTAO alpha-pool slippage floor, <= 150 bps price-impact cap, or x*y=k invariant check."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V31-001", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-682"},
                    })

            # Rule 2: VS-V31-002 (Subnet Owner Take-Rate & Emission-Burn Manipulation)
            if {"owner_take_bps", "emission_burn_bps", "notice_tempos", "tempo_blocks"}.issubset(defs.keys()):
                ot_node, ot_val = defs["owner_take_bps"]
                eb_node, eb_val = defs["emission_burn_bps"]
                nt_node, nt_val = defs["notice_tempos"]
                tb_node, tb_val = defs["tempo_blocks"]
                bad = (
                    (not _is_strict_int(ot_val) or ot_val < 0 or ot_val > v31_aud.V31_MAX_OWNER_TAKE_BPS)
                    or (not _is_strict_int(eb_val) or eb_val < 0 or eb_val > v31_aud.V31_MAX_EMISSION_BURN_BPS)
                    or (_is_strict_int(ot_val) and _is_strict_int(eb_val) and (ot_val + eb_val) > v31_aud.V31_MAX_COMBINED_OWNER_BURN_BPS)
                    or (not _is_strict_int(nt_val) or nt_val < v31_aud.V31_MIN_OWNER_NOTICE_TEMPOS)
                    or (not _is_strict_int(tb_val) or not (v31_aud.TEMPO_MIN_BLOCKS <= tb_val <= v31_aud.TEMPO_MAX_BLOCKS))
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("owner_take_bps", ot_node, "1000"),
                        ("emission_burn_bps", eb_node, "1000"),
                        ("notice_tempos", nt_node, "10"),
                        ("tempo_blocks", tb_node, "360"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=False)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Cap owner_take_bps=1000, emission_burn_bps=1000, notice_tempos=10, and tempo_blocks=360 in {node.name} (VS-V31-002).",
                    )
                    results.append({
                        "ruleId": "VS-V31-002",
                        "ruleIndex": rule_idx["VS-V31-002"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits unbounded subnet owner take-rate, silent emission burn, short notice window, or unsafe tempo."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V31-002", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-284"},
                    })

            # Rule 3: VS-V31-003 (Commit-Reveal v3 Weight-Reveal Epoch Drift / Replay)
            if {"min_conceal_tempos", "max_reveal_window_tempos", "bind_epoch_salt", "reject_replayed_salt", "tempo_blocks"}.issubset(defs.keys()):
                mc_node, mc_val = defs["min_conceal_tempos"]
                mr_node, mr_val = defs["max_reveal_window_tempos"]
                be_node, be_val = defs["bind_epoch_salt"]
                rr_node, rr_val = defs["reject_replayed_salt"]
                tb_node, tb_val = defs["tempo_blocks"]
                bad = (
                    (not _is_strict_int(mc_val) or mc_val < v31_aud.V31_CRV3_MIN_CONCEAL_TEMPOS)
                    or (not _is_strict_int(mr_val) or mr_val <= 0 or mr_val > v31_aud.V31_CRV3_MAX_REVEAL_WINDOW_TEMPOS)
                    or (be_val is not True)
                    or (rr_val is not True)
                    or (not _is_strict_int(tb_val) or not (v31_aud.TEMPO_MIN_BLOCKS <= tb_val <= v31_aud.TEMPO_MAX_BLOCKS))
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("min_conceal_tempos", mc_node, "1"),
                        ("max_reveal_window_tempos", mr_node, "3"),
                        ("bind_epoch_salt", be_node, "True"),
                        ("reject_replayed_salt", rr_node, "True"),
                        ("tempo_blocks", tb_node, "360"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce CRv3 min_conceal_tempos=1, max_reveal_window_tempos=3, bind_epoch_salt=True, reject_replayed_salt=True, tempo_blocks=360 in {node.name} (VS-V31-003).",
                    )
                    results.append({
                        "ruleId": "VS-V31-003",
                        "ruleIndex": rule_idx["VS-V31-003"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` weakens Commit-Reveal v3 reveal window, epoch/salt binding, replay rejection, or tempo bounds."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V31-003", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-294"},
                    })

            # Rule 4: VS-V31-004 (Validator Delegation Rounding / Dust-Drain Accounting Drift)
            if {"min_stake_rao", "reconcile_dust_rao", "max_rounding_drift_rao"}.issubset(defs.keys()):
                ms_node, ms_val = defs["min_stake_rao"]
                rd_node, rd_val = defs["reconcile_dust_rao"]
                md_node, md_val = defs["max_rounding_drift_rao"]
                bad = (
                    (not _is_strict_int(ms_val) or ms_val < v31_aud.V31_MIN_STAKE_RAO)
                    or (rd_val is not True)
                    or (not _is_strict_int(md_val) or md_val != v31_aud.V31_MAX_ROUNDING_DRIFT_RAO)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("min_stake_rao", ms_node, "100000000"),
                        ("reconcile_dust_rao", rd_node, "True"),
                        ("max_rounding_drift_rao", md_node, "0"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce min_stake_rao=100000000, reconcile_dust_rao=True, and max_rounding_drift_rao=0 in {node.name} (VS-V31-004).",
                    )
                    results.append({
                        "ruleId": "VS-V31-004",
                        "ruleIndex": rule_idx["VS-V31-004"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits validator delegation dust probes (< 0.1 TAO) or unreconciled integer rao rounding drift."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V31-004", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-682"},
                    })

            # Rule 5: VS-V31-005 (Coldkey-Swap / Childkey-Take Privilege Escalation)
            if {
                "coldkey_swap_cooldown_blocks",
                "childkey_take_bps",
                "childkey_cooldown_blocks",
                "max_childkey_proportion_u16",
                "require_coldkey_swap_multisig",
            }.issubset(defs.keys()):
                cs_node, cs_val = defs["coldkey_swap_cooldown_blocks"]
                ct_node, ct_val = defs["childkey_take_bps"]
                cc_node, cc_val = defs["childkey_cooldown_blocks"]
                cp_node, cp_val = defs["max_childkey_proportion_u16"]
                cm_node, cm_val = defs["require_coldkey_swap_multisig"]
                bad = (
                    (not _is_strict_int(cs_val) or cs_val < v31_aud.V31_MIN_COLDKEY_SWAP_COOLDOWN_BLOCKS)
                    or (not _is_strict_int(ct_val) or ct_val < 0 or ct_val > v31_aud.V31_MAX_CHILDKEY_TAKE_BPS)
                    or (not _is_strict_int(cc_val) or cc_val < v31_aud.V31_MIN_CHILDKEY_COOLDOWN_BLOCKS)
                    or (not _is_strict_int(cp_val) or cp_val <= 0 or cp_val > v31_aud.U16_MAX)
                    or (cm_val is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("coldkey_swap_cooldown_blocks", cs_node, "36000"),
                        ("childkey_take_bps", ct_node, "1800"),
                        ("childkey_cooldown_blocks", cc_node, "7200"),
                        ("max_childkey_proportion_u16", cp_node, "65535"),
                        ("require_coldkey_swap_multisig", cm_node, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce coldkey_swap_cooldown_blocks=36000, childkey_take_bps=1800, childkey_cooldown_blocks=7200, max_childkey_proportion_u16=65535, require_coldkey_swap_multisig=True in {node.name} (VS-V31-005).",
                    )
                    results.append({
                        "ruleId": "VS-V31-005",
                        "ruleIndex": rule_idx["VS-V31-005"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits coldkey-swap or childkey-take privilege escalation (missing cooldown, multisig, take cap, or proportion bound)."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V31-005", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-269"},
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
        "schema": "verisubnet_v31_static_autofix_27rule_sarif_v1",
        "rules_count": len(rules27),
        "results_count": len(results),
        "files_scanned": files_scanned,
        "files_patched": files_patched,
        "patch_hunks": hunks_emitted,
        "patch_sha256": hashlib.sha256(patch_text.encode("ascii")).hexdigest(),
    }
    sarif_doc = _make_sarif_envelope(rules27, results, run_props)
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


def validate_v31_sarif_doc(doc: Any, expected_rules: int = 27) -> Dict[str, Any]:
    if not isinstance(doc, Mapping):
        raise VeriSubnetV31SarifError("SARIF JSON root must be an object")
    if doc.get("version") != SARIF_VERSION or doc.get("$schema") != SARIF_SCHEMA_URI:
        raise VeriSubnetV31SarifError("SARIF version or $schema mismatch")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1 or not isinstance(runs[0], Mapping):
        raise VeriSubnetV31SarifError("SARIF must contain exactly 1 valid run object")
    run0 = runs[0]
    tool_obj = run0.get("tool")
    driver_obj = tool_obj.get("driver") if isinstance(tool_obj, Mapping) else None
    rules = driver_obj.get("rules") if isinstance(driver_obj, Mapping) else None
    if not isinstance(rules, list) or len(rules) != expected_rules:
        raise VeriSubnetV31SarifError(f"expected {expected_rules} SARIF rules, got {len(rules) if isinstance(rules, list) else 'invalid'}")
    rule_ids: Dict[str, int] = {}
    for idx, r in enumerate(rules):
        if not isinstance(r, Mapping):
            raise VeriSubnetV31SarifError(f"rule[{idx}] must be an object")
        rid = str(r.get("id", ""))
        if not rid or rid in rule_ids:
            raise VeriSubnetV31SarifError(f"duplicate or empty SARIF rule id: {rid}")
        props = r.get("properties", {})
        if not isinstance(props, Mapping):
            raise VeriSubnetV31SarifError(f"rule {rid} properties must be an object")
        if not CWE_RE.match(str(props.get("cwe", ""))):
            raise VeriSubnetV31SarifError(f"invalid CWE on rule {rid}")
        if not SEC_SEV_RE.match(str(props.get("security-severity", ""))):
            raise VeriSubnetV31SarifError(f"invalid security-severity on rule {rid}")
        huri = str(r.get("helpUri", ""))
        if not huri.endswith(f"#{rid.lower()}"):
            raise VeriSubnetV31SarifError(f"rule {rid} helpUri anchor mismatch: {huri}")
        rule_ids[rid] = idx

    results = run0.get("results")
    if not isinstance(results, list):
        raise VeriSubnetV31SarifError("SARIF results must be a list")
    sev_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    fixes_total = 0
    for i, res in enumerate(results):
        if not isinstance(res, Mapping):
            raise VeriSubnetV31SarifError(f"result[{i}] must be an object")
        rid = str(res.get("ruleId", ""))
        if rid not in rule_ids:
            raise VeriSubnetV31SarifError(f"result[{i}] unknown ruleId: {rid}")
        if res.get("ruleIndex") != rule_ids[rid]:
            raise VeriSubnetV31SarifError(f"result[{i}] ruleIndex mismatch for {rid}")
        pfp = res.get("partialFingerprints", {})
        fp = str(pfp.get("primaryLocationLineHash", "")) if isinstance(pfp, Mapping) else ""
        if not HEX64_RE.match(fp):
            raise VeriSubnetV31SarifError(f"result[{i}] invalid primaryLocationLineHash")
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
        "status": "VERISUBNET_V31_SARIF_VALID",
        "rules_count": len(rules),
        "results_count": len(results),
        "fixes_total": fixes_total,
        "severity_counts": sev_counts,
        "sarif_sha256": v31_aud.sha256_bytes(v31_aud.canonical_json_bytes(doc)),
    }


def compute_gate_exit(
    results: Sequence[Mapping[str, Any]],
    fail_on: str,
    rules: Optional[Sequence[Mapping[str, Any]]] = None,
) -> int:
    thresh = SEVERITY_RANK.get(fail_on.upper())
    if thresh is None:
        raise VeriSubnetV31SarifError(f"invalid --fail-on threshold: {fail_on}")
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
    p = FailClosedArgumentParser(description="VeriSubnet V3.1 27-Rule SARIF 2.1.0 & Static Patch Exporter")
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version and exit 0")
    p.add_argument("--export-finney-sarif", action=OnceStoreTrueAction, help="Export 27-rule Finney SARIF 2.1.0")
    p.add_argument("--scan-dir", action=OnceStoreAction, default="", help="Static AST scan Bittensor subnet directory")
    p.add_argument("--validate-sarif", action=OnceStoreAction, default="", help="Validate an OASIS SARIF v2.1.0 JSON file")
    p.add_argument("--snapshot", action=OnceStoreAction, default=str(v31_aud.DEFAULT_T1_SNAPSHOT_PATH), help="Pinned Finney T1 snapshot JSON")
    p.add_argument("--v28-delta", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v28_finney_delta_mev_report.json"), help="Committed V2.8 delta report JSON")
    p.add_argument("--v29-report", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v29_dtao_crv2_extrinsic_report.json"), help="Committed V2.9 report JSON")
    p.add_argument("--out-sarif", action=OnceStoreAction, default="", help="Optional safe temp SARIF output path (outside stage root)")
    p.add_argument("--emit-patch", action=OnceStoreAction, default="", help="Optional safe temp RFC unified-diff patch path (outside stage root)")
    p.add_argument("--fail-on", action=OnceStoreAction, default="none", help="Gate threshold: critical|high|moderate|low|none")
    p.add_argument("--artifact-uri", action=OnceStoreAction, default="benchmarks/finney_block_9803883_live_snapshot.json", help="Safe relative artifactLocation.uri")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        v31_aud.enforce_zero_paid_gpu_env()
        args = build_parser().parse_args(argv)
        modes = sum(bool(x) for x in (args.version, args.export_finney_sarif, bool(args.scan_dir), bool(args.validate_sarif)))
        if modes != 1:
            raise VeriSubnetV31SarifError("exactly one mode required: --version, --export-finney-sarif, --scan-dir, or --validate-sarif")
        if args.fail_on.upper() not in SEVERITY_RANK:
            raise VeriSubnetV31SarifError(f"invalid --fail-on value: {args.fail_on}")
        if args.version:
            if args.out_sarif or args.emit_patch:
                raise VeriSubnetV31SarifError("--out-sarif/--emit-patch not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "rules": 27}, sort_keys=True))
            return 0

        out_sarif_p: Optional[pathlib.Path] = None
        if args.out_sarif:
            try:
                out_sarif_p = v31_aud.validate_safe_output_path(args.out_sarif, forbidden_roots=[STAGE_ROOT], label="--out-sarif")
            except v31_aud.VeriSubnetV31AuditError as exc:
                raise VeriSubnetV31SarifError(str(exc)) from exc

        emit_patch_p: Optional[pathlib.Path] = None
        if args.emit_patch:
            try:
                emit_patch_p = v31_aud.validate_safe_output_path(args.emit_patch, forbidden_roots=[STAGE_ROOT], label="--emit-patch")
            except v31_aud.VeriSubnetV31AuditError as exc:
                raise VeriSubnetV31SarifError(str(exc)) from exc

        if args.validate_sarif:
            if out_sarif_p or emit_patch_p:
                raise VeriSubnetV31SarifError("--out-sarif/--emit-patch not allowed with --validate-sarif")
            sp = v31_aud.validate_safe_input_file(args.validate_sarif, label="--validate-sarif")
            doc = json.loads(sp.read_text(encoding="ascii"))
            val = validate_v31_sarif_doc(doc, expected_rules=27)
            print(v31_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        if args.export_finney_sarif:
            if emit_patch_p:
                raise VeriSubnetV31SarifError("--emit-patch is only valid with --scan-dir")
            safe_uri = _validate_artifact_uri(args.artifact_uri)
            snap_p = v31_aud.validate_safe_input_file(args.snapshot, label="--snapshot")
            v28_p = v31_aud.validate_safe_input_file(args.v28_delta, label="--v28-delta")
            v29_p = v31_aud.validate_safe_input_file(args.v29_report, label="--v29-report")
            v30_rep = v30_aud.run_v30_audit(snap_p)
            v31_rep = v31_aud.run_v31_audit(snap_p)
            sarif_doc = build_v31_finney_27rule_sarif(snap_p, v28_p, v29_p, v30_rep, v31_rep, artifact_uri=safe_uri)
            val = validate_v31_sarif_doc(sarif_doc, expected_rules=27)
            sarif_txt = v31_aud.canonical_json_bytes(sarif_doc).decode("ascii")
            if out_sarif_p is not None:
                v31_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
            print(v31_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = sarif_doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        # --scan-dir mode
        sdir = validate_safe_scan_dir(args.scan_dir)
        sarif_doc, patch_text, meta = scan_subnet_directory_v31(sdir)
        val = validate_v31_sarif_doc(sarif_doc, expected_rules=27)
        sarif_txt = v31_aud.canonical_json_bytes(sarif_doc).decode("ascii")
        if out_sarif_p is not None:
            v31_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
        if emit_patch_p is not None:
            v31_aud.atomic_write_ascii(emit_patch_p, patch_text, label="--emit-patch")
        out_obj = dict(meta)
        out_obj["sarif_validation"] = val
        print(v31_aud.canonical_json_bytes(out_obj).decode("ascii").strip())
        run0 = sarif_doc["runs"][0]
        return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])
    except (
        VeriSubnetV31SarifError,
        v31_aud.VeriSubnetV31AuditError,
        v30_aud.VeriSubnetV30AuditError,
        v30_sarif.VeriSubnetV30SarifError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as exc:
        print(f"VERISUBNET_V31_SARIF_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
