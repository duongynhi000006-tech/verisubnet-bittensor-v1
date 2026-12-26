#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V3.0 -- Strict 22-Rule GitHub Code Scanning OASIS SARIF v2.1.0 Exporter,
Pure-AST Static Bittensor Subnet Scanner, Machine-Applicable `results[].fixes[]` &
RFC Unified-Diff `--emit-patch` Engine.

Preserves all 18/18 VeriSubnet V2.6 + V2.7 + V2.8 + V2.9 rules (indices 0..17) and adds
4 V3.0 Bittensor-native rules (indices 18..21):
  - VS-GOV-001:  SubnetOwnerHyperparameterTempoRugpull (CRITICAL, CWE-284)
  - VS-SLIP-002: DtaoStakingSlippageUnboundedAlphaSandwich (CRITICAL, CWE-682)
  - VS-EPI-003:  UnauthenticatedAxonEpistulaSignatureNonceReplay (CRITICAL, CWE-294)
  - VS-DEL-004:  UnboundedStakeWeightConcentrationAndDelegateTakeManipulation (HIGH, CWE-269)

100% Pure Python 3.10+ standard library (zero third-party PyPI packages, zero GPU,
zero ast.Assert, zero bare except).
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
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
STAGE_ROOT = TOOLS_DIR.parent


def _load_sibling_tool(mod_name: str, filename: str) -> Any:
    cached = sys.modules.get(mod_name)
    if cached is not None:
        return cached
    target = TOOLS_DIR / filename
    spec = importlib.util.spec_from_file_location(mod_name, str(target))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load sibling tool: {filename}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


v29_sarif = _load_sibling_tool("_verisubnet_v29_sarif_sibling", "verisubnet_v29_sarif_and_patch_exporter.py")
v30_aud = _load_sibling_tool("_verisubnet_v30_auditor_sibling", "verisubnet_v30_gov_slippage_epistula_auditor.py")

TOOL_NAME = "verisubnet-v30-sarif-and-patch-exporter"
TOOL_VERSION = "3.0.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPO_INFO_URI = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
DOCS_BASE_URI = f"{REPO_INFO_URI}/blob/main/README_V30_SUBNET_GOV_DTAO_SLIPPAGE_EPISTULA_AND_PATCH_CI.md"

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
CWE_RE = re.compile(r"^CWE-[1-9][0-9]*$")
SEC_SEV_RE = re.compile(r"^(?:10(?:\.0)?|[0-9](?:\.[0-9])?)$")

SEVERITY_RANK: Dict[str, int] = {
    "NONE": 0,
    "LOW": 1,
    "MODERATE": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


class VeriSubnetV30SarifError(ValueError):
    """Fail-closed V3.0 SARIF, patch, scan-dir, or path error (CLI exit 2)."""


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
            raise VeriSubnetV30SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV30SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV30SarifError(message)


def build_v30_22rule_catalog() -> List[Dict[str, Any]]:
    base_rules = v29_sarif.SARIF_RULES_V29
    rules: List[Dict[str, Any]] = []
    for r in base_rules:
        copied = json.loads(json.dumps(r))
        rid = str(copied["id"])
        copied["helpUri"] = f"{DOCS_BASE_URI}#{rid.lower()}"
        rules.append(copied)

    new_v30_rules: List[Dict[str, Any]] = [
        {
            "id": "VS-GOV-001",
            "name": "SubnetOwnerHyperparameterTempoRugpull",
            "shortDescription": {"text": "Subnet owner hyperparameter or tempo rugpull without timelock, multisig, or safe bounds."},
            "fullDescription": {
                "text": "Detects Bittensor subnet governance updates modifying tempo_blocks (< 100 or > 720), immunity_period_blocks (< 720), or max_allowed_validators (< 8) without a >= 7200-block timelock and >= 3/5 multisig quorum, plus real Finney governance/tempo anomalies."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-gov-001",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.2",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-284", "bittensor", "governance", "tempo"],
                "cwe": "CWE-284",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-SLIP-002",
            "name": "DtaoStakingSlippageUnboundedAlphaSandwich",
            "shortDescription": {"text": "dTAO Alpha-to-TAO staking/unstaking slippage floor missing or allow_partial enabled."},
            "fullDescription": {
                "text": "Detects Bittensor dTAO Alpha-to-TAO unstake/stake routines omitting a positive limit_price_rao, exceeding 100 bps max_slippage_bps, or enabling allow_partial=True, plus thin-liquidity Finney pools suffering >= 300 bps slippage on 500-TAO-equivalent unstakes."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-slip-002",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.4",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-682", "bittensor", "dtao", "slippage", "mev"],
                "cwe": "CWE-682",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-EPI-003",
            "name": "UnauthenticatedAxonEpistulaSignatureNonceReplay",
            "shortDescription": {"text": "Axon Epistula v2 RPC omits signature verification, timestamp drift window, or UUID nonce replay cache."},
            "fullDescription": {
                "text": "Detects Bittensor Axon Epistula v2 handlers accepting requests without verifying Epistula-Request-Signature against registered hotkeys, enforcing abs(now - Epistula-Timestamp) <= 8000 ms, and deduplicating Epistula-Uuid nonces, plus Finney thin-validator-set Axon surfaces (< 8 validator permits)."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-epi-003",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.3",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-294", "bittensor", "epistula", "axon", "replay"],
                "cwe": "CWE-294",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-DEL-004",
            "name": "UnboundedStakeWeightConcentrationAndDelegateTakeManipulation",
            "shortDescription": {"text": "Unbounded validator delegate take hike (> 1800 bps / no cooldown) or extreme Finney stake concentration."},
            "fullDescription": {
                "text": "Detects delegate take policies permitting take > 1800 bps (18% Bittensor cap), zero increase cooldown (< 100 tempos), or unbounded single-delegate stake share (> 3333 bps), plus real Finney 128-subnet Nakamoto-50=1 census and >= 70% single-delegate stake monopolies."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-del-004",
            "defaultConfiguration": {"level": "warning"},
            "properties": {
                "security-severity": "8.1",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-269", "bittensor", "delegate", "stake-concentration"],
                "cwe": "CWE-269",
                "verisubnet_severity": "HIGH",
            },
        },
    ]
    rules.extend(new_v30_rules)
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
        raise VeriSubnetV30SarifError("artifact_uri must be a non-empty relative ASCII path")
    if "\x00" in artifact_uri or "\n" in artifact_uri or "\r" in artifact_uri:
        raise VeriSubnetV30SarifError("artifact_uri contains forbidden control characters")
    if not artifact_uri.isascii():
        raise VeriSubnetV30SarifError("artifact_uri must be pure ASCII")
    if artifact_uri.startswith(("/", "\\")) or ":" in artifact_uri or "\\" in artifact_uri:
        raise VeriSubnetV30SarifError(f"artifact_uri must be a relative POSIX path: {artifact_uri}")
    parts = artifact_uri.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise VeriSubnetV30SarifError(f"unsafe path segment in artifact_uri: {artifact_uri}")
    lowered = artifact_uri.lower()
    for tok in v30_aud.RESTRICTED_OUTPUT_TOKENS:
        if tok in lowered:
            raise VeriSubnetV30SarifError(f"restricted token '{tok}' blocked in artifact_uri: {artifact_uri}")
    return artifact_uri


def build_v30_finney_22rule_sarif(
    snapshot_path: pathlib.Path,
    v28_delta_path: pathlib.Path,
    v29_report_path: pathlib.Path,
    v30_report: Mapping[str, Any],
    artifact_uri: str = "benchmarks/finney_block_9803883_live_snapshot.json",
) -> Dict[str, Any]:
    artifact_uri = _validate_artifact_uri(artifact_uri)
    finney_obj = json.loads(snapshot_path.read_text(encoding="ascii"))
    delta_obj = json.loads(v28_delta_path.read_text(encoding="ascii"))
    v29_obj = json.loads(v29_report_path.read_text(encoding="ascii"))
    v29_results = (
        v29_sarif._extract_finney_and_dtao_results(finney_obj, artifact_uri)
        + v29_sarif._extract_v28_delta_results(delta_obj, "benchmarks/verisubnet_v28_finney_delta_mev_report.json")
        + v29_sarif._extract_v29_report_results(v29_obj, "benchmarks/verisubnet_v29_dtao_crv2_extrinsic_report.json")
    )
    rules22 = build_v30_22rule_catalog()
    rule_index_map = {str(r["id"]): idx for idx, r in enumerate(rules22)}

    results: List[Dict[str, Any]] = []
    for res in v29_results:
        copied = json.loads(json.dumps(res))
        rid = str(copied["ruleId"])
        copied["ruleIndex"] = rule_index_map[rid]
        results.append(copied)

    # Append Suite A (VS-GOV-001): Finney governance/tempo anomalies
    for anom in v30_report["suite_a_governance_rugpull"]["finney_governance_anomalies"]:
        sn = int(anom["netuid"])
        name = str(anom["name"])
        flags_str = ", ".join(anom["anomaly_flags"])
        line = 1000 + sn
        results.append({
            "ruleId": "VS-GOV-001",
            "ruleIndex": rule_index_map["VS-GOV-001"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney SN{sn} ({name}) exhibits governance/tempo anomaly [{flags_str}] "
                    f"(tempo_blocks={anom['tempo_blocks']}, max_allowed_validators={anom['max_allowed_validators']}, "
                    f"validator_permit_count={anom['validator_permit_count']}). Enforce safe tempo [100, 720], "
                    "max_allowed_validators >= 8, timelock >= 7200 blocks, and >= 3/5 multisig."
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": artifact_uri},
                    "region": {"startLine": line, "startColumn": 1},
                }
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": _make_fingerprint("VS-GOV-001", artifact_uri, line, f"sn{sn}:{flags_str}")
            },
            "properties": {
                "netuid": sn,
                "verisubnet_severity": "CRITICAL",
                "cwe": "CWE-284",
            },
        })

    # Append Suite B (VS-SLIP-002): Finney thin-liquidity Alpha-to-TAO sandwich pools
    for pool in v30_report["suite_b_dtao_slippage_sandwich"]["slippage_exposed_pools"]:
        sn = int(pool["netuid"])
        name = str(pool["name"])
        imp = int(pool["probe_500tao_equiv_impact_bps"])
        line = 2000 + sn
        results.append({
            "ruleId": "VS-SLIP-002",
            "ruleIndex": rule_index_map["VS-SLIP-002"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney SN{sn} ({name}) dTAO pool (tao_pool_rao={pool['tao_pool_rao']}) suffers "
                    f"{imp} bps slippage (>= 300 bps) on a 500-TAO-equivalent Alpha-to-TAO unstake. "
                    "Require positive limit_price_rao, max_slippage_bps <= 100, and allow_partial=False."
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": artifact_uri},
                    "region": {"startLine": line, "startColumn": 1},
                }
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": _make_fingerprint("VS-SLIP-002", artifact_uri, line, f"sn{sn}:imp{imp}")
            },
            "properties": {
                "netuid": sn,
                "verisubnet_severity": "CRITICAL",
                "cwe": "CWE-682",
            },
        })

    # Append Suite C (VS-EPI-003): Finney thin-validator-set Axon Epistula surfaces
    for s in v30_report["suite_c_axon_epistula_replay"]["finney_thin_axon_validator_subnets"]:
        sn = int(s["netuid"])
        name = str(s["name"])
        vp = int(s["validator_permit_count"])
        line = 3000 + sn
        results.append({
            "ruleId": "VS-EPI-003",
            "ruleIndex": rule_index_map["VS-EPI-003"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney SN{sn} ({name}) has only {vp} active validator permits (< 8), concentrating Axon "
                    "Epistula v2 RPC authentication and replay-defense surface onto a thin hotkey set. "
                    "Enforce mandatory Epistula-Request-Signature, <= 8000 ms timestamp window, and UUID nonce cache."
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": artifact_uri},
                    "region": {"startLine": line, "startColumn": 1},
                }
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": _make_fingerprint("VS-EPI-003", artifact_uri, line, f"sn{sn}:vp{vp}")
            },
            "properties": {
                "netuid": sn,
                "verisubnet_severity": "CRITICAL",
                "cwe": "CWE-294",
            },
        })

    # Append Suite D (VS-DEL-004): Finney 128-subnet census + >= 70% single-delegate monopolies
    census = v30_report["suite_d_delegate_take_and_census"]["finney_128_census"]
    c_line = 4000
    results.append({
        "ruleId": "VS-DEL-004",
        "ruleIndex": rule_index_map["VS-DEL-004"],
        "level": "warning",
        "message": {
            "text": (
                f"Finney 128-subnet ecosystem census (Block #{v30_report['finney_t1_block_number']}): "
                f"{census['nakamoto_50_eq_1_count']}/{census['active_subnets_with_stake_weight']} "
                f"({census['nakamoto_50_eq_1_share_bps']} bps) active subnets have Nakamoto-50 == 1 "
                f"and {census['flagship_16_nakamoto_33_eq_1_count']}/16 flagship subnets have Nakamoto-33 == 1, "
                "exposing delegators to unilateral stake-weight dominance and take manipulation."
            )
        },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": artifact_uri},
                "region": {"startLine": c_line, "startColumn": 1},
            }
        }],
        "partialFingerprints": {
            "primaryLocationLineHash": _make_fingerprint("VS-DEL-004", artifact_uri, c_line, "census128:n50eq1")
        },
        "properties": {
            "netuid": 0,
            "verisubnet_severity": "HIGH",
            "cwe": "CWE-269",
        },
    })

    for mono in v30_report["suite_d_delegate_take_and_census"]["finney_extreme_monopolies"]:
        sn = int(mono["netuid"])
        name = str(mono["name"])
        top1 = int(mono["top1_share_bps"])
        line = 4000 + sn
        results.append({
            "ruleId": "VS-DEL-004",
            "ruleIndex": rule_index_map["VS-DEL-004"],
            "level": "warning",
            "message": {
                "text": (
                    f"Finney SN{sn} ({name}) single delegate {mono['top_validator_hotkey']} controls "
                    f"{top1} bps (>= 7000 bps) of subnet stake weight (nakamoto_50={mono['nakamoto_50']}). "
                    "Enforce <= 1800 bps delegate take cap, >= 100-tempo cooldown, and stake diversification."
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": artifact_uri},
                    "region": {"startLine": line, "startColumn": 1},
                }
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": _make_fingerprint("VS-DEL-004", artifact_uri, line, f"sn{sn}:top1:{top1}")
            },
            "properties": {
                "netuid": sn,
                "verisubnet_severity": "HIGH",
                "cwe": "CWE-269",
            },
        })

    run_props = {
        "schema": "verisubnet_v30_finney_22rule_sarif_v1",
        "rules_count": len(rules22),
        "results_count": len(results),
        "v29_preserved_findings": len(v29_results),
        "v30_new_findings": len(results) - len(v29_results),
        "finney_t1_block_number": v30_report["finney_t1_block_number"],
        "v30_deterministic_core_sha256": v30_report["deterministic_core_sha256"],
        "honest_scope_disclosure": v30_report["honest_scope_disclosure"],
    }
    return _make_sarif_envelope(rules22, results, run_props)


# ---------------------------------------------------------------------------
# Pure-AST Static Bittensor V3.0 Scanner + SARIF fixes[] + --emit-patch
# ---------------------------------------------------------------------------
def validate_safe_scan_dir(raw_path: str) -> pathlib.Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise VeriSubnetV30SarifError("--scan-dir must be a non-empty directory path")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise VeriSubnetV30SarifError("--scan-dir contains forbidden control characters")
    p = pathlib.Path(raw_path)
    if ".." in p.parts:
        raise VeriSubnetV30SarifError("--scan-dir traversal '..' rejected")
    try:
        v30_aud._check_no_symlink_components(p, "--scan-dir")
    except v30_aud.VeriSubnetV30AuditError as exc:
        raise VeriSubnetV30SarifError(str(exc)) from exc
    resolved = p.resolve()
    if v30_aud._is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV30SarifError(f"--scan-dir inside protected system prefix rejected: {resolved}")
    if not resolved.is_dir():
        raise VeriSubnetV30SarifError(f"--scan-dir does not exist or is not a directory: {raw_path}")
    for dp, dns, fns in os.walk(resolved, followlinks=False):
        for dn in dns:
            if (pathlib.Path(dp) / dn).is_symlink():
                raise VeriSubnetV30SarifError(f"symlink directory inside --scan-dir rejected: {dn}")
        for fn in fns:
            if (pathlib.Path(dp) / fn).is_symlink():
                raise VeriSubnetV30SarifError(f"symlink file inside --scan-dir rejected: {fn}")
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
    val_pat = r"(?:True|False|[+-]?\d+)" if allow_bool else r"[+-]?\d+"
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


def scan_subnet_directory_v30(scan_dir: pathlib.Path) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
    rules22 = build_v30_22rule_catalog()
    rule_idx = {str(r["id"]): i for i, r in enumerate(rules22)}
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
            raise VeriSubnetV30SarifError(f"syntax error in {rel_uri}: {exc}") from exc

        file_line_edits: Dict[int, str] = {}

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            defs = _extract_fn_defaults(node)

            # Rule 1: VS-GOV-001 (SubnetOwnerHyperparameterTempoRugpull)
            if {"tempo_blocks", "timelock_blocks", "multisig_approvals"}.issubset(defs.keys()):
                t_node, t_val = defs["tempo_blocks"]
                tl_node, tl_val = defs["timelock_blocks"]
                ms_node, ms_val = defs["multisig_approvals"]
                imm_pair = defs.get("immunity_period_blocks")
                maxv_pair = defs.get("max_allowed_validators")
                bad = (
                    (_is_strict_int(t_val) and not (v30_aud.GOV_MIN_TEMPO_BLOCKS <= t_val <= v30_aud.GOV_MAX_SAFE_TEMPO_BLOCKS))
                    or (_is_strict_int(tl_val) and tl_val < v30_aud.GOV_MIN_TIMELOCK_BLOCKS)
                    or (_is_strict_int(ms_val) and ms_val < v30_aud.GOV_MIN_MULTISIG_APPROVALS)
                    or (imm_pair is not None and _is_strict_int(imm_pair[1]) and imm_pair[1] < v30_aud.GOV_MIN_IMMUNITY_BLOCKS)
                    or (maxv_pair is not None and _is_strict_int(maxv_pair[1]) and maxv_pair[1] < v30_aud.GOV_MIN_ALLOWED_VALIDATORS)
                )
                if bad:
                    edit_map_rule: Dict[int, str] = {}
                    for aname, anode, safe_v in (
                        ("tempo_blocks", t_node, "360"),
                        ("immunity_period_blocks", imm_pair[0] if imm_pair else None, "4096"),
                        ("max_allowed_validators", maxv_pair[0] if maxv_pair else None, "64"),
                        ("timelock_blocks", tl_node, "7200"),
                        ("multisig_approvals", ms_node, "3"),
                    ):
                        if anode is not None:
                            ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=False)
                            edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce safe tempo=360, immunity=4096, max_validators=64, timelock=7200, multisig=3 in {node.name} (VS-GOV-001).",
                    )
                    results.append({
                        "ruleId": "VS-GOV-001",
                        "ruleIndex": rule_idx["VS-GOV-001"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits subnet owner hyperparameter/tempo rugpull (unsafe tempo/immunity/validator bounds, timelock < 7200, or multisig < 3)."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-GOV-001", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-284"},
                    })

            # Rule 2: VS-SLIP-002 (DtaoStakingSlippageUnboundedAlphaSandwich)
            if {"limit_price_rao", "max_slippage_bps", "allow_partial"}.issubset(defs.keys()):
                lp_node, lp_val = defs["limit_price_rao"]
                ms_node, ms_val = defs["max_slippage_bps"]
                ap_node, ap_val = defs["allow_partial"]
                bad = (
                    (_is_strict_int(lp_val) and lp_val <= 0)
                    or (_is_strict_int(ms_val) and (ms_val <= 0 or ms_val > v30_aud.V30_MAX_SLIPPAGE_BPS))
                    or (ap_val is True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("limit_price_rao", lp_node, "1"),
                        ("max_slippage_bps", ms_node, "100"),
                        ("allow_partial", ap_node, "False"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce limit_price_rao=1, max_slippage_bps=100, and allow_partial=False in {node.name} (VS-SLIP-002).",
                    )
                    results.append({
                        "ruleId": "VS-SLIP-002",
                        "ruleIndex": rule_idx["VS-SLIP-002"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` executes dTAO Alpha-to-TAO unstake without slippage floor (`limit_price_rao <= 0`, `max_slippage_bps > 100`, or `allow_partial=True`)."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-SLIP-002", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-682"},
                    })

            # Rule 3: VS-EPI-003 (UnauthenticatedAxonEpistulaSignatureNonceReplay)
            if {"verify_epistula_signature", "max_timestamp_drift_ms", "enforce_nonce_replay_cache"}.issubset(defs.keys()):
                vs_node, vs_val = defs["verify_epistula_signature"]
                td_node, td_val = defs["max_timestamp_drift_ms"]
                nc_node, nc_val = defs["enforce_nonce_replay_cache"]
                bad = (
                    (vs_val is not True)
                    or (not _is_strict_int(td_val) or td_val <= 0 or td_val > v30_aud.EPISTULA_MAX_DRIFT_MS)
                    or (nc_val is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("verify_epistula_signature", vs_node, "True"),
                        ("max_timestamp_drift_ms", td_node, "8000"),
                        ("enforce_nonce_replay_cache", nc_node, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enable Epistula v2 signature verification, <= 8000 ms timestamp window, and nonce replay cache in {node.name} (VS-EPI-003).",
                    )
                    results.append({
                        "ruleId": "VS-EPI-003",
                        "ruleIndex": rule_idx["VS-EPI-003"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` disables Axon Epistula v2 signature verification, timestamp drift check, or UUID nonce replay cache."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-EPI-003", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-294"},
                    })

            # Rule 4: VS-DEL-004 (UnboundedStakeWeightConcentrationAndDelegateTakeManipulation)
            if {"requested_take_bps", "max_delegate_take_bps", "take_increase_cooldown_tempos", "max_single_validator_share_bps"}.issubset(defs.keys()):
                rt_node, rt_val = defs["requested_take_bps"]
                mt_node, mt_val = defs["max_delegate_take_bps"]
                cd_node, cd_val = defs["take_increase_cooldown_tempos"]
                ms_node, ms_val = defs["max_single_validator_share_bps"]
                bad = (
                    (_is_strict_int(rt_val) and (rt_val < 0 or rt_val > v30_aud.MAX_DELEGATE_TAKE_BPS))
                    or (_is_strict_int(mt_val) and (mt_val < 0 or mt_val > v30_aud.MAX_DELEGATE_TAKE_BPS))
                    or (_is_strict_int(cd_val) and cd_val < v30_aud.MIN_TAKE_COOLDOWN_TEMPOS)
                    or (_is_strict_int(ms_val) and (ms_val <= 0 or ms_val > v30_aud.NAKAMOTO_33_THRESHOLD_BPS))
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("requested_take_bps", rt_node, "1800"),
                        ("max_delegate_take_bps", mt_node, "1800"),
                        ("take_increase_cooldown_tempos", cd_node, "100"),
                        ("max_single_validator_share_bps", ms_node, "3333"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=False)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Cap delegate take at 1800 bps, enforce 100-tempo cooldown, and cap single-validator share at 3333 bps in {node.name} (VS-DEL-004).",
                    )
                    results.append({
                        "ruleId": "VS-DEL-004",
                        "ruleIndex": rule_idx["VS-DEL-004"],
                        "level": "warning",
                        "message": {"text": f"Function `{node.name}` permits unbounded validator delegate take (> 1800 bps), missing 100-tempo cooldown, or > 3333 bps single-validator stake cap."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-DEL-004", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-269"},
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
        "schema": "verisubnet_v30_static_autofix_22rule_sarif_v1",
        "rules_count": len(rules22),
        "results_count": len(results),
        "files_scanned": files_scanned,
        "files_patched": files_patched,
        "patch_hunks": hunks_emitted,
        "patch_sha256": hashlib.sha256(patch_text.encode("ascii")).hexdigest(),
    }
    sarif_doc = _make_sarif_envelope(rules22, results, run_props)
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


def validate_v30_sarif_doc(doc: Mapping[str, Any], expected_rules: int = 22) -> Dict[str, Any]:
    if doc.get("version") != SARIF_VERSION or doc.get("$schema") != SARIF_SCHEMA_URI:
        raise VeriSubnetV30SarifError("SARIF version or $schema mismatch")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1:
        raise VeriSubnetV30SarifError("SARIF must contain exactly 1 run")
    run0 = runs[0]
    rules = run0.get("tool", {}).get("driver", {}).get("rules")
    if not isinstance(rules, list) or len(rules) != expected_rules:
        raise VeriSubnetV30SarifError(f"expected {expected_rules} SARIF rules, got {len(rules) if isinstance(rules, list) else 'invalid'}")
    rule_ids: Dict[str, int] = {}
    for idx, r in enumerate(rules):
        rid = str(r.get("id", ""))
        if not rid or rid in rule_ids:
            raise VeriSubnetV30SarifError(f"duplicate or empty SARIF rule id: {rid}")
        props = r.get("properties", {})
        if not CWE_RE.match(str(props.get("cwe", ""))):
            raise VeriSubnetV30SarifError(f"invalid CWE on rule {rid}")
        if not SEC_SEV_RE.match(str(props.get("security-severity", ""))):
            raise VeriSubnetV30SarifError(f"invalid security-severity on rule {rid}")
        huri = str(r.get("helpUri", ""))
        if not huri.endswith(f"#{rid.lower()}"):
            raise VeriSubnetV30SarifError(f"rule {rid} helpUri anchor mismatch: {huri}")
        rule_ids[rid] = idx

    results = run0.get("results")
    if not isinstance(results, list):
        raise VeriSubnetV30SarifError("SARIF results must be a list")
    sev_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    fixes_total = 0
    for i, res in enumerate(results):
        rid = str(res.get("ruleId", ""))
        if rid not in rule_ids:
            raise VeriSubnetV30SarifError(f"result[{i}] unknown ruleId: {rid}")
        if res.get("ruleIndex") != rule_ids[rid]:
            raise VeriSubnetV30SarifError(f"result[{i}] ruleIndex mismatch for {rid}")
        fp = str(res.get("partialFingerprints", {}).get("primaryLocationLineHash", ""))
        if not HEX64_RE.match(fp):
            raise VeriSubnetV30SarifError(f"result[{i}] invalid primaryLocationLineHash")
        rprops = rules[rule_ids[rid]].get("properties", {})
        sev_raw = (
            res.get("properties", {}).get("verisubnet_severity")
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
        "status": "VERISUBNET_V30_SARIF_VALID",
        "rules_count": len(rules),
        "results_count": len(results),
        "fixes_total": fixes_total,
        "severity_counts": sev_counts,
        "sarif_sha256": v30_aud.sha256_bytes(v30_aud.canonical_json_bytes(doc)),
    }


def compute_gate_exit(
    results: Sequence[Mapping[str, Any]],
    fail_on: str,
    rules: Optional[Sequence[Mapping[str, Any]]] = None,
) -> int:
    thresh = SEVERITY_RANK.get(fail_on.upper())
    if thresh is None:
        raise VeriSubnetV30SarifError(f"invalid --fail-on threshold: {fail_on}")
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
        sev_raw = r.get("properties", {}).get("verisubnet_severity")
        if not sev_raw:
            sev_raw = rule_sev.get(str(r.get("ruleId", "")), "MODERATE")
        sev = str(sev_raw).upper()
        if SEVERITY_RANK.get(sev, 0) >= thresh:
            return 1
    return 0


def build_parser() -> FailClosedArgumentParser:
    p = FailClosedArgumentParser(description="VeriSubnet V3.0 22-Rule SARIF 2.1.0 & Static Patch Exporter")
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version and exit 0")
    p.add_argument("--export-finney-sarif", action=OnceStoreTrueAction, help="Export 22-rule Finney SARIF 2.1.0")
    p.add_argument("--scan-dir", action=OnceStoreAction, default="", help="Static AST scan Bittensor subnet directory")
    p.add_argument("--validate-sarif", action=OnceStoreAction, default="", help="Validate an OASIS SARIF v2.1.0 JSON file")
    p.add_argument("--snapshot", action=OnceStoreAction, default=str(v30_aud.DEFAULT_T1_SNAPSHOT_PATH), help="Pinned Finney T1 snapshot JSON")
    p.add_argument("--v28-delta", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v28_finney_delta_mev_report.json"), help="Committed V2.8 delta report JSON")
    p.add_argument("--v29-report", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v29_dtao_crv2_extrinsic_report.json"), help="Committed V2.9 report JSON")
    p.add_argument("--out-sarif", action=OnceStoreAction, default="", help="Optional safe temp SARIF output path (outside stage root)")
    p.add_argument("--emit-patch", action=OnceStoreAction, default="", help="Optional safe temp RFC unified-diff patch path (outside stage root)")
    p.add_argument("--fail-on", action=OnceStoreAction, default="none", help="Gate threshold: critical|high|moderate|low|none")
    p.add_argument("--artifact-uri", action=OnceStoreAction, default="benchmarks/finney_block_9803883_live_snapshot.json", help="Safe relative artifactLocation.uri")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        v30_aud.enforce_zero_paid_gpu_env()
        args = build_parser().parse_args(argv)
        modes = sum(bool(x) for x in (args.version, args.export_finney_sarif, bool(args.scan_dir), bool(args.validate_sarif)))
        if modes != 1:
            raise VeriSubnetV30SarifError("exactly one mode required: --version, --export-finney-sarif, --scan-dir, or --validate-sarif")
        if args.fail_on.upper() not in SEVERITY_RANK:
            raise VeriSubnetV30SarifError(f"invalid --fail-on value: {args.fail_on}")
        if args.version:
            if args.out_sarif or args.emit_patch:
                raise VeriSubnetV30SarifError("--out-sarif/--emit-patch not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "rules": 22}, sort_keys=True))
            return 0

        out_sarif_p: Optional[pathlib.Path] = None
        if args.out_sarif:
            try:
                out_sarif_p = v30_aud.validate_safe_output_path(args.out_sarif, forbidden_roots=[STAGE_ROOT], label="--out-sarif")
            except v30_aud.VeriSubnetV30AuditError as exc:
                raise VeriSubnetV30SarifError(str(exc)) from exc

        emit_patch_p: Optional[pathlib.Path] = None
        if args.emit_patch:
            try:
                emit_patch_p = v30_aud.validate_safe_output_path(args.emit_patch, forbidden_roots=[STAGE_ROOT], label="--emit-patch")
            except v30_aud.VeriSubnetV30AuditError as exc:
                raise VeriSubnetV30SarifError(str(exc)) from exc

        if args.validate_sarif:
            if out_sarif_p or emit_patch_p:
                raise VeriSubnetV30SarifError("--out-sarif/--emit-patch not allowed with --validate-sarif")
            sp = v30_aud.validate_safe_input_file(args.validate_sarif, label="--validate-sarif")
            doc = json.loads(sp.read_text(encoding="ascii"))
            val = validate_v30_sarif_doc(doc, expected_rules=22)
            print(v30_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        if args.export_finney_sarif:
            if emit_patch_p:
                raise VeriSubnetV30SarifError("--emit-patch is only valid with --scan-dir")
            safe_uri = _validate_artifact_uri(args.artifact_uri)
            snap_p = v30_aud.validate_safe_input_file(args.snapshot, label="--snapshot")
            v28_p = v30_aud.validate_safe_input_file(args.v28_delta, label="--v28-delta")
            v29_p = v30_aud.validate_safe_input_file(args.v29_report, label="--v29-report")
            v30_rep = v30_aud.run_v30_audit(snap_p)
            sarif_doc = build_v30_finney_22rule_sarif(snap_p, v28_p, v29_p, v30_rep, artifact_uri=safe_uri)
            val = validate_v30_sarif_doc(sarif_doc, expected_rules=22)
            sarif_txt = v30_aud.canonical_json_bytes(sarif_doc).decode("ascii")
            if out_sarif_p is not None:
                v30_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
            print(v30_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = sarif_doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        # --scan-dir mode
        sdir = validate_safe_scan_dir(args.scan_dir)
        sarif_doc, patch_text, meta = scan_subnet_directory_v30(sdir)
        val = validate_v30_sarif_doc(sarif_doc, expected_rules=22)
        sarif_txt = v30_aud.canonical_json_bytes(sarif_doc).decode("ascii")
        if out_sarif_p is not None:
            v30_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
        if emit_patch_p is not None:
            v30_aud.atomic_write_ascii(emit_patch_p, patch_text, label="--emit-patch")
        out_obj = dict(meta)
        out_obj["sarif_validation"] = val
        print(v30_aud.canonical_json_bytes(out_obj).decode("ascii").strip())
        run0 = sarif_doc["runs"][0]
        return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])
    except (
        VeriSubnetV30SarifError,
        v30_aud.VeriSubnetV30AuditError,
        v29_sarif.VeriSubnetV29SarifError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as exc:
        print(f"VERISUBNET_V30_SARIF_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
