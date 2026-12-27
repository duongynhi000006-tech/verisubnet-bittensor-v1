#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V6.0 -- Strict 125-Rule OASIS SARIF v2.1.0 (with Interprocedural codeFlows[]
& Machine-Applicable fixes[]) & Deterministic Whole-Subnet RFC Unified-Diff `--emit-patch`
Exporter (100 -> 125 Rules, 500 -> 650 Finney Findings Architectural Leap!).

Chains all 100 V2.6..V5.0 rules + 25 strictly orthogonal V6.0 Whole-Subnet Interprocedural
Cross-Extrinsic, Subtensor-EVM Cross-VM & Multi-Block Replay rules (VS-V60-001 .. VS-V60-025).

100% Pure Python 3.10+ stdlib, zero socket/DNS, zero ast.Assert, zero bare except,
explicit Day-1 TMPDIR/TEMP/TMP & paid-GPU guards, strict no-dup/no-NaN JSON parsing.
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

TOOL_NAME = "verisubnet-v60-sarif-and-patch-exporter"
TOOL_VERSION = "6.0.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPO_INFO_URI = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
DOCS_BASE_URI = f"{REPO_INFO_URI}/blob/main/README_V60_INTERPROC_ECON_GRAPH_AND_REPLAY.md"

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SEVERITY_RANK = {"NONE": 0, "LOW": 1, "MODERATE": 2, "HIGH": 3, "CRITICAL": 4}


class VeriSubnetV60SarifError(ValueError):
    """Fail-closed V6.0 SARIF / interproc-scanner / patch error (CLI exit 2)."""


def _load_sibling_tool(mod_name: str, filename: str):
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    path = TOOLS_DIR / filename
    mspec = importlib.util.spec_from_file_location(mod_name, str(path))
    if mspec is None or mspec.loader is None:
        raise VeriSubnetV60SarifError(f"unable to load sibling tool: {filename}")
    mod = importlib.util.module_from_spec(mspec)
    sys.modules[mod_name] = mod
    mspec.loader.exec_module(mod)
    return mod


v60_specs = _load_sibling_tool("verisubnet_v60_specs_for_sarif", "verisubnet_v60_interproc_econ_specs.py")
v60_engine = _load_sibling_tool("verisubnet_v60_engine_for_sarif", "verisubnet_v60_interproc_econ_graph_engine.py")
v60_aud = _load_sibling_tool("verisubnet_v60_aud_for_sarif", "verisubnet_v60_interproc_econ_auditor.py")

_LEGACY_TOOL_FILES: Dict[str, Tuple[str, str]] = {
    "v50_sarif": ("verisubnet_v50_sarif_for_v60", "verisubnet_v50_sarif_and_patch_exporter.py"),
    "v50_aud": ("verisubnet_v50_aud_for_v60", "verisubnet_v50_100rule_auditor.py"),
    "v41_aud": ("verisubnet_v41_aud_for_v60", "verisubnet_v41_mecweights_prom_claimtype_drand_movalpha_auditor.py"),
    "v40_aud": ("verisubnet_v40_aud_for_v60", "verisubnet_v40_burnalpha_commit_freeze_safemode_rootreg_auditor.py"),
    "v39_aud": ("verisubnet_v39_aud_for_v60", "verisubnet_v39_mevshield_clmm_evmassoc_autostake_ratelimit_auditor.py"),
    "v38_aud": ("verisubnet_v38_aud_for_v60", "verisubnet_v38_xstake_pow_dissolve_hyper_evm_auditor.py"),
    "v37_aud": ("verisubnet_v37_aud_for_v60", "verisubnet_v37_taoflow_root_prune_swap_msig_auditor.py"),
    "v36_aud": ("verisubnet_v36_aud_for_v60", "verisubnet_v36_evm_synapse_batch_lease_vpermit_auditor.py"),
    "v35_aud": ("verisubnet_v35_aud_for_v60", "verisubnet_v35_immunity_axon_and_take_auditor.py"),
    "v34_aud": ("verisubnet_v34_aud_for_v60", "verisubnet_v34_dtao_and_emissions_auditor.py"),
    "v33_aud": ("verisubnet_v33_aud_for_v60", "verisubnet_v33_crv3_senate_proxy_wcopy_auditor.py"),
    "v32_aud": ("verisubnet_v32_aud_for_v60", "verisubnet_v32_hotkey_childkey_dereg_auditor.py"),
    "v31_aud": ("verisubnet_v31_aud_for_v60", "verisubnet_v31_dtao_amm_and_extrinsic_auditor.py"),
    "v30_aud": ("verisubnet_v30_aud_for_v60", "verisubnet_v30_gov_slippage_epistula_auditor.py"),
}


def _get_legacy(key: str):
    mod_name, filename = _LEGACY_TOOL_FILES[key]
    return _load_sibling_tool(mod_name, filename)


class OnceStoreAction(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        seen = getattr(namespace, "_seen_opts", None)
        if seen is None:
            seen = set()
            setattr(namespace, "_seen_opts", seen)
        if self.dest in seen:
            raise VeriSubnetV60SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, values)


class OnceStoreTrueAction(argparse.Action):
    def __init__(self, option_strings, dest, default=False, help=None):
        super().__init__(option_strings=option_strings, dest=dest, nargs=0, const=True, default=default, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        seen = getattr(namespace, "_seen_opts", None)
        if seen is None:
            seen = set()
            setattr(namespace, "_seen_opts", seen)
        if self.dest in seen:
            raise VeriSubnetV60SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV60SarifError(message)


def build_v60_125rule_catalog() -> List[Dict[str, Any]]:
    base_rules = _get_legacy("v50_sarif").build_v50_100rule_catalog()
    rules: List[Dict[str, Any]] = []
    for r in base_rules:
        copied = json.loads(json.dumps(r))
        rid = str(copied["id"])
        copied["helpUri"] = f"{DOCS_BASE_URI}#{rid.lower()}"
        rules.append(copied)

    for spec in v60_specs.V60_RULE_SPECS:
        rules.append({
            "id": spec.rule_id,
            "name": spec.name,
            "shortDescription": {"text": spec.short_desc},
            "fullDescription": {"text": spec.full_desc},
            "helpUri": f"{DOCS_BASE_URI}#{spec.rule_id.lower()}",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": spec.security_severity,
                "precision": "high",
                "tags": list(spec.tags),
                "cwe": spec.cwe,
                "verisubnet_severity": spec.severity,
                "pallets_crossed": list(spec.pallets_crossed),
                "cross_vm_boundary": spec.cross_vm_boundary,
            },
        })
    return rules


def _make_fingerprint(rule_id: str, uri: str, line: int, tag: str) -> str:
    return hashlib.sha256(f"{rule_id}|{uri}|{line}|{tag}".encode("ascii")).hexdigest()


def _make_sarif_envelope(
    rules: List[Dict[str, Any]],
    results: List[Dict[str, Any]],
    run_props: Dict[str, Any],
) -> Dict[str, Any]:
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
        raise VeriSubnetV60SarifError("artifact_uri must be a non-empty relative ASCII path")
    if "\x00" in artifact_uri or "\n" in artifact_uri or "\r" in artifact_uri:
        raise VeriSubnetV60SarifError("artifact_uri contains forbidden control characters")
    if not artifact_uri.isascii():
        raise VeriSubnetV60SarifError("artifact_uri must be pure ASCII")
    if artifact_uri.startswith(("/", "\\")) or ":" in artifact_uri or "\\" in artifact_uri:
        raise VeriSubnetV60SarifError(f"artifact_uri must be a relative POSIX path: {artifact_uri}")
    parts = artifact_uri.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise VeriSubnetV60SarifError(f"unsafe path segment in artifact_uri: {artifact_uri}")
    lowered = artifact_uri.lower()
    for tok in v60_aud.RESTRICTED_OUTPUT_TOKENS:
        if tok in lowered:
            raise VeriSubnetV60SarifError(f"restricted token '{tok}' blocked in artifact_uri: {artifact_uri}")
    return artifact_uri


def validate_safe_scan_dir(raw_dir: str) -> pathlib.Path:
    if not isinstance(raw_dir, str) or not raw_dir.strip():
        raise VeriSubnetV60SarifError("--scan-dir must be a non-empty directory path")
    if raw_dir != raw_dir.strip():
        raise VeriSubnetV60SarifError("--scan-dir contains leading or trailing whitespace")
    if not raw_dir.isascii():
        raise VeriSubnetV60SarifError("--scan-dir must be pure ASCII")
    if "\x00" in raw_dir or "\n" in raw_dir or "\r" in raw_dir:
        raise VeriSubnetV60SarifError("--scan-dir contains forbidden control characters")
    collapsed = v60_aud.collapse_leading_slashes(raw_dir)
    if v60_aud.is_protected_system_path(collapsed):
        raise VeriSubnetV60SarifError("--scan-dir inside protected system prefix rejected")
    p = pathlib.Path(collapsed)
    if ".." in p.parts:
        raise VeriSubnetV60SarifError("--scan-dir traversal '..' rejected")
    try:
        v60_aud.check_no_symlink_components(p, "--scan-dir")
    except v60_aud.VeriSubnetV60AuditError as exc:
        raise VeriSubnetV60SarifError(str(exc)) from exc
    resolved = p.resolve()
    if v60_aud.is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV60SarifError("--scan-dir inside protected system prefix rejected")
    if not resolved.is_dir():
        raise VeriSubnetV60SarifError(f"--scan-dir is not an existing directory: {raw_dir}")
    for dp, dns, fns in os.walk(resolved, followlinks=False):
        dpath = pathlib.Path(dp)
        for dn in dns:
            sub = dpath / dn
            if stat.S_ISLNK(os.lstat(str(sub)).st_mode):
                raise VeriSubnetV60SarifError(f"symlink directory rejected inside --scan-dir: {sub.name}")
        for fn in fns:
            fp = dpath / fn
            if stat.S_ISLNK(os.lstat(str(fp)).st_mode):
                raise VeriSubnetV60SarifError(f"symlink file rejected inside --scan-dir: {fp.name}")
    return resolved


def build_v60_finney_125rule_sarif(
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
    v41_report: Mapping[str, Any],
    v50_report: Mapping[str, Any],
    v60_report: Mapping[str, Any],
    artifact_uri: str = "benchmarks/finney_block_9803883_live_snapshot.json",
) -> Dict[str, Any]:
    artifact_uri = _validate_artifact_uri(artifact_uri)
    v50_doc = _get_legacy("v50_sarif").build_v50_finney_100rule_sarif(
        snapshot_path, v28_delta_path, v29_report_path,
        v30_report, v31_report, v32_report, v33_report, v34_report, v35_report,
        v36_report, v37_report, v38_report, v39_report, v40_report, v41_report, v50_report,
        artifact_uri=artifact_uri,
    )
    v50_results = v50_doc["runs"][0]["results"]
    rules125 = build_v60_125rule_catalog()
    rule_idx = {str(r["id"]): idx for idx, r in enumerate(rules125)}

    results: List[Dict[str, Any]] = []
    for res in v50_results:
        copied = json.loads(json.dumps(res))
        copied["ruleIndex"] = rule_idx[str(copied["ruleId"])]
        results.append(copied)

    suites_map = v60_report["suites"]
    for spec in v60_specs.V60_RULE_SPECS:
        sdata = suites_map[spec.suite_key]
        chain_str = " -> ".join(spec.pallets_crossed)
        for sub in sdata["finney_exposed_subnets"]:
            sn = int(sub["netuid"])
            name = str(sub["name"])
            tao_s = str(sub["subnet_tao_pool_tao_str"])
            top1_bps = int(sub["top1_share_bps"])
            act_n = int(sub["active_neurons"])
            line = spec.sarif_line_base + sn
            results.append({
                "ruleId": spec.rule_id,
                "ruleIndex": rule_idx[spec.rule_id],
                "level": "error",
                "message": {
                    "text": (
                        f"Finney Block #9,800,186->#9,803,883 SN{sn} ({name}): {spec.finney_desc} "
                        f"[{chain_str}] (TAO pool={tao_s} TAO, active={act_n}, top1={top1_bps} bps) -- "
                        f"{spec.short_desc} ({spec.rule_id})."
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": line, "startColumn": 1},
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": _make_fingerprint(spec.rule_id, artifact_uri, line, f"sn{sn}")
                },
                "properties": {
                    "verisubnet_severity": spec.severity,
                    "cwe": spec.cwe,
                    "netuid": sn,
                    "domain": spec.domain,
                    "pallets_crossed": list(spec.pallets_crossed),
                    "cross_vm_boundary": spec.cross_vm_boundary,
                },
            })

    run_props = {
        "schema": "verisubnet_v60_finney_125rule_sarif_v1",
        "scope": "LOCAL_SIMULATION_BENCHMARK",
        "finney_t0_block_number": v60_aud.FINNEY_T0_BLOCK_NUMBER,
        "finney_t1_block_number": v60_aud.FINNEY_T1_BLOCK_NUMBER,
        "finney_snapshot_sha256": v60_aud.FINNEY_T1_SNAPSHOT_SHA256,
        "finney_v28_delta_sha256": v60_aud.FINNEY_V28_DELTA_SHA256,
        "v60_deterministic_core_sha256": str(v60_report["deterministic_core_sha256"]),
        "rules_count": len(rules125),
        "results_count": len(results),
        "v50_preserved_results": len(v50_results),
        "v60_added_results": len(results) - len(v50_results),
    }
    return _make_sarif_envelope(rules125, results, run_props)


def _patch_named_default(
    lines: List[str],
    file_line_edits: Dict[int, str],
    arg_name: str,
    val_node: ast.expr,
    safe_rhs: str,
) -> Tuple[int, str]:
    ln = val_node.lineno
    cur = file_line_edits.get(ln, lines[ln - 1])
    val_pat = r"(?:True|False|[+-]?\d[\d_]*)"
    named_rx = rf"(\b{re.escape(arg_name)}\b[^=,)]*?=\s*){val_pat}"
    patched, n_sub = re.subn(named_rx, rf"\g<1>{safe_rhs}", cur, count=1)
    if n_sub == 0:
        patched = re.sub(rf"=\s*{val_pat}", f"= {safe_rhs}", cur, count=1)
    file_line_edits[ln] = patched
    return ln, patched


def _make_line_range_fix(
    rel_uri: str,
    start_line: int,
    end_line: int,
    old_lines: List[str],
    new_lines: List[str],
    desc: str,
) -> Dict[str, Any]:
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


def _build_code_flows(
    finding: Any,
    spec: Any,
) -> List[Dict[str, Any]]:
    tf_locs: List[Dict[str, Any]] = []
    total_hops = len(finding.call_chain)
    for idx, (uri, fn_name, line_no) in enumerate(finding.call_chain):
        if idx == 0 and total_hops > 1:
            role = "Entrypoint extrinsic"
        elif idx == total_hops - 1:
            role = "Vulnerable cross-pallet/EVM sink"
        else:
            role = f"Interprocedural router hop {idx}"
        tf_locs.append({
            "location": {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": int(line_no), "startColumn": 1},
                },
                "message": {
                    "text": f"[{spec.rule_id}] {role}: `{fn_name}` in `{uri}` (line {line_no})"
                },
            }
        })
    return [
        {
            "message": {
                "text": (
                    f"Interprocedural attack chain for {spec.rule_id} "
                    f"({' -> '.join(spec.pallets_crossed)}): "
                    + " -> ".join(f"{u}::{fn}" for u, fn, _ in finding.call_chain)
                )
            },
            "threadFlows": [{"locations": tf_locs}],
        }
    ]


def scan_subnet_directory_v60(scan_dir: pathlib.Path) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
    rules125 = build_v60_125rule_catalog()
    rule_idx = {str(r["id"]): i for i, r in enumerate(rules125)}

    graph = v60_engine.SubnetInterprocCallGraph(scan_dir)
    try:
        graph.build()
    except (SyntaxError, UnicodeDecodeError, OSError) as exc:
        raise VeriSubnetV60SarifError(f"failed to parse subnet directory: {exc}") from exc

    ip_findings = graph.analyze_v60_interproc_chains()
    telemetry = graph.telemetry()

    results: List[Dict[str, Any]] = []
    edits_by_uri: Dict[str, Dict[int, str]] = {}

    for f in ip_findings:
        spec = v60_specs.V60_RULE_BY_ID[f.rule_id]
        sink_rec = graph.functions[f.sink_fn_key]
        lines = graph.files_lines[f.sink_rel_uri]
        file_edits = edits_by_uri.setdefault(f.sink_rel_uri, {})

        edit_map_rule: Dict[int, str] = {}
        for p in spec.params:
            anode = sink_rec.defaults[p.name][0]
            safe_rhs = v60_specs.format_safe_rhs(p)
            ln, patched = _patch_named_default(lines, file_edits, p.name, anode, safe_rhs)
            edit_map_rule[ln] = patched

        s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
        fix = _make_line_range_fix(
            f.sink_rel_uri,
            s_ln,
            e_ln,
            lines,
            new_blk,
            f"Harden {spec.name} interprocedural sink defaults in `{f.sink_fn_name}` ({spec.rule_id}).",
        )
        chain_desc = " -> ".join(f"{u}::{fn}" for u, fn, _ in f.call_chain)
        results.append({
            "ruleId": spec.rule_id,
            "ruleIndex": rule_idx[spec.rule_id],
            "level": "error",
            "message": {
                "text": (
                    f"Interprocedural chain [{chain_desc}] ({f.cross_file_hops} cross-file hops) "
                    f"weakens {spec.short_desc} ({spec.rule_id})."
                )
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.sink_rel_uri},
                        "region": {"startLine": s_ln, "startColumn": 1},
                    }
                }
            ],
            "codeFlows": _build_code_flows(f, spec),
            "partialFingerprints": {
                "primaryLocationLineHash": _make_fingerprint(spec.rule_id, f.sink_rel_uri, s_ln, f.sink_fn_name)
            },
            "fixes": [fix],
            "properties": {
                "verisubnet_severity": spec.severity,
                "cwe": spec.cwe,
                "domain": spec.domain,
                "pallets_crossed": list(spec.pallets_crossed),
                "cross_vm_boundary": spec.cross_vm_boundary,
                "cross_file_hops": f.cross_file_hops,
                "interproc_call_chain": [f"{u}::{fn}:{ln}" for u, fn, ln in f.call_chain],
                "guard_module_verified": False,
            },
        })

    patch_chunks: List[str] = []
    files_patched = 0
    hunks_emitted = 0
    for rel_uri in sorted(edits_by_uri.keys()):
        file_edits = edits_by_uri[rel_uri]
        if not file_edits:
            continue
        lines = graph.files_lines[rel_uri]
        new_lines = list(lines)
        for ln, patched in file_edits.items():
            new_lines[ln - 1] = patched
        old_with_nl = [ln + "\n" for ln in lines]
        new_with_nl = [ln + "\n" for ln in new_lines]
        diff_lines = list(
            difflib.unified_diff(
                old_with_nl,
                new_with_nl,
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
    multi_hop_findings = sum(1 for f in ip_findings if f.cross_file_hops >= 2)
    run_props = {
        "schema": "verisubnet_v60_subnet_autofix_125rule_sarif_v1",
        "scope": "LOCAL_WHOLE_SUBNET_INTERPROC_AST_SCAN",
        "rules_count": len(rules125),
        "files_scanned": telemetry["files_scanned"],
        "functions_indexed": telemetry["functions_indexed"],
        "call_edges_resolved": telemetry["call_edges_resolved"],
        "cross_file_edges": telemetry["cross_file_edges"],
        "max_call_depth": telemetry["max_call_depth"],
        "cycles_broken": telemetry["cycles_broken"],
        "cross_file_guards_verified": telemetry["cross_file_guards_verified"],
        "results_count": len(results),
        "multi_hop_findings": multi_hop_findings,
        "files_patched": files_patched,
        "hunks_emitted": hunks_emitted,
    }
    sarif_doc = _make_sarif_envelope(rules125, results, run_props)
    by_rule: Dict[str, int] = {}
    for res in results:
        rid = str(res["ruleId"])
        by_rule[rid] = by_rule.get(rid, 0) + 1
    meta = {
        "ok": True,
        "status": "VERISUBNET_V60_INTERPROC_SCAN_COMPLETE",
        "files_scanned": telemetry["files_scanned"],
        "functions_indexed": telemetry["functions_indexed"],
        "call_edges_resolved": telemetry["call_edges_resolved"],
        "cross_file_edges": telemetry["cross_file_edges"],
        "max_call_depth": telemetry["max_call_depth"],
        "cycles_broken": telemetry["cycles_broken"],
        "cross_file_guards_verified": telemetry["cross_file_guards_verified"],
        "multi_hop_findings": multi_hop_findings,
        "results_count": len(results),
        "total_findings": len(results),
        "fixes_emitted": sum(len(r.get("fixes", [])) for r in results),
        "code_flows_emitted": sum(len(r.get("codeFlows", [])) for r in results),
        "files_patched": files_patched,
        "hunks_emitted": hunks_emitted,
        "patch_hunks": hunks_emitted,
        "by_rule": dict(sorted(by_rule.items())),
        "patch_sha256": v60_aud.sha256_bytes(patch_text.encode("ascii")),
    }
    return sarif_doc, patch_text, meta


def validate_v60_sarif_doc(doc: Any, expected_rules: int = 125) -> Dict[str, Any]:
    if not isinstance(doc, Mapping):
        raise VeriSubnetV60SarifError("SARIF root must be a JSON object")
    if doc.get("version") != SARIF_VERSION:
        raise VeriSubnetV60SarifError(f"unsupported SARIF version: {doc.get('version')}")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1 or not isinstance(runs[0], Mapping):
        raise VeriSubnetV60SarifError("SARIF must contain exactly 1 run object")
    run0 = runs[0]
    tool = run0.get("tool")
    driver = tool.get("driver") if isinstance(tool, Mapping) else None
    if not isinstance(driver, Mapping):
        raise VeriSubnetV60SarifError("SARIF run.tool.driver must be an object")
    rules = driver.get("rules")
    if not isinstance(rules, list) or len(rules) != expected_rules:
        raise VeriSubnetV60SarifError(
            f"SARIF driver.rules must contain exactly {expected_rules} rules (got {len(rules) if isinstance(rules, list) else 'non-list'})"
        )
    rule_ids: Dict[str, int] = {}
    for idx, r in enumerate(rules):
        if not isinstance(r, Mapping):
            raise VeriSubnetV60SarifError(f"rule[{idx}] must be an object")
        rid = str(r.get("id", ""))
        if not rid or rid in rule_ids:
            raise VeriSubnetV60SarifError(f"missing or duplicate rule id at index {idx}: {rid}")
        huri = str(r.get("helpUri", ""))
        if not huri.endswith(f"#{rid.lower()}"):
            raise VeriSubnetV60SarifError(f"rule {rid} helpUri anchor mismatch: {huri}")
        rule_ids[rid] = idx

    results = run0.get("results")
    if not isinstance(results, list):
        raise VeriSubnetV60SarifError("SARIF results must be a list")
    sev_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    fixes_total = 0
    code_flows_total = 0
    for i, res in enumerate(results):
        if not isinstance(res, Mapping):
            raise VeriSubnetV60SarifError(f"result[{i}] must be an object")
        rid = str(res.get("ruleId", ""))
        if rid not in rule_ids:
            raise VeriSubnetV60SarifError(f"result[{i}] unknown ruleId: {rid}")
        if res.get("ruleIndex") != rule_ids[rid]:
            raise VeriSubnetV60SarifError(f"result[{i}] ruleIndex mismatch for {rid}")
        pfp = res.get("partialFingerprints", {})
        fp = str(pfp.get("primaryLocationLineHash", "")) if isinstance(pfp, Mapping) else ""
        if not HEX64_RE.match(fp):
            raise VeriSubnetV60SarifError(f"result[{i}] invalid primaryLocationLineHash")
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
        cflows = res.get("codeFlows", [])
        if isinstance(cflows, list):
            for cf in cflows:
                if not isinstance(cf, Mapping) or not isinstance(cf.get("threadFlows"), list):
                    raise VeriSubnetV60SarifError(f"result[{i}] invalid codeFlow object")
            code_flows_total += len(cflows)

    return {
        "ok": True,
        "status": "VERISUBNET_V60_SARIF_VALID",
        "rules_count": len(rules),
        "results_count": len(results),
        "fixes_total": fixes_total,
        "code_flows_total": code_flows_total,
        "severity_counts": sev_counts,
        "sarif_sha256": v60_aud.sha256_bytes(v60_aud.canonical_json_bytes(doc)),
    }


def compute_gate_exit(
    results: Sequence[Mapping[str, Any]],
    fail_on: str,
    rules: Optional[Sequence[Mapping[str, Any]]] = None,
) -> int:
    thresh = SEVERITY_RANK.get(fail_on.upper())
    if thresh is None:
        raise VeriSubnetV60SarifError(f"invalid --fail-on threshold: {fail_on}")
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
    p = FailClosedArgumentParser(
        description="VeriSubnet V6.0 125-Rule SARIF 2.1.0 & Whole-Subnet Interprocedural Patch Exporter"
    )
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version and exit 0")
    p.add_argument("--export-finney-sarif", action=OnceStoreTrueAction, help="Export 125-rule Finney SARIF 2.1.0")
    p.add_argument("--scan-dir", action=OnceStoreAction, default=None, help="Whole-subnet interprocedural AST scan directory")
    p.add_argument("--validate-sarif", action=OnceStoreAction, default=None, help="Validate an OASIS SARIF v2.1.0 JSON file")
    p.add_argument("--snapshot", action=OnceStoreAction, default=str(v60_aud.DEFAULT_T1_SNAPSHOT_PATH), help="Pinned Finney T1 snapshot JSON")
    p.add_argument("--v28-delta", action=OnceStoreAction, default=str(v60_aud.DEFAULT_V28_DELTA_PATH), help="Committed V2.8 delta report JSON")
    p.add_argument("--v29-report", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v29_dtao_crv2_extrinsic_report.json"), help="Committed V2.9 report JSON")
    p.add_argument("--out-sarif", action=OnceStoreAction, default=None, help="Optional safe temp SARIF output path (outside stage root)")
    p.add_argument("--emit-patch", action=OnceStoreAction, default=None, help="Optional safe temp RFC unified-diff patch path (outside stage root)")
    p.add_argument("--fail-on", action=OnceStoreAction, default="none", help="Gate threshold: critical|high|moderate|low|none")
    p.add_argument("--artifact-uri", action=OnceStoreAction, default="benchmarks/finney_block_9803883_live_snapshot.json", help="Safe relative artifactLocation.uri")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        v60_aud.enforce_zero_paid_gpu_env()
        v60_aud.enforce_safe_tmp_env()
        args = build_parser().parse_args(argv)
        modes = sum(
            bool(x)
            for x in (args.version, args.export_finney_sarif, args.scan_dir is not None, args.validate_sarif is not None)
        )
        if modes != 1:
            raise VeriSubnetV60SarifError("exactly one mode required: --version, --export-finney-sarif, --scan-dir, or --validate-sarif")
        if args.fail_on.upper() not in SEVERITY_RANK:
            raise VeriSubnetV60SarifError(f"invalid --fail-on value: {args.fail_on}")
        if args.version:
            if args.out_sarif is not None or args.emit_patch is not None:
                raise VeriSubnetV60SarifError("--out-sarif/--emit-patch not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "rules": 125}, sort_keys=True))
            return 0

        out_sarif_p: Optional[pathlib.Path] = None
        if args.out_sarif is not None:
            try:
                out_sarif_p = v60_aud.validate_safe_output_path(args.out_sarif, forbidden_roots=[STAGE_ROOT], label="--out-sarif")
            except v60_aud.VeriSubnetV60AuditError as exc:
                raise VeriSubnetV60SarifError(str(exc)) from exc

        emit_patch_p: Optional[pathlib.Path] = None
        if args.emit_patch is not None:
            try:
                emit_patch_p = v60_aud.validate_safe_output_path(args.emit_patch, forbidden_roots=[STAGE_ROOT], label="--emit-patch")
            except v60_aud.VeriSubnetV60AuditError as exc:
                raise VeriSubnetV60SarifError(str(exc)) from exc

        if args.validate_sarif is not None:
            if out_sarif_p or emit_patch_p:
                raise VeriSubnetV60SarifError("--out-sarif/--emit-patch not allowed with --validate-sarif")
            sp = v60_aud.validate_safe_input_file(args.validate_sarif, label="--validate-sarif")
            doc = v60_aud.strict_json_loads(sp.read_text(encoding="ascii"), label="SARIF JSON")
            val = validate_v60_sarif_doc(doc, expected_rules=125)
            print(v60_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        if args.export_finney_sarif:
            if emit_patch_p:
                raise VeriSubnetV60SarifError("--emit-patch is only valid with --scan-dir")
            safe_uri = _validate_artifact_uri(args.artifact_uri)
            snap_p = v60_aud.validate_safe_input_file(args.snapshot, label="--snapshot")
            v28_p = v60_aud.validate_safe_input_file(args.v28_delta, label="--v28-delta")
            v29_p = v60_aud.validate_safe_input_file(args.v29_report, label="--v29-report")
            v30_rep = _get_legacy("v30_aud").run_v30_audit(snap_p)
            v31_rep = _get_legacy("v31_aud").run_v31_audit(snap_p)
            v32_rep = _get_legacy("v32_aud").run_v32_audit(snap_p)
            v33_rep = _get_legacy("v33_aud").run_v33_audit(snap_p)
            v34_rep = _get_legacy("v34_aud").run_v34_audit(snap_p)
            v35_rep = _get_legacy("v35_aud").run_v35_audit(snap_p)
            v36_rep = _get_legacy("v36_aud").run_v36_audit(snap_p)
            v37_rep = _get_legacy("v37_aud").run_v37_audit(snap_p)
            v38_rep = _get_legacy("v38_aud").run_v38_audit(snap_p)
            v39_rep = _get_legacy("v39_aud").run_v39_audit(snap_p)
            v40_rep = _get_legacy("v40_aud").run_v40_audit(snap_p)
            v41_rep = _get_legacy("v41_aud").run_v41_audit(snap_p)
            v50_rep = _get_legacy("v50_aud").run_v50_audit(snap_p)
            v60_rep = v60_aud.run_v60_audit(snap_p, v28_p)
            sarif_doc = build_v60_finney_125rule_sarif(
                snap_p, v28_p, v29_p,
                v30_rep, v31_rep, v32_rep, v33_rep, v34_rep, v35_rep,
                v36_rep, v37_rep, v38_rep, v39_rep, v40_rep, v41_rep, v50_rep, v60_rep,
                artifact_uri=safe_uri,
            )
            val = validate_v60_sarif_doc(sarif_doc, expected_rules=125)
            sarif_txt = v60_aud.canonical_json_bytes(sarif_doc).decode("ascii")
            if out_sarif_p is not None:
                v60_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
            print(v60_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = sarif_doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        sdir = validate_safe_scan_dir(args.scan_dir)
        sarif_doc, patch_text, meta = scan_subnet_directory_v60(sdir)
        val = validate_v60_sarif_doc(sarif_doc, expected_rules=125)
        sarif_txt = v60_aud.canonical_json_bytes(sarif_doc).decode("ascii")
        if out_sarif_p is not None:
            v60_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
        if emit_patch_p is not None:
            v60_aud.atomic_write_ascii(emit_patch_p, patch_text, label="--emit-patch")
        out_obj = dict(meta)
        out_obj["sarif_validation"] = val
        print(v60_aud.canonical_json_bytes(out_obj).decode("ascii").strip())
        run0 = sarif_doc["runs"][0]
        return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])
    except (
        VeriSubnetV60SarifError,
        v60_aud.VeriSubnetV60AuditError,
        ValueError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as exc:
        print(f"VERISUBNET_V60_SARIF_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
