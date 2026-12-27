#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V5.0 -- Strict 100-Rule OASIS SARIF v2.1.0 & Deterministic RFC Unified-Diff
`--emit-patch` Exporter (Century Milestone: 77 -> 100 Rules, 365 -> 500 Finney Findings!).

Chains all 77 V2.6..V4.1 rules + 23 strictly orthogonal V5.0 rules (VS-V50-001 .. VS-V50-023)
across dTAO Alpha-Pool, Yuma Consensus v2/v3, Commit-Reveal/Drand, Subtensor EVM Precompiles
(0x0802..0x0805, 0x0402/0x0403), and Coldkey/Proxy/Governance invariants.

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

TOOL_NAME = "verisubnet-v50-sarif-and-patch-exporter"
TOOL_VERSION = "5.0.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPO_INFO_URI = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
DOCS_BASE_URI = f"{REPO_INFO_URI}/blob/main/README_V50_100RULE_CENTURY_MILESTONE.md"

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SEVERITY_RANK = {"NONE": 0, "LOW": 1, "MODERATE": 2, "HIGH": 3, "CRITICAL": 4}


class VeriSubnetV50SarifError(ValueError):
    """Fail-closed V5.0 SARIF / static-scanner / patch error (CLI exit 2)."""


def _load_sibling_tool(mod_name: str, filename: str):
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    path = TOOLS_DIR / filename
    mspec = importlib.util.spec_from_file_location(mod_name, str(path))
    if mspec is None or mspec.loader is None:
        raise VeriSubnetV50SarifError(f"unable to load sibling tool: {filename}")
    mod = importlib.util.module_from_spec(mspec)
    sys.modules[mod_name] = mod
    mspec.loader.exec_module(mod)
    return mod


v50_specs = _load_sibling_tool("verisubnet_v50_specs_for_sarif", "verisubnet_v50_100rule_specs.py")
v50_aud = _load_sibling_tool("verisubnet_v50_aud_for_sarif", "verisubnet_v50_100rule_auditor.py")
v41_sarif = _load_sibling_tool("verisubnet_v41_sarif_for_v50", "verisubnet_v41_sarif_and_patch_exporter.py")
v41_aud = _load_sibling_tool("verisubnet_v41_aud_for_v50", "verisubnet_v41_mecweights_prom_claimtype_drand_movalpha_auditor.py")
v40_aud = _load_sibling_tool("verisubnet_v40_aud_for_v50", "verisubnet_v40_burnalpha_commit_freeze_safemode_rootreg_auditor.py")
v39_aud = _load_sibling_tool("verisubnet_v39_aud_for_v50", "verisubnet_v39_mevshield_clmm_evmassoc_autostake_ratelimit_auditor.py")
v38_aud = _load_sibling_tool("verisubnet_v38_aud_for_v50", "verisubnet_v38_xstake_pow_dissolve_hyper_evm_auditor.py")
v37_aud = _load_sibling_tool("verisubnet_v37_aud_for_v50", "verisubnet_v37_taoflow_root_prune_swap_msig_auditor.py")
v36_aud = _load_sibling_tool("verisubnet_v36_aud_for_v50", "verisubnet_v36_evm_synapse_batch_lease_vpermit_auditor.py")
v35_aud = _load_sibling_tool("verisubnet_v35_aud_for_v50", "verisubnet_v35_immunity_axon_and_take_auditor.py")
v34_aud = _load_sibling_tool("verisubnet_v34_aud_for_v50", "verisubnet_v34_dtao_and_emissions_auditor.py")
v33_aud = _load_sibling_tool("verisubnet_v33_aud_for_v50", "verisubnet_v33_crv3_senate_proxy_wcopy_auditor.py")
v32_aud = _load_sibling_tool("verisubnet_v32_aud_for_v50", "verisubnet_v32_hotkey_childkey_dereg_auditor.py")
v31_aud = _load_sibling_tool("verisubnet_v31_aud_for_v50", "verisubnet_v31_dtao_amm_and_extrinsic_auditor.py")
v30_aud = _load_sibling_tool("verisubnet_v30_aud_for_v50", "verisubnet_v30_gov_slippage_epistula_auditor.py")


class OnceStoreAction(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        seen = getattr(namespace, "_seen_opts", None)
        if seen is None:
            seen = set()
            setattr(namespace, "_seen_opts", seen)
        if self.dest in seen:
            raise VeriSubnetV50SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV50SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV50SarifError(message)


def build_v50_100rule_catalog() -> List[Dict[str, Any]]:
    base_rules = v41_sarif.build_v41_77rule_catalog()
    rules: List[Dict[str, Any]] = []
    for r in base_rules:
        copied = json.loads(json.dumps(r))
        rid = str(copied["id"])
        copied["helpUri"] = f"{DOCS_BASE_URI}#{rid.lower()}"
        rules.append(copied)

    for spec in v50_specs.V50_RULE_SPECS:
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
        raise VeriSubnetV50SarifError("artifact_uri must be a non-empty relative ASCII path")
    if "\x00" in artifact_uri or "\n" in artifact_uri or "\r" in artifact_uri:
        raise VeriSubnetV50SarifError("artifact_uri contains forbidden control characters")
    if not artifact_uri.isascii():
        raise VeriSubnetV50SarifError("artifact_uri must be pure ASCII")
    if artifact_uri.startswith(("/", "\\")) or ":" in artifact_uri or "\\" in artifact_uri:
        raise VeriSubnetV50SarifError(f"artifact_uri must be a relative POSIX path: {artifact_uri}")
    parts = artifact_uri.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise VeriSubnetV50SarifError(f"unsafe path segment in artifact_uri: {artifact_uri}")
    lowered = artifact_uri.lower()
    for tok in v50_aud.RESTRICTED_OUTPUT_TOKENS:
        if tok in lowered:
            raise VeriSubnetV50SarifError(f"restricted token '{tok}' blocked in artifact_uri: {artifact_uri}")
    return artifact_uri


def validate_safe_scan_dir(raw_dir: str) -> pathlib.Path:
    if not isinstance(raw_dir, str) or not raw_dir.strip():
        raise VeriSubnetV50SarifError("--scan-dir must be a non-empty directory path")
    if raw_dir != raw_dir.strip():
        raise VeriSubnetV50SarifError("--scan-dir contains leading or trailing whitespace")
    if not raw_dir.isascii():
        raise VeriSubnetV50SarifError("--scan-dir must be pure ASCII")
    if "\x00" in raw_dir or "\n" in raw_dir or "\r" in raw_dir:
        raise VeriSubnetV50SarifError("--scan-dir contains forbidden control characters")
    collapsed = v50_aud.collapse_leading_slashes(raw_dir)
    if v50_aud.is_protected_system_path(collapsed):
        raise VeriSubnetV50SarifError("--scan-dir inside protected system prefix rejected")
    p = pathlib.Path(collapsed)
    if ".." in p.parts:
        raise VeriSubnetV50SarifError("--scan-dir traversal '..' rejected")
    try:
        v50_aud.check_no_symlink_components(p, "--scan-dir")
    except v50_aud.VeriSubnetV50AuditError as exc:
        raise VeriSubnetV50SarifError(str(exc)) from exc
    resolved = p.resolve()
    if v50_aud.is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV50SarifError("--scan-dir inside protected system prefix rejected")
    if not resolved.is_dir():
        raise VeriSubnetV50SarifError(f"--scan-dir is not an existing directory: {raw_dir}")
    for dp, dns, fns in os.walk(resolved, followlinks=False):
        dpath = pathlib.Path(dp)
        for dn in dns:
            sub = dpath / dn
            if stat.S_ISLNK(os.lstat(str(sub)).st_mode):
                raise VeriSubnetV50SarifError(f"symlink directory rejected inside --scan-dir: {sub.name}")
        for fn in fns:
            fp = dpath / fn
            if stat.S_ISLNK(os.lstat(str(fp)).st_mode):
                raise VeriSubnetV50SarifError(f"symlink file rejected inside --scan-dir: {fp.name}")
    return resolved


def build_v50_finney_100rule_sarif(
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
    artifact_uri: str = "benchmarks/finney_block_9803883_live_snapshot.json",
) -> Dict[str, Any]:
    artifact_uri = _validate_artifact_uri(artifact_uri)
    v41_doc = v41_sarif.build_v41_finney_77rule_sarif(
        snapshot_path, v28_delta_path, v29_report_path,
        v30_report, v31_report, v32_report, v33_report, v34_report, v35_report,
        v36_report, v37_report, v38_report, v39_report, v40_report, v41_report,
        artifact_uri=artifact_uri,
    )
    v41_results = v41_doc["runs"][0]["results"]
    rules100 = build_v50_100rule_catalog()
    rule_idx = {str(r["id"]): idx for idx, r in enumerate(rules100)}

    results: List[Dict[str, Any]] = []
    for res in v41_results:
        copied = json.loads(json.dumps(res))
        copied["ruleIndex"] = rule_idx[str(copied["ruleId"])]
        results.append(copied)

    suites_map = v50_report["suites"]
    for spec in v50_specs.V50_RULE_SPECS:
        sdata = suites_map[spec.suite_key]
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
                        f"Finney Block #9,803,883 SN{sn} ({name}): {spec.finney_desc} "
                        f"(TAO pool={tao_s} TAO, active={act_n}, top1={top1_bps} bps) -- "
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
                },
            })

    run_props = {
        "schema": "verisubnet_v50_finney_100rule_sarif_v1",
        "scope": "LOCAL_SIMULATION_BENCHMARK",
        "finney_block_number": v50_aud.FINNEY_T1_BLOCK_NUMBER,
        "finney_snapshot_sha256": v50_aud.FINNEY_T1_SNAPSHOT_SHA256,
        "v50_deterministic_core_sha256": str(v50_report["deterministic_core_sha256"]),
        "rules_count": len(rules100),
        "results_count": len(results),
        "v41_preserved_results": len(v41_results),
        "v50_added_results": len(results) - len(v41_results),
    }
    return _make_sarif_envelope(rules100, results, run_props)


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


def scan_subnet_directory_v50(scan_dir: pathlib.Path) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
    rules100 = build_v50_100rule_catalog()
    rule_idx = {str(r["id"]): i for i, r in enumerate(rules100)}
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
            raise VeriSubnetV50SarifError(f"syntax error in {rel_uri}: {exc}") from exc

        file_line_edits: Dict[int, str] = {}

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            defs = _extract_fn_defaults(node)

            for spec in v50_specs.V50_RULE_SPECS:
                req_names = {p.name for p in spec.params}
                if not req_names.issubset(defs.keys()):
                    continue
                is_bad = any(
                    not v50_specs.param_value_is_safe(p, defs[p.name][1])
                    for p in spec.params
                )
                if not is_bad:
                    continue

                edit_map_rule: Dict[int, str] = {}
                for p in spec.params:
                    anode = defs[p.name][0]
                    safe_rhs = v50_specs.format_safe_rhs(p)
                    ln, patched = _patch_named_default(lines, file_line_edits, p.name, anode, safe_rhs)
                    edit_map_rule[ln] = patched
                s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                fix = _make_line_range_fix(
                    rel_uri,
                    s_ln,
                    e_ln,
                    lines,
                    new_blk,
                    f"Harden {spec.name} defaults in `{node.name}` ({spec.rule_id}).",
                )
                results.append({
                    "ruleId": spec.rule_id,
                    "ruleIndex": rule_idx[spec.rule_id],
                    "level": "error",
                    "message": {
                        "text": f"Function `{node.name}` weakens {spec.short_desc} ({spec.rule_id})."
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": rel_uri},
                                "region": {"startLine": s_ln, "startColumn": 1},
                            }
                        }
                    ],
                    "partialFingerprints": {
                        "primaryLocationLineHash": _make_fingerprint(spec.rule_id, rel_uri, s_ln, node.name)
                    },
                    "fixes": [fix],
                    "properties": {
                        "verisubnet_severity": spec.severity,
                        "cwe": spec.cwe,
                        "domain": spec.domain,
                    },
                })

        if file_line_edits:
            new_lines = list(lines)
            for ln, patched in file_line_edits.items():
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
    run_props = {
        "schema": "verisubnet_v50_subnet_autofix_100rule_sarif_v1",
        "scope": "LOCAL_STATIC_AST_SCAN",
        "rules_count": len(rules100),
        "files_scanned": files_scanned,
        "results_count": len(results),
        "files_patched": files_patched,
        "hunks_emitted": hunks_emitted,
    }
    sarif_doc = _make_sarif_envelope(rules100, results, run_props)
    by_rule: Dict[str, int] = {}
    for res in results:
        rid = str(res["ruleId"])
        by_rule[rid] = by_rule.get(rid, 0) + 1
    meta = {
        "ok": True,
        "status": "VERISUBNET_V50_STATIC_SCAN_COMPLETE",
        "files_scanned": files_scanned,
        "results_count": len(results),
        "total_findings": len(results),
        "fixes_emitted": sum(len(r.get("fixes", [])) for r in results),
        "files_patched": files_patched,
        "hunks_emitted": hunks_emitted,
        "patch_hunks": hunks_emitted,
        "by_rule": dict(sorted(by_rule.items())),
        "patch_sha256": v50_aud.sha256_bytes(patch_text.encode("ascii")),
    }
    return sarif_doc, patch_text, meta


def validate_v50_sarif_doc(doc: Any, expected_rules: int = 100) -> Dict[str, Any]:
    if not isinstance(doc, Mapping):
        raise VeriSubnetV50SarifError("SARIF root must be a JSON object")
    if doc.get("version") != SARIF_VERSION:
        raise VeriSubnetV50SarifError(f"unsupported SARIF version: {doc.get('version')}")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1 or not isinstance(runs[0], Mapping):
        raise VeriSubnetV50SarifError("SARIF must contain exactly 1 run object")
    run0 = runs[0]
    tool = run0.get("tool")
    driver = tool.get("driver") if isinstance(tool, Mapping) else None
    if not isinstance(driver, Mapping):
        raise VeriSubnetV50SarifError("SARIF run.tool.driver must be an object")
    rules = driver.get("rules")
    if not isinstance(rules, list) or len(rules) != expected_rules:
        raise VeriSubnetV50SarifError(
            f"SARIF driver.rules must contain exactly {expected_rules} rules (got {len(rules) if isinstance(rules, list) else 'non-list'})"
        )
    rule_ids: Dict[str, int] = {}
    for idx, r in enumerate(rules):
        if not isinstance(r, Mapping):
            raise VeriSubnetV50SarifError(f"rule[{idx}] must be an object")
        rid = str(r.get("id", ""))
        if not rid or rid in rule_ids:
            raise VeriSubnetV50SarifError(f"missing or duplicate rule id at index {idx}: {rid}")
        huri = str(r.get("helpUri", ""))
        if not huri.endswith(f"#{rid.lower()}"):
            raise VeriSubnetV50SarifError(f"rule {rid} helpUri anchor mismatch: {huri}")
        rule_ids[rid] = idx

    results = run0.get("results")
    if not isinstance(results, list):
        raise VeriSubnetV50SarifError("SARIF results must be a list")
    sev_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    fixes_total = 0
    for i, res in enumerate(results):
        if not isinstance(res, Mapping):
            raise VeriSubnetV50SarifError(f"result[{i}] must be an object")
        rid = str(res.get("ruleId", ""))
        if rid not in rule_ids:
            raise VeriSubnetV50SarifError(f"result[{i}] unknown ruleId: {rid}")
        if res.get("ruleIndex") != rule_ids[rid]:
            raise VeriSubnetV50SarifError(f"result[{i}] ruleIndex mismatch for {rid}")
        pfp = res.get("partialFingerprints", {})
        fp = str(pfp.get("primaryLocationLineHash", "")) if isinstance(pfp, Mapping) else ""
        if not HEX64_RE.match(fp):
            raise VeriSubnetV50SarifError(f"result[{i}] invalid primaryLocationLineHash")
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
        "status": "VERISUBNET_V50_SARIF_VALID",
        "rules_count": len(rules),
        "results_count": len(results),
        "fixes_total": fixes_total,
        "severity_counts": sev_counts,
        "sarif_sha256": v50_aud.sha256_bytes(v50_aud.canonical_json_bytes(doc)),
    }


def compute_gate_exit(
    results: Sequence[Mapping[str, Any]],
    fail_on: str,
    rules: Optional[Sequence[Mapping[str, Any]]] = None,
) -> int:
    thresh = SEVERITY_RANK.get(fail_on.upper())
    if thresh is None:
        raise VeriSubnetV50SarifError(f"invalid --fail-on threshold: {fail_on}")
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
    p = FailClosedArgumentParser(description="VeriSubnet V5.0 100-Rule SARIF 2.1.0 & Static Patch Exporter")
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version and exit 0")
    p.add_argument("--export-finney-sarif", action=OnceStoreTrueAction, help="Export 100-rule Finney SARIF 2.1.0")
    p.add_argument("--scan-dir", action=OnceStoreAction, default=None, help="Static AST scan Bittensor subnet directory")
    p.add_argument("--validate-sarif", action=OnceStoreAction, default=None, help="Validate an OASIS SARIF v2.1.0 JSON file")
    p.add_argument("--snapshot", action=OnceStoreAction, default=str(v50_aud.DEFAULT_T1_SNAPSHOT_PATH), help="Pinned Finney T1 snapshot JSON")
    p.add_argument("--v28-delta", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v28_finney_delta_mev_report.json"), help="Committed V2.8 delta report JSON")
    p.add_argument("--v29-report", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v29_dtao_crv2_extrinsic_report.json"), help="Committed V2.9 report JSON")
    p.add_argument("--out-sarif", action=OnceStoreAction, default=None, help="Optional safe temp SARIF output path (outside stage root)")
    p.add_argument("--emit-patch", action=OnceStoreAction, default=None, help="Optional safe temp RFC unified-diff patch path (outside stage root)")
    p.add_argument("--fail-on", action=OnceStoreAction, default="none", help="Gate threshold: critical|high|moderate|low|none")
    p.add_argument("--artifact-uri", action=OnceStoreAction, default="benchmarks/finney_block_9803883_live_snapshot.json", help="Safe relative artifactLocation.uri")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        v50_aud.enforce_zero_paid_gpu_env()
        v50_aud.enforce_safe_tmp_env()
        args = build_parser().parse_args(argv)
        modes = sum(
            bool(x)
            for x in (args.version, args.export_finney_sarif, args.scan_dir is not None, args.validate_sarif is not None)
        )
        if modes != 1:
            raise VeriSubnetV50SarifError("exactly one mode required: --version, --export-finney-sarif, --scan-dir, or --validate-sarif")
        if args.fail_on.upper() not in SEVERITY_RANK:
            raise VeriSubnetV50SarifError(f"invalid --fail-on value: {args.fail_on}")
        if args.version:
            if args.out_sarif is not None or args.emit_patch is not None:
                raise VeriSubnetV50SarifError("--out-sarif/--emit-patch not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "rules": 100}, sort_keys=True))
            return 0

        out_sarif_p: Optional[pathlib.Path] = None
        if args.out_sarif is not None:
            try:
                out_sarif_p = v50_aud.validate_safe_output_path(args.out_sarif, forbidden_roots=[STAGE_ROOT], label="--out-sarif")
            except v50_aud.VeriSubnetV50AuditError as exc:
                raise VeriSubnetV50SarifError(str(exc)) from exc

        emit_patch_p: Optional[pathlib.Path] = None
        if args.emit_patch is not None:
            try:
                emit_patch_p = v50_aud.validate_safe_output_path(args.emit_patch, forbidden_roots=[STAGE_ROOT], label="--emit-patch")
            except v50_aud.VeriSubnetV50AuditError as exc:
                raise VeriSubnetV50SarifError(str(exc)) from exc

        if args.validate_sarif is not None:
            if out_sarif_p or emit_patch_p:
                raise VeriSubnetV50SarifError("--out-sarif/--emit-patch not allowed with --validate-sarif")
            sp = v50_aud.validate_safe_input_file(args.validate_sarif, label="--validate-sarif")
            doc = v50_aud.strict_json_loads(sp.read_text(encoding="ascii"), label="SARIF JSON")
            val = validate_v50_sarif_doc(doc, expected_rules=100)
            print(v50_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        if args.export_finney_sarif:
            if emit_patch_p:
                raise VeriSubnetV50SarifError("--emit-patch is only valid with --scan-dir")
            safe_uri = _validate_artifact_uri(args.artifact_uri)
            snap_p = v50_aud.validate_safe_input_file(args.snapshot, label="--snapshot")
            v28_p = v50_aud.validate_safe_input_file(args.v28_delta, label="--v28-delta")
            v29_p = v50_aud.validate_safe_input_file(args.v29_report, label="--v29-report")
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
            v41_rep = v41_aud.run_v41_audit(snap_p)
            v50_rep = v50_aud.run_v50_audit(snap_p)
            sarif_doc = build_v50_finney_100rule_sarif(
                snap_p, v28_p, v29_p,
                v30_rep, v31_rep, v32_rep, v33_rep, v34_rep, v35_rep,
                v36_rep, v37_rep, v38_rep, v39_rep, v40_rep, v41_rep, v50_rep,
                artifact_uri=safe_uri,
            )
            val = validate_v50_sarif_doc(sarif_doc, expected_rules=100)
            sarif_txt = v50_aud.canonical_json_bytes(sarif_doc).decode("ascii")
            if out_sarif_p is not None:
                v50_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
            print(v50_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = sarif_doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        sdir = validate_safe_scan_dir(args.scan_dir)
        sarif_doc, patch_text, meta = scan_subnet_directory_v50(sdir)
        val = validate_v50_sarif_doc(sarif_doc, expected_rules=100)
        sarif_txt = v50_aud.canonical_json_bytes(sarif_doc).decode("ascii")
        if out_sarif_p is not None:
            v50_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
        if emit_patch_p is not None:
            v50_aud.atomic_write_ascii(emit_patch_p, patch_text, label="--emit-patch")
        out_obj = dict(meta)
        out_obj["sarif_validation"] = val
        print(v50_aud.canonical_json_bytes(out_obj).decode("ascii").strip())
        run0 = sarif_doc["runs"][0]
        return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])
    except (
        VeriSubnetV50SarifError,
        v50_aud.VeriSubnetV50AuditError,
        v41_aud.VeriSubnetV41AuditError,
        v41_sarif.VeriSubnetV41SarifError,
        v40_aud.VeriSubnetV40AuditError,
        v39_aud.VeriSubnetV39AuditError,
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
        print(f"VERISUBNET_V50_SARIF_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
