#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V10.0 -- Strict 225-Rule OASIS SARIF v2.1.0 (with 7-Bit AST+Taint+Cross-Module
Interprocedural codeFlows[], Machine-Applicable fixes[] & Semantic --sarif-diff Gate)
& Deterministic RFC Unified-Diff `--emit-patch` Exporter (200 -> 225 Rules Mega-Milestone!).

Chains all 200 V2.6..V9.0 rules + 25 strictly orthogonal V10.0 Real-API Bittensor dTAO AMM,
Root/Senate Governance Timelock, Consensus v3 / Yuma Bond-Reset & Weight-Copier, Subnet
Hyperparameter Mutation Bounds & Cross-Subnet Axon/Dendrite mTLS Isolation rules
(VS-V100-001 .. VS-V100-025).

100% Pure Python 3.10+ stdlib, zero socket/DNS, zero ast.Assert, zero bare except,
explicit Day-1 TMPDIR/TEMP/TMP & 13/13 paid-GPU guards, strict no-dup/no-NaN JSON parsing,
atomic 0o644 output writes.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
STAGE_ROOT = TOOLS_DIR.parent

TOOL_NAME = "verisubnet-v100-sarif-and-patch-exporter"
TOOL_VERSION = "10.0.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPO_INFO_URI = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
DOCS_BASE_URI = f"{REPO_INFO_URI}/blob/main/README_V100_225RULE_AMM_GOVERNANCE_MTLS_AUDITOR.md"

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SEVERITY_RANK = {"NONE": 0, "LOW": 1, "MODERATE": 2, "HIGH": 3, "CRITICAL": 4}


class VeriSubnetV100SarifError(ValueError):
    """Fail-closed V10.0 SARIF / real-API scanner / patch error (CLI exit 2)."""


def _load_sibling_tool(mod_name: str, filename: str):
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    path = TOOLS_DIR / filename
    mspec = importlib.util.spec_from_file_location(mod_name, str(path))
    if mspec is None or mspec.loader is None:
        raise VeriSubnetV100SarifError(f"unable to load sibling tool: {filename}")
    mod = importlib.util.module_from_spec(mspec)
    sys.modules[mod_name] = mod
    mspec.loader.exec_module(mod)
    return mod


v100_specs = _load_sibling_tool("verisubnet_v100_specs_for_sarif", "verisubnet_v100_real_api_specs.py")
v100_scanner = _load_sibling_tool("verisubnet_v100_scanner_for_sarif", "verisubnet_v100_provenance_scanner.py")
v100_aud = _load_sibling_tool("verisubnet_v100_aud_for_sarif", "verisubnet_v100_real_api_auditor.py")


def _get_v90_sarif():
    return _load_sibling_tool("verisubnet_v90_sarif_for_v100", "verisubnet_v90_sarif_and_patch_exporter.py")


class OnceStoreAction(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        seen = getattr(namespace, "_seen_opts", None)
        if seen is None:
            seen = set()
            setattr(namespace, "_seen_opts", seen)
        if self.dest in seen:
            raise VeriSubnetV100SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV100SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV100SarifError(message)


def build_v100_225rule_catalog() -> List[Dict[str, Any]]:
    base_rules = _get_v90_sarif().build_v90_200rule_catalog()
    rules: List[Dict[str, Any]] = []
    for r in base_rules:
        copied = json.loads(json.dumps(r))
        rid = str(copied["id"])
        copied["helpUri"] = f"{DOCS_BASE_URI}#{rid.lower()}"
        rules.append(copied)

    for spec in v100_specs.V100_REAL_API_RULE_SPECS:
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
                "bittensor_surfaces": list(spec.bittensor_surfaces),
                "cross_vm_boundary": spec.cross_vm_boundary,
                "ast_hazard_kinds": list(spec.ast_hazard_kinds),
            },
        })
    return rules


def _make_fingerprint(rule_id: str, uri: str, line: int, tag: str) -> str:
    return hashlib.sha256(f"{rule_id}|{uri}|{line}|{tag}".encode("ascii")).hexdigest()


def _validate_artifact_uri(uri: str) -> str:
    if not isinstance(uri, str) or not uri.strip():
        raise VeriSubnetV100SarifError("artifact-uri must be non-empty")
    if uri != uri.strip() or not uri.isascii() or "\n" in uri or "\r" in uri or "\x00" in uri:
        raise VeriSubnetV100SarifError("artifact-uri contains invalid whitespace or control bytes")
    if uri.startswith("/") or uri.startswith("\\") or ".." in pathlib.PurePosixPath(uri).parts:
        raise VeriSubnetV100SarifError("artifact-uri must be a safe relative POSIX path")
    return uri


def _validate_safe_scan_dir(raw_dir: str) -> pathlib.Path:
    if not isinstance(raw_dir, str) or not raw_dir.strip():
        raise VeriSubnetV100SarifError("scan-dir must be non-empty")
    if raw_dir != raw_dir.strip() or not raw_dir.isascii() or "\x00" in raw_dir or "\n" in raw_dir or "\r" in raw_dir:
        raise VeriSubnetV100SarifError("scan-dir contains invalid characters")
    collapsed = v100_aud.collapse_leading_slashes(raw_dir)
    if v100_aud.is_protected_system_path(collapsed):
        raise VeriSubnetV100SarifError("scan-dir inside protected system prefix rejected")
    p = pathlib.Path(collapsed)
    if ".." in p.parts:
        raise VeriSubnetV100SarifError("scan-dir traversal '..' rejected")
    v100_aud.check_no_symlink_components(p, "scan-dir")
    resolved = p.resolve()
    if v100_aud.is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV100SarifError("scan-dir resolved inside protected system prefix rejected")
    if not resolved.is_dir():
        raise VeriSubnetV100SarifError(f"scan-dir is not a directory: {raw_dir}")
    for root_d, dirs, files in os.walk(resolved, followlinks=False):
        rd = pathlib.Path(root_d)
        for d in dirs:
            if (rd / d).is_symlink():
                raise VeriSubnetV100SarifError(f"symlink directory inside scan-dir rejected: {d}")
        for fn in files:
            if (rd / fn).is_symlink():
                raise VeriSubnetV100SarifError(f"symlink file inside scan-dir rejected: {fn}")
    return resolved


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
                        "name": TOOL_NAME,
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


def export_v100_finney_225rule_sarif(
    snapshot_path: pathlib.Path,
    delta_path: pathlib.Path,
    v29_report_path: pathlib.Path,
    artifact_uri: str = "benchmarks/finney_block_9803883_live_snapshot.json",
) -> Dict[str, Any]:
    artifact_uri = _validate_artifact_uri(artifact_uri)
    v90_sarif_mod = _get_v90_sarif()
    v90_doc = v90_sarif_mod.export_v90_finney_200rule_sarif(
        snapshot_path=snapshot_path,
        delta_path=delta_path,
        v29_report_path=v29_report_path,
        artifact_uri=artifact_uri,
    )
    base_results = json.loads(json.dumps(v90_doc["runs"][0]["results"]))
    v100_rep = v100_aud.run_v100_real_api_audit(snapshot_path=snapshot_path, delta_path=delta_path)
    rules = build_v100_225rule_catalog()
    rule_idx = {r["id"]: idx for idx, r in enumerate(rules)}

    v100_results: List[Dict[str, Any]] = []
    for finding in v100_rep["deterministic_core"]["finney_v100_findings"]:
        rid = str(finding["rule_id"])
        spec = v100_specs.V100_SPEC_BY_ID[rid]
        nid = int(finding["netuid"])
        sname = str(finding["subnet_name"])
        line_no = spec.sarif_line_base + nid
        fp = _make_fingerprint(rid, artifact_uri, line_no, f"SN{nid}:{spec.finney_reason}")
        v100_results.append({
            "ruleId": rid,
            "ruleIndex": rule_idx[rid],
            "level": "error",
            "message": {
                "text": (
                    f"[{spec.severity}] Finney SN{nid} ({sname}) {spec.name}: "
                    f"{finding['evidence']} (modeled_exposure={finding['exposed_tao']} TAO)"
                )
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": artifact_uri},
                        "region": {"startLine": line_no, "startColumn": 1},
                    }
                }
            ],
            "partialFingerprints": {"primaryLocationLineHash": fp},
            "properties": {
                "verisubnet_severity": spec.severity,
                "security-severity": spec.security_severity,
                "cwe": spec.cwe,
                "domain": spec.domain,
                "netuid": nid,
                "subnet_name": sname,
                "finney_reason": spec.finney_reason,
                "exposed_rao": int(finding["exposed_rao"]),
                "measured_metrics": finding["measured_metrics"],
            },
        })

    all_results = base_results + v100_results
    rule_sev_map = {
        str(rule["id"]): str(
            rule.get("properties", {}).get("verisubnet_severity")
            or rule.get("properties", {}).get("severity")
            or "MODERATE"
        ).upper()
        for rule in rules
    }
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    for r in all_results:
        rprops = r.get("properties", {}) if isinstance(r.get("properties"), Mapping) else {}
        sv = str(
            rprops.get("verisubnet_severity")
            or rprops.get("severity")
            or rule_sev_map.get(str(r.get("ruleId", "")), "MODERATE")
        ).upper()
        if sv in sev_counts:
            sev_counts[sv] += 1

    run_props = {
        "schema": "verisubnet_v100_finney_225rule_sarif_v1",
        "rules_count": len(rules),
        "results_count": len(all_results),
        "v90_inherited_results": len(base_results),
        "v100_new_real_finney_results": len(v100_results),
        "severity_counts": sev_counts,
        "v100_deterministic_core_sha256": v100_rep["deterministic_core_sha256"],
        "honest_scope": "LOCAL_SIMULATION_BENCHMARK",
        "claimed_zero_days": 0,
    }
    return _make_sarif_envelope(rules, all_results, run_props)


def scan_dir_to_v100_sarif_and_patch(scan_dir: pathlib.Path) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
    scan_res = v100_scanner.scan_directory_v100(scan_dir)
    rules = build_v100_225rule_catalog()
    rule_idx = {r["id"]: idx for idx, r in enumerate(rules)}
    results: List[Dict[str, Any]] = []

    for f in scan_res["findings"]:
        spec = v100_specs.V100_SPEC_BY_ID[f.rule_id]
        fp = _make_fingerprint(f.rule_id, f.sink_rel_uri, f.sink_lineno, f.sink_fn_name)
        thread_locs: List[Dict[str, Any]] = []
        for hop_idx, (h_uri, h_fn, h_ln) in enumerate(f.call_chain):
            thread_locs.append({
                "nestingLevel": hop_idx,
                "location": {
                    "physicalLocation": {
                        "artifactLocation": {"uri": h_uri},
                        "region": {"startLine": h_ln, "startColumn": 1},
                    },
                    "message": {"text": f"hop {hop_idx}: {h_fn} ({h_uri}:{h_ln})"},
                },
            })
        res_entry: Dict[str, Any] = {
            "ruleId": f.rule_id,
            "ruleIndex": rule_idx[f.rule_id],
            "level": "error",
            "message": {
                "text": (
                    f"[{spec.severity}] {spec.name} at {f.sink_rel_uri}:{f.sink_lineno} "
                    f"({f.matched_call_name}): missing={','.join(f.missing_provenance)}; "
                    f"forbidden_kwargs={','.join(f.forbidden_kwargs) or 'none'}; "
                    f"ast_hazards={','.join(f.ast_hazards_detected) or 'none'}"
                )
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.sink_rel_uri},
                        "region": {"startLine": f.sink_lineno, "startColumn": 1},
                    }
                }
            ],
            "codeFlows": [
                {
                    "message": {"text": f"Real-API Bittensor V10.0 7-bit cross-module chain ({len(f.call_chain)} hops, {f.cross_file_hops} cross-file)"},
                    "threadFlows": [{"locations": thread_locs}],
                }
            ],
            "partialFingerprints": {"primaryLocationLineHash": fp},
            "properties": {
                "verisubnet_severity": spec.severity,
                "security-severity": spec.security_severity,
                "cwe": spec.cwe,
                "domain": spec.domain,
                "provenance_mask": f.provenance_mask,
                "missing_provenance": list(f.missing_provenance),
                "forbidden_kwargs": list(f.forbidden_kwargs),
                "ast_hazards_detected": list(f.ast_hazards_detected),
                "cross_file_hops": f.cross_file_hops,
                "cross_vm_boundary": f.cross_vm_boundary,
            },
        }
        fkey = f"{f.rule_id}|{f.sink_rel_uri}|{f.sink_lineno}"
        if fkey in scan_res["sarif_fixes"]:
            res_entry["fixes"] = scan_res["sarif_fixes"][fkey]
        results.append(res_entry)

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    for r in results:
        sv = str(r.get("properties", {}).get("verisubnet_severity", "HIGH")).upper()
        if sv in sev_counts:
            sev_counts[sv] += 1

    run_props = {
        "schema": "verisubnet_v100_real_api_scan_sarif_v1",
        "rules_count": len(rules),
        "results_count": len(results),
        "severity_counts": sev_counts,
        "telemetry": scan_res["telemetry"],
        "patched_files": scan_res["patched_files"],
        "total_hunks": scan_res["total_hunks"],
        "patch_sha256": scan_res["patch_sha256"],
    }
    return _make_sarif_envelope(rules, results, run_props), scan_res["patch_text"], scan_res


def validate_v100_sarif_document(sarif_doc: Any) -> Dict[str, Any]:
    if not isinstance(sarif_doc, Mapping):
        raise VeriSubnetV100SarifError("SARIF root must be a JSON object")
    if sarif_doc.get("version") != SARIF_VERSION or sarif_doc.get("$schema") != SARIF_SCHEMA_URI:
        raise VeriSubnetV100SarifError("invalid SARIF version or $schema")
    runs = sarif_doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1:
        raise VeriSubnetV100SarifError("SARIF must contain exactly 1 run")
    run = runs[0]
    rules = run.get("tool", {}).get("driver", {}).get("rules")
    if not isinstance(rules, list) or len(rules) != 225:
        raise VeriSubnetV100SarifError(f"V10.0 SARIF must declare exactly 225 rules, got {len(rules) if isinstance(rules, list) else 'non-list'}")
    rule_ids = [str(r.get("id", "")) for r in rules]
    if len(set(rule_ids)) != 225:
        raise VeriSubnetV100SarifError("duplicate rule IDs in 225-rule SARIF catalog")
    rule_idx_map = {rid: idx for idx, rid in enumerate(rule_ids)}
    rule_sev_map = {
        str(r.get("id", "")): str(
            r.get("properties", {}).get("verisubnet_severity")
            or r.get("properties", {}).get("severity")
            or "MODERATE"
        ).upper()
        for r in rules
    }
    for r in rules:
        rid = str(r.get("id", ""))
        huri = str(r.get("helpUri", ""))
        if not huri.endswith(f"#{rid.lower()}"):
            raise VeriSubnetV100SarifError(f"rule {rid} helpUri anchor mismatch: {huri}")
    for spec in v100_specs.V100_REAL_API_RULE_SPECS:
        if spec.rule_id not in rule_idx_map:
            raise VeriSubnetV100SarifError(f"missing V10.0 rule ID in SARIF catalog: {spec.rule_id}")
    results = run.get("results")
    if not isinstance(results, list):
        raise VeriSubnetV100SarifError("SARIF results must be a list")
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    for idx, res in enumerate(results):
        if not isinstance(res, Mapping):
            raise VeriSubnetV100SarifError(f"result[{idx}] must be a JSON object")
        rid = str(res.get("ruleId", ""))
        if rid not in rule_idx_map:
            raise VeriSubnetV100SarifError(f"result[{idx}] references unknown ruleId: {rid}")
        if res.get("ruleIndex") != rule_idx_map[rid]:
            raise VeriSubnetV100SarifError(f"result[{idx}] ruleIndex mismatch for {rid}")
        fp = str(res.get("partialFingerprints", {}).get("primaryLocationLineHash", ""))
        if not HEX64_RE.match(fp):
            raise VeriSubnetV100SarifError(f"result[{idx}] invalid primaryLocationLineHash")
        rprops = res.get("properties", {}) if isinstance(res.get("properties"), Mapping) else {}
        sv = str(
            rprops.get("verisubnet_severity")
            or rprops.get("severity")
            or rule_sev_map.get(rid, "MODERATE")
        ).upper()
        if sv in sev_counts:
            sev_counts[sv] += 1
    return {
        "ok": True,
        "status": "VERISUBNET_V100_SARIF_VALIDATED",
        "rules_count": len(rules),
        "results_count": len(results),
        "severity_counts": sev_counts,
        "sarif_sha256": v100_aud.sha256_bytes(v100_aud.canonical_json_bytes(sarif_doc)),
    }


def diff_v100_sarif_documents(base_doc: Any, cur_doc: Any) -> Dict[str, Any]:
    """Semantic PR regression diff comparing primaryLocationLineHash fingerprints."""
    validate_v100_sarif_document(base_doc)
    validate_v100_sarif_document(cur_doc)

    def _fp_map(doc: Mapping[str, Any]) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for r in doc["runs"][0]["results"]:
            fp = str(r["partialFingerprints"]["primaryLocationLineHash"])
            out[fp] = str(r["ruleId"])
        return out

    b_map = _fp_map(base_doc)
    c_map = _fp_map(cur_doc)
    new_fps = sorted(k for k in c_map if k not in b_map)
    fixed_fps = sorted(k for k in b_map if k not in c_map)
    unchanged_fps = sorted(k for k in c_map if k in b_map)
    return {
        "ok": len(new_fps) == 0,
        "status": "VERISUBNET_V100_SARIF_DIFF_CLEAN" if not new_fps else "VERISUBNET_V100_SARIF_DIFF_REGRESSION",
        "baseline_count": len(b_map),
        "current_count": len(c_map),
        "new_findings_count": len(new_fps),
        "fixed_findings_count": len(fixed_fps),
        "unchanged_findings_count": len(unchanged_fps),
        "new_rule_ids": sorted({c_map[k] for k in new_fps}),
        "fixed_rule_ids": sorted({b_map[k] for k in fixed_fps}),
    }


def _should_fail_gate(
    results: Sequence[Mapping[str, Any]],
    fail_on: str,
    rules: Optional[Sequence[Mapping[str, Any]]] = None,
) -> bool:
    key = fail_on.upper()
    if key not in SEVERITY_RANK:
        raise VeriSubnetV100SarifError(f"invalid --fail-on value: {fail_on}")
    if key == "NONE":
        return False
    thresh = SEVERITY_RANK[key]
    rule_sev_map: Dict[str, str] = {}
    if rules is not None:
        for rule in rules:
            rid = str(rule.get("id", ""))
            rp = rule.get("properties", {}) if isinstance(rule.get("properties"), Mapping) else {}
            rule_sev_map[rid] = str(rp.get("verisubnet_severity") or rp.get("severity") or "MODERATE").upper()
    for res in results:
        rp = res.get("properties", {}) if isinstance(res.get("properties"), Mapping) else {}
        sv = str(
            rp.get("verisubnet_severity")
            or rp.get("severity")
            or rule_sev_map.get(str(res.get("ruleId", "")), "MODERATE")
        ).upper()
        if SEVERITY_RANK.get(sv, 0) >= thresh:
            return True
    return False


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = FailClosedArgumentParser(
        prog=TOOL_NAME,
        description="VeriSubnet V10.0 225-Rule OASIS SARIF 2.1.0, --sarif-diff & Real-API --emit-patch Exporter",
    )
    parser.add_argument("--version", action=OnceStoreTrueAction, dest="version")
    parser.add_argument("--export-finney-sarif", action=OnceStoreTrueAction, dest="export_finney")
    parser.add_argument("--scan-dir", action=OnceStoreAction, dest="scan_dir", default=None)
    parser.add_argument("--validate-sarif", action=OnceStoreAction, dest="validate_sarif", default=None)
    parser.add_argument("--sarif-diff", nargs=2, metavar=("BASELINE", "CURRENT"), action=OnceStoreAction, dest="sarif_diff", default=None)
    parser.add_argument("--snapshot", action=OnceStoreAction, dest="snapshot", default=None)
    parser.add_argument("--v28-delta", action=OnceStoreAction, dest="v28_delta", default=None)
    parser.add_argument("--v29-report", action=OnceStoreAction, dest="v29_report", default=None)
    parser.add_argument("--artifact-uri", action=OnceStoreAction, dest="artifact_uri", default="benchmarks/finney_block_9803883_live_snapshot.json")
    parser.add_argument("--out-sarif", action=OnceStoreAction, dest="out_sarif", default=None)
    parser.add_argument("--emit-patch", action=OnceStoreAction, dest="emit_patch", default=None)
    parser.add_argument("--fail-on", action=OnceStoreAction, dest="fail_on", default="none")
    parser.add_argument("--quiet", action=OnceStoreTrueAction, dest="quiet")

    try:
        v100_aud.enforce_zero_paid_gpu_env()
        v100_aud.enforce_safe_tmp_env(forbidden_roots=[STAGE_ROOT])
        args = parser.parse_args(list(argv) if argv is not None else None)

        modes_selected = sum(
            1
            for flag in (
                args.version,
                args.export_finney,
                args.scan_dir is not None,
                args.validate_sarif is not None,
                args.sarif_diff is not None,
            )
            if flag
        )
        if modes_selected != 1:
            raise VeriSubnetV100SarifError(
                "specify exactly one of --version, --export-finney-sarif, --scan-dir, --validate-sarif, or --sarif-diff"
            )
        if args.version and (args.out_sarif is not None or args.emit_patch is not None):
            raise VeriSubnetV100SarifError("--version cannot be combined with output flags")
        if (args.export_finney or args.sarif_diff is not None) and args.emit_patch is not None:
            raise VeriSubnetV100SarifError("--emit-patch is only valid with --scan-dir")

        if args.version:
            print(f"{TOOL_NAME} {TOOL_VERSION} (225 rules / OASIS SARIF 2.1.0)")
            return 0

        if args.validate_sarif is not None:
            sp = v100_aud.validate_safe_input_file(args.validate_sarif, "validate-sarif")
            doc = v100_aud.strict_json_loads(sp.read_text(encoding="ascii"), label="SARIF document")
            summary = validate_v100_sarif_document(doc)
            if not args.quiet:
                print(v100_aud.canonical_json_bytes(summary).decode("ascii").strip())
            return 0

        if args.sarif_diff is not None:
            bp = v100_aud.validate_safe_input_file(args.sarif_diff[0], "sarif-diff baseline")
            cp = v100_aud.validate_safe_input_file(args.sarif_diff[1], "sarif-diff current")
            b_doc = v100_aud.strict_json_loads(bp.read_text(encoding="ascii"), label="baseline SARIF")
            c_doc = v100_aud.strict_json_loads(cp.read_text(encoding="ascii"), label="current SARIF")
            diff_res = diff_v100_sarif_documents(b_doc, c_doc)
            if not args.quiet:
                print(v100_aud.canonical_json_bytes(diff_res).decode("ascii").strip())
            return 0 if diff_res["ok"] else 1

        out_sarif_p = None if args.out_sarif is None else v100_aud.validate_safe_output_path(args.out_sarif, [STAGE_ROOT], "out-sarif")
        emit_patch_p = None if args.emit_patch is None else v100_aud.validate_safe_output_path(args.emit_patch, [STAGE_ROOT], "emit-patch")

        if args.export_finney:
            snap_p = v100_aud.DEFAULT_T1_SNAPSHOT_PATH if args.snapshot is None else v100_aud.validate_safe_input_file(args.snapshot, "snapshot")
            delta_p = v100_aud.DEFAULT_V28_DELTA_PATH if args.v28_delta is None else v100_aud.validate_safe_input_file(args.v28_delta, "v28-delta")
            v29_default = STAGE_ROOT / "benchmarks" / "verisubnet_v29_dtao_crv2_extrinsic_report.json"
            v29_p = v29_default if args.v29_report is None else v100_aud.validate_safe_input_file(args.v29_report, "v29-report")
            sarif_doc = export_v100_finney_225rule_sarif(
                snapshot_path=snap_p,
                delta_path=delta_p,
                v29_report_path=v29_p,
                artifact_uri=args.artifact_uri,
            )
            validate_v100_sarif_document(sarif_doc)
            sarif_txt = v100_aud.canonical_json_bytes(sarif_doc).decode("ascii")
            if out_sarif_p is not None:
                v100_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="v100_finney_sarif")
            gate_hit = _should_fail_gate(
                sarif_doc["runs"][0]["results"],
                args.fail_on,
                rules=sarif_doc["runs"][0]["tool"]["driver"]["rules"],
            )
            if not args.quiet:
                print(
                    v100_aud.canonical_json_bytes({
                        "ok": not gate_hit,
                        "rules_count": 225,
                        "results_count": len(sarif_doc["runs"][0]["results"]),
                        "sarif_sha256": v100_aud.sha256_bytes(sarif_txt.encode("ascii")),
                    }).decode("ascii").strip()
                )
            return 1 if gate_hit else 0

        # --scan-dir mode
        sdir = _validate_safe_scan_dir(args.scan_dir)
        sarif_doc, patch_txt, scan_res = scan_dir_to_v100_sarif_and_patch(sdir)
        validate_v100_sarif_document(sarif_doc)
        sarif_txt = v100_aud.canonical_json_bytes(sarif_doc).decode("ascii")
        if out_sarif_p is not None:
            v100_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="v100_scan_sarif")
        if emit_patch_p is not None:
            v100_aud.atomic_write_ascii(emit_patch_p, patch_txt, label="v100_emit_patch")
        gate_hit = _should_fail_gate(
            sarif_doc["runs"][0]["results"],
            args.fail_on,
            rules=sarif_doc["runs"][0]["tool"]["driver"]["rules"],
        )
        if not args.quiet:
            print(
                v100_aud.canonical_json_bytes({
                    "ok": not gate_hit,
                    "rules_count": 225,
                    "results_count": len(sarif_doc["runs"][0]["results"]),
                    "telemetry": scan_res["telemetry"],
                    "patched_files": scan_res["patched_files"],
                    "total_hunks": scan_res["total_hunks"],
                    "patch_sha256": scan_res["patch_sha256"],
                    "sarif_sha256": v100_aud.sha256_bytes(sarif_txt.encode("ascii")),
                }).decode("ascii").strip()
            )
        return 1 if gate_hit else 0
    except (VeriSubnetV100SarifError, v100_aud.VeriSubnetV100AuditError, OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"VERISUBNET_V100_SARIF_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
