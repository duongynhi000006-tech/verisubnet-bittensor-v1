#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V3.3 -- 37-Rule OASIS SARIF v2.1.0 Code Scanning Exporter,
Pure-AST Static Bittensor dTAO/Subtensor Scanner (SARIF results[].fixes[]),
and Deterministic RFC Unified-Diff `--emit-patch` Generator.

Extends the sealed V2.6..V3.2 32-rule catalog with 5 strictly zero-overlap Bittensor rules:
  - VS-V33-001 (CRITICAL, 9.5, CWE-347): Commit-Reveal v3 / Drand Timelock Pulse Replay, Premature Reveal & Window Griefing
  - VS-V33-002 (CRITICAL, 9.4, CWE-284): Senate / Triumvirate Proposal Threshold Spoofing, Emergency Veto Bypass & Expired Vote Reuse
  - VS-V33-003 (CRITICAL, 9.5, CWE-269): Coldkey Proxy / Multisig Any/Staking Delegate Privilege Escalation & Unrevoked Proxy Drain
  - VS-V33-004 (HIGH, 8.6, CWE-345): Liquid-Alpha / Weight-Copying EWMA Commit-Hash Mimicry Sybil Dividend Siphon
  - VS-V33-005 (HIGH, 8.5, CWE-682): Dynamic Emission-Pool Integer Dust Truncation & Recycle-Burn vs Alpha-Reserve Drift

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
import stat
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
STAGE_ROOT = TOOLS_DIR.parent

TOOL_NAME = "verisubnet-v33-sarif-and-patch-exporter"
TOOL_VERSION = "3.3.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPO_INFO_URI = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
DOCS_BASE_URI = f"{REPO_INFO_URI}/blob/main/README_V33_CRV3_SENATE_PROXY_AND_WCOPY.md"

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


v30_aud = _load_sibling_tool("verisubnet_v30_aud_for_v33", "verisubnet_v30_gov_slippage_epistula_auditor.py")
v31_aud = _load_sibling_tool("verisubnet_v31_aud_for_v33", "verisubnet_v31_dtao_amm_and_extrinsic_auditor.py")
v32_aud = _load_sibling_tool("verisubnet_v32_aud_for_v33", "verisubnet_v32_hotkey_childkey_dereg_auditor.py")
v32_sarif = _load_sibling_tool("verisubnet_v32_sarif_for_v33", "verisubnet_v32_sarif_and_patch_exporter.py")
v33_aud = _load_sibling_tool("verisubnet_v33_aud_for_sarif", "verisubnet_v33_crv3_senate_proxy_wcopy_auditor.py")


class VeriSubnetV33SarifError(ValueError):
    """Fail-closed V3.3 SARIF/patch exporter error (CLI exit 2)."""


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
            raise VeriSubnetV33SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV33SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV33SarifError(message)


def build_v33_37rule_catalog() -> List[Dict[str, Any]]:
    base32 = v32_sarif.build_v32_32rule_catalog()
    rules: List[Dict[str, Any]] = []
    for r in base32:
        copied = json.loads(json.dumps(r))
        rid = str(copied["id"])
        copied["helpUri"] = f"{DOCS_BASE_URI}#{rid.lower()}"
        rules.append(copied)

    new_v33_rules: List[Dict[str, Any]] = [
        {
            "id": "VS-V33-001",
            "name": "CommitRevealV3DrandTimelockReplayAndWindowGriefing",
            "shortDescription": {"text": "CRv3 Drand reveal omits beacon signature verification, round replay check, >= 360-block delay, <= 720-block window, or >= 500 bps unrevealed slash."},
            "fullDescription": {
                "text": "Detects Bittensor Commit-Reveal v3 Drand timelock handlers that accept unverified Drand pulse signatures, permit replayed rounds, open reveals prematurely (< 360 blocks), allow unbounded reveal-window withholding (> 720 blocks), or omit >= 500 bps anti-griefing unrevealed commit slashes, plus Finney compressed/oversized tempo or single-permit reveal surfaces."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v33-001",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.5",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-347", "bittensor", "crv3", "drand"],
                "cwe": "CWE-347",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V33-002",
            "name": "SenateTriumvirateQuorumSpoofAndEmergencyVetoBypass",
            "shortDescription": {"text": "Senate/Triumvirate governance permits < 6667 bps quorum, missing Triumvirate cosign, expired vote reuse, < 1440-block veto timelock, or > 1500 bps senator weight."},
            "fullDescription": {
                "text": "Detects Bittensor Senate and Triumvirate proposal handlers vulnerable to quorum threshold spoofing (< 6667 bps), unilateral emergency veto bypasses lacking Triumvirate cosign or >= 1440-block review timelocks, expired/reused vote replays, or uncapped single-senator dominance (> 1500 bps), plus Finney >= 70% single-validator dominance subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v33-002",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.4",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-284", "bittensor", "senate", "triumvirate"],
                "cwe": "CWE-284",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V33-003",
            "name": "ColdkeyProxyMultisigAnyDelegatePrivilegeEscalation",
            "shortDescription": {"text": "Coldkey staking proxy allows ProxyType::Any escalation, < 2-of-N multisig, unrevoked/unbounded TTL (> 7200 blocks), or < 360-block announcement delay."},
            "fullDescription": {
                "text": "Detects Bittensor coldkey proxy and multisig delegate handlers that permit ProxyType::Any for staking operations, weaken multisig below 2-of-N signers, leave ephemeral proxies unrevoked past 7200 blocks, or bypass the >= 360-block proxy.announce challenge window, plus Finney >= 1.45M direct Alpha high blast-radius subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v33-003",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.5",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-269", "bittensor", "coldkey-proxy", "multisig"],
                "cwe": "CWE-269",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V33-004",
            "name": "LiquidAlphaWeightCopyingEwmaSybilDividendSiphon",
            "shortDescription": {"text": "Liquid-Alpha bond scorer disables bounds, weakens EWMA correlation cap (> 9200 bps), sets alpha_high > 58982, skips >= 4-tempo warmup, or drops mimicry penalty."},
            "fullDescription": {
                "text": "Detects Liquid-Alpha and EWMA validator bond scoring handlers exposed to commit-hash mimicry and Sybil weight-copying dividend siphons where Liquid-Alpha bounds are disabled, correlation caps exceed 9200 bps, alpha_high exceeds 58982 u16, bond warmup is under 4 tempos, or lagged weight mimicry is unpenalized, plus Finney high-Gini multi-permit subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v33-004",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "8.6",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-345", "bittensor", "liquid-alpha", "weight-copying"],
                "cwe": "CWE-345",
                "verisubnet_severity": "HIGH",
            },
        },
        {
            "id": "VS-V33-005",
            "name": "DynamicEmissionPoolDustTruncationAndReserveDrift",
            "shortDescription": {"text": "Dynamic emission reconciler drops integer dust, permits nonzero drift, skips recycle-burn reserve reconciliation, lowers floor < 1000 rao, or uncaps overhang > 20000 bps."},
            "fullDescription": {
                "text": "Detects Bittensor dynamic emission-pool accounting routines that drop integer remainder dust, allow nonzero rao drift, omit recycle-burn vs alpha-reserve reconciliation, weaken the >= 1000 rao distribution dust floor, or fail to cap alpha_out/alpha_in overhang at <= 20000 bps, plus Finney >= 1.95x alpha overhang subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v33-005",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "8.5",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-682", "bittensor", "emission-pool", "dust-drift"],
                "cwe": "CWE-682",
                "verisubnet_severity": "HIGH",
            },
        },
    ]
    rules.extend(new_v33_rules)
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
        raise VeriSubnetV33SarifError("artifact_uri must be a non-empty relative ASCII path")
    if "\x00" in artifact_uri or "\n" in artifact_uri or "\r" in artifact_uri:
        raise VeriSubnetV33SarifError("artifact_uri contains forbidden control characters")
    if not artifact_uri.isascii():
        raise VeriSubnetV33SarifError("artifact_uri must be pure ASCII")
    if artifact_uri.startswith(("/", "\\")) or ":" in artifact_uri or "\\" in artifact_uri:
        raise VeriSubnetV33SarifError(f"artifact_uri must be a relative POSIX path: {artifact_uri}")
    parts = artifact_uri.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise VeriSubnetV33SarifError(f"unsafe path segment in artifact_uri: {artifact_uri}")
    lowered = artifact_uri.lower()
    for tok in v33_aud.RESTRICTED_OUTPUT_TOKENS:
        if tok in lowered:
            raise VeriSubnetV33SarifError(f"restricted token '{tok}' blocked in artifact_uri: {artifact_uri}")
    return artifact_uri


def validate_safe_scan_dir(raw_dir: str) -> pathlib.Path:
    if not isinstance(raw_dir, str) or not raw_dir.strip():
        raise VeriSubnetV33SarifError("--scan-dir must be a non-empty directory path")
    if "\x00" in raw_dir or "\n" in raw_dir or "\r" in raw_dir:
        raise VeriSubnetV33SarifError("--scan-dir contains forbidden control characters")
    collapsed = v33_aud.collapse_leading_slashes(raw_dir)
    if v33_aud.is_protected_system_path(collapsed):
        raise VeriSubnetV33SarifError("--scan-dir inside protected system prefix rejected")
    p = pathlib.Path(collapsed)
    if ".." in p.parts:
        raise VeriSubnetV33SarifError("--scan-dir traversal '..' rejected")
    try:
        v33_aud.check_no_symlink_components(p, "--scan-dir")
    except v33_aud.VeriSubnetV33AuditError as exc:
        raise VeriSubnetV33SarifError(str(exc)) from exc
    resolved = p.resolve()
    if v33_aud.is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV33SarifError("--scan-dir inside protected system prefix rejected")
    if not resolved.is_dir():
        raise VeriSubnetV33SarifError(f"--scan-dir is not an existing directory: {raw_dir}")
    for dp, dns, fns in os.walk(resolved, followlinks=False):
        dpath = pathlib.Path(dp)
        for dn in dns:
            sub = dpath / dn
            if stat.S_ISLNK(os.lstat(str(sub)).st_mode):
                raise VeriSubnetV33SarifError(f"symlink directory rejected inside --scan-dir: {sub.name}")
        for fn in fns:
            fp = dpath / fn
            if stat.S_ISLNK(os.lstat(str(fp)).st_mode):
                raise VeriSubnetV33SarifError(f"symlink file rejected inside --scan-dir: {fp.name}")
    return resolved


def build_v33_finney_37rule_sarif(
    snapshot_path: pathlib.Path,
    v28_delta_path: pathlib.Path,
    v29_report_path: pathlib.Path,
    v30_report: Mapping[str, Any],
    v31_report: Mapping[str, Any],
    v32_report: Mapping[str, Any],
    v33_report: Mapping[str, Any],
    artifact_uri: str = "benchmarks/finney_block_9803883_live_snapshot.json",
) -> Dict[str, Any]:
    artifact_uri = _validate_artifact_uri(artifact_uri)
    v32_doc = v32_sarif.build_v32_finney_32rule_sarif(
        snapshot_path, v28_delta_path, v29_report_path, v30_report, v31_report, v32_report, artifact_uri=artifact_uri
    )
    v32_results = v32_doc["runs"][0]["results"]
    rules37 = build_v33_37rule_catalog()
    rule_idx = {str(r["id"]): idx for idx, r in enumerate(rules37)}

    results: List[Dict[str, Any]] = []
    for res in v32_results:
        copied = json.loads(json.dumps(res))
        copied["ruleIndex"] = rule_idx[str(copied["ruleId"])]
        results.append(copied)

    # Suite 1 (VS-V33-001): Finney CRv3/Drand tempo-window / single-permit reveal exposure
    for sub in v33_report["suite_1_crv3_drand_timelock"]["finney_crv3_drand_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tempo = int(sub["tempo_blocks"])
        vp = int(sub["validator_permit_count"])
        reason = str(sub["exposure_reason"])
        line = 7100 + sn
        results.append({
            "ruleId": "VS-V33-001",
            "ruleIndex": rule_idx["VS-V33-001"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) exhibits CRv3/Drand timelock exposure "
                    f"({reason}: tempo={tempo} blocks, validator_permits={vp}); enforce verified Drand pulse, "
                    "monotonic round replay guard, [360..720]-block reveal bounds, and >= 500 bps unrevealed slash."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V33-001", artifact_uri, line, f"sn{sn}_crv3_drand")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-347", "netuid": sn},
        })

    # Suite 2 (VS-V33-002): Finney Senate/Triumvirate unilateral top-1 dominance exposure
    for sub in v33_report["suite_2_senate_triumvirate_veto"]["finney_senate_capture_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        top1 = int(sub["top1_stake_share_bps"])
        line = 7200 + sn
        results.append({
            "ruleId": "VS-V33-002",
            "ruleIndex": rule_idx["VS-V33-002"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) has Nakamoto-50=1 with top-1 stake share {top1} bps "
                    "(>= 7000 bps), exposing Senate/Triumvirate governance to unilateral veto capture; enforce "
                    ">= 6667 bps quorum, Triumvirate cosign, >= 1440-block timelock, and <= 1500 bps senator cap."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V33-002", artifact_uri, line, f"sn{sn}_senate_veto")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-284", "netuid": sn},
        })

    # Suite 3 (VS-V33-003): Finney >= 1.45M direct Alpha coldkey proxy blast-radius exposure
    for sub in v33_report["suite_3_coldkey_proxy_multisig"]["finney_proxy_blast_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        alpha_rao = int(sub["top_validators_direct_alpha_rao"])
        line = 7300 + sn
        results.append({
            "ruleId": "VS-V33-003",
            "ruleIndex": rule_idx["VS-V33-003"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) concentrates {v33_aud.format_rao_as_tao(alpha_rao)} Alpha "
                    "across top-validator coldkeys (>= 1,450,000 Alpha), amplifying ProxyType::Any or unrevoked "
                    "ephemeral proxy blast radius; enforce scoped Staking proxies, >= 2-of-N multisig, <= 7200-block TTL, and >= 360-block announcement delay."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V33-003", artifact_uri, line, f"sn{sn}_coldkey_proxy")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-269", "netuid": sn},
        })

    # Suite 4 (VS-V33-004): Finney high-Gini multi-permit Liquid-Alpha weight-copying exposure
    for sub in v33_report["suite_4_liquid_alpha_weight_copy"]["finney_wcopy_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        gini_e6 = int(sub["gini_e6"])
        vp = int(sub["validator_permit_count"])
        line = 7400 + sn
        results.append({
            "ruleId": "VS-V33-004",
            "ruleIndex": rule_idx["VS-V33-004"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) exhibits extreme validator stake inequality "
                    f"(gini_e6={gini_e6} >= 780000 across {vp} permits), creating profitable Liquid-Alpha EWMA "
                    "weight-copying incentives; enforce alpha_high <= 58982 u16, <= 9200 bps correlation cap, >= 4-tempo warmup, and mimicry penalties."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V33-004", artifact_uri, line, f"sn{sn}_liquid_alpha_wcopy")},
            "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-345", "netuid": sn},
        })

    # Suite 5 (VS-V33-005): Finney >= 1.95x alpha_out/alpha_in overhang & reserve-reconciliation exposure
    for sub in v33_report["suite_5_emission_pool_dust_drift"]["finney_overhang_drift_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        ov_bps = int(sub["alpha_overhang_ratio_bps"])
        line = 7500 + sn
        results.append({
            "ruleId": "VS-V33-005",
            "ruleIndex": rule_idx["VS-V33-005"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) carries {ov_bps} bps alpha_out/alpha_in overhang "
                    "(>= 19500 bps / 1.95x), amplifying dynamic emission-pool dust truncation and recycle-burn "
                    "vs alpha-reserve drift; enforce 0 rao exact divmod conservation, >= 1000 rao floor, and <= 20000 bps overhang throttling."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V33-005", artifact_uri, line, f"sn{sn}_emission_overhang")},
            "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-682", "netuid": sn},
        })

    run_props = {
        "schema": "verisubnet_v33_finney_37rule_sarif_v1",
        "scope": "LOCAL_SIMULATION_BENCHMARK",
        "finney_block_number": v33_aud.FINNEY_T1_BLOCK_NUMBER,
        "finney_snapshot_sha256": v33_aud.FINNEY_T1_SNAPSHOT_SHA256,
        "v33_deterministic_core_sha256": str(v33_report["deterministic_core_sha256"]),
        "rules_count": len(rules37),
        "results_count": len(results),
        "v32_preserved_results": len(v32_results),
        "v33_added_results": len(results) - len(v32_results),
    }
    return _make_sarif_envelope(rules37, results, run_props)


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


def scan_subnet_directory_v33(scan_dir: pathlib.Path) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
    rules37 = build_v33_37rule_catalog()
    rule_idx = {str(r["id"]): i for i, r in enumerate(rules37)}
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
            raise VeriSubnetV33SarifError(f"syntax error in {rel_uri}: {exc}") from exc

        file_line_edits: Dict[int, str] = {}

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            defs = _extract_fn_defaults(node)

            # Rule 1: VS-V33-001 (CRv3 / Drand Timelock Replay & Window Griefing)
            if {
                "verify_drand_pulse_signature",
                "reject_replayed_drand_round",
                "min_reveal_delay_blocks",
                "max_reveal_window_blocks",
                "slash_unrevealed_commit_bps",
            }.issubset(defs.keys()):
                vs_node, vs_val = defs["verify_drand_pulse_signature"]
                rr_node, rr_val = defs["reject_replayed_drand_round"]
                md_node, md_val = defs["min_reveal_delay_blocks"]
                mw_node, mw_val = defs["max_reveal_window_blocks"]
                sl_node, sl_val = defs["slash_unrevealed_commit_bps"]
                bad = (
                    (vs_val is not True)
                    or (rr_val is not True)
                    or (not _is_strict_int(md_val) or md_val < v33_aud.V33_MIN_REVEAL_DELAY_BLOCKS)
                    or (
                        not _is_strict_int(mw_val)
                        or mw_val < v33_aud.V33_MIN_REVEAL_WINDOW_BLOCKS
                        or mw_val > v33_aud.V33_MAX_REVEAL_WINDOW_BLOCKS
                    )
                    or (
                        not _is_strict_int(sl_val)
                        or sl_val < v33_aud.V33_MIN_UNREVEALED_SLASH_BPS
                        or sl_val > v33_aud.V33_MAX_UNREVEALED_SLASH_BPS
                    )
                )
                if bad:
                    edit_map_rule: Dict[int, str] = {}
                    for aname, anode, safe_v in (
                        ("verify_drand_pulse_signature", vs_node, "True"),
                        ("reject_replayed_drand_round", rr_node, "True"),
                        ("min_reveal_delay_blocks", md_node, "360"),
                        ("max_reveal_window_blocks", mw_node, "720"),
                        ("slash_unrevealed_commit_bps", sl_node, "500"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce Drand beacon verification, round replay rejection, [360..720]-block reveal bounds, and 500 bps unrevealed slash in {node.name} (VS-V33-001).",
                    )
                    results.append({
                        "ruleId": "VS-V33-001",
                        "ruleIndex": rule_idx["VS-V33-001"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` allows Commit-Reveal v3 Drand pulse replay, premature reveal, or unslashed reveal-window griefing."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V33-001", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-347"},
                    })

            # Rule 2: VS-V33-002 (Senate / Triumvirate Proposal Spoofing & Veto Bypass)
            if {
                "min_senate_quorum_bps",
                "require_triumvirate_cosign",
                "reject_expired_proposal_votes",
                "emergency_veto_timelock_blocks",
                "max_single_senator_weight_bps",
            }.issubset(defs.keys()):
                mq_node, mq_val = defs["min_senate_quorum_bps"]
                tc_node, tc_val = defs["require_triumvirate_cosign"]
                re_node, re_val = defs["reject_expired_proposal_votes"]
                vt_node, vt_val = defs["emergency_veto_timelock_blocks"]
                sw_node, sw_val = defs["max_single_senator_weight_bps"]
                bad = (
                    (not _is_strict_int(mq_val) or mq_val < v33_aud.V33_MIN_SENATE_QUORUM_BPS or mq_val > v33_aud.BPS_DENOMINATOR)
                    or (tc_val is not True)
                    or (re_val is not True)
                    or (not _is_strict_int(vt_val) or vt_val < v33_aud.V33_MIN_VETO_TIMELOCK_BLOCKS)
                    or (not _is_strict_int(sw_val) or sw_val <= 0 or sw_val > v33_aud.V33_MAX_SINGLE_SENATOR_BPS)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("min_senate_quorum_bps", mq_node, "6667"),
                        ("require_triumvirate_cosign", tc_node, "True"),
                        ("reject_expired_proposal_votes", re_node, "True"),
                        ("emergency_veto_timelock_blocks", vt_node, "1440"),
                        ("max_single_senator_weight_bps", sw_node, "1500"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce >= 6667 bps Senate quorum, Triumvirate cosign, expired vote rejection, >= 1440-block timelock, and <= 1500 bps senator cap in {node.name} (VS-V33-002).",
                    )
                    results.append({
                        "ruleId": "VS-V33-002",
                        "ruleIndex": rule_idx["VS-V33-002"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits Senate quorum spoofing, emergency veto bypass, expired vote reuse, or uncapped senator weight."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V33-002", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-284"},
                    })

            # Rule 3: VS-V33-003 (Coldkey Proxy / Multisig Delegate Privilege Escalation)
            if {
                "disallow_any_proxy_for_staking",
                "require_multisig_threshold_min",
                "enforce_proxy_expiry_blocks",
                "max_proxy_ttl_blocks",
                "require_proxy_announcement_delay_blocks",
            }.issubset(defs.keys()):
                da_node, da_val = defs["disallow_any_proxy_for_staking"]
                ms_node, ms_val = defs["require_multisig_threshold_min"]
                ee_node, ee_val = defs["enforce_proxy_expiry_blocks"]
                mt_node, mt_val = defs["max_proxy_ttl_blocks"]
                ad_node, ad_val = defs["require_proxy_announcement_delay_blocks"]
                bad = (
                    (da_val is not True)
                    or (not _is_strict_int(ms_val) or ms_val < v33_aud.V33_MIN_MULTISIG_THRESHOLD)
                    or (ee_val is not True)
                    or (not _is_strict_int(mt_val) or mt_val <= 0 or mt_val > v33_aud.V33_MAX_PROXY_TTL_BLOCKS)
                    or (not _is_strict_int(ad_val) or ad_val < v33_aud.V33_MIN_PROXY_ANNOUNCE_DELAY_BLOCKS)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("disallow_any_proxy_for_staking", da_node, "True"),
                        ("require_multisig_threshold_min", ms_node, "2"),
                        ("enforce_proxy_expiry_blocks", ee_node, "True"),
                        ("max_proxy_ttl_blocks", mt_node, "7200"),
                        ("require_proxy_announcement_delay_blocks", ad_node, "360"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Block ProxyType::Any, require >= 2-of-N multisig, enforce <= 7200-block proxy TTL, and >= 360-block announcement delay in {node.name} (VS-V33-003).",
                    )
                    results.append({
                        "ruleId": "VS-V33-003",
                        "ruleIndex": rule_idx["VS-V33-003"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits coldkey ProxyType::Any escalation, 1-of-N multisig bypass, or unrevoked ephemeral proxy drain."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V33-003", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-269"},
                    })

            # Rule 4: VS-V33-004 (Liquid-Alpha / EWMA Weight-Copying Sybil Siphon)
            if {
                "enable_liquid_alpha_bounds",
                "max_ewma_weight_correlation_bps",
                "liquid_alpha_high_u16",
                "min_validator_bond_warmup_tempos",
                "penalize_lagged_weight_mimicry",
            }.issubset(defs.keys()):
                la_node, la_val = defs["enable_liquid_alpha_bounds"]
                mc_node, mc_val = defs["max_ewma_weight_correlation_bps"]
                ah_node, ah_val = defs["liquid_alpha_high_u16"]
                bw_node, bw_val = defs["min_validator_bond_warmup_tempos"]
                pm_node, pm_val = defs["penalize_lagged_weight_mimicry"]
                bad = (
                    (la_val is not True)
                    or (not _is_strict_int(mc_val) or mc_val <= 0 or mc_val > v33_aud.V33_MAX_EWMA_CORR_BPS)
                    or (
                        not _is_strict_int(ah_val)
                        or ah_val < v33_aud.V33_MIN_LIQUID_ALPHA_HIGH_U16
                        or ah_val > v33_aud.V33_MAX_LIQUID_ALPHA_HIGH_U16
                    )
                    or (not _is_strict_int(bw_val) or bw_val < v33_aud.V33_MIN_BOND_WARMUP_TEMPOS)
                    or (pm_val is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("enable_liquid_alpha_bounds", la_node, "True"),
                        ("max_ewma_weight_correlation_bps", mc_node, "9200"),
                        ("liquid_alpha_high_u16", ah_node, "58982"),
                        ("min_validator_bond_warmup_tempos", bw_node, "4"),
                        ("penalize_lagged_weight_mimicry", pm_node, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce Liquid-Alpha bounds (<= 58982), <= 9200 bps EWMA correlation cap, >= 4-tempo warmup, and lagged mimicry penalty in {node.name} (VS-V33-004).",
                    )
                    results.append({
                        "ruleId": "VS-V33-004",
                        "ruleIndex": rule_idx["VS-V33-004"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` weakens Liquid-Alpha bounds, EWMA correlation caps, bond warmup, or weight-copying mimicry penalties."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V33-004", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-345"},
                    })

            # Rule 5: VS-V33-005 (Dynamic Emission-Pool Integer Dust & Reserve Drift)
            if {
                "enforce_exact_rao_emission_conservation",
                "max_emission_dust_drift_rao",
                "reconcile_recycle_burn_with_reserve",
                "min_emission_distribution_floor_rao",
                "max_alpha_overhang_ratio_bps",
            }.issubset(defs.keys()):
                ec_node, ec_val = defs["enforce_exact_rao_emission_conservation"]
                md_node, md_val = defs["max_emission_dust_drift_rao"]
                rb_node, rb_val = defs["reconcile_recycle_burn_with_reserve"]
                mf_node, mf_val = defs["min_emission_distribution_floor_rao"]
                mo_node, mo_val = defs["max_alpha_overhang_ratio_bps"]
                bad = (
                    (ec_val is not True)
                    or (not _is_strict_int(md_val) or md_val != 0)
                    or (rb_val is not True)
                    or (not _is_strict_int(mf_val) or mf_val < v33_aud.V33_MIN_EMISSION_FLOOR_RAO)
                    or (
                        not _is_strict_int(mo_val)
                        or mo_val < v33_aud.V33_MIN_OVERHANG_CAP_BPS
                        or mo_val > v33_aud.V33_MAX_OVERHANG_CAP_BPS
                    )
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("enforce_exact_rao_emission_conservation", ec_node, "True"),
                        ("max_emission_dust_drift_rao", md_node, "0"),
                        ("reconcile_recycle_burn_with_reserve", rb_node, "True"),
                        ("min_emission_distribution_floor_rao", mf_node, "1000"),
                        ("max_alpha_overhang_ratio_bps", mo_node, "20000"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce exact 0 rao emission conservation, recycle-burn reserve reconciliation, >= 1000 rao floor, and <= 20000 bps overhang cap in {node.name} (VS-V33-005).",
                    )
                    results.append({
                        "ruleId": "VS-V33-005",
                        "ruleIndex": rule_idx["VS-V33-005"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` drops dynamic emission integer dust, permits reserve drift, or leaves alpha overhang uncapped."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V33-005", rel_uri, s_ln, node.name)},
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
        "schema": "verisubnet_v33_static_autofix_37rule_sarif_v1",
        "rules_count": len(rules37),
        "results_count": len(results),
        "files_scanned": files_scanned,
        "files_patched": files_patched,
        "patch_hunks": hunks_emitted,
        "patch_sha256": hashlib.sha256(patch_text.encode("ascii")).hexdigest(),
    }
    sarif_doc = _make_sarif_envelope(rules37, results, run_props)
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


def validate_v33_sarif_doc(doc: Any, expected_rules: int = 37) -> Dict[str, Any]:
    if not isinstance(doc, Mapping):
        raise VeriSubnetV33SarifError("SARIF JSON root must be an object")
    if doc.get("version") != SARIF_VERSION or doc.get("$schema") != SARIF_SCHEMA_URI:
        raise VeriSubnetV33SarifError("SARIF version or $schema mismatch")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1 or not isinstance(runs[0], Mapping):
        raise VeriSubnetV33SarifError("SARIF must contain exactly 1 valid run object")
    run0 = runs[0]
    tool_obj = run0.get("tool")
    driver_obj = tool_obj.get("driver") if isinstance(tool_obj, Mapping) else None
    rules = driver_obj.get("rules") if isinstance(driver_obj, Mapping) else None
    if not isinstance(rules, list) or len(rules) != expected_rules:
        raise VeriSubnetV33SarifError(f"expected {expected_rules} SARIF rules, got {len(rules) if isinstance(rules, list) else 'invalid'}")
    rule_ids: Dict[str, int] = {}
    for idx, r in enumerate(rules):
        if not isinstance(r, Mapping):
            raise VeriSubnetV33SarifError(f"rule[{idx}] must be an object")
        rid = str(r.get("id", ""))
        if not rid or rid in rule_ids:
            raise VeriSubnetV33SarifError(f"duplicate or empty SARIF rule id: {rid}")
        props = r.get("properties", {})
        if not isinstance(props, Mapping):
            raise VeriSubnetV33SarifError(f"rule {rid} properties must be an object")
        if not CWE_RE.match(str(props.get("cwe", ""))):
            raise VeriSubnetV33SarifError(f"invalid CWE on rule {rid}")
        if not SEC_SEV_RE.match(str(props.get("security-severity", ""))):
            raise VeriSubnetV33SarifError(f"invalid security-severity on rule {rid}")
        huri = str(r.get("helpUri", ""))
        if not huri.endswith(f"#{rid.lower()}"):
            raise VeriSubnetV33SarifError(f"rule {rid} helpUri anchor mismatch: {huri}")
        rule_ids[rid] = idx

    results = run0.get("results")
    if not isinstance(results, list):
        raise VeriSubnetV33SarifError("SARIF results must be a list")
    sev_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    fixes_total = 0
    for i, res in enumerate(results):
        if not isinstance(res, Mapping):
            raise VeriSubnetV33SarifError(f"result[{i}] must be an object")
        rid = str(res.get("ruleId", ""))
        if rid not in rule_ids:
            raise VeriSubnetV33SarifError(f"result[{i}] unknown ruleId: {rid}")
        if res.get("ruleIndex") != rule_ids[rid]:
            raise VeriSubnetV33SarifError(f"result[{i}] ruleIndex mismatch for {rid}")
        pfp = res.get("partialFingerprints", {})
        fp = str(pfp.get("primaryLocationLineHash", "")) if isinstance(pfp, Mapping) else ""
        if not HEX64_RE.match(fp):
            raise VeriSubnetV33SarifError(f"result[{i}] invalid primaryLocationLineHash")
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
        "status": "VERISUBNET_V33_SARIF_VALID",
        "rules_count": len(rules),
        "results_count": len(results),
        "fixes_total": fixes_total,
        "severity_counts": sev_counts,
        "sarif_sha256": v33_aud.sha256_bytes(v33_aud.canonical_json_bytes(doc)),
    }


def compute_gate_exit(
    results: Sequence[Mapping[str, Any]],
    fail_on: str,
    rules: Optional[Sequence[Mapping[str, Any]]] = None,
) -> int:
    thresh = SEVERITY_RANK.get(fail_on.upper())
    if thresh is None:
        raise VeriSubnetV33SarifError(f"invalid --fail-on threshold: {fail_on}")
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
    p = FailClosedArgumentParser(description="VeriSubnet V3.3 37-Rule SARIF 2.1.0 & Static Patch Exporter")
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version and exit 0")
    p.add_argument("--export-finney-sarif", action=OnceStoreTrueAction, help="Export 37-rule Finney SARIF 2.1.0")
    p.add_argument("--scan-dir", action=OnceStoreAction, default="", help="Static AST scan Bittensor subnet directory")
    p.add_argument("--validate-sarif", action=OnceStoreAction, default="", help="Validate an OASIS SARIF v2.1.0 JSON file")
    p.add_argument("--snapshot", action=OnceStoreAction, default=str(v33_aud.DEFAULT_T1_SNAPSHOT_PATH), help="Pinned Finney T1 snapshot JSON")
    p.add_argument("--v28-delta", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v28_finney_delta_mev_report.json"), help="Committed V2.8 delta report JSON")
    p.add_argument("--v29-report", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v29_dtao_crv2_extrinsic_report.json"), help="Committed V2.9 report JSON")
    p.add_argument("--out-sarif", action=OnceStoreAction, default="", help="Optional safe temp SARIF output path (outside stage root)")
    p.add_argument("--emit-patch", action=OnceStoreAction, default="", help="Optional safe temp RFC unified-diff patch path (outside stage root)")
    p.add_argument("--fail-on", action=OnceStoreAction, default="none", help="Gate threshold: critical|high|moderate|low|none")
    p.add_argument("--artifact-uri", action=OnceStoreAction, default="benchmarks/finney_block_9803883_live_snapshot.json", help="Safe relative artifactLocation.uri")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        v33_aud.enforce_zero_paid_gpu_env()
        args = build_parser().parse_args(argv)
        modes = sum(bool(x) for x in (args.version, args.export_finney_sarif, bool(args.scan_dir), bool(args.validate_sarif)))
        if modes != 1:
            raise VeriSubnetV33SarifError("exactly one mode required: --version, --export-finney-sarif, --scan-dir, or --validate-sarif")
        if args.fail_on.upper() not in SEVERITY_RANK:
            raise VeriSubnetV33SarifError(f"invalid --fail-on value: {args.fail_on}")
        if args.version:
            if args.out_sarif or args.emit_patch:
                raise VeriSubnetV33SarifError("--out-sarif/--emit-patch not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "rules": 37}, sort_keys=True))
            return 0

        out_sarif_p: Optional[pathlib.Path] = None
        if args.out_sarif:
            try:
                out_sarif_p = v33_aud.validate_safe_output_path(args.out_sarif, forbidden_roots=[STAGE_ROOT], label="--out-sarif")
            except v33_aud.VeriSubnetV33AuditError as exc:
                raise VeriSubnetV33SarifError(str(exc)) from exc

        emit_patch_p: Optional[pathlib.Path] = None
        if args.emit_patch:
            try:
                emit_patch_p = v33_aud.validate_safe_output_path(args.emit_patch, forbidden_roots=[STAGE_ROOT], label="--emit-patch")
            except v33_aud.VeriSubnetV33AuditError as exc:
                raise VeriSubnetV33SarifError(str(exc)) from exc

        if args.validate_sarif:
            if out_sarif_p or emit_patch_p:
                raise VeriSubnetV33SarifError("--out-sarif/--emit-patch not allowed with --validate-sarif")
            sp = v33_aud.validate_safe_input_file(args.validate_sarif, label="--validate-sarif")
            doc = json.loads(sp.read_text(encoding="ascii"))
            val = validate_v33_sarif_doc(doc, expected_rules=37)
            print(v33_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        if args.export_finney_sarif:
            if emit_patch_p:
                raise VeriSubnetV33SarifError("--emit-patch is only valid with --scan-dir")
            safe_uri = _validate_artifact_uri(args.artifact_uri)
            snap_p = v33_aud.validate_safe_input_file(args.snapshot, label="--snapshot")
            v28_p = v33_aud.validate_safe_input_file(args.v28_delta, label="--v28-delta")
            v29_p = v33_aud.validate_safe_input_file(args.v29_report, label="--v29-report")
            v30_rep = v30_aud.run_v30_audit(snap_p)
            v31_rep = v31_aud.run_v31_audit(snap_p)
            v32_rep = v32_aud.run_v32_audit(snap_p)
            v33_rep = v33_aud.run_v33_audit(snap_p)
            sarif_doc = build_v33_finney_37rule_sarif(
                snap_p, v28_p, v29_p, v30_rep, v31_rep, v32_rep, v33_rep, artifact_uri=safe_uri
            )
            val = validate_v33_sarif_doc(sarif_doc, expected_rules=37)
            sarif_txt = v33_aud.canonical_json_bytes(sarif_doc).decode("ascii")
            if out_sarif_p is not None:
                v33_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
            print(v33_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = sarif_doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        # --scan-dir mode
        sdir = validate_safe_scan_dir(args.scan_dir)
        sarif_doc, patch_text, meta = scan_subnet_directory_v33(sdir)
        val = validate_v33_sarif_doc(sarif_doc, expected_rules=37)
        sarif_txt = v33_aud.canonical_json_bytes(sarif_doc).decode("ascii")
        if out_sarif_p is not None:
            v33_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
        if emit_patch_p is not None:
            v33_aud.atomic_write_ascii(emit_patch_p, patch_text, label="--emit-patch")
        out_obj = dict(meta)
        out_obj["sarif_validation"] = val
        print(v33_aud.canonical_json_bytes(out_obj).decode("ascii").strip())
        run0 = sarif_doc["runs"][0]
        return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])
    except (
        VeriSubnetV33SarifError,
        v33_aud.VeriSubnetV33AuditError,
        v32_aud.VeriSubnetV32AuditError,
        v32_sarif.VeriSubnetV32SarifError,
        v31_aud.VeriSubnetV31AuditError,
        v30_aud.VeriSubnetV30AuditError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as exc:
        print(f"VERISUBNET_V33_SARIF_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
