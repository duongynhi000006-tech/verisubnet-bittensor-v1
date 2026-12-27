#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V3.5 -- 47-Rule OASIS SARIF v2.1.0 Code Scanning Exporter,
Pure-AST Static Bittensor Immunity, Axon SSRF, Yuma DoS, Delegate-Take & Tempo-Burn
Scanner (SARIF results[].fixes[]), and Deterministic RFC Unified-Diff `--emit-patch` Generator.

Extends the sealed V2.6..V3.4 42-rule catalog with 5 strictly zero-overlap Bittensor rules:
  - VS-V35-001 (CRITICAL, 9.5, CWE-400): Neuron Registration / Immunity-Period Recycle Griefing & Burned-Register Spam
  - VS-V35-002 (CRITICAL, 9.6, CWE-918): Axon Endpoint SSRF IP Spoofing, IPv4-Mapped IPv6 Bypass & Duplicate-IP Sybil Ring
  - VS-V35-003 (HIGH, 8.8, CWE-682): Yuma Consensus Weight-Vector Saturation, Zero-Sum DoS & Self-Weight Dividend Starvation
  - VS-V35-004 (CRITICAL, 9.4, CWE-285): Validator delegate_take Instantaneous Rug-Pull Lacking Timelock, Step Cap & Notice Window
  - VS-V35-005 (HIGH, 8.7, CWE-682): Multi-Block Tempo-Skew Dynamic Burn-Fee & Stale moving_price EMA Manipulation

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

TOOL_NAME = "verisubnet-v35-sarif-and-patch-exporter"
TOOL_VERSION = "3.5.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPO_INFO_URI = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
DOCS_BASE_URI = f"{REPO_INFO_URI}/blob/main/README_V35_IMMUNITY_AXON_AND_TAKE.md"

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


v30_aud = _load_sibling_tool("verisubnet_v30_aud_for_v35", "verisubnet_v30_gov_slippage_epistula_auditor.py")
v31_aud = _load_sibling_tool("verisubnet_v31_aud_for_v35", "verisubnet_v31_dtao_amm_and_extrinsic_auditor.py")
v32_aud = _load_sibling_tool("verisubnet_v32_aud_for_v35", "verisubnet_v32_hotkey_childkey_dereg_auditor.py")
v33_aud = _load_sibling_tool("verisubnet_v33_aud_for_v35", "verisubnet_v33_crv3_senate_proxy_wcopy_auditor.py")
v34_aud = _load_sibling_tool("verisubnet_v34_aud_for_v35", "verisubnet_v34_dtao_and_emissions_auditor.py")
v34_sarif = _load_sibling_tool("verisubnet_v34_sarif_for_v35", "verisubnet_v34_sarif_and_patch_exporter.py")
v35_aud = _load_sibling_tool("verisubnet_v35_aud_for_sarif", "verisubnet_v35_immunity_axon_and_take_auditor.py")


class VeriSubnetV35SarifError(ValueError):
    """Fail-closed V3.5 SARIF/patch exporter error (CLI exit 2)."""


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
            raise VeriSubnetV35SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV35SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV35SarifError(message)


def build_v35_47rule_catalog() -> List[Dict[str, Any]]:
    base42 = v34_sarif.build_v34_42rule_catalog()
    rules: List[Dict[str, Any]] = []
    for r in base42:
        copied = json.loads(json.dumps(r))
        rid = str(copied["id"])
        copied["helpUri"] = f"{DOCS_BASE_URI}#{rid.lower()}"
        rules.append(copied)

    new_v35_rules: List[Dict[str, Any]] = [
        {
            "id": "VS-V35-001",
            "name": "NeuronRegistrationImmunityRecycleGriefingAndBurnedRegisterSpam",
            "shortDescription": {"text": "burned_register omits rate limit, permits > 3 regs/interval, < 5000-block immunity, < 0.1 TAO burn floor, or < 2 pruning grace epochs."},
            "fullDescription": {
                "text": "Detects Bittensor subnet registration and UID recycling handlers exposed to burned_register spam and immunity-period griefing where per-interval rate caps exceed 3, neuron immunity drops below 5,000 blocks, minimum recycle burn falls below 0.1 TAO (100,000,000 rao), or pruning grace epochs are disabled, plus Finney sparse-active/overcapacity eviction subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v35-001",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.5",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-400", "bittensor", "burned-register", "immunity-griefing"],
                "cwe": "CWE-400",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V35-002",
            "name": "AxonEndpointSsrfIpSpoofingAndDuplicateIpSybilRing",
            "shortDescription": {"text": "serve_axon permits non-global/loopback/metadata/IPv4-mapped-IPv6 SSRF IPs, privileged ports < 1024, > 1 UID/IP, or > 4 UIDs per cluster prefix."},
            "fullDescription": {
                "text": "Detects Bittensor serve_axon registration handlers vulnerable to SSRF endpoint spoofing (127.0.0.1, 169.254.169.254, ::ffff:169.254.169.254, RFC1918, ULA, CGNAT 100.64.0.0/10) using zero-DNS ipaddress checks and duplicate-IP Sybil validator/miner rings exceeding 1 UID/IP or 4 UIDs/cluster prefix, plus Finney low-permit/high-Gini Sybil subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v35-002",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.6",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-918", "bittensor", "axon-ssrf", "sybil-ring"],
                "cwe": "CWE-918",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V35-003",
            "name": "YumaWeightVectorSaturationZeroSumAndOutlierDividendStarvation",
            "shortDescription": {"text": "Yuma weight sanitizer allows zero-sum vectors, < 4 nonzero targets, > 3500 bps single-UID weight, > 500 bps self-weight, or > 7500 bps Gini."},
            "fullDescription": {
                "text": "Detects Bittensor Yuma consensus weight-vector ingestion routines vulnerable to zero-sum weight DoS, single-UID u16 saturation, self-weight outlier distortion, and extreme Gini inequality starving honest miner/validator dividends, plus Finney >= 8000 bps Gini or < 4 nonzero-target subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v35-003",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "8.8",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-682", "bittensor", "yuma-weights", "dividend-starvation"],
                "cwe": "CWE-682",
                "verisubnet_severity": "HIGH",
            },
        },
        {
            "id": "VS-V35-004",
            "name": "ValidatorDelegateTakeInstantaneousRugPullAndMissingNoticeWindow",
            "shortDescription": {"text": "delegate_take permits > 1800 bps cap, > 200 bps single-step hike, < 7200-block timelock, < 3600-block delegator notice, or mid-epoch skim."},
            "fullDescription": {
                "text": "Detects Bittensor validator delegate_take schedulers vulnerable to instantaneous fee rug-pulls where take exceeds 1800 bps, step hikes exceed 200 bps, timelocks drop below 7,200 blocks, delegator notice windows fall below 3,600 blocks, or mid-epoch take freezes are disabled, plus Finney >= 4.2M Alpha delegated-out subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v35-004",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.4",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-285", "bittensor", "delegate-take", "timelock"],
                "cwe": "CWE-285",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V35-005",
            "name": "TempoSkewDynamicBurnFeeAndStaleMovingPriceEmaManipulation",
            "shortDescription": {"text": "Dynamic burn/EMA window disables moving_price alpha bounds, allows > 360-block staleness, tempo outside [180..720], or > 1500 bps burn step."},
            "fullDescription": {
                "text": "Detects Bittensor subnet dynamic burn-fee and moving_price EMA controllers exposed to multi-block tempo-skew arbitrage where EMA alpha bounds are disabled, moving_price staleness exceeds 360 blocks, burn-adjustment tempos escape [180..720] blocks, or burn-fee step swings exceed 1500 bps, plus Finney off-tempo / high-EMA-sensitivity subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v35-005",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "8.7",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-682", "bittensor", "tempo-skew", "moving-price-ema"],
                "cwe": "CWE-682",
                "verisubnet_severity": "HIGH",
            },
        },
    ]
    rules.extend(new_v35_rules)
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
        raise VeriSubnetV35SarifError("artifact_uri must be a non-empty relative ASCII path")
    if "\x00" in artifact_uri or "\n" in artifact_uri or "\r" in artifact_uri:
        raise VeriSubnetV35SarifError("artifact_uri contains forbidden control characters")
    if not artifact_uri.isascii():
        raise VeriSubnetV35SarifError("artifact_uri must be pure ASCII")
    if artifact_uri.startswith(("/", "\\")) or ":" in artifact_uri or "\\" in artifact_uri:
        raise VeriSubnetV35SarifError(f"artifact_uri must be a relative POSIX path: {artifact_uri}")
    parts = artifact_uri.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise VeriSubnetV35SarifError(f"unsafe path segment in artifact_uri: {artifact_uri}")
    lowered = artifact_uri.lower()
    for tok in v35_aud.RESTRICTED_OUTPUT_TOKENS:
        if tok in lowered:
            raise VeriSubnetV35SarifError(f"restricted token '{tok}' blocked in artifact_uri: {artifact_uri}")
    return artifact_uri


def validate_safe_scan_dir(raw_dir: str) -> pathlib.Path:
    if not isinstance(raw_dir, str) or not raw_dir.strip():
        raise VeriSubnetV35SarifError("--scan-dir must be a non-empty directory path")
    if "\x00" in raw_dir or "\n" in raw_dir or "\r" in raw_dir:
        raise VeriSubnetV35SarifError("--scan-dir contains forbidden control characters")
    collapsed = v35_aud.collapse_leading_slashes(raw_dir)
    if v35_aud.is_protected_system_path(collapsed):
        raise VeriSubnetV35SarifError("--scan-dir inside protected system prefix rejected")
    p = pathlib.Path(collapsed)
    if ".." in p.parts:
        raise VeriSubnetV35SarifError("--scan-dir traversal '..' rejected")
    try:
        v35_aud.check_no_symlink_components(p, "--scan-dir")
    except v35_aud.VeriSubnetV35AuditError as exc:
        raise VeriSubnetV35SarifError(str(exc)) from exc
    resolved = p.resolve()
    if v35_aud.is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV35SarifError("--scan-dir inside protected system prefix rejected")
    if not resolved.is_dir():
        raise VeriSubnetV35SarifError(f"--scan-dir is not an existing directory: {raw_dir}")
    for dp, dns, fns in os.walk(resolved, followlinks=False):
        dpath = pathlib.Path(dp)
        for dn in dns:
            sub = dpath / dn
            if stat.S_ISLNK(os.lstat(str(sub)).st_mode):
                raise VeriSubnetV35SarifError(f"symlink directory rejected inside --scan-dir: {sub.name}")
        for fn in fns:
            fp = dpath / fn
            if stat.S_ISLNK(os.lstat(str(fp)).st_mode):
                raise VeriSubnetV35SarifError(f"symlink file rejected inside --scan-dir: {fp.name}")
    return resolved


def build_v35_finney_47rule_sarif(
    snapshot_path: pathlib.Path,
    v28_delta_path: pathlib.Path,
    v29_report_path: pathlib.Path,
    v30_report: Mapping[str, Any],
    v31_report: Mapping[str, Any],
    v32_report: Mapping[str, Any],
    v33_report: Mapping[str, Any],
    v34_report: Mapping[str, Any],
    v35_report: Mapping[str, Any],
    artifact_uri: str = "benchmarks/finney_block_9803883_live_snapshot.json",
) -> Dict[str, Any]:
    artifact_uri = _validate_artifact_uri(artifact_uri)
    v34_doc = v34_sarif.build_v34_finney_42rule_sarif(
        snapshot_path, v28_delta_path, v29_report_path,
        v30_report, v31_report, v32_report, v33_report, v34_report,
        artifact_uri=artifact_uri,
    )
    v34_results = v34_doc["runs"][0]["results"]
    rules47 = build_v35_47rule_catalog()
    rule_idx = {str(r["id"]): idx for idx, r in enumerate(rules47)}

    results: List[Dict[str, Any]] = []
    for res in v34_results:
        copied = json.loads(json.dumps(res))
        copied["ruleIndex"] = rule_idx[str(copied["ruleId"])]
        results.append(copied)

    # Suite 1 (VS-V35-001): Finney sparse-active / overcapacity immunity griefing surface
    for sub in v35_report["suite_1_immunity_burned_register_griefing"]["finney_immunity_grief_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        act = int(sub["active_neurons"])
        sub_n = int(sub["subnetwork_n"])
        reason = str(sub["exposure_reason"])
        line = 9100 + sn
        results.append({
            "ruleId": "VS-V35-001",
            "ruleIndex": rule_idx["VS-V35-001"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) has {act} active neurons across {sub_n} UID slots "
                    f"({reason}), exposing burned_register spam and immunity-period recycle griefing; enforce <= 3 regs/interval, "
                    ">= 5,000-block immunity floor, >= 0.1 TAO recycle burn floor, and >= 2 pruning grace epochs."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V35-001", artifact_uri, line, f"sn{sn}_immunity_grief")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-400", "netuid": sn},
        })

    # Suite 2 (VS-V35-002): Finney Axon SSRF & duplicate-IP Sybil ring exposure
    for sub in v35_report["suite_2_axon_ssrf_and_sybil_ring"]["finney_axon_sybil_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        vp = int(sub["validator_permit_count"])
        gini_e6 = int(sub["gini_e6"])
        reason = str(sub["exposure_reason"])
        line = 9200 + sn
        results.append({
            "ruleId": "VS-V35-002",
            "ruleIndex": rule_idx["VS-V35-002"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) exhibits high Axon endpoint/Sybil concentration "
                    f"({reason}: permits={vp}, gini_e6={gini_e6}); enforce zero-DNS global-IP validation with IPv4-mapped IPv6 unwrap, "
                    "port >= 1024, 1 UID/IP, and <= 4 UIDs per cluster prefix."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V35-002", artifact_uri, line, f"sn{sn}_axon_ssrf_sybil")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-918", "netuid": sn},
        })

    # Suite 3 (VS-V35-003): Finney Yuma weight-vector saturation & dividend starvation surface
    for sub in v35_report["suite_3_yuma_weight_vector_dos"]["finney_yuma_dos_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        gini_e6 = int(sub["gini_e6"])
        nz = int(sub["nonzero_weight_targets"])
        reason = str(sub["exposure_reason"])
        line = 9300 + sn
        results.append({
            "ruleId": "VS-V35-003",
            "ruleIndex": rule_idx["VS-V35-003"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) displays Yuma weight-vector saturation risk "
                    f"({reason}: gini_e6={gini_e6}, nonzero_targets={nz}); enforce zero-sum rejection, >= 4 nonzero targets, "
                    "<= 3500 bps single-UID weight, <= 500 bps self-weight, and <= 7500 bps weight Gini."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V35-003", artifact_uri, line, f"sn{sn}_yuma_dos")},
            "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-682", "netuid": sn},
        })

    # Suite 4 (VS-V35-004): Finney >= 4.2M Alpha delegated-out delegate_take rug-pull blast radius
    for sub in v35_report["suite_4_delegate_take_rug_pull"]["finney_take_rugpull_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        a_out = int(sub["subnet_alpha_out_rao"])
        line = 9400 + sn
        results.append({
            "ruleId": "VS-V35-004",
            "ruleIndex": rule_idx["VS-V35-004"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) holds {v35_aud.format_rao_as_tao(a_out)} delegated Alpha-out "
                    "(>= 4.2M Alpha blast radius), amplifying validator delegate_take rug-pulls; enforce <= 1800 bps hard cap, "
                    "<= 200 bps step delta, >= 7,200-block timelock, >= 3,600-block delegator notice, and pending-take epoch freeze."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V35-004", artifact_uri, line, f"sn{sn}_take_rugpull")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-285", "netuid": sn},
        })

    # Suite 5 (VS-V35-005): Finney off-standard tempo & high moving_price EMA sensitivity surface
    for sub in v35_report["suite_5_tempo_skew_burn_ema"]["finney_tempo_burn_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tempo = int(sub["tempo_blocks"])
        ratio = int(sub["alpha_in_to_tao_ratio"])
        reason = str(sub["exposure_reason"])
        line = 9500 + sn
        results.append({
            "ruleId": "VS-V35-005",
            "ruleIndex": rule_idx["VS-V35-005"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}) exposes multi-block tempo-skew dynamic burn manipulation "
                    f"({reason}: tempo={tempo} blocks, alpha_in/tao_pool={ratio}x); enforce moving_price EMA alpha bounds, "
                    "<= 360-block staleness, [180..720]-block burn tempo window, and <= 1500 bps burn step skew."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V35-005", artifact_uri, line, f"sn{sn}_tempo_burn_ema")},
            "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-682", "netuid": sn},
        })

    run_props = {
        "schema": "verisubnet_v35_finney_47rule_sarif_v1",
        "scope": "LOCAL_SIMULATION_BENCHMARK",
        "finney_block_number": v35_aud.FINNEY_T1_BLOCK_NUMBER,
        "finney_snapshot_sha256": v35_aud.FINNEY_T1_SNAPSHOT_SHA256,
        "v35_deterministic_core_sha256": str(v35_report["deterministic_core_sha256"]),
        "rules_count": len(rules47),
        "results_count": len(results),
        "v34_preserved_results": len(v34_results),
        "v35_added_results": len(results) - len(v34_results),
    }
    return _make_sarif_envelope(rules47, results, run_props)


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


def scan_subnet_directory_v35(scan_dir: pathlib.Path) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
    rules47 = build_v35_47rule_catalog()
    rule_idx = {str(r["id"]): i for i, r in enumerate(rules47)}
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
            raise VeriSubnetV35SarifError(f"syntax error in {rel_uri}: {exc}") from exc

        file_line_edits: Dict[int, str] = {}

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            defs = _extract_fn_defaults(node)

            # Rule 1: VS-V35-001 (Neuron Registration / Immunity Recycle Griefing & Burned-Register Spam)
            if {
                "enforce_burn_register_rate_limit",
                "max_regs_per_adjustment_interval",
                "min_neuron_immunity_period_blocks",
                "min_recycle_burn_floor_rao",
                "require_pruning_score_grace_epochs",
            }.issubset(defs.keys()):
                rl_n, rl_v = defs["enforce_burn_register_rate_limit"]
                mr_n, mr_v = defs["max_regs_per_adjustment_interval"]
                im_n, im_v = defs["min_neuron_immunity_period_blocks"]
                bf_n, bf_v = defs["min_recycle_burn_floor_rao"]
                gr_n, gr_v = defs["require_pruning_score_grace_epochs"]
                bad = (
                    (rl_v is not True)
                    or (not _is_strict_int(mr_v) or mr_v <= 0 or mr_v > v35_aud.V35_MAX_REGS_PER_INTERVAL)
                    or (not _is_strict_int(im_v) or im_v < v35_aud.V35_MIN_IMMUNITY_PERIOD_BLOCKS)
                    or (not _is_strict_int(bf_v) or bf_v < v35_aud.V35_MIN_RECYCLE_BURN_FLOOR_RAO)
                    or (not _is_strict_int(gr_v) or gr_v < v35_aud.V35_MIN_PRUNING_GRACE_EPOCHS)
                )
                if bad:
                    edit_map_rule: Dict[int, str] = {}
                    for aname, anode, safe_v in (
                        ("enforce_burn_register_rate_limit", rl_n, "True"),
                        ("max_regs_per_adjustment_interval", mr_n, "3"),
                        ("min_neuron_immunity_period_blocks", im_n, "5000"),
                        ("min_recycle_burn_floor_rao", bf_n, "100000000"),
                        ("require_pruning_score_grace_epochs", gr_n, "2"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce burned_register rate limit, <= 3 regs/interval, >= 5000-block immunity, >= 0.1 TAO burn floor, and >= 2 pruning grace epochs in {node.name} (VS-V35-001).",
                    )
                    results.append({
                        "ruleId": "VS-V35-001",
                        "ruleIndex": rule_idx["VS-V35-001"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` exposes subnet registration/immunity recycle griefing and burned_register spam draining honest UIDs."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V35-001", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-400"},
                    })

            # Rule 2: VS-V35-002 (Axon Endpoint SSRF IP Spoofing & Duplicate-IP Sybil Ring)
            if {
                "block_non_global_axon_ips",
                "unwrap_ipv4_mapped_ipv6_ssrf",
                "max_uids_per_axon_ip",
                "max_axon_cluster_prefix_uids",
                "min_axon_serve_port",
            }.issubset(defs.keys()):
                ng_n, ng_v = defs["block_non_global_axon_ips"]
                uw_n, uw_v = defs["unwrap_ipv4_mapped_ipv6_ssrf"]
                ui_n, ui_v = defs["max_uids_per_axon_ip"]
                cp_n, cp_v = defs["max_axon_cluster_prefix_uids"]
                mp_n, mp_v = defs["min_axon_serve_port"]
                bad = (
                    (ng_v is not True)
                    or (uw_v is not True)
                    or (not _is_strict_int(ui_v) or ui_v != v35_aud.V35_MAX_UIDS_PER_AXON_IP)
                    or (not _is_strict_int(cp_v) or cp_v <= 0 or cp_v > v35_aud.V35_MAX_AXON_CLUSTER_PREFIX_UIDS)
                    or (not _is_strict_int(mp_v) or mp_v < v35_aud.V35_MIN_AXON_SERVE_PORT or mp_v > v35_aud.V35_MAX_AXON_SERVE_PORT)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("block_non_global_axon_ips", ng_n, "True"),
                        ("unwrap_ipv4_mapped_ipv6_ssrf", uw_n, "True"),
                        ("max_uids_per_axon_ip", ui_n, "1"),
                        ("max_axon_cluster_prefix_uids", cp_n, "4"),
                        ("min_axon_serve_port", mp_n, "1024"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Block non-global/IPv4-mapped-IPv6 SSRF IPs, enforce port >= 1024, 1 UID/IP, and <= 4 UIDs/cluster prefix in {node.name} (VS-V35-002).",
                    )
                    results.append({
                        "ruleId": "VS-V35-002",
                        "ruleIndex": rule_idx["VS-V35-002"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits Axon endpoint SSRF spoofing (loopback/metadata/IPv4-mapped IPv6) or duplicate-IP Sybil rings."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V35-002", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-918"},
                    })

            # Rule 3: VS-V35-003 (Yuma Weight-Vector Saturation, Zero-Sum DoS & Self-Weight Outlier)
            if {
                "reject_zero_sum_weight_vector",
                "min_nonzero_weight_targets",
                "max_single_uid_weight_bps",
                "max_self_weight_share_bps",
                "max_weight_vector_gini_bps",
            }.issubset(defs.keys()):
                rz_n, rz_v = defs["reject_zero_sum_weight_vector"]
                mn_n, mn_v = defs["min_nonzero_weight_targets"]
                ms_n, ms_v = defs["max_single_uid_weight_bps"]
                sw_n, sw_v = defs["max_self_weight_share_bps"]
                mg_n, mg_v = defs["max_weight_vector_gini_bps"]
                bad = (
                    (rz_v is not True)
                    or (not _is_strict_int(mn_v) or mn_v < v35_aud.V35_MIN_NONZERO_WEIGHT_TARGETS)
                    or (not _is_strict_int(ms_v) or ms_v <= 0 or ms_v > v35_aud.V35_MAX_SINGLE_UID_WEIGHT_BPS)
                    or (not _is_strict_int(sw_v) or sw_v < 0 or sw_v > v35_aud.V35_MAX_SELF_WEIGHT_SHARE_BPS)
                    or (not _is_strict_int(mg_v) or mg_v <= 0 or mg_v > v35_aud.V35_MAX_WEIGHT_VECTOR_GINI_BPS)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("reject_zero_sum_weight_vector", rz_n, "True"),
                        ("min_nonzero_weight_targets", mn_n, "4"),
                        ("max_single_uid_weight_bps", ms_n, "3500"),
                        ("max_self_weight_share_bps", sw_n, "500"),
                        ("max_weight_vector_gini_bps", mg_n, "7500"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Reject zero-sum weight vectors, enforce >= 4 nonzero targets, <= 3500 bps single-UID weight, <= 500 bps self-weight, and <= 7500 bps Gini in {node.name} (VS-V35-003).",
                    )
                    results.append({
                        "ruleId": "VS-V35-003",
                        "ruleIndex": rule_idx["VS-V35-003"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits Yuma weight-vector zero-sum DoS, single-UID saturation, or self-weight outlier dividend starvation."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V35-003", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-682"},
                    })

            # Rule 4: VS-V35-004 (Validator delegate_take Instantaneous Rug-Pull)
            if {
                "max_validator_delegate_take_bps",
                "max_take_increase_step_bps",
                "min_take_increase_timelock_blocks",
                "min_delegator_notice_window_blocks",
                "enforce_pending_take_epoch_freeze",
            }.issubset(defs.keys()):
                mt_n, mt_v = defs["max_validator_delegate_take_bps"]
                st_n, st_v = defs["max_take_increase_step_bps"]
                tl_n, tl_v = defs["min_take_increase_timelock_blocks"]
                nw_n, nw_v = defs["min_delegator_notice_window_blocks"]
                fz_n, fz_v = defs["enforce_pending_take_epoch_freeze"]
                bad = (
                    (not _is_strict_int(mt_v) or mt_v < 0 or mt_v > v35_aud.V35_MAX_VALIDATOR_DELEGATE_TAKE_BPS)
                    or (not _is_strict_int(st_v) or st_v <= 0 or st_v > v35_aud.V35_MAX_TAKE_INCREASE_STEP_BPS)
                    or (not _is_strict_int(tl_v) or tl_v < v35_aud.V35_MIN_TAKE_TIMELOCK_BLOCKS)
                    or (not _is_strict_int(nw_v) or nw_v < v35_aud.V35_MIN_DELEGATOR_NOTICE_BLOCKS)
                    or (fz_v is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("max_validator_delegate_take_bps", mt_n, "1800"),
                        ("max_take_increase_step_bps", st_n, "200"),
                        ("min_take_increase_timelock_blocks", tl_n, "7200"),
                        ("min_delegator_notice_window_blocks", nw_n, "3600"),
                        ("enforce_pending_take_epoch_freeze", fz_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce <= 1800 bps delegate_take cap, <= 200 bps step delta, >= 7200-block timelock, >= 3600-block delegator notice, and pending-take epoch freeze in {node.name} (VS-V35-004).",
                    )
                    results.append({
                        "ruleId": "VS-V35-004",
                        "ruleIndex": rule_idx["VS-V35-004"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits instantaneous validator delegate_take rug-pull lacking timelock, step delta cap, or delegator notice."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V35-004", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-285"},
                    })

            # Rule 5: VS-V35-005 (Tempo-Skew Dynamic Burn-Fee & Stale moving_price EMA Manipulation)
            if {
                "enforce_moving_price_ema_alpha_bounds",
                "max_moving_price_ema_staleness_blocks",
                "min_burn_adjustment_tempo_blocks",
                "max_burn_adjustment_tempo_blocks",
                "max_burn_fee_step_skew_bps",
            }.issubset(defs.keys()):
                ea_n, ea_v = defs["enforce_moving_price_ema_alpha_bounds"]
                es_n, es_v = defs["max_moving_price_ema_staleness_blocks"]
                mn_n, mn_v = defs["min_burn_adjustment_tempo_blocks"]
                mx_n, mx_v = defs["max_burn_adjustment_tempo_blocks"]
                bs_n, bs_v = defs["max_burn_fee_step_skew_bps"]
                bad = (
                    (ea_v is not True)
                    or (not _is_strict_int(es_v) or es_v <= 0 or es_v > v35_aud.V35_MAX_MOVING_PRICE_EMA_STALENESS_BLOCKS)
                    or (not _is_strict_int(mn_v) or mn_v < v35_aud.V35_MIN_BURN_ADJUSTMENT_TEMPO_BLOCKS)
                    or (
                        not _is_strict_int(mx_v)
                        or mx_v < v35_aud.V35_MIN_BURN_ADJUSTMENT_TEMPO_BLOCKS
                        or mx_v > v35_aud.V35_MAX_BURN_ADJUSTMENT_TEMPO_BLOCKS
                    )
                    or (not _is_strict_int(bs_v) or bs_v <= 0 or bs_v > v35_aud.V35_MAX_BURN_FEE_STEP_SKEW_BPS)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("enforce_moving_price_ema_alpha_bounds", ea_n, "True"),
                        ("max_moving_price_ema_staleness_blocks", es_n, "360"),
                        ("min_burn_adjustment_tempo_blocks", mn_n, "180"),
                        ("max_burn_adjustment_tempo_blocks", mx_n, "720"),
                        ("max_burn_fee_step_skew_bps", bs_n, "1500"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce bounded moving_price EMA alpha, <= 360-block staleness, [180..720]-block burn tempo window, and <= 1500 bps burn step skew in {node.name} (VS-V35-005).",
                    )
                    results.append({
                        "ruleId": "VS-V35-005",
                        "ruleIndex": rule_idx["VS-V35-005"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits multi-block tempo-skew dynamic burn-fee manipulation via stale moving_price EMA windows."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V35-005", rel_uri, s_ln, node.name)},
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
        "schema": "verisubnet_v35_static_autofix_47rule_sarif_v1",
        "rules_count": len(rules47),
        "results_count": len(results),
        "files_scanned": files_scanned,
        "files_patched": files_patched,
        "patch_hunks": hunks_emitted,
        "patch_sha256": hashlib.sha256(patch_text.encode("ascii")).hexdigest(),
    }
    sarif_doc = _make_sarif_envelope(rules47, results, run_props)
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


def validate_v35_sarif_doc(doc: Any, expected_rules: int = 47) -> Dict[str, Any]:
    if not isinstance(doc, Mapping):
        raise VeriSubnetV35SarifError("SARIF JSON root must be an object")
    if doc.get("version") != SARIF_VERSION or doc.get("$schema") != SARIF_SCHEMA_URI:
        raise VeriSubnetV35SarifError("SARIF version or $schema mismatch")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1 or not isinstance(runs[0], Mapping):
        raise VeriSubnetV35SarifError("SARIF must contain exactly 1 valid run object")
    run0 = runs[0]
    tool_obj = run0.get("tool")
    driver_obj = tool_obj.get("driver") if isinstance(tool_obj, Mapping) else None
    rules = driver_obj.get("rules") if isinstance(driver_obj, Mapping) else None
    if not isinstance(rules, list) or len(rules) != expected_rules:
        raise VeriSubnetV35SarifError(f"expected {expected_rules} SARIF rules, got {len(rules) if isinstance(rules, list) else 'invalid'}")
    rule_ids: Dict[str, int] = {}
    for idx, r in enumerate(rules):
        if not isinstance(r, Mapping):
            raise VeriSubnetV35SarifError(f"rule[{idx}] must be an object")
        rid = str(r.get("id", ""))
        if not rid or rid in rule_ids:
            raise VeriSubnetV35SarifError(f"duplicate or empty SARIF rule id: {rid}")
        props = r.get("properties", {})
        if not isinstance(props, Mapping):
            raise VeriSubnetV35SarifError(f"rule {rid} properties must be an object")
        if not CWE_RE.match(str(props.get("cwe", ""))):
            raise VeriSubnetV35SarifError(f"invalid CWE on rule {rid}")
        if not SEC_SEV_RE.match(str(props.get("security-severity", ""))):
            raise VeriSubnetV35SarifError(f"invalid security-severity on rule {rid}")
        huri = str(r.get("helpUri", ""))
        if not huri.endswith(f"#{rid.lower()}"):
            raise VeriSubnetV35SarifError(f"rule {rid} helpUri anchor mismatch: {huri}")
        rule_ids[rid] = idx

    results = run0.get("results")
    if not isinstance(results, list):
        raise VeriSubnetV35SarifError("SARIF results must be a list")
    sev_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    fixes_total = 0
    for i, res in enumerate(results):
        if not isinstance(res, Mapping):
            raise VeriSubnetV35SarifError(f"result[{i}] must be an object")
        rid = str(res.get("ruleId", ""))
        if rid not in rule_ids:
            raise VeriSubnetV35SarifError(f"result[{i}] unknown ruleId: {rid}")
        if res.get("ruleIndex") != rule_ids[rid]:
            raise VeriSubnetV35SarifError(f"result[{i}] ruleIndex mismatch for {rid}")
        pfp = res.get("partialFingerprints", {})
        fp = str(pfp.get("primaryLocationLineHash", "")) if isinstance(pfp, Mapping) else ""
        if not HEX64_RE.match(fp):
            raise VeriSubnetV35SarifError(f"result[{i}] invalid primaryLocationLineHash")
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
        "status": "VERISUBNET_V35_SARIF_VALID",
        "rules_count": len(rules),
        "results_count": len(results),
        "fixes_total": fixes_total,
        "severity_counts": sev_counts,
        "sarif_sha256": v35_aud.sha256_bytes(v35_aud.canonical_json_bytes(doc)),
    }


def compute_gate_exit(
    results: Sequence[Mapping[str, Any]],
    fail_on: str,
    rules: Optional[Sequence[Mapping[str, Any]]] = None,
) -> int:
    thresh = SEVERITY_RANK.get(fail_on.upper())
    if thresh is None:
        raise VeriSubnetV35SarifError(f"invalid --fail-on threshold: {fail_on}")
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
    p = FailClosedArgumentParser(description="VeriSubnet V3.5 47-Rule SARIF 2.1.0 & Static Patch Exporter")
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version and exit 0")
    p.add_argument("--export-finney-sarif", action=OnceStoreTrueAction, help="Export 47-rule Finney SARIF 2.1.0")
    p.add_argument("--scan-dir", action=OnceStoreAction, default=None, help="Static AST scan Bittensor subnet directory")
    p.add_argument("--validate-sarif", action=OnceStoreAction, default=None, help="Validate an OASIS SARIF v2.1.0 JSON file")
    p.add_argument("--snapshot", action=OnceStoreAction, default=str(v35_aud.DEFAULT_T1_SNAPSHOT_PATH), help="Pinned Finney T1 snapshot JSON")
    p.add_argument("--v28-delta", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v28_finney_delta_mev_report.json"), help="Committed V2.8 delta report JSON")
    p.add_argument("--v29-report", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v29_dtao_crv2_extrinsic_report.json"), help="Committed V2.9 report JSON")
    p.add_argument("--out-sarif", action=OnceStoreAction, default=None, help="Optional safe temp SARIF output path (outside stage root)")
    p.add_argument("--emit-patch", action=OnceStoreAction, default=None, help="Optional safe temp RFC unified-diff patch path (outside stage root)")
    p.add_argument("--fail-on", action=OnceStoreAction, default="none", help="Gate threshold: critical|high|moderate|low|none")
    p.add_argument("--artifact-uri", action=OnceStoreAction, default="benchmarks/finney_block_9803883_live_snapshot.json", help="Safe relative artifactLocation.uri")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        v35_aud.enforce_zero_paid_gpu_env()
        args = build_parser().parse_args(argv)
        modes = sum(
            bool(x)
            for x in (args.version, args.export_finney_sarif, args.scan_dir is not None, args.validate_sarif is not None)
        )
        if modes != 1:
            raise VeriSubnetV35SarifError("exactly one mode required: --version, --export-finney-sarif, --scan-dir, or --validate-sarif")
        if args.fail_on.upper() not in SEVERITY_RANK:
            raise VeriSubnetV35SarifError(f"invalid --fail-on value: {args.fail_on}")
        if args.version:
            if args.out_sarif is not None or args.emit_patch is not None:
                raise VeriSubnetV35SarifError("--out-sarif/--emit-patch not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "rules": 47}, sort_keys=True))
            return 0

        out_sarif_p: Optional[pathlib.Path] = None
        if args.out_sarif is not None:
            try:
                out_sarif_p = v35_aud.validate_safe_output_path(args.out_sarif, forbidden_roots=[STAGE_ROOT], label="--out-sarif")
            except v35_aud.VeriSubnetV35AuditError as exc:
                raise VeriSubnetV35SarifError(str(exc)) from exc

        emit_patch_p: Optional[pathlib.Path] = None
        if args.emit_patch is not None:
            try:
                emit_patch_p = v35_aud.validate_safe_output_path(args.emit_patch, forbidden_roots=[STAGE_ROOT], label="--emit-patch")
            except v35_aud.VeriSubnetV35AuditError as exc:
                raise VeriSubnetV35SarifError(str(exc)) from exc

        if args.validate_sarif is not None:
            if out_sarif_p or emit_patch_p:
                raise VeriSubnetV35SarifError("--out-sarif/--emit-patch not allowed with --validate-sarif")
            sp = v35_aud.validate_safe_input_file(args.validate_sarif, label="--validate-sarif")
            doc = json.loads(sp.read_text(encoding="ascii"))
            val = validate_v35_sarif_doc(doc, expected_rules=47)
            print(v35_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        if args.export_finney_sarif:
            if emit_patch_p:
                raise VeriSubnetV35SarifError("--emit-patch is only valid with --scan-dir")
            safe_uri = _validate_artifact_uri(args.artifact_uri)
            snap_p = v35_aud.validate_safe_input_file(args.snapshot, label="--snapshot")
            v28_p = v35_aud.validate_safe_input_file(args.v28_delta, label="--v28-delta")
            v29_p = v35_aud.validate_safe_input_file(args.v29_report, label="--v29-report")
            v30_rep = v30_aud.run_v30_audit(snap_p)
            v31_rep = v31_aud.run_v31_audit(snap_p)
            v32_rep = v32_aud.run_v32_audit(snap_p)
            v33_rep = v33_aud.run_v33_audit(snap_p)
            v34_rep = v34_aud.run_v34_audit(snap_p)
            v35_rep = v35_aud.run_v35_audit(snap_p)
            sarif_doc = build_v35_finney_47rule_sarif(
                snap_p, v28_p, v29_p, v30_rep, v31_rep, v32_rep, v33_rep, v34_rep, v35_rep, artifact_uri=safe_uri
            )
            val = validate_v35_sarif_doc(sarif_doc, expected_rules=47)
            sarif_txt = v35_aud.canonical_json_bytes(sarif_doc).decode("ascii")
            if out_sarif_p is not None:
                v35_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
            print(v35_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = sarif_doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        # --scan-dir mode
        sdir = validate_safe_scan_dir(args.scan_dir)
        sarif_doc, patch_text, meta = scan_subnet_directory_v35(sdir)
        val = validate_v35_sarif_doc(sarif_doc, expected_rules=47)
        sarif_txt = v35_aud.canonical_json_bytes(sarif_doc).decode("ascii")
        if out_sarif_p is not None:
            v35_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
        if emit_patch_p is not None:
            v35_aud.atomic_write_ascii(emit_patch_p, patch_text, label="--emit-patch")
        out_obj = dict(meta)
        out_obj["sarif_validation"] = val
        print(v35_aud.canonical_json_bytes(out_obj).decode("ascii").strip())
        run0 = sarif_doc["runs"][0]
        return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])
    except (
        VeriSubnetV35SarifError,
        v35_aud.VeriSubnetV35AuditError,
        v34_aud.VeriSubnetV34AuditError,
        v34_sarif.VeriSubnetV34SarifError,
        v33_aud.VeriSubnetV33AuditError,
        v32_aud.VeriSubnetV32AuditError,
        v31_aud.VeriSubnetV31AuditError,
        v30_aud.VeriSubnetV30AuditError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as exc:
        print(f"VERISUBNET_V35_SARIF_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
