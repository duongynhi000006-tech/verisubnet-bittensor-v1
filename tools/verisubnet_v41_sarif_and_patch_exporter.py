#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V4.1 -- 77-Rule OASIS SARIF v2.1.0 Code Scanning Exporter (Landmark 75+ Rules Milestone!),
Pure-AST Static Bittensor set_mechanism_weights, serve_prometheus, set_root_claim_type,
pallet_drand::write_pulse, and sudo_set_subnet_moving_alpha / set_stake_limit Scanner (SARIF
results[].fixes[]) & Deterministic RFC Unified-Diff `--emit-patch` Generator.

Extends the sealed V2.6..V4.0 72-rule catalog to 77 rules (365 Finney Mainnet findings!) with 5 zero-overlap rules:
  - VS-V41-001 (CRITICAL, 9.6, CWE-345): set_mechanism_weights mecid Domain Binding, <= 4 Bound, Rate-Limit, u16 Sum & Cross-Mecid Replay Bypass
  - VS-V41-002 (CRITICAL, 9.5, CWE-918): serve_prometheus Hotkey Sig, Private/Loopback/Metadata/CGNAT SSRF, Port >= 1024, Cooldown & IP Sybil Bypass
  - VS-V41-003 (CRITICAL, 9.6, CWE-682): set_root_claim_type Coldkey Sig, KeepSubnets <= 16 Bloat, >= 360-Block Cooldown, Auto-Swap Slippage & Active Netuid Bypass
  - VS-V41-004 (CRITICAL, 9.5, CWE-347): pallet_drand::write_pulse Quicknet BLS12-381 Sig, Chain Hash, Monotonic Round, <= 2-Step Skew & >= 50 TAO Bond Bypass
  - VS-V41-005 (HIGH, 8.9, CWE-285): sudo_set_subnet_moving_alpha & set_stake_limit Governance Sig, [50..500] bps EMA Clamping, >= 720-Block Cooldown & >= 10 TAO Floor Bypass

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

TOOL_NAME = "verisubnet-v41-sarif-and-patch-exporter"
TOOL_VERSION = "4.1.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPO_INFO_URI = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
DOCS_BASE_URI = f"{REPO_INFO_URI}/blob/main/README_V41_MECWEIGHTS_PROM_CLAIMTYPE_DRAND_MOVALPHA.md"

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


v30_aud = _load_sibling_tool("verisubnet_v30_aud_for_v41", "verisubnet_v30_gov_slippage_epistula_auditor.py")
v31_aud = _load_sibling_tool("verisubnet_v31_aud_for_v41", "verisubnet_v31_dtao_amm_and_extrinsic_auditor.py")
v32_aud = _load_sibling_tool("verisubnet_v32_aud_for_v41", "verisubnet_v32_hotkey_childkey_dereg_auditor.py")
v33_aud = _load_sibling_tool("verisubnet_v33_aud_for_v41", "verisubnet_v33_crv3_senate_proxy_wcopy_auditor.py")
v34_aud = _load_sibling_tool("verisubnet_v34_aud_for_v41", "verisubnet_v34_dtao_and_emissions_auditor.py")
v35_aud = _load_sibling_tool("verisubnet_v35_aud_for_v41", "verisubnet_v35_immunity_axon_and_take_auditor.py")
v36_aud = _load_sibling_tool("verisubnet_v36_aud_for_v41", "verisubnet_v36_evm_synapse_batch_lease_vpermit_auditor.py")
v37_aud = _load_sibling_tool("verisubnet_v37_aud_for_v41", "verisubnet_v37_taoflow_root_prune_swap_msig_auditor.py")
v38_aud = _load_sibling_tool("verisubnet_v38_aud_for_v41", "verisubnet_v38_xstake_pow_dissolve_hyper_evm_auditor.py")
v39_aud = _load_sibling_tool("verisubnet_v39_aud_for_v41", "verisubnet_v39_mevshield_clmm_evmassoc_autostake_ratelimit_auditor.py")
v40_aud = _load_sibling_tool("verisubnet_v40_aud_for_v41", "verisubnet_v40_burnalpha_commit_freeze_safemode_rootreg_auditor.py")
v40_sarif = _load_sibling_tool("verisubnet_v40_sarif_for_v41", "verisubnet_v40_sarif_and_patch_exporter.py")
v41_aud = _load_sibling_tool("verisubnet_v41_aud_for_sarif", "verisubnet_v41_mecweights_prom_claimtype_drand_movalpha_auditor.py")


class VeriSubnetV41SarifError(ValueError):
    """Fail-closed V4.1 SARIF/patch exporter error (CLI exit 2)."""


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
            raise VeriSubnetV41SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV41SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV41SarifError(message)


def build_v41_77rule_catalog() -> List[Dict[str, Any]]:
    base72 = v40_sarif.build_v40_72rule_catalog()
    rules: List[Dict[str, Any]] = []
    for r in base72:
        copied = json.loads(json.dumps(r))
        rid = str(copied["id"])
        copied["helpUri"] = f"{DOCS_BASE_URI}#{rid.lower()}"
        rules.append(copied)

    new_v41_rules: List[Dict[str, Any]] = [
        {
            "id": "VS-V41-001",
            "name": "MechanismWeightsDomainBindingCapAndCrossMecidReplayBypass",
            "shortDescription": {"text": "set_mechanism_weights omits mecid domain-bound sig, <= 4 mechanism cap, [100..720] rate-limit, <= 65535 u16 sum, or cross-mecid replay nonce."},
            "fullDescription": {
                "text": "Detects Bittensor pallet_subtensor::set_mechanism_weights / commit_mechanism_weights handlers vulnerable to cross-mechanism weight replay, out-of-range mecid injection beyond 4 sub-subnet mechanisms, zero-cooldown weight spam, u16 weight sum overflow, or unbound domain signatures, plus concentrated high-TVL Finney targets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v41-001",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.6",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-345", "bittensor", "set-mechanism-weights", "mecid"],
                "cwe": "CWE-345",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V41-002",
            "name": "ServePrometheusSsrfPrivateIpPortCollisionAndRateLimitBypass",
            "shortDescription": {"text": "serve_prometheus omits hotkey sig, private/loopback/metadata/CGNAT SSRF IP rejection, >= 1024 port floor, [50..720] cooldown, or <= 2 endpoints/IP cap."},
            "fullDescription": {
                "text": "Detects Bittensor pallet_subtensor::serve_prometheus handlers vulnerable to spoofed hotkey telemetry hijacks, cloud metadata (169.254.169.254) / loopback / RFC1918 / CGNAT / IPv4-mapped IPv6 SSRF endpoints, privileged port < 1024 probing, zero-cooldown churn spam, or single-IP Prometheus Sybil collisions."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v41-002",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.5",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-918", "bittensor", "serve-prometheus", "ssrf"],
                "cwe": "CWE-918",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V41-003",
            "name": "RootClaimTypeKeepSubnetsBloatCooldownAndAutoSwapSlippageBypass",
            "shortDescription": {"text": "set_root_claim_type omits coldkey sig, <= 16 KeepSubnets cap, [360..7200]-block switch cooldown, <= 200 bps auto-swap slippage cap, or active netuid check."},
            "fullDescription": {
                "text": "Detects Bittensor pallet_subtensor::set_root_claim_type (Keep / Swap / KeepSubnets) routing controllers vulnerable to unauthorized coldkey flips, unbounded > 16 KeepSubnets weight-block bloat, per-tempo Keep/Swap sandwich switching, > 200 bps auto-swap slippage drain, or dissolved netuid injection."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v41-003",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.6",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-682", "bittensor", "root-claim-type", "keep-subnets"],
                "cwe": "CWE-682",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V41-004",
            "name": "DrandWritePulseBls12381SigMonotonicRoundAndQuicknetChainBypass",
            "shortDescription": {"text": "pallet_drand::write_pulse omits BLS12-381 sig verify, Quicknet chain-hash lock, monotonic round step, <= 2-step future skew cap, or >= 50 TAO relayer bond."},
            "fullDescription": {
                "text": "Detects Bittensor pallet_drand::write_pulse beacon ingestion handlers vulnerable to forged BLS12-381 signatures, rogue beacon chain hashes, stale round replay/rewinds, > 2-step future round injection enabling early CRv3 timelock decryption, or unbonded relayer spam."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v41-004",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.5",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-347", "bittensor", "drand-write-pulse", "bls12-381"],
                "cwe": "CWE-347",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V41-005",
            "name": "SubnetMovingAlphaEmaOracleTakeoverAndStakeLimitBypass",
            "shortDescription": {"text": "sudo_set_subnet_moving_alpha / set_stake_limit omits governance sig, [50..500] bps EMA clamping, >= 720-block cooldown, or >= 10 TAO stake-limit floor."},
            "fullDescription": {
                "text": "Detects Bittensor pallet_admin_utils::sudo_set_subnet_moving_alpha and set_stake_limit controllers vulnerable to unauthorized EMA smoothing mutations, > 500 bps single-block flash-loan spot price oracle takeover, < 50 bps frozen-EMA stale lockouts, rapid retuning, or collapsed stake-limit slippage floors."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v41-005",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "8.9",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-285", "bittensor", "subnet-moving-alpha", "set-stake-limit"],
                "cwe": "CWE-285",
                "verisubnet_severity": "HIGH",
            },
        },
    ]
    rules.extend(new_v41_rules)
    return rules


def _make_fingerprint(rule_id: str, uri: str, line: int, tag: str) -> str:
    return hashlib.sha256(f"{rule_id}|{uri}|{line}|{tag}".encode("ascii")).hexdigest()


def _make_sarif_envelope(rules: List[Dict[str, Any]], results: List[Dict[str, Any]], run_props: Dict[str, Any]) -> Dict[str, Any]:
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
        raise VeriSubnetV41SarifError("artifact_uri must be a non-empty relative ASCII path")
    if "\x00" in artifact_uri or "\n" in artifact_uri or "\r" in artifact_uri:
        raise VeriSubnetV41SarifError("artifact_uri contains forbidden control characters")
    if not artifact_uri.isascii():
        raise VeriSubnetV41SarifError("artifact_uri must be pure ASCII")
    if artifact_uri.startswith(("/", "\\")) or ":" in artifact_uri or "\\" in artifact_uri:
        raise VeriSubnetV41SarifError(f"artifact_uri must be a relative POSIX path: {artifact_uri}")
    parts = artifact_uri.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise VeriSubnetV41SarifError(f"unsafe path segment in artifact_uri: {artifact_uri}")
    lowered = artifact_uri.lower()
    for tok in v41_aud.RESTRICTED_OUTPUT_TOKENS:
        if tok in lowered:
            raise VeriSubnetV41SarifError(f"restricted token '{tok}' blocked in artifact_uri: {artifact_uri}")
    return artifact_uri


def validate_safe_scan_dir(raw_dir: str) -> pathlib.Path:
    if not isinstance(raw_dir, str) or not raw_dir.strip():
        raise VeriSubnetV41SarifError("--scan-dir must be a non-empty directory path")
    if raw_dir != raw_dir.strip():
        raise VeriSubnetV41SarifError("--scan-dir contains leading or trailing whitespace")
    if not raw_dir.isascii():
        raise VeriSubnetV41SarifError("--scan-dir must be pure ASCII")
    if "\x00" in raw_dir or "\n" in raw_dir or "\r" in raw_dir:
        raise VeriSubnetV41SarifError("--scan-dir contains forbidden control characters")
    collapsed = v41_aud.collapse_leading_slashes(raw_dir)
    if v41_aud.is_protected_system_path(collapsed):
        raise VeriSubnetV41SarifError("--scan-dir inside protected system prefix rejected")
    p = pathlib.Path(collapsed)
    if ".." in p.parts:
        raise VeriSubnetV41SarifError("--scan-dir traversal '..' rejected")
    try:
        v41_aud.check_no_symlink_components(p, "--scan-dir")
    except v41_aud.VeriSubnetV41AuditError as exc:
        raise VeriSubnetV41SarifError(str(exc)) from exc
    resolved = p.resolve()
    if v41_aud.is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV41SarifError("--scan-dir inside protected system prefix rejected")
    if not resolved.is_dir():
        raise VeriSubnetV41SarifError(f"--scan-dir is not an existing directory: {raw_dir}")
    for dp, dns, fns in os.walk(resolved, followlinks=False):
        dpath = pathlib.Path(dp)
        for dn in dns:
            sub = dpath / dn
            if stat.S_ISLNK(os.lstat(str(sub)).st_mode):
                raise VeriSubnetV41SarifError(f"symlink directory rejected inside --scan-dir: {sub.name}")
        for fn in fns:
            fp = dpath / fn
            if stat.S_ISLNK(os.lstat(str(fp)).st_mode):
                raise VeriSubnetV41SarifError(f"symlink file rejected inside --scan-dir: {fp.name}")
    return resolved


def build_v41_finney_77rule_sarif(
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
    artifact_uri: str = "benchmarks/finney_block_9803883_live_snapshot.json",
) -> Dict[str, Any]:
    artifact_uri = _validate_artifact_uri(artifact_uri)
    v40_doc = v40_sarif.build_v40_finney_72rule_sarif(
        snapshot_path, v28_delta_path, v29_report_path,
        v30_report, v31_report, v32_report, v33_report, v34_report, v35_report,
        v36_report, v37_report, v38_report, v39_report, v40_report,
        artifact_uri=artifact_uri,
    )
    v40_results = v40_doc["runs"][0]["results"]
    rules77 = build_v41_77rule_catalog()
    rule_idx = {str(r["id"]): idx for idx, r in enumerate(rules77)}

    results: List[Dict[str, Any]] = []
    for res in v40_results:
        copied = json.loads(json.dumps(res))
        copied["ruleIndex"] = rule_idx[str(copied["ruleId"])]
        results.append(copied)

    # Suite 1 (VS-V41-001): Finney concentrated high-TVL multi-mechanism weight targets
    for sub in v41_report["suite_1_mechanism_weights"]["finney_mechanism_weights_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_s = str(sub["subnet_tao_pool_tao_str"])
        top1_bps = int(sub["top1_share_bps"])
        line = 13100 + sn
        results.append({
            "ruleId": "VS-V41-001",
            "ruleIndex": rule_idx["VS-V41-001"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): concentrated high-TVL multi-mechanism weight target "
                    f"(TAO pool={tao_s} TAO, top1={top1_bps} bps) requires mecid domain-bound sig, <= 4 mechanism cap, "
                    "[100..720] rate-limit, <= 65535 u16 sum, and cross-mecid replay nonce (VS-V41-001)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V41-001", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-345", "netuid": sn},
        })

    # Suite 2 (VS-V41-002): Finney thin active-set serve_prometheus SSRF targets
    for sub in v41_report["suite_2_serve_prometheus"]["finney_serve_prometheus_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        act_n = int(sub["active_neurons"])
        top1_bps = int(sub["top1_share_bps"])
        line = 13200 + sn
        results.append({
            "ruleId": "VS-V41-002",
            "ruleIndex": rule_idx["VS-V41-002"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): thin active-set serve_prometheus SSRF target "
                    f"(active_neurons={act_n}, top1={top1_bps} bps) requires hotkey origin sig, global non-SSRF IP filtering, "
                    "port >= 1024, [50..720] cooldown, and <= 2 endpoints/IP Sybil cap (VS-V41-002)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V41-002", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-918", "netuid": sn},
        })

    # Suite 3 (VS-V41-003): Finney deep TAO-pool set_root_claim_type auto-swap targets
    for sub in v41_report["suite_3_root_claim_type"]["finney_root_claim_type_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_s = str(sub["subnet_tao_pool_tao_str"])
        line = 13300 + sn
        results.append({
            "ruleId": "VS-V41-003",
            "ruleIndex": rule_idx["VS-V41-003"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): deep TAO-pool set_root_claim_type target "
                    f"(TAO pool={tao_s} TAO) requires coldkey origin sig, <= 16 KeepSubnets cap, [360..7200]-block switch cooldown, "
                    "<= 200 bps auto-swap slippage cap, and active netuid validation (VS-V41-003)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V41-003", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-682", "netuid": sn},
        })

    # Suite 4 (VS-V41-004): Finney high-TVL CRv3 Drand write_pulse injection targets
    for sub in v41_report["suite_4_drand_write_pulse"]["finney_drand_write_pulse_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_s = str(sub["subnet_tao_pool_tao_str"])
        act_n = int(sub["active_neurons"])
        line = 13400 + sn
        results.append({
            "ruleId": "VS-V41-004",
            "ruleIndex": rule_idx["VS-V41-004"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): high-TVL CRv3 pallet_drand::write_pulse target "
                    f"(TAO pool={tao_s} TAO, active_neurons={act_n}) requires BLS12-381 sig verify, Quicknet chain hash lock, "
                    "monotonic round step, <= 2-step future skew cap, and >= 50 TAO relayer bond (VS-V41-004)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V41-004", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-347", "netuid": sn},
        })

    # Suite 5 (VS-V41-005): Finney high alpha_in moving_alpha EMA oracle targets
    for sub in v41_report["suite_5_subnet_moving_alpha"]["finney_moving_alpha_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_s = str(sub["subnet_tao_pool_tao_str"])
        ain_s = str(sub["subnet_alpha_in_tao_str"])
        line = 13500 + sn
        results.append({
            "ruleId": "VS-V41-005",
            "ruleIndex": rule_idx["VS-V41-005"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): high alpha_in subnet_moving_alpha EMA oracle target "
                    f"(TAO pool={tao_s} TAO, alpha_in={ain_s} alpha) requires governance sig, [50..500] bps EMA clamping, "
                    ">= 720-block update cooldown, and >= 10 TAO stake-limit slippage floor (VS-V41-005)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V41-005", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-285", "netuid": sn},
        })

    run_props = {
        "schema": "verisubnet_v41_finney_77rule_sarif_v1",
        "scope": "LOCAL_SIMULATION_BENCHMARK",
        "finney_block_number": v41_aud.FINNEY_T1_BLOCK_NUMBER,
        "finney_snapshot_sha256": v41_aud.FINNEY_T1_SNAPSHOT_SHA256,
        "v41_deterministic_core_sha256": str(v41_report["deterministic_core_sha256"]),
        "rules_count": len(rules77),
        "results_count": len(results),
        "v40_preserved_results": len(v40_results),
        "v41_added_results": len(results) - len(v40_results),
    }
    return _make_sarif_envelope(rules77, results, run_props)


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


def scan_subnet_directory_v41(scan_dir: pathlib.Path) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
    rules77 = build_v41_77rule_catalog()
    rule_idx = {str(r["id"]): i for i, r in enumerate(rules77)}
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
            raise VeriSubnetV41SarifError(f"syntax error in {rel_uri}: {exc}") from exc

        file_line_edits: Dict[int, str] = {}

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            defs = _extract_fn_defaults(node)

            # Rule 1: VS-V41-001 (set_mechanism_weights mecid isolation & bounds)
            if {
                "require_mecid_domain_bound_sig",
                "max_mechanism_id_bound",
                "min_mechanism_weight_rate_limit_blocks",
                "max_mechanism_weight_u16_sum",
                "enforce_cross_mecid_replay_nonce",
            }.issubset(defs.keys()):
                ds_n, ds_v = defs["require_mecid_domain_bound_sig"]
                mb_n, mb_v = defs["max_mechanism_id_bound"]
                rl_n, rl_v = defs["min_mechanism_weight_rate_limit_blocks"]
                us_n, us_v = defs["max_mechanism_weight_u16_sum"]
                rn_n, rn_v = defs["enforce_cross_mecid_replay_nonce"]
                bad = (
                    (ds_v is not True)
                    or (not _is_strict_int(mb_v) or mb_v <= 0 or mb_v > v41_aud.V41_MAX_MECHANISM_ID_BOUND)
                    or (not _is_strict_int(rl_v) or rl_v < v41_aud.V41_MIN_MECH_WEIGHT_RATE_LIMIT_BLOCKS or rl_v > v41_aud.V41_MAX_MECH_WEIGHT_RATE_LIMIT_BLOCKS)
                    or (not _is_strict_int(us_v) or us_v <= 0 or us_v > v41_aud.V41_MAX_MECH_WEIGHT_U16_SUM)
                    or (rn_v is not True)
                )
                if bad:
                    edit_map_rule: Dict[int, str] = {}
                    for aname, anode, safe_v in (
                        ("require_mecid_domain_bound_sig", ds_n, "True"),
                        ("max_mechanism_id_bound", mb_n, "4"),
                        ("min_mechanism_weight_rate_limit_blocks", rl_n, "100"),
                        ("max_mechanism_weight_u16_sum", us_n, "65535"),
                        ("enforce_cross_mecid_replay_nonce", rn_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce set_mechanism_weights mecid domain sig, <= 4 bound, [100..720] rate-limit, <= 65535 u16 sum, and cross-mecid replay nonce in {node.name} (VS-V41-001).",
                    )
                    results.append({
                        "ruleId": "VS-V41-001",
                        "ruleIndex": rule_idx["VS-V41-001"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` weakens set_mechanism_weights domain binding, mecid cap, cooldown, u16 sum, or cross-mechanism replay guard."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V41-001", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-345"},
                    })

            # Rule 2: VS-V41-002 (serve_prometheus SSRF & endpoint Sybil)
            if {
                "require_prometheus_hotkey_origin_sig",
                "reject_prometheus_private_loopback_ip",
                "min_prometheus_service_port",
                "min_prometheus_serve_cooldown_blocks",
                "max_prometheus_endpoints_per_ip",
            }.issubset(defs.keys()):
                hk_n, hk_v = defs["require_prometheus_hotkey_origin_sig"]
                ip_n, ip_v = defs["reject_prometheus_private_loopback_ip"]
                mp_n, mp_v = defs["min_prometheus_service_port"]
                mc_n, mc_v = defs["min_prometheus_serve_cooldown_blocks"]
                me_n, me_v = defs["max_prometheus_endpoints_per_ip"]
                bad = (
                    (hk_v is not True)
                    or (ip_v is not True)
                    or (not _is_strict_int(mp_v) or mp_v < v41_aud.V41_MIN_PROMETHEUS_PORT or mp_v > v41_aud.V41_MAX_PROMETHEUS_PORT)
                    or (not _is_strict_int(mc_v) or mc_v < v41_aud.V41_MIN_PROMETHEUS_COOLDOWN_BLOCKS or mc_v > v41_aud.V41_MAX_PROMETHEUS_COOLDOWN_BLOCKS)
                    or (not _is_strict_int(me_v) or me_v <= 0 or me_v > v41_aud.V41_MAX_PROMETHEUS_ENDPOINTS_PER_IP)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("require_prometheus_hotkey_origin_sig", hk_n, "True"),
                        ("reject_prometheus_private_loopback_ip", ip_n, "True"),
                        ("min_prometheus_service_port", mp_n, "1024"),
                        ("min_prometheus_serve_cooldown_blocks", mc_n, "50"),
                        ("max_prometheus_endpoints_per_ip", me_n, "1"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce serve_prometheus hotkey sig, private/loopback/metadata SSRF rejection, port >= 1024, >= 50-block cooldown, and <= 1 endpoint/IP cap in {node.name} (VS-V41-002).",
                    )
                    results.append({
                        "ruleId": "VS-V41-002",
                        "ruleIndex": rule_idx["VS-V41-002"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits spoofed Prometheus endpoints, private/metadata SSRF IPs, privileged ports, or single-IP Sybil storms."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V41-002", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-918"},
                    })

            # Rule 3: VS-V41-003 (set_root_claim_type Keep/Swap/KeepSubnets)
            if {
                "require_root_claim_type_coldkey_sig",
                "max_keep_subnets_cardinality",
                "min_root_claim_type_switch_cooldown_blocks",
                "max_root_auto_swap_slippage_bps",
                "enforce_keep_subnets_active_netuid_check",
            }.issubset(defs.keys()):
                ck_n, ck_v = defs["require_root_claim_type_coldkey_sig"]
                kc_n, kc_v = defs["max_keep_subnets_cardinality"]
                cd_n, cd_v = defs["min_root_claim_type_switch_cooldown_blocks"]
                sl_n, sl_v = defs["max_root_auto_swap_slippage_bps"]
                an_n, an_v = defs["enforce_keep_subnets_active_netuid_check"]
                bad = (
                    (ck_v is not True)
                    or (not _is_strict_int(kc_v) or kc_v <= 0 or kc_v > v41_aud.V41_MAX_KEEP_SUBNETS_CARDINALITY)
                    or (not _is_strict_int(cd_v) or cd_v < v41_aud.V41_MIN_ROOT_CLAIM_TYPE_COOLDOWN_BLOCKS or cd_v > v41_aud.V41_MAX_ROOT_CLAIM_TYPE_COOLDOWN_BLOCKS)
                    or (not _is_strict_int(sl_v) or sl_v <= 0 or sl_v > v41_aud.V41_MAX_ROOT_AUTO_SWAP_SLIPPAGE_BPS)
                    or (an_v is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("require_root_claim_type_coldkey_sig", ck_n, "True"),
                        ("max_keep_subnets_cardinality", kc_n, "16"),
                        ("min_root_claim_type_switch_cooldown_blocks", cd_n, "360"),
                        ("max_root_auto_swap_slippage_bps", sl_n, "200"),
                        ("enforce_keep_subnets_active_netuid_check", an_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce set_root_claim_type coldkey sig, <= 16 KeepSubnets cap, >= 360-block cooldown, <= 200 bps auto-swap slippage, and active netuid check in {node.name} (VS-V41-003).",
                    )
                    results.append({
                        "ruleId": "VS-V41-003",
                        "ruleIndex": rule_idx["VS-V41-003"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` weakens set_root_claim_type auth, KeepSubnets bloat bounds, switch cooldown, auto-swap slippage cap, or active netuid validation."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V41-003", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-682"},
                    })

            # Rule 4: VS-V41-004 (pallet_drand::write_pulse Quicknet BLS12-381)
            if {
                "require_write_pulse_bls12381_sig_verify",
                "enforce_write_pulse_quicknet_chain_hash",
                "enforce_write_pulse_monotonic_round_step",
                "max_write_pulse_round_skew_steps",
                "min_write_pulse_relayer_bond_rao",
            }.issubset(defs.keys()):
                bs_n, bs_v = defs["require_write_pulse_bls12381_sig_verify"]
                ch_n, ch_v = defs["enforce_write_pulse_quicknet_chain_hash"]
                mr_n, mr_v = defs["enforce_write_pulse_monotonic_round_step"]
                sk_n, sk_v = defs["max_write_pulse_round_skew_steps"]
                rb_n, rb_v = defs["min_write_pulse_relayer_bond_rao"]
                bad = (
                    (bs_v is not True)
                    or (ch_v is not True)
                    or (mr_v is not True)
                    or (not _is_strict_int(sk_v) or sk_v < 0 or sk_v > v41_aud.V41_MAX_WRITE_PULSE_ROUND_SKEW_STEPS)
                    or (not _is_strict_int(rb_v) or rb_v < v41_aud.V41_MIN_WRITE_PULSE_RELAYER_BOND_RAO)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("require_write_pulse_bls12381_sig_verify", bs_n, "True"),
                        ("enforce_write_pulse_quicknet_chain_hash", ch_n, "True"),
                        ("enforce_write_pulse_monotonic_round_step", mr_n, "True"),
                        ("max_write_pulse_round_skew_steps", sk_n, "2"),
                        ("min_write_pulse_relayer_bond_rao", rb_n, "50000000000"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce pallet_drand::write_pulse BLS12-381 verify, Quicknet chain hash, monotonic round step, <= 2-step skew cap, and >= 50 TAO bond in {node.name} (VS-V41-004).",
                    )
                    results.append({
                        "ruleId": "VS-V41-004",
                        "ruleIndex": rule_idx["VS-V41-004"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits forged Drand BLS12-381 pulses, rogue chain hashes, non-monotonic round rewinds, future-round early decrypt, or unbonded spam."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V41-004", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-347"},
                    })

            # Rule 5: VS-V41-005 (sudo_set_subnet_moving_alpha & set_stake_limit)
            if {
                "require_moving_alpha_governance_sig",
                "max_subnet_moving_alpha_bps",
                "min_subnet_moving_alpha_bps",
                "min_moving_alpha_update_cooldown_blocks",
                "enforce_stake_limit_slippage_floor_rao",
            }.issubset(defs.keys()):
                gs_n, gs_v = defs["require_moving_alpha_governance_sig"]
                mx_n, mx_v = defs["max_subnet_moving_alpha_bps"]
                mn_n, mn_v = defs["min_subnet_moving_alpha_bps"]
                cd_n, cd_v = defs["min_moving_alpha_update_cooldown_blocks"]
                fl_n, fl_v = defs["enforce_stake_limit_slippage_floor_rao"]
                bad = (
                    (gs_v is not True)
                    or (not _is_strict_int(mn_v) or mn_v < v41_aud.V41_MIN_SUBNET_MOVING_ALPHA_BPS or mn_v > v41_aud.V41_MAX_SUBNET_MOVING_ALPHA_BPS)
                    or (not _is_strict_int(mx_v) or mx_v > v41_aud.V41_MAX_SUBNET_MOVING_ALPHA_BPS or (_is_strict_int(mn_v) and mx_v < mn_v))
                    or (not _is_strict_int(cd_v) or cd_v < v41_aud.V41_MIN_MOVING_ALPHA_COOLDOWN_BLOCKS)
                    or (not _is_strict_int(fl_v) or fl_v < v41_aud.V41_MIN_STAKE_LIMIT_SLIPPAGE_FLOOR_RAO)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("require_moving_alpha_governance_sig", gs_n, "True"),
                        ("max_subnet_moving_alpha_bps", mx_n, "500"),
                        ("min_subnet_moving_alpha_bps", mn_n, "50"),
                        ("min_moving_alpha_update_cooldown_blocks", cd_n, "720"),
                        ("enforce_stake_limit_slippage_floor_rao", fl_n, "10000000000"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce sudo_set_subnet_moving_alpha governance sig, [50..500] bps EMA bounds, >= 720-block cooldown, and >= 10 TAO stake-limit floor in {node.name} (VS-V41-005).",
                    )
                    results.append({
                        "ruleId": "VS-V41-005",
                        "ruleIndex": rule_idx["VS-V41-005"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits unauthorized moving_alpha EMA oracle takeover, frozen-EMA lockouts, rapid retuning, or zero stake-limit floor."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V41-005", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-285"},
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
        "schema": "verisubnet_v41_static_autofix_77rule_sarif_v1",
        "rules_count": len(rules77),
        "results_count": len(results),
        "files_scanned": files_scanned,
        "files_patched": files_patched,
        "patch_hunks": hunks_emitted,
        "patch_sha256": hashlib.sha256(patch_text.encode("ascii")).hexdigest(),
    }
    sarif_doc = _make_sarif_envelope(rules77, results, run_props)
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


def validate_v41_sarif_doc(doc: Any, expected_rules: int = 77) -> Dict[str, Any]:
    if not isinstance(doc, Mapping):
        raise VeriSubnetV41SarifError("SARIF JSON root must be an object")
    if doc.get("version") != SARIF_VERSION or doc.get("$schema") != SARIF_SCHEMA_URI:
        raise VeriSubnetV41SarifError("SARIF version or $schema mismatch")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1 or not isinstance(runs[0], Mapping):
        raise VeriSubnetV41SarifError("SARIF must contain exactly 1 valid run object")
    run0 = runs[0]
    tool_obj = run0.get("tool")
    driver_obj = tool_obj.get("driver") if isinstance(tool_obj, Mapping) else None
    rules = driver_obj.get("rules") if isinstance(driver_obj, Mapping) else None
    if not isinstance(rules, list) or len(rules) != expected_rules:
        raise VeriSubnetV41SarifError(f"expected {expected_rules} SARIF rules, got {len(rules) if isinstance(rules, list) else 'invalid'}")
    rule_ids: Dict[str, int] = {}
    for idx, r in enumerate(rules):
        if not isinstance(r, Mapping):
            raise VeriSubnetV41SarifError(f"rule[{idx}] must be an object")
        rid = str(r.get("id", ""))
        if not rid or rid in rule_ids:
            raise VeriSubnetV41SarifError(f"duplicate or empty SARIF rule id: {rid}")
        props = r.get("properties", {})
        if not isinstance(props, Mapping):
            raise VeriSubnetV41SarifError(f"rule {rid} properties must be an object")
        if not CWE_RE.match(str(props.get("cwe", ""))):
            raise VeriSubnetV41SarifError(f"invalid CWE on rule {rid}")
        if not SEC_SEV_RE.match(str(props.get("security-severity", ""))):
            raise VeriSubnetV41SarifError(f"invalid security-severity on rule {rid}")
        huri = str(r.get("helpUri", ""))
        if not huri.endswith(f"#{rid.lower()}"):
            raise VeriSubnetV41SarifError(f"rule {rid} helpUri anchor mismatch: {huri}")
        rule_ids[rid] = idx

    results = run0.get("results")
    if not isinstance(results, list):
        raise VeriSubnetV41SarifError("SARIF results must be a list")
    sev_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    fixes_total = 0
    for i, res in enumerate(results):
        if not isinstance(res, Mapping):
            raise VeriSubnetV41SarifError(f"result[{i}] must be an object")
        rid = str(res.get("ruleId", ""))
        if rid not in rule_ids:
            raise VeriSubnetV41SarifError(f"result[{i}] unknown ruleId: {rid}")
        if res.get("ruleIndex") != rule_ids[rid]:
            raise VeriSubnetV41SarifError(f"result[{i}] ruleIndex mismatch for {rid}")
        pfp = res.get("partialFingerprints", {})
        fp = str(pfp.get("primaryLocationLineHash", "")) if isinstance(pfp, Mapping) else ""
        if not HEX64_RE.match(fp):
            raise VeriSubnetV41SarifError(f"result[{i}] invalid primaryLocationLineHash")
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
        "status": "VERISUBNET_V41_SARIF_VALID",
        "rules_count": len(rules),
        "results_count": len(results),
        "fixes_total": fixes_total,
        "severity_counts": sev_counts,
        "sarif_sha256": v41_aud.sha256_bytes(v41_aud.canonical_json_bytes(doc)),
    }


def compute_gate_exit(
    results: Sequence[Mapping[str, Any]],
    fail_on: str,
    rules: Optional[Sequence[Mapping[str, Any]]] = None,
) -> int:
    thresh = SEVERITY_RANK.get(fail_on.upper())
    if thresh is None:
        raise VeriSubnetV41SarifError(f"invalid --fail-on threshold: {fail_on}")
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
    p = FailClosedArgumentParser(description="VeriSubnet V4.1 77-Rule SARIF 2.1.0 & Static Patch Exporter")
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version and exit 0")
    p.add_argument("--export-finney-sarif", action=OnceStoreTrueAction, help="Export 77-rule Finney SARIF 2.1.0")
    p.add_argument("--scan-dir", action=OnceStoreAction, default=None, help="Static AST scan Bittensor subnet directory")
    p.add_argument("--validate-sarif", action=OnceStoreAction, default=None, help="Validate an OASIS SARIF v2.1.0 JSON file")
    p.add_argument("--snapshot", action=OnceStoreAction, default=str(v41_aud.DEFAULT_T1_SNAPSHOT_PATH), help="Pinned Finney T1 snapshot JSON")
    p.add_argument("--v28-delta", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v28_finney_delta_mev_report.json"), help="Committed V2.8 delta report JSON")
    p.add_argument("--v29-report", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v29_dtao_crv2_extrinsic_report.json"), help="Committed V2.9 report JSON")
    p.add_argument("--out-sarif", action=OnceStoreAction, default=None, help="Optional safe temp SARIF output path (outside stage root)")
    p.add_argument("--emit-patch", action=OnceStoreAction, default=None, help="Optional safe temp RFC unified-diff patch path (outside stage root)")
    p.add_argument("--fail-on", action=OnceStoreAction, default="none", help="Gate threshold: critical|high|moderate|low|none")
    p.add_argument("--artifact-uri", action=OnceStoreAction, default="benchmarks/finney_block_9803883_live_snapshot.json", help="Safe relative artifactLocation.uri")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        v41_aud.enforce_zero_paid_gpu_env()
        v41_aud.enforce_safe_tmp_env()
        args = build_parser().parse_args(argv)
        modes = sum(
            bool(x)
            for x in (args.version, args.export_finney_sarif, args.scan_dir is not None, args.validate_sarif is not None)
        )
        if modes != 1:
            raise VeriSubnetV41SarifError("exactly one mode required: --version, --export-finney-sarif, --scan-dir, or --validate-sarif")
        if args.fail_on.upper() not in SEVERITY_RANK:
            raise VeriSubnetV41SarifError(f"invalid --fail-on value: {args.fail_on}")
        if args.version:
            if args.out_sarif is not None or args.emit_patch is not None:
                raise VeriSubnetV41SarifError("--out-sarif/--emit-patch not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "rules": 77}, sort_keys=True))
            return 0

        out_sarif_p: Optional[pathlib.Path] = None
        if args.out_sarif is not None:
            try:
                out_sarif_p = v41_aud.validate_safe_output_path(args.out_sarif, forbidden_roots=[STAGE_ROOT], label="--out-sarif")
            except v41_aud.VeriSubnetV41AuditError as exc:
                raise VeriSubnetV41SarifError(str(exc)) from exc

        emit_patch_p: Optional[pathlib.Path] = None
        if args.emit_patch is not None:
            try:
                emit_patch_p = v41_aud.validate_safe_output_path(args.emit_patch, forbidden_roots=[STAGE_ROOT], label="--emit-patch")
            except v41_aud.VeriSubnetV41AuditError as exc:
                raise VeriSubnetV41SarifError(str(exc)) from exc

        if args.validate_sarif is not None:
            if out_sarif_p or emit_patch_p:
                raise VeriSubnetV41SarifError("--out-sarif/--emit-patch not allowed with --validate-sarif")
            sp = v41_aud.validate_safe_input_file(args.validate_sarif, label="--validate-sarif")
            doc = json.loads(sp.read_text(encoding="ascii"))
            val = validate_v41_sarif_doc(doc, expected_rules=77)
            print(v41_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        if args.export_finney_sarif:
            if emit_patch_p:
                raise VeriSubnetV41SarifError("--emit-patch is only valid with --scan-dir")
            safe_uri = _validate_artifact_uri(args.artifact_uri)
            snap_p = v41_aud.validate_safe_input_file(args.snapshot, label="--snapshot")
            v28_p = v41_aud.validate_safe_input_file(args.v28_delta, label="--v28-delta")
            v29_p = v41_aud.validate_safe_input_file(args.v29_report, label="--v29-report")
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
            sarif_doc = build_v41_finney_77rule_sarif(
                snap_p, v28_p, v29_p,
                v30_rep, v31_rep, v32_rep, v33_rep, v34_rep, v35_rep,
                v36_rep, v37_rep, v38_rep, v39_rep, v40_rep, v41_rep,
                artifact_uri=safe_uri,
            )
            val = validate_v41_sarif_doc(sarif_doc, expected_rules=77)
            sarif_txt = v41_aud.canonical_json_bytes(sarif_doc).decode("ascii")
            if out_sarif_p is not None:
                v41_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
            print(v41_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = sarif_doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        # --scan-dir mode
        sdir = validate_safe_scan_dir(args.scan_dir)
        sarif_doc, patch_text, meta = scan_subnet_directory_v41(sdir)
        val = validate_v41_sarif_doc(sarif_doc, expected_rules=77)
        sarif_txt = v41_aud.canonical_json_bytes(sarif_doc).decode("ascii")
        if out_sarif_p is not None:
            v41_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
        if emit_patch_p is not None:
            v41_aud.atomic_write_ascii(emit_patch_p, patch_text, label="--emit-patch")
        out_obj = dict(meta)
        out_obj["sarif_validation"] = val
        print(v41_aud.canonical_json_bytes(out_obj).decode("ascii").strip())
        run0 = sarif_doc["runs"][0]
        return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])
    except (
        VeriSubnetV41SarifError,
        v41_aud.VeriSubnetV41AuditError,
        v40_aud.VeriSubnetV40AuditError,
        v40_sarif.VeriSubnetV40SarifError,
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
        print(f"VERISUBNET_V41_SARIF_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
