#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V3.9 -- 67-Rule OASIS SARIF v2.1.0 Code Scanning Exporter,
Pure-AST Static Bittensor MevShield (submit_encrypted), dTAO Concentrated Liquidity CLMM
(add_liquidity / modify_position / remove_liquidity), associate_evm_key (EIP-712 + chain_id 964),
set_coldkey_auto_stake_hotkey / unstake_all_alpha, and start_call / serving_rate_limit /
weights_set_rate_limit Scanner (SARIF results[].fixes[]) & Deterministic RFC Unified-Diff
`--emit-patch` Generator.

Extends the sealed V2.6..V3.8 62-rule catalog to 67 rules (300+ Finney Findings Milestone!) with 5 zero-overlap rules:
  - VS-V39-001 (CRITICAL, 9.6, CWE-327): MevShield submit_encrypted NextKey Epoch, AEAD Tag, Payload Cap & Reveal Lag Bypass
  - VS-V39-002 (CRITICAL, 9.5, CWE-682): dTAO CLMM add/modify/remove_liquidity Tick Order, Zero-Liquidity Fee & Reserve Bypass
  - VS-V39-003 (CRITICAL, 9.6, CWE-345): associate_evm_key EIP-712 Domain, Chain-ID 964, H160 Low-S & Silent-Overwrite Bypass
  - VS-V39-004 (CRITICAL, 9.4, CWE-284): set_coldkey_auto_stake_hotkey & unstake_all_alpha Origin, Slippage & Drift Bypass
  - VS-V39-005 (HIGH, 8.8, CWE-770): start_call Owner/Warmup/Once Guard, serving_rate_limit & weights_set_rate_limit Bypass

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

TOOL_NAME = "verisubnet-v39-sarif-and-patch-exporter"
TOOL_VERSION = "3.9.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPO_INFO_URI = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
DOCS_BASE_URI = f"{REPO_INFO_URI}/blob/main/README_V39_MEVSHIELD_CLMM_EVMASSOC_AUTOSTAKE_RATELIMIT.md"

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


v30_aud = _load_sibling_tool("verisubnet_v30_aud_for_v39", "verisubnet_v30_gov_slippage_epistula_auditor.py")
v31_aud = _load_sibling_tool("verisubnet_v31_aud_for_v39", "verisubnet_v31_dtao_amm_and_extrinsic_auditor.py")
v32_aud = _load_sibling_tool("verisubnet_v32_aud_for_v39", "verisubnet_v32_hotkey_childkey_dereg_auditor.py")
v33_aud = _load_sibling_tool("verisubnet_v33_aud_for_v39", "verisubnet_v33_crv3_senate_proxy_wcopy_auditor.py")
v34_aud = _load_sibling_tool("verisubnet_v34_aud_for_v39", "verisubnet_v34_dtao_and_emissions_auditor.py")
v35_aud = _load_sibling_tool("verisubnet_v35_aud_for_v39", "verisubnet_v35_immunity_axon_and_take_auditor.py")
v36_aud = _load_sibling_tool("verisubnet_v36_aud_for_v39", "verisubnet_v36_evm_synapse_batch_lease_vpermit_auditor.py")
v37_aud = _load_sibling_tool("verisubnet_v37_aud_for_v39", "verisubnet_v37_taoflow_root_prune_swap_msig_auditor.py")
v38_aud = _load_sibling_tool("verisubnet_v38_aud_for_v39", "verisubnet_v38_xstake_pow_dissolve_hyper_evm_auditor.py")
v38_sarif = _load_sibling_tool("verisubnet_v38_sarif_for_v39", "verisubnet_v38_sarif_and_patch_exporter.py")
v39_aud = _load_sibling_tool("verisubnet_v39_aud_for_sarif", "verisubnet_v39_mevshield_clmm_evmassoc_autostake_ratelimit_auditor.py")


class VeriSubnetV39SarifError(ValueError):
    """Fail-closed V3.9 SARIF/patch exporter error (CLI exit 2)."""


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
            raise VeriSubnetV39SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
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
            raise VeriSubnetV39SarifError(f"duplicate CLI option rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise VeriSubnetV39SarifError(message)


def build_v39_67rule_catalog() -> List[Dict[str, Any]]:
    base62 = v38_sarif.build_v38_62rule_catalog()
    rules: List[Dict[str, Any]] = []
    for r in base62:
        copied = json.loads(json.dumps(r))
        rid = str(copied["id"])
        copied["helpUri"] = f"{DOCS_BASE_URI}#{rid.lower()}"
        rules.append(copied)

    new_v39_rules: List[Dict[str, Any]] = [
        {
            "id": "VS-V39-001",
            "name": "MevShieldSubmitEncryptedNextBlockRevealAndPayloadIntegrityBypass",
            "shortDescription": {"text": "MevShield submit_encrypted omits NextKey epoch binding, AEAD ciphertext tag, <= 16384B cap, commitment dedup, or <= 2-block reveal lag."},
            "fullDescription": {
                "text": "Detects Bittensor Subtensor MevShield (mev_shield / submit_encrypted) handlers vulnerable to stale NextKey epoch leaks, unauthenticated ciphertext tampering bypassing AEAD tags, oversized > 16,384-byte block n+1 decryption queue DoS, duplicate commitment replays, or unbounded multi-block reveal holdback, plus high-TVL Finney MEV targets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v39-001",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.6",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-327", "bittensor", "mev-shield", "submit-encrypted"],
                "cwe": "CWE-327",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V39-002",
            "name": "DtaoClmmTickOrderZeroLiquidityFeeAndPositionAccountingBypass",
            "shortDescription": {"text": "dTAO CLMM add/modify/remove_liquidity omits strict tick_low < tick_high, tick-spacing alignment, zero-liquidity fee rejection, >= 0.1 TAO floor, or 0-rao reserve conservation."},
            "fullDescription": {
                "text": "Detects Bittensor dTAO Concentrated Liquidity (add_liquidity, modify_position, remove_liquidity) handlers vulnerable to inverted tick_low >= tick_high infinite-mint exploits, misaligned tick spacing corrupting initialized tick bitmaps, zero-liquidity phantom fee-collection drains, sub-0.1 TAO dust position DoS, or reserve accounting drift, plus deep-LP Finney subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v39-002",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.5",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-682", "bittensor", "dtao-clmm", "add-liquidity"],
                "cwe": "CWE-682",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V39-003",
            "name": "AssociateEvmKeyEip712ChainId964NonceAndBindingOverwriteBypass",
            "shortDescription": {"text": "associate_evm_key omits EIP-712 domain separator, Subtensor chain_id 964/945, H160 low-S ownership proof, block expiry, or silent-overwrite lock."},
            "fullDescription": {
                "text": "Detects Bittensor Subtensor associate_evm_key handlers vulnerable to cross-chain EIP-712 signature replays (non-964/945 chain IDs), unverified or malleable high-S secp256k1 H160 ownership proofs, expired block signatures, or silent overwrite hijacks of existing hotkey <-> H160 bindings, plus high-stake Finney subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v39-003",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.6",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-345", "bittensor", "associate-evm-key", "eip-712"],
                "cwe": "CWE-345",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V39-004",
            "name": "ColdkeyAutoStakeHotkeyAndUnstakeAllAlphaSlippageAuthBypass",
            "shortDescription": {"text": "set_coldkey_auto_stake_hotkey / unstake_all_alpha omits coldkey origin sig, registered hotkey check, <= 250 bps impact guard, or 0-rao conservation."},
            "fullDescription": {
                "text": "Detects Bittensor Subtensor set_coldkey_auto_stake_hotkey and unstake_all_alpha handlers vulnerable to unauthorized third-party auto-stake hotkey hijacks, emission routing to unregistered hotkeys, unbounded > 250 bps mass unstake_all_alpha sandwich drains, or cross-subnet rao accounting drift, plus concentrated Finney subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v39-004",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "9.4",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-284", "bittensor", "auto-stake-hotkey", "unstake-all-alpha"],
                "cwe": "CWE-284",
                "verisubnet_severity": "CRITICAL",
            },
        },
        {
            "id": "VS-V39-005",
            "name": "StartCallServingRateLimitAndWeightsSetRateLimitBypass",
            "shortDescription": {"text": "start_call / serving_rate_limit / weights_set_rate_limit omits owner sig, >= 360 warmup, [50..1440] serving cap, [100..720] weights cap, or once-only lock."},
            "fullDescription": {
                "text": "Detects Bittensor Subtensor start_call, serving_rate_limit, and weights_set_rate_limit controllers vulnerable to unauthorized or zero-warmup premature subnet activation, collapsed 0-block serve_axon state-bloat spam, collapsed 0-block weight-flipping DoS, or duplicate start_call replay resets, plus non-standard tempo or low-active Finney subnets."
            },
            "helpUri": f"{DOCS_BASE_URI}#vs-v39-005",
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "security-severity": "8.8",
                "precision": "high",
                "tags": ["security", "external/cwe/cwe-770", "bittensor", "start-call", "serving-rate-limit", "weights-set-rate-limit"],
                "cwe": "CWE-770",
                "verisubnet_severity": "HIGH",
            },
        },
    ]
    rules.extend(new_v39_rules)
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
        raise VeriSubnetV39SarifError("artifact_uri must be a non-empty relative ASCII path")
    if "\x00" in artifact_uri or "\n" in artifact_uri or "\r" in artifact_uri:
        raise VeriSubnetV39SarifError("artifact_uri contains forbidden control characters")
    if not artifact_uri.isascii():
        raise VeriSubnetV39SarifError("artifact_uri must be pure ASCII")
    if artifact_uri.startswith(("/", "\\")) or ":" in artifact_uri or "\\" in artifact_uri:
        raise VeriSubnetV39SarifError(f"artifact_uri must be a relative POSIX path: {artifact_uri}")
    parts = artifact_uri.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise VeriSubnetV39SarifError(f"unsafe path segment in artifact_uri: {artifact_uri}")
    lowered = artifact_uri.lower()
    for tok in v39_aud.RESTRICTED_OUTPUT_TOKENS:
        if tok in lowered:
            raise VeriSubnetV39SarifError(f"restricted token '{tok}' blocked in artifact_uri: {artifact_uri}")
    return artifact_uri


def validate_safe_scan_dir(raw_dir: str) -> pathlib.Path:
    if not isinstance(raw_dir, str) or not raw_dir.strip():
        raise VeriSubnetV39SarifError("--scan-dir must be a non-empty directory path")
    if raw_dir != raw_dir.strip():
        raise VeriSubnetV39SarifError("--scan-dir contains leading or trailing whitespace")
    if not raw_dir.isascii():
        raise VeriSubnetV39SarifError("--scan-dir must be pure ASCII")
    if "\x00" in raw_dir or "\n" in raw_dir or "\r" in raw_dir:
        raise VeriSubnetV39SarifError("--scan-dir contains forbidden control characters")
    collapsed = v39_aud.collapse_leading_slashes(raw_dir)
    if v39_aud.is_protected_system_path(collapsed):
        raise VeriSubnetV39SarifError("--scan-dir inside protected system prefix rejected")
    p = pathlib.Path(collapsed)
    if ".." in p.parts:
        raise VeriSubnetV39SarifError("--scan-dir traversal '..' rejected")
    try:
        v39_aud.check_no_symlink_components(p, "--scan-dir")
    except v39_aud.VeriSubnetV39AuditError as exc:
        raise VeriSubnetV39SarifError(str(exc)) from exc
    resolved = p.resolve()
    if v39_aud.is_protected_system_path(resolved.as_posix()):
        raise VeriSubnetV39SarifError("--scan-dir inside protected system prefix rejected")
    if not resolved.is_dir():
        raise VeriSubnetV39SarifError(f"--scan-dir is not an existing directory: {raw_dir}")
    for dp, dns, fns in os.walk(resolved, followlinks=False):
        dpath = pathlib.Path(dp)
        for dn in dns:
            sub = dpath / dn
            if stat.S_ISLNK(os.lstat(str(sub)).st_mode):
                raise VeriSubnetV39SarifError(f"symlink directory rejected inside --scan-dir: {sub.name}")
        for fn in fns:
            fp = dpath / fn
            if stat.S_ISLNK(os.lstat(str(fp)).st_mode):
                raise VeriSubnetV39SarifError(f"symlink file rejected inside --scan-dir: {fp.name}")
    return resolved


def build_v39_finney_67rule_sarif(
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
    artifact_uri: str = "benchmarks/finney_block_9803883_live_snapshot.json",
) -> Dict[str, Any]:
    artifact_uri = _validate_artifact_uri(artifact_uri)
    v38_doc = v38_sarif.build_v38_finney_62rule_sarif(
        snapshot_path, v28_delta_path, v29_report_path,
        v30_report, v31_report, v32_report, v33_report, v34_report, v35_report, v36_report, v37_report, v38_report,
        artifact_uri=artifact_uri,
    )
    v38_results = v38_doc["runs"][0]["results"]
    rules67 = build_v39_67rule_catalog()
    rule_idx = {str(r["id"]): idx for idx, r in enumerate(rules67)}

    results: List[Dict[str, Any]] = []
    for res in v38_results:
        copied = json.loads(json.dumps(res))
        copied["ruleIndex"] = rule_idx[str(copied["ruleId"])]
        results.append(copied)

    # Suite 1 (VS-V39-001): Finney MevShield high-TVL encrypted orderflow targets
    for sub in v39_report["suite_1_mev_shield_encrypted"]["finney_mev_shield_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_s = str(sub["subnet_tao_pool_tao_str"])
        ain_s = str(sub["subnet_alpha_in_tao_str"])
        line = 11100 + sn
        results.append({
            "ruleId": "VS-V39-001",
            "ruleIndex": rule_idx["VS-V39-001"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): high-TVL MevShield orderflow target "
                    f"(TAO pool={tao_s} TAO, alpha_in={ain_s} alpha) requires strict NextKey epoch binding, "
                    "AEAD ciphertext tag, <= 16384B payload cap, commitment dedup, and <= 2-block reveal lag (VS-V39-001)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V39-001", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-327", "netuid": sn},
        })

    # Suite 2 (VS-V39-002): Finney deep dTAO Concentrated Liquidity CLMM targets
    for sub in v39_report["suite_2_dtao_clmm_liquidity"]["finney_clmm_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_s = str(sub["subnet_tao_pool_tao_str"])
        aout_s = str(sub["subnet_alpha_out_tao_str"])
        line = 11200 + sn
        results.append({
            "ruleId": "VS-V39-002",
            "ruleIndex": rule_idx["VS-V39-002"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): deep dTAO CLMM liquidity target "
                    f"(TAO pool={tao_s} TAO, alpha_out={aout_s} alpha) requires strict tick_low < tick_high, "
                    "tick-spacing alignment, zero-liquidity fee rejection, >= 0.1 TAO floor, and 0-rao conservation (VS-V39-002)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V39-002", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-682", "netuid": sn},
        })

    # Suite 3 (VS-V39-003): Finney high-stake associate_evm_key EIP-712 targets
    for sub in v39_report["suite_3_associate_evm_key_eip712"]["finney_associate_evm_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tao_s = str(sub["subnet_tao_pool_tao_str"])
        line = 11300 + sn
        results.append({
            "ruleId": "VS-V39-003",
            "ruleIndex": rule_idx["VS-V39-003"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): high-stake associate_evm_key target "
                    f"(TAO pool={tao_s} TAO) requires EIP-712 domain separator, Subtensor chain_id 964/945, "
                    "H160 low-S ownership proof, block expiry, and silent-overwrite rejection (VS-V39-003)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V39-003", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-345", "netuid": sn},
        })

    # Suite 4 (VS-V39-004): Finney concentrated auto-stake & unstake_all_alpha targets
    for sub in v39_report["suite_4_auto_stake_and_unstake_all"]["finney_autostake_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        top1_bps = int(sub["top1_share_bps"])
        tao_s = str(sub["subnet_tao_pool_tao_str"])
        line = 11400 + sn
        results.append({
            "ruleId": "VS-V39-004",
            "ruleIndex": rule_idx["VS-V39-004"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): concentrated auto-stake / unstake_all_alpha target "
                    f"(top1={top1_bps} bps, TAO pool={tao_s} TAO) requires coldkey origin sig, registered hotkey check, "
                    "<= 250 bps unstake_all_alpha impact cap, and 0-rao conservation (VS-V39-004)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V39-004", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-284", "netuid": sn},
        })

    # Suite 5 (VS-V39-005): Finney non-standard tempo / low-active start_call & rate-limit targets
    for sub in v39_report["suite_5_start_call_and_rate_limits"]["finney_ratelimit_exposed_subnets"]:
        sn = int(sub["netuid"])
        name = str(sub["name"])
        tempo = int(sub["tempo_blocks"])
        act_n = int(sub["active_neurons"])
        line = 11500 + sn
        results.append({
            "ruleId": "VS-V39-005",
            "ruleIndex": rule_idx["VS-V39-005"],
            "level": "error",
            "message": {
                "text": (
                    f"Finney Block #9,803,883 SN{sn} ({name}): start_call & rate-limit exposure "
                    f"(tempo={tempo} blocks, active_neurons={act_n}) requires owner sig, >= 360 warmup, "
                    "[50..1440] serving_rate_limit, [100..720] weights_set_rate_limit, and irreversible once-only lock (VS-V39-005)."
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": line, "startColumn": 1}}}],
            "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V39-005", artifact_uri, line, f"sn{sn}")},
            "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-770", "netuid": sn},
        })

    run_props = {
        "schema": "verisubnet_v39_finney_67rule_sarif_v1",
        "scope": "LOCAL_SIMULATION_BENCHMARK",
        "finney_block_number": v39_aud.FINNEY_T1_BLOCK_NUMBER,
        "finney_snapshot_sha256": v39_aud.FINNEY_T1_SNAPSHOT_SHA256,
        "v39_deterministic_core_sha256": str(v39_report["deterministic_core_sha256"]),
        "rules_count": len(rules67),
        "results_count": len(results),
        "v38_preserved_results": len(v38_results),
        "v39_added_results": len(results) - len(v38_results),
    }
    return _make_sarif_envelope(rules67, results, run_props)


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


def scan_subnet_directory_v39(scan_dir: pathlib.Path) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
    rules67 = build_v39_67rule_catalog()
    rule_idx = {str(r["id"]): i for i, r in enumerate(rules67)}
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
            raise VeriSubnetV39SarifError(f"syntax error in {rel_uri}: {exc}") from exc

        file_line_edits: Dict[int, str] = {}

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            defs = _extract_fn_defaults(node)

            # Rule 1: VS-V39-001 (MevShield submit_encrypted)
            if {
                "require_mev_shield_next_key_epoch_binding",
                "enforce_mev_shield_ciphertext_aead_tag",
                "max_mev_shield_encrypted_payload_bytes",
                "enforce_mev_shield_commitment_hash_dedup",
                "max_mev_shield_reveal_lag_blocks",
            }.issubset(defs.keys()):
                ep_n, ep_v = defs["require_mev_shield_next_key_epoch_binding"]
                ae_n, ae_v = defs["enforce_mev_shield_ciphertext_aead_tag"]
                mb_n, mb_v = defs["max_mev_shield_encrypted_payload_bytes"]
                dd_n, dd_v = defs["enforce_mev_shield_commitment_hash_dedup"]
                rl_n, rl_v = defs["max_mev_shield_reveal_lag_blocks"]
                bad = (
                    (ep_v is not True)
                    or (ae_v is not True)
                    or (not _is_strict_int(mb_v) or mb_v <= 0 or mb_v > v39_aud.V39_MAX_MEV_SHIELD_PAYLOAD_BYTES)
                    or (dd_v is not True)
                    or (not _is_strict_int(rl_v) or rl_v <= 0 or rl_v > v39_aud.V39_MAX_MEV_SHIELD_REVEAL_LAG_BLOCKS)
                )
                if bad:
                    edit_map_rule: Dict[int, str] = {}
                    for aname, anode, safe_v in (
                        ("require_mev_shield_next_key_epoch_binding", ep_n, "True"),
                        ("enforce_mev_shield_ciphertext_aead_tag", ae_n, "True"),
                        ("max_mev_shield_encrypted_payload_bytes", mb_n, "16384"),
                        ("enforce_mev_shield_commitment_hash_dedup", dd_n, "True"),
                        ("max_mev_shield_reveal_lag_blocks", rl_n, "1"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce MevShield NextKey epoch binding, AEAD ciphertext tag, <= 16384B cap, commitment dedup, and 1-block reveal lag in {node.name} (VS-V39-001).",
                    )
                    results.append({
                        "ruleId": "VS-V39-001",
                        "ruleIndex": rule_idx["VS-V39-001"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` weakens MevShield NextKey epoch binding, AEAD tag integrity, payload cap, commitment dedup, or reveal lag."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V39-001", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-327"},
                    })

            # Rule 2: VS-V39-002 (dTAO Concentrated Liquidity CLMM)
            if {
                "enforce_clmm_strict_tick_low_lt_high",
                "enforce_clmm_tick_spacing_alignment",
                "reject_clmm_zero_liquidity_fee_claim",
                "min_clmm_position_liquidity_rao",
                "enforce_clmm_position_reserve_conservation",
            }.issubset(defs.keys()):
                to_n, to_v = defs["enforce_clmm_strict_tick_low_lt_high"]
                ts_n, ts_v = defs["enforce_clmm_tick_spacing_alignment"]
                zl_n, zl_v = defs["reject_clmm_zero_liquidity_fee_claim"]
                ml_n, ml_v = defs["min_clmm_position_liquidity_rao"]
                rc_n, rc_v = defs["enforce_clmm_position_reserve_conservation"]
                bad = (
                    (to_v is not True)
                    or (ts_v is not True)
                    or (zl_v is not True)
                    or (not _is_strict_int(ml_v) or ml_v < v39_aud.V39_CLMM_MIN_LIQUIDITY_RAO)
                    or (rc_v is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("enforce_clmm_strict_tick_low_lt_high", to_n, "True"),
                        ("enforce_clmm_tick_spacing_alignment", ts_n, "True"),
                        ("reject_clmm_zero_liquidity_fee_claim", zl_n, "True"),
                        ("min_clmm_position_liquidity_rao", ml_n, "100000000"),
                        ("enforce_clmm_position_reserve_conservation", rc_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce strict tick_low < tick_high, tick-spacing alignment, zero-liquidity fee rejection, >= 0.1 TAO floor, and 0-rao reserve conservation in {node.name} (VS-V39-002).",
                    )
                    results.append({
                        "ruleId": "VS-V39-002",
                        "ruleIndex": rule_idx["VS-V39-002"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits inverted dTAO CLMM ticks, misaligned spacing, zero-liquidity fee drains, dust positions, or reserve drift."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V39-002", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-682"},
                    })

            # Rule 3: VS-V39-003 (associate_evm_key EIP-712 + chain_id 964)
            if {
                "enforce_associate_evm_key_eip712_domain",
                "associate_evm_key_chain_id",
                "require_associate_evm_key_h160_sig_proof",
                "enforce_associate_evm_key_block_expiry",
                "reject_associate_evm_key_silent_overwrite",
            }.issubset(defs.keys()):
                ed_n, ed_v = defs["enforce_associate_evm_key_eip712_domain"]
                ci_n, ci_v = defs["associate_evm_key_chain_id"]
                sp_n, sp_v = defs["require_associate_evm_key_h160_sig_proof"]
                be_n, be_v = defs["enforce_associate_evm_key_block_expiry"]
                so_n, so_v = defs["reject_associate_evm_key_silent_overwrite"]
                bad = (
                    (ed_v is not True)
                    or (not _is_strict_int(ci_v) or ci_v not in v39_aud.ALLOWED_ASSOCIATE_EVM_CHAIN_IDS)
                    or (sp_v is not True)
                    or (be_v is not True)
                    or (so_v is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("enforce_associate_evm_key_eip712_domain", ed_n, "True"),
                        ("associate_evm_key_chain_id", ci_n, "964"),
                        ("require_associate_evm_key_h160_sig_proof", sp_n, "True"),
                        ("enforce_associate_evm_key_block_expiry", be_n, "True"),
                        ("reject_associate_evm_key_silent_overwrite", so_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce EIP-712 domain separator, Subtensor chain_id 964, H160 low-S ownership proof, block expiry, and silent-overwrite rejection in {node.name} (VS-V39-003).",
                    )
                    results.append({
                        "ruleId": "VS-V39-003",
                        "ruleIndex": rule_idx["VS-V39-003"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits cross-chain EIP-712 replay, unverified H160 proofs, expired signatures, or silent associate_evm_key overwrites."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V39-003", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-345"},
                    })

            # Rule 4: VS-V39-004 (set_coldkey_auto_stake_hotkey & unstake_all_alpha)
            if {
                "require_auto_stake_coldkey_origin_sig",
                "enforce_auto_stake_registered_hotkey_check",
                "enforce_unstake_all_alpha_slippage_guard",
                "max_unstake_all_alpha_impact_bps",
                "enforce_unstake_all_alpha_zero_drift_rao",
            }.issubset(defs.keys()):
                os_n, os_v = defs["require_auto_stake_coldkey_origin_sig"]
                rh_n, rh_v = defs["enforce_auto_stake_registered_hotkey_check"]
                sg_n, sg_v = defs["enforce_unstake_all_alpha_slippage_guard"]
                mi_n, mi_v = defs["max_unstake_all_alpha_impact_bps"]
                zd_n, zd_v = defs["enforce_unstake_all_alpha_zero_drift_rao"]
                bad = (
                    (os_v is not True)
                    or (rh_v is not True)
                    or (sg_v is not True)
                    or (not _is_strict_int(mi_v) or mi_v <= 0 or mi_v > v39_aud.V39_MAX_UNSTAKE_ALL_IMPACT_BPS)
                    or (zd_v is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("require_auto_stake_coldkey_origin_sig", os_n, "True"),
                        ("enforce_auto_stake_registered_hotkey_check", rh_n, "True"),
                        ("enforce_unstake_all_alpha_slippage_guard", sg_n, "True"),
                        ("max_unstake_all_alpha_impact_bps", mi_n, "250"),
                        ("enforce_unstake_all_alpha_zero_drift_rao", zd_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce coldkey origin sig, registered hotkey check, <= 250 bps unstake_all_alpha impact cap, and 0-rao conservation in {node.name} (VS-V39-004).",
                    )
                    results.append({
                        "ruleId": "VS-V39-004",
                        "ruleIndex": rule_idx["VS-V39-004"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits unauthorized auto-stake redirects, unregistered hotkey routing, or unbounded unstake_all_alpha slippage."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V39-004", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "CRITICAL", "cwe": "CWE-284"},
                    })

            # Rule 5: VS-V39-005 (start_call, serving_rate_limit & weights_set_rate_limit)
            if {
                "require_start_call_subnet_owner_sig",
                "min_start_call_warmup_blocks",
                "min_serving_rate_limit_blocks",
                "min_weights_set_rate_limit_blocks",
                "enforce_start_call_irreversible_once_guard",
            }.issubset(defs.keys()):
                ow_n, ow_v = defs["require_start_call_subnet_owner_sig"]
                wm_n, wm_v = defs["min_start_call_warmup_blocks"]
                sr_n, sr_v = defs["min_serving_rate_limit_blocks"]
                wr_n, wr_v = defs["min_weights_set_rate_limit_blocks"]
                io_n, io_v = defs["enforce_start_call_irreversible_once_guard"]
                bad = (
                    (ow_v is not True)
                    or (not _is_strict_int(wm_v) or wm_v < v39_aud.V39_MIN_START_CALL_WARMUP_BLOCKS)
                    or (not _is_strict_int(sr_v) or sr_v < v39_aud.V39_MIN_SERVING_RATE_LIMIT_BLOCKS or sr_v > v39_aud.V39_MAX_SERVING_RATE_LIMIT_BLOCKS)
                    or (not _is_strict_int(wr_v) or wr_v < v39_aud.V39_MIN_WEIGHTS_SET_RATE_LIMIT_BLOCKS or wr_v > v39_aud.V39_MAX_WEIGHTS_SET_RATE_LIMIT_BLOCKS)
                    or (io_v is not True)
                )
                if bad:
                    edit_map_rule = {}
                    for aname, anode, safe_v in (
                        ("require_start_call_subnet_owner_sig", ow_n, "True"),
                        ("min_start_call_warmup_blocks", wm_n, "360"),
                        ("min_serving_rate_limit_blocks", sr_n, "50"),
                        ("min_weights_set_rate_limit_blocks", wr_n, "100"),
                        ("enforce_start_call_irreversible_once_guard", io_n, "True"),
                    ):
                        ln, patched = _patch_named_default(lines, file_line_edits, aname, anode, safe_v, allow_bool=True)
                        edit_map_rule[ln] = patched
                    s_ln, e_ln, new_blk = _build_line_replacement(lines, list(edit_map_rule.items()))
                    fix = _make_line_range_fix(
                        rel_uri, s_ln, e_ln, lines, new_blk,
                        f"Enforce start_call owner sig, >= 360-block warmup, [50..1440] serving_rate_limit, [100..720] weights_set_rate_limit, and irreversible once-only lock in {node.name} (VS-V39-005).",
                    )
                    results.append({
                        "ruleId": "VS-V39-005",
                        "ruleIndex": rule_idx["VS-V39-005"],
                        "level": "error",
                        "message": {"text": f"Function `{node.name}` permits premature start_call activation, collapsed serving/weights rate limits, or duplicate start_call replay."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel_uri}, "region": {"startLine": s_ln, "startColumn": 1}}}],
                        "partialFingerprints": {"primaryLocationLineHash": _make_fingerprint("VS-V39-005", rel_uri, s_ln, node.name)},
                        "fixes": [fix],
                        "properties": {"verisubnet_severity": "HIGH", "cwe": "CWE-770"},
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
        "schema": "verisubnet_v39_static_autofix_67rule_sarif_v1",
        "rules_count": len(rules67),
        "results_count": len(results),
        "files_scanned": files_scanned,
        "files_patched": files_patched,
        "patch_hunks": hunks_emitted,
        "patch_sha256": hashlib.sha256(patch_text.encode("ascii")).hexdigest(),
    }
    sarif_doc = _make_sarif_envelope(rules67, results, run_props)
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


def validate_v39_sarif_doc(doc: Any, expected_rules: int = 67) -> Dict[str, Any]:
    if not isinstance(doc, Mapping):
        raise VeriSubnetV39SarifError("SARIF JSON root must be an object")
    if doc.get("version") != SARIF_VERSION or doc.get("$schema") != SARIF_SCHEMA_URI:
        raise VeriSubnetV39SarifError("SARIF version or $schema mismatch")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1 or not isinstance(runs[0], Mapping):
        raise VeriSubnetV39SarifError("SARIF must contain exactly 1 valid run object")
    run0 = runs[0]
    tool_obj = run0.get("tool")
    driver_obj = tool_obj.get("driver") if isinstance(tool_obj, Mapping) else None
    rules = driver_obj.get("rules") if isinstance(driver_obj, Mapping) else None
    if not isinstance(rules, list) or len(rules) != expected_rules:
        raise VeriSubnetV39SarifError(f"expected {expected_rules} SARIF rules, got {len(rules) if isinstance(rules, list) else 'invalid'}")
    rule_ids: Dict[str, int] = {}
    for idx, r in enumerate(rules):
        if not isinstance(r, Mapping):
            raise VeriSubnetV39SarifError(f"rule[{idx}] must be an object")
        rid = str(r.get("id", ""))
        if not rid or rid in rule_ids:
            raise VeriSubnetV39SarifError(f"duplicate or empty SARIF rule id: {rid}")
        props = r.get("properties", {})
        if not isinstance(props, Mapping):
            raise VeriSubnetV39SarifError(f"rule {rid} properties must be an object")
        if not CWE_RE.match(str(props.get("cwe", ""))):
            raise VeriSubnetV39SarifError(f"invalid CWE on rule {rid}")
        if not SEC_SEV_RE.match(str(props.get("security-severity", ""))):
            raise VeriSubnetV39SarifError(f"invalid security-severity on rule {rid}")
        huri = str(r.get("helpUri", ""))
        if not huri.endswith(f"#{rid.lower()}"):
            raise VeriSubnetV39SarifError(f"rule {rid} helpUri anchor mismatch: {huri}")
        rule_ids[rid] = idx

    results = run0.get("results")
    if not isinstance(results, list):
        raise VeriSubnetV39SarifError("SARIF results must be a list")
    sev_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    fixes_total = 0
    for i, res in enumerate(results):
        if not isinstance(res, Mapping):
            raise VeriSubnetV39SarifError(f"result[{i}] must be an object")
        rid = str(res.get("ruleId", ""))
        if rid not in rule_ids:
            raise VeriSubnetV39SarifError(f"result[{i}] unknown ruleId: {rid}")
        if res.get("ruleIndex") != rule_ids[rid]:
            raise VeriSubnetV39SarifError(f"result[{i}] ruleIndex mismatch for {rid}")
        pfp = res.get("partialFingerprints", {})
        fp = str(pfp.get("primaryLocationLineHash", "")) if isinstance(pfp, Mapping) else ""
        if not HEX64_RE.match(fp):
            raise VeriSubnetV39SarifError(f"result[{i}] invalid primaryLocationLineHash")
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
        "status": "VERISUBNET_V39_SARIF_VALID",
        "rules_count": len(rules),
        "results_count": len(results),
        "fixes_total": fixes_total,
        "severity_counts": sev_counts,
        "sarif_sha256": v39_aud.sha256_bytes(v39_aud.canonical_json_bytes(doc)),
    }


def compute_gate_exit(
    results: Sequence[Mapping[str, Any]],
    fail_on: str,
    rules: Optional[Sequence[Mapping[str, Any]]] = None,
) -> int:
    thresh = SEVERITY_RANK.get(fail_on.upper())
    if thresh is None:
        raise VeriSubnetV39SarifError(f"invalid --fail-on threshold: {fail_on}")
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
    p = FailClosedArgumentParser(description="VeriSubnet V3.9 67-Rule SARIF 2.1.0 & Static Patch Exporter")
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print version and exit 0")
    p.add_argument("--export-finney-sarif", action=OnceStoreTrueAction, help="Export 67-rule Finney SARIF 2.1.0")
    p.add_argument("--scan-dir", action=OnceStoreAction, default=None, help="Static AST scan Bittensor subnet directory")
    p.add_argument("--validate-sarif", action=OnceStoreAction, default=None, help="Validate an OASIS SARIF v2.1.0 JSON file")
    p.add_argument("--snapshot", action=OnceStoreAction, default=str(v39_aud.DEFAULT_T1_SNAPSHOT_PATH), help="Pinned Finney T1 snapshot JSON")
    p.add_argument("--v28-delta", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v28_finney_delta_mev_report.json"), help="Committed V2.8 delta report JSON")
    p.add_argument("--v29-report", action=OnceStoreAction, default=str(STAGE_ROOT / "benchmarks" / "verisubnet_v29_dtao_crv2_extrinsic_report.json"), help="Committed V2.9 report JSON")
    p.add_argument("--out-sarif", action=OnceStoreAction, default=None, help="Optional safe temp SARIF output path (outside stage root)")
    p.add_argument("--emit-patch", action=OnceStoreAction, default=None, help="Optional safe temp RFC unified-diff patch path (outside stage root)")
    p.add_argument("--fail-on", action=OnceStoreAction, default="none", help="Gate threshold: critical|high|moderate|low|none")
    p.add_argument("--artifact-uri", action=OnceStoreAction, default="benchmarks/finney_block_9803883_live_snapshot.json", help="Safe relative artifactLocation.uri")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        v39_aud.enforce_zero_paid_gpu_env()
        v39_aud.enforce_safe_tmp_env()
        args = build_parser().parse_args(argv)
        modes = sum(
            bool(x)
            for x in (args.version, args.export_finney_sarif, args.scan_dir is not None, args.validate_sarif is not None)
        )
        if modes != 1:
            raise VeriSubnetV39SarifError("exactly one mode required: --version, --export-finney-sarif, --scan-dir, or --validate-sarif")
        if args.fail_on.upper() not in SEVERITY_RANK:
            raise VeriSubnetV39SarifError(f"invalid --fail-on value: {args.fail_on}")
        if args.version:
            if args.out_sarif is not None or args.emit_patch is not None:
                raise VeriSubnetV39SarifError("--out-sarif/--emit-patch not allowed with --version")
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "rules": 67}, sort_keys=True))
            return 0

        out_sarif_p: Optional[pathlib.Path] = None
        if args.out_sarif is not None:
            try:
                out_sarif_p = v39_aud.validate_safe_output_path(args.out_sarif, forbidden_roots=[STAGE_ROOT], label="--out-sarif")
            except v39_aud.VeriSubnetV39AuditError as exc:
                raise VeriSubnetV39SarifError(str(exc)) from exc

        emit_patch_p: Optional[pathlib.Path] = None
        if args.emit_patch is not None:
            try:
                emit_patch_p = v39_aud.validate_safe_output_path(args.emit_patch, forbidden_roots=[STAGE_ROOT], label="--emit-patch")
            except v39_aud.VeriSubnetV39AuditError as exc:
                raise VeriSubnetV39SarifError(str(exc)) from exc

        if args.validate_sarif is not None:
            if out_sarif_p or emit_patch_p:
                raise VeriSubnetV39SarifError("--out-sarif/--emit-patch not allowed with --validate-sarif")
            sp = v39_aud.validate_safe_input_file(args.validate_sarif, label="--validate-sarif")
            doc = json.loads(sp.read_text(encoding="ascii"))
            val = validate_v39_sarif_doc(doc, expected_rules=67)
            print(v39_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        if args.export_finney_sarif:
            if emit_patch_p:
                raise VeriSubnetV39SarifError("--emit-patch is only valid with --scan-dir")
            safe_uri = _validate_artifact_uri(args.artifact_uri)
            snap_p = v39_aud.validate_safe_input_file(args.snapshot, label="--snapshot")
            v28_p = v39_aud.validate_safe_input_file(args.v28_delta, label="--v28-delta")
            v29_p = v39_aud.validate_safe_input_file(args.v29_report, label="--v29-report")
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
            sarif_doc = build_v39_finney_67rule_sarif(
                snap_p, v28_p, v29_p,
                v30_rep, v31_rep, v32_rep, v33_rep, v34_rep, v35_rep, v36_rep, v37_rep, v38_rep, v39_rep,
                artifact_uri=safe_uri,
            )
            val = validate_v39_sarif_doc(sarif_doc, expected_rules=67)
            sarif_txt = v39_aud.canonical_json_bytes(sarif_doc).decode("ascii")
            if out_sarif_p is not None:
                v39_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
            print(v39_aud.canonical_json_bytes(val).decode("ascii").strip())
            run0 = sarif_doc["runs"][0]
            return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])

        # --scan-dir mode
        sdir = validate_safe_scan_dir(args.scan_dir)
        sarif_doc, patch_text, meta = scan_subnet_directory_v39(sdir)
        val = validate_v39_sarif_doc(sarif_doc, expected_rules=67)
        sarif_txt = v39_aud.canonical_json_bytes(sarif_doc).decode("ascii")
        if out_sarif_p is not None:
            v39_aud.atomic_write_ascii(out_sarif_p, sarif_txt, label="--out-sarif")
        if emit_patch_p is not None:
            v39_aud.atomic_write_ascii(emit_patch_p, patch_text, label="--emit-patch")
        out_obj = dict(meta)
        out_obj["sarif_validation"] = val
        print(v39_aud.canonical_json_bytes(out_obj).decode("ascii").strip())
        run0 = sarif_doc["runs"][0]
        return compute_gate_exit(run0["results"], args.fail_on, run0["tool"]["driver"]["rules"])
    except (
        VeriSubnetV39SarifError,
        v39_aud.VeriSubnetV39AuditError,
        v38_aud.VeriSubnetV38AuditError,
        v38_sarif.VeriSubnetV38SarifError,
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
        print(f"VERISUBNET_V39_SARIF_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
