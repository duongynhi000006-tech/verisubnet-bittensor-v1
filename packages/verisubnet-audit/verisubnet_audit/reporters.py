# SPDX-License-Identifier: MIT
"""
Deterministic JSON, OASIS SARIF v2.1.0 (CI cartel-risk gate), and Markdown report
generators for `verisubnet-audit`.

100% Pure Python 3.10+ stdlib (zero external packages, zero assert, zero bare except).
"""

import json
from typing import Any, Dict, List

from .security import sha256_bytes

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

SARIF_RULES: List[Dict[str, Any]] = [
    {
        "id": "VS-YUMA-001",
        "name": "UnilateralMajorityCartelRisk",
        "shortDescription": {
            "text": "Single validator controls > 50% of on-chain StakeWeight (Nakamoto-50 == 1), enabling unilateral Yuma consensus capture."
        },
        "help": {
            "text": "Diversify validator stake delegation below 50% per hotkey, enforce VeriSubnet Neural Proof-of-Inference (PoI), and enable Commit-Reveal v3 (CRv3)."
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {"category": "YUMA_DECENTRALIZATION", "severity": "CRITICAL"},
    },
    {
        "id": "VS-YUMA-002",
        "name": "DuopolyOrHighHHIConcentration",
        "shortDescription": {
            "text": "Subnet StakeWeight exhibits duopoly control (Nakamoto-50 == 2) or high antitrust concentration (HHI >= 2500 bps)."
        },
        "help": {
            "text": "Expand active validator set and cap delegation concentration so Nakamoto-50 >= 3 and HHI < 2500 bps."
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {"category": "YUMA_DECENTRALIZATION", "severity": "HIGH"},
    },
    {
        "id": "VS-YUMA-003",
        "name": "Top3CoalitionSupermajorityExposure",
        "shortDescription": {
            "text": "Top-3 validators jointly control >= 85.00% of StakeWeight, creating acute multi-validator collusion risk."
        },
        "help": {
            "text": "Reduce Top-3 combined StakeWeight share below 85% and deploy cryptographic PoI verification independent of stake."
        },
        "defaultConfiguration": {"level": "warning"},
        "properties": {"category": "YUMA_COALITION_RISK", "severity": "HIGH"},
    },
    {
        "id": "VS-YUMA-004",
        "name": "OnChainKappa50PctTieBoundaryGap",
        "shortDescription": {
            "text": "Subnet configures Kappa < 32768 (default 32767 = 49.999237%), leaving a 50.00% stake-tie cartel unpenalized (100% validator trust, 0 clipped cells)."
        },
        "help": {
            "text": "Raise subnet Yuma clipping threshold to strict KAPPA_U16 = 32768 (50.000763%) so exact 50% ties zero cartel validator trust."
        },
        "defaultConfiguration": {"level": "warning"},
        "properties": {"category": "YUMA_CONSENSUS_HYPERPARAM", "severity": "MODERATE"},
    },
]

SEVERITY_RANK: Dict[str, int] = {
    "NONE": 0,
    "LOW": 1,
    "MODERATE": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def render_json_report(report: Dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def build_sarif_v210(report: Dict[str, Any], artifact_uri: str = "artifacts/live_opentensor_yuma_audit_snapshot.json") -> Dict[str, Any]:
    results: List[Dict[str, Any]] = []

    def add_result(
        rule_id: str,
        level: str,
        severity: str,
        sn: Dict[str, Any],
        message_text: str,
    ) -> None:
        conc = sn["concentration"]
        fp_seed = f"{rule_id}|SN{sn['netuid']}|{report['block_number']}|{conc['stake_weight_sum_u16']}|{conc['hhi_bps']}"
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": message_text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1, "startColumn": 1},
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": sha256_bytes(fp_seed.encode("ascii")),
                },
                "properties": {
                    "netuid": sn["netuid"],
                    "subnet_name": sn["name"],
                    "severity": severity,
                    "risk_tier": conc["risk_tier"],
                    "nakamoto_50": conc["nakamoto_50"],
                    "hhi_bps": conc["hhi_bps"],
                    "gini_e6": conc["gini_e6"],
                    "top1_share_bps": conc["top1_share_bps"],
                    "top3_share_bps": conc["top3_share_bps"],
                    "kappa_u16": sn["kappa_u16"],
                    "kappa_50pct_boundary_gap": sn["kappa_50pct_boundary_gap"],
                },
            }
        )

    for sn in sorted(report["subnets"], key=lambda r: r["netuid"]):
        conc = sn["concentration"]
        nid = sn["netuid"]
        nm = sn["name"]
        if conc["nakamoto_50"] <= 1:
            add_result(
                "VS-YUMA-001",
                "error",
                "CRITICAL",
                sn,
                (
                    f"SN{nid} ({nm}) has Nakamoto-50=1 (Top-1={conc['top1_share_bps'] / 100.0:.2f}%, "
                    f"HHI={conc['hhi_bps']} bps, Gini={conc['gini_e6'] / 1_000_000.0:.4f}): "
                    "single validator exceeds 50% StakeWeight majority."
                ),
            )
        elif conc["nakamoto_50"] == 2 or conc["hhi_bps"] >= 2_500:
            add_result(
                "VS-YUMA-002",
                "error",
                "HIGH",
                sn,
                (
                    f"SN{nid} ({nm}) has Nakamoto-50={conc['nakamoto_50']} and HHI={conc['hhi_bps']} bps "
                    f"(Top-1={conc['top1_share_bps'] / 100.0:.2f}%, Top-3={conc['top3_share_bps'] / 100.0:.2f}%): "
                    "duopoly or highly concentrated StakeWeight."
                ),
            )

        if conc["top3_share_bps"] >= 8_500:
            add_result(
                "VS-YUMA-003",
                "warning",
                "HIGH",
                sn,
                (
                    f"SN{nid} ({nm}) Top-3 validators jointly control {conc['top3_share_bps'] / 100.0:.2f}% "
                    f"of StakeWeight (>= 85.00% coalition threshold)."
                ),
            )

        if sn["kappa_50pct_boundary_gap"]:
            add_result(
                "VS-YUMA-004",
                "warning",
                "MODERATE",
                sn,
                (
                    f"SN{nid} ({nm}) runs Kappa={sn['kappa_u16']} (< 32768): at an exact 50.00% tie, "
                    "cartel validator trust remains 100.0% (0 clipped cells) vs 0.0% (8 clipped cells) under strict KAPPA=32768."
                ),
            )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "verisubnet-audit",
                        "version": "2.3.0",
                        "semanticVersion": "2.3.0",
                        "informationUri": "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1",
                        "rules": SARIF_RULES,
                    }
                },
                "results": results,
            }
        ],
    }


def max_sarif_severity_rank(sarif_doc: Dict[str, Any]) -> int:
    best = 0
    for res in sarif_doc["runs"][0]["results"]:
        sev = str(res.get("properties", {}).get("severity", "LOW")).upper()
        best = max(best, SEVERITY_RANK.get(sev, 0))
    return best


def render_markdown_report(report: Dict[str, Any], sarif_doc: Dict[str, Any]) -> str:
    ec = report["ecosystem_census"]
    fs = report["flagship_summary"]
    ts = fs["risk_tier_summary"]
    km = report["kappa_divergence_sensitivity"]

    lines: List[str] = [
        "# VeriSubnet V2.3 -- Offline Subtensor Yuma Cartel-Risk Audit Report",
        "",
        f"- **Tool**: `{report['tool']}` (`v{report['version']}`, pure Python stdlib, `0` third-party PyPI deps)",
        f"- **Pinned Finney Block**: `#{report['block_number']:,}` (`{report['block_hash']}`, `specVersion={report['spec_version']}`)",
        f"- **Snapshot SHA-256**: `{report['snapshot_sha256']}`",
        f"- **Ecosystem Census (`{ec['range_scanned']}`)**: **`{ec['active_subnets_with_stake_weight']}`** active subnets -> "
        f"`Nakamoto-50=1`: **`{ec['nakamoto_50_eq_1_count']}/{ec['active_subnets_with_stake_weight']} ({ec['nakamoto_50_eq_1_pct']:.1f}%)`**, "
        f"`Nakamoto-50=2`: **`{ec['nakamoto_50_eq_2_count']}/{ec['active_subnets_with_stake_weight']} ({ec['nakamoto_50_eq_2_pct']:.1f}%)`**, "
        f"`Nakamoto-50=3`: **`{ec['nakamoto_50_eq_3_count']}/{ec['active_subnets_with_stake_weight']}`** (only `SN{ec['highest_nakamoto_50_netuids'][0]}`)",
        f"- **Audited Flagship Subnets**: **`{fs['scanned_subnet_count']}`** subnets (**`{fs['total_tao_pool_tao']:,.1f} TAO`** pooled) | "
        f"Tiers: `CRITICAL={ts['CRITICAL']}`, `HIGH={ts['HIGH']}`, `MODERATE={ts['MODERATE']}`, `LOW={ts['LOW']}` | "
        f"Mean HHI: **`{fs['mean_hhi_bps']} bps`** | SARIF 2.1.0 findings: **`{len(sarif_doc['runs'][0]['results'])}`**",
        "",
        "## 1. Flagship Subnet Concentration Leaderboard (Exact Integer Math)",
        "",
        "| NetUID | Subnet | Risk | Score | Nak-50 | HHI (bps) | Gini | Top-1 | Top-3 | Pool (TAO) | Kappa Gap |",
        "| ---: | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
    ]
    for sn in report["subnets"]:
        c = sn["concentration"]
        lines.append(
            f"| SN{sn['netuid']} | {sn['name']} | {c['risk_tier']} | {c['cartel_risk_score_0_100']} | "
            f"{c['nakamoto_50']} | {c['hhi_bps']} | {c['gini_e6'] / 1_000_000.0:.4f} | "
            f"{c['top1_share_bps'] / 100.0:.2f}% | {c['top3_share_bps'] / 100.0:.2f}% | "
            f"{sn['subnet_tao_pool_tao']:,.1f} | {'YES' if sn['kappa_50pct_boundary_gap'] else 'NO'} |"
        )

    lines.extend(
        [
            "",
            "## 2. Exact 0-Rao-Drift Yuma `Kappa=32767` vs `Kappa=32768` Sensitivity (`40` Tempos)",
            "",
            "| Cartel Share | On-Chain `Kappa=32767` Trust / Clipped | Strict `Kappa=32768` Trust / Clipped | Rao Drift |",
            "| ---: | :--- | :--- | ---: |",
        ]
    )
    for row in km["levels"]:
        oc = row["onchain_kappa_32767"]
        st = row["strict_kappa_32768"]
        lines.append(
            f"| {row['cartel_pct']}% | {oc['cartel_validator_trust_e9'] / 1e7:.1f}% / {oc['clipped_cells_per_tempo']} cells | "
            f"{st['cartel_validator_trust_e9'] / 1e7:.1f}% / {st['clipped_cells_per_tempo']} cells | "
            f"{oc['rao_conservation_drift']} / {st['rao_conservation_drift']} |"
        )

    disc = report["honest_scope_disclosure"]
    lines.extend(
        [
            "",
            "## 3. Honest Scope Disclosure",
            "",
            f"- `offline_snapshot_audit = {str(disc['offline_snapshot_audit']).lower()}`",
            f"- `live_finney_census_block = {disc['live_finney_census_block']}`",
            f"- `live_testnet_netuid_registered = {str(disc['live_testnet_netuid_registered']).lower()}`",
            f"- `live_mainnet_tao_claimed = {str(disc['live_mainnet_tao_claimed']).lower()}`",
            f"- `fabricated_tx_hashes_present = {str(disc['fabricated_tx_hashes_present']).lower()}`",
            "",
        ]
    )
    return "\n".join(lines)
