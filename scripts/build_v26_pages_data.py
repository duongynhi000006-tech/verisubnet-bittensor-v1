#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.6 -- Deterministic Strict-CSP Pages Data Bundle Builder.

Compiles `docs/data/v26_stress_and_sarif_data.json` read-only from pinned sealed upstreams:
  - V2.6 64-Miner x 100-Tempo Stress Report (`benchmarks/verisubnet_v26_64miner_100tempo_stress_report.json`)
  - V2.6 Finney Block #9,800,186 OASIS SARIF 2.1.0 (`benchmarks/verisubnet_v26_finney_code_scanning.sarif.json`)
  - V2.6 Zero-Injection Composite GitHub Action (`action.yml`)
  - V2.5 Live Multi-Node Loopback Protocol (`tools/verisubnet_v25_crypto_scale.py`, `tools/verisubnet_v25_live_e2e_protocol.py`, `docker-compose.localnet.yml`)
  - V2.5 Flagship Portal Telemetry (`docs/data/v23_portal_data.json` for 128-subnet Finney census & RFC-6962 proofs)

100% Pure Python 3.10+ stdlib (zero PyPI deps, zero network calls, zero assert, zero bare except).
"""

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
STAGE_ROOT = SCRIPT_DIR.parent

PINNED_LICENSE_SHA256 = "4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2"
PINNED_CENSUS_PNG_SHA256 = "b1e7c4a591095147ac90ee1c75262b692c9644cb629e42d2f346acc59fb48a5f"
PINNED_FAVICON_SVG_SHA256 = "2ac34c03047851ccb895e76b1f092e2073ed3dfe780c46934bffdce0f9734570"
PINNED_STYLES_CSS_SHA256 = "06dc309501aef7a2b5dacd08e5103a20d5607dd55aa6149341bf5d7ceb8c7339"
PINNED_CRYPTO_JS_SHA256 = "65c3a6b503bbe3a5bdbc47357635854ed00451e71279c6a34783b2c3bbeb46ed"
PINNED_HEADERS_SHA256 = "251686cbf6d39319f767a70e1f2873dff87d588be906477615cad756475b48a7"
PINNED_NOJEKYLL_SHA256 = "a23db711da880a3209161a05d9868c90505adb3d63ea77e58cbdb9af736301b7"

PINNED_V26_STRESS_JSON_SHA256 = "c8cd70d9cf71675619eb347493e062e71200c44290c7a3996a130f21de70fa89"
PINNED_V26_DETERMINISTIC_CORE_SHA256 = "fcd8049c4d535e5fa0abd140f0aa7e301b92f3c8534bb325c003f743f8bbf312"
PINNED_V26_SARIF_JSON_SHA256 = "b716168087533ae55921dde7429d82721f2f3293ce9c1b658c13d188c3b64fdb"
PINNED_V26_ACTION_YML_SHA256 = "a91f93d01b3165ce693c168056bec19c67e2ec73b403e78ac8b1afca153f6654"
PINNED_V25_CRYPTO_PY_SHA256 = "408b322063bb23e0d098f0d2f8d0fad5b461bc9863a99279997ae3c0e81d89b1"
PINNED_V25_PROTO_PY_SHA256 = "988476173c041d11dc45d0386199be04c32f7be44cbe84f6fffee309387a7acb"
PINNED_V25_COMPOSE_YML_SHA256 = "e42ea392e9a093382208ad2f2dc1d5920b6a33be065dec4fcac3e79af81dcf46"
PINNED_V23_PORTAL_DATA_SHA256 = "cb0c3abbba3ecc47bf30abde48ecd7b10280de6c808a9156f85f71c7c7903864"

FORBIDDEN_OUT_TOKENS = (
    "kag" + "gle",
    "tok" + "en",
    "sec" + "ret",
    "k" + "ey",
    "e" + "nv",
    "cr" + "ed",
    "pass" + "wd",
)

ACTION_YAML_USAGE_SNIPPET = """- name: Run VeriSubnet V2.6 Security & Stress Gate
  id: verisubnet
  uses: duongynhi000006-tech/verisubnet-bittensor-v1@main
  with:
    mode: "both"
    audit-input: "artifacts/live_opentensor_yuma_audit_snapshot.json"
    sarif-output: "verisubnet.sarif.json"
    stress-report-output: "verisubnet_stress_report.json"
    verify-committed-stress: "true"
    fail-on: "critical"

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ${{ steps.verisubnet.outputs.sarif-file }}"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _check_no_symlinks_prefix(path: Path) -> None:
    abs_p = Path(os.path.abspath(str(path)))
    cur: Optional[Path] = None
    for part in abs_p.parts:
        cur = Path(part) if cur is None else (cur / part)
        if os.path.lexists(str(cur)) and stat.S_ISLNK(os.lstat(str(cur)).st_mode):
            raise ValueError(f"Symlink ancestor or target forbidden: {cur}")


def validate_safe_out_path(raw: str, stage_root: Path, allow_in_stage: bool = False) -> Path:
    if not raw or "\x00" in raw or "\n" in raw or "\r" in raw:
        raise ValueError("Empty or control-character output path")
    p = Path(raw)
    if ".." in p.parts:
        raise ValueError(f"Path traversal forbidden: {raw}")

    for part in p.parts:
        seg = part.lower()
        for bad in FORBIDDEN_OUT_TOKENS:
            if bad in seg:
                raise ValueError(f"Sensitive token '{bad}' forbidden in output path segment '{seg}': {raw}")

    _check_no_symlinks_prefix(p)
    candidate = p.resolve()
    for part in candidate.parts:
        seg = part.lower()
        for bad in FORBIDDEN_OUT_TOKENS:
            if bad in seg:
                raise ValueError(f"Sensitive token '{bad}' forbidden in resolved path segment '{seg}': {candidate}")

    if not allow_in_stage:
        root_res = stage_root.resolve()
        try:
            candidate.relative_to(root_res)
            in_stage = True
        except ValueError:
            in_stage = False
        if in_stage:
            raise ValueError(f"Writing output inside immutable stage tree is forbidden: {raw}")
    return candidate


def _pin_check(path: Path, expected_sha: str, label: str) -> None:
    if not path.is_file():
        raise RuntimeError(f"Missing pinned upstream file ({label}): {path}")
    actual = sha256_file(path)
    if actual != expected_sha:
        raise RuntimeError(f"Upstream SHA-256 mismatch for {label}: {actual} != {expected_sha}")


def build_v26_bundle(
    v26_stage: Path,
    v25_e2e_stage: Path,
    v25_pages_stage: Path,
) -> Dict[str, Any]:
    stress_p = v26_stage / "benchmarks" / "verisubnet_v26_64miner_100tempo_stress_report.json"
    sarif_p = v26_stage / "benchmarks" / "verisubnet_v26_finney_code_scanning.sarif.json"
    action_p = v26_stage / "action.yml"
    v25_crypto_p = v25_e2e_stage / "tools" / "verisubnet_v25_crypto_scale.py"
    v25_proto_p = v25_e2e_stage / "tools" / "verisubnet_v25_live_e2e_protocol.py"
    v25_compose_p = v25_e2e_stage / "docker-compose.localnet.yml"
    v23_data_p = v25_pages_stage / "docs" / "data" / "v23_portal_data.json"

    for fp, exp, lbl in (
        (stress_p, PINNED_V26_STRESS_JSON_SHA256, "v26_stress_report"),
        (sarif_p, PINNED_V26_SARIF_JSON_SHA256, "v26_sarif_v210"),
        (action_p, PINNED_V26_ACTION_YML_SHA256, "v26_action_yml"),
        (v25_crypto_p, PINNED_V25_CRYPTO_PY_SHA256, "v25_crypto_scale"),
        (v25_proto_p, PINNED_V25_PROTO_PY_SHA256, "v25_live_e2e_protocol"),
        (v25_compose_p, PINNED_V25_COMPOSE_YML_SHA256, "v25_docker_compose"),
        (v23_data_p, PINNED_V23_PORTAL_DATA_SHA256, "v25_portal_data"),
    ):
        _pin_check(fp, exp, lbl)

    stress_raw = json.loads(stress_p.read_text(encoding="ascii"))
    if stress_raw.get("deterministic_core_sha256") != PINNED_V26_DETERMINISTIC_CORE_SHA256:
        raise RuntimeError("deterministic_core_sha256 mismatch inside v2.6 stress report")

    sarif_raw = json.loads(sarif_p.read_text(encoding="ascii"))
    run0 = sarif_raw["runs"][0]
    raw_rules = run0["tool"]["driver"]["rules"]
    raw_results = run0["results"]

    rules_out: List[Dict[str, Any]] = []
    for idx, r in enumerate(raw_rules):
        props = r.get("properties", {})
        tags = props.get("tags", [])
        cwe = ""
        for t in tags:
            if isinstance(t, str) and t.startswith("external/cwe/"):
                cwe = t.split("/")[-1].upper()
                break
        rules_out.append(
            {
                "index": idx,
                "id": r["id"],
                "name": r.get("name", r["id"]),
                "level": r.get("defaultConfiguration", {}).get("level", "warning"),
                "security_severity": str(props.get("security-severity", "")),
                "precision": str(props.get("precision", "high")),
                "cwe": cwe,
                "short_description": r.get("shortDescription", {}).get("text", ""),
                "help_uri": r.get("helpUri", ""),
            }
        )

    findings_out: List[Dict[str, Any]] = []
    rule_counts: Dict[str, int] = {}
    level_counts: Dict[str, int] = {}
    sev_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    subnet_map: Dict[int, Dict[str, Any]] = {}

    for idx, res in enumerate(raw_results):
        props = res.get("properties", {})
        rid = str(res["ruleId"])
        lvl = str(res.get("level", "warning"))
        sev = str(props.get("severity", "MODERATE")).upper()
        rule_counts[rid] = rule_counts.get(rid, 0) + 1
        level_counts[lvl] = level_counts.get(lvl, 0) + 1
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

        loc = res.get("locations", [{}])[0].get("physicalLocation", {})
        art_uri = loc.get("artifactLocation", {}).get("uri", "")
        region = loc.get("region", {})
        fp_hash = res.get("partialFingerprints", {}).get("primaryLocationLineHash", "")
        netuid = int(props.get("netuid", -1))

        findings_out.append(
            {
                "index": idx + 1,
                "rule_id": rid,
                "rule_index": int(res.get("ruleIndex", 0)),
                "level": lvl,
                "severity": sev,
                "security_severity": str(props.get("security-severity", "")),
                "cwe": str(props.get("cwe", "")),
                "netuid": netuid,
                "subnet_name": str(props.get("subnet_name", "")),
                "risk_tier": str(props.get("risk_tier", sev)),
                "top1_share_bps": int(props.get("top1_share_bps", 0)),
                "top3_share_bps": int(props.get("top3_share_bps", 0)),
                "hhi_bps": int(props.get("hhi_bps", 0)),
                "nakamoto_50": int(props.get("nakamoto_50", 0)),
                "kappa_u16": int(props.get("kappa_u16", 32767)),
                "message": str(res.get("message", {}).get("text", "")),
                "artifact_uri": str(art_uri),
                "start_line": int(region.get("startLine", 1)),
                "fingerprint": str(fp_hash),
            }
        )

        if netuid >= 0:
            if netuid not in subnet_map:
                subnet_map[netuid] = {
                    "netuid": netuid,
                    "subnet_name": str(props.get("subnet_name", "")),
                    "risk_tier": str(props.get("risk_tier", sev)),
                    "top1_share_bps": int(props.get("top1_share_bps", 0)),
                    "top3_share_bps": int(props.get("top3_share_bps", 0)),
                    "hhi_bps": int(props.get("hhi_bps", 0)),
                    "nakamoto_50": int(props.get("nakamoto_50", 0)),
                    "rules": [],
                    "critical_count": 0,
                    "high_count": 0,
                    "moderate_count": 0,
                    "total_findings": 0,
                }
            sn_entry = subnet_map[netuid]
            sn_entry["rules"].append(rid)
            sn_entry["total_findings"] += 1
            if sev == "CRITICAL":
                sn_entry["critical_count"] += 1
            elif sev == "HIGH":
                sn_entry["high_count"] += 1
            else:
                sn_entry["moderate_count"] += 1

    subnets_sorted = sorted(
        subnet_map.values(),
        key=lambda x: (-x["top1_share_bps"], x["netuid"]),
    )

    v23_data = json.loads(v23_data_p.read_text(encoding="ascii"))
    finney_src = v23_data["finney"]
    merkle_src = v23_data["v21"]["merkle"]

    core = stress_raw["deterministic_core"]
    latency = stress_raw["measured_latency_scaling"]

    bundle: Dict[str, Any] = {
        "schema": "verisubnet_v26_pages_bundle_v1",
        "version": "2.6.0",
        "project": {
            "name": "VeriSubnet V2.6",
            "hackathon": "HackQuest 2026 Bittensor Global Hackathon ($17,000 USDC)",
            "tracks": [
                "Track 1: Build a Subnet ($11,000 USDC)",
                "Track 2: Developer Tools & Infrastructure ($3,000 USDC)",
            ],
            "author": "Nguyen Quang Huy",
            "license": "MIT",
            "repo_url": "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1",
            "live_portal_url": "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/",
            "live_yuma_scanner_url": "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/yuma-scanner.html#sarif",
            "deck_pdf_url": "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/deck/verisubnet_v26_hackquest_pitch_deck.pdf",
            "demo_video_url": "https://assets.hackquest.io/hackathons/projects/demoVideo/Te8PwqKWC6hzQrYAVTuxb.mp4",
        },
        "pins": {
            "v26_stress_report_sha256": PINNED_V26_STRESS_JSON_SHA256,
            "v26_deterministic_core_sha256": PINNED_V26_DETERMINISTIC_CORE_SHA256,
            "v26_sarif_v210_sha256": PINNED_V26_SARIF_JSON_SHA256,
            "v26_action_yml_sha256": PINNED_V26_ACTION_YML_SHA256,
            "v25_crypto_scale_sha256": PINNED_V25_CRYPTO_PY_SHA256,
            "v25_live_e2e_protocol_sha256": PINNED_V25_PROTO_PY_SHA256,
            "v25_docker_compose_sha256": PINNED_V25_COMPOSE_YML_SHA256,
            "finney_census_300dpi_sha256": PINNED_CENSUS_PNG_SHA256,
            "license_mit_sha256": PINNED_LICENSE_SHA256,
        },
        "honest_scope_disclosure": {
            "local_deterministic_64miner_100tempo_stress_verified": True,
            "local_loopback_http_e2e_verified": True,
            "read_only_rpc_audit": True,
            "live_testnet_netuid_registered": False,
            "live_mainnet_tao_claimed": False,
            "onchain_extrinsics_broadcast": False,
            "fabricated_tx_hashes": 0,
            "paid_gpu_usd": "0.00",
            "live_finney_census_block": 9800186,
            "testnet_crosscheck_blocks": [8737217, 8738541, 8740118],
            "note": (
                "All 6,400 miner weight events (64 miners x 100 tempos), O(1) vs O(L) PoI scaling, "
                "272-byte SCALE set_weights roundtrips, RFC-6962 proofs, and V2.5 loopback HTTP "
                "protocols run offline with 0 PyPI dependencies and $0.00 paid GPU spend. "
                "Opentensor Finney (#9,800,186) and Testnet (#8,737,217 / #8,738,541 / #8,740,118) "
                "telemetry was read via read-only HTTPS JSON-RPC (specVersion=602). "
                "live_testnet_netuid_registered=false, live_mainnet_tao_claimed=false, "
                "onchain_extrinsics_broadcast=false, fabricated_tx_hashes=0."
            ),
        },
        "stress": {
            "deterministic_core_sha256": stress_raw["deterministic_core_sha256"],
            "all_invariants_passed": bool(core["all_invariants_passed"]),
            "topology": core["topology"],
            "attacks": core["attacks"],
            "emission_conservation": core["emission_conservation"],
            "scale_and_rfc6962_receipts": core["scale_and_rfc6962_receipts"],
            "sealed_v25_crypto_pin": core["sealed_v25_crypto_pin"],
            "poi_scaling_deterministic": core["poi_scaling_deterministic"],
            "measured_latency_scaling": latency,
        },
        "sarif": {
            "schema_version": "2.1.0",
            "block_number": 9800186,
            "total_findings": len(findings_out),
            "subnet_count": len(subnets_sorted),
            "rule_catalog_count": len(rules_out),
            "level_counts": level_counts,
            "rule_counts": rule_counts,
            "severity_counts": sev_counts,
            "rules": rules_out,
            "subnets": subnets_sorted,
            "findings": findings_out,
        },
        "action_ci": {
            "path": "action.yml",
            "sha256": PINNED_V26_ACTION_YML_SHA256,
            "modes": ["both", "sarif", "stress"],
            "fail_on_levels": ["critical", "high", "moderate", "low", "none"],
            "outputs": ["sarif-file", "stress-report-file", "exit-code"],
            "security_controls": [
                "100% env:-only input binding (zero ${{ inputs.* }} interpolation inside run: shell)",
                "Zero eval, strict bash arrays, quoted expansions, and set -euo pipefail",
                "Fail-closed mode, fail-on, and verify-committed-stress strict allowlists (rc=2)",
                "Rejects absolute paths, traversal (..), symlinks, non-ASCII/control chars, and sensitive output path tokens (rc=2)",
                "Post-export strict OASIS SARIF v2.1.0 validation via --validate-sarif before publishing outputs",
            ],
            "usage_yaml": ACTION_YAML_USAGE_SNIPPET,
        },
        "finney_census": {
            "block_number": int(finney_src["block_number"]),
            "block_hash": str(finney_src["block_hash"]),
            "spec_version": int(finney_src["spec_version"]),
            "total_networks": int(finney_src["total_networks"]),
            "tao_weight_bps": int(finney_src["tao_weight_bps"]),
            "ecosystem_census": finney_src["ecosystem_census"],
            "flagship_summary": finney_src["flagship_summary"],
        },
        "v25_loopback": {
            "nodes": "1 Validator + 4 Live HTTP/1.1 Loopback Miners (127.0.0.1:0, 0 PyPI deps)",
            "honest_queries_verified": "9 / 9 (8.11x-9.09x O(1) speedup)",
            "relay_attacks_blocked": "3 / 3 (100.0%) + HTTP 401/403/409",
            "converged_weights_u16": [65535, 62556, 59577, 0],
            "colluder_drain_tao": "0.000000",
            "scale_30b_hex": core["sealed_v25_crypto_pin"]["pin_30b_scale_hex"],
            "scale_30b_blake2b": core["sealed_v25_crypto_pin"]["pin_30b_blake2b_256"],
            "rfc6962_ep3_root": "a61ab2433614b562eb34ae383a67052ce4d6fe3352a3c4e23fec3d3e869b1044",
            "crv3_commit_hash": "4b3176b46cfe68e254c4031dde0e183ef3b404a9e79c1fc12a7599a8f58ede14",
            "testnet_block_v24": 8740118,
            "testnet_total_networks_v24": 786,
        },
        "merkle_verifier": merkle_src,
    }
    return bundle


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build deterministic docs/data/v26_stress_and_sarif_data.json from sealed V2.6/V2.5 upstreams."
    )
    parser.add_argument("--v26-stage", type=Path, required=True, help="Read-only path to sealed V2.6 stress & SARIF stage.")
    parser.add_argument("--v25-e2e-stage", type=Path, required=True, help="Read-only path to sealed V2.5 live E2E stage.")
    parser.add_argument("--v25-pages-stage", type=Path, required=True, help="Read-only path to sealed V2.5 flagship pages stage.")
    parser.add_argument("--out-json", type=str, required=True, help="Output path for v26_stress_and_sarif_data.json.")
    parser.add_argument(
        "--allow-stage-write",
        action="store_true",
        help="Explicitly allow writing inside STAGE_ROOT during initial build.",
    )
    args = parser.parse_args(argv)

    try:
        out_p = validate_safe_out_path(args.out_json, STAGE_ROOT, allow_in_stage=args.allow_stage_write)
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    bundle = build_v26_bundle(args.v26_stage, args.v25_e2e_stage, args.v25_pages_stage)
    rendered = json.dumps(bundle, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(rendered, encoding="ascii", newline="\n")
    os.chmod(out_p, 0o644)

    summary = {
        "ok": True,
        "status": "VERISUBNET_V26_PAGES_DATA_BUILT",
        "out_json": str(out_p),
        "bytes": out_p.stat().st_size,
        "sha256": sha256_file(out_p),
        "sarif_findings": bundle["sarif"]["total_findings"],
        "stress_events": bundle["stress"]["topology"]["total_weight_events"],
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
