#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V1 (Bittensor Verifiable Inference & Anti-Collusion Subnet) -- Airgapped Fail-Closed CLI.

Supports:
  --self-test [--out-dir DIR]
  --verify-report [PATH] [--report-path PATH]
  --render-explorer --out-dir DIR

Enforces:
  - sys.dont_write_bytecode = True (zero __pycache__ / .pyc writes);
  - Fail-closed rc=2 on unknown CLI flags, missing/malformed JSON, symlink/traversal,
    7/7 sensitive path segments, stage-overlapping output or TMPDIR, read-only targets,
    or any drift across 130+ verified report fields, RFC-6962 proofs, and strict-CSP HTML.

100% Pure Python 3.10+ stdlib (zero assert statements, zero bare except, zero control-flow jumps in finally).
"""

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import pathlib
from typing import Any, Dict, Optional, Sequence, Tuple

from verisubnet_explorer import audit_explorer_html_csp, render_verisubnet_v1_explorer_html
from verisubnet_merkle_log import is_hex64, verify_consistency, verify_inclusion
from verisubnet_security import (
    atomic_write_ascii_0644,
    ensure_out_dir_0755,
    fail_closed,
    materialize_out_dir_and_write_json,
    preprobe_writable_out_dir_and_targets,
    validate_env_tmpdirs,
    validate_safe_input_file,
    validate_safe_out_dir,
)
from verisubnet_subtensor_sim import (
    BENCHMARK_SEED,
    BENCHMARK_VERSION,
    TIMEZONE_STANDARD,
    build_core_verisubnet_v1_report,
)

STAGE_DIR = pathlib.Path(__file__).resolve().parent
DEFAULT_REPORT_NAME = "verisubnet_v1_verification_report.json"
DEFAULT_EXPLORER_NAME = "verisubnet_explorer.html"
_REFERENCE_BUNDLE_CACHE: Optional[Tuple[Dict[str, Any], str]] = None


class FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ValueError(f"CLI argument error: {message}")


def build_complete_verisubnet_v1_bundle() -> Tuple[Dict[str, Any], str]:
    report = build_core_verisubnet_v1_report()
    explorer_html = render_verisubnet_v1_explorer_html(report)
    explorer_audit = audit_explorer_html_csp(explorer_html)
    report["strict_csp_explorer_audit"] = explorer_audit
    return report, explorer_html


def _get_reference_verisubnet_v1_bundle() -> Tuple[Dict[str, Any], str]:
    global _REFERENCE_BUNDLE_CACHE
    if _REFERENCE_BUNDLE_CACHE is None:
        _REFERENCE_BUNDLE_CACHE = build_complete_verisubnet_v1_bundle()
    return _REFERENCE_BUNDLE_CACHE


def _compare_exact_dict_tree(actual: Any, expected: Any, path_prefix: str) -> int:
    checked = 0
    if type(actual) is not type(expected):
        raise ValueError(
            f"Type mismatch at {path_prefix}: got {type(actual).__name__}, expected {type(expected).__name__}"
        )
    if isinstance(expected, dict):
        act_keys = set(actual.keys())
        exp_keys = set(expected.keys())
        if act_keys != exp_keys:
            missing = sorted(exp_keys - act_keys)
            extra = sorted(act_keys - exp_keys)
            raise ValueError(
                f"Key mismatch at {path_prefix}: missing={missing}, extra={extra}"
            )
        checked += 1
        for k in sorted(exp_keys):
            sub_path = f"{path_prefix}.{k}" if path_prefix else str(k)
            checked += _compare_exact_dict_tree(actual[k], expected[k], sub_path)
        return checked
    if isinstance(expected, list):
        if len(actual) != len(expected):
            raise ValueError(
                f"List length mismatch at {path_prefix}: got {len(actual)}, expected {len(expected)}"
            )
        checked += 1
        for idx, (a_item, e_item) in enumerate(zip(actual, expected)):
            checked += _compare_exact_dict_tree(a_item, e_item, f"{path_prefix}[{idx}]")
        return checked
    if actual != expected:
        raise ValueError(f"Value drift at {path_prefix}: got {actual!r}, expected {expected!r}")
    return 1


def verify_verisubnet_v1_report_dict(
    candidate: Any, stage_dir: pathlib.Path = STAGE_DIR
) -> Dict[str, Any]:
    if not isinstance(candidate, dict):
        raise ValueError("Verification report root must be a JSON object")

    if candidate.get("benchmark_classification") != "LOCAL_SIMULATION_BENCHMARK":
        raise ValueError("Invalid benchmark_classification")
    if candidate.get("live_mainnet_tao_claimed") is not False:
        raise ValueError("live_mainnet_tao_claimed must be strictly False")
    if candidate.get("timezone_standard") != TIMEZONE_STANDARD:
        raise ValueError("Invalid timezone_standard; must be gio VN")
    if candidate.get("version") != BENCHMARK_VERSION:
        raise ValueError("Invalid version")
    if candidate.get("benchmark_seed") != BENCHMARK_SEED:
        raise ValueError("Invalid benchmark_seed")

    mk = candidate.get("rfc6962_provenance_merkle_log_256")
    if not isinstance(mk, dict) or mk.get("tree_size") != 256:
        raise ValueError("RFC-6962 tree_size must be 256")
    final_root = mk.get("final_merkle_root")
    if not is_hex64(final_root):
        raise ValueError("Invalid final_merkle_root")

    inc_list = mk.get("inclusion_proofs")
    if not isinstance(inc_list, list) or len(inc_list) != 6:
        raise ValueError("Expected 6 RFC-6962 inclusion proofs")
    for inc in inc_list:
        if not isinstance(inc, dict):
            raise ValueError("Malformed inclusion proof entry")
        if not verify_inclusion(
            str(inc.get("leaf_hash", "")),
            int(inc.get("leaf_index", -1)),
            int(inc.get("tree_size", -1)),
            inc.get("proof", []),
            str(final_root),
        ):
            raise ValueError(f"RFC-6962 inclusion proof failed at {inc.get('leaf_index')}")

    cons_list = mk.get("consistency_proofs")
    if not isinstance(cons_list, list) or len(cons_list) != 3:
        raise ValueError("Expected 3 RFC-6962 consistency proofs")
    for cp in cons_list:
        if not isinstance(cp, dict):
            raise ValueError("Malformed consistency proof entry")
        if not verify_consistency(
            int(cp.get("size_a", -1)),
            int(cp.get("size_b", -1)),
            str(cp.get("root_a", "")),
            str(cp.get("root_b", "")),
            cp.get("proof", []),
        ):
            raise ValueError(
                f"RFC-6962 consistency proof failed for {cp.get('size_a')}->{cp.get('size_b')}"
            )

    expected_report, expected_html = _get_reference_verisubnet_v1_bundle()
    fields_verified = _compare_exact_dict_tree(candidate, expected_report, "root")

    stage_html_path = stage_dir / DEFAULT_EXPLORER_NAME
    if stage_html_path.exists():
        disk_html = stage_html_path.read_bytes().decode("ascii")
        disk_audit = audit_explorer_html_csp(disk_html)
        if disk_audit != expected_report["strict_csp_explorer_audit"] or disk_html != expected_html:
            raise ValueError("On-disk verisubnet_explorer.html drifted from report CSP digest")

    report_canonical_bytes = (
        json.dumps(expected_report, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    ).encode("ascii")

    vs_sys = expected_report["poi_and_yuma_collusion_benchmark_160"]["systems_comparison"][
        "verisubnet_v1_poi_crv3_yuma_clipped"
    ]
    sub_80 = expected_report["subtensor_tempo_lifecycle_80"]

    return {
        "attacks_blocked": len(expected_report["fifteen_bittensor_subnet_security_verifications"]),
        "benchmark_classification": "LOCAL_SIMULATION_BENCHMARK",
        "crv3_weight_reveals_verified": sub_80["crv3_weight_reveals_verified"],
        "explorer_html_sha256": expected_report["strict_csp_explorer_audit"]["html_sha256"],
        "fields_verified_count": fields_verified,
        "honest_miner_incentive_share_pct": vs_sys["honest_miner_incentive_share_pct"],
        "max_rao_conservation_drift": sub_80["max_rao_conservation_drift"],
        "netuid": sub_80["netuid"],
        "ok": True,
        "parasitic_tao_drained": vs_sys["parasitic_cabal_and_copycat_tao_drained"],
        "report_canonical_sha256": hashlib.sha256(report_canonical_bytes).hexdigest(),
        "rfc6962_final_merkle_root": expected_report["rfc6962_provenance_merkle_log_256"][
            "final_merkle_root"
        ],
        "rfc6962_tree_size": 256,
    }


def _parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = FailClosedArgumentParser(
        prog="verisubnet_cli.py",
        description="VeriSubnet V1 Bittensor Airgapped Verification & Strict-CSP Telemetry CLI",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run deterministic end-to-end 256-leaf Bittensor subnet self-test",
    )
    parser.add_argument(
        "--verify-report",
        nargs="?",
        const="__USE_REPORT_PATH_OR_DEFAULT__",
        default=None,
        help="Verify an existing verisubnet_v1_verification_report.json file",
    )
    parser.add_argument(
        "--report-path",
        default=None,
        help="Explicit report JSON path for --verify-report",
    )
    parser.add_argument(
        "--render-explorer",
        action="store_true",
        help="Render verisubnet_explorer.html and verification report JSON into --out-dir",
    )
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Safe external output directory (never overlapping stage directory)",
    )
    if not argv:
        raise ValueError("At least one action flag (--self-test, --verify-report, --render-explorer) is required")
    ns = parser.parse_args(list(argv))
    actions = int(bool(ns.self_test)) + int(ns.verify_report is not None) + int(bool(ns.render_explorer))
    if actions != 1:
        raise ValueError("Specify exactly one of --self-test, --verify-report, or --render-explorer")
    if ns.render_explorer and not ns.out_dir:
        raise ValueError("--render-explorer requires --out-dir")
    return ns


def run_cli(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        validate_env_tmpdirs(STAGE_DIR)
        ns = _parse_args(raw_argv)

        safe_out: Optional[pathlib.Path] = None
        if ns.out_dir is not None:
            safe_out = validate_safe_out_dir(ns.out_dir, STAGE_DIR)

        if ns.self_test:
            if safe_out is not None:
                preprobe_writable_out_dir_and_targets(safe_out, ("verisubnet_v1_selftest.json",))
            report, explorer_html = build_complete_verisubnet_v1_bundle()
            audit_explorer_html_csp(explorer_html)
            summary = verify_verisubnet_v1_report_dict(report, STAGE_DIR)
            stage_report = STAGE_DIR / DEFAULT_REPORT_NAME
            if stage_report.exists():
                on_disk_obj = json.loads(stage_report.read_bytes().decode("ascii"))
                disk_summary = verify_verisubnet_v1_report_dict(on_disk_obj, STAGE_DIR)
                if disk_summary["report_canonical_sha256"] != summary["report_canonical_sha256"]:
                    raise ValueError("Stage report SHA-256 mismatch during --self-test")
            if safe_out is not None:
                materialize_out_dir_and_write_json(safe_out, "verisubnet_v1_selftest.json", summary)
            sys.stdout.write(json.dumps(summary, sort_keys=True, ensure_ascii=True) + "\n")
            return 0

        if ns.verify_report is not None:
            if safe_out is not None:
                preprobe_writable_out_dir_and_targets(safe_out, ("verisubnet_v1_verify_result.json",))
            chosen: str
            if ns.verify_report != "__USE_REPORT_PATH_OR_DEFAULT__":
                if ns.report_path is not None:
                    raise ValueError("Ambiguous dual report path arguments")
                chosen = str(ns.verify_report)
            elif ns.report_path is not None:
                chosen = str(ns.report_path)
            else:
                chosen = str(STAGE_DIR / DEFAULT_REPORT_NAME)

            in_path = validate_safe_input_file(chosen)
            raw_text = in_path.read_bytes().decode("ascii")
            loaded = json.loads(raw_text)
            summary = verify_verisubnet_v1_report_dict(loaded, STAGE_DIR)
            if safe_out is not None:
                materialize_out_dir_and_write_json(safe_out, "verisubnet_v1_verify_result.json", summary)
            sys.stdout.write(json.dumps(summary, sort_keys=True, ensure_ascii=True) + "\n")
            return 0

        if ns.render_explorer:
            if safe_out is None:
                raise ValueError("--out-dir is required for --render-explorer")
            targets = preprobe_writable_out_dir_and_targets(
                safe_out, (DEFAULT_EXPLORER_NAME, DEFAULT_REPORT_NAME)
            )
            report, explorer_html = build_complete_verisubnet_v1_bundle()
            summary = verify_verisubnet_v1_report_dict(report, STAGE_DIR)
            ensure_out_dir_0755(safe_out)
            atomic_write_ascii_0644(targets[0], explorer_html)
            report_text = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
            atomic_write_ascii_0644(targets[1], report_text)
            out_payload: Dict[str, Any] = {
                "explorer_html_sha256": summary["explorer_html_sha256"],
                "ok": True,
                "rendered_files": [DEFAULT_EXPLORER_NAME, DEFAULT_REPORT_NAME],
                "report_canonical_sha256": summary["report_canonical_sha256"],
                "rfc6962_final_merkle_root": summary["rfc6962_final_merkle_root"],
            }
            sys.stdout.write(json.dumps(out_payload, sort_keys=True, ensure_ascii=True) + "\n")
            return 0

        return fail_closed("Unhandled CLI mode")
    except (ValueError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return fail_closed(str(exc))


if __name__ == "__main__":
    raise SystemExit(run_cli())
