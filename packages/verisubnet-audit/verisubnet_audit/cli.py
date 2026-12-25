# SPDX-License-Identifier: MIT
"""
Command-line interface for `verisubnet-audit` (v2.3.0).

Exit Codes:
  0: Audit or dry-run succeeded (and passed `--fail-on` threshold if specified).
  1: Audit succeeded, and SARIF findings met/exceeded `--fail-on` CI gate threshold.
  2: Fail-closed security, schema, pin, restricted-token, traversal, symlink, or CLI argument error.

100% Pure Python 3.10+ stdlib (zero external deps, zero assert, zero bare except).
"""

import sys

sys.dont_write_bytecode = True

import errno
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import __version__
from .metrics import audit_finney_snapshot
from .reporters import (
    SEVERITY_RANK,
    build_sarif_v210,
    max_sarif_severity_rank,
    render_json_report,
    render_markdown_report,
)
from .security import (
    AuditSecurityError,
    FailClosedArgParser,
    OnceStoreAction,
    OnceStoreTrueAction,
    atomic_write_ascii_0644,
    load_strict_json_file,
    sha256_file,
    validate_safe_input_file,
    validate_safe_output_path,
)
from .testnet_preflight import run_testnet_preflight_dryrun

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
STAGE_ROOT = PACKAGE_ROOT.parent.parent if PACKAGE_ROOT.parent.name == "packages" else PACKAGE_ROOT


def build_parser() -> FailClosedArgParser:
    p = FailClosedArgParser(
        prog="verisubnet-audit",
        description="Zero-dependency Bittensor Subtensor Yuma Cartel-Risk, SARIF 2.1.0 & Testnet Pre-Flight CLI.",
    )
    p.add_argument("--version", action=OnceStoreTrueAction, help="Print package version and exit.")
    p.add_argument("--snapshot", action=OnceStoreAction, type=str, default=None, help="Offline Finney census snapshot JSON path.")
    p.add_argument("--testnet-dry-run", action=OnceStoreTrueAction, help="Run deterministic Bittensor Testnet CRv3/PoI pre-flight dry-run.")
    p.add_argument("--testnet-receipt", action=OnceStoreAction, type=str, default=None, help="Optional pinned Testnet RPC receipt JSON.")
    p.add_argument("--planned-netuid", action=OnceStoreAction, type=int, default=0, help="Placeholder NetUID for CRv3 dry-run (default 0).")
    p.add_argument("--out-json", action=OnceStoreAction, type=str, default=None, help="Optional safe external path to write JSON output.")
    p.add_argument("--out-sarif", action=OnceStoreAction, type=str, default=None, help="Optional safe external path to write OASIS SARIF v2.1.0 output.")
    p.add_argument("--out-md", action=OnceStoreAction, type=str, default=None, help="Optional safe external path to write Markdown report.")
    p.add_argument(
        "--fail-on",
        action=OnceStoreAction,
        type=str,
        default="none",
        choices=("none", "moderate", "high", "critical"),
        help="CI exit-code gate severity threshold (returns rc=1 if triggered; default: none).",
    )
    p.add_argument("--strict-pins", action=OnceStoreTrueAction, help="Require exact pinned Block #9,800,186 / Testnet receipt SHA-256 hashes.")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not raw_argv:
        sys.stderr.write("[VERISUBNET_AUDIT_FAIL_CLOSED] Empty arguments forbidden. Pass --snapshot or --testnet-dry-run.\n")
        return 2

    parser = build_parser()
    protected = (PACKAGE_ROOT, STAGE_ROOT)
    try:
        args = parser.parse_args(raw_argv)
        if args.version:
            print(f"verisubnet-audit {__version__}")
            return 0

        if not args.snapshot and not args.testnet_dry_run:
            raise AuditSecurityError("Specify at least one mode: --snapshot <path> or --testnet-dry-run")

        if args.planned_netuid < 0 or args.planned_netuid > 65_535:
            raise AuditSecurityError(f"--planned-netuid out of u16 range: {args.planned_netuid}")

        # Validate all output paths BEFORE running audit / emitting anything
        out_json_p = validate_safe_output_path(args.out_json, protected) if args.out_json is not None else None
        out_sarif_p = validate_safe_output_path(args.out_sarif, protected) if args.out_sarif is not None else None
        out_md_p = validate_safe_output_path(args.out_md, protected) if args.out_md is not None else None

        if (out_sarif_p is not None or out_md_p is not None) and not args.snapshot:
            raise AuditSecurityError("--out-sarif and --out-md require --snapshot <finney_json>")

        combined: Dict[str, Any] = {}
        exit_code = 0

        if args.snapshot:
            snap_p = validate_safe_input_file(args.snapshot)
            snap_sha = sha256_file(snap_p)
            snap_data = load_strict_json_file(snap_p)
            audit_report = audit_finney_snapshot(snap_data, snap_sha, strict_pins=bool(args.strict_pins))
            sarif_doc = build_sarif_v210(audit_report, artifact_uri=snap_p.name)
            md_text = render_markdown_report(audit_report, sarif_doc)

            if out_sarif_p is not None:
                sarif_sha = atomic_write_ascii_0644(out_sarif_p, render_json_report(sarif_doc))
                audit_report["emitted_sarif_sha256"] = sarif_sha
            if out_md_p is not None:
                md_sha = atomic_write_ascii_0644(out_md_p, md_text)
                audit_report["emitted_markdown_sha256"] = md_sha

            combined["snapshot_audit"] = audit_report
            combined["sarif_results_count"] = len(sarif_doc["runs"][0]["results"])

            gate_rank = SEVERITY_RANK[args.fail_on.upper()]
            if gate_rank > 0 and max_sarif_severity_rank(sarif_doc) >= gate_rank:
                exit_code = 1

        if args.testnet_dry_run:
            receipt_data = None
            receipt_sha = None
            if args.testnet_receipt is not None:
                rec_p = validate_safe_input_file(args.testnet_receipt)
                receipt_sha = sha256_file(rec_p)
                receipt_data = load_strict_json_file(rec_p)
            dryrun = run_testnet_preflight_dryrun(
                testnet_receipt=receipt_data,
                receipt_sha256=receipt_sha,
                planned_netuid=int(args.planned_netuid),
                strict_pins=bool(args.strict_pins),
            )
            combined["testnet_dry_run"] = dryrun
            if not dryrun["ok"]:
                raise AuditSecurityError("Testnet pre-flight dry-run failed internal invariant checks")

        # Emit single concise top-level JSON document if only one mode requested, or combined object if both
        payload: Dict[str, Any]
        if args.snapshot and not args.testnet_dry_run:
            payload = combined["snapshot_audit"]
            payload["sarif_results_count"] = combined["sarif_results_count"]
        elif args.testnet_dry_run and not args.snapshot:
            payload = combined["testnet_dry_run"]
        else:
            payload = {
                "schema": "verisubnet.v23.combined_audit_and_preflight",
                "tool": "verisubnet-audit",
                "version": __version__,
                **combined,
            }

        rendered = render_json_report(payload)
        if out_json_p is not None:
            atomic_write_ascii_0644(out_json_p, rendered)
        sys.stdout.write(rendered)
        return exit_code
    except AuditSecurityError as exc:
        sys.stderr.write(f"[VERISUBNET_AUDIT_FAIL_CLOSED] {exc}\n")
        return 2
    except OSError as exc:
        code = 2 if exc.errno in (errno.EACCES, errno.EPERM, errno.EROFS, errno.ENOENT, errno.ENOTDIR, errno.EISDIR) else 1
        sys.stderr.write(f"[VERISUBNET_AUDIT_OS_ERROR] {exc}\n")
        return code


if __name__ == "__main__":
    raise SystemExit(main())
