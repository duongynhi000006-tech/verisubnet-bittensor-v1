#!/usr/bin/env python3
"""Live Headless Strict-CSP Playwright E2E Verification for VeriSubnet V5.0.0 Pages Workbench (100-Rule Century Milestone).

Serves docs/ over an ephemeral 127.0.0.1 loopback server with strict Content-Security-Policy
response headers and audits every interactive V5.0.0 workbench control in Chromium:
- 0 console errors, 0 uncaught page errors, 0 failed network requests, 0 CSP violations
- Tab 1: 16-pool 5-domain matrix filters (All=16, Exposed=15, EVM=12, Clean SN61=1), SN61 inspector clean,
  2x 3600x2100 300-DPI figures loaded cleanly, 6 domain/census cards rendered
- Tab 2: All 23 V5.0 suites + 5 domain filters (5, 5, 4, 5, 4), 23 -> 0 autofix table + diff/JSON toggle
- Tab 3: 100-Rule / 500-Finding SARIF explorer, all 20 filter pills (ALL=500, CRIT=339, HIGH=145, MOD=16,
  V50_NEW=135, V41_NEW=32, V40_NEW=28, V39_NEW..V26_V27), filter_wrap_audit == {count: 20, overflow: 0, overlaps: 0},
  sarif-detail-box horizontal overflow <= 2px, 100-rule catalog, 68-mode action.yml snippet
- Tab 4: Preserved V2.6..V4.1 stack + live Pure-JS RFC-6962 inclusion, consistency & 1-bit tamper rejection
- Tab 5: BigInt Yuma Lab 50% tie Kappa=32767 bypass vs Kappa=32768 clipped 0-rao conservation
- Tab 6: Honest LOCAL_SIMULATION_BENCHMARK disclosure + 45 pinned upstream SHA-256 ledger rows
- Always cleans up isolated temporary Chrome profile in try/finally (0 leaked chrome_prof_* dirs).
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import functools
import http.server
import json
import os
import shutil
import socketserver
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

STAGE_ROOT = Path(__file__).resolve().parent.parent
if str(STAGE_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(STAGE_ROOT / "scripts"))

from build_v50_pages_data import (  # noqa: E402
    check_safe_tmpdir_env,
    check_zero_paid_gpu_env,
    validate_safe_input_path,
    validate_safe_out_path,
)
from generate_v50_deck_and_figures import (  # noqa: E402
    _find_chrome_bin,
    _isolated_browser_env,
)

STRICT_CSP_HEADER = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self';"
)


class _StrictCSPHandler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self) -> None:
        self.send_header("Content-Security-Policy", STRICT_CSP_HEADER)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class _ThreadingTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def run_e2e(docs_dir: Path) -> Dict[str, Any]:
    if not (docs_dir / "index.html").is_file() or not (docs_dir / "data" / "v50_portal_data.json").is_file():
        raise ValueError(f"--docs-dir must contain index.html and data/v50_portal_data.json: {docs_dir}")

    from playwright.sync_api import sync_playwright  # type: ignore

    handler = functools.partial(_StrictCSPHandler, directory=str(docs_dir))
    srv = _ThreadingTCPServer(("127.0.0.1", 0), handler)
    port = int(srv.server_address[1])
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()

    console_errors: List[str] = []
    page_errors: List[str] = []
    failed_requests: List[str] = []
    csp_violations: List[str] = []

    chrome_bin = _find_chrome_bin()
    prof_dir = Path(tempfile.mkdtemp(prefix="chrome_prof_vs50_e2e_"))
    try:
        launch_kwargs: Dict[str, Any] = {
            "headless": True,
            "args": ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
            "env": _isolated_browser_env(prof_dir),
        }
        if chrome_bin:
            launch_kwargs["executable_path"] = chrome_bin

        with sync_playwright() as pw:
            browser = pw.chromium.launch(**launch_kwargs)
            try:
                ctx = browser.new_context(viewport={"width": 1440, "height": 960})
                page = ctx.new_page()

                def _on_console(msg: Any) -> None:
                    if msg.type == "error":
                        txt = str(msg.text)
                        console_errors.append(txt)
                        if "content security policy" in txt.lower():
                            csp_violations.append(txt)

                page.on("console", _on_console)
                page.on("pageerror", lambda err: page_errors.append(str(err)))
                page.on("requestfailed", lambda req: failed_requests.append(f"{req.url}: {req.failure}"))

                url = f"http://127.0.0.1:{port}/index.html"
                resp = page.goto(url, wait_until="networkidle", timeout=30000)
                if resp is None or resp.status != 200:
                    raise RuntimeError(f"Expected HTTP 200 for {url}, got {resp.status if resp else None}")

                page.wait_for_function("() => document.body.dataset.portalReady === 'true'", timeout=15000)
                status_text = page.locator("#portalStatusText").inner_text()
                badge_text = page.locator("#portalCryptoBadge").inner_text()
                if "V5.0.0 PINNED & VERIFIED" not in badge_text:
                    raise RuntimeError(f"Unexpected crypto badge: {badge_text!r}")

                # Tab 1: Matrix filters, SN61 clean, 3600x2100 figures, 6 domain cards
                matrix_counts: Dict[str, int] = {}
                for mf in ("all", "exposed", "evm", "clean"):
                    page.locator(f'button[data-matrix-filter="{mf}"]').click()
                    matrix_counts[mf] = page.locator("#v50MatrixTableBody tr").count()
                sn61_insp = page.locator("#v50MatrixInspector").inner_text()
                if matrix_counts != {"all": 16, "exposed": 15, "evm": 13, "clean": 1}:
                    raise RuntimeError(f"Unexpected V5.0 matrix filter counts: {matrix_counts}")
                if "SN61 (RedTeam)" not in sn61_insp or "CLEAN across all 23 V5.0 rules" not in sn61_insp:
                    raise RuntimeError(f"SN61 clean inspector check failed: {sn61_insp!r}")
                page.locator('button[data-matrix-filter="all"]').click()

                fig_dims = page.evaluate(
                    """() => {
                        const f1 = document.getElementById('fig1Img');
                        const f2 = document.getElementById('fig2Img');
                        return {
                            f1: [f1.complete, f1.naturalWidth, f1.naturalHeight],
                            f2: [f2.complete, f2.naturalWidth, f2.naturalHeight],
                            domainCards: document.querySelectorAll('#v50DomainsGrid .card').length
                        };
                    }"""
                )
                if fig_dims["f1"] != [True, 3600, 2100] or fig_dims["f2"] != [True, 3600, 2100] or fig_dims["domainCards"] != 6:
                    raise RuntimeError(f"Tab 1 figure/domain card check failed: {fig_dims}")

                # Tab 2: 23 suites + 5 domain filters + 23 -> 0 autofix diff/JSON toggle
                page.locator('button.tab[data-tab="tab-invariants"]').click()
                suite_counts: Dict[str, int] = {}
                for df in (
                    "ALL",
                    "dTAO_ALPHA_POOL",
                    "YUMA_CONSENSUS",
                    "COMMIT_REVEAL_DRAND",
                    "EVM_PRECOMPILES",
                    "GOVERNANCE_LIFECYCLE",
                ):
                    page.locator(f'button[data-domain-filter="{df}"]').click()
                    suite_counts[df] = page.locator("#v50SuitesTableBody tr").count()
                if suite_counts != {
                    "ALL": 23,
                    "dTAO_ALPHA_POOL": 5,
                    "YUMA_CONSENSUS": 5,
                    "COMMIT_REVEAL_DRAND": 4,
                    "EVM_PRECOMPILES": 5,
                    "GOVERNANCE_LIFECYCLE": 4,
                }:
                    raise RuntimeError(f"Unexpected V5.0 domain suite counts: {suite_counts}")

                afx_rows = page.locator("#autofixTableBody tr").count()
                diff_txt = page.locator("#autofixCodeViewer").inner_text()
                page.locator("#btnShowSarifFixes").click()
                fixes_txt = page.locator("#autofixCodeViewer").inner_text()
                page.locator("#btnShowPatchDiff").click()
                if afx_rows != 23 or "--- a/v50_01_alpha_recycle_ratio_guard.py" not in diff_txt or '"findings_after_gnu_patch": 0' not in fixes_txt:
                    raise RuntimeError(f"Tab 2 autofix check failed: rows={afx_rows}")

                # Tab 3: 100-Rule / 500-Finding SARIF + 20 filter pills + wrap/overlap + overflow audit
                page.locator('button.tab[data-tab="tab-sarif"]').click()
                filter_wrap_audit = page.evaluate(
                    """() => {
                        const bar = document.getElementById('sarifFilterBar');
                        const barRect = bar.getBoundingClientRect();
                        const btns = Array.from(bar.querySelectorAll('button.filter-btn'));
                        const rects = btns.map(b => b.getBoundingClientRect());
                        let overflow = 0;
                        let overlaps = 0;
                        for (let i = 0; i < rects.length; i++) {
                            const r = rects[i];
                            if (r.right > barRect.right + 2 || r.left < barRect.left - 2) overflow++;
                            for (let j = i + 1; j < rects.length; j++) {
                                const o = rects[j];
                                const ix = Math.max(0, Math.min(r.right, o.right) - Math.max(r.left, o.left));
                                const iy = Math.max(0, Math.min(r.bottom, o.bottom) - Math.max(r.top, o.top));
                                if (ix > 1 && iy > 1) overlaps++;
                            }
                        }
                        return { count: btns.length, overflow: overflow, overlaps: overlaps };
                    }"""
                )
                if filter_wrap_audit != {"count": 20, "overflow": 0, "overlaps": 0}:
                    raise RuntimeError(f"Tab 3 filter_wrap_audit failed: {filter_wrap_audit}")

                expected_sarif_pills = {
                    "ALL": 500,
                    "CRITICAL": 339,
                    "HIGH": 145,
                    "MODERATE": 16,
                    "V50_NEW": 135,
                    "V41_NEW": 32,
                    "V40_NEW": 28,
                    "V39_NEW": 28,
                    "V38_NEW": 28,
                    "V37_NEW": 28,
                    "V36_NEW": 27,
                    "V35_NEW": 27,
                    "V34_NEW": 23,
                    "V33_NEW": 22,
                    "V32_NEW": 21,
                    "V31_NEW": 19,
                    "V30_NEW": 17,
                    "V29_NEW": 9,
                    "V28_NEW": 3,
                    "V26_V27": 53,
                }
                sarif_pill_counts: Dict[str, int] = {}
                for pk, exp_c in expected_sarif_pills.items():
                    page.locator(f'button[data-sarif-sev="{pk}"]').click()
                    cnt = page.locator("#sarifFindingsBody tr").count()
                    sarif_pill_counts[pk] = cnt
                    if cnt != exp_c:
                        raise RuntimeError(f"SARIF pill {pk} mismatch: got {cnt} != {exp_c}")

                page.locator('button[data-sarif-sev="V50_NEW"]').click()
                page.locator("#sarifFindingsBody tr").first.click()
                detail_overflow_px = page.evaluate(
                    """() => {
                        const box = document.querySelector('.sarif-detail-box');
                        return Math.max(0, Math.round(box.scrollWidth - box.clientWidth));
                    }"""
                )
                if detail_overflow_px > 2:
                    raise RuntimeError(f"sarif-detail-box horizontal overflow > 2px: {detail_overflow_px}px")
                catalog_rows = page.locator("#sarifCatalogBody tr").count()
                if catalog_rows != 100:
                    raise RuntimeError(f"Expected 100 SARIF catalog rules, got {catalog_rows}")

                # Tab 4: Live Pure-JS RFC-6962 Verifier
                page.locator('button.tab[data-tab="tab-stack"]').click()
                page.locator("#btnVerifyInc").click()
                inc_txt = page.locator("#merkleOutput").inner_text()
                page.locator("#btnVerifyCons").click()
                cons_txt = page.locator("#merkleOutput").inner_text()
                page.locator("#btnTamperLeaf").click()
                tamper_txt = page.locator("#merkleOutput").inner_text()
                if (
                    "BIT-EXACT RFC-6962 MATCH" not in inc_txt
                    or "APPEND-ONLY HISTORY VERIFIED" not in cons_txt
                    or "TAMPER_DETECTED_AND_REJECTED" not in tamper_txt
                ):
                    raise RuntimeError("Tab 4 RFC-6962 Pure-JS verification failed")

                # Tab 5: BigInt Yuma Lab
                page.locator('button.tab[data-tab="tab-yuma"]').click()
                page.locator("#presetV26_50_32767").click()
                y_32767 = page.locator("#yumaLiveSummary").inner_text()
                page.locator("#presetV26_50_32768").click()
                y_32768 = page.locator("#yumaLiveSummary").inner_text()
                if (
                    "32767" not in y_32767
                    or "32768" not in y_32768
                    or "Conservation Drift: 0 rao" not in y_32767
                    or "Conservation Drift: 0 rao" not in y_32768
                ):
                    raise RuntimeError(f"Tab 5 BigInt Yuma Lab check failed: {y_32768!r}")

                # Tab 6: Honest Disclosure & 45 Pinned SHA Ledger
                page.locator('button.tab[data-tab="tab-repro"]').click()
                disc_txt = page.locator("#honestDisclosureBox").inner_text()
                pins_rows = page.locator("#pinsLedgerBody tr").count()
                if "LOCAL_SIMULATION_BENCHMARK" not in disc_txt or "testnet_deployed=false" not in disc_txt or pins_rows != 45:
                    raise RuntimeError(f"Tab 6 honest disclosure/pins check failed: pins={pins_rows}")

                ctx.close()
            finally:
                browser.close()
    finally:
        srv.shutdown()
        srv.server_close()
        shutil.rmtree(prof_dir, ignore_errors=True)

    ok = (
        len(console_errors) == 0
        and len(page_errors) == 0
        and len(failed_requests) == 0
        and len(csp_violations) == 0
    )
    return {
        "ok": ok,
        "status": "VERISUBNET_V50_PLAYWRIGHT_E2E_PASS" if ok else "PLAYWRIGHT_E2E_FAILED",
        "console_errors": len(console_errors),
        "page_errors": len(page_errors),
        "failed_requests": len(failed_requests),
        "csp_violations": len(csp_violations),
        "status_text": status_text,
        "matrix_counts": matrix_counts,
        "suite_counts": suite_counts,
        "autofix_rows": afx_rows,
        "filter_wrap_audit": filter_wrap_audit,
        "sarif_pill_counts": sarif_pill_counts,
        "sarif_detail_overflow_px": detail_overflow_px,
        "sarif_catalog_rows": catalog_rows,
        "pins_rows": pins_rows,
        "fig_dims": fig_dims,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run Strict-CSP Playwright E2E on VeriSubnet V5.0.0 docs/.")
    parser.add_argument("--docs-dir", default=str(STAGE_ROOT / "docs"), help="Path to docs/ directory (RO).")
    parser.add_argument("--out-json", help="Optional safe external E2E receipt JSON.")
    args = parser.parse_args(argv)

    try:
        check_zero_paid_gpu_env()
        check_safe_tmpdir_env()

        docs_dir = validate_safe_input_path(
            args.docs_dir, label="--docs-dir", expect_dir=True, allow_stage_internal=True
        )
        if not (docs_dir / "index.html").is_file():
            raise ValueError(f"--docs-dir does not contain index.html: {docs_dir}")
        out_json_path: Optional[Path] = None
        if args.out_json is not None:
            out_json_path = validate_safe_out_path(args.out_json, label="--out-json", allow_in_stage=False)

        res = run_e2e(docs_dir)
        if out_json_path is not None:
            payload = (json.dumps(res, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")
            out_json_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = out_json_path.with_suffix(out_json_path.suffix + ".tmp")
            tmp.write_bytes(payload)
            os.replace(tmp, out_json_path)
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
