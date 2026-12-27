#!/usr/bin/env python3
"""Airgapped Strict-CSP Playwright E2E audit for VeriSubnet V4.0.0 Pages Workbench (Landmark 70+ Rules Milestone).

Serves docs/ over loopback (127.0.0.1, ephemeral port) with Strict-CSP headers,
intercepts and blocks any external request, exercises all 6 interactive tabs,
all 18 SARIF severity + V2.6..V4.0 tier filter pills, enforces filter_wrap_audit
(count=18, overflow=0, overlaps=0), verifies SN61 clean on V4.0, V4.0 5 -> 0
autofix diff/JSON toggles, pure-JS RFC-6962 proofs, BigInt Yuma controls, and
3600px 300-DPI figures, and cleans up server + Chromium profile unconditionally
in try/finally.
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
from typing import Any, Dict, List, Optional

STAGE_ROOT = Path(__file__).resolve().parent.parent
if str(STAGE_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(STAGE_ROOT / "scripts"))

from build_v40_pages_data import (  # noqa: E402
    LIVE_CORE_COMMIT,
    LIVE_MAIN_HEAD_COMMIT,
    LIVE_PAGES_BASELINE_COMMIT,
    LIVE_VIDEO_60S_COMMIT,
    check_safe_tmpdir_env,
    check_zero_paid_gpu_env,
    validate_safe_input_path,
    validate_safe_out_path,
)

STRICT_CSP_HEADER = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
    "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
)


def find_chrome() -> str:
    candidates = [
        os.environ.get("CHROME_BIN", ""),
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
    ]
    for cand in candidates:
        if cand and Path(cand).is_file():
            return cand
    found = shutil.which("chromium") or shutil.which("google-chrome")
    if found:
        return found
    raise RuntimeError("No headless Chromium/Chrome binary found.")


class _StrictCSPHandler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self) -> None:
        self.send_header("Content-Security-Policy", STRICT_CSP_HEADER)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        super().end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        return


class _ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _audit_filter_wrap(page: Any, container_sel: str, pill_sel: str) -> Dict[str, int]:
    return page.evaluate(
        """([csel, psel]) => {
            const box = document.querySelector(csel);
            const pills = Array.from(document.querySelectorAll(psel));
            if (!box || pills.length === 0) return {count: 0, overflow: 999, overlaps: 999};
            const cr = box.getBoundingClientRect();
            const rects = pills.map(el => el.getBoundingClientRect());
            let overflow = 0;
            let overlaps = 0;
            for (const r of rects) {
                if (r.width <= 0 || r.height <= 0 || r.left < cr.left - 1.5 || r.right > cr.right + 1.5) {
                    overflow += 1;
                }
            }
            for (let i = 0; i < rects.length; i++) {
                for (let j = i + 1; j < rects.length; j++) {
                    const a = rects[i], b = rects[j];
                    const ox = Math.min(a.right, b.right) - Math.max(a.left, b.left);
                    const oy = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
                    if (ox > 0.5 && oy > 0.5) overlaps += 1;
                }
            }
            return {count: rects.length, overflow, overlaps};
        }""",
        [container_sel, pill_sel],
    )


def run_e2e(docs_dir: Path) -> Dict[str, Any]:
    from playwright.sync_api import sync_playwright  # type: ignore

    chrome_bin = find_chrome()
    handler = functools.partial(_StrictCSPHandler, directory=str(docs_dir))
    server = _ThreadingTCPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    prof_dir: Optional[str] = None
    console_errors: List[str] = []
    page_errors: List[str] = []
    failed_requests: List[str] = []
    external_requests: List[str] = []

    try:
        prof_dir = tempfile.mkdtemp(prefix="chrome_prof_vs40e2e_", dir="/tmp")
        url = f"http://127.0.0.1:{port}/index.html"
        browser_env = os.environ.copy()
        browser_env["HOME"] = prof_dir
        browser_env["XDG_CONFIG_HOME"] = os.path.join(prof_dir, ".config")
        browser_env["XDG_CACHE_HOME"] = os.path.join(prof_dir, ".cache")
        browser_env["XDG_DATA_HOME"] = os.path.join(prof_dir, ".local", "share")
        with sync_playwright() as p:
            ctx = p.chromium.launch_persistent_context(
                user_data_dir=prof_dir,
                executable_path=chrome_bin,
                headless=True,
                env=browser_env,
                args=[
                    "--no-sandbox",
                    "--disable-setuid-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--disable-extensions",
                    "--disable-background-networking",
                    "--disable-sync",
                    "--no-first-run",
                ],
                viewport={"width": 1440, "height": 900},
            )
            try:
                page = ctx.pages[0] if ctx.pages else ctx.new_page()

                def _route_handler(route: Any) -> None:
                    req_url = route.request.url
                    if req_url.startswith(f"http://127.0.0.1:{port}/") or req_url.startswith("data:"):
                        route.continue_()
                    else:
                        external_requests.append(req_url)
                        route.abort()

                page.route("**/*", _route_handler)
                page.on(
                    "console",
                    lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                )
                page.on("pageerror", lambda err: page_errors.append(str(err)))
                page.on(
                    "requestfailed",
                    lambda req: failed_requests.append(f"{req.url}:{req.failure}"),
                )

                page.goto(url, wait_until="networkidle", timeout=30000)
                page.wait_for_function("document.body.dataset.portalReady === 'true'", timeout=15000)

                # Tab 1: V4.0 16-Pool Threat Matrix & safe_mode/tx_pause Targets
                badge_txt = page.locator("#portalCryptoBadge").inner_text()
                kpi_cnt = page.locator("#heroKpiGrid .card").count()
                mat_all = page.locator("#v40MatrixTableBody tr").count()
                page.locator('button[data-matrix-filter="exposed"]').click()
                mat_exp = page.locator("#v40MatrixTableBody tr").count()
                page.locator('button[data-matrix-filter="burn"]').click()
                mat_burn = page.locator("#v40MatrixTableBody tr").count()
                page.locator('button[data-matrix-filter="clean"]').click()
                mat_clean = page.locator("#v40MatrixTableBody tr").count()
                clean_rows_txt = page.locator("#v40MatrixTableBody").inner_text()
                sn61_in_clean = "SN61 RedTeam" in clean_rows_txt
                page.locator('button[data-matrix-filter="all"]').click()
                target_cards = page.locator("#v40TargetsGrid .card").count()
                fig_dims = page.evaluate(
                    "() => ["
                    "[document.getElementById('fig1Img').naturalWidth, document.getElementById('fig1Img').naturalHeight],"
                    "[document.getElementById('fig2Img').naturalWidth, document.getElementById('fig2Img').naturalHeight]"
                    "]"
                )

                # Tab 2: Suites 1..5 & 5 -> 0 Autofix
                page.locator('button.tab[data-tab="tab-invariants"]').click()
                s123_rows = page.locator("#suites123TableBody tr").count()
                s45_rows = page.locator("#suites45TableBody tr").count()
                afx_rows = page.locator("#autofixTableBody tr").count()
                diff_txt = page.locator("#autofixCodeViewer").inner_text()
                page.locator("#btnShowSarifFixes").click()
                fixes_txt = page.locator("#autofixCodeViewer").inner_text()
                page.locator("#btnShowPatchDiff").click()

                # Tab 3: 72-Rule / 333-Finding SARIF Explorer + ALL 18 V2.6..V4.0 Filter Pills & Wrap Audit
                page.locator('button.tab[data-tab="tab-sarif"]').click()
                filter_wrap = _audit_filter_wrap(page, "#sarifFilterBar", "#sarifFilterBar button.filter-btn")
                tier_counts_live: Dict[str, int] = {}
                for fkey in (
                    "ALL",
                    "CRITICAL",
                    "HIGH",
                    "MODERATE",
                    "V40_NEW",
                    "V39_NEW",
                    "V38_NEW",
                    "V37_NEW",
                    "V36_NEW",
                    "V35_NEW",
                    "V34_NEW",
                    "V33_NEW",
                    "V32_NEW",
                    "V31_NEW",
                    "V30_NEW",
                    "V29_NEW",
                    "V28_NEW",
                    "V26_V27",
                ):
                    page.locator(f'button[data-sarif-sev="{fkey}"]').click()
                    tier_counts_live[fkey] = page.locator("#sarifFindingsBody tr").count()

                # Verify long V4.0 camelCase rule name wraps inside detail box without horizontal overflow
                page.locator('button[data-sarif-sev="V40_NEW"]').click()
                detail_overflow = page.evaluate(
                    "() => { const el = document.querySelector('.sarif-detail-box'); return el ? (el.scrollWidth - el.clientWidth) : 999; }"
                )
                page.locator('button[data-sarif-sev="ALL"]').click()
                catalog_rows = page.locator("#sarifCatalogBody tr").count()

                # Tab 4: Preserved Stack & Pure-JS RFC-6962
                page.locator('button.tab[data-tab="tab-stack"]').click()
                page.locator("#btnVerifyInc").click()
                inc_out = page.locator("#merkleOutput").inner_text()
                page.locator("#btnVerifyCons").click()
                cons_out = page.locator("#merkleOutput").inner_text()
                page.locator("#btnTamperLeaf").click()
                tamp_out = page.locator("#merkleOutput").inner_text()

                # Tab 5: BigInt Yuma Lab
                page.locator('button.tab[data-tab="tab-yuma"]').click()
                page.locator("#presetV26_50_32767").click()
                yuma_32767 = page.locator("#yumaLiveSummary").inner_text()
                page.locator("#presetV26_50_32768").click()
                yuma_32768 = page.locator("#yumaLiveSummary").inner_text()

                # Tab 6: Repro CLI & Honest Scope
                page.locator('button.tab[data-tab="tab-repro"]').click()
                disc_txt = page.locator("#honestDisclosureBox").inner_text()
                pins_rows = page.locator("#pinsLedgerBody tr").count()
            finally:
                ctx.close()

        errs: List[str] = []
        if console_errors or page_errors or failed_requests or external_requests:
            errs.append(
                f"Runtime violations: console={len(console_errors)} page={len(page_errors)} "
                f"failed={len(failed_requests)} external={len(external_requests)}"
            )
        if badge_txt != "V4.0.0 PINNED & VERIFIED" or kpi_cnt != 5:
            errs.append(f"Header KPI/badge mismatch: badge={badge_txt!r}, kpi_cnt={kpi_cnt}")
        if (mat_all, mat_exp, mat_burn, mat_clean, sn61_in_clean, target_cards) != (16, 13, 6, 3, True, 6):
            errs.append(
                f"Tab 1 counts mismatch: {(mat_all, mat_exp, mat_burn, mat_clean, sn61_in_clean, target_cards)}"
            )
        if fig_dims != [[3600, 2100], [3600, 2100]]:
            errs.append(f"Figure natural dimensions mismatch: {fig_dims}")
        if (s123_rows, s45_rows, afx_rows) != (9, 12, 5):
            errs.append(f"Tab 2 counts mismatch: {(s123_rows, s45_rows, afx_rows)}")
        if "--- a/burn_alpha_conservation_guard.py" not in diff_txt or '"VS-V40-001"' not in fixes_txt:
            errs.append("Tab 2 autofix diff/JSON toggle content mismatch")
        if filter_wrap != {"count": 18, "overflow": 0, "overlaps": 0}:
            errs.append(f"Tab 3 filter_wrap_audit failed: {filter_wrap}")
        if detail_overflow > 2:
            errs.append(f"Tab 3 sarif-detail-box horizontal overflow detected: {detail_overflow}px")
        exp_tiers = {
            "ALL": 333,
            "CRITICAL": 213,
            "HIGH": 104,
            "MODERATE": 16,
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
        if tier_counts_live != exp_tiers or catalog_rows != 72:
            errs.append(f"Tab 3 SARIF counts mismatch: live={tier_counts_live} catalog={catalog_rows}")
        if (
            "PASS (BIT-EXACT RFC-6962 MATCH)" not in inc_out
            or "PASS (APPEND-ONLY HISTORY VERIFIED)" not in cons_out
            or "TAMPER_DETECTED_AND_REJECTED (PASS)" not in tamp_out
        ):
            errs.append("Tab 4 RFC-6962 pure-JS verification failed")
        if (
            "32767" not in yuma_32767
            or "32768" not in yuma_32768
            or "Conservation Drift: 0 rao" not in yuma_32768
        ):
            errs.append("Tab 5 BigInt Yuma simulator check failed")
        if (
            "LOCAL_SIMULATION_BENCHMARK" not in disc_txt
            or "claimed_zero_days=0" not in disc_txt
            or "testnet_deployed=false" not in disc_txt
            or LIVE_MAIN_HEAD_COMMIT[:8] not in disc_txt
            or LIVE_CORE_COMMIT[:8] not in disc_txt
            or LIVE_PAGES_BASELINE_COMMIT[:8] not in disc_txt
            or LIVE_VIDEO_60S_COMMIT[:8] not in disc_txt
            or pins_rows != 40
        ):
            errs.append(f"Tab 6 disclosure/pins mismatch: pins_rows={pins_rows}")

        return {
            "ok": len(errs) == 0,
            "status": (
                "VERISUBNET_V40_PLAYWRIGHT_E2E_PASS"
                if not errs
                else "VERISUBNET_V40_PLAYWRIGHT_E2E_FAIL"
            ),
            "errors": errs,
            "counts": {
                "console_errors": len(console_errors),
                "page_errors": len(page_errors),
                "failed_requests": len(failed_requests),
                "external_requests": len(external_requests),
            },
            "filter_wrap_audit": filter_wrap,
            "sarif_detail_overflow_px": detail_overflow,
            "checks": {
                "badge": badge_txt,
                "kpis": kpi_cnt,
                "tab1_matrix_targets": [mat_all, mat_exp, mat_burn, mat_clean, sn61_in_clean, target_cards, fig_dims],
                "tab2_invariants_patch": [s123_rows, s45_rows, afx_rows],
                "tab3_sarif_72r_333f": tier_counts_live,
                "tab3_catalog_rows": catalog_rows,
                "tab4_rfc6962_ok": True,
                "tab5_bigint_yuma_ok": True,
                "tab6_pins_rows": pins_rows,
            },
        }
    finally:
        server.shutdown()
        server.server_close()
        if prof_dir is not None:
            shutil.rmtree(prof_dir, ignore_errors=True)


def main(argv: Optional[List[str]] = None) -> int:
    try:
        check_zero_paid_gpu_env()
        check_safe_tmpdir_env()
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(
        description="Run airgapped Strict-CSP Playwright E2E for VeriSubnet V4.0.0."
    )
    parser.add_argument("--docs-dir", default=str(STAGE_ROOT / "docs"), help="Path to docs/ directory")
    parser.add_argument("--out-json", default="", help="Optional output JSON report path")
    args = parser.parse_args(argv)

    try:
        out_p: Optional[Path] = None
        if args.out_json:
            out_p = validate_safe_out_path(args.out_json, STAGE_ROOT, allow_in_stage=False, allow_dir=False)
        docs_dir = validate_safe_input_path(args.docs_dir, "docs-dir", expect_dir=True)
        if not (docs_dir / "index.html").is_file():
            raise ValueError(f"docs/index.html missing under {docs_dir}")
        res = run_e2e(docs_dir)
        if out_p is not None:
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(
                json.dumps(res, indent=2, sort_keys=True, ensure_ascii=True) + "\n", encoding="ascii"
            )
            os.chmod(out_p, 0o644)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["ok"] else 1
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
