#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.3 -- Offline Headless Chromium Playwright E2E Verification Harness.

Serves `docs/` over an ephemeral loopback `http://127.0.0.1:<port>/` server with Strict-CSP
HTTP headers (zero external network traffic), drives headless Chromium via Playwright using an
isolated temporary `chrome_prof_vs23_*` profile directory that is ALWAYS deleted in `try/finally`,
and verifies BOTH `docs/index.html` AND `docs/yuma-scanner.html`:
  1. Zero console errors/warnings, zero page errors, zero CSP `securitypolicyviolation` events,
     and zero non-loopback network requests across BOTH pages.
  2. Embedded 300-DPI Finney census PNG loads cleanly (`complete=true`, `3600x2100`) on BOTH pages.
  3. On `index.html`: 6 tabs switch cleanly, 24 TCP PoI traces render, pure-JS SHA-256 RFC-6962
     inclusion PASS + consistency PASS + 1-bit tamper REJECT, 6/6 Attack Lab triggers `6 / 6`,
     BigInt Yuma `28%` produces `0.000000 TAO` & `0 rao` drift, and CLI/SARIF tab renders `4` rules.
  4. On `yuma-scanner.html`: 16-subnet leaderboard with HHI renders `16` rows, interactive OASIS
     SARIF v2.1.0 Explorer filters `41 -> 9 (VS-YUMA-001) -> 16 (VS-YUMA-004) -> 15 (error) ->
     SN64 search -> inspector SHA-256 + jump to BigInt Cartel Lab`, BigInt Lab proves `50%` split
     divergence (`Kappa=32767` `0` clipped `100.00%` trust vs `Kappa=32768` `8` clipped `0.00%`
     trust, `0` rao drift), `13/13` SSRF vectors blocked, and Honest Scope Disclosure verified.
"""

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

SCRIPT_DIR = Path(__file__).resolve().parent
STAGE_ROOT = SCRIPT_DIR.parent
DOCS_DIR = STAGE_ROOT / "docs"
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_v23_pages_data import atomic_write_ascii_json, validate_safe_out_path

CHROME_CANDIDATES = (
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
)


class StrictCspDocsHandler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".js": "text/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".html": "text/html; charset=utf-8",
        ".svg": "image/svg+xml",
        ".png": "image/png",
    }

    def end_headers(self) -> None:
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none';",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        super().end_headers()

    def log_message(self, fmt: str, *args: Any) -> None:
        return


class ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def find_chrome_executable() -> str:
    env_bin = os.environ.get("VERISUBNET_CHROME_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    for cand in CHROME_CANDIDATES:
        if Path(cand).is_file():
            return cand
    found = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    return found or ""


def run_e2e(screenshot_dir: Optional[Path] = None) -> Dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        return {"ok": False, "error": f"playwright unavailable: {exc}"}

    chrome_bin = find_chrome_executable()
    if not chrome_bin:
        return {"ok": False, "error": "Headless Chrome/Chromium binary not found"}

    if screenshot_dir is not None:
        screenshot_dir.mkdir(parents=True, exist_ok=True)

    handler_cls = functools.partial(StrictCspDocsHandler, directory=str(DOCS_DIR))
    server = ReusableThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    prof_dir = tempfile.mkdtemp(prefix="chrome_prof_vs23_")
    console_errors: List[str] = []
    page_errors: List[str] = []
    csp_violations: List[str] = []
    external_requests: List[str] = []
    failures: List[str] = []
    checks: Dict[str, Any] = {}

    try:
        with sync_playwright() as p:
            context = p.chromium.launch_persistent_context(
                user_data_dir=prof_dir,
                executable_path=chrome_bin,
                headless=True,
                args=[
                    "--no-sandbox",
                    "--disable-setuid-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--disable-extensions",
                    "--disable-background-networking",
                    "--disable-sync",
                    "--metrics-recording-only",
                    "--no-first-run",
                ],
                viewport={"width": 1440, "height": 960},
            )
            try:
                page = context.pages[0] if context.pages else context.new_page()
                page.on(
                    "console",
                    lambda msg: console_errors.append(f"{msg.type}: {msg.text}")
                    if msg.type in ("error", "warning")
                    else None,
                )
                page.on("pageerror", lambda err: page_errors.append(str(err)))

                def on_request(req: Any) -> None:
                    url = req.url
                    if not (url.startswith(f"http://127.0.0.1:{port}/") or url.startswith("data:")):
                        external_requests.append(url)

                page.on("request", on_request)
                page.add_init_script(
                    "window.__vsCspViolations = [];"
                    "document.addEventListener('securitypolicyviolation', (e) => {"
                    "  window.__vsCspViolations.push(e.violatedDirective + ':' + e.blockedURI);"
                    "});"
                )

                # --- PART A: docs/index.html ---
                page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="networkidle", timeout=30000)
                page.wait_for_function("document.body.dataset.portalReady === 'true'", timeout=15000)

                idx_fig = page.evaluate(
                    "() => { const img = document.getElementById('overviewCensusFigure');"
                    " return { complete: img.complete, w: img.naturalWidth, h: img.naturalHeight }; }"
                )
                checks["index_figure"] = idx_fig
                if not (idx_fig.get("complete") and idx_fig.get("w") == 3600 and idx_fig.get("h") == 2100):
                    failures.append(f"index.html 300-DPI figure failed to load: {idx_fig}")

                if screenshot_dir is not None:
                    page.screenshot(path=str(screenshot_dir / "v23_index_overview.png"), full_page=True)

                # Tab 2: PoI & RFC-6962 Verifier
                page.locator('button.tab[data-pane="poi"]').click()
                rpc_rows = page.locator("#allRoundsBody tr").count()
                checks["index_rpc_rows"] = rpc_rows
                if rpc_rows != 24:
                    failures.append(f"Expected 24 TCP PoI rows on index.html, got {rpc_rows}")

                page.locator("#btnVerifyInc").click()
                inc_out = page.locator("#merkleOutput").inner_text()
                if "PASS (BIT-EXACT RFC-6962 MATCH)" not in inc_out:
                    failures.append(f"RFC-6962 inclusion failed: {inc_out}")

                page.locator("#btnVerifyCons").click()
                cons_out = page.locator("#merkleOutput").inner_text()
                if "PASS (APPEND-ONLY HISTORY VERIFIED)" not in cons_out:
                    failures.append(f"RFC-6962 consistency failed: {cons_out}")

                page.locator("#btnTamperLeaf").click()
                tamp_out = page.locator("#merkleOutput").inner_text()
                if "TAMPER_DETECTED_AND_REJECTED (PASS)" not in tamp_out:
                    failures.append(f"RFC-6962 tamper rejection failed: {tamp_out}")
                checks["index_rfc6962_ok"] = True

                # Tab 3: 6/6 Attack Lab
                page.locator('button.tab[data-pane="attacks"]').click()
                page.locator("#btnRunAllAttacks").click()
                atk_bar = page.locator("#attackSummaryBar").inner_text()
                if "Triggered: 6 / 6 Vectors" not in atk_bar:
                    failures.append(f"Attack Lab 6/6 failed: {atk_bar}")
                checks["index_attacks_6_of_6"] = True

                # Tab 4: BigInt Yuma Simulator
                page.locator('button.tab[data-pane="yuma"]').click()
                page.locator("#preset28").click()
                yuma_txt = page.locator("#yumaInvariantBox").inner_text()
                if "drift = 0" not in yuma_txt or "0.000000 TAO cartel drain" not in yuma_txt:
                    failures.append(f"index.html BigInt Yuma 28% check failed: {yuma_txt}")
                checks["index_yuma_28_zero_drift"] = True

                # Tab 5: CLI & SARIF
                page.locator('button.tab[data-pane="cli"]').click()
                cli_rules = page.locator("#cliSarifRulesBody tr").count()
                checks["index_cli_sarif_rules"] = cli_rules
                if cli_rules != 4:
                    failures.append(f"Expected 4 SARIF rules on index.html Tab 5, got {cli_rules}")

                # Tab 6: Testnet RPC
                page.locator('button.tab[data-pane="testnet"]').click()
                rpc_meta = page.locator("#rpcReceiptRows").inner_text()
                if "8737217" not in rpc_meta or "live_testnet_netuid_registered=false" not in rpc_meta:
                    failures.append("Testnet RPC receipt or honest scope missing on index.html Tab 6")

                csp_a = page.evaluate("() => window.__vsCspViolations || []")
                csp_violations.extend(csp_a)

                # --- PART B: docs/yuma-scanner.html ---
                page.goto(f"http://127.0.0.1:{port}/yuma-scanner.html", wait_until="networkidle", timeout=30000)
                page.wait_for_function("document.body.dataset.scannerReady === 'true'", timeout=15000)

                scan_fig = page.evaluate(
                    "() => { const img = document.getElementById('scannerCensusFigure');"
                    " return { complete: img.complete, w: img.naturalWidth, h: img.naturalHeight }; }"
                )
                checks["scanner_figure"] = scan_fig
                if not (scan_fig.get("complete") and scan_fig.get("w") == 3600 and scan_fig.get("h") == 2100):
                    failures.append(f"yuma-scanner.html 300-DPI figure failed to load: {scan_fig}")

                lb_rows = page.locator("#subnetTableBody tr").count()
                checks["scanner_leaderboard_rows"] = lb_rows
                if lb_rows != 16:
                    failures.append(f"Expected 16 leaderboard rows, got {lb_rows}")

                if screenshot_dir is not None:
                    page.screenshot(path=str(screenshot_dir / "v23_yuma_scanner_leaderboard.png"), full_page=True)

                # Tab 2: Interactive OASIS SARIF v2.1.0 (41-Finding) Explorer
                page.locator('button.tab[data-pane="sarif"]').click()
                s_all = page.locator("#sarifTableBody tr").count()
                page.locator('#sarifRuleFilters button[data-rule="VS-YUMA-001"]').click()
                s_001 = page.locator("#sarifTableBody tr").count()
                page.locator('#sarifRuleFilters button[data-rule="VS-YUMA-004"]').click()
                s_004 = page.locator("#sarifTableBody tr").count()
                page.locator('#sarifRuleFilters button[data-rule="ALL"]').click()
                page.locator('#sarifLevelFilters button[data-level="error"]').click()
                s_err = page.locator("#sarifTableBody tr").count()
                page.locator("#btnResetSarif").click()

                if screenshot_dir is not None:
                    page.screenshot(path=str(screenshot_dir / "v23_yuma_scanner_sarif.png"), full_page=True)

                page.locator("#sarifSearchInput").fill("SN64")
                s_sn64 = page.locator("#sarifTableBody tr").count()
                insp_txt = page.locator("#sarifInspectorBox").inner_text()
                checks["sarif_counts"] = {
                    "all": s_all,
                    "vs_yuma_001": s_001,
                    "vs_yuma_004": s_004,
                    "error": s_err,
                    "sn64": s_sn64,
                }
                if (s_all, s_001, s_004, s_err) != (41, 9, 16, 15) or s_sn64 < 1:
                    failures.append(f"Unexpected SARIF filter counts: {checks['sarif_counts']}")
                if "SN64" not in insp_txt or "Chutes" not in insp_txt or "partialFingerprints" not in insp_txt:
                    failures.append("SARIF inspector missing SN64 / Chutes / partialFingerprints detail")

                # Jump from SARIF inspector directly into BigInt Cartel Lab
                page.locator("#btnInspectFindingInLab").click()
                sel_val = page.locator("#subnetSelect").input_value()
                checks["sarif_to_lab_netuid"] = sel_val
                if sel_val != "64":
                    failures.append(f"SARIF jump to BigInt Cartel Lab selected netuid={sel_val}, expected 64")

                # Verify 50% Tie Boundary Divergence (Kappa 32767 vs 32768)
                page.locator("#btnPreset50").click()
                page.locator("#kappaMode").select_option("onchain")
                proof_32767 = page.locator("#simProofBox").inner_text()
                page.locator("#kappaMode").select_option("strict")
                proof_32768 = page.locator("#simProofBox").inner_text()
                checks["kappa_50pct_divergence_ok"] = (
                    "clipped_cells=0, cartel_trust=100.00%" in proof_32767
                    and "clipped_cells=8, cartel_trust=0.00%" in proof_32768
                    and "drift = 0 rao" in proof_32767
                    and "drift = 0 rao" in proof_32768
                )
                if not checks["kappa_50pct_divergence_ok"]:
                    failures.append("50% Kappa=32767 vs 32768 BigInt divergence check failed")

                # Tab 4: CLI + 13/13 SSRF Shield
                page.locator('button.tab[data-pane="cli-ssrf"]').click()
                page.locator("#btnRunSsrf").click()
                ssrf_badge = page.locator("#ssrfBadge").inner_text()
                checks["ssrf_badge"] = ssrf_badge
                if "13 / 13 Bypass Vectors Rejected" not in ssrf_badge:
                    failures.append(f"Expected 13/13 SSRF shield badge, got: {ssrf_badge}")

                # Tab 5: Honest Scope Disclosure
                page.locator('button.tab[data-pane="scope"]').click()
                scope_txt = page.locator("#scopeCardsGrid").inner_text()
                if "FALSE" not in scope_txt or "TRUE" not in scope_txt:
                    failures.append("Honest Scope Disclosure cards missing TRUE/FALSE states")

                csp_b = page.evaluate("() => window.__vsCspViolations || []")
                csp_violations.extend(csp_b)
            finally:
                context.close()
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(prof_dir, ignore_errors=True)

    if console_errors:
        failures.append(f"Console errors/warnings detected: {console_errors}")
    if page_errors:
        failures.append(f"Uncaught page errors detected: {page_errors}")
    if csp_violations:
        failures.append(f"CSP violations detected: {csp_violations}")
    if external_requests:
        failures.append(f"External network requests detected: {external_requests}")

    return {
        "status": "VERISUBNET_V23_PAGES_PLAYWRIGHT_E2E_PASS" if not failures else "PLAYWRIGHT_E2E_FAIL",
        "ok": len(failures) == 0,
        "chrome_bin": chrome_bin,
        "console_errors": len(console_errors),
        "page_errors": len(page_errors),
        "csp_violations": len(csp_violations),
        "external_requests": len(external_requests),
        "checks": checks,
        "failures": failures,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="VeriSubnet V2.3 Offline Headless Chromium Playwright E2E Harness")
    parser.add_argument("--screenshot-dir", default="", help="Optional safe directory outside stage for visual QA PNGs")
    parser.add_argument("--out-json", default="", help="Optional safe output JSON receipt path")
    args = parser.parse_args(argv)

    try:
        shot_dir: Optional[Path] = None
        if args.screenshot_dir:
            shot_dir = validate_safe_out_path(args.screenshot_dir, forbidden_roots=[STAGE_ROOT])
        result = run_e2e(screenshot_dir=shot_dir)
        if args.out_json:
            out_p = validate_safe_out_path(args.out_json, forbidden_roots=[STAGE_ROOT])
            atomic_write_ascii_json(out_p, result)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result.get("ok") else 2
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
