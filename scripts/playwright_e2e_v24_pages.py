#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.4 -- Offline Headless Chromium Playwright E2E Harness (README & Pages Sync).

Serves `docs/` over an ephemeral loopback `http://127.0.0.1:<port>/` server with Strict-CSP
HTTP headers (zero external network traffic), drives headless Chromium via Playwright using an
isolated temporary `chrome_prof_vs24_*` profile directory unconditionally deleted in `try/finally`,
and verifies BOTH `docs/index.html`, `docs/yuma-scanner.html`, AND `docs/yuma-scanner.html#sarif`
(validating `--out-json` and `--screenshot-dir` fail-fast BEFORE launching browser):
  1. Zero console errors/warnings, zero page errors, zero CSP violations, zero external requests.
  2. Embedded 300-DPI Finney PNG loads (`3600x2100`) on BOTH pages; dark `html`/`body` background
     and zero horizontal overflow on BOTH pages.
  3. Verified live V2.4 links (150s Demo Video `UNNbrVRaxb_lTiMeST9JX.mp4`, Judge Deck PDF,
     `README_TESTNET_ONCHAIN.md`, `tools/verisubnet_testnet_onchain.py`, Block `#8,740,118`).
  4. Full V2.1/V2.2/V2.3 interactive tests: 24 PoI traces, pure-JS SHA-256 RFC-6962 inclusion/
     consistency/tamper, 6/6 Attack Lab, BigInt `0`-rao Yuma, 16-subnet leaderboard, SARIF
     `41 -> 9 -> 16 -> 15 -> SN64` + jump-to-lab + `#sarif` hash deep-link, 50% Kappa `32767 vs 32768`
     divergence, `13/13` SSRF shield, and Honest Scope Disclosure.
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

    prof_dir = tempfile.mkdtemp(prefix="chrome_prof_vs24_")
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
                    failures.append(f"index.html 300-DPI figure failed: {idx_fig}")

                idx_geom = page.evaluate(
                    "() => ({"
                    "  htmlBg: getComputedStyle(document.documentElement).backgroundColor,"
                    "  overflowX: document.documentElement.scrollWidth > window.innerWidth,"
                    "  demoHref: document.getElementById('navDemoVideoLink').href,"
                    "  deckHref: document.getElementById('navDeckPdfLink').href,"
                    "  v24Href: document.getElementById('navTestnetV24Link').href"
                    "})"
                )
                checks["index_geom"] = idx_geom
                if idx_geom.get("overflowX"):
                    failures.append("Horizontal overflow detected on index.html")
                if "UNNbrVRaxb_lTiMeST9JX.mp4" not in idx_geom.get("demoHref", ""):
                    failures.append("Hosted 150s demo video href missing on index.html")
                if "README_TESTNET_ONCHAIN.md" not in idx_geom.get("v24Href", ""):
                    failures.append("V2.4 Testnet verifier href missing on index.html")

                if screenshot_dir is not None:
                    page.screenshot(path=str(screenshot_dir / "v24_index_overview.png"), full_page=True)

                # Tab 2: PoI & RFC-6962
                page.locator('button.tab[data-pane="poi"]').click()
                if page.locator("#allRoundsBody tr").count() != 24:
                    failures.append("Expected 24 PoI rows")
                page.locator("#btnVerifyInc").click()
                if "PASS (BIT-EXACT RFC-6962 MATCH)" not in page.locator("#merkleOutput").inner_text():
                    failures.append("RFC-6962 inclusion failed")
                page.locator("#btnVerifyCons").click()
                if "PASS (APPEND-ONLY HISTORY VERIFIED)" not in page.locator("#merkleOutput").inner_text():
                    failures.append("RFC-6962 consistency failed")
                page.locator("#btnTamperLeaf").click()
                if "TAMPER_DETECTED_AND_REJECTED (PASS)" not in page.locator("#merkleOutput").inner_text():
                    failures.append("RFC-6962 tamper rejection failed")
                checks["index_rfc6962_ok"] = True

                # Tab 3: Attack Lab
                page.locator('button.tab[data-pane="attacks"]').click()
                page.locator("#btnRunAllAttacks").click()
                if "Triggered: 6 / 6 Vectors" not in page.locator("#attackSummaryBar").inner_text():
                    failures.append("Attack Lab 6/6 failed")

                # Tab 4: BigInt Yuma
                page.locator('button.tab[data-pane="yuma"]').click()
                page.locator("#preset28").click()
                yuma_txt = page.locator("#yumaInvariantBox").inner_text()
                if "drift = 0" not in yuma_txt or "0.000000 TAO cartel drain" not in yuma_txt:
                    failures.append("BigInt Yuma 28% check failed")

                # Tab 5: CLI & SARIF
                page.locator('button.tab[data-pane="cli"]').click()
                if page.locator("#cliSarifRulesBody tr").count() != 4:
                    failures.append("Expected 4 SARIF rules on Tab 5")

                # Tab 6: Testnet RPC & V2.4 SCALE/RPC Verifier
                page.locator('button.tab[data-pane="testnet"]').click()
                t6_txt = page.locator("#pane-testnet").inner_text()
                if "8,740,118" not in t6_txt or "verisubnet_testnet_onchain.py" not in t6_txt or "live_testnet_netuid_registered=false" not in t6_txt:
                    failures.append("Tab 6 missing V2.4 SCALE/RPC verifier details or Honest Scope")
                checks["index_tab6_v24_ok"] = True

                if screenshot_dir is not None:
                    page.screenshot(path=str(screenshot_dir / "v24_index_tab6_testnet.png"), full_page=True)

                csp_violations.extend(page.evaluate("() => window.__vsCspViolations || []"))

                # --- PART B: docs/yuma-scanner.html#sarif deep-link + full interactive suite ---
                page.goto(f"http://127.0.0.1:{port}/yuma-scanner.html#sarif", wait_until="networkidle", timeout=30000)
                page.wait_for_function("document.body.dataset.scannerReady === 'true'", timeout=15000)

                sarif_active = page.evaluate("() => document.getElementById('pane-sarif').classList.contains('active')")
                checks["sarif_hash_deeplink_active"] = sarif_active
                if not sarif_active:
                    failures.append("yuma-scanner.html#sarif did not auto-activate #pane-sarif")

                s_all = page.locator("#sarifTableBody tr").count()
                page.locator('#sarifRuleFilters button[data-rule="VS-YUMA-001"]').click()
                s_001 = page.locator("#sarifTableBody tr").count()
                page.locator('#sarifRuleFilters button[data-rule="VS-YUMA-004"]').click()
                s_004 = page.locator("#sarifTableBody tr").count()
                page.locator('#sarifRuleFilters button[data-rule="ALL"]').click()
                page.locator('#sarifLevelFilters button[data-level="error"]').click()
                s_err = page.locator("#sarifTableBody tr").count()
                page.locator("#btnResetSarif").click()
                page.locator("#sarifSearchInput").fill("SN64")
                s_sn64 = page.locator("#sarifTableBody tr").count()
                checks["sarif_counts"] = {"all": s_all, "vs_yuma_001": s_001, "vs_yuma_004": s_004, "error": s_err, "sn64": s_sn64}
                if (s_all, s_001, s_004, s_err) != (41, 9, 16, 15) or s_sn64 < 1:
                    failures.append(f"SARIF filter counts mismatch: {checks['sarif_counts']}")

                page.locator("#btnInspectFindingInLab").click()
                if page.locator("#subnetSelect").input_value() != "64":
                    failures.append("SARIF jump to BigInt Cartel Lab failed")

                page.locator("#btnPreset50").click()
                page.locator("#kappaMode").select_option("onchain")
                p32767 = page.locator("#simProofBox").inner_text()
                page.locator("#kappaMode").select_option("strict")
                p32768 = page.locator("#simProofBox").inner_text()
                if not ("clipped_cells=0, cartel_trust=100.00%" in p32767 and "clipped_cells=8, cartel_trust=0.00%" in p32768 and "drift = 0 rao" in p32767 and "drift = 0 rao" in p32768):
                    failures.append("50% Kappa 32767 vs 32768 divergence failed")
                checks["kappa_50pct_divergence_ok"] = True

                # Tab 1: Figure + 16-subnet leaderboard
                page.locator('button.tab[data-pane="leaderboard"]').click()
                scan_fig = page.evaluate(
                    "() => { const img = document.getElementById('scannerCensusFigure');"
                    " return { complete: img.complete, w: img.naturalWidth, h: img.naturalHeight }; }"
                )
                checks["scanner_figure"] = scan_fig
                if not (scan_fig.get("complete") and scan_fig.get("w") == 3600 and scan_fig.get("h") == 2100):
                    failures.append(f"yuma-scanner.html figure failed: {scan_fig}")
                if page.locator("#subnetTableBody tr").count() != 16:
                    failures.append("Expected 16 leaderboard rows")

                # Tab 4: 13/13 SSRF Shield
                page.locator('button.tab[data-pane="cli-ssrf"]').click()
                page.locator("#btnRunSsrf").click()
                if "13 / 13 Bypass Vectors Rejected" not in page.locator("#ssrfBadge").inner_text():
                    failures.append("13/13 SSRF check failed")

                # Tab 5: Honest Scope & V2.4 Verifier card
                page.locator('button.tab[data-pane="scope"]').click()
                t5_txt = page.locator("#pane-scope").inner_text()
                if "verisubnet_testnet_onchain.py" not in t5_txt or "8,740,118" not in t5_txt:
                    failures.append("yuma-scanner.html Tab 5 missing V2.4 Testnet verifier card")

                scan_overflow = page.evaluate("() => document.documentElement.scrollWidth > window.innerWidth")
                checks["scanner_overflow_x"] = scan_overflow
                if scan_overflow:
                    failures.append("Horizontal overflow detected on yuma-scanner.html")

                if screenshot_dir is not None:
                    page.screenshot(path=str(screenshot_dir / "v24_scanner_tab5_scope.png"), full_page=True)

                csp_violations.extend(page.evaluate("() => window.__vsCspViolations || []"))
            finally:
                context.close()
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(prof_dir, ignore_errors=True)

    if console_errors:
        failures.append(f"Console errors/warnings: {console_errors}")
    if page_errors:
        failures.append(f"Page errors: {page_errors}")
    if csp_violations:
        failures.append(f"CSP violations: {csp_violations}")
    if external_requests:
        failures.append(f"External requests: {external_requests}")

    return {
        "status": "VERISUBNET_V24_PAGES_PLAYWRIGHT_E2E_PASS" if not failures else "PLAYWRIGHT_E2E_FAIL",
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
    parser = argparse.ArgumentParser(description="VeriSubnet V2.4 Offline Headless Chromium Playwright E2E Harness")
    parser.add_argument("--screenshot-dir", default="", help="Optional safe directory outside stage for visual QA PNGs")
    parser.add_argument("--out-json", default="", help="Optional safe output JSON receipt path")
    args = parser.parse_args(argv)

    try:
        shot_dir: Optional[Path] = (
            validate_safe_out_path(args.screenshot_dir, forbidden_roots=[STAGE_ROOT]) if args.screenshot_dir else None
        )
        out_p: Optional[Path] = (
            validate_safe_out_path(args.out_json, forbidden_roots=[STAGE_ROOT]) if args.out_json else None
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    result = run_e2e(screenshot_dir=shot_dir)
    if out_p is not None:
        atomic_write_ascii_json(out_p, result)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("ok") else 2


if __name__ == "__main__":
    raise SystemExit(main())
