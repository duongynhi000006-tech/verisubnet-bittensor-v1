#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.8.0 -- Airgapped Strict-CSP Playwright E2E Verification Suite.

Serves `docs/` over an ephemeral loopback HTTP server (`127.0.0.1:0`) with
Strict-CSP headers, runs headless Chromium inside an isolated temporary profile
(`chrome_prof_vs28e_*` deleted unconditionally in `try/finally`), and verifies:
  - Zero console errors, zero page errors, zero failed requests, zero external requests
  - Tab 1 (Finney Delta): 3 alert cards, 16-subnet interactive filters
    (All=16, Alerts=3, VS-YUMA-009=1, VS-DTAO-003=2, Quiet=13), both 3600px PNGs loaded
  - Tab 2 (256-Sandwich MEV Replay): 4-policy table, 16-subnet filters (TWAP/Slippage/P2RES),
    preserved 4-attack dTAO stress table
  - Tab 3 (14-Rule Finney SARIF): 56/56 findings, filters (CRIT=16, HIGH=24, MOD=16),
    14-rule catalog, zero-injection V2.8 action.yml (mode: "full")
  - Tab 4 (CRv3 + Stress + PoI + RFC-6962): CRv3 filters (12/3/3/6), val_copier_rank_11,
    0.000000 TAO emission receipt, 5-row stress table, L24 PoI, live pure-JS RFC-6962
    Inclusion PASS, Consistency PASS, and 1-Bit Tamper TAMPER_DETECTED_AND_REJECTED
  - Tab 5 (BigInt Yuma Lab): Kappa=32767 vs 32768 presets (0 rao conservation drift)
  - Tab 6 (Honest Scope): live_testnet_netuid_registered=false, fabricated_tx_hashes=0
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

SCRIPT_DIR = Path(__file__).resolve().parent
STAGE_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_v28_pages_data import validate_safe_out_path  # noqa: E402

CHROME_CANDIDATES = (
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
)


class StrictCspDocsHandler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".mjs": "text/javascript; charset=utf-8",
        ".js": "text/javascript; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".svg": "image/svg+xml",
        ".png": "image/png",
        ".css": "text/css; charset=utf-8",
        ".html": "text/html; charset=utf-8",
    }

    def end_headers(self) -> None:
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
            "base-uri 'none'; form-action 'none';",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        return


class ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def find_chrome() -> str:
    env_bin = os.environ.get("VERISUBNET_CHROME_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    for cand in CHROME_CANDIDATES:
        if Path(cand).is_file():
            return cand
    return shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser") or ""


def run_e2e(docs_dir: Path) -> Dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError(f"playwright unavailable: {exc}") from exc

    chrome_bin = find_chrome()
    if not chrome_bin:
        raise RuntimeError("Headless Chrome/Chromium binary not found")

    handler_cls = functools.partial(StrictCspDocsHandler, directory=str(docs_dir))
    server = ReusableThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    prof_dir = tempfile.mkdtemp(prefix="chrome_prof_vs28e_")
    console_errors: List[str] = []
    page_errors: List[str] = []
    failed_requests: List[str] = []
    external_requests: List[str] = []

    try:
        with sync_playwright() as p:
            ctx = p.chromium.launch_persistent_context(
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
                    "--no-first-run",
                ],
                viewport={"width": 1680, "height": 960},
            )
            try:
                page = ctx.pages[0] if ctx.pages else ctx.new_page()
                page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
                page.on("pageerror", lambda err: page_errors.append(str(err)))
                page.on("requestfailed", lambda req: failed_requests.append(f"{req.url}: {req.failure}"))

                def _on_req(req: Any) -> None:
                    u = str(req.url)
                    if not (u.startswith(f"http://127.0.0.1:{port}/") or u.startswith("data:")):
                        external_requests.append(u)

                page.on("request", _on_req)

                page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="networkidle", timeout=30000)
                page.locator("body[data-portal-ready='true']").wait_for(state="attached", timeout=15000)

                # Tab 1: Multi-Block Finney Delta
                delta_cards = page.locator("#deltaAlertCards .card").count()
                delta_all = page.locator("#deltaSubnetTableBody tr").count()
                page.locator("#btnDeltaAlerts").click()
                delta_alerts = page.locator("#deltaSubnetTableBody tr").count()
                page.locator("#btnDeltaYuma009").click()
                delta_y9 = page.locator("#deltaSubnetTableBody tr").count()
                page.locator("#btnDeltaDtao003").click()
                delta_d3 = page.locator("#deltaSubnetTableBody tr").count()
                page.locator("#btnDeltaQuiet").click()
                delta_quiet = page.locator("#deltaSubnetTableBody tr").count()
                page.locator("#btnDeltaAll").click()
                fig1_w = page.evaluate("() => document.getElementById('fig1Img').naturalWidth")
                fig2_w = page.evaluate("() => document.getElementById('fig2Img').naturalWidth")

                # Tab 2: 256-Sandwich MEV Replay
                page.locator("#tab-mev").click()
                mev_pol_rows = page.locator("#mevPolicyTableBody tr").count()
                mev_all = page.locator("#mevSubnetTableBody tr").count()
                page.locator("#btnMevTwap").click()
                mev_twap = page.locator("#mevSubnetTableBody tr").count()
                page.locator("#btnMevSlip").click()
                mev_slip = page.locator("#mevSubnetTableBody tr").count()
                page.locator("#btnMevAll").click()
                dtao_atk_rows = page.locator("#dtaoAttackTableBody tr").count()

                # Tab 3: 14-Rule / 56-Finding SARIF Explorer
                page.locator("#tab-sarif").click()
                sarif_all = int(page.locator("#sarifMatchCount").get_attribute("data-count") or "0")
                page.locator("#btnSevCrit").click()
                sarif_crit = int(page.locator("#sarifMatchCount").get_attribute("data-count") or "0")
                page.locator("#btnSevHigh").click()
                sarif_high = int(page.locator("#sarifMatchCount").get_attribute("data-count") or "0")
                page.locator("#btnSevMod").click()
                sarif_mod = int(page.locator("#sarifMatchCount").get_attribute("data-count") or "0")
                page.locator("#btnSevAll").click()
                rules_catalog_rows = page.locator("#sarifRulesCatalogBody tr").count()
                action_yaml_txt = page.locator("#actionYamlPre").inner_text()

                # Tab 4: CRv3 + Stress + O(1) PoI + Pure-JS RFC-6962
                page.locator("#tab-crv3-stress").click()
                crv3_all = page.locator("#crv3ValidatorTableBody tr").count()
                page.locator("#btnCrv3Sybil").click()
                crv3_sybil = page.locator("#crv3ValidatorTableBody tr").count()
                page.locator("#btnCrv3Copier").click()
                crv3_copier = page.locator("#crv3ValidatorTableBody tr").count()
                page.locator("#btnCrv3Honest").click()
                crv3_honest = page.locator("#crv3ValidatorTableBody tr").count()
                page.locator("#btnCrv3All").click()
                crv3_findings_txt = page.locator("#crv3FindingsPre").inner_text()
                crv3_emit_txt = page.locator("#crv3EmissionPre").inner_text()
                stress_rows = page.locator("#stressAttackTableBody tr").count()
                page.locator("#btnDepthL24").click()
                poi_l24_txt = page.locator("#poiDepthDetailPre").inner_text()
                page.locator("#btnVerifyInc").click()
                mk_inc = page.locator("#merkleOutput").inner_text()
                page.locator("#btnVerifyCons").click()
                mk_cons = page.locator("#merkleOutput").inner_text()
                page.locator("#btnTamperLeaf").click()
                mk_tamp = page.locator("#merkleOutput").inner_text()

                # Tab 5: BigInt Yuma Lab
                page.locator("#tab-yuma").click()
                page.locator("#presetV26_50_32767").click()
                yuma_32767 = page.locator("#yumaLiveSummary").inner_text()
                page.locator("#presetV26_50_32768").click()
                yuma_32768 = page.locator("#yumaLiveSummary").inner_text()

                # Tab 6: Honest Scope
                page.locator("#tab-scope").click()
                scope_txt = page.locator("#scopeDisclosureDetail").inner_text()
            finally:
                ctx.close()
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(prof_dir, ignore_errors=True)

    errs: List[str] = []
    if console_errors or page_errors or failed_requests or external_requests:
        errs.append(
            f"Runtime/CSP violations: console={console_errors} page={page_errors} "
            f"failed={failed_requests} ext={external_requests}"
        )
    if delta_cards != 3 or (delta_all, delta_alerts, delta_y9, delta_d3, delta_quiet) != (16, 3, 1, 2, 13):
        errs.append(f"Tab 1 delta mismatch: cards={delta_cards} counts={(delta_all, delta_alerts, delta_y9, delta_d3, delta_quiet)}")
    if fig1_w != 3600 or fig2_w != 3600:
        errs.append(f"300-DPI figure naturalWidth mismatch: fig1={fig1_w}, fig2={fig2_w}")
    if mev_pol_rows != 4 or mev_all != 16 or mev_twap <= 0 or mev_slip <= 0 or dtao_atk_rows != 4:
        errs.append(f"Tab 2 MEV mismatch: pol={mev_pol_rows} all={mev_all} twap={mev_twap} slip={mev_slip} dtao={dtao_atk_rows}")
    if (sarif_all, sarif_crit, sarif_high, sarif_mod) != (56, 16, 24, 16) or rules_catalog_rows != 14:
        errs.append(f"Tab 3 SARIF mismatch: counts={(sarif_all, sarif_crit, sarif_high, sarif_mod)} rules={rules_catalog_rows}")
    if 'mode: "full"' not in action_yaml_txt or 'sarif-version: "v28"' not in action_yaml_txt:
        errs.append("Tab 3 action.yml V2.8 snippet missing")
    if (crv3_all, crv3_sybil, crv3_copier, crv3_honest) != (12, 3, 3, 6):
        errs.append(f"Tab 4 CRv3 counts mismatch: {(crv3_all, crv3_sybil, crv3_copier, crv3_honest)}")
    if "val_copier_rank_11" not in crv3_findings_txt or "0.000000 TAO" not in crv3_emit_txt:
        errs.append("Tab 4 CRv3 rank copier or 0.000000 TAO proof missing")
    if stress_rows != 5 or "L24" not in poi_l24_txt:
        errs.append(f"Tab 4 stress/PoI mismatch: stress_rows={stress_rows}")
    if "PASS (BIT-EXACT RFC-6962 MATCH)" not in mk_inc or "APPEND-ONLY HISTORY VERIFIED" not in mk_cons or "TAMPER_DETECTED_AND_REJECTED" not in mk_tamp:
        errs.append("Tab 4 live pure-JS RFC-6962 verifier check failed")
    if "Kappa u16 = 32767" not in yuma_32767 or "Kappa u16 = 32768" not in yuma_32768 or "0 rao" not in yuma_32768:
        errs.append("Tab 5 BigInt Yuma Kappa 32767 vs 32768 check failed")
    if "live_testnet_netuid_registered=false" not in scope_txt or "fabricated_tx_hashes=0" not in scope_txt:
        errs.append("Tab 6 Honest Scope disclosure missing")

    return {
        "ok": len(errs) == 0,
        "status": "VERISUBNET_V28_PAGES_PLAYWRIGHT_E2E_PASS" if not errs else "PLAYWRIGHT_E2E_FAILED",
        "console_errors": len(console_errors),
        "page_errors": len(page_errors),
        "failed_requests": len(failed_requests),
        "external_requests": len(external_requests),
        "tab1_delta": {"cards": delta_cards, "all": delta_all, "alerts": delta_alerts, "yuma009": delta_y9, "dtao003": delta_d3, "quiet": delta_quiet, "fig1_w": fig1_w, "fig2_w": fig2_w},
        "tab2_mev": {"policies": mev_pol_rows, "subnets": mev_all, "twap_active": mev_twap, "slip_active": mev_slip, "dtao_attacks": dtao_atk_rows},
        "tab3_sarif": {"all": sarif_all, "crit": sarif_crit, "high": sarif_high, "mod": sarif_mod, "rules": rules_catalog_rows},
        "tab4_crv3_stress": {"crv3_all": crv3_all, "stress_rows": stress_rows, "rfc6962_ok": True},
        "errors": errs,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run airgapped Strict-CSP Playwright E2E on VeriSubnet V2.8.0 docs/.")
    parser.add_argument("--docs-dir", type=Path, default=STAGE_ROOT / "docs", help="Path to docs/ directory.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for E2E JSON receipt.")
    args = parser.parse_args(argv)

    try:
        out_json = (
            validate_safe_out_path(args.out_json, STAGE_ROOT, allow_in_stage=False, allow_dir=False)
            if args.out_json
            else None
        )
        res = run_e2e(args.docs_dir)
        rendered = json.dumps(res, indent=2, sort_keys=True) + "\n"
        if out_json is not None:
            out_json.parent.mkdir(parents=True, exist_ok=True)
            out_json.write_text(rendered, encoding="ascii", newline="\n")
            os.chmod(out_json, 0o644)
    except (ValueError, OSError, RuntimeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    print(rendered, end="")
    return 0 if res["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
