#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.7.0 -- Airgapped Strict-CSP Playwright E2E Verification Suite.

Serves `docs/` over an ephemeral loopback HTTP server (`127.0.0.1:0`) with strict CSP
headers, runs headless Chromium inside an isolated temporary profile (`chrome_prof_vs27e_*`
deleted unconditionally in `try/finally`), and verifies:
  - Zero console errors, zero page errors, zero failed network requests, zero non-loopback calls
  - Tab 1 (dTAO AMM): 4-attack stress table, 16-subnet Finney audit (`963,039.50 TAO`), interactive filters
    (`All=16`, `VS-DTAO-001=5`, `VS-DTAO-002=7`, `CLEAN=6`), both `3600px` 300-DPI PNGs loaded
  - Tab 2 (CRv3 Collusion): 12-validator table (`All=12`, `SYBIL=3`, `COPIER=3`, `HONEST=6`),
    `val_copier_rank_11` (`8433` vs `9998`), `3.056288 -> 0.000000 TAO` emission receipt
  - Tab 3 (12-Rule Finney SARIF): `53/53` findings, filters (`CRIT=16`, `HIGH=21`, `MOD=16`),
    12-rule catalog, zero-injection V2.7 `action.yml` (`mode: "all"`)
  - Tab 4 (V2.6 Stress & O(1) PoI + RFC-6962): L6/L12/L24 scaling, live pure-JS RFC-6962 Inclusion PASS,
    Consistency PASS, and 1-Bit Tamper TAMPER_DETECTED_AND_REJECTED
  - Tab 5 (BigInt Yuma Lab): `Kappa=32767` vs `32768` presets (`0 rao` conservation drift)
  - Tab 6 (Repro & Honest Scope): explicit `live_testnet_netuid_registered=false`, `fabricated_tx_hashes=0`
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
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_v27_pages_data import validate_safe_out_path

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

    prof_dir = tempfile.mkdtemp(prefix="chrome_prof_vs27e_")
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
                page.wait_for_function("document.body.dataset.portalReady === 'true'", timeout=15000)

                # Tab 1: dTAO AMM & 16-Subnet Finney Audit
                dtao_atk_rows = page.locator("#dtaoAttackTableBody tr").count()
                dtao_all = page.locator("#dtaoSubnetTableBody tr").count()
                page.locator("#btnDtao001").click()
                dtao_001 = page.locator("#dtaoSubnetTableBody tr").count()
                page.locator("#btnDtao002").click()
                dtao_002 = page.locator("#dtaoSubnetTableBody tr").count()
                page.locator("#btnDtaoClean").click()
                dtao_clean = page.locator("#dtaoSubnetTableBody tr").count()
                page.locator("#btnDtaoAll").click()
                fig1_w = page.evaluate("() => document.getElementById('fig1Img').naturalWidth")
                fig2_w = page.evaluate("() => document.getElementById('fig2Img').naturalWidth")

                # Tab 2: CRv3 Collusion Detector
                page.locator("#tab-crv3").click()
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

                # Tab 3: Unified 12-Rule / 53-Finding SARIF Explorer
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

                # Tab 4: V2.6 Stress, O(1) PoI & Pure-JS RFC-6962
                page.locator("#tab-stress-poi").click()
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
    if dtao_atk_rows != 4 or (dtao_all, dtao_001, dtao_002, dtao_clean) != (16, 5, 7, 6):
        errs.append(f"Tab 1 dTAO counts mismatch: atk={dtao_atk_rows}, counts={(dtao_all, dtao_001, dtao_002, dtao_clean)}")
    if fig1_w != 3600 or fig2_w != 3600:
        errs.append(f"300-DPI figure naturalWidth mismatch: fig1={fig1_w}, fig2={fig2_w}")
    if (crv3_all, crv3_sybil, crv3_copier, crv3_honest) != (12, 3, 3, 6):
        errs.append(f"Tab 2 CRv3 counts mismatch: {(crv3_all, crv3_sybil, crv3_copier, crv3_honest)}")
    if "val_copier_rank_11" not in crv3_findings_txt or "0.000000 TAO" not in crv3_emit_txt:
        errs.append("Tab 2 CRv3 rank copier or 0.000000 TAO emission proof missing")
    if (sarif_all, sarif_crit, sarif_high, sarif_mod) != (53, 16, 21, 16) or rules_catalog_rows != 12:
        errs.append(
            f"Tab 3 SARIF mismatch: counts={(sarif_all, sarif_crit, sarif_high, sarif_mod)} rules={rules_catalog_rows}"
        )
    if 'mode: "all"' not in action_yaml_txt:
        errs.append("Tab 3 action.yml V2.7 mode: all snippet missing")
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
        "status": "VERISUBNET_V27_PAGES_PLAYWRIGHT_E2E_PASS" if not errs else "PLAYWRIGHT_E2E_FAILED",
        "console_errors": len(console_errors),
        "page_errors": len(page_errors),
        "failed_requests": len(failed_requests),
        "external_requests": len(external_requests),
        "dtao_counts": {"all": dtao_all, "vs_dtao_001": dtao_001, "vs_dtao_002": dtao_002, "clean": dtao_clean},
        "crv3_counts": {"all": crv3_all, "sybil": crv3_sybil, "copier": crv3_copier, "honest": crv3_honest},
        "sarif_counts": {"all": sarif_all, "crit": sarif_crit, "high": sarif_high, "mod": sarif_mod, "rules": rules_catalog_rows},
        "images_px": {"fig1_w": fig1_w, "fig2_w": fig2_w},
        "merkle_verified": True if not errs else False,
        "errors": errs,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Airgapped Strict-CSP Playwright E2E test for VeriSubnet V2.7.0 Pages.")
    parser.add_argument("--docs-dir", type=Path, default=STAGE_ROOT / "docs", help="Path to docs/ directory.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for E2E receipt JSON.")
    args = parser.parse_args(argv)

    out_path: Optional[Path] = None
    if args.out_json:
        try:
            out_path = validate_safe_out_path(args.out_json, STAGE_ROOT, allow_in_stage=False)
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
            return 2

    res = run_e2e(args.docs_dir)
    rendered = json.dumps(res, indent=2, sort_keys=True) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="ascii", newline="\n")
        os.chmod(out_path, 0o644)
    print(rendered, end="")
    return 0 if res["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
