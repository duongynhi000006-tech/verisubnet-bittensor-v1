#!/usr/bin/env python3
"""Airgapped Strict-CSP Playwright E2E audit for VeriSubnet V2.9.0 Pages Workbench.

Serves docs/ over loopback (127.0.0.1, ephemeral port) with Strict-CSP headers,
intercepts and blocks any external request, exercises all 6 interactive tabs,
filters, autofix patch/JSON toggles, pure-JS RFC-6962 proofs, BigInt Yuma controls,
and 3600px 300-DPI figures, and cleans up server + Chromium profile in try/finally.
"""

from __future__ import annotations

import argparse
import functools
import http.server
import json
import os
import shutil
import socketserver
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

STAGE_ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_PAID_GPU_ENV_KEYS: Tuple[str, ...] = (
    "VAST_API_KEY",
    "VASTAI_API_KEY",
    "RUNPOD_API_KEY",
    "LAMBDA_API_KEY",
    "PRIME_INTELLECT_API_KEY",
    "PAID_GPU_ENDPOINT",
)

FORBIDDEN_OUT_TOKENS: Tuple[str, ...] = (
    "kaggle",
    "token",
    "secret",
    "key",
    "env",
    "cred",
    "passwd",
)

PROTECTED_SYS_PREFIXES: Tuple[str, ...] = (
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
    "/usr",
    "/var",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/opt",
)

STRICT_CSP_HEADER = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
    "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
)


def check_zero_paid_gpu_env() -> None:
    for env_key in FORBIDDEN_PAID_GPU_ENV_KEYS:
        if os.environ.get(env_key, "").strip():
            raise ValueError(
                f"Paid-GPU env key '{env_key}' is forbidden ($0.00 paid GPU hard lock)."
            )


def _check_lexical_protected_prefix(raw_norm: str) -> None:
    low = raw_norm.replace("\\", "/")
    for pref in PROTECTED_SYS_PREFIXES:
        if low == pref or low.startswith(pref + "/"):
            raise ValueError(f"Refusing protected system path prefix '{pref}': {raw_norm}")


def validate_safe_out_path(raw: str, stage_root: Path) -> Path:
    if not raw or not raw.strip():
        raise ValueError("Output path must be non-empty.")
    if any(ch in raw for ch in ("\x00", "\n", "\r")):
        raise ValueError("Output path contains control characters.")
    if ".." in Path(raw).parts:
        raise ValueError(f"Path traversal '..' is forbidden: {raw}")

    norm_lex = os.path.normpath(raw)
    _check_lexical_protected_prefix(norm_lex)
    if norm_lex.startswith("/") or os.path.isabs(raw):
        _check_lexical_protected_prefix(os.path.abspath(raw))

    probe = Path(os.path.abspath(raw))
    for anc in (probe, *probe.parents):
        if anc.is_symlink():
            raise ValueError(f"Refusing symlink in output path: {anc}")

    resolved = probe.resolve(strict=False)
    _check_lexical_protected_prefix(str(resolved))
    joined = (raw + "/" + str(resolved)).lower()
    for tok in FORBIDDEN_OUT_TOKENS:
        if tok in joined:
            raise ValueError(f"Refusing sensitive output path matching '{tok}': {raw}")

    stage_res = stage_root.resolve()
    try:
        resolved.relative_to(stage_res)
    except ValueError:
        pass
    else:
        raise ValueError(f"Refusing to write inside stage root: {resolved}")

    if resolved.exists() and resolved.is_dir():
        raise ValueError(f"Expected file output path, got directory: {resolved}")
    return resolved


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


def run_e2e(docs_dir: Path) -> Dict[str, Any]:
    from playwright.sync_api import sync_playwright

    if not docs_dir.is_dir() or not (docs_dir / "index.html").is_file():
        raise ValueError(f"docs/index.html missing under {docs_dir}")

    chrome_bin = find_chrome()
    handler = functools.partial(_StrictCSPHandler, directory=str(docs_dir))
    server = _ThreadingTCPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    prof_dir = tempfile.mkdtemp(prefix="chrome_prof_vs29e2e_")
    console_errors: List[str] = []
    page_errors: List[str] = []
    failed_requests: List[str] = []
    external_requests: List[str] = []

    try:
        url = f"http://127.0.0.1:{port}/index.html"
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

                # Tab 1 checks
                badge_txt = page.locator("#portalCryptoBadge").inner_text()
                dtao_all = page.locator("#v29DtaoTableBody tr").count()
                page.locator('button[data-dtao-filter="exposed"]').click()
                dtao_exp = page.locator("#v29DtaoTableBody tr").count()
                page.locator('button[data-dtao-filter="safe"]').click()
                dtao_safe = page.locator("#v29DtaoTableBody tr").count()
                page.locator('button[data-dtao-filter="all"]').click()
                fig_dims = page.evaluate(
                    "() => ["
                    "[document.getElementById('fig1Img').naturalWidth, document.getElementById('fig1Img').naturalHeight],"
                    "[document.getElementById('fig2Img').naturalWidth, document.getElementById('fig2Img').naturalHeight]"
                    "]"
                )

                # Tab 2 checks
                page.locator('button.tab[data-tab="tab-crv2"]').click()
                crv2_rows = page.locator("#crv2TableBody tr").count()
                ext_rows = page.locator("#extrinsicTableBody tr").count()
                afx_rows = page.locator("#autofixTableBody tr").count()
                diff_txt = page.locator("#autofixCodeViewer").inner_text()
                page.locator("#btnShowSarifFixes").click()
                fixes_txt = page.locator("#autofixCodeViewer").inner_text()
                page.locator("#btnShowPatchDiff").click()

                # Tab 3 checks
                page.locator('button.tab[data-tab="tab-sarif"]').click()
                sarif_all = page.locator("#sarifFindingsBody tr").count()
                page.locator('button[data-sarif-sev="CRITICAL"]').click()
                sarif_crit = page.locator("#sarifFindingsBody tr").count()
                page.locator('button[data-sarif-sev="HIGH"]').click()
                sarif_high = page.locator("#sarifFindingsBody tr").count()
                page.locator('button[data-sarif-sev="MODERATE"]').click()
                sarif_mod = page.locator("#sarifFindingsBody tr").count()
                page.locator('button[data-sarif-sev="V29_NEW"]').click()
                sarif_v29 = page.locator("#sarifFindingsBody tr").count()
                page.locator('button[data-sarif-sev="ALL"]').click()
                catalog_rows = page.locator("#sarifCatalogBody tr").count()

                # Tab 4 checks (pure-JS RFC-6962)
                page.locator('button.tab[data-tab="tab-crv3"]').click()
                page.locator("#btnVerifyInc").click()
                inc_out = page.locator("#merkleOutput").inner_text()
                page.locator("#btnVerifyCons").click()
                cons_out = page.locator("#merkleOutput").inner_text()
                page.locator("#btnTamperLeaf").click()
                tamp_out = page.locator("#merkleOutput").inner_text()

                # Tab 5 checks (BigInt Yuma)
                page.locator('button.tab[data-tab="tab-yuma"]').click()
                page.locator("#presetV26_50_32767").click()
                yuma_32767 = page.locator("#yumaLiveSummary").inner_text()
                page.locator("#presetV26_50_32768").click()
                yuma_32768 = page.locator("#yumaLiveSummary").inner_text()

                # Tab 6 checks (Honest Scope)
                page.locator('button.tab[data-tab="tab-repro"]').click()
                disc_txt = page.locator("#honestDisclosureBox").inner_text()
                pins_rows = page.locator("#pinsLedgerBody tr").count()
            finally:
                ctx.close()
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(prof_dir, ignore_errors=True)

    checks = {
        "badge_ok": badge_txt == "V2.9.0 PINNED & VERIFIED",
        "dtao_counts_ok": (dtao_all, dtao_exp, dtao_safe) == (16, 9, 7),
        "figures_3600x2100_ok": fig_dims == [[3600, 2100], [3600, 2100]],
        "crv2_ext_afx_rows_ok": (crv2_rows, ext_rows, afx_rows) == (5, 4, 4),
        "patch_diff_toggle_ok": (
            "--- a/subnet_amm_guard.py" in diff_txt
            and '"findings_after_gnu_patch": 0' in fixes_txt
        ),
        "sarif_counts_ok": (sarif_all, sarif_crit, sarif_high, sarif_mod, sarif_v29, catalog_rows) == (65, 25, 24, 16, 9, 18),
        "rfc6962_ok": (
            "PASS (BIT-EXACT RFC-6962 MATCH)" in inc_out
            and "PASS (APPEND-ONLY HISTORY VERIFIED)" in cons_out
            and "TAMPER_DETECTED_AND_REJECTED (PASS)" in tamp_out
        ),
        "yuma_lab_ok": (
            "Kappa u16 = 32767" in yuma_32767
            and "Kappa u16 = 32768" in yuma_32768
            and "0 rao" in yuma_32768
        ),
        "honest_disclosure_ok": (
            "LOCAL_SIMULATION_BENCHMARK" in disc_txt
            and "live_mainnet_tao_claimed=false" in disc_txt
            and "fabricated_tx_hashes=0" in disc_txt
            and pins_rows >= 18
        ),
        "zero_errors_ok": (
            len(console_errors) == 0
            and len(page_errors) == 0
            and len(failed_requests) == 0
            and len(external_requests) == 0
        ),
    }

    all_ok = all(checks.values())
    return {
        "ok": all_ok,
        "status": "VERISUBNET_V29_PLAYWRIGHT_E2E_PASS" if all_ok else "VERISUBNET_V29_PLAYWRIGHT_E2E_FAIL",
        "console_errors": console_errors,
        "page_errors": page_errors,
        "failed_requests": failed_requests,
        "external_requests": external_requests,
        "fig_dims": fig_dims,
        "dtao_counts": [dtao_all, dtao_exp, dtao_safe],
        "sarif_counts": [sarif_all, sarif_crit, sarif_high, sarif_mod, sarif_v29, catalog_rows],
        "pins_rows": pins_rows,
        "checks": checks,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run airgapped Strict-CSP Playwright E2E audit on VeriSubnet V2.9.0 Pages."
    )
    parser.add_argument(
        "--docs-dir",
        type=Path,
        default=STAGE_ROOT / "docs",
        help="Path to docs/ directory.",
    )
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for E2E receipt.")
    args = parser.parse_args(argv)

    try:
        check_zero_paid_gpu_env()
        out_json = validate_safe_out_path(args.out_json, STAGE_ROOT) if args.out_json else None
        res = run_e2e(args.docs_dir)
        rendered = json.dumps(res, indent=2, sort_keys=True) + "\n"
        if out_json is not None:
            out_json.parent.mkdir(parents=True, exist_ok=True)
            out_json.write_text(rendered, encoding="ascii", newline="\n")
            os.chmod(out_json, 0o644)
        print(rendered, end="")
        return 0 if res["ok"] else 1
    except (ValueError, OSError, RuntimeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
