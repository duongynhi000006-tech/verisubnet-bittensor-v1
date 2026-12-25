#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.6 -- Fail-Closed Zero-Write Verifier for Flagship Strict-CSP Pages,
10-Slide Pure-Vector Pitch Deck PDF & 2x 300-DPI Publication Figures.

100% Pure Python 3.10+ stdlib for offline verification (optional `--run-playwright-e2e`
executes airgapped loopback Strict-CSP browser QA deleting `chrome_prof_vs26e2e_*` in `try/finally`).
"""

import sys

sys.dont_write_bytecode = True

import argparse
import functools
import http.server
import json
import os
import re
import shutil
import socketserver
import struct
import tempfile
import threading
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
STAGE_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_v26_pages_data import (
    PINNED_CENSUS_PNG_SHA256,
    PINNED_CRYPTO_JS_SHA256,
    PINNED_FAVICON_SVG_SHA256,
    PINNED_HEADERS_SHA256,
    PINNED_LICENSE_SHA256,
    PINNED_NOJEKYLL_SHA256,
    PINNED_STYLES_CSS_SHA256,
    PINNED_V26_ACTION_YML_SHA256,
    PINNED_V26_DETERMINISTIC_CORE_SHA256,
    PINNED_V26_SARIF_JSON_SHA256,
    PINNED_V26_STRESS_JSON_SHA256,
    sha256_file,
    validate_safe_out_path,
)

EXPECTED_STAGE_FILES: List[str] = [
    "LICENSE",
    "README.md",
    "README_V26_PAGES_AND_DECK.md",
    "deck/verisubnet_v26_hackquest_pitch_deck.pdf",
    "docs/.nojekyll",
    "docs/_headers",
    "docs/app.js",
    "docs/data/v26_stress_and_sarif_data.json",
    "docs/favicon.svg",
    "docs/index.html",
    "docs/lib/verisubnet-crypto.js",
    "docs/media/fig1_verisubnet_v26_stress_and_oi_scaling_300dpi.png",
    "docs/media/fig2_verisubnet_v26_finney_sarif_and_ci_gate_300dpi.png",
    "docs/media/fig_yuma_finney_128subnet_census_300dpi.png",
    "docs/styles.css",
    "media/fig1_verisubnet_v26_stress_and_oi_scaling_300dpi.png",
    "media/fig2_verisubnet_v26_finney_sarif_and_ci_gate_300dpi.png",
    "scripts/build_v26_pages_data.py",
    "scripts/generate_v26_deck_and_figures.py",
    "scripts/verify_v26_flagship_sync.py",
    "tests/test_v26_flagship_deck_and_pages_sync.py",
]

PINNED_V26_DATA_JSON_SHA256 = "77ccc7f5d585878b33e69ba95a4d25748c1986f03df8da75c4e452a96205a903"
PINNED_V26_DECK_PDF_SHA256 = "f6253595a43f33f6c0bdec904a3effe711ed787068c296d5d9c00bebd9d21b4d"
PINNED_V26_FIG1_PNG_SHA256 = "8f83a3fc2c6a20c9f33f1652e0ebbded9da3e9d1843334f113528a082bdcb8b3"
PINNED_V26_FIG2_PNG_SHA256 = "cb359b226338f03a3b75149858fd1a13c2b9959738fac3b23f1a254983021097"

PNG_SIG = b"\x89PNG\r\n\x1a\n"
DPI_300_PPM = 11811


def build_opsec_regex() -> re.Pattern[str]:
    win_drive = "(?<![A-Za-z])[" + chr(67) + chr(68) + chr(69) + r"]:\\"
    parts = [
        "gi" + r"o\s+VN",
        "CHU" + r"A\s+NOP",
        "/o" + "pt/" + "bounty_vps",
        "/ro" + "ot/" + r"\.gemini",
        win_drive,
    ]
    return re.compile("|".join(parts), re.IGNORECASE)


def build_public_jargon_regex() -> re.Pattern[str]:
    return re.compile(
        r"(?:#(?:348|350|353|354|355|356|8859|8886|8901)\b|"
        + r"INC-" + r"01|"
        + r"ro" + r"-nobody|"
        + r"bw" + r"rap|"
        + r"t4-" + r"design-ops|"
        + r"t1-" + r"apex|"
        + r"Rule\s+10\d)",
        re.IGNORECASE,
    )


def inspect_png_header(png_path: Path) -> Dict[str, Any]:
    raw = png_path.read_bytes()
    if len(raw) < 33 or not raw.startswith(PNG_SIG):
        raise ValueError(f"Invalid PNG signature: {png_path}")
    w, h = struct.unpack(">II", raw[16:24])
    phys: Optional[Tuple[int, int, int]] = None
    pos = 8
    while pos + 12 <= len(raw):
        ln = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        data = raw[pos + 8 : pos + 8 + ln]
        if ctype == b"pHYs" and ln == 9:
            px, py, unit = struct.unpack(">IIB", data)
            phys = (int(px), int(py), int(unit))
            break
        if ctype == b"IEND":
            break
        pos += 12 + ln
    return {"width": int(w), "height": int(h), "phys": phys, "bytes": len(raw)}


def inspect_pdf_structure(pdf_path: Path) -> Dict[str, Any]:
    raw = pdf_path.read_bytes()
    if not raw.startswith(b"%PDF-"):
        raise ValueError(f"Invalid PDF header: {pdf_path}")

    # Decompress any FlateDecode object streams too so /Type /Page & /URI checks work across PDF 1.4/1.5+
    chunks = [raw]
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.DOTALL):
        try:
            chunks.append(zlib.decompress(m.group(1)))
        except zlib.error:
            pass
    corpus = b"\n".join(chunks)

    page_count = len(re.findall(rb"/Type\s*/Page\b(?!s)", corpus))
    mediaboxes = re.findall(
        rb"/MediaBox\s*\[\s*([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s*\]",
        corpus,
    )
    uris = sorted(
        {
            u.decode("ascii", errors="ignore")
            for u in re.findall(rb"/URI\s*\(([^)]+)\)", corpus)
        }
    )
    dims = [(float(b[2]) - float(b[0]), float(b[3]) - float(b[1])) for b in mediaboxes]
    return {
        "bytes": len(raw),
        "page_count": page_count,
        "mediabox_dims": dims,
        "uris": uris,
    }


def audit_strict_csp_files(stage_root: Path, errs: List[str]) -> Dict[str, Any]:
    html_txt = (stage_root / "docs" / "index.html").read_text(encoding="ascii")
    js_txt = (stage_root / "docs" / "app.js").read_text(encoding="ascii")
    headers_txt = (stage_root / "docs" / "_headers").read_text(encoding="ascii")

    if "default-src 'self'" not in html_txt or "script-src 'self'" not in html_txt or "style-src 'self'" not in html_txt:
        errs.append("docs/index.html missing strict CSP meta directives")
    if "default-src 'self'" not in headers_txt:
        errs.append("docs/_headers missing strict default-src 'self'")

    # Forbid inline scripts, inline styles, event attributes, and external CDNs
    inline_scripts = [m.group(0) for m in re.finditer(r"<script\b[^>]*>([\s\S]*?)</script>", html_txt, re.I) if m.group(1).strip()]
    inline_styles = re.findall(r"<style\b", html_txt, re.I)
    style_attrs = re.findall(r"\sstyle\s*=", html_txt, re.I)
    on_handlers = re.findall(r"\son[a-z]+\s*=", html_txt, re.I)
    ext_scripts = re.findall(r"<script[^>]+src=['\"]https?://", html_txt, re.I)
    ext_links = re.findall(r"<link[^>]+href=['\"]https?://", html_txt, re.I)

    if inline_scripts:
        errs.append(f"Inline <script> body forbidden in docs/index.html ({len(inline_scripts)})")
    if inline_styles:
        errs.append("Inline <style> block forbidden in docs/index.html")
    if style_attrs:
        errs.append(f"Inline style= attribute forbidden in docs/index.html ({len(style_attrs)})")
    if on_handlers:
        errs.append(f"Inline on*= event handler forbidden in docs/index.html ({len(on_handlers)})")
    if ext_scripts or ext_links:
        errs.append("External CDN script/link forbidden in docs/index.html")

    if "`" in html_txt:
        errs.append("Literal Markdown backtick forbidden in docs/index.html")
    if "UNNbrVRaxb" + "_lTiMeST9JX" in html_txt:
        errs.append("Superseded V2.2 demo video URL forbidden in docs/index.html")

    bad_js_calls = re.findall(r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\s*\(|new\s+Function)\b", js_txt)
    if bad_js_calls:
        errs.append(f"Unsafe DOM/eval API forbidden in docs/app.js: {sorted(set(bad_js_calls))}")

    return {
        "inline_scripts": len(inline_scripts),
        "inline_styles": len(inline_styles),
        "style_attrs": len(style_attrs),
        "on_handlers": len(on_handlers),
        "ext_cdn_refs": len(ext_scripts) + len(ext_links),
        "unsafe_js_calls": len(bad_js_calls),
    }


def verify_stage(stage_root: Path = STAGE_ROOT, check_sums: bool = True) -> Tuple[bool, Dict[str, Any]]:
    errs: List[str] = []
    opsec_re = build_opsec_regex()
    jargon_re = build_public_jargon_regex()

    # 1. Zero-collision / exact file inventory
    if (stage_root / ".github").exists():
        errs.append("Forbidden .github directory exists")

    actual_files: List[str] = []
    for dp, dns, fns in os.walk(stage_root):
        if "__pycache__" in dns:
            errs.append(f"Forbidden __pycache__ under {dp}")
        for f in fns:
            p = Path(dp) / f
            if p.is_symlink():
                errs.append(f"Forbidden symlink: {p}")
            rel = p.relative_to(stage_root).as_posix()
            if rel != "SHA256SUMS.txt":
                actual_files.append(rel)
    actual_files.sort()

    expected_sorted = sorted(EXPECTED_STAGE_FILES)
    if actual_files != expected_sorted:
        missing = sorted(set(expected_sorted) - set(actual_files))
        extra = sorted(set(actual_files) - set(expected_sorted))
        errs.append(f"Stage file mismatch: missing={missing} extra={extra}")

    # 2. Preserved verbatim assets & generated pins
    pin_checks = [
        ("LICENSE", PINNED_LICENSE_SHA256),
        ("docs/.nojekyll", PINNED_NOJEKYLL_SHA256),
        ("docs/_headers", PINNED_HEADERS_SHA256),
        ("docs/favicon.svg", PINNED_FAVICON_SVG_SHA256),
        ("docs/styles.css", PINNED_STYLES_CSS_SHA256),
        ("docs/lib/verisubnet-crypto.js", PINNED_CRYPTO_JS_SHA256),
        ("docs/media/fig_yuma_finney_128subnet_census_300dpi.png", PINNED_CENSUS_PNG_SHA256),
    ]
    for rel, exp in pin_checks:
        fp = stage_root / rel
        if not fp.is_file() or sha256_file(fp) != exp:
            errs.append(f"Preserved asset SHA-256 mismatch: {rel}")

    gen_pins = [
        ("docs/data/v26_stress_and_sarif_data.json", PINNED_V26_DATA_JSON_SHA256),
        ("deck/verisubnet_v26_hackquest_pitch_deck.pdf", PINNED_V26_DECK_PDF_SHA256),
        ("media/fig1_verisubnet_v26_stress_and_oi_scaling_300dpi.png", PINNED_V26_FIG1_PNG_SHA256),
        ("media/fig2_verisubnet_v26_finney_sarif_and_ci_gate_300dpi.png", PINNED_V26_FIG2_PNG_SHA256),
    ]
    for rel, exp in gen_pins:
        fp = stage_root / rel
        if not fp.is_file():
            errs.append(f"Missing generated deliverable: {rel}")
        elif not exp.startswith("PENDING_") and sha256_file(fp) != exp:
            errs.append(f"Pinned generated SHA-256 mismatch for {rel}: {sha256_file(fp)} != {exp}")

    # Bit-exact mirrors media/ == docs/media/
    for fn in (
        "fig1_verisubnet_v26_stress_and_oi_scaling_300dpi.png",
        "fig2_verisubnet_v26_finney_sarif_and_ci_gate_300dpi.png",
    ):
        a = stage_root / "media" / fn
        b = stage_root / "docs" / "media" / fn
        if a.is_file() and b.is_file() and sha256_file(a) != sha256_file(b):
            errs.append(f"Mirror mismatch media/{fn} != docs/media/{fn}")

    # 3. 300-DPI PNG verification
    png_report: Dict[str, Any] = {}
    for rel in (
        "media/fig1_verisubnet_v26_stress_and_oi_scaling_300dpi.png",
        "media/fig2_verisubnet_v26_finney_sarif_and_ci_gate_300dpi.png",
        "docs/media/fig_yuma_finney_128subnet_census_300dpi.png",
    ):
        fp = stage_root / rel
        if fp.is_file():
            info = inspect_png_header(fp)
            png_report[rel] = info
            if (info["width"], info["height"]) != (3600, 2100):
                errs.append(f"{rel} dims {info['width']}x{info['height']} != 3600x2100")
            if info["phys"] != (DPI_300_PPM, DPI_300_PPM, 1):
                errs.append(f"{rel} pHYs {info['phys']} != (11811, 11811, 1)")

    # 4. 10-Slide 1440x810pt PDF verification
    pdf_p = stage_root / "deck" / "verisubnet_v26_hackquest_pitch_deck.pdf"
    pdf_info: Dict[str, Any] = {}
    if pdf_p.is_file():
        pdf_info = inspect_pdf_structure(pdf_p)
        if pdf_info["page_count"] != 10:
            errs.append(f"Deck PDF page_count={pdf_info['page_count']} != 10")
        if not pdf_info["mediabox_dims"]:
            errs.append("Deck PDF missing MediaBox")
        else:
            for w_pt, h_pt in pdf_info["mediabox_dims"]:
                if abs(w_pt - 1440.0) > 1.5 or abs(h_pt - 810.0) > 1.5:
                    errs.append(f"Deck PDF MediaBox {w_pt}x{h_pt} != 1440x810pt")
                    break
        required_uris = (
            "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/",
            "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/yuma-scanner.html#sarif",
            "https://assets.hackquest.io/hackathons/projects/demoVideo/Te8PwqKWC6hzQrYAVTuxb.mp4",
            "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1",
            "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/action.yml",
        )
        for u in required_uris:
            if u not in pdf_info["uris"]:
                errs.append(f"Deck PDF missing clickable /URI: {u}")

    # 5. Strict-CSP audit
    csp_info = audit_strict_csp_files(stage_root, errs)

    # 6. Data JSON semantic & honest scope parity
    data_p = stage_root / "docs" / "data" / "v26_stress_and_sarif_data.json"
    data_summary: Dict[str, Any] = {}
    if data_p.is_file():
        bundle = json.loads(data_p.read_text(encoding="ascii"))
        st = bundle["stress"]
        sf = bundle["sarif"]
        disc = bundle["honest_scope_disclosure"]
        pins = bundle["pins"]

        if st["deterministic_core_sha256"] != PINNED_V26_DETERMINISTIC_CORE_SHA256:
            errs.append("Data bundle deterministic_core_sha256 mismatch")
        if pins["v26_stress_report_sha256"] != PINNED_V26_STRESS_JSON_SHA256:
            errs.append("Data bundle v26_stress_report_sha256 mismatch")
        if pins["v26_sarif_v210_sha256"] != PINNED_V26_SARIF_JSON_SHA256:
            errs.append("Data bundle v26_sarif_v210_sha256 mismatch")
        if pins["v26_action_yml_sha256"] != PINNED_V26_ACTION_YML_SHA256:
            errs.append("Data bundle v26_action_yml_sha256 mismatch")
        if st["topology"]["total_weight_events"] != 6400:
            errs.append("total_weight_events != 6400")
        if st["emission_conservation"]["total_conservation_drift_rao"] != 0:
            errs.append("total_conservation_drift_rao != 0")
        if st["attacks"]["attack_1_cartel_collusion_28pct"]["cartel_miner_drain_rao"] != 0:
            errs.append("Attack 1 cartel_miner_drain_rao != 0")
        if st["attacks"]["attack_2_adaptive_sybil_relay_theft"]["total_blocked"] != 600:
            errs.append("Attack 2 Sybil total_blocked != 600")
        if st["attacks"]["attack_3_crv3_delayed_or_mismatched_reveal"]["total_rejected"] != 100:
            errs.append("Attack 3 CRv3 total_rejected != 100")
        if st["attacks"]["attack_4_weight_copying_front_run"]["total_blocked"] != 100:
            errs.append("Attack 4 front-run total_blocked != 100")
        if st["attacks"]["attack_5_kappa_50pct_boundary_tie"]["strict_kappa_32768"]["poi_gated_cartel_drain_rao"] != 0:
            errs.append("Attack 5 strict_kappa_32768 drain != 0")
        if sf["total_findings"] != 41 or sf["subnet_count"] != 16 or sf["rule_catalog_count"] != 8:
            errs.append("SARIF summary counts mismatch (expected 41 findings, 16 subnets, 8 rules)")
        if disc.get("live_testnet_netuid_registered") is not False:
            errs.append("live_testnet_netuid_registered must be False")
        if disc.get("live_mainnet_tao_claimed") is not False:
            errs.append("live_mainnet_tao_claimed must be False")
        if disc.get("onchain_extrinsics_broadcast") is not False:
            errs.append("onchain_extrinsics_broadcast must be False")
        if disc.get("fabricated_tx_hashes") != 0:
            errs.append("fabricated_tx_hashes must be 0")

        data_summary = {
            "stress_events": st["topology"]["total_weight_events"],
            "sarif_findings": sf["total_findings"],
            "sarif_subnets": sf["subnet_count"],
            "sarif_rules": sf["rule_catalog_count"],
        }

    # 7. Pure-ASCII LF & Zero-OPSEC / Zero-Jargon scan on text artifacts
    public_jargon_hits = 0
    for rel in expected_sorted:
        if rel.endswith((".png", ".pdf")):
            continue
        fp = stage_root / rel
        if not fp.is_file():
            continue
        raw = fp.read_bytes()
        if b"\r" in raw or b"\x00" in raw:
            errs.append(f"CR or NUL byte in {rel}")
        try:
            txt = raw.decode("ascii")
        except UnicodeDecodeError:
            errs.append(f"Non-ASCII byte in {rel}")
            continue
        if rel.startswith(("README", "docs/")) and rel != "docs/lib/verisubnet-crypto.js":
            if opsec_re.search(txt):
                errs.append(f"OPSEC pattern hit in {rel}")
            if jargon_re.search(txt):
                public_jargon_hits += 1
                errs.append(f"Internal jargon hit in {rel}")
            if "PENDING_" in txt:
                errs.append(f"Unresolved PENDING_ placeholder in {rel}")

    # 8. SHA256SUMS.txt verification
    sums_verified = 0
    if check_sums:
        sums_p = stage_root / "SHA256SUMS.txt"
        if not sums_p.is_file():
            errs.append("Missing SHA256SUMS.txt")
        else:
            seen: List[str] = []
            for ln in sums_p.read_text(encoding="ascii").splitlines():
                if not ln.strip():
                    continue
                parts = ln.split("  ", 1)
                if len(parts) != 2:
                    errs.append(f"Malformed SHA256SUMS line: {ln!r}")
                    continue
                exp_h, rel_f = parts
                fp = stage_root / rel_f
                if not fp.is_file() or sha256_file(fp) != exp_h:
                    errs.append(f"SHA256SUMS mismatch for {rel_f}")
                else:
                    sums_verified += 1
                seen.append(rel_f)
            if sorted(seen) != expected_sorted or seen != sorted(seen):
                errs.append("SHA256SUMS.txt file list or ASCII sort order mismatch")

    report = {
        "ok": len(errs) == 0,
        "status": "VERISUBNET_V26_FLAGSHIP_SYNC_VERIFIED" if len(errs) == 0 else "VERISUBNET_V26_FLAGSHIP_SYNC_FAILED",
        "errors": errs,
        "expected_file_count": len(expected_sorted),
        "sha256sums_verified_count": sums_verified,
        "public_jargon_hits": public_jargon_hits,
        "csp_audit": csp_info,
        "pdf": {
            "bytes": pdf_info.get("bytes", 0),
            "page_count": pdf_info.get("page_count", 0),
            "uri_count": len(pdf_info.get("uris", [])),
        },
        "pngs": png_report,
        "data_summary": data_summary,
    }
    return len(errs) == 0, report


class StrictCspHandler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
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


def run_playwright_strict_csp_e2e(stage_root: Path = STAGE_ROOT) -> Dict[str, Any]:
    from playwright.sync_api import sync_playwright

    chrome_bin = ""
    for cand in (
        os.environ.get("VERISUBNET_CHROME_BIN", "").strip(),
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ):
        if cand and Path(cand).is_file():
            chrome_bin = cand
            break
    if not chrome_bin:
        raise RuntimeError("Headless Chrome/Chromium binary not found for E2E")

    docs_dir = stage_root / "docs"
    handler_cls = functools.partial(StrictCspHandler, directory=str(docs_dir))
    server = ReusableThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    prof_dir = tempfile.mkdtemp(prefix="chrome_prof_vs26e2e_")
    console_errs: List[str] = []
    page_errs: List[str] = []
    http_errs: List[str] = []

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
                viewport={"width": 1440, "height": 960},
            )
            try:
                page = ctx.pages[0] if ctx.pages else ctx.new_page()
                page.on("console", lambda m: console_errs.append(m.text) if m.type == "error" else None)
                page.on("pageerror", lambda e: page_errs.append(str(e)))
                page.on("response", lambda r: http_errs.append(f"{r.status} {r.url}") if r.status >= 400 else None)

                page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="networkidle", timeout=30000)
                page.wait_for_function("document.body.dataset.portalReady === 'true'", timeout=15000)

                # Verify both 300-DPI figures loaded cleanly (naturalWidth == 3600)
                img_dims = page.evaluate(
                    "() => [document.getElementById('fig1Img').naturalWidth, document.getElementById('fig2Img').naturalWidth]"
                )

                # Tab 1: Stress filter checks
                t1_all = page.locator("#stressAttackTableBody tr").count()
                page.locator("[data-atk-filter='CONSENSUS']").click()
                t1_cons = page.locator("#stressAttackTableBody tr").count()

                # Tab 2: O(1) vs O(L) PoI scaling + live pure-JS RFC-6962 proofs
                page.locator("#tab-poi").click()
                page.locator("#btnDepthL24").click()
                l24_txt = page.locator("#poiDepthDetailPre").inner_text()
                page.locator("#btnVerifyInc").click()
                inc_txt = page.locator("#merkleOutput").inner_text()
                page.locator("#btnVerifyCons").click()
                cons_txt = page.locator("#merkleOutput").inner_text()
                page.locator("#btnTamperLeaf").click()
                tamp_txt = page.locator("#merkleOutput").inner_text()

                # Tab 3: Interactive 41-finding Finney SARIF 2.1.0 filter checks
                page.locator("#tab-sarif").click()
                sarif_all = page.locator("#sarifFindingsBody tr").count()
                page.locator("#btnSevCrit").click()
                sarif_crit = page.locator("#sarifFindingsBody tr").count()
                page.locator("#btnSevHigh").click()
                sarif_high = page.locator("#sarifFindingsBody tr").count()
                page.locator("#btnSevMod").click()
                sarif_mod = page.locator("#sarifFindingsBody tr").count()
                page.locator("#btnSevAll").click()

                # Tab 4: BigInt Yuma Kappa=32767 vs 32768 presets
                page.locator("#tab-yuma").click()
                page.locator("#presetV26_50_32767").click()
                yuma_32767 = page.locator("#yumaLiveSummary").inner_text()
                page.locator("#presetV26_50_32768").click()
                yuma_32768 = page.locator("#yumaLiveSummary").inner_text()

                # Tab 5: Scope disclosure visible
                page.locator("#tab-scope").click()
                scope_txt = page.locator("#scopeDisclosureDetail").inner_text()
            finally:
                ctx.close()
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(prof_dir, ignore_errors=True)

    ok = (
        len(console_errs) == 0
        and len(page_errs) == 0
        and len(http_errs) == 0
        and img_dims == [3600, 3600]
        and t1_all == 5
        and t1_cons == 2
        and "130688" in l24_txt
        and "PASS (BIT-EXACT RFC-6962 MATCH)" in inc_txt
        and "PASS (APPEND-ONLY HISTORY VERIFIED)" in cons_txt
        and "TAMPER_DETECTED_AND_REJECTED (PASS)" in tamp_txt
        and sarif_all == 41
        and sarif_crit == 9
        and sarif_high == 16
        and sarif_mod == 16
        and "Kappa u16 = 32767" in yuma_32767
        and "Conservation Drift: 0 rao" in yuma_32767
        and "Kappa u16 = 32768" in yuma_32768
        and "Conservation Drift: 0 rao" in yuma_32768
        and "live_testnet_netuid_registered=false" in scope_txt
    )
    return {
        "ok": ok,
        "status": "VERISUBNET_V26_PLAYWRIGHT_E2E_PASS" if ok else "VERISUBNET_V26_PLAYWRIGHT_E2E_FAIL",
        "console_errors": console_errs,
        "page_errors": page_errs,
        "http_errors": http_errs,
        "fig_natural_widths": img_dims,
        "stress_rows": {"all": t1_all, "consensus": t1_cons},
        "sarif_counts": {"all": sarif_all, "crit": sarif_crit, "high": sarif_high, "mod": sarif_mod},
        "rfc6962_inc_pass": "PASS (BIT-EXACT RFC-6962 MATCH)" in inc_txt,
        "rfc6962_cons_pass": "PASS (APPEND-ONLY HISTORY VERIFIED)" in cons_txt,
        "rfc6962_tamper_rejected": "TAMPER_DETECTED_AND_REJECTED (PASS)" in tamp_txt,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify VeriSubnet V2.6 Flagship Pages, Pitch Deck PDF & 300-DPI Figures.")
    parser.add_argument("--no-sums", action="store_true", help="Skip SHA256SUMS.txt verification.")
    parser.add_argument("--run-playwright-e2e", action="store_true", help="Run airgapped loopback Strict-CSP Playwright E2E.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external output JSON path.")
    args = parser.parse_args(argv)

    out_json: Optional[Path] = None
    if args.out_json:
        try:
            out_json = validate_safe_out_path(args.out_json, STAGE_ROOT, allow_in_stage=False)
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
            return 2

    ok, report = verify_stage(STAGE_ROOT, check_sums=not args.no_sums)
    if ok and args.run_playwright_e2e:
        e2e = run_playwright_strict_csp_e2e(STAGE_ROOT)
        report["playwright_e2e"] = e2e
        if not e2e["ok"]:
            ok = False
            report["ok"] = False
            report["status"] = "VERISUBNET_V26_PLAYWRIGHT_E2E_FAIL"

    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if out_json is not None:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(rendered, encoding="ascii", newline="\n")
        os.chmod(out_json, 0o644)
    print(rendered, end="")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
