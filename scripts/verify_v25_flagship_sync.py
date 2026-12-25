#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.5 -- Offline Strict-CSP Portal, 10-Slide Flagship Deck PDF, 300-DPI Figures
& Root README Sync Integrity Auditor.

100% Pure Python 3.10+ stdlib (zero third-party PyPI dependencies, zero writes to stage tree,
zero assert, zero bare except).
Audits:
  1. Complete 21-file inventory (zero .github/, zero symlinks, Pure-ASCII LF on all text files,
     zero OPSEC patterns across all text files and extracted PDF text).
  2. All 11 verbatim pinned upstream files + 3 newly generated V2.5 binary assets:
     - `deck/verisubnet_v25_hackquest_pitch_deck.pdf` (10 pages, 1440 x 810 pt, 5/5 clickable /URIs,
       selectable V2.5/Finney/Testnet/Honest-Scope telemetry, 0 public jargon)
     - `media/fig1_verisubnet_v25_validator_miner_poi_300dpi.png` (3600x2100, exact 300-DPI pHYs)
     - `media/fig2_verisubnet_v25_yuma_colluder_slash_300dpi.png` (3600x2100, exact 300-DPI pHYs)
     - `docs/media/fig_yuma_finney_128subnet_census_300dpi.png` (3600x2100, exact 300-DPI pHYs)
  3. True zero-inline Strict-CSP headers (`docs/_headers` pin `251686cb...`) and `<meta>` policies
     on BOTH `docs/index.html` and `docs/yuma-scanner.html`, zero inline `<script>`/`<style>`/
     `<iframe>`/`style=`/`on*=`, zero external CDNs, zero unsafe JS sinks, and 100% JS
     `getElementById` <-> HTML `id` coverage.
  4. Root `README.md` + portal Judge Quickstart sync across V2.5 Multi-Node Loopback E2E,
     30-byte SCALE `set_weights`, V2.4 Testnet SCALE/RPC Verifier (`Block #8,740,118`),
     `verisubnet-audit v2.3.0` (41 SARIF), 150s Demo Video, and Honest Scope Disclosure.
  5. `SHA256SUMS.txt` (`21/21` exact match) and fail-closed `--out-json` output path guard.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
STAGE_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_v23_pages_data import (
    atomic_write_ascii_json,
    parse_strict_ascii_json_bytes,
    sha256_file,
    verify_portal_data_invariants,
)
from generate_v25_deck_and_figures import (
    DEMO_VIDEO_URL,
    DPI_300_PPM,
    LIVE_PORTAL_URL,
    LIVE_SARIF_URL,
    PNG_SIG,
    REPO_URL,
    V25_E2E_DOC_URL,
    V25_E2E_PINNED,
    validate_safe_out_path,
)

EXPECTED_STAGE_FILES: List[str] = [
    "LICENSE",
    "README.md",
    "deck/verisubnet_v25_hackquest_pitch_deck.pdf",
    "docs/.nojekyll",
    "docs/_headers",
    "docs/data/v23_portal_data.json",
    "docs/explorer-app.js",
    "docs/favicon.svg",
    "docs/index.html",
    "docs/lib/verisubnet-crypto.js",
    "docs/media/fig_yuma_finney_128subnet_census_300dpi.png",
    "docs/styles.css",
    "docs/yuma-scanner-app.js",
    "docs/yuma-scanner.html",
    "media/fig1_verisubnet_v25_validator_miner_poi_300dpi.png",
    "media/fig2_verisubnet_v25_yuma_colluder_slash_300dpi.png",
    "scripts/build_v23_pages_data.py",
    "scripts/generate_v25_deck_and_figures.py",
    "scripts/playwright_e2e_v25_pages.py",
    "scripts/verify_v25_flagship_sync.py",
    "tests/test_v25_flagship_deck_and_pages_sync.py",
]

VERBATIM_PINS: Dict[str, str] = {
    "LICENSE": "4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2",
    "docs/.nojekyll": "a23db711da880a3209161a05d9868c90505adb3d63ea77e58cbdb9af736301b7",
    "docs/_headers": "251686cbf6d39319f767a70e1f2873dff87d588be906477615cad756475b48a7",
    "docs/favicon.svg": "2ac34c03047851ccb895e76b1f092e2073ed3dfe780c46934bffdce0f9734570",
    "docs/styles.css": "06dc309501aef7a2b5dacd08e5103a20d5607dd55aa6149341bf5d7ceb8c7339",
    "docs/lib/verisubnet-crypto.js": "65c3a6b503bbe3a5bdbc47357635854ed00451e71279c6a34783b2c3bbeb46ed",
    "docs/data/v23_portal_data.json": "cb0c3abbba3ecc47bf30abde48ecd7b10280de6c808a9156f85f71c7c7903864",
    "docs/explorer-app.js": "9222f9694a4b92634bb4eb201dc3666080248545e4a85eb836ec02a7b3497c12",
    "docs/yuma-scanner-app.js": "01ef7e09ebdfdded7b4dc847de3934c79aa27d7794b9ad0a1ae0a43490e49e6e",
    "docs/media/fig_yuma_finney_128subnet_census_300dpi.png": "b1e7c4a591095147ac90ee1c75262b692c9644cb629e42d2f346acc59fb48a5f",
    "scripts/build_v23_pages_data.py": "588b88ffa351db0fe976348e85a3e2b677202eb59ef76be375245906398c1552",
}

PINNED_V25_DECK_PDF_SHA256 = "bc1e29344b4cd1bf0ff19b50b1295aaf6b92ac17f7821a2869c1392f6e1c2deb"
PINNED_V25_FIG1_PNG_SHA256 = "7a96055f67fe0cd189b21253f35ba716f1e5fbdac5eef6eff941a4222c135b83"
PINNED_V25_FIG2_PNG_SHA256 = "10dc97052753438d26681348dca49374c45c82d5fcb8262225672ab39e53aeb4"

EXPECTED_HEADERS_CSP = (
    "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none';"
)
EXPECTED_META_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; "
    "form-action 'none';"
)

REQUIRED_LIVE_PAGE_LINKS: Tuple[str, ...] = (
    DEMO_VIDEO_URL,
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/deck/verisubnet_v25_hackquest_pitch_deck.pdf",
    V25_E2E_DOC_URL,
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_TESTNET_ONCHAIN.md",
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_AUDIT_CLI.md",
    REPO_URL,
)

REQUIRED_PDF_URIS: Tuple[str, ...] = (
    DEMO_VIDEO_URL,
    LIVE_PORTAL_URL,
    LIVE_SARIF_URL,
    REPO_URL,
    V25_E2E_DOC_URL,
)

REQUIRED_PDF_TEXT_SNIPPETS: Tuple[str, ...] = (
    "VeriSubnet V2.5",
    "9,800,186",
    "83 / 128",
    "64.8%",
    "41",
    "963,039.5 TAO",
    "[65535, 62556, 59577, 0]",
    "0.349207",
    "0.000000 TAO",
    "conservation_drift_rao = 0",
    "a61ab2433614b562",
    "4b3176b46cfe68e2",
    V25_E2E_PINNED["scale"]["call_scale_hex"],
    "8,740,118",
    "Q1 2027",
    "Q4 2027",
    "local_loopback_http_e2e_verified = true",
    "live_testnet_netuid_registered = false",
    "live_mainnet_tao_claimed = false",
    "onchain_extrinsics_broadcast = false",
    "fabricated_tx_hashes = 0",
)

UNSAFE_JS_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("innerHTML", re.compile(r"\binnerHTML\b")),
    ("outerHTML", re.compile(r"\bouterHTML\b")),
    ("insertAdjacentHTML", re.compile(r"\binsertAdjacentHTML\b")),
    ("document.write", re.compile(r"\bdocument\.write\b")),
    ("eval(", re.compile(r"\beval\s*\(")),
    ("new Function", re.compile(r"\bnew\s+Function\b")),
    (".style.", re.compile(r"\.style\.")),
)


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
        r"(?:#(?:325|328|329|338|339|341|342|345|348|8525|8579|8649|8699|8715)\b|"
        + r"INC-" + r"01|"
        + r"ro" + r"-nobody|"
        + r"bw" + r"rap|"
        + r"t4-" + r"design-ops|"
        + r"t1-" + r"apex|"
        + r"t2-" + r"oss-cash)",
        re.IGNORECASE,
    )


def parse_png_ihdr_and_phys(png_path: Path) -> Dict[str, Any]:
    raw = png_path.read_bytes()
    if len(raw) < 33 or not raw.startswith(PNG_SIG):
        raise ValueError(f"Invalid PNG signature: {png_path}")
    pos = 8
    width = 0
    height = 0
    phys: Optional[Tuple[int, int, int]] = None
    while pos + 12 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        data = raw[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if ctype == b"IHDR" and len(data) >= 8:
            width, height = struct.unpack(">II", data[:8])
        elif ctype == b"pHYs" and len(data) == 9:
            phys = struct.unpack(">IIB", data)
        elif ctype == b"IEND":
            break
    return {"width": width, "height": height, "phys": list(phys) if phys else None}


def _check_ascii_lf(path: Path, errs: List[str]) -> str:
    raw = path.read_bytes()
    rel = path.relative_to(STAGE_ROOT).as_posix()
    if b"\r" in raw or b"\x00" in raw:
        errs.append(f"{rel}: contains CR or NUL bytes")
    for idx, b in enumerate(raw):
        if b > 0x7F:
            errs.append(f"{rel}: non-ASCII byte 0x{b:02x} at offset {idx}")
            break
    return raw.decode("ascii", errors="replace")


def _audit_html_page(html_path: Path, js_path: Path, errs: List[str]) -> Dict[str, Any]:
    rel_html = html_path.relative_to(STAGE_ROOT).as_posix()
    rel_js = js_path.relative_to(STAGE_ROOT).as_posix()
    html_text = _check_ascii_lf(html_path, errs)
    js_text = _check_ascii_lf(js_path, errs)

    if EXPECTED_META_CSP not in html_text:
        errs.append(f"{rel_html}: missing exact Strict-CSP <meta> policy")
    if "unsafe-inline" in html_text or "unsafe-eval" in html_text:
        errs.append(f"{rel_html}: forbidden unsafe-inline/unsafe-eval token present")
    if "frame-ancestors" in html_text:
        errs.append(f"{rel_html}: frame-ancestors must reside only in HTTP _headers, not <meta>")
    if re.search(r"<style\b", html_text, re.IGNORECASE):
        errs.append(f"{rel_html}: inline <style> tag forbidden")
    if re.search(r"<iframe\b", html_text, re.IGNORECASE):
        errs.append(f"{rel_html}: <iframe> embed forbidden under Strict-CSP")
    if re.search(r"\bstyle\s*=", html_text, re.IGNORECASE):
        errs.append(f"{rel_html}: inline style= attribute forbidden")
    if re.search(r"\bon[a-z]+\s*=", html_text, re.IGNORECASE):
        errs.append(f"{rel_html}: inline on*= event handler attribute forbidden")

    for m in re.finditer(r"<script\b([^>]*)>(.*?)</script>", html_text, re.IGNORECASE | re.DOTALL):
        attrs, body = m.group(1), m.group(2)
        if not re.search(r'\bsrc\s*=\s*"\./[^"]+"', attrs):
            errs.append(f"{rel_html}: <script> tag must reference local relative ./ script via src")
        if body.strip():
            errs.append(f"{rel_html}: inline <script> body forbidden")

    if re.search(r"<(?:script|link)\b[^>]+https?://", html_text, re.IGNORECASE):
        errs.append(f"{rel_html}: external CDN script/link resource forbidden")

    if "./media/fig_yuma_finney_128subnet_census_300dpi.png" not in html_text:
        errs.append(f"{rel_html}: missing relative ./media/fig_yuma_finney_128subnet_census_300dpi.png embed")

    for url in REQUIRED_LIVE_PAGE_LINKS:
        if url not in html_text:
            errs.append(f"{rel_html}: missing verified live link {url}")
    for tok in ("8,740,118", "d73eca95", "verisubnet_v25_hackquest_pitch_deck.pdf", "65535"):
        if tok not in html_text:
            errs.append(f"{rel_html}: missing V2.5/V2.4 flagship reference '{tok}'")

    for label, pat in UNSAFE_JS_PATTERNS:
        if pat.search(js_text):
            errs.append(f"{rel_js}: forbidden sink/pattern '{label}' detected")

    html_ids: Set[str] = set(re.findall(r'\bid="([^"]+)"', html_text))
    js_ids: Set[str] = set(re.findall(r"getElementById\(\s*'([^']+)'\s*\)", js_text))
    js_ids.update(re.findall(r'getElementById\(\s*"([^"]+)"\s*\)', js_text))
    missing_ids = sorted(js_ids - html_ids)
    if missing_ids:
        errs.append(f"{rel_js} -> {rel_html}: missing HTML ids referenced by JS: {missing_ids}")

    return {"html_id_count": len(html_ids), "js_id_refs": len(js_ids), "missing_ids": missing_ids}


def verify_stage(check_sums: bool = True) -> Tuple[bool, Dict[str, Any]]:
    errs: List[str] = []
    opsec_re = build_opsec_regex()
    jargon_re = build_public_jargon_regex()

    if (STAGE_ROOT / ".github").exists():
        errs.append(".github/ directory forbidden in stage")

    # 1. Walk inventory, check symlinks, Pure-ASCII LF, OPSEC
    symlinks: List[str] = []
    found_files: List[str] = []
    for dirpath, dirnames, filenames in os.walk(STAGE_ROOT, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for d in list(dirnames):
            full_d = Path(dirpath) / d
            if full_d.is_symlink():
                symlinks.append(full_d.relative_to(STAGE_ROOT).as_posix())
        for fn in sorted(filenames):
            full_f = Path(dirpath) / fn
            rel = full_f.relative_to(STAGE_ROOT).as_posix()
            if full_f.is_symlink():
                symlinks.append(rel)
                continue
            if rel != "SHA256SUMS.txt":
                found_files.append(rel)
            if rel.endswith(".png") or rel.endswith(".pdf"):
                continue
            txt = _check_ascii_lf(full_f, errs)
            if opsec_re.search(txt):
                errs.append(f"OPSEC pattern matched in {rel}")

    if symlinks:
        errs.append(f"Symlinks forbidden: {symlinks}")
    if sorted(found_files) != sorted(EXPECTED_STAGE_FILES):
        errs.append(
            f"Unexpected file inventory: missing={sorted(set(EXPECTED_STAGE_FILES) - set(found_files))}, "
            f"extra={sorted(set(found_files) - set(EXPECTED_STAGE_FILES))}"
        )

    # 2. Verbatim + generated asset SHA-256 pins
    for rel, exp in VERBATIM_PINS.items():
        p = STAGE_ROOT / rel
        if not p.is_file():
            errs.append(f"Missing pinned verbatim file: {rel}")
        elif sha256_file(p) != exp:
            errs.append(f"Verbatim SHA-256 mismatch for {rel}: {sha256_file(p)} != {exp}")

    for rel, exp in (
        ("deck/verisubnet_v25_hackquest_pitch_deck.pdf", PINNED_V25_DECK_PDF_SHA256),
        ("media/fig1_verisubnet_v25_validator_miner_poi_300dpi.png", PINNED_V25_FIG1_PNG_SHA256),
        ("media/fig2_verisubnet_v25_yuma_colluder_slash_300dpi.png", PINNED_V25_FIG2_PNG_SHA256),
    ):
        p = STAGE_ROOT / rel
        if exp.startswith("PENDING_BUILD_"):
            errs.append(f"Unpinned placeholder SHA-256 for {rel}")
        elif not p.is_file():
            errs.append(f"Missing generated V2.5 asset: {rel}")
        elif sha256_file(p) != exp:
            errs.append(f"Generated V2.5 asset SHA-256 mismatch for {rel}: {sha256_file(p)} != {exp}")

    # 3. Root README.md sync audit
    readme_p = STAGE_ROOT / "README.md"
    if readme_p.is_file():
        rm_txt = readme_p.read_text(encoding="ascii", errors="replace")
        if "PENDING_V25_" in rm_txt:
            errs.append("README.md still contains PENDING_V25_ placeholder")
        for req in (
            LIVE_PORTAL_URL,
            LIVE_SARIF_URL,
            DEMO_VIDEO_URL,
            "deck/verisubnet_v25_hackquest_pitch_deck.pdf",
            "media/fig1_verisubnet_v25_validator_miner_poi_300dpi.png",
            "media/fig2_verisubnet_v25_yuma_colluder_slash_300dpi.png",
            "docs/media/fig_yuma_finney_128subnet_census_300dpi.png",
            "tools/verisubnet_v25_live_e2e_protocol.py",
            "README_VALIDATOR_MINER_E2E.md",
            "docker-compose.localnet.yml",
            "tools/verisubnet_testnet_onchain.py",
            "README_TESTNET_ONCHAIN.md",
            "README_AUDIT_CLI.md",
            "[65535, 62556, 59577, 0]",
            V25_E2E_PINNED["scale"]["call_scale_hex"],
            "a61ab2433614b562",
            "4b3176b46cfe68e2",
            "8,740,118",
            "specVersion=602",
            "local_loopback_http_e2e_verified = true",
            "live_testnet_netuid_registered = false",
            "live_mainnet_tao_claimed = false",
            "onchain_extrinsics_broadcast = false",
            "fabricated_tx_hashes = 0",
        ):
            if req not in rm_txt:
                errs.append(f"README.md missing required V2.5 flagship token: {req}")

    # 4. Strict-CSP docs/_headers + HTML + JS audit
    headers_p = STAGE_ROOT / "docs" / "_headers"
    if headers_p.is_file():
        if EXPECTED_HEADERS_CSP not in headers_p.read_text(encoding="ascii", errors="replace"):
            errs.append("docs/_headers missing exact Strict-CSP header")

    idx_meta = _audit_html_page(STAGE_ROOT / "docs" / "index.html", STAGE_ROOT / "docs" / "explorer-app.js", errs)
    scan_meta = _audit_html_page(STAGE_ROOT / "docs" / "yuma-scanner.html", STAGE_ROOT / "docs" / "yuma-scanner-app.js", errs)
    crypto_txt = (STAGE_ROOT / "docs" / "lib" / "verisubnet-crypto.js").read_text(encoding="ascii", errors="replace")
    for label, pat in UNSAFE_JS_PATTERNS:
        if pat.search(crypto_txt):
            errs.append(f"docs/lib/verisubnet-crypto.js: forbidden sink '{label}'")

    # 5. Portal data JSON invariants
    data_p = STAGE_ROOT / "docs" / "data" / "v23_portal_data.json"
    if data_p.is_file():
        try:
            parsed = parse_strict_ascii_json_bytes(data_p.read_bytes(), label="v23_portal_data.json")
            ok_data, d_errs = verify_portal_data_invariants(parsed)
            if not ok_data:
                errs.extend(d_errs)
        except ValueError as exc:
            errs.append(str(exc))

    # 6. Exact 3/3 300-DPI PNG inspection (3600x2100, pHYs=[11811, 11811, 1])
    png_meta: Dict[str, Any] = {}
    for rel in (
        "media/fig1_verisubnet_v25_validator_miner_poi_300dpi.png",
        "media/fig2_verisubnet_v25_yuma_colluder_slash_300dpi.png",
        "docs/media/fig_yuma_finney_128subnet_census_300dpi.png",
    ):
        p = STAGE_ROOT / rel
        if p.is_file():
            info = parse_png_ihdr_and_phys(p)
            png_meta[rel] = info
            if (info["width"], info["height"]) != (3600, 2100):
                errs.append(f"PNG dimension mismatch on {rel}: {info}")
            if info["phys"] != [DPI_300_PPM, DPI_300_PPM, 1]:
                errs.append(f"PNG pHYs 300-DPI mismatch on {rel}: {info['phys']} != {[DPI_300_PPM, DPI_300_PPM, 1]}")

    # 7. Exact 10-slide 1440x810pt PDF verification + clickable /URIs + pdftotext + zero jargon
    pdf_path = STAGE_ROOT / "deck" / "verisubnet_v25_hackquest_pitch_deck.pdf"
    pdf_summary: Dict[str, Any] = {}
    jargon_hits: List[str] = []

    if pdf_path.is_file():
        pdf_bytes = pdf_path.read_bytes()
        if not pdf_bytes.startswith(b"%PDF-") or b"%%EOF" not in pdf_bytes[-128:]:
            errs.append("Invalid PDF header or missing %%EOF trailer")
        missing_uris = [u for u in REQUIRED_PDF_URIS if u.encode("ascii") not in pdf_bytes]
        if missing_uris:
            errs.append(f"PDF missing clickable /URI links: {missing_uris}")
        pdf_summary["uris_verified"] = len(REQUIRED_PDF_URIS) - len(missing_uris)

        pdfinfo_bin = shutil.which("pdfinfo")
        pdftotext_bin = shutil.which("pdftotext")
        if not pdfinfo_bin or not pdftotext_bin:
            errs.append("pdfinfo and pdftotext are required to audit PDF page boxes and selectable text")
        else:
            pi = subprocess.run([pdfinfo_bin, str(pdf_path)], capture_output=True, text=True, check=False)
            if pi.returncode != 0:
                errs.append(f"pdfinfo failed: {pi.stderr}")
            else:
                m_pages = re.search(r"Pages:\s+(\d+)", pi.stdout)
                m_size = re.search(r"Page size:\s+([0-9.]+)\s+x\s+([0-9.]+)\s+pts", pi.stdout)
                pages = int(m_pages.group(1)) if m_pages else -1
                w_pt = float(m_size.group(1)) if m_size else -1.0
                h_pt = float(m_size.group(2)) if m_size else -1.0
                pdf_summary["pages"] = pages
                pdf_summary["page_size_pts"] = [w_pt, h_pt]
                if pages != 10:
                    errs.append(f"PDF page count mismatch: {pages} != 10")
                if abs(w_pt - 1440.0) > 1.0 or abs(h_pt - 810.0) > 1.0:
                    errs.append(f"PDF page size mismatch: {w_pt}x{h_pt} pts != 1440x810 pts")

            pt = subprocess.run([pdftotext_bin, str(pdf_path), "-"], capture_output=True, text=True, check=False)
            if pt.returncode != 0:
                errs.append(f"pdftotext failed: {pt.stderr}")
            else:
                pdf_txt = pt.stdout
                pdf_summary["extracted_chars"] = len(pdf_txt)
                missing_snip = [s for s in REQUIRED_PDF_TEXT_SNIPPETS if s not in pdf_txt]
                if missing_snip:
                    errs.append(f"PDF selectable text missing required telemetry snippets: {missing_snip}")
                if opsec_re.search(pdf_txt):
                    errs.append("OPSEC pattern matched in extracted PDF text")
                pdf_jargon = jargon_re.findall(pdf_txt)
                if pdf_jargon:
                    jargon_hits.append(f"deck/verisubnet_v25_hackquest_pitch_deck.pdf: {sorted(set(pdf_jargon))}")

    # 8. Zero internal swarm/sandbox jargon across ALL public text files
    public_text_files = [
        STAGE_ROOT / "README.md",
        STAGE_ROOT / "docs" / "_headers",
        STAGE_ROOT / "docs" / ".nojekyll",
        STAGE_ROOT / "docs" / "favicon.svg",
        STAGE_ROOT / "docs" / "styles.css",
        STAGE_ROOT / "docs" / "index.html",
        STAGE_ROOT / "docs" / "explorer-app.js",
        STAGE_ROOT / "docs" / "yuma-scanner.html",
        STAGE_ROOT / "docs" / "yuma-scanner-app.js",
        STAGE_ROOT / "docs" / "lib" / "verisubnet-crypto.js",
        STAGE_ROOT / "docs" / "data" / "v23_portal_data.json",
    ]
    for p in public_text_files:
        if p.is_file():
            txt = p.read_text(encoding="ascii", errors="replace")
            matches = jargon_re.findall(txt)
            if matches:
                jargon_hits.append(f"{p.relative_to(STAGE_ROOT).as_posix()}: {sorted(set(matches))}")
    if jargon_hits:
        errs.append("Internal swarm/sandbox jargon detected in public files: " + "; ".join(jargon_hits))

    # 9. SHA256SUMS.txt verification
    sums_verified = 0
    sums_p = STAGE_ROOT / "SHA256SUMS.txt"
    if check_sums:
        if not sums_p.is_file():
            errs.append("Missing SHA256SUMS.txt")
        else:
            sums_txt = _check_ascii_lf(sums_p, errs)
            entries: Dict[str, str] = {}
            for line in sums_txt.splitlines():
                if not line.strip():
                    continue
                parts = line.split("  ", 1)
                if len(parts) != 2:
                    errs.append(f"Malformed SHA256SUMS.txt line: {line!r}")
                    continue
                digest, rel = parts[0].strip(), parts[1].strip()
                if rel in entries:
                    errs.append(f"Duplicate SHA256SUMS.txt entry: {rel}")
                    continue
                entries[rel] = digest
            if sorted(entries.keys()) != sorted(EXPECTED_STAGE_FILES):
                errs.append(
                    f"SHA256SUMS.txt entry set mismatch: got {len(entries)}, expected {len(EXPECTED_STAGE_FILES)}"
                )
            for rel, expected_digest in sorted(entries.items()):
                target = STAGE_ROOT / rel
                if not target.is_file():
                    errs.append(f"SHA256SUMS.txt target missing: {rel}")
                    continue
                actual = sha256_file(target)
                if actual != expected_digest:
                    errs.append(f"SHA256SUMS.txt digest mismatch for {rel}: {actual} != {expected_digest}")
                else:
                    sums_verified += 1

    ok = len(errs) == 0
    report: Dict[str, Any] = {
        "status": "VERISUBNET_V25_FLAGSHIP_DECK_AND_PAGES_SYNC_VERIFIED" if ok else "VERIFICATION_FAILED",
        "ok": ok,
        "stage_files_expected": len(EXPECTED_STAGE_FILES),
        "sha256sums_verified_count": sums_verified,
        "public_jargon_hits": len(jargon_hits),
        "index_html": idx_meta,
        "yuma_scanner_html": scan_meta,
        "png_300dpi": png_meta,
        "pdf": pdf_summary,
        "errors": errs,
    }
    return ok, report


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="VeriSubnet V2.5 Offline Strict-CSP Portal, Pitch Deck PDF, 300-DPI Figures & README Auditor"
    )
    parser.add_argument("--no-sums", action="store_true", help="Skip SHA256SUMS.txt verification during initial build")
    parser.add_argument("--out-json", default="", help="Optional safe external path for verification JSON report")
    args = parser.parse_args(argv)

    try:
        out_p: Optional[Path] = (
            validate_safe_out_path(args.out_json, STAGE_ROOT, allow_in_stage=False) if args.out_json else None
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    ok, report = verify_stage(check_sums=not args.no_sums)
    if out_p is not None:
        atomic_write_ascii_json(out_p, report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
