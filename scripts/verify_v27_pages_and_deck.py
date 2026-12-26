#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.7.0 -- Fail-Closed Zero-Write Verifier for Flagship Strict-CSP Pages,
10-Slide Pure-Vector Pitch Deck PDF, and 2x 300-DPI Publication Figures.

100% Pure Python 3.10+ stdlib (zero third-party PyPI deps, zero writes to stage tree,
zero assert, zero bare except).
"""

import sys

sys.dont_write_bytecode = True

import argparse
import json
import os
import re
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
STAGE_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_v27_pages_data import (
    LIVE_ACTION_URL,
    LIVE_DECK_PDF_URL,
    LIVE_DEMO_VIDEO_URL,
    LIVE_PORTAL_URL,
    LIVE_REPO_URL,
    LIVE_V27_DOC_URL,
    PINNED_CENSUS_PNG_SHA256,
    PINNED_CRYPTO_JS_SHA256,
    PINNED_FAVICON_SVG_SHA256,
    PINNED_HEADERS_SHA256,
    PINNED_LICENSE_SHA256,
    PINNED_NOJEKYLL_SHA256,
    PINNED_STYLES_CSS_SHA256,
    sha256_file,
    validate_safe_out_path,
)

EXPECTED_STAGE_FILES: List[str] = [
    "LICENSE",
    "README.md",
    "README_V27_PAGES_AND_DECK.md",
    "deck/verisubnet_v27_bittensor_hackathon_deck.pdf",
    "docs/.nojekyll",
    "docs/_headers",
    "docs/app.js",
    "docs/data/v27_portal_data.json",
    "docs/favicon.svg",
    "docs/index.html",
    "docs/lib/verisubnet-crypto.js",
    "docs/media/fig1_verisubnet_v27_dtao_amm_and_finney16_300dpi.png",
    "docs/media/fig2_verisubnet_v27_crv3_collusion_and_12rule_sarif_300dpi.png",
    "docs/media/fig_yuma_finney_128subnet_census_300dpi.png",
    "docs/styles.css",
    "media/fig1_verisubnet_v27_dtao_amm_and_finney16_300dpi.png",
    "media/fig2_verisubnet_v27_crv3_collusion_and_12rule_sarif_300dpi.png",
    "scripts/build_v27_pages_data.py",
    "scripts/generate_v27_deck_and_figures.py",
    "scripts/playwright_e2e_v27_pages.py",
    "scripts/verify_v27_pages_and_deck.py",
    "tests/test_v27_pages_and_deck.py",
]

FORBIDDEN_OVERLAY_PATHS = (
    ".github",
    "tools",
    "benchmarks",
    "action.yml",
    "README_V27_DTAO_CRV3_AND_CI.md",
    "README_V26_STRESS_AND_CI.md",
    "README_V26_DEMO_VIDEO.md",
)

PINNED_PORTAL_DATA_SHA256 = "1cf8f9db634cb30f34024c1bea51cd421feb8214229bff75269a25c630a319a5"
PINNED_DECK_PDF_SHA256 = "b6ab851db3893e8af2574f5b411606552ec5324395585144ea6da8c23e0bac42"
PINNED_FIG1_PNG_SHA256 = "db9743c4e5595d140cd41f88ab35ed2e3f6e556b87a360cc664dda4d73037492"
PINNED_FIG2_PNG_SHA256 = "07d96101ff665416c5cbcea76a7fa38f1ccd27849c1aa6a1d6e9b9365727eed3"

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
        r"(?:#(?:357|358|360|365|366|8943|8992|9003|9038|9065|9069)\b|"
        + r"INC-" + r"01|"
        + r"ro" + r"-nobody|"
        + r"bw" + r"rap|"
        + r"t4-" + r"design-ops|"
        + r"t1-" + r"apex|"
        + r"t2-" + r"oss-cash)",
        re.IGNORECASE,
    )


def parse_png_info(png_path: Path) -> Tuple[int, int, Tuple[int, int, int]]:
    raw = png_path.read_bytes()
    if len(raw) < 33 or not raw.startswith(PNG_SIG) or raw[12:16] != b"IHDR":
        raise ValueError(f"Invalid PNG header: {png_path}")
    w, h = struct.unpack(">II", raw[16:24])
    phys = (0, 0, 0)
    pos = 8
    while pos + 12 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        if ctype == b"pHYs" and length == 9:
            phys = struct.unpack(">IIB", raw[pos + 8 : pos + 17])
            break
        pos += 12 + length
    return int(w), int(h), (int(phys[0]), int(phys[1]), int(phys[2]))


def audit_pdf(pdf_path: Path, errs: List[str]) -> Dict[str, Any]:
    raw = pdf_path.read_bytes()
    if not raw.startswith(b"%PDF-"):
        errs.append("Deck PDF missing %PDF- signature")
        return {}

    uris = sorted(set(m.decode("latin1", errors="ignore") for m in re.findall(rb"/URI\s*\(([^)]+)\)", raw)))
    for req_uri in (LIVE_PORTAL_URL, LIVE_DEMO_VIDEO_URL, LIVE_REPO_URL, LIVE_ACTION_URL, LIVE_V27_DOC_URL):
        if req_uri not in uris:
            errs.append(f"Deck PDF missing clickable /URI: {req_uri}")
    for stale in ("Te8PwqKWC6hzQrYAVTuxb.mp4", "verisubnet_v26_hackquest_pitch_deck.pdf"):
        if any(stale in u for u in uris):
            errs.append(f"Deck PDF contains stale V2.6/V2.1 /URI: {stale}")

    pages = 0
    page_size = ""
    pdfinfo_bin = shutil.which("pdfinfo") or "/usr/bin/pdfinfo"
    if Path(pdfinfo_bin).is_file():
        r = subprocess.run([pdfinfo_bin, str(pdf_path)], capture_output=True, text=True, check=False)
        if r.returncode == 0:
            m_pg = re.search(r"Pages:\s*(\d+)", r.stdout)
            m_sz = re.search(r"Page size:\s*([^\n]+)", r.stdout)
            if m_pg:
                pages = int(m_pg.group(1))
            if m_sz:
                page_size = m_sz.group(1).strip()
        else:
            errs.append(f"pdfinfo failed: {r.stderr}")
    else:
        pages = len(re.findall(rb"/Type\s*/Page\b", raw))

    if pages != 10:
        errs.append(f"Expected 10 slides in Deck PDF, found {pages}")
    if page_size and ("1440" not in page_size or "810" not in page_size):
        errs.append(f"Unexpected Deck PDF page size (expected 1440 x 810 pts): {page_size}")

    pdftotext_bin = shutil.which("pdftotext") or "/usr/bin/pdftotext"
    extracted_chars = 0
    if Path(pdftotext_bin).is_file():
        rt = subprocess.run([pdftotext_bin, str(pdf_path), "-"], capture_output=True, text=True, check=False)
        if rt.returncode == 0:
            txt = rt.stdout
            extracted_chars = len(txt)
            for req_tok in ("V2.7.0", "963,039", "VS-DTAO-001", "VS-DTAO-002", "val_copier_rank_11", "live_testnet_netuid_registered"):
                if req_tok not in txt:
                    errs.append(f"Deck PDF text missing required V2.7 token: {req_tok}")
            if build_public_jargon_regex().search(txt):
                errs.append("Deck PDF text contains forbidden internal jargon")
        else:
            errs.append(f"pdftotext failed: {rt.stderr}")

    return {
        "bytes": len(raw),
        "pages": pages,
        "page_size": page_size,
        "clickable_uris": uris,
        "extracted_chars": extracted_chars,
    }


def verify_stage(check_sums: bool = True) -> Tuple[bool, Dict[str, Any]]:
    errs: List[str] = []
    opsec_re = build_opsec_regex()
    jargon_re = build_public_jargon_regex()

    for forbidden in FORBIDDEN_OVERLAY_PATHS:
        if (STAGE_ROOT / forbidden).exists():
            errs.append(f"Conflicting/forbidden overlay path present: {forbidden}")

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
            raw = full_f.read_bytes()
            if b"\r" in raw or b"\x00" in raw:
                errs.append(f"{rel}: CR or NUL byte found")
            try:
                text = raw.decode("ascii")
            except UnicodeDecodeError:
                errs.append(f"{rel}: non-ASCII byte found")
                continue
            if opsec_re.search(text):
                errs.append(f"OPSEC pattern matched in {rel}")

    if symlinks:
        errs.append(f"Symlinks forbidden: {symlinks}")
    if sorted(found_files) != sorted(EXPECTED_STAGE_FILES):
        errs.append(
            f"Inventory mismatch: missing={sorted(set(EXPECTED_STAGE_FILES) - set(found_files))}, "
            f"extra={sorted(set(found_files) - set(EXPECTED_STAGE_FILES))}"
        )

    # Pin checks for verbatim preserved + generated files
    for rel, exp in (
        ("LICENSE", PINNED_LICENSE_SHA256),
        ("docs/.nojekyll", PINNED_NOJEKYLL_SHA256),
        ("docs/_headers", PINNED_HEADERS_SHA256),
        ("docs/favicon.svg", PINNED_FAVICON_SVG_SHA256),
        ("docs/styles.css", PINNED_STYLES_CSS_SHA256),
        ("docs/lib/verisubnet-crypto.js", PINNED_CRYPTO_JS_SHA256),
        ("docs/media/fig_yuma_finney_128subnet_census_300dpi.png", PINNED_CENSUS_PNG_SHA256),
        ("docs/data/v27_portal_data.json", PINNED_PORTAL_DATA_SHA256),
        ("deck/verisubnet_v27_bittensor_hackathon_deck.pdf", PINNED_DECK_PDF_SHA256),
        ("media/fig1_verisubnet_v27_dtao_amm_and_finney16_300dpi.png", PINNED_FIG1_PNG_SHA256),
        ("media/fig2_verisubnet_v27_crv3_collusion_and_12rule_sarif_300dpi.png", PINNED_FIG2_PNG_SHA256),
    ):
        p = STAGE_ROOT / rel
        if exp.startswith("PENDING_BUILD_"):
            errs.append(f"Unpinned placeholder SHA-256 for {rel}")
        elif not p.is_file():
            errs.append(f"Missing required file: {rel}")
        elif sha256_file(p) != exp:
            errs.append(f"SHA-256 mismatch on {rel}: {sha256_file(p)} != {exp}")

    # Verify media/ == docs/media/ exact parity + 3600x2100 300-DPI pHYs
    png_meta: Dict[str, Any] = {}
    for nm in (
        "fig1_verisubnet_v27_dtao_amm_and_finney16_300dpi.png",
        "fig2_verisubnet_v27_crv3_collusion_and_12rule_sarif_300dpi.png",
    ):
        p_m = STAGE_ROOT / "media" / nm
        p_d = STAGE_ROOT / "docs" / "media" / nm
        if p_m.is_file() and p_d.is_file():
            if sha256_file(p_m) != sha256_file(p_d):
                errs.append(f"media/{nm} != docs/media/{nm}")
            w, h, phys = parse_png_info(p_m)
            png_meta[nm] = {"w": w, "h": h, "phys": list(phys)}
            if (w, h) != (3600, 2100) or phys != (DPI_300_PPM, DPI_300_PPM, 1):
                errs.append(f"PNG 300-DPI check failed on {nm}: {w}x{h} phys={phys}")

    # Strict-CSP HTML & safe JS audit
    idx_p = STAGE_ROOT / "docs" / "index.html"
    if idx_p.is_file():
        idx_txt = idx_p.read_text(encoding="ascii")
        if "default-src 'self'; script-src 'self'; style-src 'self';" not in idx_txt:
            errs.append("docs/index.html missing Strict-CSP meta tag")
        if "`" in idx_txt:
            errs.append("docs/index.html contains literal backtick characters")
        if re.search(r"<script[^>]*>[^<]+</script>", idx_txt, re.IGNORECASE):
            errs.append("docs/index.html contains forbidden inline <script>")
        if re.search(r"\son[a-z]+\s*=", idx_txt, re.IGNORECASE):
            errs.append("docs/index.html contains forbidden inline on* event handler")
        if LIVE_DECK_PDF_URL not in idx_txt or LIVE_DEMO_VIDEO_URL not in idx_txt:
            errs.append("docs/index.html missing live V2.7 Deck PDF or live 150s Demo Video URL")
        for stale in ("Te8PwqKWC6hzQrYAVTuxb.mp4", "verisubnet_v26_hackquest_pitch_deck.pdf", "v26_stress_and_sarif_data.json"):
            if stale in idx_txt:
                errs.append(f"docs/index.html contains stale V2.6/V2.1 reference: {stale}")

    app_p = STAGE_ROOT / "docs" / "app.js"
    if app_p.is_file():
        app_txt = app_p.read_text(encoding="ascii")
        for bad_sink in ("innerHTML", "outerHTML", "document.write", "eval(", "new Function"):
            if bad_sink in app_txt:
                errs.append(f"docs/app.js uses unsafe DOM/JS sink: {bad_sink}")
        if "./data/v27_portal_data.json" not in app_txt:
            errs.append("docs/app.js not loading ./data/v27_portal_data.json")

    # Public docs jargon & disclosure audit
    jargon_hits: List[str] = []
    for pub_rel in ("README.md", "README_V27_PAGES_AND_DECK.md", "docs/index.html"):
        p = STAGE_ROOT / pub_rel
        if p.is_file():
            txt = p.read_text(encoding="ascii")
            if "PENDING_VS27_" in txt:
                errs.append(f"{pub_rel}: unreplaced PENDING_VS27_ placeholder")
            for m in jargon_re.finditer(txt):
                jargon_hits.append(f"{pub_rel}:{m.group(0)}")
    if jargon_hits:
        errs.append(f"Internal jargon leaked into public files: {jargon_hits}")

    for doc_rel in ("README.md", "README_V27_PAGES_AND_DECK.md"):
        p = STAGE_ROOT / doc_rel
        if p.is_file():
            txt = p.read_text(encoding="ascii")
            for req in (
                "2.7.0",
                "963,039.50",
                "53",
                "live_testnet_netuid_registered",
                "fabricated_tx_hashes",
                LIVE_DECK_PDF_URL,
                LIVE_DEMO_VIDEO_URL,
            ):
                if req not in txt:
                    errs.append(f"{doc_rel}: missing required V2.7 metric/link/disclosure '{req}'")

    pdf_p = STAGE_ROOT / "deck" / "verisubnet_v27_bittensor_hackathon_deck.pdf"
    pdf_info = audit_pdf(pdf_p, errs) if pdf_p.is_file() else {}

    # Data JSON schema sanity check
    data_p = STAGE_ROOT / "docs" / "data" / "v27_portal_data.json"
    data_summary: Dict[str, Any] = {}
    if data_p.is_file():
        dj = json.loads(data_p.read_text(encoding="ascii"))
        if dj.get("version") != "2.7.0" or dj.get("sarif", {}).get("total_findings") != 53 or dj.get("sarif", {}).get("rule_catalog_count") != 12:
            errs.append("v27_portal_data.json failed V2.7.0 12-rule / 53-finding sanity check")
        data_summary = {
            "version": dj.get("version"),
            "sarif_rules": dj.get("sarif", {}).get("rule_catalog_count"),
            "sarif_findings": dj.get("sarif", {}).get("total_findings"),
            "dtao_subnets": dj.get("dtao_amm", {}).get("finney_audit", {}).get("subnets_audited"),
            "crv3_precision_bps": dj.get("crv3_collusion", {}).get("detection_metrics", {}).get("precision_bps"),
        }

    sums_verified = 0
    if check_sums:
        sums_p = STAGE_ROOT / "SHA256SUMS.txt"
        if not sums_p.is_file():
            errs.append("Missing SHA256SUMS.txt")
        else:
            seen: List[str] = []
            for raw_ln in sums_p.read_text(encoding="ascii").splitlines():
                if not raw_ln.strip():
                    continue
                m = re.fullmatch(r"([0-9a-f]{64})  (.+)", raw_ln)
                if not m:
                    errs.append(f"Malformed SHA256SUMS.txt line: {raw_ln!r}")
                    continue
                exp_h, rel = m.group(1), m.group(2)
                seen.append(rel)
                target = STAGE_ROOT / rel
                if not target.is_file():
                    errs.append(f"SHA256SUMS entry missing on disk: {rel}")
                elif sha256_file(target) != exp_h:
                    errs.append(f"SHA256SUMS mismatch on {rel}")
                else:
                    sums_verified += 1
            if sorted(seen) != sorted(EXPECTED_STAGE_FILES):
                errs.append("SHA256SUMS.txt file list does not match EXPECTED_STAGE_FILES")

    ok = len(errs) == 0
    report: Dict[str, Any] = {
        "ok": ok,
        "status": "VERISUBNET_V27_PAGES_AND_DECK_VERIFIED" if ok else "VERIFICATION_FAILED",
        "stage_files_expected": len(EXPECTED_STAGE_FILES),
        "sha256sums_verified_count": sums_verified,
        "pngs_300dpi": png_meta,
        "pdf": pdf_info,
        "data": data_summary,
        "public_jargon_hits": len(jargon_hits),
        "errors": errs,
    }
    return ok, report


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Fail-closed verifier for VeriSubnet V2.7.0 Flagship Pages & Deck.")
    parser.add_argument("--no-sums", action="store_true", help="Skip SHA256SUMS.txt verification.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for audit receipt JSON.")
    args = parser.parse_args(argv)

    out_path: Optional[Path] = None
    if args.out_json:
        try:
            out_path = validate_safe_out_path(args.out_json, STAGE_ROOT, allow_in_stage=False)
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
            return 2

    ok, report = verify_stage(check_sums=not args.no_sums)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="ascii", newline="\n")
        os.chmod(out_path, 0o644)
    print(rendered, end="")
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
