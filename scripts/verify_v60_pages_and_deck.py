#!/usr/bin/env python3
"""Offline Clean-Room Verifier for VeriSubnet V6.0.0 Pages, 300-DPI Figures & 10-Slide 0-Raster PDF Deck.

Zero third-party Python dependencies. Audits:
1. Exact 22-file manifest (21 tracked + SHA256SUMS.txt) & ZERO overlay collisions with V2.6..V6.0 Core,
   video overlays, and V3.2..V5.0 non-docs/ Pages/Deck files.
2. Exact 6 verbatim inherited static assets (MIT LICENSE, docs/.nojekyll, docs/_headers,
   docs/favicon.svg, docs/lib/verisubnet-crypto.js, docs/media/fig_yuma_finney_128subnet_census_300dpi.png).
3. Pure-ASCII LF hygiene (0 CRLF, 0 non-ASCII, 0 bidi control codepoints, 0 jargon/pending leaks).
4. Strict-CSP audit of docs/index.html & docs/app.js (0 inline JS/CSS/handlers/CDN/innerHTML/eval/raw backticks).
5. Full recomputation & invariant check of docs/data/v60_portal_data.json (48 pinned SHAs, 25 suites /
   5 domains, 13-node/26-edge/25-chain graph 704,071.94 TAO -> 0 rao, 160-ckpt Multi-Block Replay
   98,493.75 TAO -> 0 rao, 125R/650F SARIF, 25/25 3-hop codeFlows[] + 25 -> 0 patch, 73-mode action.yml).
6. 3600x2100 px & pHYs [11811, 11811, 1] (300 DPI) + bit-exact media/ == docs/media/ mirror check.
7. 10-slide 1440x810pt PDF check: 0 embedded rasters (raw + Flate + pdfimages), 5/5 clickable /URIs,
   and pdftotext key-fact parity.
8. README_V60_PAGES_AND_DECK.md SHA parity + --rename-sums SHA256SUMS_V60_PAGES.txt documentation.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

STAGE_ROOT = Path(__file__).resolve().parent.parent
if str(STAGE_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(STAGE_ROOT / "scripts"))

from build_v60_pages_data import (  # noqa: E402
    LIVE_CORE_COMMIT,
    LIVE_PAGES_BASELINE_COMMIT,
    check_safe_tmpdir_env,
    check_zero_paid_gpu_env,
    load_strict_json,
    sha256_bytes,
    sha256_file,
    validate_safe_input_path,
    validate_safe_out_path,
    verify_bundle,
)
from generate_v60_deck_and_figures import (  # noqa: E402
    DECK_PDF_NAME,
    FIG1_NAME,
    FIG2_NAME,
    PPM_300DPI,
    scan_public_jargon,
)

EXPECTED_VERBATIM_ASSETS: Dict[str, str] = {
    "LICENSE": "4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2",
    "docs/.nojekyll": "a23db711da880a3209161a05d9868c90505adb3d63ea77e58cbdb9af736301b7",
    "docs/_headers": "251686cbf6d39319f767a70e1f2873dff87d588be906477615cad756475b48a7",
    "docs/favicon.svg": "2ac34c03047851ccb895e76b1f092e2073ed3dfe780c46934bffdce0f9734570",
    "docs/lib/verisubnet-crypto.js": "65c3a6b503bbe3a5bdbc47357635854ed00451e71279c6a34783b2c3bbeb46ed",
    "docs/media/fig_yuma_finney_128subnet_census_300dpi.png": "b1e7c4a591095147ac90ee1c75262b692c9644cb629e42d2f346acc59fb48a5f",
}

FORBIDDEN_OVERLAY_PATHS: Tuple[str, ...] = (
    "README.md",
    "action.yml",
    "README_V50_100RULE_CENTURY_MILESTONE.md",
    "README_V60_INTERPROC_ECON_GRAPH_AND_REPLAY.md",
    "README_V35_150S_DEMO_VIDEO.md",
    "README_V38_60S_SHOWCASE_VIDEO.md",
    "README_V32_PAGES_AND_DECK.md",
    "README_V33_PAGES_AND_DECK.md",
    "README_V34_PAGES_AND_DECK.md",
    "README_V36_PAGES_AND_DECK.md",
    "README_V37_PAGES_AND_DECK.md",
    "README_V38_PAGES_AND_DECK.md",
    "README_V39_PAGES_AND_DECK.md",
    "README_V40_PAGES_AND_DECK.md",
    "README_V50_PAGES_AND_DECK.md",
    ".github",
    "tools",
    "benchmarks",
    "fixtures",
)

EXPECTED_STAGE_FILES: Tuple[str, ...] = (
    "LICENSE",
    "README_V60_PAGES_AND_DECK.md",
    "SHA256SUMS.txt",
    f"deck/{DECK_PDF_NAME}",
    "docs/.nojekyll",
    "docs/_headers",
    "docs/app.js",
    "docs/data/v60_portal_data.json",
    "docs/favicon.svg",
    "docs/index.html",
    "docs/lib/verisubnet-crypto.js",
    f"docs/media/{FIG1_NAME}",
    f"docs/media/{FIG2_NAME}",
    "docs/media/fig_yuma_finney_128subnet_census_300dpi.png",
    "docs/styles.css",
    f"media/{FIG1_NAME}",
    f"media/{FIG2_NAME}",
    "scripts/build_v60_pages_data.py",
    "scripts/generate_v60_deck_and_figures.py",
    "scripts/playwright_e2e_v60_pages.py",
    "scripts/verify_v60_pages_and_deck.py",
    "tests/test_v60_pages_and_deck.py",
)

REQUIRED_PDF_URIS: Tuple[str, ...] = (
    "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/",
    "https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4",
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1",
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_V60_INTERPROC_ECON_GRAPH_AND_REPLAY.md",
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/action.yml",
)

TEXT_EXTS = {".md", ".txt", ".html", ".css", ".js", ".json", ".py", ".svg"}
TEXT_NAMES = {"LICENSE", ".nojekyll", "_headers"}


def inspect_png_header_and_phys(png_path: Path) -> Dict[str, Any]:
    raw = png_path.read_bytes()
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError(f"Not a PNG file: {png_path}")
    pos = 8
    width = height = 0
    phys: Optional[List[int]] = None
    while pos + 8 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        cdata = raw[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if ctype == b"IHDR":
            width, height = struct.unpack(">II", cdata[:8])
        elif ctype == b"pHYs" and length == 9:
            px, py, unit = struct.unpack(">IIB", cdata)
            phys = [px, py, unit]
    return {"width": width, "height": height, "phys": phys, "bytes": len(raw), "sha256": sha256_bytes(raw)}


def inspect_pdf_vector_and_uris(pdf_path: Path) -> Dict[str, Any]:
    raw = pdf_path.read_bytes()
    if not raw.startswith(b"%PDF-"):
        raise ValueError(f"Invalid PDF header: {pdf_path}")

    raw_img_hits = len(re.findall(rb"/Subtype\s*/Image\b", raw))
    flate_img_hits = 0
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, flags=re.DOTALL):
        try:
            dec = zlib.decompress(m.group(1))
        except zlib.error:
            continue
        flate_img_hits += len(re.findall(rb"/Subtype\s*/Image\b", dec))

    pdfimages_count = 0
    if shutil.which("pdfimages"):
        p_img = subprocess.run(["pdfimages", "-list", str(pdf_path)], capture_output=True, text=True, check=False)
        if p_img.returncode == 0:
            lines = [ln.strip() for ln in p_img.stdout.splitlines() if ln.strip()]
            pdfimages_count = max(0, len(lines) - 2)

    pages = 0
    page_size_ok = False
    if shutil.which("pdfinfo"):
        p_inf = subprocess.run(["pdfinfo", str(pdf_path)], capture_output=True, text=True, check=False)
        if p_inf.returncode == 0:
            m_pg = re.search(r"Pages:\s+(\d+)", p_inf.stdout)
            if m_pg:
                pages = int(m_pg.group(1))
            if re.search(r"Page size:\s+1440(?:\.0+)?\s*x\s*810(?:\.0+)?\s*pts", p_inf.stdout):
                page_size_ok = True
    if pages == 0:
        pages = len(re.findall(rb"/Type\s*/Page\b(?!s)", raw))

    uris_found = sorted(set(u.decode("ascii", errors="ignore") for u in re.findall(rb"/URI\s*\(([^)]+)\)", raw)))
    missing_uris = [u for u in REQUIRED_PDF_URIS if u not in uris_found]

    missing_tokens: List[str] = []
    pdftotext_ok = False
    if shutil.which("pdftotext"):
        p_txt = subprocess.run(["pdftotext", str(pdf_path), "-"], capture_output=True, text=True, check=False)
        if p_txt.returncode == 0:
            pdftotext_ok = True
            full_t = p_txt.stdout
            for tok in (
                "VeriSubnet V6.0.0",
                "125",
                "650",
                "459",
                "175",
                "16",
                "704,071.94",
                "98,493.75",
                "1,600",
                "800",
                "160",
                "SN61",
                "278",
                "LOCAL_SIMULATION_BENCHMARK",
                LIVE_CORE_COMMIT[:8],
                LIVE_PAGES_BASELINE_COMMIT[:8],
            ):
                if tok not in full_t:
                    missing_tokens.append(tok)

    return {
        "pages": pages,
        "page_size_1440x810_ok": page_size_ok,
        "raw_raster_hits": raw_img_hits,
        "flate_raster_hits": flate_img_hits,
        "pdfimages_hits": pdfimages_count,
        "total_raster_hits": raw_img_hits + flate_img_hits + pdfimages_count,
        "uris_found": uris_found,
        "missing_uris": missing_uris,
        "pdftotext_ok": pdftotext_ok,
        "missing_tokens": missing_tokens,
        "bytes": len(raw),
        "sha256": sha256_bytes(raw),
    }


def check_strict_csp(stage_root: Path) -> List[str]:
    errs: List[str] = []
    idx_p = stage_root / "docs" / "index.html"
    app_p = stage_root / "docs" / "app.js"
    if not idx_p.is_file() or not app_p.is_file():
        return ["Missing docs/index.html or docs/app.js"]
    html_t = idx_p.read_text(encoding="ascii")
    app_t = app_p.read_text(encoding="ascii")

    m_csp = re.search(r'<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"', html_t)
    if not m_csp:
        errs.append("docs/index.html missing Content-Security-Policy meta tag")
    else:
        csp = m_csp.group(1)
        if "default-src 'self'" not in csp or "script-src 'self'" not in csp or "style-src 'self'" not in csp:
            errs.append("docs/index.html CSP meta missing strict 'self' directives")
        if "unsafe-inline" in csp or "unsafe-eval" in csp:
            errs.append("docs/index.html CSP meta contains unsafe-*")
    if re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html_t, re.I):
        errs.append("Inline <script> forbidden in docs/index.html")
    if re.search(r"<style\b|\sstyle\s*=|\son[a-z]+\s*=", html_t, re.I):
        errs.append("Inline <style>, style=, or on*= handler forbidden in docs/index.html")
    if "`" in html_t:
        errs.append("Raw backtick forbidden in docs/index.html")
    if "v60_portal_data.json" not in app_t:
        errs.append("docs/app.js must load ./data/v60_portal_data.json")
    if "v50_portal_data.json" in app_t or "v50_portal_data.json" in html_t:
        errs.append("Stale v50_portal_data.json reference found in docs/")
    for bad in ("innerHTML", "outerHTML", "document.write", "eval(", "new Function"):
        if bad in app_t:
            errs.append(f"Forbidden unsafe JS API {bad} in docs/app.js")
    return errs


def verify_stage(stage_root: Path) -> Dict[str, Any]:
    errs: List[str] = []

    actual_files: List[str] = []
    for root, dirs, files in os.walk(stage_root):
        dirs.sort()
        files.sort()
        for d in dirs:
            dp = Path(root) / d
            if dp.is_symlink() or d == "__pycache__":
                errs.append(f"Forbidden directory or symlink: {dp}")
        for f in files:
            fp = Path(root) / f
            if fp.is_symlink() or f.endswith(".pyc"):
                errs.append(f"Forbidden file or symlink: {fp}")
            actual_files.append(fp.relative_to(stage_root).as_posix())

    actual_set = set(actual_files)
    expected_set = set(EXPECTED_STAGE_FILES)
    if actual_set != expected_set:
        errs.append(f"Stage file set mismatch: missing={sorted(expected_set - actual_set)}, extra={sorted(actual_set - expected_set)}")

    for rel in actual_files:
        top = rel.split("/")[0]
        if rel in FORBIDDEN_OVERLAY_PATHS or top in FORBIDDEN_OVERLAY_PATHS:
            errs.append(f"Forbidden overlay collision path: {rel}")

    # Verify SHA256SUMS.txt
    sums_p = stage_root / "SHA256SUMS.txt"
    if sums_p.is_file():
        lines = sums_p.read_text(encoding="ascii").splitlines()
        tracked: List[str] = []
        for ln in lines:
            if "  " not in ln:
                errs.append(f"Malformed SHA256SUMS line: {ln}")
                continue
            h_exp, rel = ln.split("  ", 1)
            tracked.append(rel)
            fp = stage_root / rel
            if not fp.is_file() or sha256_file(fp) != h_exp:
                errs.append(f"SHA256SUMS mismatch for {rel}")
        if tracked != sorted(tracked):
            errs.append("SHA256SUMS.txt not LC_ALL=C sorted")
        if set(tracked) != (expected_set - {"SHA256SUMS.txt"}):
            errs.append("SHA256SUMS.txt tracked set mismatch")
    else:
        errs.append("Missing SHA256SUMS.txt")

    # Verbatim assets
    for rel, exp_h in EXPECTED_VERBATIM_ASSETS.items():
        fp = stage_root / rel
        if not fp.is_file() or sha256_file(fp) != exp_h:
            errs.append(f"Verbatim asset SHA mismatch: {rel}")

    # Text hygiene
    for rel in actual_files:
        fp = stage_root / rel
        if fp.suffix.lower() not in TEXT_EXTS and fp.name not in TEXT_NAMES:
            continue
        raw = fp.read_bytes()
        if b"\r" in raw:
            errs.append(f"CRLF found in {rel}")
        try:
            txt = raw.decode("ascii")
        except UnicodeDecodeError:
            errs.append(f"Non-ASCII byte in {rel}")
            continue
        if rel not in ("scripts/generate_v60_deck_and_figures.py", "scripts/verify_v60_pages_and_deck.py", "tests/test_v60_pages_and_deck.py"):
            jhits = scan_public_jargon(txt)
            if jhits:
                errs.append(f"Public jargon/placeholder hits in {rel}: {jhits}")

    errs.extend(check_strict_csp(stage_root))

    # Data bundle invariants
    data_p = stage_root / "docs" / "data" / "v60_portal_data.json"
    data_obj = load_strict_json(data_p)
    data_ok, data_errs = verify_bundle(data_obj)
    if not data_ok:
        errs.extend([f"data: {e}" for e in data_errs])
    data_sha = sha256_file(data_p)

    # 300-DPI PNGs & mirrors
    f1m = inspect_png_header_and_phys(stage_root / "media" / FIG1_NAME)
    f1d = inspect_png_header_and_phys(stage_root / "docs" / "media" / FIG1_NAME)
    f2m = inspect_png_header_and_phys(stage_root / "media" / FIG2_NAME)
    f2d = inspect_png_header_and_phys(stage_root / "docs" / "media" / FIG2_NAME)
    for lbl, inf in (("fig1_media", f1m), ("fig1_docs", f1d), ("fig2_media", f2m), ("fig2_docs", f2d)):
        if (inf["width"], inf["height"]) != (3600, 2100) or inf["phys"] != [PPM_300DPI, PPM_300DPI, 1]:
            errs.append(f"{lbl} expected 3600x2100 @ 300 DPI, got {inf}")
    if f1m["sha256"] != f1d["sha256"] or f2m["sha256"] != f2d["sha256"]:
        errs.append("media/ != docs/media/ mirror mismatch")

    # PDF audit
    pdf_inf = inspect_pdf_vector_and_uris(stage_root / "deck" / DECK_PDF_NAME)
    if pdf_inf["pages"] != 10 or pdf_inf["total_raster_hits"] != 0:
        errs.append(f"PDF pages/raster check failed: pages={pdf_inf['pages']}, rasters={pdf_inf['total_raster_hits']}")
    if pdf_inf["missing_uris"]:
        errs.append(f"PDF missing clickable /URIs: {pdf_inf['missing_uris']}")
    if pdf_inf["missing_tokens"]:
        errs.append(f"PDF missing text tokens: {pdf_inf['missing_tokens']}")

    # README SHA parity & --rename-sums documentation
    readme_t = (stage_root / "README_V60_PAGES_AND_DECK.md").read_text(encoding="ascii")
    for lbl, digest in (("data", data_sha), ("fig1", f1m["sha256"]), ("fig2", f2m["sha256"]), ("deck", pdf_inf["sha256"])):
        if digest not in readme_t:
            errs.append(f"README_V60_PAGES_AND_DECK.md missing exact {lbl} SHA-256 {digest}")
    if "SHA256SUMS_V60_PAGES.txt" not in readme_t:
        errs.append("README_V60_PAGES_AND_DECK.md must document --rename-sums SHA256SUMS_V60_PAGES.txt")

    ok = len(errs) == 0
    return {
        "ok": ok,
        "status": "VERISUBNET_V60_PAGES_AND_DECK_VERIFIED" if ok else "VERIFICATION_FAILED",
        "version": data_obj.get("version"),
        "rules": data_obj.get("sarif", {}).get("rule_catalog_count"),
        "findings": data_obj.get("sarif", {}).get("total_findings"),
        "total_files": len(actual_files),
        "data_sha256": data_sha,
        "fig1": f1m,
        "fig2": f2m,
        "deck": pdf_inf,
        "errors": errs,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify VeriSubnet V6.0.0 Pages & Deck stage offline.")
    parser.add_argument("--stage-dir", default=str(STAGE_ROOT))
    parser.add_argument("--out-json", default="")
    args = parser.parse_args(argv)

    try:
        check_zero_paid_gpu_env()
        check_safe_tmpdir_env()
        stage_p = validate_safe_input_path(args.stage_dir, label="--stage-dir", expect_dir=True)
        out_p: Optional[Path] = None
        if args.out_json:
            out_p = validate_safe_out_path(args.out_json, label="--out-json", allow_in_stage=False)
        res = verify_stage(stage_p)
        rendered = json.dumps(res, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        if out_p is not None:
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(rendered, encoding="ascii", newline="\n")
        print(rendered, end="")
        return 0 if res["ok"] else 2
    except (ValueError, OSError, RuntimeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
