#!/usr/bin/env python3
"""Offline Clean-Room Verifier for VeriSubnet V5.0.0 Pages, 300-DPI Figures & 10-Slide 0-Raster PDF Deck.

Zero third-party Python dependencies. Audits:
1. Exact 21-file manifest & ZERO overlay collisions with sealed VeriSubnet V2.6..V5.0 Core,
   V3.0..V3.8 video overlays, and V3.2..V4.0 non-docs/ Pages/Deck files.
2. Exact 6 verbatim inherited static assets (MIT LICENSE, docs/.nojekyll, docs/_headers,
   docs/favicon.svg, docs/lib/verisubnet-crypto.js, docs/media/fig_yuma_finney_128subnet_census_300dpi.png).
3. Pure-ASCII LF hygiene (0 CRLF, 0 non-ASCII, 0 bidi control codepoints, 0 jargon/pending leaks).
4. Strict-CSP audit of docs/index.html & docs/app.js (0 inline JS/CSS/handlers/CDN/innerHTML/eval/raw backticks).
5. Full recomputation & invariant check of docs/data/v50_portal_data.json (45 pinned SHAs, 23 suites /
   5 domains, 610,738,528,787,659 -> 0 rao, 100R/500F SARIF, 23 -> 0 patch, 68-mode action.yml).
6. 3600x2100 px & pHYs [11811, 11811, 1] (300 DPI) + bit-exact media/ == docs/media/ mirror check.
7. 10-slide 1440x810pt PDF check: 0 embedded rasters (raw + Flate + pdfimages), 5/5 clickable /URIs,
   and pdftotext key-fact parity.
8. README_V50_PAGES_AND_DECK.md SHA parity + --rename-sums SHA256SUMS_V50_PAGES.txt documentation.
"""

from __future__ import annotations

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
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

STAGE_ROOT = Path(__file__).resolve().parent.parent
if str(STAGE_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(STAGE_ROOT / "scripts"))

from build_v50_pages_data import (  # noqa: E402
    LIVE_CORE_COMMIT,
    LIVE_MAIN_HEAD_COMMIT,
    PINNED_UPSTREAM_SHAS,
    check_safe_tmpdir_env,
    check_zero_paid_gpu_env,
    load_strict_json,
    sha256_bytes,
    sha256_file,
    validate_safe_input_path,
    validate_safe_out_path,
    verify_bundle,
)
from generate_v50_deck_and_figures import (  # noqa: E402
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
    "README_V26_STRESS_AND_CI.md",
    "README_V27_DTAO_CRV3_AND_CI.md",
    "README_V28_FINNEY_DELTA_MEV_AND_CI.md",
    "README_V29_DTAO_AMM_CRV2_AND_PATCH_CI.md",
    "README_V30_SUBNET_GOV_DTAO_SLIPPAGE_EPISTULA_AND_PATCH_CI.md",
    "README_V31_DTAO_AMM_AND_EXTRINSIC_INVARIANTS.md",
    "README_V32_HOTKEY_SWAP_CHILDKEY_DEREG_AND_ROOT_ARB.md",
    "README_V33_CRV3_SENATE_PROXY_AND_WCOPY.md",
    "README_V34_DTAO_AND_EMISSIONS.md",
    "README_V35_IMMUNITY_AXON_AND_TAKE.md",
    "README_V36_EVM_SYNAPSE_BATCH_LEASE_VPERMIT.md",
    "README_V37_TAOFLOW_ROOT_PRUNE_SWAP_MSIG.md",
    "README_V38_XSTAKE_POW_DISSOLVE_HYPER_EVM.md",
    "README_V39_MEVSHIELD_CLMM_EVMASSOC_AUTOSTAKE_RATELIMIT.md",
    "README_V40_BURNALPHA_COMMIT_FREEZE_SAFEMODE_ROOTREG.md",
    "README_V41_MECWEIGHTS_PROM_CLAIMTYPE_DRAND_MOVALPHA.md",
    "README_V50_100RULE_CENTURY_MILESTONE.md",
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
    ".github",
    "tools",
    "benchmarks",
    "fixtures",
)

EXPECTED_STAGE_FILES: Tuple[str, ...] = (
    "LICENSE",
    "README_V50_PAGES_AND_DECK.md",
    "SHA256SUMS.txt",
    f"deck/{DECK_PDF_NAME}",
    "docs/.nojekyll",
    "docs/_headers",
    "docs/app.js",
    "docs/data/v50_portal_data.json",
    "docs/favicon.svg",
    "docs/index.html",
    "docs/lib/verisubnet-crypto.js",
    f"docs/media/{FIG1_NAME}",
    f"docs/media/{FIG2_NAME}",
    "docs/media/fig_yuma_finney_128subnet_census_300dpi.png",
    "docs/styles.css",
    f"media/{FIG1_NAME}",
    f"media/{FIG2_NAME}",
    "scripts/build_v50_pages_data.py",
    "scripts/generate_v50_deck_and_figures.py",
    "scripts/playwright_e2e_v50_pages.py",
    "scripts/verify_v50_pages_and_deck.py",
    "tests/test_v50_pages_and_deck.py",
)

REQUIRED_PDF_URIS: Tuple[str, ...] = (
    "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/",
    "https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4",
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1",
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_V50_100RULE_CENTURY_MILESTONE.md",
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/action.yml",
)

ALLOWED_EXTERNAL_ORIGINS: Tuple[str, ...] = (
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1",
    "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1",
    "https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4",
)

BIDI_CODEPOINTS = {
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069, 0x200E, 0x200F, 0x061C,
}


def inspect_png_header_and_phys(png_path: Path) -> Dict[str, Any]:
    raw = png_path.read_bytes()
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError(f"Not a PNG file: {png_path}")
    pos = 8
    width = 0
    height = 0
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
    return {
        "width": width,
        "height": height,
        "phys": phys,
        "bytes": len(raw),
        "sha256": sha256_bytes(raw),
    }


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

    pdfimages_count = -1
    if shutil.which("pdfimages"):
        p_img = subprocess.run(
            ["pdfimages", "-list", str(pdf_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if p_img.returncode == 0:
            lines = [ln.strip() for ln in p_img.stdout.splitlines() if ln.strip()]
            pdfimages_count = max(0, len(lines) - 2)

    pages = 0
    page_size_ok = False
    if shutil.which("pdfinfo"):
        p_inf = subprocess.run(
            ["pdfinfo", str(pdf_path)],
            capture_output=True,
            text=True,
            check=False,
        )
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

    text_checks_ok = False
    missing_tokens: List[str] = []
    if shutil.which("pdftotext"):
        p_txt = subprocess.run(
            ["pdftotext", str(pdf_path), "-"],
            capture_output=True,
            text=True,
            check=False,
        )
        if p_txt.returncode == 0:
            full_t = p_txt.stdout
            required_tokens = (
                "VeriSubnet V5.0.0",
                "100-Rule",
                "610,738.53",
                "1,472",
                "500",
                "339",
                "145",
                "16",
                "133,084.81",
                "SN61",
                "260",
                "LOCAL_SIMULATION_BENCHMARK",
                LIVE_CORE_COMMIT[:8],
            )
            missing_tokens = [tok for tok in required_tokens if tok not in full_t]
            text_checks_ok = len(missing_tokens) == 0

    return {
        "bytes": len(raw),
        "sha256": sha256_bytes(raw),
        "pages": pages,
        "page_size_1440x810_ok": page_size_ok,
        "raw_image_xobjects": raw_img_hits,
        "flate_image_xobjects": flate_img_hits,
        "pdfimages_count": pdfimages_count,
        "uris_found": uris_found,
        "missing_uris": missing_uris,
        "text_checks_ok": text_checks_ok,
        "missing_text_tokens": missing_tokens,
    }


def audit_strict_csp_html_js(html_text: str, js_text: str) -> List[str]:
    errs: List[str] = []
    if "default-src 'self'" not in html_text or "script-src 'self'" not in html_text or "style-src 'self'" not in html_text:
        errs.append("Missing Strict-CSP meta policy in docs/index.html")
    if re.search(r"<script(?![^>]*\bsrc=)", html_text, flags=re.IGNORECASE):
        errs.append("Forbidden inline <script> block detected in docs/index.html")
    if re.search(r"<style\b", html_text, flags=re.IGNORECASE):
        errs.append("Forbidden inline <style> block detected in docs/index.html")
    if re.search(r"\sstyle\s*=", html_text, flags=re.IGNORECASE):
        errs.append("Forbidden inline style= attribute detected in docs/index.html")
    if re.search(r"\son[a-z]+\s*=", html_text, flags=re.IGNORECASE):
        errs.append("Forbidden inline event handler on*= detected in docs/index.html")
    if "`" in html_text:
        errs.append("Forbidden raw backtick character detected in docs/index.html")
    if re.search(r"<(?:script|link|img)[^>]+(?:src|href)\s*=\s*['\"]https?://", html_text, flags=re.IGNORECASE):
        errs.append("Forbidden external CDN script/link/img URL in docs/index.html")

    for url in re.findall(r"https?://[^\s'\"<>]+", html_text):
        if not any(url.startswith(pref) for pref in ALLOWED_EXTERNAL_ORIGINS):
            errs.append(f"Unexpected external URL in docs/index.html: {url}")

    for pat_name, pat in (
        ("innerHTML", r"\binnerHTML\b"),
        ("outerHTML", r"\bouterHTML\b"),
        ("insertAdjacentHTML", r"\binsertAdjacentHTML\b"),
        ("document.write", r"\bdocument\.write\b"),
        ("eval", r"\beval\s*\("),
        ("new Function", r"\bnew\s+Function\b"),
    ):
        if re.search(pat, js_text):
            errs.append(f"Forbidden unsafe DOM/JS primitive '{pat_name}' in docs/app.js")

    for url in re.findall(r"https?://[^\s'\"`]+", js_text):
        if not any(url.startswith(pref) for pref in ALLOWED_EXTERNAL_ORIGINS):
            errs.append(f"Unexpected external URL in docs/app.js: {url}")

    return errs


def verify_stage(stage_dir: Path, skip_sha256sums: bool = False) -> Dict[str, Any]:
    errors: List[str] = []

    # 1. Zero overlay collisions
    collisions: List[str] = []
    for rel in FORBIDDEN_OVERLAY_PATHS:
        if (stage_dir / rel).exists():
            collisions.append(rel)
    if collisions:
        errors.append(f"Overlay collision(s) detected: {collisions}")

    # 2. Exact expected file set (no stray files, no __pycache__)
    actual_files: List[str] = []
    for root, dirs, files in os.walk(stage_dir):
        if "__pycache__" in dirs:
            errors.append(f"Forbidden __pycache__ found under {root}")
        for fn in files:
            fp = Path(root) / fn
            if fn.endswith(".pyc"):
                errors.append(f"Forbidden .pyc file found: {fp}")
            actual_files.append(fp.relative_to(stage_dir).as_posix())
    actual_sorted = sorted(actual_files)
    expected_sorted = sorted(EXPECTED_STAGE_FILES)
    if actual_sorted != expected_sorted:
        missing = sorted(set(expected_sorted) - set(actual_sorted))
        extra = sorted(set(actual_sorted) - set(expected_sorted))
        errors.append(f"Stage file manifest drift: missing={missing}, extra={extra}")

    # 3. Verbatim inherited assets
    verbatim_ok = 0
    for rel, exp_sha in EXPECTED_VERBATIM_ASSETS.items():
        fp = stage_dir / rel
        if not fp.is_file():
            errors.append(f"Missing verbatim asset: {rel}")
            continue
        act_sha = sha256_file(fp)
        if act_sha != exp_sha:
            errors.append(f"Verbatim asset SHA mismatch for {rel}: {act_sha} != {exp_sha}")
        else:
            verbatim_ok += 1

    # 4. Pure-ASCII LF + 0 bidi + 0 jargon on all text files
    text_exts = {".py", ".js", ".html", ".css", ".json", ".md", ".txt", ".svg"}
    for rel in actual_sorted:
        fp = stage_dir / rel
        if fp.suffix.lower() in text_exts or fp.name in ("LICENSE", "_headers", ".nojekyll"):
            raw_b = fp.read_bytes()
            if b"\r" in raw_b:
                errors.append(f"CRLF byte found in {rel}")
            try:
                txt = raw_b.decode("ascii")
            except UnicodeDecodeError:
                errors.append(f"Non-ASCII byte found in {rel}")
                continue
            if any(ord(ch) in BIDI_CODEPOINTS for ch in txt):
                errors.append(f"Bidi control character found in {rel}")
            if rel not in (
                "scripts/generate_v50_deck_and_figures.py",
                "scripts/verify_v50_pages_and_deck.py",
                "tests/test_v50_pages_and_deck.py",
            ):
                jhits = scan_public_jargon(txt, rel)
                if jhits:
                    errors.append(f"Public jargon/pending leak in {rel}: {jhits[:3]}")

    # 5. Strict-CSP audit of docs/index.html & docs/app.js
    html_p = stage_dir / "docs" / "index.html"
    js_p = stage_dir / "docs" / "app.js"
    if html_p.is_file() and js_p.is_file():
        csp_errs = audit_strict_csp_html_js(
            html_p.read_text(encoding="ascii"), js_p.read_text(encoding="ascii")
        )
        errors.extend(csp_errs)

    # 6. Verify docs/data/v50_portal_data.json
    portal_summary: Dict[str, Any] = {}
    data_p = stage_dir / "docs" / "data" / "v50_portal_data.json"
    data_sha = ""
    if data_p.is_file():
        try:
            bundle = load_strict_json(data_p)
            portal_summary = verify_bundle(bundle)
            data_sha = sha256_file(data_p)
        except Exception as exc:
            errors.append(f"Portal data verification failed: {exc}")
    else:
        errors.append("Missing docs/data/v50_portal_data.json")

    # 7. Verify 300-DPI PNG figures & bit-exact docs/media/ mirrors
    fig1_info: Dict[str, Any] = {}
    fig2_info: Dict[str, Any] = {}
    for label, fname in (("fig1", FIG1_NAME), ("fig2", FIG2_NAME)):
        p_m = stage_dir / "media" / fname
        p_d = stage_dir / "docs" / "media" / fname
        if not p_m.is_file() or not p_d.is_file():
            errors.append(f"Missing {label} PNG or docs/media mirror: {fname}")
            continue
        info = inspect_png_header_and_phys(p_m)
        if label == "fig1":
            fig1_info = info
        else:
            fig2_info = info
        if info["width"] != 3600 or info["height"] != 2100:
            errors.append(f"{label} dimensions != 3600x2100: {info['width']}x{info['height']}")
        if info["phys"] != [PPM_300DPI, PPM_300DPI, 1]:
            errors.append(f"{label} pHYs != [11811, 11811, 1]: {info['phys']}")
        if sha256_file(p_d) != info["sha256"]:
            errors.append(f"{label} docs/media mirror SHA drift")

    # 8. Verify 10-slide 0-raster PDF & 5/5 clickable /URIs
    pdf_info: Dict[str, Any] = {}
    pdf_p = stage_dir / "deck" / DECK_PDF_NAME
    if pdf_p.is_file():
        pdf_info = inspect_pdf_vector_and_uris(pdf_p)
        if pdf_info["pages"] != 10:
            errors.append(f"Deck PDF page count != 10: {pdf_info['pages']}")
        if not pdf_info["page_size_1440x810_ok"]:
            errors.append("Deck PDF page size != 1440x810 pts")
        if pdf_info["raw_image_xobjects"] != 0 or pdf_info["flate_image_xobjects"] != 0:
            errors.append(f"Deck PDF contains embedded raster Image XObjects: {pdf_info}")
        if pdf_info["pdfimages_count"] > 0:
            errors.append(f"pdfimages detected {pdf_info['pdfimages_count']} embedded raster(s)")
        if pdf_info["missing_uris"]:
            errors.append(f"Deck PDF missing required /URIs: {pdf_info['missing_uris']}")
        if not pdf_info["text_checks_ok"]:
            errors.append(f"Deck PDF text parity missing tokens: {pdf_info['missing_text_tokens']}")
    else:
        errors.append(f"Missing deck/{DECK_PDF_NAME}")

    # 9. Verify README_V50_PAGES_AND_DECK.md SHA parity & --rename-sums documentation
    rm_p = stage_dir / "README_V50_PAGES_AND_DECK.md"
    if rm_p.is_file():
        rm_txt = rm_p.read_text(encoding="ascii")
        expected_pins = {
            "core_commit": LIVE_CORE_COMMIT[:8],
            "main_head": LIVE_MAIN_HEAD_COMMIT[:8],
            "v50_core_sha": PINNED_UPSTREAM_SHAS["v50_100rule_century_core_sha256"],
            "sarif_sha": PINNED_UPSTREAM_SHAS["v50_finney_100rule_sarif_sha256"],
            "patch_sha": PINNED_UPSTREAM_SHAS["v50_subnet_autofix_patch_sha256"],
            "action_sha": PINNED_UPSTREAM_SHAS["v50_action_yml_sha256"],
            "portal_data_sha": data_sha,
            "fig1_sha": fig1_info.get("sha256", ""),
            "fig2_sha": fig2_info.get("sha256", ""),
            "deck_pdf_sha": pdf_info.get("sha256", ""),
            "rename_sums_flag": "--rename-sums SHA256SUMS_V50_PAGES.txt",
        }
        for k, val in expected_pins.items():
            if val and val not in rm_txt:
                errors.append(f"README_V50_PAGES_AND_DECK.md missing expected pin {k}: {val}")
    else:
        errors.append("Missing README_V50_PAGES_AND_DECK.md")

    # 10. Verify SHA256SUMS.txt
    sums_checked = 0
    if not skip_sha256sums:
        sums_p = stage_dir / "SHA256SUMS.txt"
        if not sums_p.is_file():
            errors.append("Missing SHA256SUMS.txt")
        else:
            lines = [ln for ln in sums_p.read_text(encoding="ascii").splitlines() if ln.strip()]
            seen_rel: List[str] = []
            for ln in lines:
                m = re.match(r"^([0-9a-f]{64})  (.+)$", ln)
                if not m:
                    errors.append(f"Malformed SHA256SUMS.txt line: {ln!r}")
                    continue
                exp_h, rel = m.group(1), m.group(2)
                seen_rel.append(rel)
                fp = stage_dir / rel
                if not fp.is_file():
                    errors.append(f"SHA256SUMS.txt target missing: {rel}")
                    continue
                act_h = sha256_file(fp)
                if act_h != exp_h:
                    errors.append(f"SHA256SUMS.txt mismatch for {rel}: {act_h} != {exp_h}")
                else:
                    sums_checked += 1
            non_sums_expected = sorted(r for r in EXPECTED_STAGE_FILES if r != "SHA256SUMS.txt")
            if seen_rel != non_sums_expected:
                errors.append("SHA256SUMS.txt file list or LC_ALL=C ordering mismatch")

    ok = len(errors) == 0
    return {
        "ok": ok,
        "status": "VERISUBNET_V50_PAGES_AND_DECK_VERIFIED" if ok else "VERIFICATION_FAILED",
        "stage_files_count": len(actual_sorted),
        "sha256sums_verified": sums_checked,
        "zero_core_collisions": len(collisions) == 0,
        "verbatim_assets_verified": verbatim_ok,
        "portal_summary": portal_summary,
        "fig1": fig1_info,
        "fig2": fig2_info,
        "deck_pdf": pdf_info,
        "errors": errors,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify VeriSubnet V5.0.0 Pages, 300-DPI figures, and 0-raster PDF.")
    parser.add_argument("--stage-dir", default=str(STAGE_ROOT), help="Stage directory to verify (RO).")
    parser.add_argument("--skip-sha256sums", action="store_true", help="Skip SHA256SUMS.txt check (unit test mode).")
    parser.add_argument("--out-json", help="Optional safe external verification receipt JSON.")
    args = parser.parse_args(argv)

    try:
        check_zero_paid_gpu_env()
        check_safe_tmpdir_env()

        stage_dir = validate_safe_input_path(
            args.stage_dir, label="--stage-dir", expect_dir=True, allow_stage_internal=True
        )
        out_json_path: Optional[Path] = None
        if args.out_json is not None:
            out_json_path = validate_safe_out_path(args.out_json, label="--out-json", allow_in_stage=False)

        res = verify_stage(stage_dir, skip_sha256sums=bool(args.skip_sha256sums))
        if out_json_path is not None:
            payload = (json.dumps(res, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")
            out_json_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = out_json_path.with_suffix(out_json_path.suffix + ".tmp")
            tmp.write_bytes(payload)
            os.replace(tmp, out_json_path)
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
