#!/usr/bin/env python3
"""Master clean-room verifier for VeriSubnet V4.0.0 Pages, 10-Slide Deck & 300-DPI Figures (Landmark 70+ Rules Milestone).

Enforces:
1. Zero overlay collisions with VeriSubnet V2.6..V4.0 core files, V3.0..V3.5
   150s video & V3.8 60s video overlay files, AND V3.2..V3.9 non-docs
   root/media/deck/script/test files.
2. Bit-exact SHA-256 parity on all 6 verbatim static assets (MIT LICENSE + docs assets)
   and word-break wrap hardening on docs/styles.css.
3. Exact integer rao & V4.0 5-suite metric recomputation on docs/data/v40_portal_data.json
   (including LIVE main HEAD 79a595fb, LIVE V4.0.0 Core 5dd26d20, LIVE V3.8.0 60s Video
   2d2ba9bc vs staged V4.0.0 Pages/Deck truth, SN61 clean on V4.0, and 72R/333F
   213 CRIT / 104 HIGH / 16 MOD SARIF).
4. Strict-CSP audit on docs/index.html & docs/app.js (0 CDN, 0 inline JS/CSS, 0 innerHTML,
   0 raw backticks in HTML).
5. Both 3600x2100 300-DPI PNG figures (pHYs [11811, 11811, 1], bit-exact media/ == docs/media/).
6. 10-slide 1440x810pt pure-vector PDF (0 embedded rasters across raw + Flate streams + pdfimages,
   5/5 clickable live /URIs, pinned V4.0 anchors, Core LIVE 5dd26d20, Main 79a595fb & LOCAL_SIMULATION_BENCHMARK).
7. README_V40_PAGES_AND_DECK.md cryptographic parity gate & Pure-ASCII LF / zero-jargon audit.
8. SHA256SUMS.txt manifest verification, 13/13 paid-GPU env firewall, Day-1 TMPDIR/TEMP/TMP
   hardening, and adversarial CLI guard.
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
from typing import Any, Dict, List, Optional, Tuple

STAGE_ROOT = Path(__file__).resolve().parent.parent
if str(STAGE_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(STAGE_ROOT / "scripts"))

from build_v40_pages_data import (  # noqa: E402
    LIVE_CORE_COMMIT,
    LIVE_MAIN_HEAD_COMMIT,
    LIVE_PAGES_BASELINE_COMMIT,
    LIVE_VIDEO_60S_COMMIT,
    PINNED_UPSTREAM_SHAS,
    check_safe_tmpdir_env,
    check_zero_paid_gpu_env,
    sha256_file,
    validate_safe_input_path,
    validate_safe_out_path,
    verify_bundle,
)
from generate_v40_deck_and_figures import (  # noqa: E402
    DECK_PDF_NAME,
    FIG1_NAME,
    FIG2_NAME,
    scan_public_jargon,
)

FORBIDDEN_CORE_COLLISION_PATHS: Tuple[str, ...] = (
    "README.md",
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
    "action.yml",
    ".github",
    "tools",
    "benchmarks",
    "fixtures",
    "README_V30_150S_DEMO_VIDEO.md",
    "README_V31_150S_DEMO_VIDEO.md",
    "README_V32_150S_DEMO_VIDEO.md",
    "README_V33_150S_DEMO_VIDEO.md",
    "README_V34_150S_DEMO_VIDEO.md",
    "README_V35_150S_DEMO_VIDEO.md",
    "README_V38_60S_SHOWCASE_VIDEO.md",
    "VERISUBNET_V31_150S_SCRIPT.md",
    "VERISUBNET_V32_150S_SCRIPT.md",
    "VERISUBNET_V33_150S_SCRIPT.md",
    "VERISUBNET_V34_150S_SCRIPT.md",
    "VERISUBNET_V35_150S_SCRIPT.md",
    "VERISUBNET_V38_60S_SCRIPT.md",
    "verisubnet_v31_150s_captions.srt",
    "verisubnet_v32_150s_captions.srt",
    "verisubnet_v33_150s_captions.srt",
    "verisubnet_v34_150s_captions.srt",
    "verisubnet_v35_150s_captions.srt",
    "verisubnet_v38_60s_captions.srt",
    "media/verisubnet_v31_150s_flagship_demo_video.mp4",
    "media/verisubnet_v32_150s_flagship_demo_video.mp4",
    "media/verisubnet_v33_150s_flagship_demo_video.mp4",
    "media/verisubnet_v34_150s_flagship_demo_video.mp4",
    "media/verisubnet_v35_150s_flagship_demo_video.mp4",
    "media/verisubnet_v38_60s_showcase_video.mp4",
    "scripts/build_verisubnet_v33_150s_video.py",
    "scripts/verify_verisubnet_v33_150s_video.py",
    "tests/test_verisubnet_v33_150s_video.py",
    "scripts/build_verisubnet_v34_150s_video.py",
    "scripts/verify_verisubnet_v34_150s_video.py",
    "tests/test_verisubnet_v34_150s_video.py",
    "scripts/build_verisubnet_v35_150s_video.py",
    "scripts/verify_verisubnet_v35_150s_video.py",
    "tests/test_verisubnet_v35_150s_video.py",
    "scripts/build_verisubnet_v38_60s_video.py",
    "scripts/verify_verisubnet_v38_60s_video.py",
    "tests/test_verisubnet_v38_60s_video.py",
    "README_V32_PAGES_AND_DECK.md",
    "README_V33_PAGES_AND_DECK.md",
    "README_V34_PAGES_AND_DECK.md",
    "README_V35_PAGES_AND_DECK.md",
    "README_V36_PAGES_AND_DECK.md",
    "README_V37_PAGES_AND_DECK.md",
    "README_V38_PAGES_AND_DECK.md",
    "README_V39_PAGES_AND_DECK.md",
    "deck/verisubnet_v32_bittensor_hackathon_deck.pdf",
    "deck/verisubnet_v33_bittensor_hackathon_deck.pdf",
    "deck/verisubnet_v34_bittensor_hackathon_deck.pdf",
    "deck/verisubnet_v35_bittensor_hackathon_deck.pdf",
    "deck/verisubnet_v36_bittensor_hackathon_deck.pdf",
    "deck/verisubnet_v37_bittensor_hackathon_deck.pdf",
    "deck/verisubnet_v38_bittensor_hackathon_deck.pdf",
    "deck/verisubnet_v39_bittensor_hackathon_deck.pdf",
    "media/fig1_verisubnet_v32_hotkey_swap_childkey_yuma_dereg_300dpi.png",
    "media/fig2_verisubnet_v32_root_arb_32rule_sarif_and_patch_300dpi.png",
    "media/fig1_verisubnet_v33_crv3_senate_proxy_wcopy_300dpi.png",
    "media/fig2_verisubnet_v33_dust_37rule_sarif_and_patch_300dpi.png",
    "media/fig1_verisubnet_v34_dtao_snipe_unwind_swap_bribe_300dpi.png",
    "media/fig2_verisubnet_v34_emissions_42rule_sarif_and_patch_300dpi.png",
    "media/fig1_verisubnet_v35_immunity_axon_yuma_take_300dpi.png",
    "media/fig2_verisubnet_v35_tempo_burn_47rule_sarif_and_patch_300dpi.png",
    "media/fig1_verisubnet_v36_evm_synapse_batch_lease_300dpi.png",
    "media/fig2_verisubnet_v36_vpermit_52rule_sarif_and_patch_300dpi.png",
    "media/fig1_verisubnet_v37_taoflow_root_prune_swap_300dpi.png",
    "media/fig2_verisubnet_v37_msig_57rule_sarif_and_patch_300dpi.png",
    "media/fig1_verisubnet_v38_xstake_pow_dissolve_hyper_300dpi.png",
    "media/fig2_verisubnet_v38_evm_62rule_sarif_and_patch_300dpi.png",
    "media/fig1_verisubnet_v39_mevshield_clmm_evmassoc_autostake_300dpi.png",
    "media/fig2_verisubnet_v39_ratelimit_67rule_sarif_and_patch_300dpi.png",
    "scripts/build_v32_pages_data.py",
    "scripts/build_v33_pages_data.py",
    "scripts/build_v34_pages_data.py",
    "scripts/build_v35_pages_data.py",
    "scripts/build_v36_pages_data.py",
    "scripts/build_v37_pages_data.py",
    "scripts/build_v38_pages_data.py",
    "scripts/build_v39_pages_data.py",
    "scripts/generate_v32_deck_and_figures.py",
    "scripts/generate_v33_deck_and_figures.py",
    "scripts/generate_v34_deck_and_figures.py",
    "scripts/generate_v35_deck_and_figures.py",
    "scripts/generate_v36_deck_and_figures.py",
    "scripts/generate_v37_deck_and_figures.py",
    "scripts/generate_v38_deck_and_figures.py",
    "scripts/generate_v39_deck_and_figures.py",
    "scripts/playwright_e2e_v32_pages.py",
    "scripts/playwright_e2e_v33_pages.py",
    "scripts/playwright_e2e_v34_pages.py",
    "scripts/playwright_e2e_v35_pages.py",
    "scripts/playwright_e2e_v36_pages.py",
    "scripts/playwright_e2e_v37_pages.py",
    "scripts/playwright_e2e_v38_pages.py",
    "scripts/playwright_e2e_v39_pages.py",
    "scripts/verify_v32_pages_and_deck.py",
    "scripts/verify_v33_pages_and_deck.py",
    "scripts/verify_v34_pages_and_deck.py",
    "scripts/verify_v35_pages_and_deck.py",
    "scripts/verify_v36_pages_and_deck.py",
    "scripts/verify_v37_pages_and_deck.py",
    "scripts/verify_v38_pages_and_deck.py",
    "scripts/verify_v39_pages_and_deck.py",
    "tests/test_v32_pages_and_deck.py",
    "tests/test_v33_pages_and_deck.py",
    "tests/test_v34_pages_and_deck.py",
    "tests/test_v35_pages_and_deck.py",
    "tests/test_v36_pages_and_deck.py",
    "tests/test_v37_pages_and_deck.py",
    "tests/test_v38_pages_and_deck.py",
    "tests/test_v39_pages_and_deck.py",
)

VERBATIM_ASSET_SHAS: Dict[str, str] = {
    "LICENSE": "4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2",
    "docs/.nojekyll": "a23db711da880a3209161a05d9868c90505adb3d63ea77e58cbdb9af736301b7",
    "docs/_headers": "251686cbf6d39319f767a70e1f2873dff87d588be906477615cad756475b48a7",
    "docs/favicon.svg": "2ac34c03047851ccb895e76b1f092e2073ed3dfe780c46934bffdce0f9734570",
    "docs/lib/verisubnet-crypto.js": "65c3a6b503bbe3a5bdbc47357635854ed00451e71279c6a34783b2c3bbeb46ed",
    "docs/media/fig_yuma_finney_128subnet_census_300dpi.png": "b1e7c4a591095147ac90ee1c75262b692c9644cb629e42d2f346acc59fb48a5f",
}

FIG1_REL = f"media/{FIG1_NAME}"
FIG2_REL = f"media/{FIG2_NAME}"
DOCS_FIG1_REL = f"docs/media/{FIG1_NAME}"
DOCS_FIG2_REL = f"docs/media/{FIG2_NAME}"
DECK_REL = f"deck/{DECK_PDF_NAME}"

REQUIRED_DECK_URIS: Tuple[str, ...] = (
    "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/",
    "https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4",
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1",
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_V40_BURNALPHA_COMMIT_FREEZE_SAFEMODE_ROOTREG.md",
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/action.yml",
)

TEXT_SUFFIXES = {".py", ".js", ".html", ".css", ".md", ".json", ".svg", ".txt"}


def inspect_png_ihdr_phys(path: Path) -> Dict[str, Any]:
    raw = path.read_bytes()
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError(f"Not a PNG file: {path}")
    pos = 8
    width = height = 0
    phys: Optional[List[int]] = None
    while pos + 8 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        cdata = raw[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if ctype == b"IHDR" and len(cdata) >= 8:
            width, height = struct.unpack(">II", cdata[:8])
        elif ctype == b"pHYs" and len(cdata) == 9:
            px, py, unit = struct.unpack(">IIB", cdata)
            phys = [px, py, unit]
    return {"width": width, "height": height, "phys": phys, "bytes": len(raw), "sha256": sha256_file(path)}


def audit_strict_csp_html_js(html_text: str, js_text: str) -> List[str]:
    errs: List[str] = []
    if "Content-Security-Policy" not in html_text or "default-src 'self'" not in html_text:
        errs.append("Missing Strict-CSP meta tag (default-src 'self') in docs/index.html")
    if "`" in html_text:
        errs.append("Raw backtick character found in docs/index.html")
    if re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html_text, re.IGNORECASE):
        errs.append("Inline <script> tag found in docs/index.html")
    if re.search(r"<style\b", html_text, re.IGNORECASE):
        errs.append("Inline <style> tag found in docs/index.html")
    if re.search(r"\sstyle\s*=", html_text, re.IGNORECASE):
        errs.append("Inline style= attribute found in docs/index.html")
    if re.search(r"\son[a-z]+\s*=", html_text, re.IGNORECASE):
        errs.append("Inline event handler on*= found in docs/index.html")
    if re.search(r"<(script|link)[^>]+https?://", html_text, re.IGNORECASE):
        errs.append("External CDN script/stylesheet found in docs/index.html")

    for bad_api in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        if bad_api in js_text:
            errs.append(f"Forbidden unsafe DOM/eval API '{bad_api}' found in docs/app.js")
    if "https://" in js_text or "http://" in js_text:
        errs.append("External HTTP/HTTPS URL hardcoded in docs/app.js")
    return errs


def audit_pdf_deck(pdf_path: Path, bundle: Dict[str, Any]) -> Dict[str, Any]:
    raw = pdf_path.read_bytes()
    if not raw.startswith(b"%PDF-"):
        raise ValueError("Deck is not a valid PDF file.")

    raw_img_hits = len(re.findall(rb"/Subtype\s*/Image\b", raw))
    flate_img_hits = 0
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.DOTALL):
        try:
            dec = zlib.decompress(m.group(1))
        except zlib.error:
            continue
        flate_img_hits += len(re.findall(rb"/Subtype\s*/Image\b", dec))

    pdfimages_count = 0
    pdfimages_bin = shutil.which("pdfimages")
    if pdfimages_bin:
        p_img = subprocess.run([pdfimages_bin, "-list", str(pdf_path)], capture_output=True, text=True, check=False)
        if p_img.returncode == 0:
            lines = [ln for ln in p_img.stdout.splitlines() if ln.strip()]
            pdfimages_count = max(0, len(lines) - 2)

    pages = 0
    page_size_ok = False
    pdfinfo_bin = shutil.which("pdfinfo")
    if pdfinfo_bin:
        p_info = subprocess.run([pdfinfo_bin, str(pdf_path)], capture_output=True, text=True, check=False)
        if p_info.returncode == 0:
            m_pg = re.search(r"^Pages:\s+(\d+)", p_info.stdout, re.MULTILINE)
            if m_pg:
                pages = int(m_pg.group(1))
            m_sz = re.search(r"^Page size:\s+([0-9.]+)\s+x\s+([0-9.]+)\s+pts", p_info.stdout, re.MULTILINE)
            if m_sz:
                pw, ph = float(m_sz.group(1)), float(m_sz.group(2))
                page_size_ok = abs(pw - 1440.0) <= 1.0 and abs(ph - 810.0) <= 1.0
    else:
        pages = len(re.findall(rb"/Type\s*/Page\b(?!s)", raw))
        page_size_ok = b"1440 810" in raw

    found_uris = sorted({m.decode("ascii", errors="ignore") for m in re.findall(rb"/URI\s*\(([^)]+)\)", raw)})
    missing_uris = [u for u in REQUIRED_DECK_URIS if u not in found_uris]

    text_checks_ok = True
    missing_tokens: List[str] = []
    pdftotext_bin = shutil.which("pdftotext")
    if pdftotext_bin:
        p_txt = subprocess.run([pdftotext_bin, str(pdf_path), "-"], capture_output=True, text=True, check=False)
        if p_txt.returncode != 0:
            text_checks_ok = False
            missing_tokens.append("pdftotext_failed")
        else:
            full_txt = p_txt.stdout
            pins = bundle["pins"]
            required_tokens = [
                "VeriSubnet V4.0.0",
                "Landmark 70+ Rules Milestone",
                "LOCAL_SIMULATION_BENCHMARK",
                LIVE_MAIN_HEAD_COMMIT[:8],
                LIVE_CORE_COMMIT[:8],
                LIVE_VIDEO_60S_COMMIT[:8],
                "claimed_zero_days=0",
                "testnet_deployed=false",
                "132,845.70",
                "31,145.17",
                "28,210.65",
                "333",
                "VS-V40-001",
                "VS-V40-002",
                "VS-V40-003",
                "VS-V40-004",
                "VS-V40-005",
                pins["v40_burnalpha_commit_freeze_safemode_rootreg_report_sha256"][:14],
                pins["v40_burnalpha_commit_freeze_safemode_rootreg_core_sha256"][:14],
                pins["v40_finney_72rule_sarif_sha256"][:14],
                pins["v40_subnet_autofix_patch_sha256"][:14],
                pins["v40_action_yml_sha256"][:12],
            ]
            for tok in required_tokens:
                if tok not in full_txt:
                    missing_tokens.append(tok)
            text_checks_ok = len(missing_tokens) == 0

    return {
        "bytes": len(raw),
        "sha256": sha256_file(pdf_path),
        "pages": pages,
        "page_size_1440x810_ok": page_size_ok,
        "raw_image_xobjects": raw_img_hits,
        "flate_image_xobjects": flate_img_hits,
        "pdfimages_count": pdfimages_count,
        "uris_found_count": len(found_uris),
        "missing_uris": missing_uris,
        "text_checks_ok": text_checks_ok,
        "missing_text_tokens": missing_tokens,
    }


def verify_stage(stage_root: Path, *, skip_sha256sums: bool = False) -> Dict[str, Any]:
    errors: List[str] = []

    # 1. Zero core, video & V3.2..V3.9 non-docs overlay collisions check
    collisions = [rel for rel in FORBIDDEN_CORE_COLLISION_PATHS if (stage_root / rel).exists()]
    if collisions:
        errors.append(f"Forbidden core/video/v32..v39 collision(s) present in overlay stage: {collisions}")

    # 2. Verbatim static asset SHA-256 parity (6 files) + styles.css word-break check
    verbatim_ok = 0
    for rel, exp_sha in VERBATIM_ASSET_SHAS.items():
        p = stage_root / rel
        if p.is_symlink() or not p.is_file():
            errors.append(f"Missing verbatim asset: {rel}")
        else:
            got = sha256_file(p)
            if got != exp_sha:
                errors.append(f"Verbatim asset SHA mismatch {rel}: {got} != {exp_sha}")
            else:
                verbatim_ok += 1

    css_p = stage_root / "docs" / "styles.css"
    if not css_p.is_file():
        errors.append("Missing docs/styles.css")
    else:
        css_txt = css_p.read_text(encoding="ascii")
        if "word-break: break-word" not in css_txt or "overflow-wrap: anywhere" not in css_txt:
            errors.append("docs/styles.css missing word-break/overflow-wrap hardening for long rule names")

    # 3. Portal data JSON audit
    data_path = stage_root / "docs" / "data" / "v40_portal_data.json"
    bundle: Optional[Dict[str, Any]] = None
    data_summary: Optional[Dict[str, Any]] = None
    portal_data_sha: Optional[str] = None
    if data_path.is_symlink() or not data_path.is_file():
        errors.append("Missing docs/data/v40_portal_data.json")
    else:
        try:
            portal_data_sha = sha256_file(data_path)
            bundle = json.loads(data_path.read_bytes().decode("ascii"))
            data_summary = verify_bundle(bundle)
        except (ValueError, OSError, UnicodeDecodeError, json.JSONDecodeError, KeyError) as exc:
            errors.append(f"v40_portal_data.json invalid: {exc}")

    # 4. Strict-CSP audit of HTML/JS
    html_p = stage_root / "docs" / "index.html"
    js_p = stage_root / "docs" / "app.js"
    if not html_p.is_file() or not js_p.is_file():
        errors.append("Missing docs/index.html or docs/app.js")
    else:
        errors.extend(audit_strict_csp_html_js(html_p.read_text(encoding="ascii"), js_p.read_text(encoding="ascii")))

    # 5. 300-DPI PNG figures & mirrors
    fig1_info = fig2_info = None
    for lbl, r_main, r_doc in (("fig1", FIG1_REL, DOCS_FIG1_REL), ("fig2", FIG2_REL, DOCS_FIG2_REL)):
        p_main = stage_root / r_main
        p_doc = stage_root / r_doc
        if not p_main.is_file() or not p_doc.is_file():
            errors.append(f"Missing {lbl} figure or docs/media mirror: {r_main}, {r_doc}")
            continue
        info_m = inspect_png_ihdr_phys(p_main)
        info_d = inspect_png_ihdr_phys(p_doc)
        if (info_m["width"], info_m["height"]) != (3600, 2100):
            errors.append(f"{lbl} dimensions mismatch: {info_m['width']}x{info_m['height']} != 3600x2100")
        if info_m["phys"] != [11811, 11811, 1]:
            errors.append(f"{lbl} pHYs mismatch: {info_m['phys']} != [11811, 11811, 1]")
        if info_m["sha256"] != info_d["sha256"]:
            errors.append(f"{lbl} media/ vs docs/media/ mirror SHA mismatch")
        if lbl == "fig1":
            fig1_info = info_m
        else:
            fig2_info = info_m

    # 6. 10-Slide Pure-Vector Deck PDF
    deck_p = stage_root / DECK_REL
    deck_info = None
    if not deck_p.is_file():
        errors.append(f"Missing deck PDF: {DECK_REL}")
    elif bundle is not None:
        deck_info = audit_pdf_deck(deck_p, bundle)
        if deck_info["pages"] != 10:
            errors.append(f"Deck PDF page count mismatch: {deck_info['pages']} != 10")
        if not deck_info["page_size_1440x810_ok"]:
            errors.append("Deck PDF page size is not 1440 x 810 pts")
        if (
            deck_info["raw_image_xobjects"] != 0
            or deck_info["flate_image_xobjects"] != 0
            or deck_info["pdfimages_count"] != 0
        ):
            errors.append(
                f"Deck PDF contains embedded rasters: raw={deck_info['raw_image_xobjects']} "
                f"flate={deck_info['flate_image_xobjects']} pdfimages={deck_info['pdfimages_count']}"
            )
        if deck_info["missing_uris"]:
            errors.append(f"Deck PDF missing required /URI(s): {deck_info['missing_uris']}")
        if not deck_info["text_checks_ok"]:
            errors.append(f"Deck PDF missing text tokens: {deck_info['missing_text_tokens']}")

    # 7. README_V40_PAGES_AND_DECK.md cryptographic parity gate
    rm_p = stage_root / "README_V40_PAGES_AND_DECK.md"
    if not rm_p.is_file():
        errors.append("Missing README_V40_PAGES_AND_DECK.md")
    else:
        rm_txt = rm_p.read_text(encoding="ascii")
        required_rm = [
            ("license_sha", PINNED_UPSTREAM_SHAS["license_sha256"]),
            ("snapshot_sha", PINNED_UPSTREAM_SHAS["finney_9803883_snapshot_sha256"]),
            ("v40_report_sha", PINNED_UPSTREAM_SHAS["v40_burnalpha_commit_freeze_safemode_rootreg_report_sha256"]),
            ("v40_core_sha", PINNED_UPSTREAM_SHAS["v40_burnalpha_commit_freeze_safemode_rootreg_core_sha256"]),
            ("v40_sarif_sha", PINNED_UPSTREAM_SHAS["v40_finney_72rule_sarif_sha256"]),
            ("patch_sha", PINNED_UPSTREAM_SHAS["v40_subnet_autofix_patch_sha256"]),
            ("action_sha", PINNED_UPSTREAM_SHAS["v40_action_yml_sha256"]),
            ("live_main_head", LIVE_MAIN_HEAD_COMMIT[:8]),
            ("live_core_head", LIVE_CORE_COMMIT[:8]),
            ("live_pages_base", LIVE_PAGES_BASELINE_COMMIT[:8]),
            ("live_video_60s", LIVE_VIDEO_60S_COMMIT[:8]),
            ("scope_tag", "LOCAL_SIMULATION_BENCHMARK"),
            ("zero_days", "claimed_zero_days = 0"),
            ("testnet_dep", "testnet_deployed = false"),
            ("deploy_rename", "SHA256SUMS_V40_PAGES.txt"),
            ("total_tao", "132,845.700230925 TAO"),
        ]
        if portal_data_sha:
            required_rm.append(("portal_data_sha", portal_data_sha))
        if fig1_info:
            required_rm.append(("fig1_sha", fig1_info["sha256"]))
        if fig2_info:
            required_rm.append(("fig2_sha", fig2_info["sha256"]))
        if deck_info:
            required_rm.append(("deck_sha", deck_info["sha256"]))
        for lbl, tok in required_rm:
            if tok not in rm_txt:
                errors.append(f"README_V40_PAGES_AND_DECK.md missing pinned token {lbl}: {tok}")

    # 8. Pure-ASCII LF, zero symlinks, zero __pycache__, zero public jargon
    all_files: List[str] = []
    for dp, dns, fns in os.walk(stage_root, followlinks=False):
        dns.sort()
        for d in dns:
            full_d = Path(dp) / d
            if d == "__pycache__":
                errors.append(f"Forbidden __pycache__ directory: {full_d.relative_to(stage_root).as_posix()}")
            if full_d.is_symlink():
                errors.append(f"Forbidden symlink directory: {full_d.relative_to(stage_root).as_posix()}")
        for fn in sorted(fns):
            full_f = Path(dp) / fn
            rel = full_f.relative_to(stage_root).as_posix()
            if full_f.is_symlink():
                errors.append(f"Forbidden symlink file: {rel}")
                continue
            all_files.append(rel)
            if full_f.suffix in TEXT_SUFFIXES or fn in ("LICENSE", "_headers", ".nojekyll"):
                raw = full_f.read_bytes()
                if b"\r" in raw or b"\x00" in raw:
                    errors.append(f"CR or NUL byte in {rel}")
                try:
                    txt = raw.decode("ascii")
                except UnicodeDecodeError:
                    errors.append(f"Non-ASCII byte in {rel}")
                    continue
                if rel.startswith("docs/") or rel == "README_V40_PAGES_AND_DECK.md":
                    jh = scan_public_jargon(txt, rel)
                    if jh:
                        errors.extend(jh)

    # 9. SHA256SUMS.txt manifest check
    sums_verified = 0
    if not skip_sha256sums:
        sums_p = stage_root / "SHA256SUMS.txt"
        if not sums_p.is_file():
            errors.append("Missing SHA256SUMS.txt")
        else:
            lines = [ln for ln in sums_p.read_text(encoding="ascii").splitlines() if ln.strip()]
            expected_set = sorted(r for r in all_files if r != "SHA256SUMS.txt")
            seen: List[str] = []
            for ln in lines:
                parts = ln.split("  ", 1)
                if len(parts) != 2 or len(parts[0]) != 64:
                    errors.append(f"Malformed SHA256SUMS.txt line: {ln!r}")
                    continue
                exp_h, rel = parts
                seen.append(rel)
                fp = stage_root / rel
                if not fp.is_file():
                    errors.append(f"SHA256SUMS.txt missing file: {rel}")
                else:
                    got_h = sha256_file(fp)
                    if got_h != exp_h:
                        errors.append(f"SHA256SUMS.txt mismatch for {rel}: {got_h} != {exp_h}")
                    else:
                        sums_verified += 1
            if sorted(seen) != expected_set:
                errors.append("SHA256SUMS.txt file inventory drift vs stage directory")

    return {
        "ok": len(errors) == 0,
        "status": "VERISUBNET_V40_PAGES_AND_DECK_VERIFIED" if not errors else "VERISUBNET_V40_PAGES_AND_DECK_FAILED",
        "zero_core_collisions": len(collisions) == 0,
        "verbatim_assets_verified": verbatim_ok,
        "data_summary": data_summary,
        "fig1": fig1_info,
        "fig2": fig2_info,
        "deck_pdf": deck_info,
        "sha256sums_verified": sums_verified,
        "errors": errors,
    }


def main(argv: Optional[List[str]] = None) -> int:
    try:
        check_zero_paid_gpu_env()
        check_safe_tmpdir_env()
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(description="Clean-room verifier for VeriSubnet V4.0.0 Pages & Deck.")
    parser.add_argument("--stage-dir", default=str(STAGE_ROOT), help="Path to V4.0 pages stage root")
    parser.add_argument("--out-json", default="", help="Optional safe output JSON path")
    parser.add_argument("--skip-sha256sums", action="store_true", help="Skip SHA256SUMS.txt verification")
    args = parser.parse_args(argv)

    try:
        out_p: Optional[Path] = None
        if args.out_json:
            out_p = validate_safe_out_path(args.out_json, STAGE_ROOT, allow_in_stage=False, allow_dir=False)
        st_dir = validate_safe_input_path(args.stage_dir, "stage-dir", expect_dir=True)
        res = verify_stage(st_dir, skip_sha256sums=args.skip_sha256sums)
        if out_p is not None:
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(
                json.dumps(res, indent=2, sort_keys=True, ensure_ascii=True) + "\n", encoding="ascii"
            )
            os.chmod(out_p, 0o644)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["ok"] else 1
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
