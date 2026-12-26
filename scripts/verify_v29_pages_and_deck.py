#!/usr/bin/env python3
"""Master clean-room verifier for VeriSubnet V2.9.0 Pages, 10-Slide Deck & 300-DPI Figures.

Enforces:
1. Zero overlay collisions with VeriSubnet V2.9.0 core files (README.md, .github,
   tools, benchmarks, fixtures, action.yml, README_V29_DTAO_AMM_CRV2_AND_PATCH_CI.md).
2. Bit-exact SHA-256 parity on all 7 verbatim static assets (MIT LICENSE + docs assets).
3. Exact integer rao & metric recomputation on docs/data/v29_portal_data.json.
4. Strict-CSP audit on docs/index.html & docs/app.js (0 CDN, 0 inline JS/CSS, 0 innerHTML,
   0 raw backticks in HTML).
5. Both 3600x2100 300-DPI PNG figures (pHYs [11811, 11811, 1], bit-exact media/ == docs/media/).
6. 10-slide 1440x810pt pure-vector PDF (0 embedded rasters, clickable live /URIs,
   Slide-10 pinned anchors & LOCAL_SIMULATION_BENCHMARK text verified via pdftotext).
7. README_V29_PAGES_AND_DECK.md cryptographic parity gate & Pure-ASCII LF / zero-jargon audit.
8. SHA256SUMS.txt manifest verification, 6/6 paid-GPU env firewall, and adversarial CLI guard.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

STAGE_ROOT = Path(__file__).resolve().parent.parent
if str(STAGE_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(STAGE_ROOT / "scripts"))

from build_v29_pages_data import (  # noqa: E402
    FORBIDDEN_OUT_TOKENS,
    FORBIDDEN_PAID_GPU_ENV_KEYS,
    PINNED_UPSTREAM_SHAS,
    PROTECTED_SYS_PREFIXES,
    check_zero_paid_gpu_env,
    sha256_file,
    validate_safe_out_path,
    verify_bundle,
)

FORBIDDEN_CORE_COLLISION_PATHS: Tuple[str, ...] = (
    "README.md",
    "README_V29_DTAO_AMM_CRV2_AND_PATCH_CI.md",
    "action.yml",
    ".github",
    "tools",
    "benchmarks",
    "fixtures",
)

VERBATIM_ASSET_SHAS: Dict[str, str] = {
    "LICENSE": "4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2",
    "docs/.nojekyll": "a23db711da880a3209161a05d9868c90505adb3d63ea77e58cbdb9af736301b7",
    "docs/_headers": "251686cbf6d39319f767a70e1f2873dff87d588be906477615cad756475b48a7",
    "docs/favicon.svg": "2ac34c03047851ccb895e76b1f092e2073ed3dfe780c46934bffdce0f9734570",
    "docs/styles.css": "06dc309501aef7a2b5dacd08e5103a20d5607dd55aa6149341bf5d7ceb8c7339",
    "docs/lib/verisubnet-crypto.js": "65c3a6b503bbe3a5bdbc47357635854ed00451e71279c6a34783b2c3bbeb46ed",
    "docs/media/fig_yuma_finney_128subnet_census_300dpi.png": "b1e7c4a591095147ac90ee1c75262b692c9644cb629e42d2f346acc59fb48a5f",
}

FIG1_REL = "media/fig1_verisubnet_v29_dtao_amm_and_twap_replay_300dpi.png"
FIG2_REL = "media/fig2_verisubnet_v29_crv2_extrinsic_and_18rule_patch_300dpi.png"
DOCS_FIG1_REL = "docs/media/fig1_verisubnet_v29_dtao_amm_and_twap_replay_300dpi.png"
DOCS_FIG2_REL = "docs/media/fig2_verisubnet_v29_crv2_extrinsic_and_18rule_patch_300dpi.png"
DECK_REL = "deck/verisubnet_v29_bittensor_hackathon_deck.pdf"

REQUIRED_DECK_URIS: Tuple[str, ...] = (
    "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/",
    "https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4",
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1",
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_V29_DTAO_AMM_CRV2_AND_PATCH_CI.md",
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/action.yml",
)

TEXT_SUFFIXES = {".py", ".js", ".html", ".css", ".md", ".json", ".svg", ".txt"}

JARGON_AND_PENDING_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("internal_stage_hash", re.compile(r"(?i)#9[0-9]{3}\b")),
    (
        "internal_agent_id",
        re.compile(
            r"(?i)\b("
            + "t1" + "-apex|"
            + "t1" + "-prize-critic|"
            + "t2" + "-ml-pr|"
            + "t3" + "-judge|"
            + "t4" + "-sec-open|"
            + "t4" + "-design-ops"
            + r")\b"
        ),
    ),
    ("internal_vps_path", re.compile(r"(?i)/opt/" + "bounty" + "_vps/")),
    ("internal_win_path", re.compile(r"(?i)[A-Z]:\\" + "Bounty" + r"\\")),
    (
        "pending_placeholder",
        re.compile(r"(?i)\b(" + "PENDING" + "_RENDER|" + "TBD" + "_SHA|" + "TODO" + "_HASH|" + "PLACEHOLDER" + r"_SHA)\b"),
    ),
)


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

    # Count embedded raster images via raw PDF bytes + pdfimages if available
    raw_img_hits = len(re.findall(rb"/Subtype\s*/Image\b", raw))
    pdfimages_count = 0
    pdfimages_bin = shutil.which("pdfimages")
    if pdfimages_bin:
        p_img = subprocess.run(
            [pdfimages_bin, "-list", str(pdf_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if p_img.returncode == 0:
            lines = [ln for ln in p_img.stdout.splitlines() if ln.strip()]
            pdfimages_count = max(0, len(lines) - 2)

    pages = 0
    page_size_ok = False
    pdfinfo_bin = shutil.which("pdfinfo")
    if pdfinfo_bin:
        p_info = subprocess.run(
            [pdfinfo_bin, str(pdf_path)],
            capture_output=True,
            text=True,
            check=False,
        )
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

    # Extract clickable /URI annotations directly from PDF bytes
    found_uris = sorted(
        {m.decode("ascii", errors="ignore") for m in re.findall(rb"/URI\s*\(([^)]+)\)", raw)}
    )
    missing_uris = [u for u in REQUIRED_DECK_URIS if u not in found_uris]

    # Extract text via pdftotext to verify Slide-10 pinned anchors & LOCAL_SIMULATION_BENCHMARK
    text_checks_ok = True
    missing_tokens: List[str] = []
    pdftotext_bin = shutil.which("pdftotext")
    if pdftotext_bin:
        p_txt = subprocess.run(
            [pdftotext_bin, str(pdf_path), "-"],
            capture_output=True,
            text=True,
            check=False,
        )
        if p_txt.returncode != 0:
            text_checks_ok = False
            missing_tokens.append("pdftotext_failed")
        else:
            full_txt = p_txt.stdout
            pins = bundle["pins"]
            required_tokens = [
                "VeriSubnet V2.9.0",
                "LOCAL_SIMULATION_BENCHMARK",
                "49,171.47",
                "VS-DTAO-004",
                "VS-CRV2-001",
                "VS-CRV2-002",
                "VS-EXT-001",
                pins["v29_dtao_crv2_report_sha256"][:14],
                pins["v29_finney_18rule_sarif_sha256"][:14],
                pins["v29_subnet_autofix_patch_sha256"][:14],
                pins["v29_action_yml_sha256"][:12],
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
        "pdfimages_count": pdfimages_count,
        "uris_found_count": len(found_uris),
        "missing_uris": missing_uris,
        "text_checks_ok": text_checks_ok,
        "missing_text_tokens": missing_tokens,
    }


def verify_stage(stage_root: Path, *, skip_sha256sums: bool = False) -> Dict[str, Any]:
    errors: List[str] = []

    # 1. Zero core collisions check
    collisions = [rel for rel in FORBIDDEN_CORE_COLLISION_PATHS if (stage_root / rel).exists()]
    if collisions:
        errors.append(f"Forbidden core-file collision(s) present in overlay stage: {collisions}")

    # 2. Verbatim static asset SHA-256 parity (7 files)
    for rel, exp_sha in VERBATIM_ASSET_SHAS.items():
        p = stage_root / rel
        if p.is_symlink() or not p.is_file():
            errors.append(f"Missing verbatim asset: {rel}")
        else:
            got = sha256_file(p)
            if got != exp_sha:
                errors.append(f"Verbatim asset SHA mismatch {rel}: {got} != {exp_sha}")

    # 3. Portal data JSON audit
    data_path = stage_root / "docs" / "data" / "v29_portal_data.json"
    bundle: Optional[Dict[str, Any]] = None
    data_summary: Optional[Dict[str, Any]] = None
    if data_path.is_symlink() or not data_path.is_file():
        errors.append("Missing docs/data/v29_portal_data.json")
    else:
        try:
            raw_data = data_path.read_bytes()
            bundle = json.loads(raw_data.decode("ascii"))
            data_summary = verify_bundle(bundle)
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError, KeyError) as exc:
            errors.append(f"v29_portal_data.json invalid: {exc}")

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
        if deck_info["raw_image_xobjects"] != 0 or deck_info["pdfimages_count"] != 0:
            errors.append(
                f"Deck PDF contains embedded rasters: raw={deck_info['raw_image_xobjects']}, pdfimages={deck_info['pdfimages_count']}"
            )
        if deck_info["missing_uris"]:
            errors.append(f"Deck PDF missing clickable /URI links: {deck_info['missing_uris']}")
        if not deck_info["text_checks_ok"]:
            errors.append(f"Deck PDF missing required text tokens: {deck_info['missing_text_tokens']}")

    # 7. README_V29_PAGES_AND_DECK.md cryptographic parity
    readme_p = stage_root / "README_V29_PAGES_AND_DECK.md"
    if not readme_p.is_file():
        errors.append("Missing README_V29_PAGES_AND_DECK.md")
    elif fig1_info and fig2_info and deck_info:
        rm_txt = readme_p.read_text(encoding="ascii")
        for tok_lbl, tok in (
            ("fig1_sha", fig1_info["sha256"]),
            ("fig2_sha", fig2_info["sha256"]),
            ("deck_sha", deck_info["sha256"]),
            ("v29_core_sha", PINNED_UPSTREAM_SHAS["v29_dtao_crv2_core_sha256"]),
            ("sarif_18rule_sha", PINNED_UPSTREAM_SHAS["v29_finney_18rule_sarif_sha256"]),
            ("patch_sha", PINNED_UPSTREAM_SHAS["v29_subnet_autofix_patch_sha256"]),
            ("scope_tag", "LOCAL_SIMULATION_BENCHMARK"),
        ):
            if tok not in rm_txt:
                errors.append(f"README_V29_PAGES_AND_DECK.md missing exact token '{tok_lbl}': {tok}")

    # 8. Pure-ASCII LF + Zero Jargon/OPSEC/Pending scan across ALL text files
    # Skip self-definition lines inside scripts/verify_v29_pages_and_deck.py & generate_v29 & tests
    skip_jargon_files = {
        "scripts/verify_v29_pages_and_deck.py",
        "scripts/generate_v29_deck_and_figures.py",
        "tests/test_v29_pages_and_deck.py",
    }
    text_files_checked = 0
    for p in sorted(stage_root.rglob("*")):
        if p.is_symlink():
            errors.append(f"Symlink forbidden in stage: {p.relative_to(stage_root)}")
            continue
        if p.is_dir():
            if p.name == "__pycache__":
                errors.append(f"__pycache__ forbidden in stage: {p.relative_to(stage_root)}")
            continue
        rel = p.relative_to(stage_root).as_posix()
        if p.suffix.lower() in TEXT_SUFFIXES or p.name in (".nojekyll", "_headers", "LICENSE"):
            text_files_checked += 1
            raw_b = p.read_bytes()
            if b"\r" in raw_b:
                errors.append(f"CR (CRLF) line ending found in {rel}")
            if raw_b.startswith(b"\xef\xbb\xbf") or b"\x00" in raw_b:
                errors.append(f"BOM or NUL byte found in {rel}")
            try:
                txt = raw_b.decode("ascii")
            except UnicodeDecodeError:
                errors.append(f"Non-ASCII byte found in {rel}")
                continue
            if rel not in skip_jargon_files:
                for plbl, pat in JARGON_AND_PENDING_PATTERNS:
                    m = pat.search(txt)
                    if m:
                        errors.append(f"Forbidden pattern '{plbl}' ({m.group(0)}) in {rel}")

    # 9. SHA256SUMS.txt check
    sums_checked = 0
    if not skip_sha256sums:
        sums_p = stage_root / "SHA256SUMS.txt"
        if not sums_p.is_file():
            errors.append("Missing SHA256SUMS.txt")
        else:
            seen_rels: List[str] = []
            for ln in sums_p.read_text(encoding="ascii").splitlines():
                if not ln.strip():
                    continue
                m = re.match(r"^([0-9a-f]{64})  (.+)$", ln)
                if not m:
                    errors.append(f"Malformed SHA256SUMS.txt line: {ln}")
                    continue
                exp_h, rel = m.group(1), m.group(2)
                seen_rels.append(rel)
                target = stage_root / rel
                if not target.is_file():
                    errors.append(f"SHA256SUMS.txt missing file: {rel}")
                else:
                    got_h = sha256_file(target)
                    if got_h != exp_h:
                        errors.append(f"SHA256SUMS.txt digest mismatch for {rel}")
                sums_checked += 1
            disk_rels = sorted(
                p.relative_to(stage_root).as_posix()
                for p in stage_root.rglob("*")
                if p.is_file() and p.name != "SHA256SUMS.txt"
            )
            if sorted(seen_rels) != disk_rels:
                errors.append(
                    f"SHA256SUMS.txt file set mismatch: manifest={len(seen_rels)} vs disk={len(disk_rels)}"
                )

    ok = len(errors) == 0
    return {
        "ok": ok,
        "status": "VERISUBNET_V29_PAGES_AND_DECK_VERIFIED" if ok else "VERISUBNET_V29_PAGES_AND_DECK_FAILED",
        "errors": errors,
        "zero_core_collisions": len(collisions) == 0,
        "verbatim_assets_verified": len(VERBATIM_ASSET_SHAS),
        "text_files_checked": text_files_checked,
        "sha256sums_checked": sums_checked,
        "portal_data": data_summary,
        "fig1": fig1_info,
        "fig2": fig2_info,
        "deck_pdf": deck_info,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify VeriSubnet V2.9.0 Pages, 10-Slide Pure-Vector Deck PDF, and 2x 300-DPI Figures."
    )
    parser.add_argument(
        "--stage-root",
        type=Path,
        default=STAGE_ROOT,
        help="Stage root directory to audit.",
    )
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for verification receipt.")
    parser.add_argument(
        "--skip-sha256sums",
        action="store_true",
        help="Skip SHA256SUMS.txt check (used only during pre-seal unit tests).",
    )
    args = parser.parse_args(argv)

    try:
        check_zero_paid_gpu_env()
        out_json = (
            validate_safe_out_path(args.out_json, STAGE_ROOT, allow_in_stage=False, allow_dir=False)
            if args.out_json
            else None
        )
        res = verify_stage(args.stage_root, skip_sha256sums=args.skip_sha256sums)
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
