#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.8.0 -- Pure-Stdlib Deterministic Pages, 300-DPI Figures,
10-Slide Pure-Vector Deck PDF (0 Embedded Rasters), and README Verifier.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
STAGE_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_v28_pages_data import (  # noqa: E402
    LIVE_DEMO_VIDEO_URL,
    LIVE_PORTAL_URL,
    LIVE_REPO_URL,
    PINNED_CENSUS_PNG_SHA256,
    PINNED_CRYPTO_JS_SHA256,
    PINNED_FAVICON_SVG_SHA256,
    PINNED_HEADERS_SHA256,
    PINNED_LICENSE_SHA256,
    PINNED_NOJEKYLL_SHA256,
    PINNED_STYLES_CSS_SHA256,
    PINNED_V28_ACTION_YML_SHA256,
    PINNED_V28_DELTA_MEV_CORE_SHA256,
    PINNED_V28_DELTA_MEV_JSON_SHA256,
    PINNED_V28_SARIF_14RULE_SHA256,
    PINNED_V28_SNAPSHOT_JSON_SHA256,
    scan_public_jargon,
    sha256_file,
    validate_safe_out_path,
)
from generate_v28_deck_and_figures import (  # noqa: E402
    DPI_300_PPM,
    build_deck_html,
    build_fig1_svg,
    build_fig2_svg,
)

PNG_SIG = b"\x89PNG\r\n\x1a\n"


def inspect_png(path: Path) -> Dict[str, Any]:
    raw = path.read_bytes()
    if not raw.startswith(PNG_SIG):
        raise ValueError(f"Invalid PNG signature: {path}")
    pos = 8
    width: Optional[int] = None
    height: Optional[int] = None
    phys: Optional[List[int]] = None
    while pos + 12 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        data = raw[pos + 8 : pos + 8 + length]
        crc_stored = struct.unpack(">I", raw[pos + 8 + length : pos + 12 + length])[0]
        crc_calc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        if crc_stored != crc_calc:
            raise ValueError(f"PNG CRC mismatch in chunk {ctype!r} of {path}")
        if ctype == b"IHDR":
            width, height = struct.unpack(">II", data[:8])
        elif ctype == b"pHYs":
            x_ppm, y_ppm, unit = struct.unpack(">IIB", data[:9])
            phys = [x_ppm, y_ppm, unit]
        pos += 12 + length
    if width is None or height is None:
        raise ValueError(f"PNG missing IHDR: {path}")
    return {"width": width, "height": height, "phys": phys, "bytes": len(raw), "sha256": sha256_file(path)}


def _collect_pdf_streams(raw: bytes) -> List[bytes]:
    streams: List[bytes] = []
    pos = 0
    while True:
        idx = raw.find(b"stream", pos)
        if idx < 0:
            break
        start = idx + 6
        if raw[start : start + 2] == b"\r\n":
            start += 2
        elif raw[start : start + 1] in (b"\n", b"\r"):
            start += 1
        end = raw.find(b"endstream", start)
        if end < 0:
            break
        blob = raw[start:end].strip(b"\r\n")
        try:
            streams.append(zlib.decompress(blob))
        except Exception:
            streams.append(blob)
        pos = end + 9
    return streams


def inspect_pdf(path: Path) -> Dict[str, Any]:
    raw = path.read_bytes()
    if not raw.startswith(b"%PDF-1."):
        raise ValueError(f"Invalid PDF header: {path}")
    if b"%%EOF" not in raw[-1024:]:
        raise ValueError(f"PDF missing %%EOF trailer: {path}")

    all_blobs = [raw] + _collect_pdf_streams(raw)
    page_rx = re.compile(rb"/Type\s*/Page(?![a-zA-Z])")
    mb_rx = re.compile(rb"/MediaBox\s*\[\s*0(?:\.0+)?\s+0(?:\.0+)?\s+([0-9]+(?:\.[0-9]+)?)\s+([0-9]+(?:\.[0-9]+)?)\s*\]")
    img_rx = re.compile(rb"/Subtype\s*/Image(?![a-zA-Z])")
    uri_rx = re.compile(rb"/URI\s*\(([^)]+)\)")

    page_count = 0
    mediaboxes: List[Tuple[float, float]] = []
    raster_images = 0
    uris: List[str] = []

    for blob in all_blobs:
        page_count += len(page_rx.findall(blob))
        for m in mb_rx.finditer(blob):
            mediaboxes.append((float(m.group(1)), float(m.group(2))))
        raster_images += len(img_rx.findall(blob))
        for m in uri_rx.finditer(blob):
            uris.append(m.group(1).decode("latin-1", errors="ignore"))

    extracted_text = ""
    pdftotext_bin = shutil.which("pdftotext")
    if pdftotext_bin:
        proc = subprocess.run([pdftotext_bin, str(path), "-"], capture_output=True, text=True, timeout=20, check=False)
        if proc.returncode == 0:
            extracted_text = proc.stdout

    pdfinfo_pages: Optional[int] = None
    pdfinfo_bin = shutil.which("pdfinfo")
    if pdfinfo_bin:
        proc = subprocess.run([pdfinfo_bin, str(path)], capture_output=True, text=True, timeout=20, check=False)
        if proc.returncode == 0:
            m = re.search(r"^Pages:\s+([0-9]+)", proc.stdout, re.MULTILINE)
            if m:
                pdfinfo_pages = int(m.group(1))

    return {
        "bytes": len(raw),
        "sha256": sha256_file(path),
        "page_count_parsed": page_count,
        "page_count_pdfinfo": pdfinfo_pages,
        "mediaboxes": sorted(set(mediaboxes)),
        "embedded_raster_images": raster_images,
        "uris": sorted(set(uris)),
        "extracted_text_chars": len(extracted_text),
        "extracted_text": extracted_text,
    }


def verify_sha256sums(stage_dir: Path) -> Dict[str, Any]:
    sums_path = stage_dir / "SHA256SUMS.txt"
    if not sums_path.is_file():
        raise ValueError(f"Missing SHA256SUMS.txt in {stage_dir}")
    lines = [ln for ln in sums_path.read_text(encoding="ascii").splitlines() if ln.strip()]
    listed: Dict[str, str] = {}
    for ln in lines:
        m = re.match(r"^([0-9a-f]{64})  (.+)$", ln)
        if not m:
            raise ValueError(f"Malformed SHA256SUMS line: {ln!r}")
        digest, rel = m.group(1), m.group(2)
        if rel in listed:
            raise ValueError(f"Duplicate SHA256SUMS entry: {rel}")
        listed[rel] = digest

    actual_files: List[str] = []
    for root, dirs, files in os.walk(stage_dir):
        dirs.sort()
        for fn in sorted(files):
            p = Path(root) / fn
            st = os.lstat(str(p))
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Symlink forbidden inside stage: {p}")
            if "__pycache__" in p.parts or p.suffix == ".pyc":
                raise ValueError(f"Bytecode artifact forbidden inside stage: {p}")
            rel = p.relative_to(stage_dir).as_posix()
            if rel == "SHA256SUMS.txt":
                continue
            actual_files.append(rel)

    if set(actual_files) != set(listed.keys()):
        raise ValueError(
            f"SHA256SUMS mismatch: missing={sorted(set(listed) - set(actual_files))}, "
            f"extra={sorted(set(actual_files) - set(listed))}"
        )
    for rel, expected in sorted(listed.items()):
        got = sha256_file(stage_dir / rel)
        if got != expected:
            raise ValueError(f"SHA256 mismatch for {rel}: got {got}, expected {expected}")
    return {"files_verified": len(listed), "sums_sha256": sha256_file(sums_path)}


def verify_stage(stage_dir: Path, *, skip_sums: bool = False) -> Dict[str, Any]:
    errors: List[str] = []

    # 1. Verbatim preserved pins
    preserved_pins = [
        ("LICENSE", PINNED_LICENSE_SHA256),
        ("docs/_headers", PINNED_HEADERS_SHA256),
        ("docs/.nojekyll", PINNED_NOJEKYLL_SHA256),
        ("docs/favicon.svg", PINNED_FAVICON_SVG_SHA256),
        ("docs/styles.css", PINNED_STYLES_CSS_SHA256),
        ("docs/lib/verisubnet-crypto.js", PINNED_CRYPTO_JS_SHA256),
        ("docs/media/fig_yuma_finney_128subnet_census_300dpi.png", PINNED_CENSUS_PNG_SHA256),
    ]
    for rel, exp in preserved_pins:
        p = stage_dir / rel
        if not p.is_file() or os.path.islink(p):
            raise ValueError(f"Missing or symlinked preserved file: {rel}")
        got = sha256_file(p)
        if got != exp:
            errors.append(f"Preserved file SHA mismatch for {rel}: {got} != {exp}")

    # 2. Validate docs/data/v28_portal_data.json invariants & pins
    data_path = stage_dir / "docs" / "data" / "v28_portal_data.json"
    if not data_path.is_file():
        raise ValueError("Missing docs/data/v28_portal_data.json")
    data_text = data_path.read_text(encoding="ascii")
    data = json.loads(data_text)
    if data.get("schema") != "verisubnet_v28_pages_bundle_v1" or data.get("version") != "2.8.0":
        errors.append("Unexpected portal data schema/version")

    pins = data["pins"]
    for k, exp in (
        ("v28_finney_9803883_snapshot_sha256", PINNED_V28_SNAPSHOT_JSON_SHA256),
        ("v28_delta_mev_report_sha256", PINNED_V28_DELTA_MEV_JSON_SHA256),
        ("v28_delta_mev_core_sha256", PINNED_V28_DELTA_MEV_CORE_SHA256),
        ("v28_sarif_14rule_sha256", PINNED_V28_SARIF_14RULE_SHA256),
        ("v28_action_yml_sha256", PINNED_V28_ACTION_YML_SHA256),
    ):
        if pins.get(k) != exp:
            errors.append(f"Portal pin mismatch for {k}: {pins.get(k)} != {exp}")

    dl = data["v28_delta"]
    mev = data["v28_mev_replay"]
    mt = mev["policy_comparison_totals"]
    sarif = data["sarif"]
    disc = data["honest_scope_disclosure"]

    if dl["delta_blocks"] != dl["block_t1"] - dl["block_t0"] or dl["delta_blocks"] != 3697:
        errors.append(f"Delta block span mismatch: {dl['delta_blocks']}")
    if sum(int(s["tao_pool_t1_rao"]) for s in dl["subnets"]) != int(dl["total_tao_t1_rao"]):
        errors.append("T1 TAO rao recomputation drift")
    if sum(int(s["unprotected_mev_extracted_rao"]) for s in mev["subnets"]) != int(mt["p0_unprotected_mev_extracted_rao"]):
        errors.append("MEV P0 rao recomputation drift")
    if int(mt["p3_combined_mev_extracted_rao"]) != 0 or int(mt["p3_honest_trades_executed"]) != 256:
        errors.append("MEV P3 zero-extraction or honest liveness invariant failed")
    if sarif["rule_catalog_count"] != 14 or sarif["total_findings"] != 56:
        errors.append(f"SARIF expected 14 rules / 56 findings, got {sarif['rule_catalog_count']}/{sarif['total_findings']}")
    if (
        disc["live_testnet_netuid_registered"] is not False
        or disc["live_mainnet_tao_claimed"] is not False
        or disc["onchain_extrinsics_broadcast"] is not False
        or int(disc["fabricated_tx_hashes"]) != 0
    ):
        errors.append("Honest deployment scope disclosure violated")

    # 3. Strict-CSP Static Audit on docs/index.html & docs/app.js
    html_text = (stage_dir / "docs" / "index.html").read_text(encoding="utf-8")
    js_text = (stage_dir / "docs" / "app.js").read_text(encoding="utf-8")
    if "default-src 'self'; script-src 'self'; style-src 'self';" not in html_text:
        errors.append("docs/index.html missing strict CSP meta tag")
    if "`" in html_text:
        errors.append("docs/index.html contains raw backtick")
    if re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html_text, re.IGNORECASE):
        errors.append("docs/index.html contains inline <script>")
    if re.search(r"\bon[a-z]+\s*=", html_text, re.IGNORECASE):
        errors.append("docs/index.html contains inline event handler")
    if re.search(r"\bstyle\s*=", html_text, re.IGNORECASE):
        errors.append("docs/index.html contains inline style=")
    for bad_js in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        if bad_js in js_text:
            errors.append(f"docs/app.js contains forbidden dynamic DOM/eval sink: {bad_js}")

    # 4. Verify 2x 3600x2100 300-DPI PNGs & exact mirror in docs/media/
    fig1_m = inspect_png(stage_dir / "media" / "fig1_verisubnet_v28_finney_delta_and_alerts_300dpi.png")
    fig1_d = inspect_png(stage_dir / "docs" / "media" / "fig1_verisubnet_v28_finney_delta_and_alerts_300dpi.png")
    fig2_m = inspect_png(stage_dir / "media" / "fig2_verisubnet_v28_mev_replay_and_14rule_sarif_300dpi.png")
    fig2_d = inspect_png(stage_dir / "docs" / "media" / "fig2_verisubnet_v28_mev_replay_and_14rule_sarif_300dpi.png")
    for lbl, info in (("fig1", fig1_m), ("fig2", fig2_m)):
        if info["width"] != 3600 or info["height"] != 2100:
            errors.append(f"{lbl}: expected 3600x2100, got {info['width']}x{info['height']}")
        if info["phys"] != [DPI_300_PPM, DPI_300_PPM, 1]:
            errors.append(f"{lbl}: expected pHYs [11811, 11811, 1], got {info['phys']}")
    if fig1_m["sha256"] != fig1_d["sha256"] or fig2_m["sha256"] != fig2_d["sha256"]:
        errors.append("media/ and docs/media/ PNG mirrors are not bit-exact")

    # 5. Verify 10-Slide 1440x810 Pure-Vector PDF (0 Embedded Rasters + Clickable /URIs)
    pdf_info = inspect_pdf(stage_dir / "deck" / "verisubnet_v28_bittensor_hackathon_deck.pdf")
    if pdf_info["page_count_parsed"] != 10:
        errors.append(f"deck PDF parsed page count expected 10, got {pdf_info['page_count_parsed']}")
    if pdf_info["page_count_pdfinfo"] is not None and pdf_info["page_count_pdfinfo"] != 10:
        errors.append(f"deck PDF pdfinfo page count expected 10, got {pdf_info['page_count_pdfinfo']}")
    if pdf_info["mediaboxes"] != [(1440.0, 810.0)]:
        errors.append(f"deck PDF expected exact MediaBox [(1440.0, 810.0)], got {pdf_info['mediaboxes']}")
    if pdf_info["embedded_raster_images"] != 0:
        errors.append(f"deck PDF must have 0 embedded rasters, got {pdf_info['embedded_raster_images']}")
    for req_uri in (LIVE_DEMO_VIDEO_URL, LIVE_PORTAL_URL, LIVE_REPO_URL):
        if req_uri not in pdf_info["uris"]:
            errors.append(f"deck PDF missing clickable /URI: {req_uri}")

    if pdf_info["extracted_text"]:
        txt = pdf_info["extracted_text"]
        for anchor in (
            "9,803,883",
            "3,697",
            "7,423.29",
            "49.04%",
            "4,177.46",
            "1,250.57",
            "56",
            "14",
            "live_testnet_netuid_registered=false",
            "fabricated_tx_hashes=0",
            "finney_block_9803883_live_snapshot.json",
            "verisubnet_v28_finney_delta_mev_report.json",
            "verisubnet_v28_finney_14rule_code_scanning.sarif.json",
            "verisubnet_v27_dtao_amm_audit_report.json",
            "verisubnet_v27_crv3_collusion_report.json",
            "verisubnet_v26_64miner_100tempo_stress_report.json",
        ):
            if anchor not in txt:
                errors.append(f"deck PDF selectable text missing anchor: {anchor!r}")
        if "stress_and_poi_report.json" in txt:
            errors.append("deck PDF contains stale non-existent stress_and_poi_report.json filename")

    # 6. Programmatic README.md & README_V28_PAGES_AND_DECK.md Metric & Pin Parity Gate
    readme_text = (stage_dir / "README.md").read_text(encoding="utf-8")
    readme_v28_text = (stage_dir / "README_V28_PAGES_AND_DECK.md").read_text(encoding="utf-8")
    for tok in (
        f'{dl["block_t0"]:,}',
        f'{dl["block_t1"]:,}',
        f'+{dl["delta_blocks"]:,}',
        dl["total_tao_delta_tao"],
        f'+{dl["total_tao_delta_bps"]} bps',
        mt["p0_unprotected_mev_extracted_tao"],
        mt["p3_combined_mev_extracted_tao"],
        mt["p3_lp_fees_captured_tao"],
        f'{sarif["rule_catalog_count"]}',
        f'{sarif["total_findings"]}',
        "live_testnet_netuid_registered = false",
        "live_mainnet_tao_claimed = false",
        "onchain_extrinsics_broadcast = false",
        "fabricated_tx_hashes = 0",
        LIVE_DEMO_VIDEO_URL,
        LIVE_PORTAL_URL,
    ):
        if tok not in readme_text:
            errors.append(f"README.md missing required recomputed metric/disclosure token: {tok!r}")

    # 7. Public jargon scan across all public text & generated SVGs/HTML
    f1_svg = build_fig1_svg(data)
    f2_svg = build_fig2_svg(data)
    dk_html = build_deck_html(data, f1_svg, f2_svg)
    jargon_hits = scan_public_jargon(
        {
            "README.md": readme_text,
            "README_V28_PAGES_AND_DECK.md": readme_v28_text,
            "docs/index.html": html_text,
            "docs/app.js": js_text,
            "v28_portal_data.json": data_text,
            "fig1_svg": f1_svg,
            "fig2_svg": f2_svg,
            "deck_html": dk_html,
            "deck_pdf_text": pdf_info["extracted_text"],
        }
    )
    if jargon_hits:
        errors.append(f"public_jargon_hits non-empty: {jargon_hits[:4]}")

    sums_info: Optional[Dict[str, Any]] = None
    if not skip_sums:
        sums_info = verify_sha256sums(stage_dir)

    if errors:
        raise ValueError("; ".join(errors))

    return {
        "ok": True,
        "status": "VERISUBNET_V28_PAGES_AND_DECK_VERIFIED",
        "version": data["version"],
        "delta_blocks": dl["delta_blocks"],
        "delta_findings": len(dl["findings"]),
        "mev_p0_tao": mt["p0_unprotected_mev_extracted_tao"],
        "mev_p3_tao": mt["p3_combined_mev_extracted_tao"],
        "mev_p3_lp_tao": mt["p3_lp_fees_captured_tao"],
        "sarif_rules": sarif["rule_catalog_count"],
        "sarif_findings": sarif["total_findings"],
        "fig1": fig1_m,
        "fig2": fig2_m,
        "deck_pdf": {k: v for k, v in pdf_info.items() if k != "extracted_text"},
        "public_jargon_hits": 0,
        "sha256sums": sums_info,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify VeriSubnet V2.8.0 Strict-CSP Pages, 300-DPI Figures & 10-Slide Pure-Vector Deck PDF."
    )
    parser.add_argument("--stage-dir", type=Path, default=STAGE_ROOT, help="Path to V2.8 Pages/Deck stage directory.")
    parser.add_argument("--skip-sums", action="store_true", help="Skip SHA256SUMS.txt check (pre-seal only).")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for verification receipt JSON.")
    args = parser.parse_args(argv)

    try:
        out_json = (
            validate_safe_out_path(args.out_json, args.stage_dir, allow_in_stage=False, allow_dir=False)
            if args.out_json
            else None
        )
        report = verify_stage(args.stage_dir, skip_sums=args.skip_sums)
        rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
        if out_json is not None:
            out_json.parent.mkdir(parents=True, exist_ok=True)
            out_json.write_text(rendered, encoding="ascii", newline="\n")
            os.chmod(out_json, 0o644)
    except (ValueError, OSError, KeyError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
