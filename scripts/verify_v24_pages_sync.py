#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.4 -- Offline Strict-CSP, Root README & Pages Sync Integrity Auditor.

100% Pure Python 3.10+ stdlib (zero third-party dependencies, zero assert, zero bare except).
Audits:
  1. Strict-CSP zero-inline headers (`docs/_headers` pin `251686cb...`) and `<meta>` policies on
     BOTH `docs/index.html` and `docs/yuma-scanner.html`.
  2. Zero inline `<script>` bodies, zero `<style>`/`<iframe>` tags, zero `style=`/`on*=` attributes,
     zero external CDNs/fonts, zero unsafe DOM/JS sinks, and 100% JS `getElementById` <-> HTML `id` coverage.
  3. Complete Judge Quickstart sync across root `README.md`, `docs/index.html`, and `docs/yuma-scanner.html`:
     - Hosted 150s Demo Video (`https://assets.hackquest.io/hackathons/projects/demoVideo/UNNbrVRaxb_lTiMeST9JX.mp4`)
     - 10-Slide Judge Pitch Deck PDF (`deck/verisubnet_v22_bittensor_judge_deck.pdf`, `4d72e981`)
     - `verisubnet-audit v2.3.0` CLI (`README_AUDIT_CLI.md`, 41 SARIF findings, `fa4123b2`)
     - `v2.4.0` Zero-Dep Testnet SCALE/RPC Verifier (`tools/verisubnet_testnet_onchain.py`,
       `README_TESTNET_ONCHAIN.md`, `d73eca95`, commit `ec5d2976`, Testnet Block `#8,740,118`,
       `specVersion=602`, `live_testnet_netuid_registered=false`)
     - Embedded 300-DPI Finney census PNG (`b1e7c4a5...`, `3600x2100`).
  4. Zero internal swarm/sandbox/shorthand jargon across all public files (`README.md` + `docs/*`),
     zero `.github/workflows/*`, verbatim pins, and `SHA256SUMS.txt`.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
STAGE_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_v23_pages_data import (
    EXPECTED_DECK_PDF_SHA256,
    EXPECTED_FIGURE_PNG_SHA256,
    EXPECTED_LICENSE_SHA256,
    EXPECTED_SARIF_V210_SHA256,
    atomic_write_ascii_json,
    parse_strict_ascii_json_bytes,
    sha256_file,
    validate_safe_out_path,
    verify_portal_data_invariants,
)

EXPECTED_HEADERS_SHA256 = "251686cbf6d39319f767a70e1f2873dff87d588be906477615cad756475b48a7"
EXPECTED_DATA_JSON_SHA256 = "cb0c3abbba3ecc47bf30abde48ecd7b10280de6c808a9156f85f71c7c7903864"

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

REQUIRED_LIVE_LINKS: Tuple[str, ...] = (
    "https://assets.hackquest.io/hackathons/projects/demoVideo/UNNbrVRaxb_lTiMeST9JX.mp4",
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/deck/verisubnet_v22_bittensor_judge_deck.pdf",
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_AUDIT_CLI.md",
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_PITCH_DECK.md",
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_TESTNET_ONCHAIN.md",
    "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/tools/verisubnet_testnet_onchain.py",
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

PUBLIC_FORBIDDEN_JARGON_RE = re.compile(
    r"(?:#(?:325|328|329|338|339|341|342|8525|8579|8649)\b|"
    + r"INC-" + r"01|"
    + r"ro" + r"-nobody|"
    + r"bw" + r"rap|"
    + r"t4-" + r"design-ops|"
    + r"t2-" + r"oss-cash)",
    re.IGNORECASE,
)


def _check_ascii_lf(path: Path, errs: List[str]) -> str:
    raw = path.read_bytes()
    if b"\r" in raw or b"\x00" in raw:
        errs.append(f"{path.relative_to(STAGE_ROOT)}: contains CR or NUL bytes")
    for idx, b in enumerate(raw):
        if b > 0x7F:
            errs.append(f"{path.relative_to(STAGE_ROOT)}: non-ASCII byte 0x{b:02x} at offset {idx}")
            break
    return raw.decode("ascii", errors="replace")


def _audit_html_page(html_path: Path, js_path: Path, errs: List[str]) -> Dict[str, Any]:
    rel_html = str(html_path.relative_to(STAGE_ROOT)).replace("\\", "/")
    rel_js = str(js_path.relative_to(STAGE_ROOT)).replace("\\", "/")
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

    for url in REQUIRED_LIVE_LINKS:
        if url not in html_text:
            errs.append(f"{rel_html}: missing verified live link {url}")
    for tok in ("ec5d2976", "8,740,118", "d73eca95"):
        if tok not in html_text:
            errs.append(f"{rel_html}: missing V2.4 Testnet SCALE verifier reference '{tok}'")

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


def _check_png_dimensions(png_path: Path) -> Tuple[int, int]:
    head = png_path.read_bytes()[:24]
    if len(head) < 24 or head[:8] != b"\x89PNG\r\n\x1a\n" or head[12:16] != b"IHDR":
        raise ValueError(f"Invalid PNG header: {png_path}")
    return int.from_bytes(head[16:20], "big"), int.from_bytes(head[20:24], "big")


def verify_stage(check_sums: bool = True) -> Tuple[bool, Dict[str, Any]]:
    errs: List[str] = []

    if (STAGE_ROOT / ".github").exists():
        errs.append(".github/ directory forbidden in stage")

    # 1. Root README.md sync audit
    readme_p = STAGE_ROOT / "README.md"
    if not readme_p.is_file():
        errs.append("Missing synced root README.md")
    else:
        rm_txt = _check_ascii_lf(readme_p, errs)
        for req in (
            "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/",
            "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/yuma-scanner.html#sarif",
            "https://assets.hackquest.io/hackathons/projects/demoVideo/UNNbrVRaxb_lTiMeST9JX.mp4",
            "deck/verisubnet_v22_bittensor_judge_deck.pdf",
            "docs/media/fig_yuma_finney_128subnet_census_300dpi.png",
            "README_AUDIT_CLI.md",
            "README_PITCH_DECK.md",
            "README_TESTNET_ONCHAIN.md",
            "tools/verisubnet_testnet_onchain.py",
            "ec5d2976",
            "d73eca95",
            "4d72e981",
            "b1e7c4a5",
            "fa4123b2",
            "8,740,118",
            "specVersion=602",
            "live_testnet_netuid_registered = false",
            "live_mainnet_tao_claimed = false",
            "fabricated_tx_hashes = 0",
        ):
            if req not in rm_txt:
                errs.append(f"README.md missing required V2.4 quickstart token: {req}")

    # 2. Strict-CSP docs/_headers pin (251686cb...)
    headers_p = STAGE_ROOT / "docs" / "_headers"
    if not headers_p.is_file():
        errs.append("Missing docs/_headers")
    else:
        hdr_txt = _check_ascii_lf(headers_p, errs)
        if EXPECTED_HEADERS_CSP not in hdr_txt:
            errs.append("docs/_headers missing exact Strict-CSP header")
        if sha256_file(headers_p) != EXPECTED_HEADERS_SHA256:
            errs.append(f"docs/_headers SHA mismatch: {sha256_file(headers_p)} != {EXPECTED_HEADERS_SHA256}")

    # 3. Audit BOTH HTML pages + JS controllers + crypto lib + CSS
    idx_meta = _audit_html_page(STAGE_ROOT / "docs" / "index.html", STAGE_ROOT / "docs" / "explorer-app.js", errs)
    scan_meta = _audit_html_page(STAGE_ROOT / "docs" / "yuma-scanner.html", STAGE_ROOT / "docs" / "yuma-scanner-app.js", errs)
    crypto_txt = _check_ascii_lf(STAGE_ROOT / "docs" / "lib" / "verisubnet-crypto.js", errs)
    for label, pat in UNSAFE_JS_PATTERNS:
        if pat.search(crypto_txt):
            errs.append(f"docs/lib/verisubnet-crypto.js: forbidden sink '{label}'")
    _check_ascii_lf(STAGE_ROOT / "docs" / "styles.css", errs)
    _check_ascii_lf(STAGE_ROOT / "docs" / "favicon.svg", errs)
    _check_ascii_lf(STAGE_ROOT / "docs" / ".nojekyll", errs)

    # 4. Zero internal swarm/sandbox/shorthand jargon across ALL public files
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
    jargon_hits: List[str] = []
    for p in public_text_files:
        if p.is_file():
            txt = p.read_text(encoding="ascii", errors="replace")
            matches = PUBLIC_FORBIDDEN_JARGON_RE.findall(txt)
            if matches:
                jargon_hits.append(f"{p.relative_to(STAGE_ROOT)}: {sorted(set(matches))}")
    if jargon_hits:
        errs.append("Internal swarm/sandbox jargon detected in public files: " + "; ".join(jargon_hits))

    # 5. Verbatim PNG, LICENSE & portal data JSON pins
    fig_p = STAGE_ROOT / "docs" / "media" / "fig_yuma_finney_128subnet_census_300dpi.png"
    fig_sha = ""
    fig_dims = (0, 0)
    if not fig_p.is_file():
        errs.append("Missing docs/media/fig_yuma_finney_128subnet_census_300dpi.png")
    else:
        fig_sha = sha256_file(fig_p)
        if fig_sha != EXPECTED_FIGURE_PNG_SHA256:
            errs.append(f"300-DPI Figure PNG SHA mismatch: {fig_sha}")
        fig_dims = _check_png_dimensions(fig_p)
        if fig_dims != (3600, 2100):
            errs.append(f"Unexpected PNG dims: {fig_dims}")

    lic_p = STAGE_ROOT / "LICENSE"
    if not lic_p.is_file() or sha256_file(lic_p) != EXPECTED_LICENSE_SHA256:
        errs.append("LICENSE missing or SHA-256 mismatch")

    data_p = STAGE_ROOT / "docs" / "data" / "v23_portal_data.json"
    data_sha = ""
    if not data_p.is_file():
        errs.append("Missing docs/data/v23_portal_data.json")
    else:
        raw_data = data_p.read_bytes()
        data_sha = hashlib.sha256(raw_data).hexdigest()
        if data_sha != EXPECTED_DATA_JSON_SHA256:
            errs.append(f"v23_portal_data.json SHA mismatch: {data_sha}")
        try:
            parsed = parse_strict_ascii_json_bytes(raw_data, label="v23_portal_data.json")
            ok_data, d_errs = verify_portal_data_invariants(parsed)
            if not ok_data:
                errs.extend(d_errs)
        except ValueError as exc:
            errs.append(str(exc))

    # 6. SHA256SUMS.txt verification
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
                entries[parts[1]] = parts[0]
            actual_files = sorted(
                str(p.relative_to(STAGE_ROOT)).replace("\\", "/")
                for p in STAGE_ROOT.rglob("*")
                if p.is_file() and p.name != "SHA256SUMS.txt" and "__pycache__" not in p.parts
            )
            if sorted(entries.keys()) != actual_files:
                errs.append(f"SHA256SUMS.txt file list mismatch: manifest={len(entries)} vs disk={len(actual_files)}")
            for rel, exp_h in entries.items():
                fp = STAGE_ROOT / rel
                if not fp.is_file():
                    errs.append(f"SHA256SUMS entry missing on disk: {rel}")
                elif sha256_file(fp) != exp_h:
                    errs.append(f"SHA256 mismatch for {rel}")
                else:
                    sums_verified += 1

    report = {
        "status": "VERISUBNET_V24_README_AND_PAGES_SYNC_VERIFIED" if not errs else "VERIFICATION_FAILED",
        "errors": errs,
        "index_audit": idx_meta,
        "yuma_scanner_audit": scan_meta,
        "headers_sha256": sha256_file(headers_p) if headers_p.is_file() else "",
        "figure_png_sha256": fig_sha,
        "figure_png_dims": list(fig_dims),
        "data_json_sha256": data_sha,
        "sarif_v210_sha256": EXPECTED_SARIF_V210_SHA256,
        "deck_pdf_sha256": EXPECTED_DECK_PDF_SHA256,
        "sha256sums_verified_count": sums_verified,
        "public_jargon_hits": len(jargon_hits),
    }
    return len(errs) == 0, report


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="VeriSubnet V2.4 README & Pages Sync Offline Auditor")
    parser.add_argument("--skip-sums", action="store_true", help="Skip SHA256SUMS.txt verification before sealing")
    parser.add_argument("--out-json", default="", help="Optional safe external output JSON receipt path")
    args = parser.parse_args(argv)

    try:
        out_p: Optional[Path] = (
            validate_safe_out_path(args.out_json, forbidden_roots=[STAGE_ROOT]) if args.out_json else None
        )
        ok, report = verify_stage(check_sums=not args.skip_sums)
        if out_p is not None:
            atomic_write_ascii_json(out_p, report)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if ok else 2
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
