#!/usr/bin/env python3
"""Pure-Vector 300-DPI Figures (2x 3600x2100 PNG) & 10-Slide 0-Raster Vector PDF Deck Generator
for VeriSubnet V7.0.0 (150-Rule Real-API Bittensor SDK & Finney Invariant Auditor).

Zero embedded rasters in PDF (1440x810pt, 5/5 clickable /URIs), exact 300-DPI pHYs [11811,11811,1]
PNG figures mirrored bit-exact in media/ and docs/media/, strict try/finally browser profile cleanup,
and 0o644 permissions on all generated outputs and --out-json files.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import html
import json
import os
import re
import shutil
import struct
import tempfile
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

STAGE_ROOT = Path(__file__).resolve().parent.parent
if str(STAGE_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(STAGE_ROOT / "scripts"))

from build_v70_pages_data import (  # noqa: E402
    LIVE_CORE_COMMIT,
    LIVE_PAGES_BASELINE_COMMIT,
    check_safe_tmpdir_env,
    check_zero_paid_gpu_env,
    load_strict_json,
    sha256_file,
    validate_safe_input_path,
    validate_safe_out_path,
    write_text_0644,
)

PPM_300DPI = 11811
FIG1_NAME = "fig1_verisubnet_v70_150rule_real_api_1071ktao_300dpi.png"
FIG2_NAME = "fig2_verisubnet_v70_25probes_829f_25patch_300dpi.png"
DECK_PDF_NAME = "verisubnet_v70_bittensor_hackathon_deck.pdf"

FORBIDDEN_PUBLIC_JARGON: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("internal_d_drive", re.compile(r"[A-Za-z]:\\Bounty", re.IGNORECASE)),
    ("internal_opt_vps", re.compile("/o" + "pt/" + "bounty_vps", re.IGNORECASE)),
    ("internal_roster", re.compile(r"\b(t1-apex|t3-judge-v2|t4-design-ops|t4-sec-open|t4-sec-b)\b")),
    ("forbidden_tz", re.compile(r"\b(ICT|PST|PDT)\b")),
    ("pending_tok", re.compile("PEND" + "ING_VS70_")),
)


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def scan_public_jargon(text: str) -> List[str]:
    hits: List[str] = []
    for name, pat in FORBIDDEN_PUBLIC_JARGON:
        if pat.search(text):
            hits.append(name)
    return hits


def _find_chrome_bin() -> Optional[str]:
    for cand in (
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")


def _isolated_browser_env(prof_dir: Path) -> Dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = str(prof_dir)
    env["XDG_CONFIG_HOME"] = str(prof_dir / "xdg_cfg")
    env["XDG_CACHE_HOME"] = str(prof_dir / "xdg_cache")
    env["XDG_RUNTIME_DIR"] = str(prof_dir / "xdg_rt")
    for sub in ("xdg_cfg", "xdg_cache", "xdg_rt"):
        (prof_dir / sub).mkdir(parents=True, exist_ok=True)
    return env


def inject_png_phys_300dpi(png_bytes: bytes) -> bytes:
    sig = b"\x89PNG\r\n\x1a\n"
    if not png_bytes.startswith(sig):
        raise ValueError("Invalid PNG header")
    out = bytearray(sig)
    pos = 8
    inserted = False
    phys_data = struct.pack(">IIB", PPM_300DPI, PPM_300DPI, 1)
    phys_crc = zlib.crc32(b"pHYs" + phys_data) & 0xFFFFFFFF
    phys_chunk = struct.pack(">I", 9) + b"pHYs" + phys_data + struct.pack(">I", phys_crc)
    while pos + 12 <= len(png_bytes):
        length = struct.unpack(">I", png_bytes[pos : pos + 4])[0]
        ctype = png_bytes[pos + 4 : pos + 8]
        chunk_end = pos + 12 + length
        chunk = png_bytes[pos:chunk_end]
        if ctype == b"pHYs":
            pos = chunk_end
            continue
        out.extend(chunk)
        if ctype == b"IHDR" and not inserted:
            out.extend(phys_chunk)
            inserted = True
        pos = chunk_end
    return bytes(out)


def _fmt_tao(rao_str: str) -> str:
    return f"{int(rao_str) / 1e9:,.2f} TAO"


def build_emblem_svg() -> str:
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 260 270" width="246" height="256">'
        "<defs>"
        '<linearGradient id="vsGrad70" x1="0%" y1="0%" x2="100%" y2="100%">'
        '<stop offset="0%" stop-color="#10B981"/>'
        '<stop offset="50%" stop-color="#38BDF8"/>'
        '<stop offset="100%" stop-color="#A855F7"/>'
        "</linearGradient>"
        "</defs>"
        '<polygon points="130,12 234,70 234,186 130,244 26,186 26,70" fill="#0B1324" stroke="url(#vsGrad70)" stroke-width="5"/>'
        '<polygon points="130,32 214,79 214,177 130,224 46,177 46,79" fill="#101C34" stroke="#223659" stroke-width="2"/>'
        '<circle cx="90" cy="112" r="9" fill="#10B981"/>'
        '<circle cx="170" cy="112" r="9" fill="#38BDF8"/>'
        '<circle cx="130" cy="72" r="9" fill="#A855F7"/>'
        '<circle cx="130" cy="126" r="7.5" fill="#F59E0B"/>'
        '<line x1="90" y1="112" x2="130" y2="72" stroke="#38BDF8" stroke-width="3.0"/>'
        '<line x1="130" y1="72" x2="170" y2="112" stroke="#10B981" stroke-width="3.0"/>'
        '<line x1="90" y1="112" x2="130" y2="126" stroke="#A855F7" stroke-width="2.6"/>'
        '<line x1="170" y1="112" x2="130" y2="126" stroke="#F59E0B" stroke-width="2.6"/>'
        '<rect x="64" y="144" width="132" height="30" rx="15" fill="#0D2923" stroke="#10B981" stroke-width="1.8"/>'
        '<text x="130" y="164" text-anchor="middle" fill="#6EE7B7" font-family="ui-monospace, monospace" font-size="13.2" font-weight="800">V7.0.0 &middot; 150R</text>'
        '<text x="130" y="194" text-anchor="middle" fill="#94A3B8" font-family="Inter, Arial, sans-serif" font-size="9.6" font-weight="800">REAL-API SDK</text>'
        "</svg>"
    )


def build_fig1_svg(data: Dict[str, Any], width: int = 1200, height: int = 700) -> str:
    """Figure 1: 150-Rule Real-API Audit, 5 Domains (K..O, 1,071,947.09 TAO -> 0) & Top Finney Subnets."""
    s7 = data["v70_summary"]
    snap = data["finney_snapshot_t1"]
    domains = data["v70_domains"]
    sarif = data["sarif"]
    pins = data["pins"]

    max_dom_rao = max(int(d["unguarded_exposure_rao"]) for d in domains)
    top_subs = sorted(s7["per_subnet"], key=lambda x: (-x["v70_alert_count"], -int(x["v70_exposed_rao"]), x["netuid"]))[:8]
    max_sub_alerts = max(x["v70_alert_count"] for x in top_subs) + 2

    parts: List[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 700" width="{width}" height="{height}">',
        "<defs>",
        '<linearGradient id="v7Bg1" x1="0%" y1="0%" x2="100%" y2="100%">',
        '<stop offset="0%" stop-color="#091020"/><stop offset="100%" stop-color="#050914"/></linearGradient>',
        '<linearGradient id="v7Hdr1" x1="0%" y1="0%" x2="100%" y2="0%">',
        '<stop offset="0%" stop-color="#10B981"/><stop offset="50%" stop-color="#38BDF8"/><stop offset="100%" stop-color="#A855F7"/></linearGradient>',
        "</defs>",
        '<rect x="0" y="0" width="1200" height="700" fill="url(#v7Bg1)"/>',
        '<rect x="0" y="0" width="1200" height="4" fill="url(#v7Hdr1)"/>',
        '<text x="34" y="40" fill="#F8FAFC" font-family="Inter, Arial, sans-serif" font-size="17.8" font-weight="800">VeriSubnet V7.0.0 -- 150-Rule Real-API Bittensor SDK &amp; 1,071,947.09 TAO Defense</text>',
        f'<text x="34" y="62" fill="#94A3B8" font-family="Inter, Arial, sans-serif" font-size="11.8">Finney #{snap["t0_block_number"]:,} -&gt; #{snap["block_number"]:,} ({snap["blocks_elapsed"]:,} blocks) | 25/25 Distinct Protocol Probes | 100 Block Reasons | 0 Synthetic Tokens | LIVE Core {LIVE_CORE_COMMIT[:8]}</text>',
    ]

    kpis = [
        (34, "#10B981", "25/25 PROTOCOL PROBES", "1,071,947.09 TAO -> 0", "1,600/1,600 blocked | 400/400 live (0 FP)"),
        (320, "#38BDF8", "UNIFIED SARIF 2.1.0", f'{sarif["rule_catalog_count"]}R / {sarif["total_findings"]}F', "590 CRIT / 223 HIGH / 16 MOD | SN61=0"),
        (606, "#A855F7", "REAL-API AST + PROV", "25/25 4-Bit | 0 Synth", "metagraph.sync, dendrite, SSRF, Epistula"),
        (892, "#F59E0B", "PATCH & CORE TESTS", "25 -> 0 | 296/296", "float64 1->0 rao fix | 78-mode action.yml"),
    ]
    for kx, kcol, klbl, kval, ksub in kpis:
        parts.append(f'<rect x="{kx}" y="78" width="274" height="76" rx="10" fill="#0E172A" stroke="{kcol}" stroke-width="1.3"/>')
        parts.append(f'<text x="{kx + 14}" y="98" fill="#94A3B8" font-family="Inter, Arial, sans-serif" font-size="10.0" font-weight="800">{klbl}</text>')
        parts.append(f'<text x="{kx + 14}" y="126" fill="{kcol}" font-family="Inter, Arial, sans-serif" font-size="20.2" font-weight="900">{_esc(kval)}</text>')
        parts.append(f'<text x="{kx + 14}" y="144" fill="#CBD5E1" font-family="Inter, Arial, sans-serif" font-size="9.8">{_esc(ksub)}</text>')

    # Left Panel A: 5 Real-API Domains (K..O) Distinct Rule-Grounded Exposure Cut
    parts.append('<rect x="34" y="170" width="560" height="460" rx="12" fill="#0E172A" stroke="#243658" stroke-width="1.2"/>')
    parts.append('<text x="52" y="196" fill="#F8FAFC" font-family="Inter, Arial, sans-serif" font-size="14.4" font-weight="800">A. 5 Real-API Bittensor SDK Domains (K..O | 1,071,947.09 TAO)</text>')
    parts.append('<text x="52" y="214" fill="#94A3B8" font-family="Inter, Arial, sans-serif" font-size="10.6">25/25 distinct rule exposures | 100 distinct block reasons | 0 rao guarded &amp; 0 rao drift</text>')

    dom_colors = ["#10B981", "#38BDF8", "#A855F7", "#F59E0B", "#EC4899"]
    lbar_x = 52
    lbar_max_w = 345
    for idx, d in enumerate(domains):
        y = 236 + idx * 62
        rao = int(d["unguarded_exposure_rao"])
        w = max(14.0, (rao / float(max_dom_rao)) * lbar_max_w)
        col = dom_colors[idx % len(dom_colors)]
        parts.append(f'<text x="52" y="{y + 12}" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="12.0" font-weight="700">{_esc(d["short_name"])} ({_esc(d["rules_range"])})</text>')
        parts.append(f'<rect x="{lbar_x}" y="{y + 20}" width="{lbar_max_w}" height="16" rx="4" fill="#16233E"/>')
        parts.append(f'<rect x="{lbar_x}" y="{y + 20}" width="{w:.1f}" height="16" rx="4" fill="{col}"/>')
        parts.append(f'<text x="{lbar_x + lbar_max_w + 10}" y="{y + 32}" fill="#F8FAFC" font-family="ui-monospace, monospace" font-size="10.6" font-weight="800">{rao / 1e9:,.2f} TAO -&gt; 0</text>')
        parts.append(f'<text x="52" y="{y + 50}" fill="#94A3B8" font-family="Inter, Arial, sans-serif" font-size="9.6">{d["attacks_blocked"]}/320 blocked | {d["compliant_accepted"]}/80 ok | {d["distinct_block_reasons"]} reasons | {d["finney_alerts"]} Finney hits</text>')

    parts.append('<rect x="52" y="556" width="524" height="58" rx="8" fill="#091020" stroke="#10B981" stroke-width="1"/>')
    parts.append('<text x="68" y="578" fill="#10B981" font-family="Inter, Arial, sans-serif" font-size="11.0" font-weight="800">Zero Synthetic Gimmick Gate: 0 synthetic tokens | 6/6 Wild Bittensor Snippets Caught</text>')
    parts.append('<text x="68" y="598" fill="#CBD5E1" font-family="Inter, Arial, sans-serif" font-size="10.0">Real SDK: subtensor.add_stake, metagraph.sync, dendrite.forward/query, Epistula, 0x0805</text>')

    # Right Panel B: Top 8 Finney Subnets by V7.0 Alerts + Clean SN61 Benchmark
    parts.append('<rect x="610" y="170" width="556" height="460" rx="12" fill="#0E172A" stroke="#243658" stroke-width="1.2"/>')
    parts.append('<text x="628" y="196" fill="#F8FAFC" font-family="Inter, Arial, sans-serif" font-size="14.4" font-weight="800">B. Finney #9,803,883 Flagship Exposure (179 V7.0 Alerts)</text>')
    parts.append('<text x="628" y="214" fill="#94A3B8" font-family="Inter, Arial, sans-serif" font-size="10.6">15/16 pools flagged (131 CRIT / 48 HIGH) | SN61 RedTeam = 0 V7.0 alerts (CLEAN)</text>')

    rbar_x = 776
    rbar_max_w = 210
    for idx, s in enumerate(top_subs):
        y = 232 + idx * 38
        cnt = int(s["v70_alert_count"])
        w = max(10.0, (cnt / float(max_sub_alerts)) * rbar_max_w)
        col = "#EF4444" if cnt >= 13 else "#38BDF8"
        parts.append(f'<text x="628" y="{y + 15}" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="11.6" font-weight="700">SN{s["netuid"]} {_esc(s["name"][:12])}</text>')
        parts.append(f'<text x="628" y="{y + 28}" fill="#64748B" font-family="ui-monospace, monospace" font-size="9.0">u16 drift={s["u16_quant_drift"]} | {int(s["tao_pool_rao"])/1e9:,.0f} TAO</text>')
        parts.append(f'<rect x="{rbar_x}" y="{y + 5}" width="{rbar_max_w}" height="15" rx="4" fill="#16233E"/>')
        parts.append(f'<rect x="{rbar_x}" y="{y + 5}" width="{w:.1f}" height="15" rx="4" fill="{col}"/>')
        parts.append(f'<text x="{rbar_x + rbar_max_w + 10}" y="{y + 17}" fill="#F8FAFC" font-family="ui-monospace, monospace" font-size="10.4" font-weight="800">{cnt} V7.0 alerts</text>')

    parts.append('<rect x="628" y="556" width="520" height="58" rx="8" fill="#091020" stroke="#38BDF8" stroke-width="1"/>')
    parts.append('<text x="644" y="578" fill="#7DD3FC" font-family="Inter, Arial, sans-serif" font-size="11.0" font-weight="800">Clean Control &amp; Ecosystem Census: SN61 RedTeam = 0 New V7.0 Findings</text>')
    parts.append(f'<text x="644" y="598" fill="#CBD5E1" font-family="Inter, Arial, sans-serif" font-size="10.0">128-subnet census: {snap["nakamoto_50_eq_1_subnets"]}/128 Nakamoto50=1 | 16/16 pools float64 k overflow checked</text>')

    parts.append('<rect x="34" y="646" width="1132" height="38" rx="8" fill="#0B1325" stroke="#1E3050" stroke-width="1"/>')
    parts.append(
        f'<text x="600" y="669" text-anchor="middle" fill="#CBD5E1" font-family="Inter, Arial, sans-serif" font-size="10.2">LOCAL_SIMULATION_BENCHMARK | LIVE Core {LIVE_CORE_COMMIT[:8]} | Core SHA {pins["v70_150rule_real_api_core_sha256"][:16]}... | claimed_zero_days=0 | fabricated_tx_hashes=0</text>'
    )
    parts.append("</svg>")
    return "\n".join(parts)


def build_fig2_svg(data: Dict[str, Any], width: int = 1200, height: int = 700) -> str:
    """Figure 2: 8 -> 150 Rule / 829 Finding SARIF Growth, 25 -> 0 Float64 Patch, 78-Mode CI & Honest Scope."""
    sarif = data["sarif"]
    afx = data["v70_subnet_autofix"]
    proj = data["project"]
    act = data["action_ci"]
    pins = data["pins"]

    parts: List[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 700" width="{width}" height="{height}">',
        "<defs>",
        '<linearGradient id="v7Bg2" x1="0%" y1="0%" x2="100%" y2="100%">',
        '<stop offset="0%" stop-color="#091020"/><stop offset="100%" stop-color="#050914"/></linearGradient>',
        '<linearGradient id="v7Hdr2" x1="0%" y1="0%" x2="100%" y2="0%">',
        '<stop offset="0%" stop-color="#A855F7"/><stop offset="50%" stop-color="#38BDF8"/><stop offset="100%" stop-color="#10B981"/></linearGradient>',
        "</defs>",
        '<rect x="0" y="0" width="1200" height="700" fill="url(#v7Bg2)"/>',
        '<rect x="0" y="0" width="1200" height="4" fill="url(#v7Hdr2)"/>',
        '<text x="34" y="40" fill="#F8FAFC" font-family="Inter, Arial, sans-serif" font-size="17.8" font-weight="800">VeriSubnet V7.0.0 -- 150-Rule / 829-Finding SARIF Growth, 25 -&gt; 0 Float64 Patch &amp; 78-Mode CI</text>',
        f'<text x="34" y="62" fill="#94A3B8" font-family="Inter, Arial, sans-serif" font-size="11.6">296/296 Cumulative Core Tests (19/19 Suites) | 25/25 3-Hop codeFlows[] | float64 1 rao -&gt; 0 rao Patch | 0 Cross-Overlap | LIVE Core {LIVE_CORE_COMMIT[:8]}</text>',
    ]

    # Quadrant A: Cumulative Rule & SARIF Finding Growth (v2.6 -> v7.0)
    parts.append('<rect x="34" y="80" width="560" height="278" rx="12" fill="#0E172A" stroke="#243658" stroke-width="1.2"/>')
    parts.append('<text x="52" y="106" fill="#F8FAFC" font-family="Inter, Arial, sans-serif" font-size="14.4" font-weight="800">A. 150-Rule / 829-Finding OASIS SARIF 2.1.0 Progression</text>')
    parts.append('<text x="52" y="124" fill="#94A3B8" font-family="Inter, Arial, sans-serif" font-size="10.8">Pure Python 3 stdlib (0 third-party deps) | 590 CRIT / 223 HIGH / 16 MOD / 0 LOW</text>')

    bars = [
        ("v2.6", 8, "30F", "#64748B"),
        ("v3.0", 22, "79F", "#38BDF8"),
        ("v3.4", 42, "164F", "#818CF8"),
        ("v3.8", 62, "273F", "#A855F7"),
        ("v4.1", 77, "365F", "#C084FC"),
        ("v5.0", 100, "500F", "#38BDF8"),
        ("v6.0", 125, "650F", "#34D399"),
        ("v7.0", 150, "829F", "#10B981"),
    ]
    for idx, (lbl, val, flbl, col) in enumerate(bars):
        bx = 56 + idx * 65
        bh = int((val / 150.0) * 148)
        by = 304 - bh
        parts.append(f'<rect x="{bx}" y="{by}" width="42" height="{bh}" rx="5" fill="{col}"/>')
        parts.append(f'<text x="{bx + 21}" y="{by - 6}" text-anchor="middle" fill="#F8FAFC" font-family="ui-monospace, monospace" font-size="10.2" font-weight="800">{val}R</text>')
        parts.append(f'<text x="{bx + 21}" y="322" text-anchor="middle" fill="#CBD5E1" font-family="Inter, Arial, sans-serif" font-size="10.0" font-weight="700">{lbl}</text>')
        parts.append(f'<text x="{bx + 21}" y="336" text-anchor="middle" fill="#64748B" font-family="ui-monospace, monospace" font-size="9.0">{flbl}</text>')

    # Quadrant B: 25 -> 0 Real GNU patch -p1 & Float64 1 rao -> 0 rao Proof
    parts.append('<rect x="610" y="80" width="556" height="278" rx="12" fill="#0E172A" stroke="#10B981" stroke-width="1.3"/>')
    parts.append('<text x="628" y="106" fill="#10B981" font-family="Inter, Arial, sans-serif" font-size="14.4" font-weight="800">B. Real GNU patch -p1 (25 -&gt; 0) &amp; Float64 1 -&gt; 0 rao Fix</text>')
    parts.append(f'<text x="628" y="124" fill="#94A3B8" font-family="Inter, Arial, sans-serif" font-size="10.6">5 sink files / 8 hunks ({afx["patch_sha256"][:12]}...) | 25/25 3-hop codeFlows[] | safe_subnet_v70 = 0 FP</text>')

    sink_rows = [
        ("Domain K", "sinks/domain_k_staking_dtao_sinks.py", "5 -> 0"),
        ("Domain L", "sinks/domain_l_yuma_weights_sinks.py", "5 -> 0"),
        ("Domain M", "sinks/domain_m_lifecycle_proxy_sinks.py", "5 -> 0"),
        ("Domain N", "sinks/domain_n_axon_epistula_sinks.py", "5 -> 0"),
        ("Domain O", "sinks/domain_o_evm_math_sinks.py (1->0 rao)", "5 -> 0"),
    ]
    for idx, (dk, sf, delta) in enumerate(sink_rows):
        ry = 140 + idx * 36
        parts.append(f'<rect x="628" y="{ry}" width="78" height="26" rx="6" fill="#13233F" stroke="#38BDF8" stroke-width="1"/>')
        parts.append(f'<text x="667" y="{ry + 17}" text-anchor="middle" fill="#7DD3FC" font-family="ui-monospace, monospace" font-size="9.8" font-weight="800">{dk}</text>')
        parts.append(f'<text x="716" y="{ry + 17}" fill="#E2E8F0" font-family="ui-monospace, monospace" font-size="9.4">{_esc(sf)}</text>')
        parts.append(f'<rect x="1056" y="{ry}" width="92" height="26" rx="6" fill="#0D2923" stroke="#10B981" stroke-width="1"/>')
        parts.append(f'<text x="1102" y="{ry + 17}" text-anchor="middle" fill="#6EE7B7" font-family="ui-monospace, monospace" font-size="9.8" font-weight="800">{delta} PASS</text>')

    parts.append('<rect x="628" y="322" width="520" height="26" rx="6" fill="#091020" stroke="#10B981" stroke-width="1"/>')
    parts.append('<text x="888" y="339" text-anchor="middle" fill="#6EE7B7" font-family="ui-monospace, monospace" font-size="9.4" font-weight="700">Float64 bypass locked: float_ast_hazard blocks PROV_FULL_MASK even with 4 markers</text>')

    # Quadrant C: Offline Verification Matrix & Zero-Injection CI
    parts.append('<rect x="34" y="374" width="560" height="256" rx="12" fill="#0E172A" stroke="#243658" stroke-width="1.2"/>')
    parts.append('<text x="52" y="400" fill="#F8FAFC" font-family="Inter, Arial, sans-serif" font-size="14.4" font-weight="800">C. Airgapped 2-Pass Verification &amp; Zero-Injection CI Gate</text>')
    parts.append('<text x="52" y="418" fill="#94A3B8" font-family="Inter, Arial, sans-serif" font-size="10.8">RO-nobody bwrap (--unshare-net, -O -B -W error) | 0 skips | 0 warnings | 0 cross-overlap</text>')

    tiles = [
        ("Cumulative Core Tests", f'{proj["cumulative_core_tests"]} / {proj["cumulative_core_tests"]} PASS', "19/19 suites (v2.6..v7.0)", "#10B981"),
        ("Composite Action CI", f'{act["modes_count"]} Modes / {act["sarif_versions_count"]} Ver', "100% env:-only (0 eval)", "#38BDF8"),
        ("Protocol Guard Probes", "25 / 25 Distinct", "100 block reasons | 0 FP", "#A855F7"),
        ("Preserved Upstream", "350 / 350 Exact", "v2.6..v6.0 bit-identical", "#F59E0B"),
    ]
    for idx, (tt, tv, ts, tcol) in enumerate(tiles):
        cx = 52 + (idx % 2) * 268
        cy = 434 + (idx // 2) * 92
        parts.append(f'<rect x="{cx}" y="{cy}" width="256" height="80" rx="8" fill="#091020" stroke="{tcol}" stroke-width="1.2"/>')
        parts.append(f'<text x="{cx + 14}" y="{cy + 22}" fill="#94A3B8" font-family="Inter, Arial, sans-serif" font-size="10.2" font-weight="800">{tt}</text>')
        parts.append(f'<text x="{cx + 14}" y="{cy + 48}" fill="{tcol}" font-family="ui-monospace, monospace" font-size="16.8" font-weight="900">{tv}</text>')
        parts.append(f'<text x="{cx + 14}" y="{cy + 67}" fill="#CBD5E1" font-family="Inter, Arial, sans-serif" font-size="10.0">{ts}</text>')

    # Quadrant D: Explicit Honest Scope & Cryptographic Anchors
    parts.append('<rect x="610" y="374" width="556" height="256" rx="12" fill="#0E172A" stroke="#243658" stroke-width="1.2"/>')
    parts.append('<text x="628" y="400" fill="#F8FAFC" font-family="Inter, Arial, sans-serif" font-size="14.4" font-weight="800">D. Cryptographic Provenance &amp; Honest Scope Disclosure</text>')
    parts.append('<text x="628" y="418" fill="#94A3B8" font-family="Inter, Arial, sans-serif" font-size="10.8">50 pinned upstream SHA-256 digests | Pure-JS RFC-6962 &amp; BigInt Yuma in browser</text>')

    parts.append('<rect x="628" y="434" width="520" height="84" rx="8" fill="#091020" stroke="#10B981" stroke-width="1.1"/>')
    parts.append('<text x="644" y="456" fill="#10B981" font-family="Inter, Arial, sans-serif" font-size="11.2" font-weight="800">Synchronized V7.0.0 Core &amp; Pages Custody (Zero Overlay Collisions)</text>')
    parts.append(f'<text x="644" y="476" fill="#CBD5E1" font-family="ui-monospace, monospace" font-size="9.5">- LIVE Core {LIVE_CORE_COMMIT[:8]} (397f) | SHA256SUMS {pins["v70_core_sha256sums_sha256"][:16]}...</text>')
    parts.append(f'<text x="644" y="496" fill="#7DD3FC" font-family="ui-monospace, monospace" font-size="9.5">- SARIF 150R {pins["v70_finney_150rule_sarif_sha256"][:16]}... | action.yml {pins["v70_action_yml_sha256"][:16]}...</text>')

    parts.append('<rect x="628" y="530" width="520" height="84" rx="8" fill="#1A140B" stroke="#F59E0B" stroke-width="1.1"/>')
    parts.append('<text x="644" y="552" fill="#FDE68A" font-family="Inter, Arial, sans-serif" font-size="11.2" font-weight="800">Explicit Honest Scope: LOCAL_SIMULATION_BENCHMARK</text>')
    parts.append('<text x="644" y="572" fill="#E2E8F0" font-family="ui-monospace, monospace" font-size="9.5">testnet_deployed = false | live_mainnet_tao_claimed = false</text>')
    parts.append('<text x="644" y="592" fill="#E2E8F0" font-family="ui-monospace, monospace" font-size="9.5">claimed_zero_days = 0 | fabricated_tx_hashes = 0 | paid_gpu_usd = $0.00</text>')

    parts.append('<rect x="34" y="646" width="1132" height="38" rx="8" fill="#0B1325" stroke="#1E3050" stroke-width="1"/>')
    parts.append(
        f'<text x="600" y="669" text-anchor="middle" fill="#CBD5E1" font-family="Inter, Arial, sans-serif" font-size="10.2">VeriSubnet V7.0.0 (MIT) | Prior Pages {LIVE_PAGES_BASELINE_COMMIT[:8]} | 25/25 Real-API Probes | 150R / 829F SARIF | Author: Nguyen Quang Huy</text>'
    )
    parts.append("</svg>")
    return "\n".join(parts)


SLIDE10_PINS: List[Tuple[str, str, str]] = [
    ("benchmarks/verisubnet_v70_150rule_real_api_report.json", "v70_150rule_real_api_report_sha256", "25/25 distinct probes (1,071,947.09 TAO -> 0, 100 reasons)"),
    ("benchmarks/verisubnet_v70_finney_150rule_code_scanning.sarif.json", "v70_finney_150rule_sarif_sha256", "Unified 150-rule / 829-finding OASIS SARIF v2.1.0"),
    ("benchmarks/verisubnet_v70_subnet_autofix_150rule.sarif.json", "v70_subnet_autofix_sarif_sha256", "25/25 3-hop codeFlows[] + machine-applicable fixes[]"),
    ("benchmarks/verisubnet_v70_subnet_autofix.patch", "v70_subnet_autofix_patch_sha256", "Real GNU patch -p1 (25 -> 0, float64 1 -> 0 rao fix)"),
    ("tools/verisubnet_v70_real_api_auditor.py", "v70_auditor_tool_sha256", "25-rule protocol guard probes (1,600/1,600 blocked, 0 FP)"),
    ("tools/verisubnet_v70_real_api_scanner.py", "v70_scanner_tool_sha256", "Real Bittensor SDK AST + 4-bit GuardProvenance scanner"),
    ("tools/verisubnet_v70_real_api_specs.py", "v70_specs_tool_sha256", "25 V7.0 real-API rule specs (0 synthetic tokens)"),
    ("tests/test_verisubnet_v70_real_api_bittensor_and_finney.py", "v70_test_suite_sha256", "18/18 V7.0 tests -> 296/296 cumulative offline suite"),
    ("action.yml", "v70_action_yml_sha256", "Zero-injection 78-mode / 20-SARIF-version CI Action"),
    ("SHA256SUMS.txt", "v70_core_sha256sums_sha256", "Canonical LC_ALL=C 396-file V7.0 Core custody ledger"),
]


def build_deck_html(data: Dict[str, Any]) -> str:
    proj = data["project"]
    s7 = data["v70_summary"]
    snap = data["finney_snapshot_t1"]
    domains = data["v70_domains"]
    afx = data["v70_subnet_autofix"]
    sarif = data["sarif"]
    act = data["action_ci"]
    pins = data["pins"]
    emblem = build_emblem_svg()
    fig1_inline = build_fig1_svg(data, width=1200, height=700)
    fig2_inline = build_fig2_svg(data, width=1200, height=700)

    dom_rows: List[str] = []
    for d in domains:
        dom_rows.append(
            "<tr>"
            f"<td><strong>{_esc(d['short_name'])}</strong><div class='subcell'>{_esc(d['rules_range'])}</div></td>"
            f"<td class='nw'><span class='tag ok'>{d['attacks_blocked']}/320 | {d['compliant_accepted']}/80</span></td>"
            f"<td class='nw'><strong>{int(d['unguarded_exposure_rao'])/1e9:,.2f} TAO -&gt; 0</strong></td>"
            f"<td class='nw'>{d['finney_alerts']} hits ({d['distinct_block_reasons']} reasons)</td>"
            f"<td>{_esc(d['focus'])}</td>"
            "</tr>"
        )

    total_finney_v70_exposed_rao = sum(int(s["v70_exposed_rao"]) for s in s7["per_subnet"])
    top6_subs = sorted(s7["per_subnet"], key=lambda x: (-x["v70_alert_count"], -int(x["v70_exposed_rao"]), x["netuid"]))[:6]
    sub_rows: List[str] = []
    for s in top6_subs:
        sub_rows.append(
            "<tr>"
            f"<td><strong>SN{s['netuid']} {_esc(s['name'])}</strong></td>"
            f"<td class='nw'>{int(s['tao_pool_rao'])/1e9:,.2f} TAO</td>"
            f"<td class='nw'>{int(s['v70_exposed_rao'])/1e9:,.2f} TAO -&gt; 0</td>"
            f"<td class='nw'>{s['u16_quant_drift']}</td>"
            f"<td class='nw'><strong>{s['v70_alert_count']}</strong> alerts</td>"
            "</tr>"
        )

    pin_rows: List[str] = []
    for rp, pk, role in SLIDE10_PINS:
        pin_rows.append(
            "<tr>"
            f"<td><code>{_esc(rp)}</code></td>"
            f"<td class='nw'><code>{_esc(pins[pk][:16])}...</code></td>"
            f"<td>{_esc(role)}</td>"
            "</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>VeriSubnet V7.0.0 -- HackQuest 2026 Bittensor Global Hackathon 10-Slide Pure-Vector Pitch Deck (150R / 829F)</title>
<style>
  @page {{ size: 1440pt 810pt; margin: 0; }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  html, body {{
    width: 1920px; background: #050914; color: #E2E8F0;
    font-family: Inter, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    -webkit-print-color-adjust: exact; print-color-adjust: exact;
  }}
  .slide {{
    width: 1920px; height: 1080px; position: relative; overflow: hidden;
    page-break-after: always; break-after: page; background: #070B16;
    padding: 20px 64px 16px; display: flex; flex-direction: column; justify-content: space-between;
  }}
  .slide:last-child {{ page-break-after: auto; break-after: auto; }}
  .topbar {{ position: absolute; top: 0; left: 0; right: 0; height: 6px; display: flex; }}
  .topbar span {{ flex: 1; height: 6px; display: block; }}
  .topbar .tb1 {{ background: #10B981; }}
  .topbar .tb2 {{ background: #38BDF8; }}
  .topbar .tb3 {{ background: #A855F7; }}
  .hdr {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 1px solid #223354; padding-bottom: 8px; }}
  .eyebrow {{ font-size: 13.4px; font-weight: 800; letter-spacing: 0.11em; text-transform: uppercase; color: #10B981; margin-bottom: 4px; }}
  h1 {{ font-size: 32.0px; font-weight: 900; color: #F8FAFC; line-height: 1.13; letter-spacing: -0.02em; }}
  h2 {{ font-size: 24.5px; font-weight: 850; color: #F8FAFC; line-height: 1.16; letter-spacing: -0.015em; }}
  h3 {{ font-size: 14.6px; font-weight: 800; color: #F8FAFC; margin-bottom: 6px; }}
  .subtitle {{ font-size: 14.2px; color: #94A3B8; margin-top: 8px; line-height: 1.42; }}
  .pill-row {{ display: flex; gap: 10px; flex-wrap: wrap; }}
  .pill {{ padding: 6px 13px; border-radius: 999px; font-size: 12.0px; font-weight: 800; border: 1.5px solid #10B981; background: #0D2724; color: #6EE7B7; white-space: nowrap; }}
  .pill.purple {{ border-color: #A855F7; background: #211438; color: #D8B4FE; }}
  .pill.cyan {{ border-color: #38BDF8; background: #10243C; color: #7DD3FC; }}
  .pill.amber {{ border-color: #F59E0B; background: #2A1E0D; color: #FDE68A; }}
  .pill.rose {{ border-color: #F43F5E; background: #2B121D; color: #FDA4AF; }}
  .body {{ flex: 1; min-height: 0; display: flex; flex-direction: column; justify-content: center; gap: 14px; padding: 6px 0; }}
  .hero-grid {{ display: grid; grid-template-columns: 1.38fr 0.62fr; gap: 44px; align-items: center; }}
  .kpi-grid-4 {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 18px; }}
  .kpi-grid-3 {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; }}
  .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 24px; }}
  .grid-60-40 {{ display: grid; grid-template-columns: 1.15fr 0.85fr; gap: 20px; }}
  .card {{ background: #101A30; border: 1.5px solid #263A60; border-radius: 16px; padding: 15px 19px; }}
  .card.compact {{ padding: 11px 16px; }}
  .card.teal {{ border-color: #10B981; }}
  .card.purple {{ border-color: #A855F7; }}
  .card.amber {{ border-color: #F59E0B; background: #1D160B; }}
  .card.rose {{ border-color: #F43F5E; }}
  .kpi-k {{ font-size: 12.2px; text-transform: uppercase; letter-spacing: 0.08em; color: #94A3B8; font-weight: 800; }}
  .kpi-v {{ font-size: 25.5px; font-weight: 900; color: #F8FAFC; margin: 5px 0 4px; }}
  .kpi-v.teal {{ color: #10B981; }}
  .kpi-v.cyan {{ color: #38BDF8; }}
  .kpi-v.purple {{ color: #C084FC; }}
  .kpi-s {{ font-size: 12.8px; color: #CBD5E1; line-height: 1.35; }}
  ul.clean {{ list-style: none; display: flex; flex-direction: column; gap: 9px; }}
  ul.clean li {{ font-size: 14.2px; color: #CBD5E1; line-height: 1.38; padding-left: 20px; position: relative; }}
  ul.clean li::before {{ content: ">"; position: absolute; left: 0; color: #10B981; font-weight: 900; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.4px; }}
  th {{ text-align: left; padding: 6px 10px; background: #0C1528; color: #94A3B8; font-size: 10.4px; text-transform: uppercase; letter-spacing: 0.06em; border-bottom: 1.5px solid #293F68; }}
  td {{ padding: 5.5px 10px; border-bottom: 1px solid #1C2B48; color: #E2E8F0; vertical-align: top; }}
  table.dense th {{ padding: 4.5px 8px; font-size: 9.8px; }}
  table.dense td {{ padding: 4.0px 8px; font-size: 10.4px; line-height: 1.22; }}
  td.nw {{ white-space: nowrap; }}
  .subcell {{ font-size: 10.6px; color: #94A3B8; margin-top: 2px; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 10.6px; color: #7DD3FC; }}
  pre {{ background: #080E1C; border: 1px solid #223557; border-radius: 12px; padding: 9px 12px; font-family: ui-monospace, monospace; font-size: 9.8px; line-height: 1.28; color: #E2E8F0; white-space: pre-wrap; overflow-wrap: anywhere; }}
  .tag {{ display: inline-block; padding: 2px 7px; border-radius: 6px; font-size: 9.6px; font-weight: 800; white-space: nowrap; }}
  .tag.ok {{ background: #0D2923; color: #6EE7B7; border: 1px solid #10B981; }}
  .link-row {{ display: flex; flex-wrap: wrap; gap: 9px; }}
  a.btn {{ display: inline-block; padding: 9px 13px; border-radius: 10px; font-size: 12.6px; font-weight: 800; text-decoration: none; color: #050811; background: #10B981; }}
  a.btn.cyan {{ background: #38BDF8; color: #050811; }}
  a.btn.purple {{ background: #A855F7; color: #F8FAFC; }}
  a.btn.ghost {{ background: #111D35; color: #E2E8F0; border: 1.5px solid #355080; }}
  .fig-stage {{ display: flex; justify-content: center; align-items: center; flex: 1; min-height: 0; overflow: hidden; }}
  .fig-stage svg {{ width: auto; height: 890px; max-width: 100%; border-radius: 14px; border: 1.5px solid #263B63; }}
  .ftr {{ display: flex; justify-content: space-between; align-items: center; border-top: 1px solid #1D2C49; padding-top: 6px; font-size: 12.0px; color: #94A3B8; }}
  .shield-box {{ display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 14px; }}
</style>
</head>
<body>

<!-- SLIDE 01: TITLE & HERO -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">HackQuest 2026 Bittensor Global Hackathon ($17,000 USDC / Track 1 $11,000 USDC)</div>
      <div class="pill-row">
        <span class="pill">VeriSubnet V7.0.0 LIVE Core ({LIVE_CORE_COMMIT[:8]})</span>
        <span class="pill cyan">150 Rules &middot; 829 Finney Findings</span>
        <span class="pill purple">1,071,947.09 TAO -&gt; 0 (25 Probes)</span>
        <span class="pill amber">296/296 Tests &middot; 0 Synthetic Tokens</span>
      </div>
    </div>
    <div style="text-align:right; color:#94A3B8; font-size:15px;">
      <strong style="color:#F8FAFC;">Nguyen Quang Huy</strong><br>Zero-Dependency Bittensor Subnet Security
    </div>
  </div>
  <div class="body">
    <div class="hero-grid">
      <div style="display:flex; flex-direction:column; gap:15px;">
        <h1>VeriSubnet V7.0.0: 150-Rule Real-API Bittensor SDK &amp; Finney Invariant Auditor</h1>
        <p class="subtitle">Zero-dependency Pure Python 3 stdlib security platform advancing V6.0.0 (125R/650F) to <strong>150 rules and 829 Finney findings</strong> (590 CRIT / 223 HIGH / 16 MOD; SN61 RedTeam = 0 new V7.0). Exercises <strong>25/25 distinct rule-grounded real-API protocol guard probes</strong> cutting <strong>1,071,947.094919524 TAO -&gt; 0 rao</strong> across <strong>100 distinct block reasons</strong> (1,600/1,600 blocked, 400/400 compliant 0 FP, <strong>0 synthetic tokens</strong>), paired with real Bittensor SDK AST + 4-bit GuardProvenance locks, real GNU <code>patch -p1</code> (25 -&gt; 0, float64 <strong>1 rao -&gt; 0 rao</strong> runtime fix), <strong>78-mode zero-injection CI</strong>, and <strong>296/296 offline core tests</strong>.</p>
        <div class="link-row">
          <a class="btn" href="{_esc(proj['live_pages_url'])}">Live Strict-CSP Workbench</a>
          <a class="btn cyan" href="{_esc(proj['demo_video_url'])}">150s Product Demo MP4</a>
          <a class="btn purple" href="{_esc(proj['repository_url'])}">GitHub Repository</a>
          <a class="btn ghost" href="{_esc(proj['repository_url'])}/blob/main/README_V70_REAL_API_BITTENSOR_FINNEY_AUDITOR.md">V7.0 Core Spec</a>
          <a class="btn ghost" href="{_esc(proj['repository_url'])}/blob/main/action.yml">78-Mode action.yml</a>
        </div>
      </div>
      <div class="shield-box">
        {emblem}
        <div style="font-size:13.2px; color:#94A3B8; text-align:center;">
          Pinned V7.0 Core SHA-256:<br><code>{_esc(pins['v70_150rule_real_api_core_sha256'][:20])}...</code>
        </div>
      </div>
    </div>
    <div class="kpi-grid-4">
      <div class="card teal">
        <div class="kpi-k">25/25 Protocol Probes</div>
        <div class="kpi-v teal">1,071,947 TAO -&gt; 0</div>
        <div class="kpi-s">1,600/1,600 blocked &middot; 100 distinct reasons &middot; 0 FP</div>
      </div>
      <div class="card">
        <div class="kpi-k">Unified SARIF 2.1.0</div>
        <div class="kpi-v cyan">150R / 829F</div>
        <div class="kpi-s">590 CRIT / 223 HIGH / 16 MOD &middot; SN61=0</div>
      </div>
      <div class="card purple">
        <div class="kpi-k">Real-API AST &amp; Patch</div>
        <div class="kpi-v purple">25 -&gt; 0 (1-&gt;0 rao)</div>
        <div class="kpi-s">5 files / 8 hunks &middot; 25/25 3-hop codeFlows[]</div>
      </div>
      <div class="card">
        <div class="kpi-k">Tests &amp; Zero-Injection CI</div>
        <div class="kpi-v">296/296 | 78M</div>
        <div class="kpi-s">19/19 suites &middot; 20 SARIF vers &middot; 350/350 preserved</div>
      </div>
    </div>
  </div>
  <div class="ftr">
    <span>VeriSubnet V7.0.0 &middot; MIT &middot; LIVE Core {LIVE_CORE_COMMIT[:8]} / Prior Pages {LIVE_PAGES_BASELINE_COMMIT[:8]} &middot; Pure-Vector Deck (0 Rasters)</span>
    <span>Slide 01 / 10</span>
  </div>
</section>

<!-- SLIDE 02: PROBLEM STATEMENT -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">01 &middot; Problem Statement</div>
      <h2>Why Real Bittensor Subnets Fail on Unchecked SDK Calls, SSRF, Epistula &amp; Float64 Rao Drift</h2>
    </div>
    <span class="pill rose">Real-API Blind Spots in Production Subnets</span>
  </div>
  <div class="body">
    <div class="grid-2">
      <div class="card rose">
        <h3>1. Production Bittensor SDK Surfaces Are Subtle &amp; High-Risk</h3>
        <ul class="clean">
          <li><strong>Unbounded dTAO Staking &amp; Childkey Cycles:</strong> Real <code>subtensor.add_stake</code>, <code>unstake</code>, and <code>set_children</code> calls without rate tolerance, solvency floors, or DFS cycle checks expose pools to silent drain.</li>
          <li><strong>Axon SSRF, Dendrite DoS &amp; Epistula Replay:</strong> Binding <code>external_ip='169.254.169.254'</code> (non-global IP), unbounded <code>dendrite.forward(timeout=300)</code>, or unverified <code>Epistula-Signature</code>/<code>Timestamp</code> breaks validator security.</li>
          <li><strong>IEEE-754 Float64 Rao Precision Drift:</strong> Computing Finney-scale dTAO quotes with Python <code>float(...) / 1e9</code> introduces real <code>1 rao</code> truncation drift vs exact integer <code>//</code> division.</li>
        </ul>
      </div>
      <div class="card purple">
        <h3>2. Why Generic Scanners &amp; Synthetic Rules Miss Live Exploits</h3>
        <ul class="clean">
          <li><strong>Synthetic Marker Bypass:</strong> Toy linters that only grep for comment markers fail completely when a function sets safety flags yet still executes <code>float(...) / 1e9</code> or binds a private metadata IP.</li>
          <li><strong>No Receiver-Qualified AST Proof:</strong> Real subnet validators call <code>metagraph.sync()</code> and <code>dendrite.query()</code> across multi-file <code>entrypoints -&gt; routers -&gt; sinks</code> hierarchies.</li>
          <li><strong>Zero Machine-Verified Patches:</strong> Subnet teams need deterministic OASIS SARIF 2.1.0 <code>codeFlows[]</code> and real GNU <code>patch -p1</code> diffs that compile and eliminate runtime drift.</li>
        </ul>
      </div>
    </div>
    <div class="card teal">
      <h3>The VeriSubnet V7.0.0 Leap: 150 Real-API Rules + 25/25 Distinct Protocol Probes + AST Hazard Locks</h3>
      <p style="font-size:14.6px; color:#CBD5E1; line-height:1.42;">Pure Python 3 stdlib (<code>0</code> external deps), <strong>0 synthetic tokens</strong>, 4-bit <code>GuardProvenance</code> with AST hazard locks that refuse <code>PROV_FULL_MASK</code> whenever real <code>float</code> rao or private-IP SSRF hazards remain -- eliminating <strong>1,071,947.094919524 TAO -&gt; 0 rao</strong> across <strong>25/25 distinct protocol probes</strong> and verified by <strong>296/296 offline core tests</strong>.</p>
    </div>
  </div>
  <div class="ftr">
    <span>VeriSubnet V7.0.0 &middot; Real-API Bittensor SDK Vulnerability Landscape</span>
    <span>Slide 02 / 10</span>
  </div>
</section>

<!-- SLIDE 03: ARCHITECTURE -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">02 &middot; System Architecture</div>
      <h2>4-Bit GuardProvenance AST Scanner, 25/25 Protocol Guard Probes &amp; Zero-Injection CI</h2>
    </div>
    <span class="pill cyan">Pure Python 3 Stdlib &middot; 0 External Deps</span>
  </div>
  <div class="body" style="gap:14px;">
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1780 120" width="1780" height="120" style="width:100%; height:auto;">
      <rect x="0" y="0" width="1780" height="120" rx="14" fill="#0B1325" stroke="#263B63" stroke-width="2"/>
      <rect x="20" y="12" width="388" height="96" rx="11" fill="#111D35" stroke="#10B981" stroke-width="2"/>
      <text x="38" y="34" fill="#10B981" font-family="Inter, Arial, sans-serif" font-size="13.0" font-weight="800">1. FINNEY SNAPSHOT ANCHOR</text>
      <text x="38" y="54" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="11.4">- #9,800,186 -&gt; #9,803,883 (RO)</text>
      <text x="38" y="72" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="11.4">- 16 flagship pools + 128-SN census</text>
      <text x="38" y="92" fill="#6EE7B7" font-family="ui-monospace, monospace" font-size="10.2">SHA ab9ed4fa... | 100% integer rao</text>
      <path d="M416 60 L458 60" stroke="#10B981" stroke-width="4" stroke-linecap="round"/><polygon points="458,50 476,60 458,70" fill="#10B981"/>
      <rect x="484" y="12" width="424" height="96" rx="11" fill="#131E38" stroke="#38BDF8" stroke-width="2"/>
      <text x="502" y="34" fill="#38BDF8" font-family="Inter, Arial, sans-serif" font-size="13.0" font-weight="800">2. 25/25 REAL-API PROTOCOL PROBES</text>
      <text x="502" y="54" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="11.4">- 25 distinct rule exposures (1,071.9k TAO)</text>
      <text x="502" y="72" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="11.4">- 100 distinct domain block_reason_counts</text>
      <text x="502" y="92" fill="#7DD3FC" font-family="ui-monospace, monospace" font-size="10.2">1,600/1,600 blocked | 400/400 live (0 FP)</text>
      <path d="M916 60 L958 60" stroke="#38BDF8" stroke-width="4" stroke-linecap="round"/><polygon points="958,50 976,60 958,70" fill="#38BDF8"/>
      <rect x="984" y="12" width="388" height="96" rx="11" fill="#111D35" stroke="#A855F7" stroke-width="2"/>
      <text x="1002" y="34" fill="#D8B4FE" font-family="Inter, Arial, sans-serif" font-size="13.0" font-weight="800">3. REAL-API AST + 4-BIT PROV</text>
      <text x="1002" y="54" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="11.4">- metagraph.sync &amp; dendrite.forward/query</text>
      <text x="1002" y="72" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="11.4">- ipaddress.is_global + float64 AST lock</text>
      <text x="1002" y="92" fill="#D8B4FE" font-family="ui-monospace, monospace" font-size="10.2">0 synthetic tokens | 0/0 cross-overlap</text>
      <path d="M1380 60 L1422 60" stroke="#A855F7" stroke-width="4" stroke-linecap="round"/><polygon points="1422,50 1440,60 1422,70" fill="#A855F7"/>
      <rect x="1448" y="12" width="312" height="96" rx="11" fill="#111D35" stroke="#F59E0B" stroke-width="2"/>
      <text x="1466" y="34" fill="#FDE68A" font-family="Inter, Arial, sans-serif" font-size="13.0" font-weight="800">4. 150R SARIF + PATCH + CI</text>
      <text x="1466" y="54" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="11.4">- 150R / 829F OASIS SARIF 2.1.0</text>
      <text x="1466" y="72" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="11.4">- GNU patch -p1 25-&gt;0 (1-&gt;0 rao)</text>
      <text x="1466" y="92" fill="#FDE68A" font-family="ui-monospace, monospace" font-size="10.2">78-mode action.yml | 296/296 tests</text>
    </svg>
    <div class="grid-2">
      <div class="card teal">
        <h3>Real-API AST Scanner &amp; Hazard Locks (<code>verisubnet_v70_real_api_scanner.py</code>)</h3>
        <ul class="clean">
          <li><strong>Receiver-Qualified Bittensor SDK Matching:</strong> Resolves real <code>metagraph.sync</code> (<code>VS-V70-010</code>) and <code>dendrite.forward</code> / <code>dendrite.query</code> with timeout bounds (<code>VS-V70-018</code>).</li>
          <li><strong>Unbypassable AST Hazard Locks:</strong> Withholds <code>PROV_INTEGER_RAO</code> / <code>PROV_FULL_MASK</code> whenever <code>float_ast_hazard</code> (float64 division), <code>private_ip_axon</code> (<code>ipaddress.is_global == False</code>), or unverified <code>Epistula-Signature</code> headers exist.</li>
          <li><strong>Zero Cross-Overlap &amp; Zero FP:</strong> <code>0/0</code> bidirectional overlap across all 15 prior suites (<code>v2.9..v6.0</code>), <code>0</code> FP on <code>safe_subnet_v70</code> (20 files) and self-dogfood.</li>
        </ul>
      </div>
      <div class="card purple">
        <h3>Protocol Probes, Real Patch &amp; Hardened CI (<code>verisubnet_v70_real_api_auditor.py</code>)</h3>
        <ul class="clean">
          <li><strong>25/25 Rule-Specific Guard Evaluators:</strong> Dedicated <code>evaluate_v70_rule_probe(...)</code> checks real domain math (partial-stake, DFS cycles, <code>kappa&gt;=32768</code>, <code>36000</code>-block swap, <code>wei%1e9==0</code>, Ed25519 low-<code>s</code>, IEEE-754 bin64 drift).</li>
          <li><strong>Real Runtime Drift Fix:</strong> 5-file / 8-hunk RFC patch (<code>f0a7deaa...</code>) replaces float64 dTAO quoting with integer <code>//</code>, cutting runtime drift <strong>1 rao -&gt; 0 rao</strong>.</li>
          <li><strong>78-Mode Zero-Injection Action:</strong> 100% <code>env:</code>-only inputs, Day-1 <code>TMPDIR</code> firewall, 13/13 paid-GPU guard, and 20 SARIF catalog versions.</li>
        </ul>
      </div>
    </div>
  </div>
  <div class="ftr">
    <span>VeriSubnet V7.0.0 &middot; Real-API Bittensor SDK &amp; Finney Architecture</span>
    <span>Slide 03 / 10</span>
  </div>
</section>

<!-- SLIDE 04: 5 NEW V7.0 REAL-API DOMAINS (K..O) -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">03 &middot; V7.0.0 Real-API Bittensor SDK Domains K..O (+25 Rules -&gt; 150 Total, 0 Synthetic Tokens)</div>
      <h2>25/25 Distinct Rule-Grounded Protocol Probes Across 5 Production Bittensor Domains</h2>
    </div>
    <span class="pill">1,071,947.09 TAO -&gt; 0 &middot; 100 Block Reasons</span>
  </div>
  <div class="body" style="gap:12px;">
    <div class="card compact">
      <table>
        <thead>
          <tr><th style="width:240px;">Domain &amp; Rule Range</th><th style="width:140px;">Blocked / Live</th><th style="width:185px;">Distinct Exposure</th><th style="width:155px;">Finney / Reasons</th><th>Real Bittensor SDK &amp; Subtensor Attack Surface</th></tr>
        </thead>
        <tbody>{''.join(dom_rows)}</tbody>
      </table>
    </div>
    <div class="kpi-grid-3">
      <div class="card teal compact">
        <div class="kpi-k">Distinct Protocol Guard Probes</div>
        <div class="kpi-v teal">25 / 25 | 100 Reasons</div>
        <div class="kpi-s">1,600/1,600 attacks blocked (64/rule) &amp; 400/400 compliant live (16/rule, 0 FP, 0 rao drift).</div>
      </div>
      <div class="card compact">
        <div class="kpi-k">Wild Bittensor Snippet Proof</div>
        <div class="kpi-v cyan">6 / 6 Caught (0 Fixture)</div>
        <div class="kpi-s">metagraph.sync, dendrite.forward/query, 169.254.169.254 SSRF, raw Epistula &amp; bypass_float_rao.</div>
      </div>
      <div class="card purple compact">
        <div class="kpi-k">Preserved Core Continuity</div>
        <div class="kpi-v purple">350 / 350 Bit-Exact</div>
        <div class="kpi-s">All V2.6..V6.0 files &amp; 650 prior Finney findings preserved verbatim (296/296 cumulative tests).</div>
      </div>
    </div>
  </div>
  <div class="ftr">
    <span>VeriSubnet V7.0.0 &middot; Domains K..O (VS-V70-001..VS-V70-025)</span>
    <span>Slide 04 / 10</span>
  </div>
</section>

<!-- SLIDE 05: FIGURE 1 INLINE -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">04 &middot; 5-Domain Exposure Defense &amp; Finney Flagship Audit Evidence</div>
      <h2>1,071,947.09 TAO Exposure Cut Across Domains K..O &amp; 179 New V7.0 Finney Alerts</h2>
    </div>
    <span class="pill">Inline Pure-Vector Figure 1 &middot; 0 Rasters</span>
  </div>
  <div class="body">
    <div class="fig-stage">{fig1_inline}</div>
  </div>
  <div class="ftr">
    <span>VeriSubnet V7.0.0 &middot; Mirror: media/{FIG1_NAME} (3600x2100, 300 DPI)</span>
    <span>Slide 05 / 10</span>
  </div>
</section>

<!-- SLIDE 06: FINNEY TOP SUBNETS & FLOAT64 PATCH PROOF -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">05 &middot; Finney #9,803,883 Exposure Table &amp; Real Float64 1 rao -&gt; 0 rao Patch</div>
      <h2>179 V7.0 Finney Alerts (SN61 = 0) &amp; Verified 25 -&gt; 0 Cross-File GNU patch -p1</h2>
    </div>
    <span class="pill">SN61 CLEAN &middot; 25/25 3-Hop codeFlows[]</span>
  </div>
  <div class="body">
    <div class="grid-60-40">
      <div class="card">
        <h3>Top 6 Finney Subnets by V7.0 Real-API Alerts (Block #9,803,883)</h3>
        <table>
          <thead>
            <tr><th>Subnet</th><th>Pool Reserve</th><th>V7.0 Finney Exposure</th><th>u16 Drift</th><th>V7.0 Alerts</th></tr>
          </thead>
          <tbody>
            {''.join(sub_rows)}
            <tr style="font-weight:800; background:#0C162B;">
              <td>All 16 Flagship Pools</td>
              <td>Finney #9,803,883</td>
              <td>{total_finney_v70_exposed_rao/1e9:,.2f} TAO -&gt; 0</td>
              <td>16/16 checked</td>
              <td>179 (SN61=0)</td>
            </tr>
          </tbody>
        </table>
        <p style="margin-top:12px; font-size:13.4px; color:#94A3B8; line-height:1.42;">15/16 flagship pools trigger 179 V7.0 Finney alerts summing to <strong>{total_finney_v70_exposed_rao/1e9:,.2f} TAO</strong> (131 CRIT / 48 HIGH; SN61 RedTeam = <strong>0</strong>). Separately, all 25 protocol guard probes cut <strong>1,071,947.09 TAO -&gt; 0 rao</strong> (1,600/1,600 blocked).</p>
      </div>
      <div style="display:flex; flex-direction:column; gap:12px;">
        <div class="card teal compact">
          <h3>25/25 3-Hop SARIF <code>codeFlows[]</code> &amp; 4-Bit Provenance</h3>
          <ul class="clean" style="gap:6px;">
            <li style="font-size:13.0px;"><strong>Entry -&gt; Router -&gt; Sink:</strong> Traces real Bittensor SDK calls across 15 vulnerable files (<code>25 -&gt; 0</code>) and validates 20 hardened files (<code>safe_subnet_v70</code> = <strong>0 FP</strong>).</li>
            <li style="font-size:13.0px;"><strong>Real GNU <code>patch -p1</code> (<code>{_esc(afx['patch_sha256'][:12])}...</code>):</strong> 5 sink files / 8 hunks pass <code>patch --dry-run</code>, <code>patch -p1</code>, <code>py_compile</code>, and live runtime execution.</li>
          </ul>
        </div>
        <div class="card purple compact">
          <h3>Verified Float64 -&gt; Exact Int-Rao Patch (<code>VS-V70-025</code>)</h3>
          <pre>--- a/sinks/domain_o_evm_math_sinks.py
-    quoted_out = int((float(alpha_in_rao) * (stake_in_rao / 1e9)) / ((tao_pool_rao + stake_in_rao) / 1e9))
+    quoted_out = (alpha_in_rao * stake_in_rao) // (tao_pool_rao + stake_in_rao)
# Finney-scale runtime check: pre_patch_float_drift_rao = 1 -&gt; post_patch_int_drift_rao = 0</pre>
        </div>
      </div>
    </div>
  </div>
  <div class="ftr">
    <span>VeriSubnet V7.0.0 &middot; Finney Real-API Exposure &amp; 25 -&gt; 0 Float64 Patch Proof</span>
    <span>Slide 06 / 10</span>
  </div>
</section>

<!-- SLIDE 07: FIGURE 2 INLINE -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">06 &middot; SARIF Progression, Float64 Patch &amp; 78-Mode CI Gate</div>
      <h2>150-Rule / 829-Finding OASIS SARIF Growth, 296/296 Tests &amp; 25 -&gt; 0 Patch Proof</h2>
    </div>
    <span class="pill purple">Inline Pure-Vector Figure 2 &middot; 0 Rasters</span>
  </div>
  <div class="body">
    <div class="fig-stage">{fig2_inline}</div>
  </div>
  <div class="ftr">
    <span>VeriSubnet V7.0.0 &middot; Mirror: media/{FIG2_NAME} (3600x2100, 300 DPI)</span>
    <span>Slide 07 / 10</span>
  </div>
</section>

<!-- SLIDE 08: PRESERVED STACK, CRYPTO & HONEST DISCLOSURE -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">07 &middot; Preserved V2.6..V6.0 Stack &amp; Scope Transparency</div>
      <h2>RFC-6962 Verifier, BigInt Yuma Lab &amp; Honest LOCAL_SIMULATION_BENCHMARK Disclosure</h2>
    </div>
    <span class="pill amber">LOCAL_SIMULATION_BENCHMARK (Explicitly Disclosed)</span>
  </div>
  <div class="body">
    <div class="grid-2">
      <div class="card teal">
        <h3>Preserved Cumulative Stack (350/350 Bit-Exact Core Files)</h3>
        <ul class="clean">
          <li><strong>V6.0.0 Econ-Graph &amp; Replay:</strong> 13-node / 26-edge / 25-chain graph (704,071.94 TAO -&gt; 0) + 160-checkpoint Multi-Block Replay (98,493.75 TAO -&gt; 0) preserved bit-exact.</li>
          <li><strong>Live Pure-JS RFC-6962 Merkle Verifier:</strong> Inclusion, append-only consistency, and 1-bit tamper rejection run live in-browser (<code>docs/lib/verisubnet-crypto.js</code>, 0 CDN).</li>
          <li><strong>Interactive BigInt Yuma Lab:</strong> Exact 64-bit integer rao simulation proving <code>KAPPA_U16=32768</code> closes the 50.00% stake-tie bypass with 0 rao conservation drift.</li>
          <li><strong>V2.6..V5.0 Full Lineage:</strong> Century 100R milestone, O(1) PoI scaling (L=6..24), CRv3 delayed weight-copier detection (0 FP), and 128-subnet census (83/128 N50=1).</li>
        </ul>
      </div>
      <div class="card amber">
        <h3 style="color:#FDE68A;">Explicit Honest Scope &amp; Git Release State Disclosure</h3>
        <ul class="clean">
          <li><strong>Exact GitHub State:</strong> GitHub <code>main</code> HEAD is <strong>LIVE</strong> at <code>{LIVE_CORE_COMMIT[:8]}</code> (VeriSubnet V7.0.0 Core R2: 150R/829F/296 tests); prior LIVE Pages baseline is <code>{LIVE_PAGES_BASELINE_COMMIT[:8]}</code> (V6.0.0 HTTP 200) + LIVE 60s Video <code>2d2ba9bc</code>; this V7.0.0 Pages/Deck overlay updates <code>docs/</code> &amp; <code>deck/</code> with 0 Core collisions.</li>
          <li><strong><code>benchmark_classification = LOCAL_SIMULATION_BENCHMARK</code></strong> (read-only Finney #9,800,186 -&gt; #9,803,883 snapshots).</li>
          <li><strong>Explicit Boolean Flags:</strong> <code>testnet_deployed = false</code>, <code>live_mainnet_tao_claimed = false</code>, <code>live_testnet_netuid_registered = false</code>, <code>onchain_extrinsics_broadcast = false</code>.</li>
          <li><strong>Zero Claims &amp; Zero Paid GPU:</strong> <code>claimed_zero_days = 0</code>, <code>fabricated_tx_hashes = 0</code>, <code>paid_gpu_usd = $0.00</code>.</li>
        </ul>
      </div>
    </div>
  </div>
  <div class="ftr">
    <span>VeriSubnet V7.0.0 &middot; Preserved Stack, Cryptographic Proofs &amp; Honest Disclosure</span>
    <span>Slide 08 / 10</span>
  </div>
</section>

<!-- SLIDE 09: GTM & ROADMAP -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">08 &middot; Ecosystem Adoption &amp; Commercialization</div>
      <h2>Bittensor Subnet Security Standard: Open-Core Real-API CI -&gt; Protocol Assurance</h2>
    </div>
    <span class="pill purple">Subnet Owners &middot; Validators &middot; dTAO LPs</span>
  </div>
  <div class="body">
    <div class="kpi-grid-3">
      <div class="card">
        <h3>1. MIT Open-Core CLI &amp; Action</h3>
        <ul class="clean">
          <li>Drop-in 78-mode GitHub Action with 150 OASIS SARIF 2.1.0 rules, real Bittensor SDK AST locks, and automated <code>--emit-patch</code> PR diffs.</li>
          <li>Zero external dependencies lets any Bittensor subnet run deterministic audits offline in CI in seconds.</li>
        </ul>
      </div>
      <div class="card teal">
        <h3>2. Continuous Finney Guard SaaS</h3>
        <ul class="clean">
          <li>Automated real-API subnet monitoring on every Finney tempo for subnet owners, dTAO liquidity providers, and validator syndicates.</li>
          <li>Real-time Axon SSRF, Epistula replay, and Frontier EVM precompile anomaly alerts backed by RFC-6962 logs.</li>
        </ul>
      </div>
      <div class="card purple">
        <h3>3. Custom Subnet &amp; Audit-Firm Packs</h3>
        <ul class="clean">
          <li>Bespoke incentive-mechanism invariant packs for high-TVL Bittensor subnets and pre-mainnet security sign-off.</li>
          <li>Cuts manual audit lead times by catching 150 structural Bittensor &amp; EVM flaw classes deterministically before review.</li>
        </ul>
      </div>
    </div>
    <div class="card">
      <h3>Post-Hackathon Bittensor Ecosystem Roadmap (Q1 - Q4)</h3>
      <table>
        <thead>
          <tr><th>Phase</th><th>Engineering &amp; Ecosystem Milestone</th><th>Verification Metric</th></tr>
        </thead>
        <tbody>
          <tr><td><code>Q1</code></td><td>GitHub Marketplace Action release + live Testnet/Mainnet read-only Finney tempo daemon</td><td>30+ active Bittensor subnet repositories gated in CI</td></tr>
          <tr><td><code>Q2</code></td><td>Automated GitHub PR Autofix Bot using 3-hop SARIF <code>codeFlows[]</code> &amp; <code>--emit-patch</code></td><td>250+ deterministic subnet security patches merged</td></tr>
          <tr><td><code>Q3</code></td><td>Cross-VM Frontier EVM Solidity + Subtensor Rust call-graph fusion engine</td><td>Zero-drift end-to-end EVM &lt;-&gt; Subtensor CI proofs</td></tr>
          <tr><td><code>Q4</code></td><td>Validator &amp; Subnet Security Attestation Registry anchored to RFC-6962 transparency logs</td><td>Ecosystem-wide verifiable subnet health badges</td></tr>
        </tbody>
      </table>
    </div>
  </div>
  <div class="ftr">
    <span>VeriSubnet V7.0.0 &middot; Bittensor Ecosystem GTM &amp; Roadmap</span>
    <span>Slide 09 / 10</span>
  </div>
</section>

<!-- SLIDE 10: JUDGE KIT & PINNED PROVENANCE -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">09 &middot; Judge Verification Kit &amp; Cryptographic Provenance</div>
      <h2>Live Workbench, Demo Video &amp; 10/10 Pinned V7.0.0 Core SHA-256 Anchors</h2>
    </div>
    <span class="pill">LIVE Core {LIVE_CORE_COMMIT[:8]} &middot; 50 Pinned SHAs</span>
  </div>
  <div class="body">
    <div class="kpi-grid-3">
      <div class="card teal compact">
        <h3>Interactive Strict-CSP Workbench</h3>
        <p class="kpi-s" style="margin-bottom:10px;">Explore all 150 rules, 829 Finney findings, 25/25 probes, 25 -&gt; 0 patch, RFC-6962 verifier &amp; BigInt Yuma Lab.</p>
        <a class="btn" href="{_esc(proj['live_pages_url'])}">Open Live Pages</a>
      </div>
      <div class="card compact">
        <h3>150s Product Demo Video</h3>
        <p class="kpi-s" style="margin-bottom:10px;">End-to-end walkthrough of Finney telemetry, SARIF code scanning, autofix patching &amp; cryptographic proofs.</p>
        <a class="btn cyan" href="{_esc(proj['demo_video_url'])}">Watch 150s Demo MP4</a>
      </div>
      <div class="card purple compact">
        <h3>GitHub Repository &amp; CI Action</h3>
        <p class="kpi-s" style="margin-bottom:10px;">Full zero-dependency source, 296/296 offline tests, 78-mode action.yml &amp; V7.0 Core specification.</p>
        <div class="link-row">
          <a class="btn purple" href="{_esc(proj['repository_url'])}">GitHub</a>
          <a class="btn ghost" href="{_esc(proj['repository_url'])}/blob/main/README_V70_REAL_API_BITTENSOR_FINNEY_AUDITOR.md">V7.0 Spec</a>
          <a class="btn ghost" href="{_esc(proj['repository_url'])}/blob/main/action.yml">action.yml</a>
        </div>
      </div>
    </div>
    <div class="card compact">
      <h3>Pinned VeriSubnet V7.0.0 Core SHA-256 Anchors (LIVE Core <code>{LIVE_CORE_COMMIT[:8]}</code> &middot; Prior Pages <code>{LIVE_PAGES_BASELINE_COMMIT[:8]}</code> &middot; MIT LICENSE <code>{_esc(pins['license_sha256'][:12])}...</code>)</h3>
      <table class="dense">
        <thead>
          <tr><th>Exact Repository Path</th><th style="width:205px;">Pinned SHA-256</th><th style="width:470px;">Verified Role</th></tr>
        </thead>
        <tbody>{''.join(pin_rows)}</tbody>
      </table>
    </div>
  </div>
  <div class="ftr">
    <span>VeriSubnet V7.0.0 &middot; Author: Nguyen Quang Huy &middot; HackQuest 2026 Bittensor Global Hackathon</span>
    <span>Slide 10 / 10</span>
  </div>
</section>

</body>
</html>
"""


def render_assets(data_path: Path, media_dir: Path, docs_media_dir: Path, deck_dir: Path) -> Dict[str, Any]:
    from playwright.sync_api import sync_playwright  # type: ignore

    data = load_strict_json(data_path)
    fig1_svg = build_fig1_svg(data, width=1200, height=700)
    fig2_svg = build_fig2_svg(data, width=1200, height=700)
    deck_html = build_deck_html(data)

    chrome_bin = _find_chrome_bin()
    if not chrome_bin:
        raise RuntimeError("No Chromium/Google Chrome binary found for pure-vector rendering")

    media_dir.mkdir(parents=True, exist_ok=True)
    docs_media_dir.mkdir(parents=True, exist_ok=True)
    deck_dir.mkdir(parents=True, exist_ok=True)

    f1_media = media_dir / FIG1_NAME
    f1_docs = docs_media_dir / FIG1_NAME
    f2_media = media_dir / FIG2_NAME
    f2_docs = docs_media_dir / FIG2_NAME
    deck_out = deck_dir / DECK_PDF_NAME

    prof_dir = Path(tempfile.mkdtemp(prefix="chrome_prof_vs70_gen_"))
    work_dir = Path(tempfile.mkdtemp(prefix="vs70_render_work_"))
    try:
        f1_html = work_dir / "fig1.html"
        f2_html = work_dir / "fig2.html"
        dk_html = work_dir / "deck.html"
        f1_html.write_text(f"<!DOCTYPE html><html><body style='margin:0;background:#050914;'>{fig1_svg}</body></html>", encoding="utf-8")
        f2_html.write_text(f"<!DOCTYPE html><html><body style='margin:0;background:#050914;'>{fig2_svg}</body></html>", encoding="utf-8")
        dk_html.write_text(deck_html, encoding="utf-8")

        with sync_playwright() as pw:
            ctx = pw.chromium.launch_persistent_context(
                str(prof_dir),
                executable_path=chrome_bin,
                headless=True,
                viewport={"width": 1200, "height": 700},
                device_scale_factor=3,
                env=_isolated_browser_env(prof_dir),
                args=["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage", "--disable-gpu", "--disable-extensions"],
            )
            try:
                page = ctx.pages[0] if ctx.pages else ctx.new_page()
                page.goto(f"file://{f1_html}", wait_until="load")
                f1_png = inject_png_phys_300dpi(page.screenshot(type="png"))
                for out_p in (f1_media, f1_docs):
                    out_p.write_bytes(f1_png)
                    os.chmod(out_p, 0o644)

                page.goto(f"file://{f2_html}", wait_until="load")
                f2_png = inject_png_phys_300dpi(page.screenshot(type="png"))
                for out_p in (f2_media, f2_docs):
                    out_p.write_bytes(f2_png)
                    os.chmod(out_p, 0o644)

                page.set_viewport_size({"width": 1920, "height": 1080})
                page.goto(f"file://{dk_html}", wait_until="load")
                pdf_bytes = page.pdf(
                    width="20in",
                    height="11.25in",
                    margin={"top": "0", "right": "0", "bottom": "0", "left": "0"},
                    print_background=True,
                    prefer_css_page_size=True,
                )
                deck_out.write_bytes(pdf_bytes)
                os.chmod(deck_out, 0o644)
            finally:
                ctx.close()
    finally:
        shutil.rmtree(prof_dir, ignore_errors=True)
        shutil.rmtree(work_dir, ignore_errors=True)

    return {
        "ok": True,
        "fig1": {"path": str(f1_media), "bytes": f1_media.stat().st_size, "sha256": sha256_file(f1_media)},
        "fig2": {"path": str(f2_media), "bytes": f2_media.stat().st_size, "sha256": sha256_file(f2_media)},
        "deck": {"path": str(deck_out), "bytes": deck_out.stat().st_size, "sha256": sha256_file(deck_out)},
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Generate VeriSubnet V7.0.0 300-DPI figures & 10-slide 0-raster PDF deck.")
    parser.add_argument("--data-json", default=str(STAGE_ROOT / "docs" / "data" / "v70_portal_data.json"))
    parser.add_argument("--media-dir", default=str(STAGE_ROOT / "media"))
    parser.add_argument("--docs-media-dir", default=str(STAGE_ROOT / "docs" / "media"))
    parser.add_argument("--deck-dir", default=str(STAGE_ROOT / "deck"))
    parser.add_argument("--out-json", default="")
    parser.add_argument("--allow-in-stage", action="store_true")
    args = parser.parse_args(argv)

    try:
        check_zero_paid_gpu_env()
        check_safe_tmpdir_env()
        data_p = validate_safe_input_path(args.data_json, label="--data-json", expect_dir=False)
        media_p = validate_safe_out_path(args.media_dir, label="--media-dir", allow_in_stage=args.allow_in_stage, is_dir=True)
        docs_media_p = validate_safe_out_path(args.docs_media_dir, label="--docs-media-dir", allow_in_stage=args.allow_in_stage, is_dir=True)
        deck_p = validate_safe_out_path(args.deck_dir, label="--deck-dir", allow_in_stage=args.allow_in_stage, is_dir=True)
        out_p: Optional[Path] = None
        if args.out_json:
            out_p = validate_safe_out_path(args.out_json, label="--out-json", allow_in_stage=False)
        res = render_assets(data_p, media_p, docs_media_p, deck_p)
        rendered = json.dumps(res, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        if out_p is not None:
            write_text_0644(out_p, rendered)
        print(rendered, end="")
        return 0
    except (ValueError, OSError, RuntimeError, ImportError, KeyError, json.JSONDecodeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
