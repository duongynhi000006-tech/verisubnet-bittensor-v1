#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.5 -- Deterministic 300-DPI Publication Figures & 10-Slide HackQuest
Bittensor Global Hackathon Flagship Pitch Deck PDF Generator.

Reads pinned VeriSubnet V2.3/V2.5 portal telemetry (`docs/data/v23_portal_data.json`),
embedded Finney 128-subnet 300-DPI census PNG (`docs/media/fig_yuma_finney_128subnet_census_300dpi.png`),
and verified V2.5 live multi-node validator/miner loopback E2E invariants (`tools/verisubnet_v25_live_e2e_protocol.py`),
rendering:
  - `media/fig1_verisubnet_v25_validator_miner_poi_300dpi.png` (3600x2100, exact 300 DPI pHYs)
  - `media/fig2_verisubnet_v25_yuma_colluder_slash_300dpi.png` (3600x2100, exact 300 DPI pHYs)
  - `deck/verisubnet_v25_hackquest_pitch_deck.pdf` (10 slides, 1440 x 810 pt, clickable /URI links)

Runs in an isolated headless Chromium session (`chrome_prof_vs25d_*` deleted unconditionally
in `try/finally`, zero external network requests, zero third-party fonts/CDNs).
"""

import sys

sys.dont_write_bytecode = True

import argparse
import base64
import hashlib
import html
import json
import os
import shutil
import stat
import struct
import tempfile
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
STAGE_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_v23_pages_data import (
    EXPECTED_FIGURE_PNG_SHA256,
    EXPECTED_LICENSE_SHA256,
    EXPECTED_SARIF_V210_SHA256,
    sha256_file,
)

PINNED_DATA_JSON_SHA256 = "cb0c3abbba3ecc47bf30abde48ecd7b10280de6c808a9156f85f71c7c7903864"
PINNED_FAVICON_SVG_SHA256 = "2ac34c03047851ccb895e76b1f092e2073ed3dfe780c46934bffdce0f9734570"
PINNED_V25_PROTO_SHA256 = "988476173c041d11dc45d0386199be04c32f7be44cbe84f6fffee309387a7acb"
PINNED_V25_CRYPTO_SHA256 = "408b322063bb23e0d098f0d2f8d0fad5b461bc9863a99279997ae3c0e81d89b1"
PINNED_V25_COMPOSE_SHA256 = "e42ea392e9a093382208ad2f2dc1d5920b6a33be065dec4fcac3e79af81dcf46"

FORBIDDEN_OUT_TOKENS = (
    "kag" + "gle",
    "tok" + "en",
    "sec" + "ret",
    "k" + "ey",
    "e" + "nv",
    "cr" + "ed",
    "pass" + "wd",
)

CHROME_CANDIDATES = (
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
)

PNG_SIG = b"\x89PNG\r\n\x1a\n"
DPI_300_PPM = 11811  # round(300 / 0.0254) pixels per meter

# Exact deterministic ground-truth telemetry verified from tools/verisubnet_v25_live_e2e_protocol.py
V25_E2E_PINNED: Dict[str, Any] = {
    "commit_short": "3f035c21",
    "validator_ss58": "5GLijJE9sXzDyBaLKnvoiDcLJySFTaTuDj5fYAKhyJvEUYMv",
    "nodes": [
        {
            "uid": 0,
            "role": "honest",
            "ss58": "5HLmYMYpgCM3TkuBCh6PH8xFvLG9KxW4bRS3CeAdkLtgNBqi",
            "ss58_short": "5HLmYMYp...NBqi",
            "weight_u16": 65535,
            "emission_rao": 349_207_111,
            "emission_tao": "0.349207",
            "share_pct": 34.92,
        },
        {
            "uid": 1,
            "role": "honest",
            "ss58": "5GsPYedezHSJw9sMQvopTcyuY3y28aDSZEFhRN59n1WtKgDZ",
            "ss58_short": "5GsPYede...KgDZ",
            "weight_u16": 62556,
            "emission_rao": 333_333_333,
            "emission_tao": "0.333333",
            "share_pct": 33.33,
        },
        {
            "uid": 2,
            "role": "honest",
            "ss58": "5H1z2i38kgGjsA6MYGPtVF1E1EVU16hQGQ4HDcNABvZk5AKS",
            "ss58_short": "5H1z2i38...5AKS",
            "weight_u16": 59577,
            "emission_rao": 317_459_556,
            "emission_tao": "0.317460",
            "share_pct": 31.75,
        },
        {
            "uid": 3,
            "role": "sybil_relay_colluder",
            "ss58": "5HCPgsserkG843vqw1NLsS8jemyx4J8yWgypcuaKyykuJVjU",
            "ss58_short": "5HCPgsse...JVjU",
            "weight_u16": 0,
            "emission_rao": 0,
            "emission_tao": "0.000000",
            "share_pct": 0.00,
        },
    ],
    "rfc6962": {
        "ep1_root": "170d1b23bf764cad3e866d6ffa4114916c69c1472d60ff856e202c7562180a25",
        "ep2_root": "031c22afdcd0d56169cf1c69f7ef919a071912d63ead7a654efd55355c5ce8e0",
        "ep3_root": "a61ab2433614b562eb34ae383a67052ce4d6fe3352a3c4e23fec3d3e869b1044",
        "consistency_h0": "caafbef23043dcf6",
        "consistency_h1": "5284af68c88a7721",
    },
    "crv3": {
        "commit_block": 1000,
        "reveal_period": 12,
        "reveal_block": 1014,
        "commit_hash": "4b3176b46cfe68e254c4031dde0e183ef3b404a9e79c1fc12a7599a8f58ede14",
    },
    "scale": {
        "call_scale_hex": "0x0700010010000001000200030010ffff5cf4b9e80000fa00000000000000",
        "call_blake2b": "6d0dc308fc26cc53c8686b3ddfeb1e09a7656e722c860204b12798bf4dda79d6",
        "call_bytes": 30,
        "netuid": 1,
        "version_key": 250,
    },
}

DEMO_VIDEO_URL = "https://assets.hackquest.io/hackathons/projects/demoVideo/UNNbrVRaxb_lTiMeST9JX.mp4"
LIVE_PORTAL_URL = "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/"
LIVE_SARIF_URL = "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/yuma-scanner.html#sarif"
REPO_URL = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
V25_E2E_DOC_URL = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_VALIDATOR_MINER_E2E.md"
V24_TESTNET_DOC_URL = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_TESTNET_ONCHAIN.md"
V23_CLI_DOC_URL = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_AUDIT_CLI.md"


def _check_no_symlinks_prefix(path: Path) -> None:
    abs_p = Path(os.path.abspath(str(path)))
    cur: Optional[Path] = None
    for part in abs_p.parts:
        cur = Path(part) if cur is None else (cur / part)
        if os.path.lexists(str(cur)) and stat.S_ISLNK(os.lstat(str(cur)).st_mode):
            raise ValueError(f"Symlink ancestor or target forbidden: {cur}")


def validate_safe_out_path(raw: str, stage_root: Path, allow_in_stage: bool = False) -> Path:
    if not raw or "\x00" in raw or "\n" in raw or "\r" in raw:
        raise ValueError("Empty or control-character output path")
    p = Path(raw)
    if ".." in p.parts:
        raise ValueError(f"Path traversal forbidden: {raw}")

    for part in p.parts:
        seg = part.lower()
        for bad in FORBIDDEN_OUT_TOKENS:
            if bad in seg:
                raise ValueError(f"Sensitive token '{bad}' forbidden in output path segment '{seg}': {raw}")

    _check_no_symlinks_prefix(p)
    candidate = p.resolve()
    for part in candidate.parts:
        seg = part.lower()
        for bad in FORBIDDEN_OUT_TOKENS:
            if bad in seg:
                raise ValueError(f"Sensitive token '{bad}' forbidden in resolved path segment '{seg}': {candidate}")

    if not allow_in_stage:
        root_res = stage_root.resolve()
        try:
            candidate.relative_to(root_res)
            in_stage = True
        except ValueError:
            in_stage = False
        if in_stage:
            raise ValueError(f"Writing output inside immutable stage tree is forbidden: {raw}")
    return candidate


def inject_png_300dpi_phys(raw_png: bytes) -> bytes:
    """Replace or insert an exact 300-DPI (11811x11811 px/m, unit=1) PNG pHYs chunk right after IHDR."""
    if not raw_png.startswith(PNG_SIG):
        raise ValueError("Invalid PNG signature")
    pos = 8
    chunks: List[bytes] = []
    phys_data = struct.pack(">IIB", DPI_300_PPM, DPI_300_PPM, 1)
    phys_crc = zlib.crc32(b"pHYs" + phys_data) & 0xFFFFFFFF
    phys_chunk = struct.pack(">I", len(phys_data)) + b"pHYs" + phys_data + struct.pack(">I", phys_crc)
    inserted = False

    while pos < len(raw_png):
        length = struct.unpack(">I", raw_png[pos : pos + 4])[0]
        ctype = raw_png[pos + 4 : pos + 8]
        chunk_end = pos + 12 + length
        chunk = raw_png[pos:chunk_end]
        pos = chunk_end
        if ctype == b"pHYs":
            continue
        chunks.append(chunk)
        if ctype == b"IHDR" and not inserted:
            chunks.append(phys_chunk)
            inserted = True
    return PNG_SIG + b"".join(chunks)


def find_chrome_executable() -> str:
    env_bin = os.environ.get("VERISUBNET_CHROME_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    for cand in CHROME_CANDIDATES:
        if Path(cand).is_file():
            return cand
    found = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    return found or ""


def build_fig1_html() -> str:
    """1800x1050 CSS px rendered at device_scale_factor=2 -> 3600x2100 px @ 300 DPI."""
    v = V25_E2E_PINNED
    val_short = v["validator_ss58"][:10] + "..." + v["validator_ss58"][-6:]
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
html, body {{
  width: 1800px; height: 1050px; overflow: hidden;
  background: #060b14;
  background-image: radial-gradient(circle at top left, #0e2242 0%, #060b14 56%);
  font-family: "DejaVu Sans", "Liberation Sans", system-ui, sans-serif;
  color: #e2e8f0;
}}
.frame {{
  width: 1800px; height: 1050px; padding: 26px 32px 22px;
  display: flex; flex-direction: column; justify-content: space-between;
}}
.top-meta {{
  display: flex; justify-content: space-between; align-items: center;
  border-bottom: 2px solid #1e3354; padding-bottom: 14px;
}}
.kicker {{
  font-size: 13.5px; font-weight: 800; letter-spacing: 0.09em; color: #38bdf8;
  text-transform: uppercase; margin-bottom: 5px;
}}
h1 {{ font-size: 26.5px; font-weight: 800; color: #f8fafc; letter-spacing: -0.02em; }}
.sub {{ font-size: 14px; color: #94a3b8; margin-top: 4px; }}
.pills {{ display: flex; gap: 10px; flex-shrink: 0; margin-left: 18px; }}
.pill {{
  padding: 6px 13px; border-radius: 999px; font-size: 12.5px; font-weight: 800; white-space: nowrap;
  border: 1.5px solid #22c55e; background: rgba(34, 197, 94, 0.12); color: #86efac;
}}
.pill.c {{ border-color: #38bdf8; background: rgba(56, 189, 248, 0.14); color: #7dd3fc; }}
.pill.r {{ border-color: #f43f5e; background: rgba(244, 63, 94, 0.14); color: #fda4af; }}
.panels {{
  display: grid; grid-template-columns: 1.02fr 0.98fr; gap: 20px; margin-top: 16px; flex: 1;
}}
.panel {{
  background: rgba(11, 20, 36, 0.94); border: 1.5px solid #1f3454; border-radius: 14px;
  padding: 16px 18px; display: flex; flex-direction: column; justify-content: space-between;
}}
.phdr {{
  display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 8px;
  border-bottom: 1px solid #1a2d49; padding-bottom: 8px;
}}
.phdr h2 {{ font-size: 17px; font-weight: 800; color: #f8fafc; }}
.phdr span {{ font-size: 12px; color: #7dd3fc; font-weight: 700; white-space: nowrap; }}
.kpi-strip {{
  display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-top: 14px;
}}
.kcard {{
  background: #0c172a; border: 1.5px solid #1f3454; border-radius: 10px; padding: 11px 15px;
}}
.kcard .kl {{ font-size: 11.5px; color: #94a3b8; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; }}
.kcard .kv {{ font-size: 20px; font-weight: 800; color: #f8fafc; margin-top: 3px; }}
.kcard .kv.g {{ color: #4ade80; }}
.kcard .kv.c {{ color: #38bdf8; }}
.kcard .kv.a {{ color: #fbbf24; }}
.kcard .ks {{ font-size: 11.5px; color: #94a3b8; margin-top: 2px; }}
.foot {{
  margin-top: 12px; padding: 9px 14px; border-radius: 9px;
  background: rgba(245, 158, 11, 0.1); border: 1px solid rgba(245, 158, 11, 0.42);
  display: flex; justify-content: space-between; align-items: center;
  font-size: 12px; color: #fde68a;
}}
.foot strong {{ color: #fef3c7; }}
</style>
</head>
<body>
<div class="frame">
  <div class="top-meta">
    <div>
      <div class="kicker">VeriSubnet V2.5 &middot; HackQuest 2026 Bittensor Track 1 ($11,000 USDC) &middot; Figure 1 (300 DPI)</div>
      <h1>Live 1-Validator + 4-Miner Loopback Protocol &amp; Hardened O(1) Fiat-Shamir PoI</h1>
      <div class="sub">Zero-dependency Python 3.10+ stdlib (tools/verisubnet_v25_live_e2e_protocol.py &middot; commit {v["commit_short"]}) over live 127.0.0.1:0 HTTP/1.1 TCP sockets</div>
    </div>
    <div class="pills">
      <span class="pill c">0 PyPI Dependencies</span>
      <span class="pill">9 / 9 Honest PoI OK</span>
      <span class="pill r">3 / 3 Live Relay Blocked</span>
    </div>
  </div>

  <div class="panels">
    <div class="panel">
      <div class="phdr">
        <h2>Panel A &mdash; Live Loopback HTTP/1.1 Architecture &amp; Anti-Relay Trap</h2>
        <span>127.0.0.1:0 Ephemeral Ports</span>
      </div>
      <svg viewBox="0 0 830 615" width="100%" height="615">
        <defs>
          <marker id="arr-c" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto">
            <path d="M0,1 L9,5 L0,9 z" fill="#38bdf8"/>
          </marker>
          <marker id="arr-g" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto">
            <path d="M0,1 L9,5 L0,9 z" fill="#22c55e"/>
          </marker>
          <marker id="arr-r" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto">
            <path d="M0,1 L9,5 L0,9 z" fill="#f43f5e"/>
          </marker>
        </defs>

        <!-- Validator Node -->
        <rect x="175" y="10" width="480" height="92" rx="12" fill="#0d1e38" stroke="#38bdf8" stroke-width="2.2"/>
        <text x="415" y="36" text-anchor="middle" fill="#7dd3fc" font-size="13" font-weight="800">LIVE LOOPBACK VALIDATOR NODE</text>
        <text x="415" y="60" text-anchor="middle" fill="#f8fafc" font-size="18" font-weight="800">VeriSubnetValidator &middot; {html.escape(val_short)}</text>
        <text x="415" y="83" text-anchor="middle" fill="#cbd5e1" font-size="12.5">HMAC-SHA256 Signed POST /infer &middot; Unique Challenge Nonce &middot; O(1) Fiat-Shamir Verifier</text>

        <!-- HTTP Red-Team Gate Strip -->
        <rect x="20" y="124" width="790" height="58" rx="9" fill="#091324" stroke="#253b5e" stroke-width="1.4"/>
        <text x="36" y="146" fill="#94a3b8" font-size="11.5" font-weight="800">VERIFIED HTTP/1.1 RED-TEAM PROBES (ALL 4/4 LIVE LOOPBACK):</text>
        <rect x="36" y="153" width="166" height="22" rx="5" fill="rgba(34,197,94,0.18)" stroke="#22c55e"/>
        <text x="119" y="168" text-anchor="middle" fill="#86efac" font-size="11.5" font-weight="800">HTTP 200 &middot; Valid Signed</text>
        <rect x="216" y="153" width="184" height="22" rx="5" fill="rgba(244,63,94,0.18)" stroke="#f43f5e"/>
        <text x="308" y="168" text-anchor="middle" fill="#fda4af" font-size="11.5" font-weight="800">HTTP 401 &middot; Forged HMAC</text>
        <rect x="414" y="153" width="184" height="22" rx="5" fill="rgba(244,63,94,0.18)" stroke="#f43f5e"/>
        <text x="506" y="168" text-anchor="middle" fill="#fda4af" font-size="11.5" font-weight="800">HTTP 403 &middot; Wrong Axon</text>
        <rect x="612" y="153" width="184" height="22" rx="5" fill="rgba(244,63,94,0.18)" stroke="#f43f5e"/>
        <text x="704" y="168" text-anchor="middle" fill="#fda4af" font-size="11.5" font-weight="800">HTTP 409 &middot; Nonce Replay</text>

        <!-- Downward challenge flow: Validator -> HTTP Gate Strip -> 4 Miners (zero crossing text) -->
        <line x1="415" y1="102" x2="415" y2="122" stroke="#38bdf8" stroke-width="2.4" marker-end="url(#arr-c)"/>
        <line x1="112" y1="182" x2="112" y2="230" stroke="#38bdf8" stroke-width="2" marker-end="url(#arr-c)"/>
        <line x1="314" y1="182" x2="314" y2="230" stroke="#38bdf8" stroke-width="2" marker-end="url(#arr-c)"/>
        <line x1="516" y1="182" x2="516" y2="230" stroke="#38bdf8" stroke-width="2" marker-end="url(#arr-c)"/>
        <line x1="718" y1="182" x2="718" y2="230" stroke="#f59e0b" stroke-width="2.2" marker-end="url(#arr-r)"/>

        <!-- UID 0 Honest -->
        <rect x="20" y="236" width="184" height="148" rx="11" fill="#0b1f1a" stroke="#22c55e" stroke-width="2"/>
        <text x="112" y="260" text-anchor="middle" fill="#4ade80" font-size="14" font-weight="800">UID 0 &middot; HONEST</text>
        <text x="112" y="279" text-anchor="middle" fill="#cbd5e1" font-size="11">5HLmYMYp...NBqi</text>
        <text x="112" y="302" text-anchor="middle" fill="#e2e8f0" font-size="12">6L Quantized Forward</text>
        <text x="112" y="320" text-anchor="middle" fill="#94a3b8" font-size="11">Binds H_0 to UID 0 SS58</text>
        <rect x="34" y="336" width="156" height="34" rx="6" fill="rgba(34,197,94,0.16)" stroke="#22c55e"/>
        <text x="112" y="352" text-anchor="middle" fill="#86efac" font-size="11.5" font-weight="800">3/3 Epochs VERIFIED</text>
        <text x="112" y="365" text-anchor="middle" fill="#4ade80" font-size="11" font-weight="700">u16 = 65535 (0.349 TAO)</text>

        <!-- UID 1 Honest -->
        <rect x="222" y="236" width="184" height="148" rx="11" fill="#0b1f1a" stroke="#22c55e" stroke-width="2"/>
        <text x="314" y="260" text-anchor="middle" fill="#4ade80" font-size="14" font-weight="800">UID 1 &middot; HONEST</text>
        <text x="314" y="279" text-anchor="middle" fill="#cbd5e1" font-size="11">5GsPYede...KgDZ</text>
        <text x="314" y="302" text-anchor="middle" fill="#e2e8f0" font-size="12">6L Quantized Forward</text>
        <text x="314" y="320" text-anchor="middle" fill="#94a3b8" font-size="11">Binds H_0 to UID 1 SS58</text>
        <rect x="236" y="336" width="156" height="34" rx="6" fill="rgba(34,197,94,0.16)" stroke="#22c55e"/>
        <text x="314" y="352" text-anchor="middle" fill="#86efac" font-size="11.5" font-weight="800">3/3 Epochs VERIFIED</text>
        <text x="314" y="365" text-anchor="middle" fill="#4ade80" font-size="11" font-weight="700">u16 = 62556 (0.333 TAO)</text>

        <!-- UID 2 Honest -->
        <rect x="424" y="236" width="184" height="148" rx="11" fill="#0b1f1a" stroke="#22c55e" stroke-width="2"/>
        <text x="516" y="260" text-anchor="middle" fill="#4ade80" font-size="14" font-weight="800">UID 2 &middot; HONEST</text>
        <text x="516" y="279" text-anchor="middle" fill="#cbd5e1" font-size="11">5H1z2i38...5AKS</text>
        <text x="516" y="302" text-anchor="middle" fill="#e2e8f0" font-size="12">6L Quantized Forward</text>
        <text x="516" y="320" text-anchor="middle" fill="#94a3b8" font-size="11">Binds H_0 to UID 2 SS58</text>
        <rect x="438" y="336" width="156" height="34" rx="6" fill="rgba(34,197,94,0.16)" stroke="#22c55e"/>
        <text x="516" y="352" text-anchor="middle" fill="#86efac" font-size="11.5" font-weight="800">3/3 Epochs VERIFIED</text>
        <text x="516" y="365" text-anchor="middle" fill="#4ade80" font-size="11" font-weight="700">u16 = 59577 (0.317 TAO)</text>

        <!-- UID 3 Sybil Relay Colluder -->
        <rect x="626" y="236" width="184" height="148" rx="11" fill="#290f19" stroke="#f43f5e" stroke-width="2.4"/>
        <text x="718" y="260" text-anchor="middle" fill="#fda4af" font-size="14" font-weight="800">UID 3 &middot; COLLUDER</text>
        <text x="718" y="279" text-anchor="middle" fill="#fecdd3" font-size="11">5HCPgsse...JVjU</text>
        <text x="718" y="302" text-anchor="middle" fill="#fff1f2" font-size="12">Sybil HTTP Relay Theft</text>
        <text x="718" y="320" text-anchor="middle" fill="#fda4af" font-size="11">Proxies to UID 0, re-signs</text>
        <rect x="640" y="336" width="156" height="34" rx="6" fill="rgba(244,63,94,0.22)" stroke="#f43f5e"/>
        <text x="718" y="352" text-anchor="middle" fill="#fecdd3" font-size="11.5" font-weight="800">3/3 Epochs SLASHED</text>
        <text x="718" y="365" text-anchor="middle" fill="#fb7185" font-size="11" font-weight="700">u16 = 0 (0.000 TAO)</text>

        <!-- Live HTTP Relay Theft Loop (UID 3 -> UID 0 -> UID 3) -->
        <path d="M 718 384 L 718 424 L 112 424 L 112 390" fill="none" stroke="#f43f5e" stroke-width="2.4" stroke-dasharray="7,5" marker-end="url(#arr-r)"/>
        <rect x="175" y="408" width="480" height="28" rx="6" fill="#2b0d17" stroke="#f43f5e" stroke-width="1.3"/>
        <text x="415" y="426" text-anchor="middle" fill="#fecdd3" font-size="12" font-weight="800">LIVE HTTP RELAY: UID 3 forwards prompt to UID 0 &amp; steals H_0..H_6</text>

        <!-- Cryptographic Trap Verdict Box -->
        <rect x="20" y="458" width="790" height="145" rx="12" fill="#180c17" stroke="#f43f5e" stroke-width="2"/>
        <text x="40" y="484" fill="#fda4af" font-size="14" font-weight="800">CRYPTOGRAPHIC ANTI-RELAY DETECTION (ZERO FALSE NEGATIVES)</text>
        <text x="40" y="507" fill="#e2e8f0" font-size="12.5">1. Honest UID 0 computes:   H_0(UID 0) = SHA256("VS25_H0|" || nonce || 5HLmYMYp...NBqi || prompt)</text>
        <text x="40" y="528" fill="#e2e8f0" font-size="12.5">2. Validator expects UID 3: H_0(UID 3) = SHA256("VS25_H0|" || nonce || 5HCPgsse...JVjU || prompt)</text>
        <text x="40" y="549" fill="#fca5a5" font-size="12.5" font-weight="700">3. Strict constant-time mismatch -&gt; HOTKEY_INPUT_MERKLE_MISMATCH_RELAY_BLOCKED (3/3 Epochs)</text>
        <text x="40" y="572" fill="#86efac" font-size="11.5" font-weight="700">Extra red-team modes verified: lazy_layer_skip -&gt; POI_LAYER_COMMITMENT_MISMATCH</text>
        <text x="40" y="590" fill="#86efac" font-size="11.5" font-weight="700">and logits_tamper -&gt; LOGITS_HEAD_MISMATCH (10/10 adversarial tests passing)</text>
      </svg>
    </div>

    <div class="panel">
      <div class="phdr">
        <h2>Panel B &mdash; Hardened O(1) Fiat-Shamir PoI Chain &amp; Speedup</h2>
        <span>Full H_0..H_6 + Preimage Locks</span>
      </div>
      <svg viewBox="0 0 800 615" width="100%" height="615">
        <defs>
          <marker id="arr-b" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
            <path d="M0,1 L9,5 L0,9 z" fill="#64748b"/>
          </marker>
          <marker id="arr-e" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto">
            <path d="M0,1 L9,5 L0,9 z" fill="#22c55e"/>
          </marker>
        </defs>

        <!-- 6-Layer Commitment Chain Header -->
        <text x="16" y="24" fill="#94a3b8" font-size="12.5" font-weight="800">MINER 6-LAYER QUANTIZED INT32/INT64 TRANSFORMER COMMITMENT CHAIN (MHA + SwiGLU)</text>

        <!-- H_0..H_6 + Logits Nodes -->
        <rect x="16" y="40" width="84" height="68" rx="8" fill="#10233f" stroke="#38bdf8" stroke-width="1.8"/>
        <text x="58" y="64" text-anchor="middle" fill="#7dd3fc" font-size="14" font-weight="800">H_0</text>
        <text x="58" y="81" text-anchor="middle" fill="#cbd5e1" font-size="10">SS58+Nonce</text>
        <text x="58" y="96" text-anchor="middle" fill="#94a3b8" font-size="9.5">Identity Pin</text>
        <line x1="100" y1="74" x2="112" y2="74" stroke="#64748b" stroke-width="1.8" marker-end="url(#arr-b)"/>

        <rect x="114" y="40" width="74" height="68" rx="8" fill="#0d1a30" stroke="#334155" stroke-width="1.5"/>
        <text x="151" y="64" text-anchor="middle" fill="#f8fafc" font-size="13.5" font-weight="800">L1 / H_1</text>
        <text x="151" y="83" text-anchor="middle" fill="#94a3b8" font-size="10">salt_1</text>
        <line x1="188" y1="74" x2="200" y2="74" stroke="#64748b" stroke-width="1.8" marker-end="url(#arr-b)"/>

        <rect x="202" y="40" width="74" height="68" rx="8" fill="#0d1a30" stroke="#334155" stroke-width="1.5"/>
        <text x="239" y="64" text-anchor="middle" fill="#f8fafc" font-size="13.5" font-weight="800">L2 / H_2</text>
        <text x="239" y="83" text-anchor="middle" fill="#94a3b8" font-size="10">spot_in</text>
        <line x1="276" y1="74" x2="288" y2="74" stroke="#22c55e" stroke-width="2" marker-end="url(#arr-e)"/>

        <!-- Highlighted Spot-Checked Layer l* = 3 -->
        <rect x="290" y="34" width="90" height="80" rx="9" fill="#0c2a21" stroke="#22c55e" stroke-width="2.6"/>
        <text x="335" y="56" text-anchor="middle" fill="#4ade80" font-size="11" font-weight="800">SPOT l* = 3</text>
        <text x="335" y="75" text-anchor="middle" fill="#f8fafc" font-size="14" font-weight="800">L3 / H_3</text>
        <text x="335" y="96" text-anchor="middle" fill="#86efac" font-size="10" font-weight="700">O(1) Replayed</text>
        <line x1="380" y1="74" x2="392" y2="74" stroke="#64748b" stroke-width="1.8" marker-end="url(#arr-b)"/>

        <rect x="394" y="40" width="74" height="68" rx="8" fill="#0d1a30" stroke="#334155" stroke-width="1.5"/>
        <text x="431" y="64" text-anchor="middle" fill="#f8fafc" font-size="13.5" font-weight="800">L4 / H_4</text>
        <text x="431" y="83" text-anchor="middle" fill="#94a3b8" font-size="10">salt_4</text>
        <line x1="468" y1="74" x2="480" y2="74" stroke="#64748b" stroke-width="1.8" marker-end="url(#arr-b)"/>

        <rect x="482" y="40" width="74" height="68" rx="8" fill="#0d1a30" stroke="#334155" stroke-width="1.5"/>
        <text x="519" y="64" text-anchor="middle" fill="#f8fafc" font-size="13.5" font-weight="800">L5 / H_5</text>
        <text x="519" y="83" text-anchor="middle" fill="#94a3b8" font-size="10">salt_5</text>
        <line x1="556" y1="74" x2="568" y2="74" stroke="#64748b" stroke-width="1.8" marker-end="url(#arr-b)"/>

        <rect x="570" y="40" width="84" height="68" rx="8" fill="#171235" stroke="#a855f7" stroke-width="2"/>
        <text x="612" y="64" text-anchor="middle" fill="#d8b4fe" font-size="13.5" font-weight="800">L6 / H_6</text>
        <text x="612" y="81" text-anchor="middle" fill="#e2e8f0" font-size="10">final_state</text>
        <text x="612" y="96" text-anchor="middle" fill="#c084fc" font-size="9.5">Preimage Pin</text>
        <line x1="654" y1="74" x2="668" y2="74" stroke="#a855f7" stroke-width="2" marker-end="url(#arr-b)"/>

        <rect x="670" y="40" width="114" height="68" rx="8" fill="#1c1917" stroke="#fbbf24" stroke-width="1.8"/>
        <text x="727" y="64" text-anchor="middle" fill="#fde68a" font-size="13" font-weight="800">logits_sha256</text>
        <text x="727" y="82" text-anchor="middle" fill="#e2e8f0" font-size="10">Head Binding</text>
        <text x="727" y="96" text-anchor="middle" fill="#fcd34d" font-size="9.5">Tamper Reject</text>

        <!-- Full-Chain Fiat-Shamir Challenge Box -->
        <rect x="16" y="132" width="768" height="72" rx="10" fill="#0d1b31" stroke="#38bdf8" stroke-width="1.8"/>
        <text x="34" y="156" fill="#7dd3fc" font-size="13" font-weight="800">V2.5 HARDENED FULL-CHAIN FIAT-SHAMIR SPOT CHALLENGE (BLOCKS GRINDING)</text>
        <text x="34" y="182" fill="#f8fafc" font-size="12" font-weight="700" font-family="DejaVu Sans Mono, monospace">l* = 1 + (SHA256("VS25_FS|" || H_0 || H_1 || ... || H_6 || logits_sha256)[0] % 6)</text>

        <!-- Two Preimage Hardening Gates -->
        <rect x="16" y="222" width="374" height="128" rx="10" fill="#131029" stroke="#a855f7" stroke-width="1.8"/>
        <text x="34" y="247" fill="#d8b4fe" font-size="13.5" font-weight="800">HARDENING GATE 1 &mdash; H_6 PREIMAGE LOCK</text>
        <text x="34" y="272" fill="#f8fafc" font-size="12.5" font-family="DejaVu Sans Mono, monospace">H_6 == H_LAYER(6, H_5, final_state)</text>
        <text x="34" y="296" fill="#cbd5e1" font-size="12">Verifies final_state hashes to H_6 AND drives</text>
        <text x="34" y="314" fill="#cbd5e1" font-size="12">output head logits_sha256. Closes forged-logit</text>
        <text x="34" y="332" fill="#86efac" font-size="12" font-weight="700">skip attacks when spot layer l* &lt; 6.</text>

        <rect x="410" y="222" width="374" height="128" rx="10" fill="#0b201c" stroke="#22c55e" stroke-width="1.8"/>
        <text x="428" y="247" fill="#86efac" font-size="13.5" font-weight="800">HARDENING GATE 2 &mdash; H_(l*-1) INPUT LOCK</text>
        <text x="428" y="272" fill="#f8fafc" font-size="12.5" font-family="DejaVu Sans Mono, monospace">H_(l*-1) == H_LAYER(l*-1, H_(l*-2), spot_in)</text>
        <text x="428" y="296" fill="#cbd5e1" font-size="12">Verifies spot_in matches H_(l*-1) (or initial_state</text>
        <text x="428" y="314" fill="#cbd5e1" font-size="12">when l*=1) before replaying single layer l*.</text>
        <text x="428" y="332" fill="#86efac" font-size="12" font-weight="700">Closes forged-input splice attacks completely.</text>

        <!-- O(1) Verification Asymmetry Chart -->
        <rect x="16" y="370" width="768" height="233" rx="12" fill="#091324" stroke="#253b5e" stroke-width="1.5"/>
        <text x="36" y="397" fill="#f8fafc" font-size="14.5" font-weight="800">VERIFIED O(1) COMPUTE ASYMMETRY (6-LAYER MINER VS 1-LAYER VALIDATOR)</text>

        <text x="36" y="428" fill="#cbd5e1" font-size="12.5" font-weight="700">V2.5 Live Loopback (127.0.0.1:0, 0 PyPI Deps, Pure Python stdlib)</text>
        <text x="36" y="454" fill="#94a3b8" font-size="12">Miner Full 6L</text>
        <rect x="160" y="438" width="460" height="22" rx="4" fill="#38bdf8"/>
        <text x="630" y="454" fill="#f8fafc" font-size="12.5" font-weight="800">20.38 ms mean</text>

        <text x="36" y="486" fill="#94a3b8" font-size="12">Validator O(1)</text>
        <rect x="160" y="470" width="88" height="22" rx="4" fill="#22c55e"/>
        <text x="258" y="486" fill="#4ade80" font-size="12.5" font-weight="800">3.89 ms (5.23x nice-19 | 8.11x-9.09x unloaded)</text>

        <line x1="36" y1="508" x2="764" y2="508" stroke="#1e293b" stroke-width="1"/>

        <text x="36" y="532" fill="#cbd5e1" font-size="12.5" font-weight="700">V2.0 Multi-Process Axon/Dendrite TCP Neurons (4 OS Subprocesses)</text>
        <text x="36" y="558" fill="#94a3b8" font-size="12">Miner Full 6L</text>
        <rect x="160" y="542" width="460" height="22" rx="4" fill="#0ea5e9"/>
        <text x="630" y="558" fill="#f8fafc" font-size="12.5" font-weight="800">87.66 ms mean</text>

        <text x="36" y="590" fill="#94a3b8" font-size="12">Validator O(1)</text>
        <rect x="160" y="574" width="94" height="22" rx="4" fill="#10b981"/>
        <text x="264" y="590" fill="#4ade80" font-size="12.5" font-weight="800">17.93 ms (4.89x verified | 17/17 attacks blocked)</text>
      </svg>
    </div>
  </div>

  <div class="kpi-strip">
    <div class="kcard">
      <div class="kl">Live Loopback Nodes</div>
      <div class="kv c">1 Val + 4 Miners</div>
      <div class="ks">3 honest (UID 0..2) + 1 colluder (UID 3)</div>
    </div>
    <div class="kcard">
      <div class="kl">Honest PoI Verification</div>
      <div class="kv g">9 / 9 (100.0%)</div>
      <div class="ks">Full H_0..H_6 + H_6 &amp; H_(l*-1) preimages</div>
    </div>
    <div class="kcard">
      <div class="kl">Adversarial Blocking</div>
      <div class="kv g">3/3 Relay &middot; 401/403/409</div>
      <div class="ks">Zero false negatives across 10/10 unit tests</div>
    </div>
    <div class="kcard">
      <div class="kl">O(1) Speedup Ratio</div>
      <div class="kv a">4.89x &ndash; 9.09x</div>
      <div class="ks">1-layer validator replay vs 6-layer miner</div>
    </div>
  </div>

  <div class="foot">
    <span><strong>Honest Localnet &amp; Testnet Scope Disclosure:</strong> local_loopback_http_e2e_verified = true &middot; live_testnet_netuid_registered = false &middot; live_mainnet_tao_claimed = false &middot; onchain_extrinsics_broadcast = false &middot; fabricated_tx_hashes = 0</span>
    <span><strong>Repo:</strong> github.com/duongynhi000006-tech/verisubnet-bittensor-v1</span>
  </div>
</div>
</body>
</html>
"""


def build_fig2_html() -> str:
    """1800x1050 CSS px rendered at device_scale_factor=2 -> 3600x2100 px @ 300 DPI."""
    v = V25_E2E_PINNED
    nodes = v["nodes"]
    bar_rows: List[str] = []
    max_w = 65535
    for idx, nd in enumerate(nodes):
        y = 26 + idx * 68
        is_col = nd["role"] != "honest"
        bar_w = 8 if is_col else max(24, round((nd["weight_u16"] / max_w) * 245))
        bar_col = "#f43f5e" if is_col else ("#22c55e" if idx == 0 else ("#38bdf8" if idx == 1 else "#818cf8"))
        role_lbl = "UID 3 COLLUDER" if is_col else f"UID {nd['uid']} HONEST"
        role_col = "#fda4af" if is_col else "#f8fafc"
        line1 = (
            "u16 = 0  |  0.00% SHARE -- SLASHED"
            if is_col
            else f"u16 = {nd['weight_u16']}  ({nd['share_pct']:.2f}% share)"
        )
        line2 = (
            "0 rao  (0.000000 TAO emission drain)"
            if is_col
            else f"{nd['emission_rao']:,} rao  ({nd['emission_tao']} TAO)"
        )
        val_col = "#fb7185" if is_col else "#86efac"
        sub_col = "#fda4af" if is_col else "#cbd5e1"
        bar_rows.append(
            f'<text x="14" y="{y + 18}" fill="{role_col}" font-size="14" font-weight="800">{role_lbl}</text>'
            f'<text x="14" y="{y + 37}" fill="#94a3b8" font-size="11.5">{html.escape(nd["ss58_short"])}</text>'
            f'<rect x="172" y="{y + 6}" width="{bar_w}" height="28" rx="5" fill="{bar_col}"/>'
            f'<text x="{172 + bar_w + 14}" y="{y + 18}" fill="{val_col}" font-size="13.5" font-weight="800">{line1}</text>'
            f'<text x="{172 + bar_w + 14}" y="{y + 37}" fill="{sub_col}" font-size="12" font-weight="700">{line2}</text>'
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
html, body {{
  width: 1800px; height: 1050px; overflow: hidden;
  background: #060b14;
  background-image: radial-gradient(circle at top right, #161438 0%, #060b14 56%);
  font-family: "DejaVu Sans", "Liberation Sans", system-ui, sans-serif;
  color: #e2e8f0;
}}
.frame {{
  width: 1800px; height: 1050px; padding: 26px 32px 22px;
  display: flex; flex-direction: column; justify-content: space-between;
}}
.top-meta {{
  display: flex; justify-content: space-between; align-items: center;
  border-bottom: 2px solid #1e3354; padding-bottom: 13px;
}}
.kicker {{
  font-size: 13.5px; font-weight: 800; letter-spacing: 0.09em; color: #4ade80;
  text-transform: uppercase; margin-bottom: 5px;
}}
h1 {{ font-size: 23px; font-weight: 800; color: #f8fafc; letter-spacing: -0.02em; }}
.sub {{ font-size: 14px; color: #94a3b8; margin-top: 4px; }}
.pills {{ display: flex; gap: 10px; flex-shrink: 0; margin-left: 18px; }}
.pill {{
  padding: 6px 13px; border-radius: 999px; font-size: 12.5px; font-weight: 800; white-space: nowrap;
  border: 1.5px solid #22c55e; background: rgba(34, 197, 94, 0.12); color: #86efac;
}}
.pill.v {{ border-color: #a855f7; background: rgba(168, 85, 247, 0.14); color: #d8b4fe; }}
.pill.c {{ border-color: #38bdf8; background: rgba(56, 189, 248, 0.14); color: #7dd3fc; }}
.top-grid {{
  display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-top: 15px;
}}
.panel {{
  background: rgba(11, 20, 36, 0.94); border: 1.5px solid #1f3454; border-radius: 14px;
  padding: 15px 18px; display: flex; flex-direction: column; justify-content: space-between;
}}
.phdr {{
  display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 8px;
  border-bottom: 1px solid #1a2d49; padding-bottom: 7px;
}}
.phdr h2 {{ font-size: 16.5px; font-weight: 800; color: #f8fafc; }}
.phdr span {{ font-size: 12px; color: #7dd3fc; font-weight: 700; white-space: nowrap; }}
.inv-bar {{
  margin-top: 6px; padding: 8px 12px; border-radius: 8px;
  background: rgba(34, 197, 94, 0.11); border: 1px solid rgba(34, 197, 94, 0.35);
  font-size: 12.5px; color: #bbf7d0; font-weight: 700;
}}
.scale-panel {{
  margin-top: 15px; background: rgba(11, 20, 36, 0.96); border: 1.5px solid #2a3f66;
  border-radius: 14px; padding: 15px 20px;
}}
.foot {{
  margin-top: 12px; padding: 9px 14px; border-radius: 9px;
  background: rgba(245, 158, 11, 0.1); border: 1px solid rgba(245, 158, 11, 0.42);
  display: flex; justify-content: space-between; align-items: center;
  font-size: 12px; color: #fde68a;
}}
.foot strong {{ color: #fef3c7; }}
</style>
</head>
<body>
<div class="frame">
  <div class="top-meta">
    <div>
      <div class="kicker">VeriSubnet V2.5 &middot; Consensus, Merkle Transparency Log &amp; Substrate SCALE Wire Proof &middot; Figure 2 (300 DPI)</div>
      <h1>Yuma Colluder Slash, RFC-6962 Consistency &amp; 30-Byte SCALE set_weights</h1>
      <div class="sub">Converged Bittensor u16 weights [65535, 62556, 59577, 0] &middot; 0-rao conservation drift &middot; Exact Substrate SubtensorModule.set_weights roundtrip</div>
    </div>
    <div class="pills">
      <span class="pill">Colluder = 0.000000 TAO</span>
      <span class="pill v">RFC-6962 Size 4 -&gt; 12</span>
      <span class="pill c">30-Byte SCALE Verified</span>
    </div>
  </div>

  <div class="top-grid">
    <div class="panel">
      <div class="phdr">
        <h2>Panel A &mdash; Converged u16 Weights &amp; Fixed-Point Yuma Split</h2>
        <span>KAPPA_U16 = 32768 (0x8000)</span>
      </div>
      <svg viewBox="0 0 830 300" width="100%" height="300">
        {"".join(bar_rows)}
      </svg>
      <div class="inv-bar">
        Exact Conservation Proof: 349,207,111 + 333,333,333 + 317,459,556 + 0 = 1,000,000,000 rao (1.000000 TAO) &middot; conservation_drift_rao = 0
      </div>
    </div>

    <div class="panel">
      <div class="phdr">
        <h2>Panel B &mdash; RFC-6962 Audit Log (4 -&gt; 8 -&gt; 12) &amp; CRv3 Timelock</h2>
        <span>Domain-Separated SHA-256 + BLAKE2b</span>
      </div>
      <svg viewBox="0 0 830 342" width="100%" height="342">
        <defs>
          <marker id="arr-v" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto">
            <path d="M0,1 L9,5 L0,9 z" fill="#a855f7"/>
          </marker>
          <marker id="arr-g2" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto">
            <path d="M0,1 L9,5 L0,9 z" fill="#22c55e"/>
          </marker>
        </defs>

        <text x="12" y="20" fill="#cbd5e1" font-size="12.5" font-weight="800">1. APPEND-ONLY RFC-6962 MERKLE TRANSPARENCY LOG (0x00 LEAF / 0x01 NODE)</text>

        <!-- Epoch 1 -->
        <rect x="12" y="34" width="242" height="92" rx="10" fill="#0d1b31" stroke="#38bdf8" stroke-width="1.8"/>
        <text x="133" y="57" text-anchor="middle" fill="#7dd3fc" font-size="13.5" font-weight="800">EPOCH 1 &middot; size = 4</text>
        <text x="133" y="79" text-anchor="middle" fill="#f8fafc" font-size="12" font-family="DejaVu Sans Mono, monospace">170d1b23bf764cad...</text>
        <text x="133" y="100" text-anchor="middle" fill="#86efac" font-size="11.5" font-weight="700">3 Honest OK &middot; 1 Slashed</text>
        <text x="133" y="116" text-anchor="middle" fill="#94a3b8" font-size="10.5">Inclusion verified: Leaf 0 &amp; Leaf 3</text>

        <line x1="254" y1="80" x2="290" y2="80" stroke="#a855f7" stroke-width="2" marker-end="url(#arr-v)"/>

        <!-- Epoch 2 -->
        <rect x="294" y="34" width="242" height="92" rx="10" fill="#0d1b31" stroke="#818cf8" stroke-width="1.8"/>
        <text x="415" y="57" text-anchor="middle" fill="#c7d2fe" font-size="13.5" font-weight="800">EPOCH 2 &middot; size = 8</text>
        <text x="415" y="79" text-anchor="middle" fill="#f8fafc" font-size="12" font-family="DejaVu Sans Mono, monospace">031c22afdcd0d561...</text>
        <text x="415" y="100" text-anchor="middle" fill="#86efac" font-size="11.5" font-weight="700">3 Honest OK &middot; 1 Slashed</text>
        <text x="415" y="116" text-anchor="middle" fill="#94a3b8" font-size="10.5">Cumulative 8 live HTTP receipts</text>

        <line x1="536" y1="80" x2="572" y2="80" stroke="#a855f7" stroke-width="2" marker-end="url(#arr-v)"/>

        <!-- Epoch 3 -->
        <rect x="576" y="34" width="242" height="92" rx="10" fill="#0c2620" stroke="#22c55e" stroke-width="2.2"/>
        <text x="697" y="57" text-anchor="middle" fill="#4ade80" font-size="13.5" font-weight="800">EPOCH 3 &middot; size = 12</text>
        <text x="697" y="79" text-anchor="middle" fill="#f8fafc" font-size="12" font-family="DejaVu Sans Mono, monospace">a61ab2433614b562...</text>
        <text x="697" y="100" text-anchor="middle" fill="#86efac" font-size="11.5" font-weight="700">9 Honest OK &middot; 3 Slashed</text>
        <text x="697" y="116" text-anchor="middle" fill="#94a3b8" font-size="10.5">Final signed audit log root</text>

        <!-- Consistency proof arc -->
        <path d="M 133 126 L 133 160 L 697 160 L 697 132" fill="none" stroke="#22c55e" stroke-width="2.2" marker-end="url(#arr-g2)"/>
        <rect x="158" y="145" width="514" height="28" rx="6" fill="#0b241c" stroke="#22c55e" stroke-width="1.4"/>
        <text x="415" y="163" text-anchor="middle" fill="#86efac" font-size="10.2" font-weight="800">Consistency (4 -&gt; 12): 2 hashes (caafbef2..., 5284af68...) -&gt; leaves[:4]</text>

        <!-- CRv3 Commit-Reveal Section -->
        <text x="12" y="206" fill="#cbd5e1" font-size="12.5" font-weight="800">2. COMMIT-REVEAL V3 (CRv3) WEIGHT TIMELOCK (BLAKE2b-256)</text>
        <rect x="12" y="218" width="806" height="114" rx="11" fill="#131029" stroke="#a855f7" stroke-width="1.8"/>

        <rect x="28" y="234" width="278" height="82" rx="8" fill="#1c153a" stroke="#c084fc" stroke-width="1.4"/>
        <text x="167" y="255" text-anchor="middle" fill="#e9d5ff" font-size="13" font-weight="800">COMMIT &middot; Block 1000</text>
        <text x="167" y="276" text-anchor="middle" fill="#f8fafc" font-size="11.5" font-family="DejaVu Sans Mono, monospace">4b3176b46cfe68e2...</text>
        <text x="167" y="298" text-anchor="middle" fill="#cbd5e1" font-size="11">Hides u16 weights + 32B salt</text>

        <line x1="306" y1="275" x2="518" y2="275" stroke="#c084fc" stroke-width="2.2" stroke-dasharray="6,4" marker-end="url(#arr-v)"/>
        <rect x="332" y="253" width="164" height="44" rx="7" fill="#0d1527" stroke="#6366f1"/>
        <text x="414" y="271" text-anchor="middle" fill="#a5b4fc" font-size="11.5" font-weight="800">reveal_period = 12</text>
        <text x="414" y="287" text-anchor="middle" fill="#94a3b8" font-size="10.5">Blocks 1000 -&gt; 1014</text>

        <rect x="524" y="234" width="278" height="82" rx="8" fill="#0c2620" stroke="#22c55e" stroke-width="1.6"/>
        <text x="663" y="255" text-anchor="middle" fill="#86efac" font-size="13" font-weight="800">REVEAL &middot; Block 1014</text>
        <text x="663" y="276" text-anchor="middle" fill="#4ade80" font-size="11.5" font-weight="800">CRV3_REVEAL_VERIFIED_OK</text>
        <text x="663" y="298" text-anchor="middle" fill="#cbd5e1" font-size="11">Tampered weights/early reveal rejected</text>
      </svg>
    </div>
  </div>

  <div class="scale-panel">
    <div class="phdr">
      <h2>Panel C &mdash; Exact 30-Byte Substrate SCALE Wire Layout (SubtensorModule.set_weights &middot; Roundtrip Verified)</h2>
      <span>BLAKE2b-256: 6d0dc308fc26cc53...</span>
    </div>
    <svg viewBox="0 0 1700 228" width="100%" height="228">
      <!-- Offset ruler labels -->
      <text x="14" y="22" fill="#94a3b8" font-size="12" font-weight="700">Offset 0</text>
      <text x="136" y="22" fill="#94a3b8" font-size="12" font-weight="700">Offset 1</text>
      <text x="258" y="22" fill="#94a3b8" font-size="12" font-weight="700">Offset 2..3</text>
      <text x="412" y="22" fill="#94a3b8" font-size="12" font-weight="700">Offset 4</text>
      <text x="540" y="22" fill="#94a3b8" font-size="12" font-weight="700">Offsets 5..12 (8 bytes)</text>
      <text x="872" y="22" fill="#94a3b8" font-size="12" font-weight="700">Offset 13</text>
      <text x="1000" y="22" fill="#94a3b8" font-size="12" font-weight="700">Offsets 14..21 (8 bytes)</text>
      <text x="1388" y="22" fill="#94a3b8" font-size="12" font-weight="700">Offsets 22..29 (8 bytes)</text>

      <!-- 8 SCALE Byte Boxes -->
      <rect x="10" y="34" width="116" height="96" rx="8" fill="#172554" stroke="#38bdf8" stroke-width="2"/>
      <text x="68" y="61" text-anchor="middle" fill="#7dd3fc" font-size="12.5" font-weight="800">PALLET (1B)</text>
      <text x="68" y="88" text-anchor="middle" fill="#f8fafc" font-size="18" font-weight="800" font-family="DejaVu Sans Mono, monospace">0x07</text>
      <text x="68" y="114" text-anchor="middle" fill="#cbd5e1" font-size="11">Subtensor (7)</text>

      <rect x="132" y="34" width="116" height="96" rx="8" fill="#172554" stroke="#38bdf8" stroke-width="2"/>
      <text x="190" y="61" text-anchor="middle" fill="#7dd3fc" font-size="12.5" font-weight="800">CALL (1B)</text>
      <text x="190" y="88" text-anchor="middle" fill="#f8fafc" font-size="18" font-weight="800" font-family="DejaVu Sans Mono, monospace">0x00</text>
      <text x="190" y="114" text-anchor="middle" fill="#cbd5e1" font-size="11">set_weights (0)</text>

      <rect x="254" y="34" width="148" height="96" rx="8" fill="#1e1b4b" stroke="#818cf8" stroke-width="2"/>
      <text x="328" y="61" text-anchor="middle" fill="#c7d2fe" font-size="12.5" font-weight="800">NETUID (u16_le)</text>
      <text x="328" y="88" text-anchor="middle" fill="#f8fafc" font-size="18" font-weight="800" font-family="DejaVu Sans Mono, monospace">01 00</text>
      <text x="328" y="114" text-anchor="middle" fill="#cbd5e1" font-size="11">netuid = 1</text>

      <rect x="408" y="34" width="122" height="96" rx="8" fill="#1e293b" stroke="#94a3b8" stroke-width="1.8"/>
      <text x="469" y="61" text-anchor="middle" fill="#cbd5e1" font-size="12" font-weight="800">COMPACT (1B)</text>
      <text x="469" y="88" text-anchor="middle" fill="#f8fafc" font-size="18" font-weight="800" font-family="DejaVu Sans Mono, monospace">0x10</text>
      <text x="469" y="114" text-anchor="middle" fill="#94a3b8" font-size="11">len(dests) = 4</text>

      <rect x="536" y="34" width="326" height="96" rx="8" fill="#0d232b" stroke="#22d3ee" stroke-width="2"/>
      <text x="699" y="61" text-anchor="middle" fill="#67e8f9" font-size="12.5" font-weight="800">DESTS: Vec&lt;u16_le&gt; (4 UIDs = 8 Bytes)</text>
      <text x="699" y="88" text-anchor="middle" fill="#f8fafc" font-size="17" font-weight="800" font-family="DejaVu Sans Mono, monospace">0000  0100  0200  0300</text>
      <text x="699" y="114" text-anchor="middle" fill="#cbd5e1" font-size="11.5">dests = [0, 1, 2, 3]</text>

      <rect x="868" y="34" width="122" height="96" rx="8" fill="#1e293b" stroke="#94a3b8" stroke-width="1.8"/>
      <text x="929" y="61" text-anchor="middle" fill="#cbd5e1" font-size="12" font-weight="800">COMPACT (1B)</text>
      <text x="929" y="88" text-anchor="middle" fill="#f8fafc" font-size="18" font-weight="800" font-family="DejaVu Sans Mono, monospace">0x10</text>
      <text x="929" y="114" text-anchor="middle" fill="#94a3b8" font-size="11">len(weights) = 4</text>

      <rect x="996" y="34" width="382" height="96" rx="8" fill="#0b241c" stroke="#22c55e" stroke-width="2.4"/>
      <text x="1187" y="61" text-anchor="middle" fill="#86efac" font-size="12.5" font-weight="800">WEIGHTS: Vec&lt;u16_le&gt; (Colluder UID 3 = 0x0000!)</text>
      <text x="1187" y="88" text-anchor="middle" fill="#f8fafc" font-size="17" font-weight="800" font-family="DejaVu Sans Mono, monospace">ffff  5cf4  b9e8  <tspan fill="#fb7185">0000</tspan></text>
      <text x="1187" y="114" text-anchor="middle" fill="#bbf7d0" font-size="11.5">weights = [65535, 62556, 59577, 0]</text>

      <rect x="1384" y="34" width="306" height="96" rx="8" fill="#231c0d" stroke="#f59e0b" stroke-width="2"/>
      <text x="1537" y="61" text-anchor="middle" fill="#fde68a" font-size="12.5" font-weight="800">VERSION_KEY: u64_le (8 Bytes)</text>
      <text x="1537" y="88" text-anchor="middle" fill="#f8fafc" font-size="16.5" font-weight="800" font-family="DejaVu Sans Mono, monospace">fa00000000000000</text>
      <text x="1537" y="114" text-anchor="middle" fill="#fef3c7" font-size="11.5">version_key = 250 (0xfa)</text>

      <!-- Full encoded hex bar -->
      <rect x="10" y="148" width="1680" height="68" rx="9" fill="#081020" stroke="#1f3454" stroke-width="1.5"/>
      <text x="28" y="175" fill="#7dd3fc" font-size="13" font-weight="800">EXACT 30-BYTE CALL SCALE HEX (ROUNDTRIP DECODED):</text>
      <text x="456" y="175" fill="#4ade80" font-size="14.5" font-weight="800" font-family="DejaVu Sans Mono, monospace">{v["scale"]["call_scale_hex"]}</text>
      <text x="28" y="202" fill="#94a3b8" font-size="12">Reproduce offline (0 PyPI deps): python3 -O -B -W error tools/verisubnet_v25_live_e2e_protocol.py --decode-set-weights {v["scale"]["call_scale_hex"]}</text>
    </svg>
  </div>

  <div class="foot">
    <span><strong>Honest Localnet &amp; Testnet Scope Disclosure:</strong> local_loopback_http_e2e_verified = true &middot; live_testnet_netuid_registered = false &middot; live_mainnet_tao_claimed = false &middot; onchain_extrinsics_broadcast = false &middot; fabricated_tx_hashes = 0</span>
    <span><strong>Verified Receipt:</strong> tools/verisubnet_v25_live_e2e_protocol.py (98847617...)</span>
  </div>
</div>
</body>
</html>
"""


def build_deck_html(
    portal_data: Dict[str, Any],
    favicon_svg_b64: str,
    fig1_b64: str,
    fig2_b64: str,
    census_fig_b64: str,
) -> str:
    """10-slide 16:9 vector PDF (1920x1080 CSS -> 20in x 11.25in = 1440 x 810 pt)."""
    v = V25_E2E_PINNED
    finney_block = portal_data["finney"]["block_number"]
    finney_hash_short = portal_data["finney"]["block_hash"][:14] + "..."

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>VeriSubnet V2.5 -- HackQuest 2026 Bittensor Global Hackathon Flagship Pitch Deck</title>
<style>
@page {{
  size: 20in 11.25in;
  margin: 0;
}}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
html, body {{
  background: #060b14;
  color: #e2e8f0;
  font-family: "DejaVu Sans", "Liberation Sans", system-ui, sans-serif;
  -webkit-print-color-adjust: exact;
  print-color-adjust: exact;
}}
a {{ color: inherit; text-decoration: none; }}
.slide {{
  width: 1920px; height: 1080px;
  padding: 50px 66px 40px;
  position: relative; overflow: hidden;
  page-break-after: always; break-after: page;
  display: flex; flex-direction: column; justify-content: space-between;
  background: #060b14;
  background-image: radial-gradient(circle at top left, #102446 0%, #060b14 55%);
}}
.slide.alt {{
  background-image: radial-gradient(circle at top right, #18133b 0%, #060b14 56%);
}}
.slide:last-child {{ page-break-after: auto; break-after: auto; }}
.shdr {{
  display: flex; justify-content: space-between; align-items: flex-start;
  border-bottom: 2px solid #1e3354; padding-bottom: 16px;
}}
.kicker {{
  font-size: 16px; font-weight: 800; letter-spacing: 0.1em; text-transform: uppercase;
  color: #38bdf8; margin-bottom: 6px;
}}
.kicker.g {{ color: #4ade80; }}
.kicker.v {{ color: #c084fc; }}
.kicker.a {{ color: #fbbf24; }}
.shdr h1 {{ font-size: 40px; font-weight: 800; color: #f8fafc; letter-spacing: -0.02em; line-height: 1.15; }}
.shdr .sub {{ font-size: 18px; color: #94a3b8; margin-top: 6px; }}
.snum {{
  font-size: 16px; font-weight: 800; color: #7dd3fc;
  padding: 8px 18px; border-radius: 999px; border: 1.5px solid #26416b;
  background: rgba(15, 29, 54, 0.9); white-space: nowrap; flex-shrink: 0; margin-left: 24px;
}}
.sbody {{ flex: 1; display: flex; flex-direction: column; justify-content: center; gap: 22px; padding: 18px 0; }}
.sfoot {{
  border-top: 1.5px solid #1a2d49; padding-top: 12px;
  display: flex; justify-content: space-between; align-items: center;
  font-size: 14.5px; color: #94a3b8;
}}
.grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 24px; }}
.grid-3 {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; }}
.grid-4 {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 18px; }}
.card {{
  background: rgba(11, 20, 36, 0.94); border: 1.5px solid #1f3454; border-radius: 14px;
  padding: 22px 24px;
}}
.card.g {{ border-color: #166534; background: rgba(10, 29, 24, 0.92); }}
.card.r {{ border-color: #881337; background: rgba(34, 12, 22, 0.92); }}
.card.v {{ border-color: #581c87; background: rgba(20, 14, 42, 0.92); }}
.card.c {{ border-color: #075985; background: rgba(10, 25, 46, 0.94); }}
.card h2 {{ font-size: 22px; font-weight: 800; color: #f8fafc; margin-bottom: 10px; }}
.card h3 {{ font-size: 18px; font-weight: 800; color: #7dd3fc; margin-bottom: 8px; }}
.card p {{ font-size: 16.5px; color: #cbd5e1; line-height: 1.48; }}
.big-num {{ font-size: 38px; font-weight: 800; color: #f8fafc; margin: 6px 0; }}
.big-num.g {{ color: #4ade80; }}
.big-num.c {{ color: #38bdf8; }}
.big-num.r {{ color: #fb7185; }}
.big-num.a {{ color: #fbbf24; }}
.ul {{ list-style: none; display: flex; flex-direction: column; gap: 10px; }}
.ul li {{
  font-size: 16.5px; color: #e2e8f0; line-height: 1.44; padding-left: 20px; position: relative;
}}
.ul li::before {{
  content: ""; position: absolute; left: 0; top: 9px; width: 9px; height: 9px;
  border-radius: 999px; background: #38bdf8;
}}
.ul.g li::before {{ background: #4ade80; }}
.ul.r li::before {{ background: #fb7185; }}
.mono {{ font-family: "DejaVu Sans Mono", "Liberation Mono", monospace; font-size: 14.5px; color: #7dd3fc; }}
.cta-row {{ display: flex; gap: 16px; flex-wrap: nowrap; }}
.cta {{
  flex: 1; text-align: center; padding: 14px 18px; border-radius: 10px;
  font-size: 16px; font-weight: 800; white-space: nowrap;
  border: 1.8px solid #38bdf8; background: rgba(56, 189, 248, 0.14); color: #e0f2fe;
}}
.cta.g {{ border-color: #22c55e; background: rgba(34, 197, 94, 0.16); color: #dcfce7; }}
.cta.v {{ border-color: #a855f7; background: rgba(168, 85, 247, 0.16); color: #f3e8ff; }}
.cta.a {{ border-color: #f59e0b; background: rgba(245, 158, 11, 0.15); color: #fef3c7; }}
.fig-box {{
  background: #081020; border: 1.5px solid #243b60; border-radius: 14px;
  padding: 10px; display: flex; justify-content: center; align-items: center;
}}
.fig-box img {{
  max-width: 100%; max-height: 645px; width: auto; height: auto; border-radius: 8px; display: block;
}}
.fig-cap {{
  background: rgba(13, 25, 45, 0.95); border: 1.5px solid #253c63; border-radius: 10px;
  padding: 10px 16px; font-size: 14.5px; color: #cbd5e1; line-height: 1.38;
}}
.sbody.fig-body {{ gap: 14px; padding: 12px 0; }}
.fig-cap strong {{ color: #f8fafc; }}
table.cmp {{ width: 100%; border-collapse: collapse; font-size: 15.5px; }}
table.cmp th {{
  text-align: left; padding: 12px 14px; background: #0f203b; color: #7dd3fc;
  border-bottom: 2px solid #25406b; font-weight: 800;
}}
table.cmp td {{
  padding: 11px 14px; border-bottom: 1px solid #1b2f4f; color: #e2e8f0;
}}
table.cmp tr.hi td {{ background: rgba(34, 197, 94, 0.08); }}
.code-box {{
  background: #070e1c; border: 1.5px solid #243b60; border-radius: 12px;
  padding: 16px 20px; font-family: "DejaVu Sans Mono", "Liberation Mono", monospace;
  font-size: 14px; color: #bae6fd; line-height: 1.55; white-space: pre;
}}
.disc-box {{
  background: rgba(245, 158, 11, 0.11); border: 1.5px solid rgba(245, 158, 11, 0.5);
  border-radius: 12px; padding: 16px 20px; font-size: 15.5px; color: #fef3c7; line-height: 1.46;
}}
.brand-row {{ display: flex; align-items: center; gap: 22px; }}
.brand-mark {{
  width: 84px; height: 84px; border-radius: 18px; border: 2px solid #38bdf8;
  background: #0b1629; padding: 10px; flex-shrink: 0;
}}
</style>
</head>
<body>

<!-- SLIDE 01: TITLE & EXECUTIVE THESIS -->
<section class="slide">
  <div class="shdr">
    <div class="brand-row">
      <img class="brand-mark" src="data:image/svg+xml;base64,{favicon_svg_b64}" alt="VeriSubnet Emblem">
      <div>
        <div class="kicker">HackQuest 2026 Bittensor Global Hackathon ($17,000 USDC) &middot; Track 1 ($11,000) &amp; Track 2 ($3,000)</div>
        <h1>VeriSubnet V2.5 &mdash; Verifiable Neural Inference Subnet &amp; Finney Yuma Audit</h1>
        <div class="sub">Live Multi-Node Loopback PoI &amp; 30-Byte SCALE set_weights Protocol &middot; Strict-CSP Web Portal &middot; Zero-Dep OASIS SARIF CLI</div>
      </div>
    </div>
    <div class="snum">SLIDE 01 / 10</div>
  </div>
  <div class="sbody">
    <div class="card c">
      <h2>Unified Cryptographic Defense for Decentralized Bittensor AI Subnets</h2>
      <p>VeriSubnet V2.5 eliminates BOTH sides of Bittensor subnet manipulation in one MIT-licensed, zero-PyPI-dependency engineering stack: (1) hotkey-bound O(1) Fiat-Shamir Proof-of-Inference with full H_0..H_6 commitment preimage checks and exact 30-byte Substrate SCALE set_weights that slash Sybil relay colluders to 0.000000 TAO, and (2) live read-only Opentensor Finney Yuma cartel-risk auditing (Block #{finney_block:,}, 128 active subnets, 41 deterministic OASIS SARIF v2.1.0 findings).</p>
    </div>

    <div class="grid-4">
      <div class="card g">
        <h3>V2.5 Live Loopback E2E</h3>
        <div class="big-num g">9/9 &amp; 3/3</div>
        <p>1 Validator + 4 HTTP miners (127.0.0.1:0); 9/9 honest PoI OK; 3/3 relay thefts slashed to u16 = 0.</p>
      </div>
      <div class="card r">
        <h3>Finney Nakamoto-50 = 1</h3>
        <div class="big-num r">83 / 128</div>
        <p>64.8% of active Bittensor subnets at Block #9,800,186 have a single-validator 50% stake choke point.</p>
      </div>
      <div class="card v">
        <h3>OASIS SARIF v2.1.0</h3>
        <div class="big-num a">41 Findings</div>
        <p>verisubnet-audit v2.3.0 emits 15 error / 26 warning findings across 16 flagship subnets (963,039.5 TAO).</p>
      </div>
      <div class="card c">
        <h3>Colluder &amp; Cartel Drain</h3>
        <div class="big-num c">0.000000 TAO</div>
        <p>Strict KAPPA_U16 = 32768 (0x8000) &amp; fixed-point Yuma guarantee exact 0-rao conservation drift.</p>
      </div>
    </div>

    <div class="cta-row">
      <a class="cta g" href="{LIVE_PORTAL_URL}">Live Strict-CSP Portal (GitHub Pages)</a>
      <a class="cta v" href="{LIVE_SARIF_URL}">Interactive 41-Finding SARIF Explorer</a>
      <a class="cta a" href="{DEMO_VIDEO_URL}">Watch 150s 1080p Demo Video</a>
      <a class="cta" href="{REPO_URL}">MIT GitHub Repository (V2.5 Live)</a>
    </div>
  </div>
  <div class="sfoot">
    <span>Author: Nguyen Quang Huy &middot; MIT License &middot; github.com/duongynhi000006-tech/verisubnet-bittensor-v1</span>
    <span>Honest Scope: local_loopback_http_e2e_verified = true &middot; live_testnet_netuid_registered = false</span>
  </div>
</section>

<!-- SLIDE 02: PROBLEM STATEMENT WITH REAL FINNEY DATA -->
<section class="slide alt">
  <div class="shdr">
    <div>
      <div class="kicker r">Problem Statement &middot; Evidence from Live Finney Block #{finney_block:,}</div>
      <h1>Two Coupled Structural Attack Surfaces in Bittensor AI Subnets</h1>
      <div class="sub">Read-only HTTPS JSON-RPC audit against entrypoint-finney.opentensor.ai:443 (specVersion = 602, hash {finney_hash_short})</div>
    </div>
    <div class="snum">SLIDE 02 / 10</div>
  </div>
  <div class="sbody">
    <div class="grid-2">
      <div class="card r">
        <h2>1. Subnet Layer: Miner Compute Fraud &amp; Relay Theft</h2>
        <ul class="ul r">
          <li><strong>HTTP Relay Parasitism:</strong> Sybil miners run zero GPU compute, proxy validator queries over HTTP to honest miners, and re-sign stolen logits under their own SS58 hotkey.</li>
          <li><strong>Silent Layer Skipping &amp; Logit Tampering:</strong> Rational miners drop expensive intermediate Transformer blocks or mutate output heads while spoofing fast response latency.</li>
          <li><strong>Full Re-Execution Bottleneck:</strong> Validators cannot afford to re-run full 6L to 70B models for every miner; they require O(1) cryptographic verification bound strictly to each miner SS58 hotkey.</li>
          <li><strong>Unsigned / Replayed Axons:</strong> Unauthenticated HTTP endpoints allow forged validator requests, cross-axon forwarding, and nonce replay harvesting.</li>
        </ul>
      </div>

      <div class="card v">
        <h2>2. Consensus Layer: Yuma Cartel Concentration &amp; Kappa Boundary</h2>
        <ul class="ul">
          <li><strong>Live 128-Subnet Census (Block #9,800,186):</strong> <strong>83 / 128 (64.8%)</strong> active subnets have Nakamoto-50 = 1; <strong>44 / 128 (34.4%)</strong> have Nakamoto-50 = 2; only <strong>1 / 128 (0.8%, SN61 RedTeam)</strong> reaches Nakamoto-50 = 3.</li>
          <li><strong>963,039.5 TAO Flagship Audit (16 Subnets):</strong> 9 CRITICAL, 6 HIGH, 1 MODERATE, 0 LOW; 12 / 16 exceed DOJ/FTC HHI &gt;= 2,500 bps concentration threshold.</li>
          <li><strong>Protocol Tie-Boundary Finding (Kappa 32767 vs 32768):</strong> Finney on-chain Kappa = 32767 (0x7fff = 49.999237%) leaves a 50.00% cartel at <strong>100.0% validator trust (0 clipped cells)</strong>.</li>
          <li><strong>VeriSubnet Strict Remediation:</strong> Setting KAPPA_U16 = 32768 (0x8000 = 50.000763%) clips <strong>8 cells</strong> and drops cartel trust to <strong>0.0%</strong> with exact <strong>0-rao conservation drift</strong>.</li>
        </ul>
      </div>
    </div>

    <div class="card">
      <div class="grid-3">
        <div>
          <h3>On-Chain Finney Kappa = 32767 (0x7fff)</h3>
          <p>At exact 50.00% stake split: <strong>0 clipped cells</strong> &middot; <strong>100.0%</strong> cartel validator trust (boundary miss).</p>
        </div>
        <div>
          <h3>VeriSubnet Strict Kappa = 32768 (0x8000)</h3>
          <p>At exact 50.00% stake split: <strong>8 clipped cells</strong> &middot; <strong>0.0%</strong> cartel validator trust &middot; <strong>0-rao drift</strong>.</p>
        </div>
        <div>
          <h3>40-Tempo Cartel Siege (28% Stake)</h3>
          <p>Unclipped Yuma leaks <strong>4.592 TAO</strong>; VeriSubnet fixed-point clipping reduces drain to <strong>0.000000 TAO</strong>.</p>
        </div>
      </div>
    </div>
  </div>
  <div class="sfoot">
    <span>Source: Live Opentensor Finney Block #9,800,186 (snapshot SHA-256 0bfb52dd... &middot; TotalNetworks = 144 &middot; TaoWeight = 18.00%)</span>
    <span>Track 1 + Track 2 Structural Diagnosis</span>
  </div>
</section>

<!-- SLIDE 03: END-TO-END ARCHITECTURE -->
<section class="slide">
  <div class="shdr">
    <div>
      <div class="kicker g">System Architecture &middot; Track 1 Subnet + Track 2 Infrastructure</div>
      <h1>VeriSubnet V2.5 Unified Five-Layer Verification Stack</h1>
      <div class="sub">Zero third-party PyPI dependencies across core V2.3 CLI, V2.4 Testnet SCALE/RPC verifier, and V2.5 Live Multi-Node Loopback Protocol</div>
    </div>
    <div class="snum">SLIDE 03 / 10</div>
  </div>
  <div class="sbody">
    <svg viewBox="0 0 1780 610" width="100%" height="610">
      <defs>
        <marker id="darr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto">
          <path d="M0,1 L9,5 L0,9 z" fill="#38bdf8"/>
        </marker>
      </defs>

      <!-- Layer 1 -->
      <rect x="20" y="14" width="1740" height="96" rx="12" fill="#0d2038" stroke="#38bdf8" stroke-width="2.2"/>
      <text x="48" y="47" fill="#7dd3fc" font-size="16" font-weight="800">LAYER 1 &mdash; LIVE MULTI-NODE VALIDATOR/MINER NETWORK (V2.5 LOOPBACK HTTP + V2.0 AXON/DENDRITE TCP)</text>
      <text x="48" y="75" fill="#e2e8f0" font-size="16">tools/verisubnet_v25_live_e2e_protocol.py (98847617...) &middot; 1 Validator + 4 Live HTTP Miners (127.0.0.1:0) &middot; HMAC-SHA256 Auth (401/403/409) &middot; docker-compose.localnet.yml</text>
      <text x="48" y="98" fill="#94a3b8" font-size="14">Companion V2.0 multi-process TCP neurons (verisubnet/, neurons/) verified at 4.89x O(1) speedup &amp; 17/17 attacks blocked.</text>

      <line x1="890" y1="110" x2="890" y2="134" stroke="#38bdf8" stroke-width="2.5" marker-end="url(#darr)"/>

      <!-- Layer 2 -->
      <rect x="20" y="138" width="1740" height="96" rx="12" fill="#0b241d" stroke="#22c55e" stroke-width="2.2"/>
      <text x="48" y="171" fill="#4ade80" font-size="16" font-weight="800">LAYER 2 &mdash; HARDENED O(1) FIAT-SHAMIR PoI, RFC-6962 MERKLE LOG, CRv3 &amp; 30-BYTE SCALE SET_WEIGHTS</text>
      <text x="48" y="199" fill="#e2e8f0" font-size="16">tools/verisubnet_v25_crypto_scale.py (408b3220...) &middot; Full H_0..H_6 || logits_sha256 Fiat-Shamir &middot; H_6 &amp; H_(l*-1) Preimage Locks &middot; Fixed-Point Yuma (KAPPA_U16 = 32768, 0-Rao Drift)</text>
      <text x="48" y="222" fill="#86efac" font-size="14">Converged weights [65535, 62556, 59577, 0] &middot; Colluder = 0.000000 TAO &middot; Exact 30 B SCALE 0x0700010010000001000200030010ffff5cf4b9e80000fa00000000000000</text>

      <line x1="890" y1="234" x2="890" y2="258" stroke="#38bdf8" stroke-width="2.5" marker-end="url(#darr)"/>

      <!-- Layer 3 -->
      <rect x="20" y="262" width="1740" height="96" rx="12" fill="#171235" stroke="#a855f7" stroke-width="2.2"/>
      <text x="48" y="295" fill="#d8b4fe" font-size="16" font-weight="800">LAYER 3 &mdash; TRACK 2 DEVELOPER CLI: verisubnet-audit v2.3.0 (ZERO-DEP PEP 517 + OASIS SARIF v2.1.0)</text>
      <text x="48" y="323" fill="#e2e8f0" font-size="16">packages/verisubnet-audit/ &middot; Live Finney Block #9,800,186 Audit (128 Subnets) &middot; 41 Deterministic SARIF Findings (15 error / 26 warning, SHA-256 fa4123b2...)</text>
      <text x="48" y="346" fill="#cbd5e1" font-size="14">CI policy gate (--fail-on critical|high|moderate) &middot; 13/13 SSRF bypass vectors rejected &middot; Offline --testnet-dry-run verification.</text>

      <line x1="890" y1="358" x2="890" y2="382" stroke="#38bdf8" stroke-width="2.5" marker-end="url(#darr)"/>

      <!-- Layer 4 -->
      <rect x="20" y="386" width="1740" height="96" rx="12" fill="#1f1a0d" stroke="#f59e0b" stroke-width="2.2"/>
      <text x="48" y="419" fill="#fde68a" font-size="16" font-weight="800">LAYER 4 &mdash; V2.4 ZERO-DEP SUBSTRATE TESTNET SCALE/RPC VERIFIER &amp; REGISTRATION WRAPPER</text>
      <text x="48" y="447" fill="#e2e8f0" font-size="16">tools/verisubnet_testnet_onchain.py (d73eca95...) &middot; Twox128 / Blake2b128Concat / Identity(u16_LE) &middot; Exact 56-Byte Bittensor Balance=u64 System.Account Decoder</text>
      <text x="48" y="470" fill="#fef3c7" font-size="14">Verified live read-only at Testnet Block #8,740,118 (specVersion = 602, total_networks_u16 = 786) &middot; 0600 local coldkey + coldkeypub.txt constant-time binding.</text>

      <line x1="890" y1="482" x2="890" y2="506" stroke="#38bdf8" stroke-width="2.5" marker-end="url(#darr)"/>

      <!-- Layer 5 -->
      <rect x="20" y="510" width="1740" height="90" rx="12" fill="#0d1b31" stroke="#22d3ee" stroke-width="2.2"/>
      <text x="48" y="543" fill="#67e8f9" font-size="16" font-weight="800">LAYER 5 &mdash; TRUE ZERO-INLINE STRICT-CSP GITHUB PAGES PORTAL &amp; INTERACTIVE CRYPTO EXPLORER</text>
      <text x="48" y="571" fill="#e2e8f0" font-size="16">docs/index.html &amp; docs/yuma-scanner.html#sarif &middot; default-src 'self' (0 inline JS/CSS, 0 CDN) &middot; Pure-JS SHA-256 RFC-6962 &amp; BigInt Yuma parity verified against Python.</text>
    </svg>
  </div>
  <div class="sfoot">
    <span>All 5 Layers Open-Source (MIT) &middot; Airgapped Offline Reproducible &middot; Zero External Runtime CDNs</span>
    <span>Live Commit 3f035c21 (V2.5 Protocol)</span>
  </div>
</section>

<!-- SLIDE 04: FIGURE 1 EMBEDDED -->
<section class="slide alt">
  <div class="shdr">
    <div>
      <div class="kicker">Track 1 Evidence &middot; Embedded 300-DPI Publication Figure 1</div>
      <h1>Live 1-Validator + 4-Miner Loopback Protocol &amp; Hardened O(1) PoI</h1>
      <div class="sub">Real multi-server HTTP/1.1 TCP loopback run over 127.0.0.1:0 with zero PyPI dependencies (commit {v["commit_short"]})</div>
    </div>
    <div class="snum">SLIDE 04 / 10</div>
  </div>
  <div class="sbody fig-body">
    <div class="fig-box">
      <img src="data:image/png;base64,{fig1_b64}" alt="Figure 1: VeriSubnet V2.5 Live Multi-Node Loopback Protocol and Hardened O(1) PoI">
    </div>
    <div class="fig-cap">
      <strong>Selectable Key Telemetry (Figure 1, 3600x2100 @ 300 DPI):</strong> 1 VeriSubnetValidator ({v["validator_ss58"][:12]}...) + 4 live HTTP/1.1 loopback miners (UID 0..2 honest, UID 3 Sybil relay colluder). <strong>9/9 honest PoI queries verified</strong> at <strong>4.89x-9.09x O(1) speedup</strong> (5.23x nice-19 / 8.11x-9.09x unloaded); <strong>3/3 live HTTP relay thefts blocked</strong> with HOTKEY_INPUT_MERKLE_MISMATCH_RELAY_BLOCKED; HTTP 401/403/409 red-team probes blocked; full H_0..H_6 || logits_sha256 Fiat-Shamir + H_6 and H_(l*-1) preimage locks enforced.
    </div>
  </div>
  <div class="sfoot">
    <span>Artifact: media/fig1_verisubnet_v25_validator_miner_poi_300dpi.png (3600x2100, exact 300 DPI pHYs)</span>
    <span>Zero Mocked Sockets &middot; Real 127.0.0.1 TCP HTTP/1.1</span>
  </div>
</section>

<!-- SLIDE 05: FIGURE 2 EMBEDDED -->
<section class="slide">
  <div class="shdr">
    <div>
      <div class="kicker g">Track 1 Consensus &amp; SCALE Wire Proof &middot; Embedded 300-DPI Figure 2</div>
      <h1>Yuma Colluder Slash, RFC-6962 Log &amp; 30-Byte SCALE set_weights</h1>
      <div class="sub">Exact 1.000000 TAO (0-rao drift) distribution, append-only Merkle consistency (size 4 -&gt; 12), CRv3 timelock &amp; SCALE byte offsets</div>
    </div>
    <div class="snum">SLIDE 05 / 10</div>
  </div>
  <div class="sbody fig-body">
    <div class="fig-box">
      <img src="data:image/png;base64,{fig2_b64}" alt="Figure 2: VeriSubnet V2.5 Yuma Colluder Slash, RFC-6962 Consistency and 30-Byte SCALE set_weights">
    </div>
    <div class="fig-cap">
      <strong>Selectable Key Telemetry (Figure 2, 3600x2100 @ 300 DPI):</strong> Converged Bittensor u16 weights <strong>[65535, 62556, 59577, 0]</strong> yield exact fixed-point Yuma emissions <strong>0.349207 / 0.333333 / 0.317460 / 0.000000 TAO</strong> (sum = 1,000,000,000 rao, <strong>conservation_drift_rao = 0</strong>, colluder UID 3 drain = <strong>0 rao</strong>). RFC-6962 Epoch 1 (170d1b23..., size=4) -&gt; Final (a61ab2433614b562..., size=12) consistency verified; CRv3 commit 4b3176b46cfe68e2... (block 1000 -&gt; 1014); 30-byte SCALE SubtensorModule.set_weights <span class="mono">{v["scale"]["call_scale_hex"]}</span> (BLAKE2b 6d0dc308...).
    </div>
  </div>
  <div class="sfoot">
    <span>Artifact: media/fig2_verisubnet_v25_yuma_colluder_slash_300dpi.png (3600x2100, exact 300 DPI pHYs)</span>
    <span>Exact Substrate SCALE Encode/Decode Roundtrip Verified</span>
  </div>
</section>

<!-- SLIDE 06: LIVE FINNEY 128-SUBNET CENSUS FIGURE -->
<section class="slide alt">
  <div class="shdr">
    <div>
      <div class="kicker v">On-Chain Opentensor Finney Audit &middot; Block #{finney_block:,} (300 DPI)</div>
      <h1>Live Bittensor Finney 128-Subnet Decentralization Census</h1>
      <div class="sub">Direct read-only StakeWeight audit across SN1..SN128 (TotalNetworks = 144, dTAO TaoWeight = 18.00%, 963,039.5 TAO pooled)</div>
    </div>
    <div class="snum">SLIDE 06 / 10</div>
  </div>
  <div class="sbody fig-body">
    <div class="fig-box">
      <img src="data:image/png;base64,{census_fig_b64}" alt="Bittensor Finney 128-Subnet Nakamoto-50 Census and 16 Flagship Subnets Concentration">
    </div>
    <div class="fig-cap">
      <strong>Selectable Key Telemetry (Finney Block #9,800,186, 3600x2100 @ 300 DPI, SHA-256 b1e7c4a5...):</strong> Ecosystem SN1..SN128 census: <strong>83 / 128 (64.8%)</strong> have Nakamoto-50 = 1; <strong>44 / 128 (34.4%)</strong> have Nakamoto-50 = 2; only <strong>1 / 128 (0.8%, SN61 RedTeam)</strong> reaches Nakamoto-50 = 3. Audited 16 flagship subnets (963,039.5 TAO): <strong>9 CRITICAL</strong> (SN3, SN34, SN1, SN18, SN5, SN51, SN21, SN4, SN13), <strong>6 HIGH</strong> (SN8, SN9, SN19, SN56, SN64, SN44), <strong>1 MODERATE</strong> (SN61); 12/16 exceed DOJ/FTC HHI &gt;= 2,500 bps; 41 deterministic OASIS SARIF v2.1.0 findings.
    </div>
  </div>
  <div class="sfoot">
    <span>Artifact: docs/media/fig_yuma_finney_128subnet_census_300dpi.png &middot; Finney Block Hash 0xc4dedf0fe9024450...</span>
    <span>Read-Only HTTPS JSON-RPC &middot; Zero Mutations</span>
  </div>
</section>

<!-- SLIDE 07: TRACK 2 CLI + V2.4 TESTNET VERIFIER -->
<section class="slide">
  <div class="shdr">
    <div>
      <div class="kicker a">Track 2: Developer Tools &amp; Infrastructure ($3,000 USDC)</div>
      <h1>verisubnet-audit v2.3.0 SARIF CLI &amp; V2.4 Testnet SCALE/RPC Verifier</h1>
      <div class="sub">Installable zero-dependency developer tooling for Bittensor CI/CD security gates and deterministic Substrate Testnet inspection</div>
    </div>
    <div class="snum">SLIDE 07 / 10</div>
  </div>
  <div class="sbody">
    <div class="grid-2">
      <div class="card v">
        <h2>1. verisubnet-audit v2.3.0 (PEP 517 Zero-Dep CLI)</h2>
        <ul class="ul">
          <li><strong>Zero PyPI Dependencies:</strong> Installs cleanly offline via pip --no-build-isolation --no-deps ./packages/verisubnet-audit.</li>
          <li><strong>OASIS SARIF v2.1.0 Native CI Output:</strong> Emits <strong>41 deterministic findings</strong> (15 error / 26 warning, SHA-256 fa4123b2...) across 4 formal rules (VS-YUMA-001..004) ready for GitHub Code Scanning.</li>
          <li><strong>CI Policy Gate (--fail-on):</strong> Fails CI/CD builds automatically when subnet stake concentration breaches CRITICAL/HIGH HHI, Nakamoto-50, or Kappa tie thresholds.</li>
          <li><strong>13/13 SSRF Shield:</strong> Strict HTTPS allowlist pinning entrypoint-finney.opentensor.ai:443 &amp; test.finney.opentensor.ai:443; rejects HTTP downgrade, IPv4/IPv6 loopback, cloud IMDS 169.254.169.254, userinfo spoofing, and redirects.</li>
        </ul>
      </div>

      <div class="card c">
        <h2>2. V2.4 Testnet SCALE/RPC Verifier (tools/verisubnet_testnet_onchain.py)</h2>
        <ul class="ul g">
          <li><strong>Pure Stdlib Substrate Storage Keys:</strong> Implements xxhash64 / Twox128 / Blake2b128Concat / Identity(u16_LE) and SS58 prefix-42 BLAKE2b checksum verification without bittensor or scalecodec packages.</li>
          <li><strong>Exact Bittensor 56-Byte Account Decoder:</strong> Decodes Subtensor Balance=u64 System.Account structs (free/reserved/frozen) accurately on specVersion = 602.</li>
          <li><strong>Live Read-Only Testnet Verified:</strong> Cross-checked at Testnet Blocks <strong>#8,737,217</strong> (782 subnets), <strong>#8,738,541</strong> (784 subnets), and <strong>#8,740,118</strong> (786 subnets, d73eca95...).</li>
          <li><strong>Zero-Secret Coldkey Binding:</strong> Enforces 0600 file permissions, rejects CLI secrets/symlinks/NaN burn limits, and matches local coldkeypub.txt in constant time before any optional btcli execution.</li>
        </ul>
      </div>
    </div>

    <div class="code-box"># Track 2 Developer Quickstart (0 PyPI deps, offline + optional read-only Testnet RPC)
python3 -m pip install --no-build-isolation --no-deps ./packages/verisubnet-audit
verisubnet-audit --snapshot artifacts/live_opentensor_yuma_audit_snapshot.json --strict-pins --out-sarif /tmp/finney.sarif --fail-on critical
python3 -O -B -W error tools/verisubnet_testnet_onchain.py --dry-run --address &lt;YOUR_SS58_PREFIX42_ADDRESS&gt;</div>
  </div>
  <div class="sfoot">
    <span>Docs: <a href="{V23_CLI_DOC_URL}">README_AUDIT_CLI.md</a> &middot; <a href="{V24_TESTNET_DOC_URL}">README_TESTNET_ONCHAIN.md</a></span>
    <span>100% Pure Python 3.10+ Stdlib</span>
  </div>
</section>

<!-- SLIDE 08: STRICT-CSP PORTAL & SECURITY MATRIX -->
<section class="slide alt">
  <div class="shdr">
    <div>
      <div class="kicker">Browser Cryptography &amp; Red-Team Assurance</div>
      <h1>Strict-CSP Interactive Web Portal &amp; Adversarial Defense Matrix</h1>
      <div class="sub">Zero inline scripts/styles, zero external CDNs, pure-JS SHA-256 &amp; BigInt bit-exact parity verified against Python in headless Chromium</div>
    </div>
    <div class="snum">SLIDE 08 / 10</div>
  </div>
  <div class="sbody">
    <div class="grid-2">
      <div class="card">
        <h2>Strict-CSP GitHub Pages Portal (docs/index.html &amp; yuma-scanner.html)</h2>
        <ul class="ul">
          <li><strong>True Zero-Inline CSP:</strong> Enforces default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none' across both HTTP _headers and HTML meta policies (0 console errors, 0 CSP violations, 0 external fetches).</li>
          <li><strong>Pure-JS RFC-6962 &amp; BigInt Crypto Engine (docs/lib/verisubnet-crypto.js):</strong> Re-computes SHA-256 inclusion/consistency proofs, 6/6 Attack Lab vectors, and 0-rao BigInt Yuma Kappa 32767 vs 32768 tie divergence live in the browser with bit-exact parity against Python.</li>
          <li><strong>Interactive 41-Finding SARIF Explorer (#sarif):</strong> Filter all 41 findings by rule (VS-YUMA-001..004), severity (15 error / 26 warning), or subnet search, then jump directly into the BigInt Cartel Lab for any subnet.</li>
        </ul>
      </div>

      <div class="card g">
        <h2>Verified Adversarial Defense Matrix (All Suites Passing)</h2>
        <table class="cmp">
          <thead>
            <tr>
              <th>Attack Surface</th>
              <th>Mechanism Blocked</th>
              <th>Verified Result</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>Sybil HTTP Relay Theft</td>
              <td>Hotkey-bound H_0 + SS58 check</td>
              <td><strong>3/3 V2.5 + 17/17 V2.0 Blocked</strong></td>
            </tr>
            <tr>
              <td>Forged Logit / Input Splice</td>
              <td>Full H_0..H_6 FS + H_6/H_(l*-1) preimages</td>
              <td><strong>100% Rejected (10/10 Tests)</strong></td>
            </tr>
            <tr>
              <td>HTTP Forgery / Replay</td>
              <td>HMAC-SHA256 + Axon SS58 + Nonce Set</td>
              <td><strong>HTTP 401 / 403 / 409 Enforced</strong></td>
            </tr>
            <tr>
              <td>Yuma 50% Tie Cartel</td>
              <td>Strict KAPPA_U16 = 32768 + 0-Rao Clip</td>
              <td><strong>0.000000 TAO Drain (0-Rao Drift)</strong></td>
            </tr>
            <tr>
              <td>RPC Endpoint SSRF</td>
              <td>Strict Host/Port/Scheme Allowlist</td>
              <td><strong>13 / 13 Bypass Vectors Blocked</strong></td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
  <div class="sfoot">
    <span>Live Interactive Portal: <a href="{LIVE_PORTAL_URL}">duongynhi000006-tech.github.io/verisubnet-bittensor-v1/</a></span>
    <span>Headless Chromium Playwright E2E Verified Offline</span>
  </div>
</section>

<!-- SLIDE 09: COMPETITIVE EDGE & 2027 ROADMAP -->
<section class="slide">
  <div class="shdr">
    <div>
      <div class="kicker g">Differentiation &amp; Post-Hackathon Execution</div>
      <h1>Competitive Landscape &amp; Q1 2027 &ndash; Q4 2027 Bittensor Roadmap</h1>
      <div class="sub">Practical O(1) inference verification today without ZKML prover overhead, paired with live ecosystem Yuma telemetry</div>
    </div>
    <div class="snum">SLIDE 09 / 10</div>
  </div>
  <div class="sbody">
    <div class="card">
      <table class="cmp">
        <thead>
          <tr>
            <th>Capability</th>
            <th>Standard Bittensor Inference Subnet</th>
            <th>Full SNARK / ZKML Prover</th>
            <th>VeriSubnet V2.5 (Track 1 + Track 2)</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Validator Verification Overhead</td>
            <td>O(L) Full Re-Execution or Trust</td>
            <td>100x-10,000x Prover Overhead</td>
            <td><strong>O(1) Single-Layer Replay (4.89x-9.09x Speedup)</strong></td>
          </tr>
          <tr>
            <td>Sybil HTTP Relay Theft Defense</td>
            <td>Vulnerable (Output-Only Scoring)</td>
            <td>Requires Circuit Identity Binding</td>
            <td><strong>Hotkey-Bound H_0 + Full H_0..H_6 Preimage Locks</strong></td>
          </tr>
          <tr>
            <td>Yuma Cartel &amp; 50% Tie Protection</td>
            <td>On-Chain Kappa = 32767 (Tie Miss)</td>
            <td>Not Addressed</td>
            <td><strong>Strict KAPPA_U16 = 32768 (0-Rao Drift, 0 TAO Drain)</strong></td>
          </tr>
          <tr class="hi">
            <td>Ecosystem Audit &amp; CI Tooling</td>
            <td>Manual Ad-Hoc Scripts</td>
            <td>None</td>
            <td><strong>Zero-Dep verisubnet-audit v2.3.0 (41 SARIF) + Strict-CSP UI</strong></td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="grid-4">
      <div class="card c">
        <h3>Q1 2027 &middot; Testnet Live</h3>
        <p>Claim free #testnet-faucet testTAO, register live Bittensor Testnet NetUID via verisubnet_testnet_onchain.py --execute-btcli, and run continuous docker-compose.localnet.yml Subtensor CI.</p>
      </div>
      <div class="card g">
        <h3>Q2 2027 &middot; GPU CUDA PoI</h3>
        <p>Port deterministic int32/int64 PoI commitment hooks to quantized INT8/FP8 Triton/CUDA kernels supporting 7B-70B open-weight LLMs with sub-5% miner proving overhead.</p>
      </div>
      <div class="card v">
        <h3>Q3 2027 &middot; Finney Mainnet</h3>
        <p>Launch production VeriSubnet validator/miner nodes on Bittensor Finney and publish a continuous public Yuma Cartel-Risk API indexing all 128+ active subnets per tempo.</p>
      </div>
      <div class="card">
        <h3>Q4 2027 &middot; Ecosystem CI</h3>
        <p>Integrate verisubnet-audit OASIS SARIF alerts into subnet owner GitHub Actions, Opentensor governance dashboards, and institutional delegator risk feeds.</p>
      </div>
    </div>
  </div>
  <div class="sfoot">
    <span>Built for Immediate Subnet Adoption &amp; Verifiable Open-Source Security</span>
    <span>Q1 2027 - Q4 2027 Execution Plan</span>
  </div>
</section>

<!-- SLIDE 10: JUDGE VERIFICATION KIT & HONEST SCOPE DISCLOSURE -->
<section class="slide alt">
  <div class="shdr">
    <div>
      <div class="kicker a">Judge Verification Kit &middot; 1-Minute Reproducibility</div>
      <h1>Live Links, Clean-Room Commands &amp; Honest Scope Disclosure</h1>
      <div class="sub">Every figure, cryptographic proof, SCALE byte, and Finney metric in this deck is independently reproducible offline</div>
    </div>
    <div class="snum">SLIDE 10 / 10</div>
  </div>
  <div class="sbody">
    <div class="cta-row">
      <a class="cta g" href="{LIVE_PORTAL_URL}">1. Strict-CSP Portal (Live)</a>
      <a class="cta v" href="{LIVE_SARIF_URL}">2. 41-Finding SARIF UI</a>
      <a class="cta a" href="{DEMO_VIDEO_URL}">3. 150s Demo Video (1080p)</a>
      <a class="cta" href="{V25_E2E_DOC_URL}">4. V2.5 Multi-Node E2E Guide</a>
      <a class="cta" href="{REPO_URL}">5. MIT GitHub Repository</a>
    </div>

    <div class="code-box"># 1. Run V2.5 Live 1-Validator + 4-Miner Loopback E2E &amp; 30-Byte SCALE set_weights (0 PyPI deps, 10/10 unit tests)
python3 -O -B -W error tools/verisubnet_v25_live_e2e_protocol.py --run-local-e2e --epochs 3 --netuid 1 --version-key 250 --out-json /tmp/v25_e2e.json
python3 -O -B -W error tools/verisubnet_v25_live_e2e_protocol.py --verify-receipt /tmp/v25_e2e.json
python3 -O -B -W error -m unittest discover -s tests -p "test_v25_*.py" -v

# 2. Run verisubnet-audit v2.3.0 CLI (41 SARIF) &amp; V2.4 Testnet Verifier + Optional Subtensor Localnet
python3 -m pip install --no-build-isolation --no-deps ./packages/verisubnet-audit
verisubnet-audit --snapshot artifacts/live_opentensor_yuma_audit_snapshot.json --strict-pins --out-sarif /tmp/finney.sarif
python3 -O -B -W error tools/verisubnet_testnet_onchain.py --dry-run --address &lt;YOUR_SS58_PREFIX42_ADDRESS&gt;
docker compose -f docker-compose.localnet.yml up -d subtensor-localnet</div>

    <div class="disc-box">
      <strong>Explicit Honest Deployment, Localnet &amp; Testnet Scope Disclosure:</strong>
      <strong>local_loopback_http_e2e_verified = true</strong> &middot; <strong>read_only_rpc_audit = true</strong> &middot; <strong>live_testnet_netuid_registered = false</strong> &middot; <strong>live_mainnet_tao_claimed = false</strong> &middot; <strong>onchain_extrinsics_broadcast = false</strong> &middot; <strong>fabricated_tx_hashes = 0</strong>.
      All Finney (#9,800,186) and Testnet (#8,737,217, #8,738,541, #8,740,118) data was queried via read-only HTTPS JSON-RPC against official Opentensor endpoints (specVersion = 602), and all V2.0/V2.5 multi-node Validator/Miner protocols ran live over 127.0.0.1 loopback TCP sockets. Live Testnet NetUID registration awaits free #testnet-faucet testTAO via tools/verisubnet_testnet_onchain.py --execute-btcli. Zero extrinsics have been broadcast and zero synthetic transaction hashes exist.
    </div>
  </div>
  <div class="sfoot">
    <span>VeriSubnet V2.5 &middot; HackQuest 2026 Bittensor Global Hackathon &middot; Nguyen Quang Huy (MIT License)</span>
    <span>Thank You &middot; Ready for Live Judge Verification</span>
  </div>
</section>

</body>
</html>
"""


def render_assets(
    stage_root: Path,
    out_deck_pdf: Path,
    out_fig1_png: Path,
    out_fig2_png: Path,
    v25_e2e_stage: Optional[Path] = None,
) -> Dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError(f"playwright unavailable: {exc}") from exc

    chrome_bin = find_chrome_executable()
    if not chrome_bin:
        raise RuntimeError("Headless Chrome/Chromium binary not found")

    data_path = stage_root / "docs" / "data" / "v23_portal_data.json"
    census_png_path = stage_root / "docs" / "media" / "fig_yuma_finney_128subnet_census_300dpi.png"
    favicon_svg_path = stage_root / "docs" / "favicon.svg"
    license_path = stage_root / "LICENSE"

    for p, exp_sha in (
        (data_path, PINNED_DATA_JSON_SHA256),
        (census_png_path, EXPECTED_FIGURE_PNG_SHA256),
        (favicon_svg_path, PINNED_FAVICON_SVG_SHA256),
        (license_path, EXPECTED_LICENSE_SHA256),
    ):
        actual = sha256_file(p)
        if actual != exp_sha:
            raise RuntimeError(f"Pinned input SHA-256 mismatch for {p.name}: {actual} != {exp_sha}")

    if v25_e2e_stage is not None:
        for rel_p, exp_sha in (
            ("tools/verisubnet_v25_live_e2e_protocol.py", PINNED_V25_PROTO_SHA256),
            ("tools/verisubnet_v25_crypto_scale.py", PINNED_V25_CRYPTO_SHA256),
            ("docker-compose.localnet.yml", PINNED_V25_COMPOSE_SHA256),
        ):
            full_p = v25_e2e_stage / rel_p
            actual = sha256_file(full_p)
            if actual != exp_sha:
                raise RuntimeError(f"V2.5 E2E upstream pin mismatch for {rel_p}: {actual} != {exp_sha}")

    portal_data = json.loads(data_path.read_text(encoding="ascii"))
    if portal_data["pins"]["sarif_v210_sha256"] != EXPECTED_SARIF_V210_SHA256:
        raise RuntimeError("Pinned SARIF v2.1.0 SHA-256 mismatch inside v23_portal_data.json")

    favicon_svg_b64 = base64.b64encode(favicon_svg_path.read_bytes()).decode("ascii")
    census_fig_b64 = base64.b64encode(census_png_path.read_bytes()).decode("ascii")

    fig1_html = build_fig1_html()
    fig2_html = build_fig2_html()

    prof_dir = tempfile.mkdtemp(prefix="chrome_prof_vs25d_")
    work_dir = tempfile.mkdtemp(prefix="vs25d_html_")
    try:
        f1_html_p = Path(work_dir) / "fig1.html"
        f2_html_p = Path(work_dir) / "fig2.html"
        deck_html_p = Path(work_dir) / "deck.html"
        f1_html_p.write_text(fig1_html, encoding="utf-8", newline="\n")
        f2_html_p.write_text(fig2_html, encoding="utf-8", newline="\n")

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
                viewport={"width": 1800, "height": 1050},
                device_scale_factor=2,
            )
            try:
                page = ctx.pages[0] if ctx.pages else ctx.new_page()

                page.goto(f1_html_p.as_uri(), wait_until="load", timeout=30000)
                raw_f1 = page.screenshot(type="png", full_page=False)
                f1_bytes = inject_png_300dpi_phys(raw_f1)
                out_fig1_png.parent.mkdir(parents=True, exist_ok=True)
                out_fig1_png.write_bytes(f1_bytes)
                os.chmod(out_fig1_png, 0o644)

                page.goto(f2_html_p.as_uri(), wait_until="load", timeout=30000)
                raw_f2 = page.screenshot(type="png", full_page=False)
                f2_bytes = inject_png_300dpi_phys(raw_f2)
                out_fig2_png.parent.mkdir(parents=True, exist_ok=True)
                out_fig2_png.write_bytes(f2_bytes)
                os.chmod(out_fig2_png, 0o644)

                deck_html = build_deck_html(
                    portal_data,
                    favicon_svg_b64=favicon_svg_b64,
                    fig1_b64=base64.b64encode(f1_bytes).decode("ascii"),
                    fig2_b64=base64.b64encode(f2_bytes).decode("ascii"),
                    census_fig_b64=census_fig_b64,
                )
                deck_html_p.write_text(deck_html, encoding="utf-8", newline="\n")
                page.set_viewport_size({"width": 1920, "height": 1080})
                page.goto(deck_html_p.as_uri(), wait_until="load", timeout=30000)
                out_deck_pdf.parent.mkdir(parents=True, exist_ok=True)
                page.pdf(
                    path=str(out_deck_pdf),
                    width="20in",
                    height="11.25in",
                    print_background=True,
                    margin={"top": "0in", "right": "0in", "bottom": "0in", "left": "0in"},
                    prefer_css_page_size=True,
                )
                os.chmod(out_deck_pdf, 0o644)
            finally:
                ctx.close()
    finally:
        shutil.rmtree(prof_dir, ignore_errors=True)
        shutil.rmtree(work_dir, ignore_errors=True)

    return {
        "ok": True,
        "status": "VERISUBNET_V25_DECK_AND_FIGURES_GENERATED",
        "deck_pdf": str(out_deck_pdf),
        "deck_pdf_bytes": out_deck_pdf.stat().st_size,
        "deck_pdf_sha256": sha256_file(out_deck_pdf),
        "fig1_png": str(out_fig1_png),
        "fig1_png_bytes": out_fig1_png.stat().st_size,
        "fig1_png_sha256": sha256_file(out_fig1_png),
        "fig2_png": str(out_fig2_png),
        "fig2_png_bytes": out_fig2_png.stat().st_size,
        "fig2_png_sha256": sha256_file(out_fig2_png),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate VeriSubnet V2.5 10-Slide HackQuest Pitch Deck PDF and 300-DPI Publication Figures."
    )
    parser.add_argument(
        "--out-dir",
        type=str,
        required=True,
        help="External target directory for generated deck/ and media/ assets.",
    )
    parser.add_argument(
        "--v25-e2e-stage",
        type=Path,
        default=None,
        help="Optional read-only path to sealed V2.5 live validator/miner E2E stage for SHA-256 cross-check.",
    )
    parser.add_argument(
        "--out-json",
        type=str,
        default="",
        help="Optional safe external path for generation receipt JSON.",
    )
    parser.add_argument(
        "--allow-stage-write",
        action="store_true",
        help="Explicitly allow writing into STAGE_ROOT during initial build.",
    )
    args = parser.parse_args(argv)

    try:
        out_dir = validate_safe_out_path(args.out_dir, STAGE_ROOT, allow_in_stage=args.allow_stage_write)
        out_json = validate_safe_out_path(args.out_json, STAGE_ROOT, allow_in_stage=False) if args.out_json else None
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    res = render_assets(
        stage_root=STAGE_ROOT,
        out_deck_pdf=out_dir / "deck" / "verisubnet_v25_hackquest_pitch_deck.pdf",
        out_fig1_png=out_dir / "media" / "fig1_verisubnet_v25_validator_miner_poi_300dpi.png",
        out_fig2_png=out_dir / "media" / "fig2_verisubnet_v25_yuma_colluder_slash_300dpi.png",
        v25_e2e_stage=args.v25_e2e_stage,
    )
    rendered = json.dumps(res, indent=2, sort_keys=True) + "\n"
    if out_json is not None:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(rendered, encoding="ascii", newline="\n")
        os.chmod(out_json, 0o644)
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
