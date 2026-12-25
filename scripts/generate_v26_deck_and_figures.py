#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.6 -- Deterministic 300-DPI Publication Figures & 10-Slide HackQuest
Bittensor Global Hackathon Flagship Pitch Deck PDF Generator.

Reads pinned `docs/data/v26_stress_and_sarif_data.json`, `docs/favicon.svg`,
`docs/media/fig_yuma_finney_128subnet_census_300dpi.png`, and `LICENSE`, rendering:
  - `media/fig1_verisubnet_v26_stress_and_oi_scaling_300dpi.png` (3600x2100, 300 DPI pHYs 11811x11811)
  - `media/fig2_verisubnet_v26_finney_sarif_and_ci_gate_300dpi.png` (3600x2100, 300 DPI pHYs 11811x11811)
  - `docs/media/fig1_verisubnet_v26_stress_and_oi_scaling_300dpi.png` (bit-exact mirror)
  - `docs/media/fig2_verisubnet_v26_finney_sarif_and_ci_gate_300dpi.png` (bit-exact mirror)
  - `deck/verisubnet_v26_hackquest_pitch_deck.pdf` (10 slides, 1440 x 810 pt, pure-vector + clickable /URI links)

Runs in an isolated headless Chromium session (`chrome_prof_vs26_*` deleted unconditionally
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
import struct
import tempfile
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
STAGE_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_v26_pages_data import (
    PINNED_CENSUS_PNG_SHA256,
    PINNED_FAVICON_SVG_SHA256,
    PINNED_LICENSE_SHA256,
    PINNED_V26_DETERMINISTIC_CORE_SHA256,
    sha256_file,
    validate_safe_out_path,
)

CHROME_CANDIDATES = (
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
)

PNG_SIG = b"\x89PNG\r\n\x1a\n"
DPI_300_PPM = 11811  # round(300 / 0.0254) pixels per meter

LIVE_PORTAL_URL = "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/"
LIVE_SARIF_URL = "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/yuma-scanner.html#sarif"
DEMO_VIDEO_URL = "https://assets.hackquest.io/hackathons/projects/demoVideo/Te8PwqKWC6hzQrYAVTuxb.mp4"
REPO_URL = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
V26_DOC_URL = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_V26_STRESS_AND_CI.md"
ACTION_URL = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/action.yml"
V25_E2E_DOC_URL = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_VALIDATOR_MINER_E2E.md"


def find_chrome_executable() -> str:
    env_bin = os.environ.get("VERISUBNET_CHROME_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    for cand in CHROME_CANDIDATES:
        if Path(cand).is_file():
            return cand
    for nm in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(nm)
        if found:
            return found
    return ""


def inject_png_300dpi_phys(raw_png: bytes) -> bytes:
    if not raw_png.startswith(PNG_SIG):
        raise ValueError("Invalid PNG header")
    phys_data = struct.pack(">IIB", DPI_300_PPM, DPI_300_PPM, 1)
    phys_crc = zlib.crc32(b"pHYs" + phys_data) & 0xFFFFFFFF
    phys_chunk = struct.pack(">I", 9) + b"pHYs" + phys_data + struct.pack(">I", phys_crc)

    out = bytearray(PNG_SIG)
    pos = len(PNG_SIG)
    inserted = False
    while pos < len(raw_png):
        if pos + 12 > len(raw_png):
            raise ValueError("Truncated PNG chunk")
        length = struct.unpack(">I", raw_png[pos : pos + 4])[0]
        ctype = raw_png[pos + 4 : pos + 8]
        end = pos + 12 + length
        chunk = raw_png[pos:end]
        if ctype == b"pHYs":
            pos = end
            continue
        out.extend(chunk)
        if ctype == b"IHDR" and not inserted:
            out.extend(phys_chunk)
            inserted = True
        pos = end
    return bytes(out)


def build_fig1_html(data: Dict[str, Any]) -> str:
    st = data["stress"]
    atks = st["attacks"]
    det = st["poi_scaling_deterministic"]["depths"]
    lat = st["measured_latency_scaling"]["depths"]
    core_short = st["deterministic_core_sha256"][:16]
    root100 = st["scale_and_rfc6962_receipts"]["rfc6962_root_tempo_100"][:16]

    a1 = atks["attack_1_cartel_collusion_28pct"]
    a2 = atks["attack_2_adaptive_sybil_relay_theft"]
    a3 = atks["attack_3_crv3_delayed_or_mismatched_reveal"]
    a4 = atks["attack_4_weight_copying_front_run"]
    a5_32767 = atks["attack_5_kappa_50pct_boundary_tie"]["onchain_kappa_32767"]
    a5_32768 = atks["attack_5_kappa_50pct_boundary_tie"]["strict_kappa_32768"]

    # Panel B SVG grouped MAC & Speedup bars
    max_mac = 135000.0
    bar_w_max = 430.0
    depth_rows_svg = []
    for i, dk in enumerate(("L6", "L12", "L24")):
        dd = det[dk]
        ld = lat[dk]
        y0 = 28 + i * 136
        mw = (dd["miner_integer_macs"] / max_mac) * bar_w_max
        vw = max(18.0, (dd["verifier_integer_macs"] / max_mac) * bar_w_max)
        depth_rows_svg.append(
            f'<text x="0" y="{y0 + 18}" fill="#f8fafc" font-size="18" font-weight="800">L = {dd["num_layers"]} Layers</text>'
            f'<text x="148" y="{y0 + 18}" fill="#94a3b8" font-size="14" font-weight="700">'
            f'Layer Ratio {dd["exact_layer_work_ratio_x"]}.00x | VPS CPU Speedup: {ld["measured_speedup_x"]:.3f}x</text>'
            f'<text x="0" y="{y0 + 48}" fill="#7dd3fc" font-size="13.5" font-weight="700">Miner O(L)</text>'
            f'<rect x="112" y="{y0 + 32}" width="{mw:.1f}" height="24" rx="5" fill="#38bdf8"/>'
            f'<text x="{122 + mw:.1f}" y="{y0 + 49}" fill="#e0f2fe" font-size="13.5" font-weight="700">'
            f'{dd["miner_integer_macs"]:,} MACs ({ld["miner_median_cpu_ms"]:.2f} ms)</text>'
            f'<text x="0" y="{y0 + 82}" fill="#4ade80" font-size="13.5" font-weight="700">Verify O(1)</text>'
            f'<rect x="112" y="{y0 + 66}" width="{vw:.1f}" height="24" rx="5" fill="#22c55e"/>'
            f'<text x="{122 + vw:.1f}" y="{y0 + 83}" fill="#bbf7d0" font-size="13.5" font-weight="700">'
            f'{dd["verifier_integer_macs"]:,} MACs flat ({ld["verifier_median_cpu_ms"]:.2f} ms | 1 layer | 7 SHA-256)</text>'
            f'<line x1="0" y1="{y0 + 108}" x2="770" y2="{y0 + 108}" stroke="#1e2d4a" stroke-width="1"/>'
        )
    svg_panel_b = "\n".join(depth_rows_svg)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
html, body {{
  width: 1800px; height: 1050px; overflow: hidden;
  background: #060b16; color: #f1f5f9;
  font-family: "DejaVu Sans", "Liberation Sans", system-ui, sans-serif;
}}
.page {{
  width: 1800px; height: 1050px; padding: 34px 40px 28px;
  display: flex; flex-direction: column; justify-content: space-between;
  background: radial-gradient(circle at top right, #102347 0%, #060b16 62%);
}}
.hdr {{
  display: flex; justify-content: space-between; align-items: flex-start;
  border-bottom: 2px solid #24365a; padding-bottom: 16px;
}}
.eyebrow {{ font-size: 13px; font-weight: 800; letter-spacing: 0.08em; color: #38bdf8; text-transform: uppercase; }}
h1 {{ font-size: 31px; font-weight: 800; color: #f8fafc; margin-top: 4px; }}
.sub {{ font-size: 15px; color: #94a3b8; margin-top: 5px; }}
.pills {{ display: flex; gap: 10px; margin-top: 6px; }}
.pill {{
  padding: 6px 13px; border-radius: 999px; font-size: 13px; font-weight: 800;
  border: 1.5px solid #38bdf8; background: rgba(56,189,248,0.14); color: #bae6fd;
  white-space: nowrap;
}}
.pill.ok {{ border-color: #22c55e; background: rgba(34,197,94,0.14); color: #86efac; }}
.pill.v {{ border-color: #a78bfa; background: rgba(167,139,250,0.14); color: #ddd6fe; }}
.grid {{ display: grid; grid-template-columns: 1.03fr 0.97fr; gap: 26px; flex: 1; margin: 20px 0 16px; }}
.panel {{
  background: rgba(14, 23, 42, 0.95); border: 1.5px solid #283c63; border-radius: 14px;
  padding: 20px 24px; display: flex; flex-direction: column; justify-content: space-between;
}}
.panel h2 {{ font-size: 20px; font-weight: 800; color: #f8fafc; }}
.panel .psub {{ font-size: 13.5px; color: #94a3b8; margin-top: 4px; margin-bottom: 14px; }}
.atk-list {{ display: flex; flex-direction: column; gap: 12px; }}
.atk {{
  background: #091224; border: 1.5px solid #223456; border-radius: 10px; padding: 13px 16px;
}}
.atk-top {{ display: flex; justify-content: space-between; align-items: center; gap: 10px; }}
.atk-name {{ font-size: 15.5px; font-weight: 800; color: #f8fafc; }}
.tag {{
  padding: 3px 10px; border-radius: 6px; font-size: 12px; font-weight: 800;
  background: rgba(34,197,94,0.16); color: #4ade80; border: 1px solid rgba(34,197,94,0.45);
  white-space: nowrap;
}}
.atk-desc {{ font-size: 13px; color: #cbd5e1; margin-top: 6px; line-height: 1.4; }}
.atk-bar-row {{ display: flex; align-items: center; gap: 12px; margin-top: 8px; font-size: 12.5px; font-weight: 700; }}
.bar-bg {{ flex: 1; height: 10px; background: #16223a; border-radius: 999px; overflow: hidden; }}
.bar-fill-ok {{ height: 100%; background: linear-gradient(90deg, #22c55e, #38bdf8); border-radius: 999px; }}
.bar-fill-red {{ height: 100%; background: #f43f5e; border-radius: 999px; }}
.kpi-strip {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-top: 12px; }}
.kbox {{
  background: #0a1428; border: 1px solid #2b426b; border-radius: 10px; padding: 11px 14px;
}}
.kbox .kk {{ font-size: 11.5px; font-weight: 800; color: #94a3b8; text-transform: uppercase; }}
.kbox .kv {{ font-size: 21px; font-weight: 800; color: #4ade80; margin-top: 3px; }}
.kbox .kv.c {{ color: #38bdf8; }}
.kbox .ks {{ font-size: 12px; color: #cbd5e1; margin-top: 2px; }}
.ftr {{
  display: flex; justify-content: space-between; align-items: center;
  border-top: 1.5px solid #24365a; padding-top: 12px; font-size: 12.5px; color: #94a3b8;
}}
.ftr code {{ font-family: "DejaVu Sans Mono", monospace; color: #7dd3fc; }}
</style>
</head>
<body>
<div class="page">
  <div class="hdr">
    <div>
      <div class="eyebrow">VeriSubnet V2.6 &middot; HackQuest 2026 Bittensor Global Hackathon &middot; 300-DPI Publication Figure 1</div>
      <h1>64-Miner x 100-Tempo Byzantine Stress Defense &amp; O(1) vs O(L) PoI Scaling</h1>
      <div class="sub">6,400 Deterministic Weight Events &middot; 5 Simultaneous Adversarial Vectors &middot; 100.000000 TAO (0-Rao Drift) &middot; 100/100 272-Byte SCALE Roundtrips</div>
    </div>
    <div class="pills">
      <span class="pill ok">0.000000 TAO Cartel Drain</span>
      <span class="pill">5.19x -&gt; 19.40x Speedup</span>
      <span class="pill v">0 PyPI &middot; $0.00 GPU</span>
    </div>
  </div>

  <div class="grid">
    <div class="panel">
      <div>
        <h2>Panel A. 64-Miner x 100-Tempo (6,400 Events) 5-Attack Quantitative Matrix</h2>
        <div class="psub">Topology: 46 honest + 6 Sybil relay + 12 cartel beneficiary miners; 6 honest + 2 cartel + 2 attacker validators</div>
        <div class="atk-list">
          <div class="atk">
            <div class="atk-top">
              <div class="atk-name">1. 28%-Stake Cartel Collusion (200 CRv3 Reveals, 1,200 Lazy Proofs)</div>
              <span class="tag">0.000000 TAO DRAIN</span>
            </div>
            <div class="atk-desc">O(1) PoI slash + KAPPA_U16=32768 clips <strong>{a1["cartel_cells_clipped_total"]:,}</strong> cells (0.0% cartel trust); prevents <strong>{a1["drain_prevented_tao"]} TAO</strong> unclipped drain.</div>
            <div class="atk-bar-row"><span style="color:#fda4af;">Unclipped {a1["unclipped_cartel_drain_tao"]} TAO</span><div class="bar-bg"><div class="bar-fill-ok" style="width:100%;"></div></div><span style="color:#4ade80;">100.0% Saved</span></div>
          </div>
          <div class="atk">
            <div class="atk-top">
              <div class="atk-name">2. Adaptive Sybil Relay Theft (6 Sybil Miners x 100 Tempos)</div>
              <span class="tag">{a2["total_blocked"]} / {a2["total_attempts"]} BLOCKED</span>
            </div>
            <div class="atk-desc">Blocked <strong>{a2["direct_relay_blocked"]}</strong> direct relays + <strong>{a2["mutated_h0_relay_blocked"]}</strong> mutated-H0 + <strong>{a2["logits_tamper_blocked"]}</strong> logits tampers via hotkey-bound H0 &amp; Fiat-Shamir preimage (0 rao).</div>
          </div>
          <div class="atk">
            <div class="atk-top">
              <div class="atk-name">3. CRv3 Delayed / Early / Mismatched Reveal Attacks</div>
              <span class="tag">{a3["total_rejected"]} / {a3["total_attempts"]} REJECTED</span>
            </div>
            <div class="atk-desc">Rejected <strong>{a3["early_reveal_rejected"]}</strong> early (&lt;commit+12), <strong>{a3["expired_delayed_reveal_rejected"]}</strong> expired (&gt;commit+112), and <strong>{a3["mismatched_digest_rejected"]}</strong> bad BLAKE2b digests; {a3["honest_crv3_verified"]}/600 honest verified.</div>
          </div>
          <div class="atk">
            <div class="atk-top">
              <div class="atk-name">4. Weight-Copying Front-Run &amp; Replay Attempts</div>
              <span class="tag">{a4["total_blocked"]} / {a4["total_attempts"]} BLOCKED</span>
            </div>
            <div class="atk-desc">Blocked <strong>{a4["commit_hash_replay_blocked"]}</strong> SS58 commit replays + <strong>{a4["post_reveal_same_tempo_blocked"]}</strong> post-reveal commits; rotating scores induce <strong>{a4["stale_t_minus_1_l1_divergence_mean_u16"]:,} u16</strong> mean t-1 L1 divergence.</div>
          </div>
          <div class="atk">
            <div class="atk-top">
              <div class="atk-name">5. Exact 50.00% Tie Boundary: Kappa=32767 vs 32768 + PoI</div>
              <span class="tag">20.50 -&gt; 0.00 TAO</span>
            </div>
            <div class="atk-desc">On-chain <code>32767</code> leaks <strong>{a5_32767["poi_gated_cartel_drain_tao"]} TAO</strong> (0 clips) vs strict <code>32768+PoI</code>: <strong>{a5_32768["total_clipped_cells_100_tempos"]:,}</strong> clips, 100/100 deadlocks caught, <strong>{a5_32768["poi_gated_cartel_drain_tao"]} TAO</strong> drain.</div>
          </div>
        </div>
      </div>
      <div class="kpi-strip">
        <div class="kbox"><div class="kk">Total Pool (100 Tempos)</div><div class="kv">100.00 TAO</div><div class="ks">0-rao conservation drift</div></div>
        <div class="kbox"><div class="kk">SCALE set_weights</div><div class="kv c">272 Bytes</div><div class="ks">100/100 mode=1 roundtrips</div></div>
        <div class="kbox"><div class="kk">RFC-6962 Audit Log</div><div class="kv">100 Leaves</div><div class="ks">Root {root100}...</div></div>
      </div>
    </div>

    <div class="panel">
      <div>
        <h2>Panel B. Exact O(1) Verifier vs O(L) Miner Quantized PoI Scaling (L = 6, 12, 24)</h2>
        <div class="psub">Constant verifier cost (5,568 MACs, 1 layer, 7 SHA-256) vs linear miner forward; VPS process_time() median over 10 trials</div>
        <svg viewBox="0 0 770 436" width="100%" height="436" role="img" aria-label="O(1) vs O(L) PoI scaling chart">
          {svg_panel_b}
        </svg>
      </div>
      <div>
        <div class="atk" style="margin-bottom:12px;">
          <div class="atk-top">
            <div class="atk-name">Security Parity Across Every Transformer Depth (L = 6, 12, 24)</div>
            <span class="tag">30 / 30 HONEST &middot; 60 / 60 BLOCKED</span>
          </div>
          <div class="atk-desc">At every depth L=6, 12, 24: <strong>10/10</strong> honest verified, <strong>10/10</strong> relay thefts blocked, <strong>10/10</strong> lazy layer-skip attacks blocked; L=6 matches sealed V2.5 bit-exact (<code>408b3220...</code>).</div>
        </div>
        <div class="kpi-strip">
          <div class="kbox"><div class="kk">L=6 Speedup</div><div class="kv c">{lat["L6"]["measured_speedup_x"]:.3f}x</div><div class="ks">Exact MAC ratio 5.89x</div></div>
          <div class="kbox"><div class="kk">L=12 Speedup</div><div class="kv c">{lat["L12"]["measured_speedup_x"]:.3f}x</div><div class="ks">Exact MAC ratio 11.75x</div></div>
          <div class="kbox"><div class="kk">L=24 Speedup</div><div class="kv">{lat["L24"]["measured_speedup_x"]:.3f}x</div><div class="ks">Exact MAC ratio 23.47x</div></div>
        </div>
      </div>
    </div>
  </div>

  <div class="ftr">
    <span>VeriSubnet V2.6 &middot; MIT License &middot; Deterministic Core SHA-256: <code>{core_short}...</code> &middot; Timing: observational <code>time.process_time()</code> median</span>
    <span>Honest Scope: <code>live_testnet_netuid_registered=false</code> &middot; <code>onchain_extrinsics_broadcast=false</code> &middot; <code>fabricated_tx_hashes=0</code></span>
  </div>
</div>
</body>
</html>
"""


def build_fig2_html(data: Dict[str, Any]) -> str:
    sarif = data["sarif"]
    subnets = sarif["subnets"]
    rules = sarif["rules"]
    rule_counts = sarif["rule_counts"]
    sarif_short = data["pins"]["v26_sarif_v210_sha256"][:16]
    action_short = data["pins"]["v26_action_yml_sha256"][:16]

    # Panel A: 16 subnets horizontal Top-1 bar + SARIF rule badges
    sn_rows_svg = []
    for i, sn in enumerate(subnets):
        y = 14 + i * 42
        top1_pct = sn["top1_share_bps"] / 100.0
        bar_w = max(8.0, (top1_pct / 100.0) * 330.0)
        tier = sn["risk_tier"]
        fill = "#f43f5e" if tier == "CRITICAL" else ("#f59e0b" if tier == "HIGH" else "#38bdf8")
        lbl = f"SN{sn['netuid']:<2d} {sn['subnet_name'][:13]}"
        sn_rows_svg.append(
            f'<text x="0" y="{y + 18}" fill="#e2e8f0" font-size="13.5" font-weight="700">{html.escape(lbl)}</text>'
            f'<rect x="166" y="{y + 4}" width="330" height="20" rx="4" fill="#111d36"/>'
            f'<rect x="166" y="{y + 4}" width="{bar_w:.1f}" height="20" rx="4" fill="{fill}"/>'
            f'<text x="506" y="{y + 19}" fill="#f8fafc" font-size="13" font-weight="800">{top1_pct:5.2f}%</text>'
        )
        # Rule chips on right of each subnet row
        cx = 576
        for rid in sn["rules"]:
            short_id = rid.replace("VS-YUMA-", "Y")
            rfill = "#9f1239" if rid == "VS-YUMA-001" else ("#92400e" if rid == "VS-YUMA-002" else ("#7c2d12" if rid == "VS-YUMA-003" else "#0c4a6e"))
            rtxt = "#fecdd3" if rid == "VS-YUMA-001" else ("#fde68a" if rid == "VS-YUMA-002" else ("#fed7aa" if rid == "VS-YUMA-003" else "#bae6fd"))
            sn_rows_svg.append(
                f'<rect x="{cx}" y="{y + 3}" width="52" height="22" rx="5" fill="{rfill}"/>'
                f'<text x="{cx + 26}" y="{y + 18}" text-anchor="middle" fill="{rtxt}" font-size="11.5" font-weight="800">{short_id}</text>'
            )
            cx += 58
    # 50% vertical threshold line
    x50 = 166 + 165
    sn_rows_svg.append(
        f'<line x1="{x50}" y1="6" x2="{x50}" y2="{14 + len(subnets) * 42}" stroke="#fbbf24" stroke-width="1.8" stroke-dasharray="5,4"/>'
        f'<text x="{x50 + 5}" y="12" fill="#fde68a" font-size="11.5" font-weight="800">50% Kappa Threshold</text>'
    )
    svg_panel_a = "\n".join(sn_rows_svg)

    rule_rows_html = []
    for r in rules:
        hits = rule_counts.get(r["id"], 0)
        lvl_cls = "err" if r["level"] == "error" else "wrn"
        rule_rows_html.append(
            "<tr>"
            f"<td><code>{html.escape(r['id'])}</code></td>"
            f"<td><span class='b {lvl_cls}'>{html.escape(r['level'].upper())}</span></td>"
            f"<td>{html.escape(r['security_severity'])}</td>"
            f"<td>{html.escape(r['cwe'])}</td>"
            f"<td><strong>{hits}</strong></td>"
            f"<td>{html.escape(r['name'])}</td>"
            "</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
html, body {{
  width: 1800px; height: 1050px; overflow: hidden;
  background: #060b16; color: #f1f5f9;
  font-family: "DejaVu Sans", "Liberation Sans", system-ui, sans-serif;
}}
.page {{
  width: 1800px; height: 1050px; padding: 34px 40px 28px;
  display: flex; flex-direction: column; justify-content: space-between;
  background: radial-gradient(circle at top left, #171342 0%, #060b16 62%);
}}
.hdr {{
  display: flex; justify-content: space-between; align-items: flex-start;
  border-bottom: 2px solid #24365a; padding-bottom: 16px;
}}
.eyebrow {{ font-size: 13px; font-weight: 800; letter-spacing: 0.08em; color: #a78bfa; text-transform: uppercase; }}
h1 {{ font-size: 31px; font-weight: 800; color: #f8fafc; margin-top: 4px; }}
.sub {{ font-size: 15px; color: #94a3b8; margin-top: 5px; }}
.pills {{ display: flex; gap: 10px; margin-top: 6px; }}
.pill {{
  padding: 6px 13px; border-radius: 999px; font-size: 13px; font-weight: 800;
  border: 1.5px solid #f43f5e; background: rgba(244,63,94,0.14); color: #fda4af;
  white-space: nowrap;
}}
.pill.w {{ border-color: #f59e0b; background: rgba(245,158,11,0.14); color: #fde68a; }}
.pill.ok {{ border-color: #22c55e; background: rgba(34,197,94,0.14); color: #86efac; }}
.grid {{ display: grid; grid-template-columns: 1.02fr 0.98fr; gap: 26px; flex: 1; margin: 18px 0 14px; }}
.panel {{
  background: rgba(14, 23, 42, 0.95); border: 1.5px solid #283c63; border-radius: 14px;
  padding: 18px 22px; display: flex; flex-direction: column; justify-content: space-between;
}}
.panel h2 {{ font-size: 19.5px; font-weight: 800; color: #f8fafc; }}
.panel .psub {{ font-size: 13px; color: #94a3b8; margin-top: 4px; margin-bottom: 10px; }}
.legend {{ display: flex; gap: 12px; flex-wrap: wrap; font-size: 12px; font-weight: 700; margin-top: 8px; }}
.lg {{ padding: 3px 9px; border-radius: 5px; }}
.lg.y1 {{ background: #9f1239; color: #fecdd3; }}
.lg.y2 {{ background: #92400e; color: #fde68a; }}
.lg.y3 {{ background: #7c2d12; color: #fed7aa; }}
.lg.y4 {{ background: #0c4a6e; color: #bae6fd; }}
.pipe {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 12px; margin-bottom: 14px; }}
.pstep {{
  background: #091224; border: 1.5px solid #2a3f66; border-radius: 10px; padding: 12px 14px;
}}
.pstep .pt {{ font-size: 13.5px; font-weight: 800; color: #38bdf8; }}
.pstep .pd {{ font-size: 12.5px; color: #cbd5e1; margin-top: 5px; line-height: 1.38; }}
table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; background: #091224; border: 1px solid #24365a; border-radius: 8px; overflow: hidden; }}
th, td {{ padding: 8px 10px; border-bottom: 1px solid #1e2d4a; text-align: left; }}
th {{ background: #0d1830; color: #cbd5e1; font-weight: 800; }}
code {{ font-family: "DejaVu Sans Mono", monospace; color: #7dd3fc; font-size: 12px; }}
.b {{ padding: 2px 7px; border-radius: 5px; font-size: 11px; font-weight: 800; }}
.b.err {{ background: rgba(244,63,94,0.18); color: #fda4af; border: 1px solid rgba(244,63,94,0.45); }}
.b.wrn {{ background: rgba(245,158,11,0.18); color: #fde68a; border: 1px solid rgba(245,158,11,0.45); }}
.sec-strip {{
  margin-top: 12px; padding: 11px 14px; border-radius: 10px;
  background: rgba(34,197,94,0.10); border: 1.5px solid rgba(34,197,94,0.42);
  font-size: 13px; color: #bbf7d0; line-height: 1.4;
}}
.ftr {{
  display: flex; justify-content: space-between; align-items: center;
  border-top: 1.5px solid #24365a; padding-top: 12px; font-size: 12.5px; color: #94a3b8;
}}
</style>
</head>
<body>
<div class="page">
  <div class="hdr">
    <div>
      <div class="eyebrow">VeriSubnet V2.6 &middot; HackQuest 2026 Bittensor Global Hackathon &middot; 300-DPI Publication Figure 2</div>
      <h1>Finney Block #9,800,186 OASIS SARIF 2.1.0 Distribution &amp; Zero-Injection CI Gate</h1>
      <div class="sub">41 Real Findings Across 16 Audited Flagship Subnets (963,039.5 TAO) &middot; 83/128 Ecosystem Subnets Have Nakamoto-50 = 1 &middot; Strict Reusable action.yml</div>
    </div>
    <div class="pills">
      <span class="pill">9 CRITICAL (VS-YUMA-001)</span>
      <span class="pill w">16 HIGH + 16 MODERATE</span>
      <span class="pill ok">Zero-Injection action.yml</span>
    </div>
  </div>

  <div class="grid">
    <div class="panel">
      <div>
        <h2>Panel A. 16 Flagship Finney Subnets: Top-1 Stake Share &amp; 41 SARIF Hits</h2>
        <div class="psub">Read-only RPC audit (specVersion=602); 15 error / 26 warning across 4 triggered Yuma rules</div>
        <svg viewBox="0 0 760 694" width="100%" height="686" role="img" aria-label="16-subnet Finney SARIF 2.1.0 distribution">
          {svg_panel_a}
        </svg>
      </div>
      <div class="legend">
        <span class="lg y1">Y001: CRIT Nak=1 (9)</span>
        <span class="lg y2">Y002: HIGH Duopoly/HHI (6)</span>
        <span class="lg y3">Y003: HIGH Top-3 &gt;=85% (10)</span>
        <span class="lg y4">Y004: MOD Kappa&lt;32768 (16)</span>
      </div>
    </div>

    <div class="panel">
      <div>
        <h2>Panel B. Zero-Injection Composite Action (action.yml) &amp; 8-Rule SARIF Catalog</h2>
        <div class="psub">100% env:-only shell binding, strict bash arrays, rc=2 fail-closed allowlists &amp; post-export --validate-sarif</div>
        <div class="pipe">
          <div class="pstep">
            <div class="pt">1. Hardened Input Allowlists (rc=2)</div>
            <div class="pd">Every input bound strictly via <code>env:</code>; blocks traversal (<code>..</code>), symlinks, control chars, and sensitive tokens.</div>
          </div>
          <div class="pstep">
            <div class="pt">2. Stress Core Verification (6,400 Events)</div>
            <div class="pd"><code>--verify-report</code> validates exact deterministic core <code>fcd8049c...</code> &amp; O(1)/O(L) MAC invariants offline.</div>
          </div>
          <div class="pstep">
            <div class="pt">3. Strict OASIS SARIF 2.1.0 Exporter</div>
            <div class="pd">Emits <code>ruleIndex</code>, numeric <code>security-severity</code>, <code>external/cwe/cwe-*</code>, 1-based regions &amp; 64-hex fingerprints.</div>
          </div>
          <div class="pstep">
            <div class="pt">4. Code Scanning Upload &amp; Severity Gate</div>
            <div class="pd">Enforces <code>--fail-on critical|high|moderate</code> (rc=1 on breach) &amp; pairs with <code>github/codeql-action/upload-sarif@v3</code>.</div>
          </div>
        </div>
        <table>
          <thead>
            <tr><th>Rule ID</th><th>Level</th><th>Score</th><th>CWE</th><th>Hits</th><th>Rule Name</th></tr>
          </thead>
          <tbody>
            {''.join(rule_rows_html)}
          </tbody>
        </table>
      </div>
      <div class="sec-strip">
        <strong>Verified CI Security Posture:</strong> 11/11 adversarial bash injection, symlink, traversal &amp; bad-input tests fail closed (<code>rc=2</code>); 8/8 SARIF tamper tests rejected; <code>0</code> PyPI dependencies; <code>0</code> network calls required.
      </div>
    </div>
  </div>

  <div class="ftr">
    <span>VeriSubnet V2.6 &middot; SARIF 2.1.0 SHA-256: <code>{sarif_short}...</code> &middot; action.yml SHA-256: <code>{action_short}...</code></span>
    <span>Read-Only Finney RPC Census Block #9,800,186 &middot; <code>live_testnet_netuid_registered=false</code> &middot; <code>fabricated_tx_hashes=0</code></span>
  </div>
</div>
</body>
</html>
"""


def build_deck_html(
    data: Dict[str, Any],
    favicon_svg_b64: str,
    fig1_b64: str,
    fig2_b64: str,
    census_b64: str,
) -> str:
    st = data["stress"]
    atks = st["attacks"]
    sarif = data["sarif"]
    pins = data["pins"]
    a1 = atks["attack_1_cartel_collusion_28pct"]
    a2 = atks["attack_2_adaptive_sybil_relay_theft"]
    a3 = atks["attack_3_crv3_delayed_or_mismatched_reveal"]
    a4 = atks["attack_4_weight_copying_front_run"]
    a5_32767 = atks["attack_5_kappa_50pct_boundary_tie"]["onchain_kappa_32767"]
    a5_32768 = atks["attack_5_kappa_50pct_boundary_tie"]["strict_kappa_32768"]
    lat = st["measured_latency_scaling"]["depths"]

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
@page {{ size: 20in 11.25in; margin: 0; }}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
html, body {{
  background: #060b16; color: #f1f5f9;
  font-family: "DejaVu Sans", "Liberation Sans", system-ui, sans-serif;
}}
.slide {{
  width: 20in; height: 11.25in; padding: 0.56in 0.72in 0.48in;
  page-break-after: always; break-after: page; overflow: hidden;
  display: flex; flex-direction: column; justify-content: space-between;
  background: radial-gradient(circle at top right, #12244a 0%, #060b16 62%);
  position: relative;
}}
.slide:last-child {{ page-break-after: auto; break-after: auto; }}
.top {{
  display: flex; justify-content: space-between; align-items: center;
  border-bottom: 1.5px solid #24365a; padding-bottom: 14px;
}}
.top-l {{ display: flex; align-items: center; gap: 14px; }}
.top-l img {{ width: 34px; height: 34px; }}
.eyebrow {{ font-size: 13.5px; font-weight: 800; letter-spacing: 0.08em; color: #38bdf8; text-transform: uppercase; }}
.snum {{
  padding: 5px 14px; border-radius: 999px; font-size: 13px; font-weight: 800;
  border: 1.5px solid #334e7c; background: rgba(15,23,42,0.9); color: #bae6fd;
}}
.main {{ flex: 1; display: flex; flex-direction: column; justify-content: center; padding: 20px 0; }}
h1 {{ font-size: 48px; font-weight: 800; color: #f8fafc; line-height: 1.14; }}
h2 {{ font-size: 34px; font-weight: 800; color: #f8fafc; line-height: 1.18; margin-bottom: 10px; }}
h3 {{ font-size: 20px; font-weight: 800; color: #7dd3fc; margin-bottom: 8px; }}
.lead {{ font-size: 20px; color: #cbd5e1; line-height: 1.45; margin-top: 14px; }}
.sub {{ font-size: 16.5px; color: #94a3b8; line-height: 1.45; margin-bottom: 18px; }}
.hero-grid {{ display: grid; grid-template-columns: 1.38fr 0.62fr; gap: 36px; align-items: center; }}
.crest-box {{
  background: rgba(12, 20, 40, 0.92); border: 2px solid #2e4a7d; border-radius: 20px;
  padding: 28px; text-align: center;
}}
.kpis-4 {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-top: 26px; }}
.kpi {{
  background: rgba(14, 23, 42, 0.94); border: 1.5px solid #2b416b; border-radius: 14px; padding: 18px 20px;
}}
.kpi .kk {{ font-size: 12.5px; font-weight: 800; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.05em; }}
.kpi .kv {{ font-size: 32px; font-weight: 800; color: #4ade80; margin-top: 6px; }}
.kpi .kv.c {{ color: #38bdf8; }}
.kpi .kv.v {{ color: #a78bfa; }}
.kpi .ks {{ font-size: 13.5px; color: #cbd5e1; margin-top: 5px; }}
.links-row {{ display: flex; gap: 12px; flex-wrap: wrap; margin-top: 22px; }}
a.btn {{
  display: inline-block; padding: 11px 18px; border-radius: 10px; text-decoration: none;
  font-size: 14.5px; font-weight: 800; color: #f8fafc;
  background: #0369a1; border: 1.5px solid #38bdf8;
}}
a.btn.ok {{ background: #166534; border-color: #4ade80; }}
a.btn.v {{ background: #4c1d95; border-color: #a78bfa; }}
a.btn.sec {{ background: #1e293b; border-color: #475569; }}
.g2 {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 24px; }}
.g3 {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; }}
.card {{
  background: rgba(14, 23, 42, 0.94); border: 1.5px solid #283c63; border-radius: 14px; padding: 22px 24px;
}}
.card p, .card li {{ font-size: 16px; color: #cbd5e1; line-height: 1.48; }}
.card ul {{ padding-left: 20px; display: flex; flex-direction: column; gap: 9px; margin-top: 8px; }}
.fig-wrap {{
  background: #070d1a; border: 1.5px solid #2b426b; border-radius: 14px; padding: 12px;
  display: flex; align-items: center; justify-content: center;
}}
.fig-wrap img {{ max-width: 100%; max-height: 6.9in; width: auto; height: auto; display: block; border-radius: 8px; }}
table {{ width: 100%; border-collapse: collapse; font-size: 15.5px; background: #0b1428; border: 1.5px solid #283c63; border-radius: 12px; overflow: hidden; }}
th, td {{ padding: 13px 15px; border-bottom: 1px solid #1e2d4a; text-align: left; vertical-align: top; }}
th {{ background: #101d38; color: #7dd3fc; font-weight: 800; font-size: 14.5px; }}
code {{ font-family: "DejaVu Sans Mono", monospace; color: #7dd3fc; font-size: 14px; }}
.pill-ok {{
  display: inline-block; padding: 3px 10px; border-radius: 6px; font-size: 13px; font-weight: 800;
  background: rgba(34,197,94,0.16); color: #4ade80; border: 1px solid rgba(34,197,94,0.45);
}}
.pill-err {{
  display: inline-block; padding: 3px 10px; border-radius: 6px; font-size: 13px; font-weight: 800;
  background: rgba(244,63,94,0.16); color: #fda4af; border: 1px solid rgba(244,63,94,0.45);
}}
.flow6 {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 18px; margin-top: 10px; }}
.step {{
  background: #0b1428; border: 1.5px solid #2d4470; border-radius: 14px; padding: 18px 20px;
}}
.step .sn {{ font-size: 13px; font-weight: 800; color: #4ade80; text-transform: uppercase; letter-spacing: 0.06em; }}
.step .st {{ font-size: 19px; font-weight: 800; color: #f8fafc; margin-top: 5px; }}
.step .sd {{ font-size: 14.5px; color: #cbd5e1; margin-top: 8px; line-height: 1.44; }}
.disc {{
  padding: 18px 22px; border-radius: 12px; margin-top: 16px;
  background: rgba(245, 158, 11, 0.12); border: 1.5px solid rgba(245, 158, 11, 0.48);
  font-size: 15.5px; color: #fef3c7; line-height: 1.48;
}}
.bot {{
  display: flex; justify-content: space-between; align-items: center;
  border-top: 1.5px solid #24365a; padding-top: 12px; font-size: 13px; color: #94a3b8;
}}
</style>
</head>
<body>

<!-- SLIDE 01: COVER -->
<section class="slide">
  <div class="top">
    <div class="top-l">
      <img src="data:image/svg+xml;base64,{favicon_svg_b64}" alt="VeriSubnet">
      <div class="eyebrow">HackQuest 2026 Bittensor Global Hackathon &middot; $17,000 USDC (Track 1 $11k + Track 2 $3k)</div>
    </div>
    <div class="snum">SLIDE 01 / 10</div>
  </div>
  <div class="main">
    <div class="hero-grid">
      <div>
        <h1>VeriSubnet V2.6:<br>Byzantine-Hardened Bittensor Subnet &amp; OASIS SARIF 2.1.0 CI Gate</h1>
        <p class="lead">Zero-dependency Proof-of-Inference (O(1) vs O(L) up to <strong>19.40x</strong>), 64-Miner x 100-Tempo 5-Attack Stress Proof (<strong>0.000000 TAO</strong> cartel drain, <strong>0-rao</strong> drift), 272-byte SCALE <code>set_weights</code>, and 41 real Finney Block #9,800,186 SARIF 2.1.0 findings via zero-injection <code>action.yml</code>.</p>
        <div class="kpis-4">
          <div class="kpi"><div class="kk">Stress Events</div><div class="kv c">6,400</div><div class="ks">64 Miners x 100 Tempos</div></div>
          <div class="kpi"><div class="kk">O(1) Speedup</div><div class="kv">19.40x</div><div class="ks">L=6..24 (5,568 flat MACs)</div></div>
          <div class="kpi"><div class="kk">Finney SARIF</div><div class="kv v">41 Hits</div><div class="ks">16 Subnets &middot; #9,800,186</div></div>
          <div class="kpi"><div class="kk">Cartel Drain</div><div class="kv">0.00 TAO</div><div class="ks">0-Rao Drift &middot; 0 PyPI</div></div>
        </div>
        <div class="links-row">
          <a class="btn ok" href="{LIVE_PORTAL_URL}">Live V2.6 Strict-CSP Portal</a>
          <a class="btn v" href="{LIVE_SARIF_URL}">41-Finding SARIF Explorer</a>
          <a class="btn" href="{DEMO_VIDEO_URL}">Watch 150s Demo Video</a>
          <a class="btn sec" href="{REPO_URL}">GitHub: verisubnet-bittensor-v1</a>
          <a class="btn sec" href="{ACTION_URL}">Zero-Injection action.yml</a>
        </div>
      </div>
      <div class="crest-box">
        <svg viewBox="0 0 260 260" width="240" height="240" role="img" aria-label="VeriSubnet V2.6 Vector Crest">
          <defs>
            <linearGradient id="sg1" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stop-color="#38bdf8"/>
              <stop offset="55%" stop-color="#a78bfa"/>
              <stop offset="100%" stop-color="#22c55e"/>
            </linearGradient>
          </defs>
          <rect x="12" y="12" width="236" height="236" rx="34" fill="#091326" stroke="url(#sg1)" stroke-width="4"/>
          <path d="M130 38 L206 70 L206 132 C206 180 172 210 130 226 C88 210 54 180 54 132 L54 70 Z" fill="#0d1b36" stroke="url(#sg1)" stroke-width="5"/>
          <path d="M94 102 L130 176 L166 102" fill="none" stroke="#38bdf8" stroke-width="11" stroke-linecap="round" stroke-linejoin="round"/>
          <circle cx="130" cy="84" r="9" fill="#22c55e"/>
          <rect x="82" y="194" width="96" height="26" rx="13" fill="#166534" stroke="#4ade80" stroke-width="2"/>
          <text x="130" y="212" text-anchor="middle" fill="#f0fdf4" font-size="14" font-weight="800">v2.6.0</text>
        </svg>
        <div style="font-size:21px;font-weight:800;color:#f8fafc;margin-top:14px;">VeriSubnet V2.6</div>
        <div style="font-size:14px;color:#94a3b8;margin-top:6px;">Author: Nguyen Quang Huy &middot; MIT License</div>
        <div style="font-size:13px;color:#7dd3fc;margin-top:6px;font-family:'DejaVu Sans Mono',monospace;">Core Pin: {pins["v26_deterministic_core_sha256"][:16]}...</div>
      </div>
    </div>
  </div>
  <div class="bot">
    <span>VeriSubnet V2.6 &middot; MIT License &middot; 0 PyPI Deps &middot; $0.00 GPU</span>
    <span>Honest Scope: live_testnet_netuid_registered=false &middot; onchain_extrinsics_broadcast=false &middot; 0 Fabricated TX</span>
  </div>
</section>

<!-- SLIDE 02: DUAL ATTACK SURFACE & LIVE FINNEY CENSUS -->
<section class="slide">
  <div class="top">
    <div class="top-l"><div class="eyebrow">01 &middot; Problem Statement &amp; Live On-Chain Evidence (Finney Block #9,800,186)</div></div>
    <div class="snum">SLIDE 02 / 10</div>
  </div>
  <div class="main">
    <h2>Two Coupled Vulnerabilities Threaten Bittensor AI Subnets</h2>
    <p class="sub">Direct read-only HTTPS JSON-RPC census of Opentensor Finney Block #9,800,186 (<code>specVersion=602</code>, 128 active subnets, 963,039.5 TAO audited across 16 flagship subnets):</p>
    <div class="g2" style="align-items:center;">
      <div style="display:flex;flex-direction:column;gap:16px;">
        <div class="card">
          <h3>1. Subnet Layer: Compute Fraud &amp; HTTP Relay Theft</h3>
          <ul>
            <li>Dishonest miners skip Transformer layers, tamper logits, or forward prompts to honest miners and re-sign stolen responses under their own SS58 hotkey.</li>
            <li>Re-running full <code>O(L)</code> inference per validator does not scale across 64+ miners and deep models.</li>
          </ul>
        </div>
        <div class="card">
          <h3>2. Consensus Layer: Extreme Stake Concentration &amp; Kappa Gap</h3>
          <ul>
            <li><strong>83 / 128 (64.8%)</strong> active Finney subnets have <strong>Nakamoto-50 = 1</strong>; <strong>44 / 128 (34.4%)</strong> have Nakamoto-50 = 2; only <strong>1 / 128 (SN61)</strong> reaches 3.</li>
            <li>On-chain <code>Kappa = 32767 (49.999237%)</code> leaves <code>0</code> clipped cells at an exact 50.00% split, leaking <strong>20.501242 TAO</strong> in 100 tempos.</li>
          </ul>
        </div>
      </div>
      <div class="fig-wrap">
        <img src="data:image/png;base64,{census_b64}" alt="Finney 128-Subnet Census">
      </div>
    </div>
  </div>
  <div class="bot">
    <span>Finney Snapshot: Block #9,800,186 &middot; TotalNetworks=144 &middot; TaoWeight=18.00%</span>
    <span>12/16 Flagship Subnets Exceed DOJ/FTC HHI &gt;= 2,500 bps</span>
  </div>
</section>

<!-- SLIDE 03: ARCHITECTURE -->
<section class="slide">
  <div class="top">
    <div class="top-l"><div class="eyebrow">02 &middot; Cryptographic Architecture &middot; Zero-Dep Pure Python 3.10+ Stdlib</div></div>
    <div class="snum">SLIDE 03 / 10</div>
  </div>
  <div class="main">
    <h2>Six-Stage Defense-in-Depth: From Miner Compute to SCALE &amp; CI Gate</h2>
    <p class="sub">Bit-exact continuity from sealed V2.5 live loopback HTTP protocol (<code>408b3220...</code>) through V2.6 64-miner stress benchmark and GitHub Code Scanning CI gate:</p>
    <div class="flow6">
      <div class="step">
        <div class="sn">Stage 01 &middot; Identity &amp; Auth</div>
        <div class="st">SS58-42 &amp; Replay Guard</div>
        <div class="sd">Signed validator requests with monotonic nonce &amp; HTTP 401/403/409 enforcement; miner input state <code>H_0</code> cryptographically binds miner SS58 hotkey.</div>
      </div>
      <div class="step">
        <div class="sn">Stage 02 &middot; Quantized PoI</div>
        <div class="st">L-Layer Int32 Transformer</div>
        <div class="sd">Deterministic int32/int64 forward across <code>L = 6, 12, 24</code> with per-layer <code>VS25_SALT</code>, committing full trace <code>H_0 || ... || H_L || logits</code>.</div>
      </div>
      <div class="step">
        <div class="sn">Stage 03 &middot; O(1) Verification</div>
        <div class="st">Fiat-Shamir Spot-Check</div>
        <div class="sd">Validator verifies exact preimages of <code>H_L</code> and <code>H_{{l*-1}}</code> plus exactly 1 Transformer layer (constant <strong>5,568 MACs</strong>, <strong>7 SHA-256</strong>).</div>
      </div>
      <div class="step">
        <div class="sn">Stage 04 &middot; Weight Privacy</div>
        <div class="st">CRv3 Commit-Reveal</div>
        <div class="sd"><code>validator_ss58</code> domain-separated BLAKE2b-256 commits with strict <code>[commit+12, commit+112]</code> reveal bounds defeating front-running &amp; replay.</div>
      </div>
      <div class="step">
        <div class="sn">Stage 05 &middot; Consensus &amp; SCALE</div>
        <div class="st">Strict Kappa=32768 &amp; 272B</div>
        <div class="sd">Fixed-point integer Yuma with Hamilton apportionment (<strong>0-rao drift</strong>), PoI tie-break, and exact <strong>30B (4-miner) / 272B (64-miner mode=1)</strong> SCALE codec.</div>
      </div>
      <div class="step">
        <div class="sn">Stage 06 &middot; Audit &amp; CI</div>
        <div class="st">RFC-6962 &amp; SARIF 2.1.0</div>
        <div class="sd">Append-only 100-leaf RFC-6962 transparency log (<code>e52b9a09...</code>) + strict OASIS SARIF 2.1.0 exporter &amp; zero-injection <code>action.yml</code>.</div>
      </div>
    </div>
  </div>
  <div class="bot">
    <span>V2.5 30B SCALE Pin: 0x0700010010000001000200030010ffff5cf4b9e80000fa00000000000000 (6d0dc308...)</span>
    <span>V2.6 64-Miner SCALE: 272 Bytes (100/100 Roundtrips)</span>
  </div>
</section>

<!-- SLIDE 04: 64-MINER x 100-TEMPO 5-ATTACK MATRIX -->
<section class="slide">
  <div class="top">
    <div class="top-l"><div class="eyebrow">03 &middot; V2.6 Byzantine Stress Benchmark (64 Miners x 100 Tempos = 6,400 Events)</div></div>
    <div class="snum">SLIDE 04 / 10</div>
  </div>
  <div class="main">
    <h2>All Five Simultaneous Adversarial Attacks Quantitatively Defeated</h2>
    <p class="sub">Deterministic offline benchmark (<code>deterministic_core_sha256 = {pins["v26_deterministic_core_sha256"][:20]}...</code>): 46 honest + 6 Sybil + 12 cartel miners across 100 tempos.</p>
    <table>
      <thead>
        <tr>
          <th>Attack Vector</th>
          <th>Adversarial Pressure (100 Tempos)</th>
          <th>VeriSubnet V2.6 Defense</th>
          <th>Measured Outcome</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><strong>1. 28%-Stake Cartel Collusion</strong></td>
          <td>2 cartel vals (28k/100k TAO), 200 CRv3 reveals, 1,200 lazy proofs</td>
          <td>O(1) PoI slash + strict <code>KAPPA_U16=32768</code> ({a1["cartel_cells_clipped_total"]:,} clips)</td>
          <td><span class="pill-ok">{a1["cartel_miner_drain_tao"]} TAO</span> ({a1["drain_prevented_tao"]} TAO saved)</td>
        </tr>
        <tr>
          <td><strong>2. Adaptive Sybil Relay</strong></td>
          <td>6 Sybil miners x 100 tempos = {a2["total_attempts"]} attempts (relay / H0 / logits)</td>
          <td>Hotkey-bound <code>H_0</code>, per-layer salt, full Fiat-Shamir preimage</td>
          <td><span class="pill-ok">{a2["total_blocked"]} / {a2["total_attempts"]} Blocked</span> (0 rao Sybil)</td>
        </tr>
        <tr>
          <td><strong>3. CRv3 Faulty Reveal</strong></td>
          <td>{a3["total_attempts"]} bad reveals ({a3["early_reveal_rejected"]} early, {a3["expired_delayed_reveal_rejected"]} expired, {a3["mismatched_digest_rejected"]} tampered)</td>
          <td>Block-window bounds + constant-time BLAKE2b-256 ({a3["honest_crv3_verified"]}/600 honest pass)</td>
          <td><span class="pill-ok">{a3["total_rejected"]} / {a3["total_attempts"]} Rejected</span> (0 corruption)</td>
        </tr>
        <tr>
          <td><strong>4. Weight-Copy Front-Run</strong></td>
          <td>{a4["total_attempts"]} attempts ({a4["commit_hash_replay_blocked"]} replays + {a4["post_reveal_same_tempo_blocked"]} same-tempo post-reveal)</td>
          <td><code>validator_ss58</code> domain sep + CRv3 timelock ({a4["stale_t_minus_1_l1_divergence_mean_u16"]:,} u16 L1 div)</td>
          <td><span class="pill-ok">{a4["total_blocked"]} / {a4["total_attempts"]} Blocked</span> (100.0%)</td>
        </tr>
        <tr>
          <td><strong>5. 50% Tie Boundary</strong></td>
          <td>Exact 50/50 stake split across 64 miners x 100 tempos</td>
          <td><code>32768</code> clips {a5_32768["total_clipped_cells_100_tempos"]:,} cells (100/100 deadlocks) + PoI tie-break</td>
          <td><span class="pill-err">32767: {a5_32767["poi_gated_cartel_drain_tao"]} TAO</span> vs <span class="pill-ok">32768: 0.00 TAO</span></td>
        </tr>
      </tbody>
    </table>
  </div>
  <div class="bot">
    <span>Emission Conservation: 100.000000 TAO = 18 Owner + 41 Honest Val + 41 Honest Miner + 0 Cartel (0-Rao Drift)</span>
    <span>100-Leaf RFC-6962 Root: {st["scale_and_rfc6962_receipts"]["rfc6962_root_tempo_100"][:16]}...</span>
  </div>
</section>

<!-- SLIDE 05: FIGURE 1 EMBEDDED -->
<section class="slide">
  <div class="top">
    <div class="top-l"><div class="eyebrow">04 &middot; Quantitative Evidence Plate 1 (3600x2100 @ 300 DPI)</div></div>
    <div class="snum">SLIDE 05 / 10</div>
  </div>
  <div class="main">
    <div class="fig-wrap">
      <img src="data:image/png;base64,{fig1_b64}" alt="VeriSubnet V2.6 Figure 1 Stress and O(1) Scaling">
    </div>
  </div>
  <div class="bot">
    <span>Constant Verifier MACs: 5,568 (1 Layer) vs Miner 32,768 / 65,408 / 130,688 (Exact 6x / 12x / 24x Layer Work)</span>
    <span>Observational VPS CPU Medians: {lat["L6"]["measured_speedup_x"]:.3f}x -&gt; {lat["L12"]["measured_speedup_x"]:.3f}x -&gt; {lat["L24"]["measured_speedup_x"]:.3f}x</span>
  </div>
</section>

<!-- SLIDE 06: KAPPA BOUNDARY & V2.5 LOOPBACK CONTINUITY -->
<section class="slide">
  <div class="top">
    <div class="top-l"><div class="eyebrow">05 &middot; Consensus Boundary Proof &amp; V2.5 Live Loopback Continuity</div></div>
    <div class="snum">SLIDE 06 / 10</div>
  </div>
  <div class="main">
    <h2>Closing the Subtensor Kappa=32767 Boundary Bug with Zero Rao Drift</h2>
    <p class="sub">Bit-exact continuity from V2.5 live multi-node loopback HTTP servers to V2.6 64-miner x 100-tempo boundary stress:</p>
    <div class="g2">
      <div class="card">
        <h3>Attack 5: Exact 50.00% Stake Split (64 Miners x 100 Tempos)</h3>
        <ul>
          <li><strong>On-Chain Subtensor Default (<code>Kappa = 32767 = 49.999237%</code>):</strong> Clipped cells = <strong>0</strong>, cartel validator trust remains <strong>100.0%</strong>, tie deadlocks detected = <strong>0 / 100</strong>, cartel drains <strong>20.501242 TAO</strong> (50.00% of miner pool).</li>
          <li><strong>VeriSubnet V2.6 Strict (<code>KAPPA_U16 = 32768 = 50.000763%</code> + PoI):</strong> Clips <strong>31,200 cells</strong> (312/tempo), zeroes cartel trust to <strong>0.0%</strong>, catches <strong>100 / 100</strong> tie deadlocks, routes <strong>41.000000 TAO (100%)</strong> to PoI-verified honest miners, cartel drain = <strong>0.000000 TAO</strong>.</li>
          <li><strong>Exact Integer Conservation:</strong> <code>total_conservation_drift_rao = 0</code> across all 100,000,000,000 rao.</li>
        </ul>
      </div>
      <div class="card">
        <h3>Preserved V2.5 Live Loopback E2E &amp; SCALE Parity</h3>
        <ul>
          <li><strong>Live Loopback Protocol (<code>127.0.0.1:0</code>):</strong> 1 Validator + 4 real HTTP/1.1 Miners (3 honest + 1 Sybil/relay colluder), <strong>9/9</strong> honest verified (8.11x-9.09x), <strong>3/3</strong> live HTTP relay thefts blocked.</li>
          <li><strong>Converged V2.5 u16 Weights:</strong> <code>[65535, 62556, 59577, 0]</code> &mdash; colluder UID 3 receives exactly <strong>0 rao</strong> (<code>0.000000 TAO</code>).</li>
          <li><strong>SCALE Codec Continuity:</strong> V2.5 <code>30-byte</code> call (<code>6d0dc308...</code>) verified bit-exact inside V2.6, scaling cleanly to <code>272-byte</code> 64-miner <code>mode=1</code> compact vectors (<code>100/100</code> roundtrips).</li>
        </ul>
      </div>
    </div>
  </div>
  <div class="bot">
    <span>V2.5 Crypto Pin: 408b3220... &middot; Protocol Pin: 98847617... &middot; Hardened Localnet Compose: e42ea392...</span>
    <span>Exact 4-Miner &amp; 64-Miner Parity Verified Offline</span>
  </div>
</section>

<!-- SLIDE 07: FIGURE 2 EMBEDDED -->
<section class="slide">
  <div class="top">
    <div class="top-l"><div class="eyebrow">06 &middot; Quantitative Evidence Plate 2 (3600x2100 @ 300 DPI)</div></div>
    <div class="snum">SLIDE 07 / 10</div>
  </div>
  <div class="main">
    <div class="fig-wrap">
      <img src="data:image/png;base64,{fig2_b64}" alt="VeriSubnet V2.6 Figure 2 Finney SARIF and Zero-Injection CI Gate">
    </div>
  </div>
  <div class="bot">
    <span>OASIS SARIF v2.1.0: 41 Findings (9 CRIT / 16 HIGH / 16 MOD | 15 Error / 26 Warning)</span>
    <span>Zero-Injection Composite GitHub Action: action.yml ({pins["v26_action_yml_sha256"][:16]}...)</span>
  </div>
</section>

<!-- SLIDE 08: TRACK 2 DEVELOPER TOOLS -->
<section class="slide">
  <div class="top">
    <div class="top-l"><div class="eyebrow">07 &middot; Track 2 Developer Tools &amp; Infrastructure ($3,000 USDC)</div></div>
    <div class="snum">SLIDE 08 / 10</div>
  </div>
  <div class="main">
    <h2>Drop-In Zero-Dependency Security Infrastructure for Every Subnet Team</h2>
    <p class="sub">Four production-ready developer tools unified in one MIT repository with zero third-party PyPI or npm runtime dependencies:</p>
    <div class="g2">
      <div class="card">
        <h3>1. Zero-Injection Reusable GitHub Action (action.yml)</h3>
        <ul>
          <li><code>uses: duongynhi000006-tech/verisubnet-bittensor-v1@main</code> with <code>mode: both|sarif|stress</code> &amp; <code>fail-on: critical|high|moderate</code>.</li>
          <li>Strict <code>env:</code>-only input binding (zero shell interpolation), bash arrays, fail-closed allowlists (11/11 adversarial negatives blocked <code>rc=2</code>).</li>
          <li>Uploads strict OASIS SARIF v2.1.0 straight into GitHub Security Code Scanning via <code>upload-sarif@v3</code>.</li>
        </ul>
      </div>
      <div class="card">
        <h3>2. Strict-CSP Portal, CLI &amp; Testnet Verifier</h3>
        <ul>
          <li><strong>Strict-CSP GitHub Pages Portal:</strong> <code>default-src 'self'</code>, 0 CDN, 0 inline code; interactive 64-miner stress matrix, L=6/12/24 PoI explorer, live pure-JS SHA-256 RFC-6962 verifier, 41-finding SARIF browser, and BigInt Yuma lab.</li>
          <li><strong><code>verisubnet-audit v2.3.0</code> CLI:</strong> PEP 517 zero-dep package exporting JSON + SARIF 2.1.0.</li>
          <li><strong>V2.4 Testnet SCALE/RPC Verifier:</strong> Live read-only check at Block #8,740,118 (<code>specVersion=602</code>, 56B u64 Account, 0600 coldkey binding).</li>
        </ul>
      </div>
    </div>
  </div>
  <div class="bot">
    <span>All Tools Verified Under Airgapped Read-Only Unprivileged Execution (-O -B -W error)</span>
    <span>Zero External CDNs &middot; Zero PyPI Deps &middot; Zero Fabricated Metrics</span>
  </div>
</section>

<!-- SLIDE 09: COMPETITIVE MATRIX & ROADMAP -->
<section class="slide">
  <div class="top">
    <div class="top-l"><div class="eyebrow">08 &middot; Competitive Differentiation &amp; 2027 Production Roadmap</div></div>
    <div class="snum">SLIDE 09 / 10</div>
  </div>
  <div class="main">
    <h2>Why VeriSubnet V2.6 Wins Both Subnet Security &amp; Developer Adoption</h2>
    <table style="margin-bottom:22px;">
      <thead>
        <tr>
          <th>Capability</th>
          <th>VeriSubnet V2.6</th>
          <th>Vanilla Subtensor Subnet</th>
          <th>ZK-ML SNARK Provers</th>
          <th>Manual Audits</th>
        </tr>
      </thead>
      <tbody>
        <tr><td><strong>O(1) Anti-Relay PoI Speedup</strong></td><td><span class="pill-ok">5.19x -&gt; 19.40x CPU</span></td><td>None (re-executes O(L))</td><td>100x-1000x prover overhead</td><td>None</td></tr>
        <tr><td><strong>Kappa=32768 Tie Protection</strong></td><td><span class="pill-ok">0.00 TAO Drain (0-Rao)</span></td><td>Kappa=32767 (20.50 TAO leak)</td><td>Out of scope</td><td>Point-in-time only</td></tr>
        <tr><td><strong>Live Finney OASIS SARIF CI Gate</strong></td><td><span class="pill-ok">41 Hits + action.yml</span></td><td>None</td><td>None</td><td>PDF report (not CI)</td></tr>
        <tr><td><strong>Runtime Dependencies &amp; Cost</strong></td><td><span class="pill-ok">0 PyPI &middot; $0.00 GPU</span></td><td>Heavy ML + btcli stack</td><td>GPU proving farm required</td><td>$30k-$100k per audit</td></tr>
      </tbody>
    </table>
    <div class="g3">
      <div class="card">
        <h3>Phase 1: Testnet NetUID Launch</h3>
        <p>Fund verified 0600 coldkey via official <code>#testnet-faucet</code>, execute <code>verisubnet_testnet_onchain.py --execute-btcli</code>, and run live 24/7 validator/miner telemetry.</p>
      </div>
      <div class="card">
        <h3>Phase 2: GitHub Marketplace CI</h3>
        <p>Publish <code>verisubnet-bittensor-v1</code> reusable SARIF 2.1.0 &amp; stress action across Bittensor subnet repositories with automated daily Finney concentration PR checks.</p>
      </div>
      <div class="card">
        <h3>Phase 3: Mainnet Verifiable AI</h3>
        <p>Extend quantized PoI commitments to production open-weight inference models (int8/FP8 kernels) with RFC-6962 public audit relays and institutional dashboards.</p>
      </div>
    </div>
  </div>
  <div class="bot">
    <span>Built for Track 1 (Build a Subnet) + Track 2 (Developer Tools &amp; Infrastructure)</span>
    <span>MIT Open-Source Standard for Verifiable Bittensor Subnets</span>
  </div>
</section>

<!-- SLIDE 10: HONEST SCOPE & JUDGE LINKS -->
<section class="slide">
  <div class="top">
    <div class="top-l"><div class="eyebrow">09 &middot; Explicit Honest Verification Scope &amp; Direct Judge Links</div></div>
    <div class="snum">SLIDE 10 / 10</div>
  </div>
  <div class="main">
    <h2>100% Reproducible Offline Evidence &amp; Transparent Deployment Scope</h2>
    <p class="sub">Every claim in this deck is backed by bit-exact cryptographic hashes, offline deterministic test suites, and live zero-CDN browser inspection:</p>
    <div class="g2">
      <div class="card">
        <h3>Direct Judge Verification Links (Clickable)</h3>
        <div class="links-row" style="margin-top:12px;">
          <a class="btn ok" href="{LIVE_PORTAL_URL}">1. Live V2.6 Strict-CSP Portal</a>
          <a class="btn v" href="{LIVE_SARIF_URL}">2. Finney Yuma &amp; SARIF UI</a>
          <a class="btn" href="{DEMO_VIDEO_URL}">3. 150s Product Demo Video</a>
          <a class="btn sec" href="{REPO_URL}">4. GitHub Repository (MIT)</a>
          <a class="btn sec" href="{V26_DOC_URL}">5. V2.6 Stress &amp; CI Docs</a>
          <a class="btn sec" href="{V25_E2E_DOC_URL}">6. V2.5 Multi-Node E2E</a>
        </div>
      </div>
      <div class="card">
        <h3>Cryptographic Artifact Pins (SHA-256)</h3>
        <ul>
          <li><strong>V2.6 Stress Core:</strong> <code>{pins["v26_deterministic_core_sha256"][:24]}...</code></li>
          <li><strong>V2.6 Stress Report:</strong> <code>{pins["v26_stress_report_sha256"][:24]}...</code></li>
          <li><strong>Finney SARIF 2.1.0:</strong> <code>{pins["v26_sarif_v210_sha256"][:24]}...</code></li>
          <li><strong>Zero-Injection action.yml:</strong> <code>{pins["v26_action_yml_sha256"][:24]}...</code></li>
          <li><strong>V2.5 Crypto/SCALE:</strong> <code>{pins["v25_crypto_scale_sha256"][:24]}...</code></li>
        </ul>
      </div>
    </div>
    <div class="disc">
      <strong>Explicit Honest Deployment &amp; Verification Scope Disclosure:</strong>
      <code>local_deterministic_64miner_100tempo_stress_verified = true</code> &middot;
      <code>local_loopback_http_e2e_verified = true</code> &middot;
      <code>read_only_rpc_audit = true</code> (Opentensor Finney Block #9,800,186 &amp; Testnet Blocks #8,737,217 / #8,738,541 / #8,740,118, <code>specVersion=602</code>) &middot;
      <strong><code>live_testnet_netuid_registered = false</code></strong> &middot;
      <strong><code>live_mainnet_tao_claimed = false</code></strong> &middot;
      <strong><code>onchain_extrinsics_broadcast = false</code></strong> &middot;
      <strong><code>fabricated_tx_hashes = 0</code></strong> &middot;
      <code>paid_gpu_usd = $0.00</code>.
    </div>
  </div>
  <div class="bot">
    <span>VeriSubnet V2.6 &middot; Author: Nguyen Quang Huy &middot; MIT License &middot; HackQuest 2026 Bittensor Global Hackathon</span>
    <span>{sarif["total_findings"]} SARIF Findings &middot; 6,400 Stress Events &middot; 0 Fabricated TX Hashes</span>
  </div>
</section>

</body>
</html>
"""


def render_v26_assets(stage_root: Path, out_dir: Path) -> Dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError(f"playwright unavailable: {exc}") from exc

    chrome_bin = find_chrome_executable()
    if not chrome_bin:
        raise RuntimeError("Headless Chrome/Chromium binary not found")

    data_path = stage_root / "docs" / "data" / "v26_stress_and_sarif_data.json"
    census_png_path = stage_root / "docs" / "media" / "fig_yuma_finney_128subnet_census_300dpi.png"
    favicon_svg_path = stage_root / "docs" / "favicon.svg"
    license_path = stage_root / "LICENSE"

    for p, exp_sha in (
        (census_png_path, PINNED_CENSUS_PNG_SHA256),
        (favicon_svg_path, PINNED_FAVICON_SVG_SHA256),
        (license_path, PINNED_LICENSE_SHA256),
    ):
        actual = sha256_file(p)
        if actual != exp_sha:
            raise RuntimeError(f"Pinned asset SHA-256 mismatch for {p.name}: {actual} != {exp_sha}")

    data = json.loads(data_path.read_text(encoding="ascii"))
    if data["stress"]["deterministic_core_sha256"] != PINNED_V26_DETERMINISTIC_CORE_SHA256:
        raise RuntimeError("deterministic_core_sha256 mismatch inside v26_stress_and_sarif_data.json")

    favicon_svg_b64 = base64.b64encode(favicon_svg_path.read_bytes()).decode("ascii")
    census_b64 = base64.b64encode(census_png_path.read_bytes()).decode("ascii")

    fig1_html = build_fig1_html(data)
    fig2_html = build_fig2_html(data)

    out_fig1 = out_dir / "media" / "fig1_verisubnet_v26_stress_and_oi_scaling_300dpi.png"
    out_fig2 = out_dir / "media" / "fig2_verisubnet_v26_finney_sarif_and_ci_gate_300dpi.png"
    out_doc_fig1 = out_dir / "docs" / "media" / "fig1_verisubnet_v26_stress_and_oi_scaling_300dpi.png"
    out_doc_fig2 = out_dir / "docs" / "media" / "fig2_verisubnet_v26_finney_sarif_and_ci_gate_300dpi.png"
    out_deck = out_dir / "deck" / "verisubnet_v26_hackquest_pitch_deck.pdf"

    prof_dir = tempfile.mkdtemp(prefix="chrome_prof_vs26_")
    work_dir = tempfile.mkdtemp(prefix="vs26_html_")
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
                f1_bytes = inject_png_300dpi_phys(page.screenshot(type="png", full_page=False))
                for dst in (out_fig1, out_doc_fig1):
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(f1_bytes)
                    os.chmod(dst, 0o644)

                page.goto(f2_html_p.as_uri(), wait_until="load", timeout=30000)
                f2_bytes = inject_png_300dpi_phys(page.screenshot(type="png", full_page=False))
                for dst in (out_fig2, out_doc_fig2):
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(f2_bytes)
                    os.chmod(dst, 0o644)

                deck_html = build_deck_html(
                    data,
                    favicon_svg_b64=favicon_svg_b64,
                    fig1_b64=base64.b64encode(f1_bytes).decode("ascii"),
                    fig2_b64=base64.b64encode(f2_bytes).decode("ascii"),
                    census_b64=census_b64,
                )
                deck_html_p.write_text(deck_html, encoding="utf-8", newline="\n")
                page.set_viewport_size({"width": 1920, "height": 1080})
                page.goto(deck_html_p.as_uri(), wait_until="load", timeout=30000)
                out_deck.parent.mkdir(parents=True, exist_ok=True)
                page.pdf(
                    path=str(out_deck),
                    width="20in",
                    height="11.25in",
                    print_background=True,
                    margin={"top": "0in", "right": "0in", "bottom": "0in", "left": "0in"},
                    prefer_css_page_size=True,
                )
                os.chmod(out_deck, 0o644)
            finally:
                ctx.close()
    finally:
        shutil.rmtree(prof_dir, ignore_errors=True)
        shutil.rmtree(work_dir, ignore_errors=True)

    return {
        "ok": True,
        "status": "VERISUBNET_V26_DECK_AND_FIGURES_GENERATED",
        "deck_pdf": str(out_deck),
        "deck_pdf_bytes": out_deck.stat().st_size,
        "deck_pdf_sha256": sha256_file(out_deck),
        "fig1_png": str(out_fig1),
        "fig1_png_bytes": out_fig1.stat().st_size,
        "fig1_png_sha256": sha256_file(out_fig1),
        "fig2_png": str(out_fig2),
        "fig2_png_bytes": out_fig2.stat().st_size,
        "fig2_png_sha256": sha256_file(out_fig2),
        "mirrors_bit_exact": (
            sha256_file(out_fig1) == sha256_file(out_doc_fig1)
            and sha256_file(out_fig2) == sha256_file(out_doc_fig2)
        ),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate VeriSubnet V2.6 10-Slide HackQuest Pitch Deck PDF and 2x 300-DPI Figures."
    )
    parser.add_argument("--out-dir", type=str, required=True, help="Target directory for generated deck/ and media/ assets.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for generation receipt JSON.")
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

    res = render_v26_assets(stage_root=STAGE_ROOT, out_dir=out_dir)
    rendered = json.dumps(res, indent=2, sort_keys=True) + "\n"
    if out_json is not None:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(rendered, encoding="ascii", newline="\n")
        os.chmod(out_json, 0o644)
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
