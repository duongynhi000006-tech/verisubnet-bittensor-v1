#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.7.0 -- Deterministic 300-DPI Publication Figures & 10-Slide HackQuest
Bittensor Global Hackathon Flagship Pitch Deck PDF Generator.

Reads pinned `docs/data/v27_portal_data.json`, `docs/favicon.svg`, and `LICENSE`, rendering:
  - `media/fig1_verisubnet_v27_dtao_amm_and_finney16_300dpi.png` (3600x2100, 300 DPI pHYs 11811x11811)
  - `media/fig2_verisubnet_v27_crv3_collusion_and_12rule_sarif_300dpi.png` (3600x2100, 300 DPI pHYs 11811x11811)
  - `docs/media/fig1_verisubnet_v27_dtao_amm_and_finney16_300dpi.png` (bit-exact mirror)
  - `docs/media/fig2_verisubnet_v27_crv3_collusion_and_12rule_sarif_300dpi.png` (bit-exact mirror)
  - `deck/verisubnet_v27_bittensor_hackathon_deck.pdf` (10 slides, 1440 x 810 pt, pure-vector + clickable /URI links)

Runs in an isolated headless Chromium session (`chrome_prof_vs27g_*` deleted unconditionally
in `try/finally`, zero external network requests, zero third-party fonts/CDNs).
"""

import sys

sys.dont_write_bytecode = True

import argparse
import base64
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

from build_v27_pages_data import (
    LIVE_ACTION_URL,
    LIVE_DEMO_VIDEO_URL,
    LIVE_PORTAL_URL,
    LIVE_REPO_URL,
    LIVE_V27_DOC_URL,
    LIVE_YUMA_URL,
    PINNED_FAVICON_SVG_SHA256,
    PINNED_LICENSE_SHA256,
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
    dtao = data["dtao_amm"]
    atks = dtao["attacks"]
    fin = dtao["finney_audit"]
    core_short = dtao["deterministic_core_sha256"][:16]

    a1 = atks["attack_1_dust_swap_rounding_drain_1000_trades"]
    a2 = atks["attack_2_sandwich_mev_frontrun_100_tempos"]
    a3 = atks["attack_3_cartel_alpha_emission_dump_100_tempos"]
    a4 = atks["attack_4_whale_flash_unstake_drain_100_blocks"]

    # Panel B: Top-8 riskiest Finney dTAO pools by max(top1_drain_bps, whale_1000tao_price_impact_bps)
    ranked = sorted(
        fin["subnets"],
        key=lambda s: max(int(s["top1_pool_drain_bps"]), int(s["whale_1000tao_price_impact_bps"])),
        reverse=True,
    )[:8]

    panel_b_rows: List[str] = []
    for s in ranked:
        drain_pct = s["top1_pool_drain_bps"] / 100.0
        imp_pct = s["whale_1000tao_price_impact_bps"] / 100.0
        ov_x = s["alpha_overhang_bps"] / 10000.0
        w_drain = max(2, int(round((drain_pct / 45.0) * 66.0)))
        w_imp = max(2, int(round((imp_pct / 45.0) * 66.0)))
        flag_tags: List[str] = []
        if s["flags"]["single_validator_drain_ge_25pct"] or s["flags"]["alpha_overhang_ge_2x"]:
            flag_tags.append('<span class="tag crit">VS-DTAO-002</span>')
        if s["flags"]["thin_or_high_slippage_vs_dtao_001"]:
            flag_tags.append('<span class="tag high">VS-DTAO-001</span>')
        if not flag_tags:
            flag_tags.append('<span class="tag ok">CLEAN</span>')
        tao_k = float(s["subnet_tao_pool_tao"]) / 1000.0
        panel_b_rows.append(
            f"""
            <div class="bar-item">
              <div class="bar-lbl">
                <strong>SN{s['netuid']} {html.escape(s['name'])}</strong>
                <span>{tao_k:.1f}k TAO &middot; {ov_x:.2f}x ovh</span>
              </div>
              <div class="bar-col">
                <div class="bar-line"><div class="fill rose" style="width:{w_drain}%;"></div><span>{drain_pct:.2f}% top-1 drain</span></div>
                <div class="bar-line"><div class="fill amber" style="width:{w_imp}%;"></div><span>{imp_pct:.2f}% 1k-TAO impact</span></div>
              </div>
              <div class="bar-tags">{''.join(flag_tags)}</div>
            </div>"""
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  html, body {{
    width: 1800px; height: 1050px; overflow: hidden;
    background: #070d1a; color: #f1f5f9;
    font-family: 'DejaVu Sans', 'Liberation Sans', sans-serif;
  }}
  .canvas {{
    width: 1800px; height: 1050px; padding: 30px 38px 24px 38px;
    display: flex; flex-direction: column; justify-content: space-between;
    background: radial-gradient(circle at 12% 10%, rgba(56,189,248,0.14), transparent 44%),
                radial-gradient(circle at 88% 85%, rgba(34,197,94,0.12), transparent 46%), #070d1a;
  }}
  .hdr {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 20px; border-bottom: 1px solid #243556; padding-bottom: 14px; }}
  .eyebrow {{ font-size: 13px; font-weight: 800; color: #22c55e; letter-spacing: 1.1px; text-transform: uppercase; }}
  h1 {{ font-size: 28px; font-weight: 900; color: #f8fafc; margin-top: 4px; }}
  .sub {{ font-size: 14.5px; color: #94a3b8; margin-top: 4px; }}
  .pills {{ display: flex; gap: 8px; margin-top: 6px; flex-shrink: 0; }}
  .pill {{ padding: 6px 13px; border-radius: 999px; font-size: 12.5px; font-weight: 800; white-space: nowrap; border: 1px solid #38bdf8; background: rgba(56,189,248,0.14); color: #7dd3fc; }}
  .pill.ok {{ border-color: #22c55e; background: rgba(34,197,94,0.15); color: #86efac; }}
  .pill.rose {{ border-color: #f43f5e; background: rgba(244,63,94,0.15); color: #fda4af; }}
  .panels {{ display: grid; grid-template-columns: 1.02fr 1.12fr; gap: 22px; flex: 1; margin: 16px 0 14px 0; }}
  .panel {{ background: rgba(15,23,42,0.92); border: 1px solid #243556; border-radius: 14px; padding: 18px 20px; display: flex; flex-direction: column; justify-content: space-between; }}
  .panel h2 {{ font-size: 19px; font-weight: 800; color: #f8fafc; }}
  .panel .psub {{ font-size: 12.5px; color: #94a3b8; margin-top: 3px; margin-bottom: 10px; }}
  .atk-list {{ display: flex; flex-direction: column; gap: 11px; flex: 1; justify-content: center; }}
  .atk-card {{ background: #0b1428; border: 1px solid #243556; border-radius: 10px; padding: 12px 14px; }}
  .atk-top {{ display: flex; justify-content: space-between; align-items: center; }}
  .atk-title {{ font-size: 15px; font-weight: 800; color: #f8fafc; }}
  .atk-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 8px; }}
  .atk-box {{ padding: 7px 10px; border-radius: 7px; font-size: 12.5px; line-height: 1.38; }}
  .atk-box.bad {{ background: rgba(244,63,94,0.11); border: 1px solid rgba(244,63,94,0.38); color: #fecdd3; }}
  .atk-box.good {{ background: rgba(34,197,94,0.12); border: 1px solid rgba(34,197,94,0.40); color: #bbf7d0; }}
  .atk-box strong {{ display: block; font-size: 11px; text-transform: uppercase; letter-spacing: 0.6px; margin-bottom: 2px; }}
  .bar-list {{ display: flex; flex-direction: column; gap: 9px; flex: 1; justify-content: center; }}
  .bar-item {{ display: grid; grid-template-columns: 162px 1fr 176px; align-items: center; gap: 10px; background: #0b1428; border: 1px solid #1e2d4a; border-radius: 8px; padding: 7px 10px; }}
  .bar-lbl strong {{ display: block; font-size: 13.5px; color: #f8fafc; }}
  .bar-lbl span {{ font-size: 11.5px; color: #94a3b8; }}
  .bar-col {{ display: flex; flex-direction: column; gap: 4px; }}
  .bar-line {{ display: flex; align-items: center; gap: 8px; font-size: 11.5px; color: #cbd5e1; white-space: nowrap; }}
  .fill {{ height: 11px; border-radius: 4px; flex-shrink: 0; }}
  .fill.rose {{ background: linear-gradient(90deg, #e11d48, #fb7185); }}
  .fill.amber {{ background: linear-gradient(90deg, #d97706, #fbbf24); }}
  .bar-tags {{ display: flex; gap: 5px; justify-content: flex-end; flex-wrap: wrap; }}
  .tag {{ padding: 3px 7px; border-radius: 6px; font-size: 10.5px; font-weight: 800; }}
  .tag.crit {{ background: rgba(244,63,94,0.18); color: #fda4af; border: 1px solid rgba(244,63,94,0.48); }}
  .tag.high {{ background: rgba(245,158,11,0.18); color: #fde68a; border: 1px solid rgba(245,158,11,0.48); }}
  .tag.ok {{ background: rgba(34,197,94,0.18); color: #86efac; border: 1px solid rgba(34,197,94,0.48); }}
  .legend {{ display: flex; justify-content: space-between; font-size: 11.5px; color: #94a3b8; margin-top: 8px; padding-top: 8px; border-top: 1px solid #1e2d4a; }}
  .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; }}
  .kpi {{ background: #0f172a; border: 1px solid #243556; border-radius: 10px; padding: 11px 15px; }}
  .kpi .k {{ font-size: 11px; font-weight: 800; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.5px; }}
  .kpi .v {{ font-size: 24px; font-weight: 900; margin-top: 3px; }}
  .kpi .s {{ font-size: 12px; color: #cbd5e1; margin-top: 2px; }}
  .v.ok {{ color: #4ade80; }} .v.cyan {{ color: #38bdf8; }} .v.rose {{ color: #fb7185; }} .v.amber {{ color: #fbbf24; }}
  .ftr {{ display: flex; justify-content: space-between; font-size: 11.5px; color: #94a3b8; margin-top: 10px; }}
</style>
</head>
<body>
<div class="canvas">
  <div class="hdr">
    <div>
      <div class="eyebrow">VERISUBNET V2.7.0 &middot; HACKQUEST BITTENSOR GLOBAL HACKATHON &middot; 300-DPI PUBLICATION FIGURE 1</div>
      <h1>Dynamic-TAO (dTAO) Alpha-Pool AMM Invariant Proofs &amp; Real Finney Block #9,800,186 16-Subnet Audit</h1>
      <div class="sub">Pure-Stdlib Exact-Rao Integer Floor AMM (0 PyPI Deps, 0 Float Drift) + Read-Only Opentensor Finney Mainnet Census (963,039.500856 TAO)</div>
    </div>
    <div class="pills">
      <span class="pill ok">4/4 AMM Attacks Defeated</span>
      <span class="pill">963,039.50 TAO Audited</span>
      <span class="pill rose">5 HIGH + 7 CRIT dTAO</span>
    </div>
  </div>

  <div class="panels">
    <div class="panel">
      <div>
        <h2>A. Simultaneous 4-Attack dTAO AMM Stress Defense (Exact Rao)</h2>
        <div class="psub">Every swap and emission update runs integer floor arithmetic enforcing monotonic k and isqrt(k)</div>
      </div>
      <div class="atk-list">
        <div class="atk-card">
          <div class="atk-top"><span class="atk-title">1. Dust-Swap Rounding Drain (1,000 Trades)</span><span class="tag ok">0 RAO LEAK</span></div>
          <div class="atk-grid">
            <div class="atk-box bad"><strong>Naive Ceil AMM</strong>{a1['naive_ceil_k_breach_trades']} / 500 buy trades strictly degrade invariant k</div>
            <div class="atk-box good"><strong>VeriSubnet Floor AMM</strong>{a1['exact_floor_k_monotonic_trades']} / 1,000 k &amp; isqrt(k) monotonic ({a1['exact_floor_rounding_leak_rao']} rao leak)</div>
          </div>
        </div>
        <div class="atk-card">
          <div class="atk-top"><span class="atk-title">2. Sandwich MEV Front-Run (100 Tempos)</span><span class="tag ok">100/100 BLOCKED</span></div>
          <div class="atk-grid">
            <div class="atk-box bad"><strong>Unprotected Pool</strong>{a2['unprotected_attacker_profit_tao']} TAO extracted ({a2['unprotected_max_victim_extra_slippage_bps']/100:.2f}% max victim slippage)</div>
            <div class="atk-box good"><strong>Slippage Guard + Batch</strong>{a2['protected_sandwiches_blocked']}/100 blocked &middot; {a2['protected_attacker_net_profit_tao']} TAO attacker net profit</div>
          </div>
        </div>
        <div class="atk-card">
          <div class="atk-top"><span class="atk-title">3. 28%-Cartel Alpha Emission Dump (100 Tempos)</span><span class="tag ok">0.000000 TAO</span></div>
          <div class="atk-grid">
            <div class="atk-box bad"><strong>Unprotected Emission</strong>{a3['unprotected_cartel_tao_drained_tao']} TAO drained from subnet TAO reserve</div>
            <div class="atk-box good"><strong>KAPPA=32768 + O(1) PoI</strong>{a3['protected_cartel_alpha_minted_rao']} cartel alpha &middot; {a3['protected_cartel_tao_drained_tao']} TAO ({a3['protected_emission_conservation_drift_rao']}-rao drift)</div>
          </div>
        </div>
        <div class="atk-card">
          <div class="atk-top"><span class="atk-title">4. Whale Flash-Unstake Drain (100 Blocks)</span><span class="tag ok">500 BPS CAP</span></div>
          <div class="atk-grid">
            <div class="atk-box bad"><strong>Unprotected Unstake</strong>{a4['unprotected_single_block_drain_bps']/100:.2f}% single-block drain (-{a4['unprotected_single_block_price_crash_bps']/100:.2f}% spot crash)</div>
            <div class="atk-box good"><strong>500-bps Circuit Breaker</strong>{a4['protected_flash_drains_blocked']}/100 unguarded flash drains blocked cleanly</div>
          </div>
        </div>
      </div>
    </div>

    <div class="panel">
      <div>
        <h2>B. Real Finney Block #9,800,186 dTAO Pool Exposure (Top 8 of 16 Subnets)</h2>
        <div class="psub">Read-only RPC audit (specVersion=602): Top-1 validator unstake drain (rose) &amp; 1k-TAO price impact (amber)</div>
      </div>
      <div class="bar-list">
        {''.join(panel_b_rows)}
      </div>
      <div class="legend">
        <span>Additional Alpha Overhang (&gt;=2.00x): SN51 lium.io (3.02x), SN61 RedTeam (2.17x), SN9 iota (2.03x)</span>
        <span>Candid Framing: Static structural liquidity diagnostics (not claimed exploits)</span>
      </div>
    </div>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="k">Total Finney TAO Audited</div><div class="v cyan">963,039.50 TAO</div><div class="s">16 active subnets &middot; Block #9,800,186</div></div>
    <div class="kpi"><div class="k">Protected MEV + Dump Drain</div><div class="v ok">0.000000 TAO</div><div class="s">vs 6,273.24 TAO unprotected total</div></div>
    <div class="kpi"><div class="k">Finney dTAO Findings</div><div class="v rose">12 Real Alerts</div><div class="s">5 VS-DTAO-001 HIGH + 7 VS-DTAO-002 CRIT</div></div>
    <div class="kpi"><div class="k">Max Unprotected Top-1 Drain</div><div class="v amber">41.51% (SN8)</div><div class="s">SN8 Vanta 39,479.70 TAO (-65.79% spot)</div></div>
  </div>

  <div class="ftr">
    <span>VeriSubnet V2.7.0 &middot; MIT License &middot; Pure Python 3 Stdlib &middot; dTAO Core SHA-256: {core_short}...</span>
    <span>Honest Scope: live_testnet_netuid_registered=false | live_mainnet_tao_claimed=false | onchain_extrinsics_broadcast=false | fabricated_tx_hashes=0</span>
  </div>
</div>
</body>
</html>
"""


def build_fig2_html(data: Dict[str, Any]) -> str:
    crv3 = data["crv3_collusion"]
    sarif = data["sarif"]
    met = crv3["detection_metrics"]
    emit = crv3["emission_defense"]
    copiers = crv3["analysis"]["detected_delayed_copiers"]
    clique = crv3["analysis"]["detected_sybil_cliques"][0]

    rev_ctrl = copiers[0]
    rank_copier = copiers[2]
    crv3_bars = [
        (
            f"Sybil Clique ({clique['clique_size']} vals)",
            f"VS-CRV3-003 CRIT | lag=0 | {clique['clique_stake_bps'] / 100:.0f}% stake",
            int(clique["mean_internal_cosine_bps"]),
            int(clique["mean_internal_spearman_bps"]),
            "CRITICAL",
        ),
        (
            copiers[0]["copier_id"],
            f"VS-CRV3-002 HIGH | lag={copiers[0]['detected_lag_tempos']} vs {copiers[0]['copied_source_id']}",
            int(copiers[0]["lag_cosine_bps"]),
            int(copiers[0]["lag_spearman_bps"]),
            "HIGH",
        ),
        (
            copiers[1]["copier_id"],
            f"VS-CRV3-002 HIGH | lag={copiers[1]['detected_lag_tempos']} vs {copiers[1]['copied_source_id']}",
            int(copiers[1]["lag_cosine_bps"]),
            int(copiers[1]["lag_spearman_bps"]),
            "HIGH",
        ),
        (
            rank_copier["copier_id"],
            f"RANK-RESCALED | evades cos ({rank_copier['lag_cosine_bps']}), caught rho ({rank_copier['lag_spearman_bps']})!",
            int(rank_copier["lag_cosine_bps"]),
            int(rank_copier["lag_spearman_bps"]),
            "HIGH",
        ),
        (
            "Reverse-Lag Honest Control",
            f"lag1 rev baseline ({rev_ctrl['reverse_lag_cosine_bps']} / {rev_ctrl['reverse_lag_spearman_bps']}) | {met['false_positives']}/{met['ground_truth_honest_validators']} Honest FP",
            int(rev_ctrl["reverse_lag_cosine_bps"]),
            int(rev_ctrl["reverse_lag_spearman_bps"]),
            "OK",
        ),
    ]
    crv3_rows_html: List[str] = []
    for title, sub, cos_v, rho_v, sev in crv3_bars:
        w_cos = max(4, int(round((cos_v / 10000.0) * 100.0)))
        w_rho = max(4, int(round((rho_v / 10000.0) * 100.0)))
        tcls = "crit" if sev == "CRITICAL" else ("high" if sev == "HIGH" else "ok")
        badge_txt = "CAUGHT (CRIT)" if sev == "CRITICAL" else ("CAUGHT (HIGH)" if sev == "HIGH" else "0 / 6 FP")
        crv3_rows_html.append(
            f"""
            <div class="crv-item">
              <div class="crv-meta">
                <div><strong>{html.escape(title)}</strong><span>{html.escape(sub)}</span></div>
                <span class="tag {tcls}">{badge_txt}</span>
              </div>
              <div class="bar-line"><span class="bl">Cosine</span><div class="track"><div class="fill cyan" style="width:{w_cos}%;"></div></div><span class="bv">{cos_v} bps</span></div>
              <div class="bar-line"><span class="bl">Spearman</span><div class="track"><div class="fill em" style="width:{w_rho}%;"></div></div><span class="bv">{rho_v} bps</span></div>
            </div>"""
        )

    rule_counts = sarif["rule_counts"]
    rule_order = [
        ("VS-YUMA-004", "MODERATE", "16", "Subtensor kappa=32767 boundary (< 50%)"),
        ("VS-YUMA-003", "HIGH", "10", "HHI stake concentration >= 2500 bps"),
        ("VS-YUMA-001", "CRITICAL", "9", "Single-validator Nakamoto-50 = 1"),
        ("VS-DTAO-002", "CRITICAL", "7", "dTAO >=25% drain or >=2.00x alpha overhang"),
        ("VS-YUMA-002", "HIGH", "6", "Top-3 validator stake concentration"),
        ("VS-DTAO-001", "HIGH", "5", "dTAO >=10% 1k-TAO slippage / MEV risk"),
    ]
    sarif_bars_html: List[str] = []
    for rid, sev, _, desc in rule_order:
        cnt = int(rule_counts.get(rid, 0))
        w = max(5, int(round((cnt / 16.0) * 100.0)))
        cls = "rose" if sev == "CRITICAL" else ("amber" if sev == "HIGH" else "cyan")
        sarif_bars_html.append(
            f"""
            <div class="sr-row">
              <div class="sr-id"><code>{rid}</code><span>{html.escape(desc)}</span></div>
              <div class="track"><div class="fill {cls}" style="width:{w}%;"></div></div>
              <div class="sr-cnt">{cnt} hits</div>
            </div>"""
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  html, body {{
    width: 1800px; height: 1050px; overflow: hidden;
    background: #070d1a; color: #f1f5f9;
    font-family: 'DejaVu Sans', 'Liberation Sans', sans-serif;
  }}
  .canvas {{
    width: 1800px; height: 1050px; padding: 30px 38px 24px 38px;
    display: flex; flex-direction: column; justify-content: space-between;
    background: radial-gradient(circle at 14% 12%, rgba(167,139,250,0.15), transparent 44%),
                radial-gradient(circle at 86% 84%, rgba(56,189,248,0.13), transparent 46%), #070d1a;
  }}
  .hdr {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 20px; border-bottom: 1px solid #243556; padding-bottom: 14px; }}
  .eyebrow {{ font-size: 13px; font-weight: 800; color: #a78bfa; letter-spacing: 1.1px; text-transform: uppercase; }}
  h1 {{ font-size: 28px; font-weight: 900; color: #f8fafc; margin-top: 4px; }}
  .sub {{ font-size: 14.5px; color: #94a3b8; margin-top: 4px; }}
  .pills {{ display: flex; gap: 8px; margin-top: 6px; flex-shrink: 0; }}
  .pill {{ padding: 6px 13px; border-radius: 999px; font-size: 12.5px; font-weight: 800; white-space: nowrap; border: 1px solid #a78bfa; background: rgba(167,139,250,0.15); color: #ddd6fe; }}
  .pill.ok {{ border-color: #22c55e; background: rgba(34,197,94,0.15); color: #86efac; }}
  .pill.rose {{ border-color: #f43f5e; background: rgba(244,63,94,0.15); color: #fda4af; }}
  .panels {{ display: grid; grid-template-columns: 1.08fr 1.02fr; gap: 22px; flex: 1; margin: 16px 0 14px 0; }}
  .panel {{ background: rgba(15,23,42,0.92); border: 1px solid #243556; border-radius: 14px; padding: 18px 20px; display: flex; flex-direction: column; justify-content: space-between; }}
  .panel h2 {{ font-size: 19px; font-weight: 800; color: #f8fafc; }}
  .panel .psub {{ font-size: 12.5px; color: #94a3b8; margin-top: 3px; margin-bottom: 10px; }}
  .crv-list {{ display: flex; flex-direction: column; gap: 10px; flex: 1; justify-content: center; }}
  .crv-item {{ background: #0b1428; border: 1px solid #243556; border-radius: 9px; padding: 10px 13px; }}
  .crv-meta {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; }}
  .crv-meta strong {{ font-size: 14px; color: #f8fafc; margin-right: 8px; }}
  .crv-meta span {{ font-size: 11.5px; color: #94a3b8; }}
  .bar-line {{ display: grid; grid-template-columns: 74px 1fr 78px; align-items: center; gap: 8px; margin-top: 4px; font-size: 11.5px; }}
  .bl {{ color: #cbd5e1; font-weight: 700; }}
  .bv {{ text-align: right; color: #e2e8f0; font-family: 'DejaVu Sans Mono', monospace; }}
  .track {{ height: 11px; background: #13203a; border-radius: 5px; overflow: hidden; }}
  .fill {{ height: 11px; border-radius: 5px; }}
  .fill.cyan {{ background: linear-gradient(90deg, #0284c7, #38bdf8); }}
  .fill.em {{ background: linear-gradient(90deg, #16a34a, #4ade80); }}
  .fill.rose {{ background: linear-gradient(90deg, #e11d48, #fb7185); }}
  .fill.amber {{ background: linear-gradient(90deg, #d97706, #fbbf24); }}
  .tag {{ padding: 3px 8px; border-radius: 6px; font-size: 10.5px; font-weight: 800; }}
  .tag.crit {{ background: rgba(244,63,94,0.18); color: #fda4af; border: 1px solid rgba(244,63,94,0.48); }}
  .tag.high {{ background: rgba(245,158,11,0.18); color: #fde68a; border: 1px solid rgba(245,158,11,0.48); }}
  .tag.ok {{ background: rgba(34,197,94,0.18); color: #86efac; border: 1px solid rgba(34,197,94,0.48); }}
  .emit-strip {{ margin-top: 10px; background: rgba(34,197,94,0.12); border: 1px solid rgba(34,197,94,0.42); border-radius: 8px; padding: 10px 13px; font-size: 12.5px; color: #bbf7d0; }}
  .sr-list {{ display: flex; flex-direction: column; gap: 10px; }}
  .sr-row {{ display: grid; grid-template-columns: 315px 1fr 68px; align-items: center; gap: 10px; background: #0b1428; border: 1px solid #1e2d4a; border-radius: 8px; padding: 9px 11px; }}
  .sr-id code {{ font-family: 'DejaVu Sans Mono', monospace; font-size: 13px; font-weight: 800; color: #7dd3fc; display: block; }}
  .sr-id span {{ font-size: 11.5px; color: #94a3b8; }}
  .sr-cnt {{ text-align: right; font-size: 13px; font-weight: 800; color: #f8fafc; }}
  .ci-box {{ margin-top: 12px; background: #0b1428; border: 1px solid #334e7c; border-radius: 10px; padding: 12px 14px; font-size: 12px; line-height: 1.5; color: #cbd5e1; }}
  .ci-box strong {{ color: #7dd3fc; display: block; margin-bottom: 4px; font-size: 13px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; }}
  .kpi {{ background: #0f172a; border: 1px solid #243556; border-radius: 10px; padding: 11px 15px; }}
  .kpi .k {{ font-size: 11px; font-weight: 800; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.5px; }}
  .kpi .v {{ font-size: 24px; font-weight: 900; margin-top: 3px; }}
  .kpi .s {{ font-size: 12px; color: #cbd5e1; margin-top: 2px; }}
  .v.ok {{ color: #4ade80; }} .v.cyan {{ color: #38bdf8; }} .v.rose {{ color: #fb7185; }} .v.violet {{ color: #c4b5fd; }}
  .ftr {{ display: flex; justify-content: space-between; font-size: 11.5px; color: #94a3b8; margin-top: 10px; }}
</style>
</head>
<body>
<div class="canvas">
  <div class="hdr">
    <div>
      <div class="eyebrow">VERISUBNET V2.7.0 &middot; HACKQUEST BITTENSOR GLOBAL HACKATHON &middot; 300-DPI PUBLICATION FIGURE 2</div>
      <h1>CRv3 Cross-Tempo Weight-Copying &amp; Sybil-Cartel Detector + Unified 12-Rule Finney SARIF 2.1.0</h1>
      <div class="sub">Exact Integer Cosine + 2x-Integer Tie-Averaged Spearman (64 Miners x 40 Tempos x 12 Validators) &amp; Zero-Injection Reusable GitHub Action</div>
    </div>
    <div class="pills">
      <span class="pill ok">6/6 Caught (100% P/R)</span>
      <span class="pill">0/6 Honest FP</span>
      <span class="pill rose">12 Rules / 53 Finney SARIF</span>
    </div>
  </div>

  <div class="panels">
    <div class="panel">
      <div>
        <h2>A. CRv3 Exact-Integer Cosine vs Spearman Collusion Detection</h2>
        <div class="psub">Threshold 9,200 bps: catches both linear lag-1/lag-2 copiers AND nonlinear rank-rescaled evasion</div>
      </div>
      <div class="crv-list">
        {''.join(crv3_rows_html)}
      </div>
      <div class="emit-strip">
        <strong>40-Tempo Yuma Dividend Defense:</strong> Unprotected attacker capture <strong>{emit['unprotected_attacker_validator_dividends_tao']} TAO</strong> reduced to <strong>{emit['protected_attacker_validator_dividends_tao']} TAO</strong> &middot; Honest validator + miner pools: {emit['protected_honest_validator_dividends_tao']} + {emit['protected_honest_miner_emissions_tao']} TAO ({emit['protected_conservation_drift_rao']}-rao drift).
      </div>
    </div>

    <div class="panel">
      <div>
        <h2>B. Unified 12-Rule Finney Block #9,800,186 OASIS SARIF 2.1.0 (53 Results)</h2>
        <div class="psub">41 Yuma consensus findings + 12 dTAO AMM findings across 16 subnets (16 CRIT / 21 HIGH / 16 MOD)</div>
      </div>
      <div class="sr-list">
        {''.join(sarif_bars_html)}
      </div>
      <div class="ci-box">
        <strong>Zero-Injection Composite GitHub Action (action.yml v2.7.0 &middot; {data['action_ci']['sha256'][:16]}...)</strong>
        Modes: <code>all | v27 | dtao | crv3 | both | sarif | stress</code> (100% V2.6 backward-compatible)<br>
        Security: 100% <code>env:</code>-only inputs (0 <code>${{{{</code> in bash, 0 <code>eval</code>, <code>bash -n rc=0</code>), <code>26/26</code> adversarial negatives <code>rc=2</code><br>
        Catalog: <code>12</code> rules (<code>VS-YUMA-001..006</code>, <code>VS-POI-001</code>, <code>VS-CRV3-001..003</code>, <code>VS-DTAO-001..002</code>) &middot; <code>27 error / 26 warning</code>
      </div>
    </div>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="k">CRv3 Precision / Recall</div><div class="v ok">{met['precision_bps']/100:.0f}% / {met['recall_bps']/100:.0f}%</div><div class="s">TP={met['true_positives']}, TN={met['true_negatives']}, FP={met['false_positives']}, FN={met['false_negatives']} (exact)</div></div>
    <div class="kpi"><div class="k">Rank-Rescaled Catch Margin</div><div class="v cyan">+{rank_copier['asymmetric_spearman_margin_bps']:,} bps rho</div><div class="s">cos={rank_copier['lag_cosine_bps']} (&lt;9200) caught by rho={rank_copier['lag_spearman_bps']}</div></div>
    <div class="kpi"><div class="k">Finney SARIF 2.1.0 Total</div><div class="v rose">{sarif['total_findings']} Results</div><div class="s">{sarif['yuma_findings']} Yuma + {sarif['dtao_findings']} dTAO ({sarif['rule_catalog_count']} rules)</div></div>
    <div class="kpi"><div class="k">Clean-Room Test Suite</div><div class="v violet">26 / 26 PASS</div><div class="s">12 V2.6 + 14 V2.7 stdlib tests (0 PyPI)</div></div>
  </div>

  <div class="ftr">
    <span>VeriSubnet V2.7.0 &middot; MIT License &middot; CRv3 Core: {crv3['deterministic_core_sha256'][:16]}... &middot; SARIF: {data['pins']['v27_sarif_12rule_sha256'][:16]}...</span>
    <span>Honest Scope: live_testnet_netuid_registered=false | live_mainnet_tao_claimed=false | onchain_extrinsics_broadcast=false | fabricated_tx_hashes=0</span>
  </div>
</div>
</body>
</html>
"""


def build_deck_html(data: Dict[str, Any], fig1_b64: str, fig2_b64: str) -> str:
    dtao = data["dtao_amm"]
    crv3 = data["crv3_collusion"]
    stress = data["stress"]
    sarif = data["sarif"]
    pins = data["pins"]
    d_atks = dtao["attacks"]
    emit = crv3["emission_defense"]
    crv3_met = crv3["detection_metrics"]
    crv3_clique = crv3["analysis"]["detected_sybil_cliques"][0]
    crv3_rank = crv3["analysis"]["detected_delayed_copiers"][2]
    l6 = stress["measured_latency_scaling"]["depths"]["L6"]
    l12 = stress["measured_latency_scaling"]["depths"]["L12"]
    l24 = stress["measured_latency_scaling"]["depths"]["L24"]

    shield_svg = """<svg viewBox="0 0 180 200" width="176" height="196" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <linearGradient id="vsGrad" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="55%" stop-color="#a78bfa"/>
      <stop offset="100%" stop-color="#22c55e"/>
    </linearGradient>
  </defs>
  <rect x="8" y="8" width="164" height="184" rx="26" fill="#0b1428" stroke="url(#vsGrad)" stroke-width="3"/>
  <path d="M90 28 L142 50 L142 96 C142 132 119 156 90 168 C61 156 38 132 38 96 L38 50 Z" fill="rgba(56,189,248,0.10)" stroke="url(#vsGrad)" stroke-width="4.5" stroke-linejoin="round"/>
  <path d="M62 72 L90 124 L118 72" fill="none" stroke="#38bdf8" stroke-width="8" stroke-linecap="round" stroke-linejoin="round"/>
  <circle cx="90" cy="64" r="7" fill="#22c55e"/>
  <rect x="52" y="146" width="76" height="22" rx="11" fill="#166534" stroke="#4ade80" stroke-width="1.5"/>
  <text x="90" y="161" text-anchor="middle" fill="#f0fdf4" font-family="DejaVu Sans, sans-serif" font-size="12" font-weight="800">v2.7.0</text>
</svg>"""

    slides = [
        # Slide 01
        f"""<section class="slide s-cover">
          <div class="s-top">
            <div><div class="eyebrow">HACKQUEST 2026 BITTENSOR GLOBAL HACKATHON &middot; $17,000 USDC (TRACK 1 $11K + TRACK 2 $3K)</div>
            <div class="s-sub">VeriSubnet V2.7.0 &middot; dTAO AMM Invariants, CRv3 Collusion Detection, O(1) PoI &amp; 12-Rule Finney SARIF 2.1.0</div></div>
            <span class="s-num">SLIDE 01 / 10</span>
          </div>
          <div class="cover-grid">
            <div>
              <h1 class="hero-h1">Zero-Dependency Bittensor Subnet Security: dTAO AMM, CRv3 Anti-Collusion &amp; 12-Rule SARIF</h1>
              <p class="hero-p">Pure Python 3 stdlib deterministic security infrastructure protecting Bittensor subnets against <strong>dTAO Alpha-Pool MEV &amp; flash-unstakes</strong>, <strong>CRv3 cross-tempo weight-copying &amp; Sybil cartels</strong>, and <strong>Yuma consensus concentration</strong> -- verified on real Finney Block <strong>#9,800,186</strong> (<strong>963,039.50 TAO</strong>).</p>
              <div class="kpi4">
                <div class="kbox"><div class="kl">FINNEY dTAO AUDITED</div><div class="kv cyan">963,039 TAO</div><div class="ks">16 Subnets &middot; 12 dTAO Alerts</div></div>
                <div class="kbox"><div class="kl">CRv3 COLLUSION P/R</div><div class="kv ok">100% (6/6)</div><div class="ks">0/6 FP &middot; Spearman Catch</div></div>
                <div class="kbox"><div class="kl">FINNEY SARIF 2.1.0</div><div class="kv rose">12 / 53</div><div class="ks">41 Yuma + 12 dTAO Findings</div></div>
                <div class="kbox"><div class="kl">CARTEL &amp; MEV DRAIN</div><div class="kv ok">0.000 TAO</div><div class="ks">0-Rao Drift &middot; 0 PyPI Deps</div></div>
              </div>
              <div class="link-row">
                <a class="btn ok" href="{LIVE_PORTAL_URL}">Live V2.7.0 Strict-CSP Portal</a>
                <a class="btn violet" href="{LIVE_DEMO_VIDEO_URL}">150s Live Demo Video</a>
                <a class="btn cyan" href="{LIVE_REPO_URL}">GitHub: verisubnet-bittensor-v1</a>
                <a class="btn sec" href="{LIVE_ACTION_URL}">Zero-Injection action.yml</a>
              </div>
            </div>
            <div class="hero-badge">
              {shield_svg}
              <div class="hb-title">VeriSubnet V2.7.0</div>
              <div class="hb-meta">Author: Nguyen Quang Huy &middot; MIT License</div>
              <a class="hb-url" href="{LIVE_PORTAL_URL}">duongynhi000006-tech.github.io/verisubnet-bittensor-v1/</a>
            </div>
          </div>
          <div class="s-ftr"><span>VeriSubnet V2.7.0 &middot; MIT &middot; 0 PyPI Deps &middot; 26/26 Offline Tests</span><span>Honest Scope: live_testnet_netuid_registered=false &middot; 0 Fabricated TX Hashes</span></div>
        </section>""",
        # Slide 02
        f"""<section class="slide">
          <div class="s-top">
            <div><div class="eyebrow">02 &middot; THE PROBLEM</div>
            <h2 class="s-h2">Four Live Bittensor Security &amp; CI Gaps Exposed on Finney #9,800,186</h2></div>
            <span class="s-num">SLIDE 02 / 10</span>
          </div>
          <div class="grid2">
            <div class="box"><h3>1. dTAO Alpha-Pool MEV, Rounding &amp; Flash-Unstake Risk</h3>
              <p>Dynamic-TAO places every subnet on its own constant-product AMM pool. Thin pools face up to <strong>36.59%</strong> 1,000-TAO price impact (SN21 AdTAO), naive rounding degrades invariant <code>k</code>, and concentrated top-1 validators can drain <strong>41.51%</strong> of a subnet TAO pool in a single unstake (SN8 Vanta).</p></div>
            <div class="box"><h3>2. CRv3 Cross-Tempo Weight Copying &amp; Rank-Rescaled Evasion</h3>
              <p>Even with Commit-Reveal v3 timelocks, free-riding validators copy honest validator weights at <code>lag=1..2</code> tempos or apply nonlinear rank-preserving rescaling to evade naive cosine similarity thresholds while harvesting validator dividends.</p></div>
            <div class="box"><h3>3. Yuma Kappa=32767 Boundary &amp; Sybil Relay Inference</h3>
              <p>On-chain Finney <code>Kappa=32767</code> (<code>49.999237%</code>) fails to clip exact 50% stake ties, and <code>83/128</code> Finney subnets have <code>Nakamoto-50=1</code>. Meanwhile, linear <code>O(L)</code> miner verification makes deep AI inference auditing prohibitively slow.</p></div>
            <div class="box"><h3>4. No Deterministic CI/CD Code Scanning Gate for Subnets</h3>
              <p>Subnet builders lack a zero-dependency, shell-injection-free GitHub Action exporting OASIS SARIF 2.1.0 diagnostics covering Yuma consensus, dTAO AMM invariants, and CRv3 collusion in one reproducible run.</p></div>
          </div>
          <div class="s-ftr"><span>All Finney findings sourced read-only from Opentensor Block #9,800,186 (specVersion=602)</span><span>VeriSubnet V2.7.0</span></div>
        </section>""",
        # Slide 03
        f"""<section class="slide">
          <div class="s-top">
            <div><div class="eyebrow">03 &middot; SYSTEM ARCHITECTURE</div>
            <h2 class="s-h2">100% Pure-Stdlib Deterministic Security Stack (Zero PyPI Deps, Zero Float Drift)</h2></div>
            <span class="s-num">SLIDE 03 / 10</span>
          </div>
          <div class="grid3">
            <div class="box"><h3>Layer 1: Exact-Rao dTAO AMM</h3>
              <p><code>tools/verisubnet_v27_dtao_amm_auditor.py</code></p>
              <p>Exact <code>10^9 rao/TAO</code> integer floor swaps, monotonic <code>k</code> &amp; <code>math.isqrt(k)</code> checks, slippage guard, <code>500 bps</code> flash-unstake circuit breaker, and read-only 16-subnet Finney pool auditor.</p></div>
            <div class="box"><h3>Layer 2: CRv3 Collusion Engine</h3>
              <p><code>tools/verisubnet_v27_crv3_collusion_detector.py</code></p>
              <p>Exact <code>math.isqrt</code> Cosine + <code>2x</code>-integer tie-averaged Spearman rank correlation catching lag-0 Sybil cliques (<code>VS-CRV3-003</code>) and delayed/rank-rescaled copiers (<code>VS-CRV3-002</code>).</p></div>
            <div class="box"><h3>Layer 3: O(1) PoI &amp; Strict Yuma</h3>
              <p><code>tools/verisubnet_v26_adversarial_stress_bench.py</code></p>
              <p>Constant <code>5,568</code>-MAC spot-check PoI (<code>5.19x -&gt; 19.40x</code>), <code>KAPPA_U16=32768</code> strict clipping, <code>272B</code> SCALE codec, and <code>100</code>-leaf RFC-6962 Merkle proofs.</p></div>
          </div>
          <div class="box mt-12">
            <h3>Layer 4: Unified 12-Rule OASIS SARIF 2.1.0 + Zero-Injection Composite GitHub Action (<code>action.yml</code>)</h3>
            <p><code>tools/verisubnet_v27_sarif_exporter.py</code> merges <code>41</code> Finney Yuma findings + <code>12</code> Finney dTAO findings into a single schema-validated SARIF v2.1.0 report (<code>2b2bf3c9...</code>), driven by an <code>env:</code>-only composite <code>action.yml</code> (<code>a159a825...</code>, <code>0</code> shell injection, <code>26/26</code> adversarial negatives blocked) and mirrored to a Strict-CSP zero-CDN GitHub Pages portal.</p>
          </div>
          <div class="s-ftr"><span>Bit-exact deterministic core hashes verified across isolated RO-sandbox Python interpreters</span><span>VeriSubnet V2.7.0</span></div>
        </section>""",
        # Slide 04
        f"""<section class="slide">
          <div class="s-top">
            <div><div class="eyebrow">04 &middot; PILLAR 1: dTAO ALPHA-POOL AMM INVARIANTS</div>
            <h2 class="s-h2">4 Simultaneous dTAO AMM Stress Attacks Defeated With Zero Rao Drift</h2></div>
            <span class="s-num">SLIDE 04 / 10</span>
          </div>
          <table class="tbl">
            <thead><tr><th>#</th><th>dTAO AMM Stress Attack</th><th>Unprotected Exposure</th><th>VeriSubnet V2.7 Defense</th><th>Protected Result</th></tr></thead>
            <tbody>
              <tr><td>1</td><td><strong>Dust-Swap Rounding (1,000 Trades)</strong></td><td>Naive ceil degrades <code>k</code> on 500/500 buys</td><td>Exact rao integer floor swap</td><td><span class="pill ok">1,000/1,000 monotonic (0 rao leak)</span></td></tr>
              <tr><td>2</td><td><strong>Sandwich MEV (100 Tempos)</strong></td><td><code>{d_atks['attack_2_sandwich_mev_frontrun_100_tempos']['unprotected_attacker_profit_tao']} TAO</code> (10.80% extra slippage)</td><td>Min-output slippage guard + batch clear</td><td><span class="pill ok">100/100 blocked (0.000000 TAO)</span></td></tr>
              <tr><td>3</td><td><strong>28%-Cartel Alpha Dump (100 Tempos)</strong></td><td><code>{d_atks['attack_3_cartel_alpha_emission_dump_100_tempos']['unprotected_cartel_tao_drained_tao']} TAO</code> pool drain</td><td>KAPPA=32768 + O(1) PoI pre-mint gate</td><td><span class="pill ok">0 cartel alpha (0.000000 TAO, 0-rao)</span></td></tr>
              <tr><td>4</td><td><strong>Whale Flash-Unstake (100 Blocks)</strong></td><td>33.33% single-block drain (-55.55% price)</td><td>500-bps per-block circuit breaker</td><td><span class="pill ok">100/100 flash drains blocked</span></td></tr>
            </tbody>
          </table>
          <div class="fig-wrap mt-10"><img src="data:image/png;base64,{fig1_b64}" alt="Figure 1 dTAO AMM"></div>
          <div class="s-ftr"><span>dTAO Core SHA-256: {pins['v27_dtao_core_sha256'][:20]}... &middot; --run-bench == --audit-finney bit-exact</span><span>VeriSubnet V2.7.0</span></div>
        </section>""",
        # Slide 05
        f"""<section class="slide">
          <div class="s-top">
            <div><div class="eyebrow">05 &middot; REAL FINNEY MAINNET BLOCK #9,800,186 AUDIT</div>
            <h2 class="s-h2">16-Subnet dTAO Pool Liquidity Audit (963,039.50 TAO &middot; 12 Real Structural Findings)</h2></div>
            <span class="s-num">SLIDE 05 / 10</span>
          </div>
          <div class="grid2">
            <div class="box">
              <h3>5x VS-DTAO-001 (HIGH, CWE-682): &gt;= 10% 1,000-TAO Price Impact / MEV</h3>
              <table class="tbl compact">
                <thead><tr><th>Subnet</th><th>TAO Pool</th><th>1k Impact</th><th>500-TAO MEV</th></tr></thead>
                <tbody>
                  <tr><td>SN21 AdTAO</td><td>5,925.8 TAO</td><td><strong>36.59%</strong></td><td>159.74 TAO</td></tr>
                  <tr><td>SN18 Zeus</td><td>8,113.1 TAO</td><td><strong>26.17%</strong></td><td>118.67 TAO</td></tr>
                  <tr><td>SN61 RedTeam</td><td>8,826.0 TAO</td><td><strong>23.94%</strong></td><td>109.47 TAO</td></tr>
                  <tr><td>SN13 Data Univ.</td><td>15,326.1 TAO</td><td><strong>13.47%</strong></td><td>64.06 TAO</td></tr>
                  <tr><td>SN1 Apex</td><td>19,816.5 TAO</td><td><strong>10.34%</strong></td><td>49.77 TAO</td></tr>
                </tbody>
              </table>
            </div>
            <div class="box">
              <h3>7x VS-DTAO-002 (CRITICAL, CWE-682): &gt;= 25% Top-1 Drain or &gt;= 2.00x Overhang</h3>
              <table class="tbl compact">
                <thead><tr><th>Subnet</th><th>Trigger</th><th>Magnitude</th><th>Spot Impact</th></tr></thead>
                <tbody>
                  <tr><td>SN8 Vanta</td><td>Top-1 Drain</td><td><strong>41.51%</strong> (39,479.7 TAO)</td><td>-65.79%</td></tr>
                  <tr><td>SN34 Yugos</td><td>Top-1 Drain</td><td><strong>35.54%</strong> (11,836.3 TAO)</td><td>-58.45%</td></tr>
                  <tr><td>SN4 Targon</td><td>Top-1 Drain</td><td><strong>30.58%</strong> (39,279.9 TAO)</td><td>-51.81%</td></tr>
                  <tr><td>SN18 Zeus</td><td>Top-1 Drain</td><td><strong>27.11%</strong> (2,199.8 TAO)</td><td>-46.87%</td></tr>
                  <tr><td>SN51 / SN61 / SN9</td><td>Overhang</td><td><strong>3.02x / 2.17x / 2.03x</strong></td><td>Alpha_out/in</td></tr>
                </tbody>
              </table>
            </div>
          </div>
          <div class="note-box mt-10"><strong>Candid Structural Exposure Framing:</strong> All 12 Finney Block #9,800,186 (<code>0xc4dedf0f...</code>) dTAO alerts are read-only static liquidity/concentration risk diagnostics quantifying single-block exit &amp; slippage exposure -- not claimed live mainnet exploits.</div>
          <div class="s-ftr"><span>Read-only Finney HTTPS JSON-RPC (specVersion=602) &middot; 0 extrinsics broadcast</span><span>VeriSubnet V2.7.0</span></div>
        </section>""",
        # Slide 06
        f"""<section class="slide">
          <div class="s-top">
            <div><div class="eyebrow">06 &middot; PILLAR 2: CRv3 CROSS-TEMPO COLLUSION &amp; SYBIL DETECTOR</div>
            <h2 class="s-h2">100% Precision &amp; Recall (6/6 Caught, 0/6 FP) -- Defeating Rank-Rescaled Evasion</h2></div>
            <span class="s-num">SLIDE 06 / 10</span>
          </div>
          <div class="fig-wrap"><img src="data:image/png;base64,{fig2_b64}" alt="Figure 2 CRv3 and SARIF"></div>
          <div class="kpi4 mt-10">
            <div class="kbox"><div class="kl">SYBIL CLIQUE (LAG 0)</div><div class="kv rose">{crv3_clique['clique_size']}/{crv3_clique['clique_size']} Caught</div><div class="ks">{crv3_clique['clique_stake_bps'] / 100:.0f}% stake &middot; cos/rho={crv3_clique['mean_internal_cosine_bps']} &middot; out={crv3_clique['median_cosine_vs_outside_bps']}</div></div>
            <div class="kbox"><div class="kl">RANK-RESCALED COPIER</div><div class="kv cyan">rho = {crv3_rank['lag_spearman_bps']:,}</div><div class="ks">Evades cos ({crv3_rank['lag_cosine_bps']}), caught +{crv3_rank['asymmetric_spearman_margin_bps']} bps</div></div>
            <div class="kbox"><div class="kl">HONEST CONTROLS</div><div class="kv ok">{crv3_met['false_positives']} / {crv3_met['ground_truth_honest_validators']} FP</div><div class="ks">Exact 2x-integer tie-averaged Spearman</div></div>
            <div class="kbox"><div class="kl">DIVIDEND DEFENSE</div><div class="kv ok">{emit['protected_attacker_validator_dividends_tao']} TAO</div><div class="ks">Down from {emit['unprotected_attacker_validator_dividends_tao']} TAO ({emit['protected_conservation_drift_rao']}-rao drift)</div></div>
          </div>
          <div class="s-ftr"><span>CRv3 Core SHA-256: {pins['v27_crv3_core_sha256'][:20]}... &middot; 64 miners x 40 tempos x 12 validators</span><span>VeriSubnet V2.7.0</span></div>
        </section>""",
        # Slide 07
        f"""<section class="slide">
          <div class="s-top">
            <div><div class="eyebrow">07 &middot; PRESERVED V2.6 FOUNDATIONS</div>
            <h2 class="s-h2">64-Miner x 100-Tempo Byzantine Stress Lab, O(1) PoI Scaling &amp; Kappa=32768 Fix</h2></div>
            <span class="s-num">SLIDE 07 / 10</span>
          </div>
          <div class="grid2">
            <div class="box">
              <h3>6,400-Event 5-Attack Simultaneous Stress Defense</h3>
              <ul class="ul">
                <li><strong>28% Cartel Siege:</strong> <code>0.000000 TAO</code> drain (<code>11.480000 TAO</code> saved, <code>3,600</code> clips).</li>
                <li><strong>Adaptive Sybil Relay:</strong> <code>600/600</code> (100%) blocked via hotkey-bound <code>H_0</code> + <code>VS25_SALT</code>.</li>
                <li><strong>CRv3 Faulty Reveals &amp; Front-Runs:</strong> <code>200/200</code> (100%) rejected via BLAKE2b + domain sep.</li>
                <li><strong>50% Tie Boundary:</strong> <code>KAPPA=32768</code> + PoI cuts <code>20.501242 TAO</code> drain to <code>0.000000 TAO</code>.</li>
                <li><strong>272B SCALE &amp; RFC-6962:</strong> <code>100/100</code> exact roundtrips + <code>100</code>-leaf Merkle proofs.</li>
              </ul>
            </div>
            <div class="box">
              <h3>O(1) Verifier vs O(L) Quantized Transformer PoI Scaling</h3>
              <table class="tbl compact">
                <thead><tr><th>Depth</th><th>Miner MACs</th><th>Verifier MACs</th><th>Measured Speedup</th></tr></thead>
                <tbody>
                  <tr><td><strong>L = 6</strong></td><td>32,768 (6x)</td><td>5,568 (const)</td><td><span class="pill ok">{l6['measured_speedup_x']:.3f}x</span></td></tr>
                  <tr><td><strong>L = 12</strong></td><td>65,408 (12x)</td><td>5,568 (const)</td><td><span class="pill ok">{l12['measured_speedup_x']:.3f}x</span></td></tr>
                  <tr><td><strong>L = 24</strong></td><td>130,688 (24x)</td><td>5,568 (const)</td><td><span class="pill ok">{l24['measured_speedup_x']:.3f}x</span></td></tr>
                </tbody>
              </table>
              <p class="mt-8">Verifier stays flat at <strong>1 layer eval / 5,568 MACs / 7 SHA-256 ops</strong> regardless of depth <code>L</code>, blocking <code>10/10</code> relay &amp; <code>10/10</code> lazy-skip attacks at every depth.</p>
            </div>
          </div>
          <div class="s-ftr"><span>Stress Core SHA-256: {pins['v26_deterministic_core_sha256'][:20]}... &middot; 100.000000 TAO exact 0-rao conservation</span><span>VeriSubnet V2.7.0</span></div>
        </section>""",
        # Slide 08
        f"""<section class="slide">
          <div class="s-top">
            <div><div class="eyebrow">08 &middot; PILLAR 3: 12-RULE OASIS SARIF 2.1.0 &amp; ZERO-INJECTION CI</div>
            <h2 class="s-h2">Drop-In GitHub Code Scanning Action (53 Finney Results, 0 Shell Injection)</h2></div>
            <span class="s-num">SLIDE 08 / 10</span>
          </div>
          <div class="grid2">
            <div class="box">
              <h3>Unified 12-Rule Catalog (27 error / 26 warning)</h3>
              <ul class="ul">
                <li><strong>Yuma Consensus (6 rules, 41 Finney hits):</strong> <code>VS-YUMA-001..006</code> (Nakamoto-50=1, Top-3, HHI, Kappa=32767, Cartel Tie, Conservation).</li>
                <li><strong>O(1) PoI &amp; CRv3 (4 rules):</strong> <code>VS-POI-001</code> (Relay/Skip), <code>VS-CRV3-001</code> (Reveal), <code>VS-CRV3-002</code> (Delayed/Rank Copier), <code>VS-CRV3-003</code> (Sybil Clique).</li>
                <li><strong>dTAO AMM (2 rules, 12 Finney hits):</strong> <code>VS-DTAO-001</code> (HIGH Slippage/MEV, 5 hits), <code>VS-DTAO-002</code> (CRITICAL Drain/Overhang, 7 hits).</li>
              </ul>
            </div>
            <div class="box">
              <h3>Hardened Composite GitHub Action (<code>action.yml</code>)</h3>
              <pre class="code-box">- uses: duongynhi000006-tech/verisubnet-bittensor-v1@main
  with:
    mode: "all"         # all|v27|dtao|crv3|both|sarif|stress
    fail-on: "critical" # fails CI on CRITICAL findings
    verify-committed-stress: "true"</pre>
              <p class="mt-8">100% <code>env:</code>-only binding (<code>0</code> <code>${{{{</code> in bash, <code>0</code> <code>eval</code>, <code>bash -n rc=0</code>), passing <code>26/26</code> adversarial path/token/mode negatives with fail-closed <code>rc=2</code>.</p>
            </div>
          </div>
          <div class="s-ftr"><span>SARIF 2.1.0 SHA-256: {pins['v27_sarif_12rule_sha256'][:20]}... &middot; action.yml: {pins['v27_action_yml_sha256'][:20]}...</span><span>VeriSubnet V2.7.0</span></div>
        </section>""",
        # Slide 09
        f"""<section class="slide">
          <div class="s-top">
            <div><div class="eyebrow">09 &middot; LIVE STRICT-CSP PORTAL &amp; 150s DEMO WALKTHROUGH</div>
            <h2 class="s-h2">Zero-CDN Browser Workbench Verified End-to-End With Playwright &amp; Pure-JS Crypto</h2></div>
            <span class="s-num">SLIDE 09 / 10</span>
          </div>
          <div class="grid3">
            <div class="box"><h3>Interactive dTAO &amp; CRv3 Tabs</h3>
              <p>Filter all 16 real Finney dTAO pools by <code>VS-DTAO-001</code>/<code>VS-DTAO-002</code>, inspect exact integer <code>isqrt(k)</code> &amp; top-1 drains, and drill into all 12 CRv3 validators incl. <code>val_copier_rank_11</code>.</p></div>
            <div class="box"><h3>Live Pure-JS Crypto Labs</h3>
              <p>Verify RFC-6962 Merkle inclusion, consistency &amp; 1-bit tamper rejection directly in the browser (<code>docs/lib/verisubnet-crypto.js</code>) and simulate exact <code>BigInt</code> Yuma <code>Kappa=32767</code> vs <code>32768</code>.</p></div>
            <div class="box"><h3>Strict-CSP Zero-External-CDN</h3>
              <p><code>default-src 'self'; script-src 'self'; style-src 'self'</code> &middot; <code>0</code> inline scripts, <code>0</code> external fonts/APIs, <code>0</code> console/page errors, plus full 150s video walkthrough.</p></div>
          </div>
          <div class="link-row mt-14">
            <a class="btn ok" href="{LIVE_PORTAL_URL}">Open Live V2.7.0 Portal</a>
            <a class="btn cyan" href="{LIVE_YUMA_URL}">Open Finney Yuma Scanner</a>
            <a class="btn violet" href="{LIVE_DEMO_VIDEO_URL}">Watch 150s Demo Video</a>
            <a class="btn sec" href="{LIVE_V27_DOC_URL}">Read V2.7.0 Technical Docs</a>
          </div>
          <div class="s-ftr"><span>All portal telemetry compiled deterministically from pinned V2.7.0 benchmark &amp; SARIF JSONs</span><span>VeriSubnet V2.7.0</span></div>
        </section>""",
        # Slide 10
        f"""<section class="slide">
          <div class="s-top">
            <div><div class="eyebrow">10 &middot; TRACK FIT, ROADMAP &amp; EXPLICIT HONEST SCOPE</div>
            <h2 class="s-h2">Built for Bittensor Track 1 ($11k) &amp; Track 2 ($3k) With 100% Verifiable Honesty</h2></div>
            <span class="s-num">SLIDE 10 / 10</span>
          </div>
          <div class="grid2">
            <div class="box">
              <h3>Hackathon Track Alignment</h3>
              <ul class="ul">
                <li><strong>Track 1 (Build a Subnet -- $11k):</strong> End-to-end hardened subnet design (dTAO AMM guards, CRv3 anti-collusion, <code>O(1)</code> PoI, strict <code>Kappa=32768</code>, V2.5 loopback HTTP validator/miners).</li>
                <li><strong>Track 2 (Dev Tools &amp; Infra -- $3k):</strong> Reusable zero-injection GitHub Action, 12-rule OASIS SARIF 2.1.0 Code Scanning exporter, and live Finney Block #9,800,186 interactive security portal.</li>
              </ul>
            </div>
            <div class="box">
              <h3>Post-Hackathon Mainnet Path</h3>
              <ul class="ul">
                <li><strong>Phase 1:</strong> Register Testnet NetUID once faucet TAO is funded and broadcast verified <code>set_weights</code> SCALE extrinsics.</li>
                <li><strong>Phase 2:</strong> Continuous multi-block Finney dTAO + CRv3 monitoring daemon alerting subnet owners before flash-unstakes or cartel creep.</li>
                <li><strong>Phase 3:</strong> Native Rust/Substrate pallet hooks for 500-bps dTAO circuit breakers and on-chain PoI verification.</li>
              </ul>
            </div>
          </div>
          <div class="note-box mt-12">
            <strong>Explicit Honest Deployment &amp; Verification Scope Disclosure:</strong>
            <code>live_testnet_netuid_registered = false</code> &middot; <code>live_mainnet_tao_claimed = false</code> &middot;
            <code>onchain_extrinsics_broadcast = false</code> &middot; <code>fabricated_tx_hashes = 0</code> &middot;
            <code>paid_gpu_usd = $0.00</code>. All 53 Finney Block #9,800,186 findings are read-only RPC static diagnostics; all stress, dTAO AMM, CRv3 collusion, PoI, and SCALE proofs execute deterministically offline with zero PyPI dependencies.
          </div>
          <div class="link-row mt-12">
            <a class="btn ok" href="{LIVE_REPO_URL}">GitHub Repository</a>
            <a class="btn cyan" href="{LIVE_PORTAL_URL}">Live V2.7.0 Portal</a>
            <a class="btn violet" href="{LIVE_DEMO_VIDEO_URL}">150s Demo Video</a>
            <a class="btn sec" href="{LIVE_V27_DOC_URL}">V2.7.0 Repro Guide</a>
          </div>
          <div class="s-ftr"><span>VeriSubnet V2.7.0 &middot; Nguyen Quang Huy &middot; MIT License &middot; HackQuest 2026 Bittensor</span><span>SLIDE 10 / 10</span></div>
        </section>""",
    ]

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  @page {{ size: 20in 11.25in; margin: 0; }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  html, body {{
    width: 1920px; background: #070d1a; color: #f1f5f9;
    font-family: 'DejaVu Sans', 'Liberation Sans', sans-serif;
    -webkit-print-color-adjust: exact; print-color-adjust: exact;
  }}
  .slide {{
    width: 1920px; height: 1080px; padding: 44px 56px 34px 56px;
    page-break-after: always; break-after: page;
    display: flex; flex-direction: column; justify-content: space-between;
    background: radial-gradient(circle at 12% 12%, rgba(56,189,248,0.14), transparent 44%),
                radial-gradient(circle at 86% 86%, rgba(167,139,250,0.13), transparent 46%), #070d1a;
    position: relative; overflow: hidden;
  }}
  .slide:last-child {{ page-break-after: auto; break-after: auto; }}
  .s-top {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 20px; border-bottom: 1px solid #243556; padding-bottom: 14px; }}
  .eyebrow {{ font-size: 14px; font-weight: 800; color: #22c55e; letter-spacing: 1.2px; text-transform: uppercase; }}
  .s-sub {{ font-size: 16px; color: #94a3b8; margin-top: 5px; }}
  .s-h2 {{ font-size: 33px; font-weight: 900; color: #f8fafc; margin-top: 6px; }}
  .s-num {{ padding: 6px 14px; border-radius: 999px; border: 1px solid #334e7c; background: #0f172a; color: #cbd5e1; font-size: 13px; font-weight: 800; white-space: nowrap; flex-shrink: 0; }}
  .cover-grid {{ display: grid; grid-template-columns: 1.45fr 0.62fr; gap: 38px; align-items: center; flex: 1; }}
  .hero-h1 {{ font-size: 50px; font-weight: 900; line-height: 1.12; color: #f8fafc; }}
  .hero-p {{ font-size: 20px; line-height: 1.48; color: #cbd5e1; margin-top: 18px; }}
  .hero-badge {{ background: rgba(15,23,42,0.92); border: 1px solid #334e7c; border-radius: 20px; padding: 34px 24px; text-align: center; display: flex; flex-direction: column; align-items: center; gap: 10px; }}
  .hb-title {{ font-size: 26px; font-weight: 900; color: #f8fafc; margin-top: 6px; }}
  .hb-meta {{ font-size: 15px; color: #94a3b8; }}
  .hb-url {{ font-size: 14px; color: #38bdf8; text-decoration: none; font-weight: 700; word-break: break-all; }}
  .kpi4 {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-top: 22px; }}
  .kbox {{ background: rgba(15,23,42,0.92); border: 1px solid #243556; border-radius: 12px; padding: 14px 16px; }}
  .kl {{ font-size: 12px; font-weight: 800; color: #94a3b8; letter-spacing: 0.6px; }}
  .kv {{ font-size: 30px; font-weight: 900; margin-top: 4px; }}
  .ks {{ font-size: 13px; color: #cbd5e1; margin-top: 3px; }}
  .kv.ok {{ color: #4ade80; }} .kv.cyan {{ color: #38bdf8; }} .kv.rose {{ color: #fb7185; }}
  .link-row {{ display: flex; gap: 12px; flex-wrap: wrap; margin-top: 20px; }}
  .btn {{ display: inline-block; padding: 11px 18px; border-radius: 10px; font-size: 14.5px; font-weight: 800; text-decoration: none; color: #f8fafc; border: 1px solid #334e7c; }}
  .btn.ok {{ background: #166534; border-color: #4ade80; }}
  .btn.cyan {{ background: #0369a1; border-color: #38bdf8; }}
  .btn.violet {{ background: #4c1d95; border-color: #a78bfa; }}
  .btn.sec {{ background: #1e293b; border-color: #475569; }}
  .grid2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 22px; flex: 1; align-content: center; }}
  .grid3 {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; flex: 1; align-content: center; }}
  .box {{ background: rgba(15,23,42,0.92); border: 1px solid #243556; border-radius: 14px; padding: 28px 30px; }}
  .box h3 {{ font-size: 22px; font-weight: 800; color: #7dd3fc; margin-bottom: 12px; }}
  .box p {{ font-size: 18px; line-height: 1.54; color: #e2e8f0; }}
  .ul {{ list-style: none; display: flex; flex-direction: column; gap: 14px; font-size: 18px; line-height: 1.48; color: #e2e8f0; }}
  .ul li::before {{ content: "> "; color: #22c55e; font-weight: 900; }}
  code {{ font-family: 'DejaVu Sans Mono', monospace; font-size: 14px; color: #bae6fd; background: rgba(56,189,248,0.10); padding: 1px 5px; border-radius: 4px; }}
  .code-box {{ background: #081020; border: 1px solid #243556; border-radius: 10px; padding: 14px 16px; font-family: 'DejaVu Sans Mono', monospace; font-size: 14.5px; line-height: 1.5; color: #e2e8f0; white-space: pre-wrap; }}
  .tbl {{ width: 100%; border-collapse: collapse; background: #0b1428; border: 1px solid #243556; border-radius: 10px; overflow: hidden; font-size: 15px; }}
  .tbl th, .tbl td {{ padding: 11px 14px; border-bottom: 1px solid #1e2d4a; text-align: left; }}
  .tbl th {{ background: #0f172a; color: #7dd3fc; font-weight: 800; }}
  .tbl.compact th, .tbl.compact td {{ padding: 9px 12px; font-size: 14.5px; }}
  .pill.ok {{ display: inline-block; padding: 3px 9px; border-radius: 6px; font-size: 13px; font-weight: 800; background: rgba(34,197,94,0.18); color: #86efac; border: 1px solid rgba(34,197,94,0.45); }}
  .fig-wrap {{ flex: 1; display: flex; align-items: center; justify-content: center; overflow: hidden; border: 1px solid #243556; border-radius: 12px; background: #060b16; padding: 6px; }}
  .fig-wrap img {{ max-width: 100%; max-height: 100%; object-fit: contain; display: block; }}
  .note-box {{ background: rgba(245,158,11,0.11); border: 1px solid rgba(245,158,11,0.48); border-radius: 12px; padding: 14px 18px; font-size: 15px; line-height: 1.48; color: #fde68a; }}
  .mt-8 {{ margin-top: 8px; }} .mt-10 {{ margin-top: 10px; }} .mt-12 {{ margin-top: 12px; }} .mt-14 {{ margin-top: 14px; }}
  .s-ftr {{ display: flex; justify-content: space-between; font-size: 13px; color: #94a3b8; border-top: 1px solid #1e2d4a; padding-top: 10px; }}
</style>
</head>
<body>
{''.join(slides)}
</body>
</html>
"""


def generate_all(stage_dir: Path) -> Dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError(f"playwright unavailable: {exc}") from exc

    chrome_bin = find_chrome_executable()
    if not chrome_bin:
        raise RuntimeError("Headless Chrome/Chromium binary not found")

    data_p = stage_dir / "docs" / "data" / "v27_portal_data.json"
    fav_p = stage_dir / "docs" / "favicon.svg"
    lic_p = stage_dir / "LICENSE"
    if not data_p.is_file():
        raise RuntimeError(f"Missing portal data JSON: {data_p}")
    if sha256_file(fav_p) != PINNED_FAVICON_SVG_SHA256:
        raise RuntimeError("docs/favicon.svg SHA-256 mismatch")
    if sha256_file(lic_p) != PINNED_LICENSE_SHA256:
        raise RuntimeError("LICENSE SHA-256 mismatch")

    data = json.loads(data_p.read_text(encoding="ascii"))

    prof_dir = tempfile.mkdtemp(prefix="chrome_prof_vs27g_")
    work_dir = tempfile.mkdtemp(prefix="vs27g_work_")
    work_p = Path(work_dir)

    try:
        fig1_html_p = work_p / "fig1.html"
        fig2_html_p = work_p / "fig2.html"
        fig1_html_p.write_text(build_fig1_html(data), encoding="utf-8")
        fig2_html_p.write_text(build_fig2_html(data), encoding="utf-8")

        raw_fig1_p = work_p / "fig1_raw.png"
        raw_fig2_p = work_p / "fig2_raw.png"
        pdf_out_p = stage_dir / "deck" / "verisubnet_v27_bittensor_hackathon_deck.pdf"
        pdf_out_p.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(pdf_out_p.parent, 0o755)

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
                page.goto(fig1_html_p.as_uri(), wait_until="load", timeout=20000)
                page.wait_for_timeout(120)
                page.screenshot(path=str(raw_fig1_p), full_page=False)

                page.goto(fig2_html_p.as_uri(), wait_until="load", timeout=20000)
                page.wait_for_timeout(120)
                page.screenshot(path=str(raw_fig2_p), full_page=False)

                fig1_bytes = inject_png_300dpi_phys(raw_fig1_p.read_bytes())
                fig2_bytes = inject_png_300dpi_phys(raw_fig2_p.read_bytes())

                fig1_name = "fig1_verisubnet_v27_dtao_amm_and_finney16_300dpi.png"
                fig2_name = "fig2_verisubnet_v27_crv3_collusion_and_12rule_sarif_300dpi.png"
                for d_rel in ("media", "docs/media"):
                    dd = stage_dir / d_rel
                    dd.mkdir(parents=True, exist_ok=True)
                    os.chmod(dd, 0o755)
                    p1 = dd / fig1_name
                    p2 = dd / fig2_name
                    p1.write_bytes(fig1_bytes)
                    p2.write_bytes(fig2_bytes)
                    os.chmod(p1, 0o644)
                    os.chmod(p2, 0o644)

                deck_html_p = work_p / "deck.html"
                deck_html_p.write_text(
                    build_deck_html(
                        data,
                        base64.b64encode(fig1_bytes).decode("ascii"),
                        base64.b64encode(fig2_bytes).decode("ascii"),
                    ),
                    encoding="utf-8",
                )
                pdf_page = ctx.new_page()
                pdf_page.set_viewport_size({"width": 1920, "height": 1080})
                pdf_page.goto(deck_html_p.as_uri(), wait_until="load", timeout=30000)
                pdf_page.wait_for_timeout(200)
                pdf_page.pdf(
                    path=str(pdf_out_p),
                    width="20in",
                    height="11.25in",
                    print_background=True,
                    margin={"top": "0in", "right": "0in", "bottom": "0in", "left": "0in"},
                    prefer_css_page_size=True,
                )
                os.chmod(pdf_out_p, 0o644)
            finally:
                ctx.close()

        return {
            "ok": True,
            "status": "VERISUBNET_V27_DECK_AND_FIGURES_GENERATED",
            "fig1_bytes": len(fig1_bytes),
            "fig1_sha256": sha256_file(stage_dir / "media" / fig1_name),
            "fig2_bytes": len(fig2_bytes),
            "fig2_sha256": sha256_file(stage_dir / "media" / fig2_name),
            "deck_pdf_bytes": pdf_out_p.stat().st_size,
            "deck_pdf_sha256": sha256_file(pdf_out_p),
        }
    finally:
        shutil.rmtree(prof_dir, ignore_errors=True)
        shutil.rmtree(work_dir, ignore_errors=True)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Generate VeriSubnet V2.7.0 300-DPI figures & 10-slide Deck PDF.")
    parser.add_argument("--stage-dir", type=str, default=str(STAGE_ROOT), help="Stage directory containing docs/data/v27_portal_data.json.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external receipt JSON path.")
    parser.add_argument("--allow-stage-write", action="store_true", help="Explicitly allow writing inside STAGE_ROOT.")
    args = parser.parse_args(argv)

    try:
        stage_dir = validate_safe_out_path(args.stage_dir, STAGE_ROOT, allow_in_stage=args.allow_stage_write)
        out_json = validate_safe_out_path(args.out_json, STAGE_ROOT, allow_in_stage=False) if args.out_json else None
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    res = generate_all(stage_dir)
    rendered = json.dumps(res, indent=2, sort_keys=True) + "\n"
    if out_json is not None:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(rendered, encoding="ascii", newline="\n")
        os.chmod(out_json, 0o644)
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
