# VeriSubnet V3.0.0 -- Strict-CSP GitHub Pages Workbench, 10-Slide Pure-Vector Deck & 300-DPI Figures

**Competition:** HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC`, Track 1 `$11,000 USDC`)  
**Author:** Nguyen Quang Huy | **License:** MIT (`4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2`)  
**Overlay Guarantee:** Zero collisions with VeriSubnet V3.0.0 core files (`README.md`, `README_V26..V30_*.md`, `action.yml`, `.github/`, `tools/`, `benchmarks/`, `fixtures/`).

---

## Explicit Honest Deployment & Telemetry Scope

> **`LOCAL_SIMULATION_BENCHMARK`**: Read-only Finney Mainnet Block `#9,803,883` RPC reserves and 128-subnet StakeWeight census (`ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`) are audited locally in exact integer rao. All Governance/Tempo rugpull, dTAO Alpha-to-TAO slippage/sandwich MEV, Axon Epistula v2 replay, Delegate Take, and static subnet autofix benchmarks run offline with:
> - `live_mainnet_tao_claimed = false`
> - `live_testnet_netuid_registered = false`
> - `onchain_extrinsics_broadcast = false`
> - `fabricated_tx_hashes = 0`
> - `paid_gpu_usd = $0.0`

---

## Synchronized VeriSubnet V3.0.0 Headline Metrics

| Verification Module | Measured Result (Bit-Exact Upstream V3.0.0) | Pinned Upstream SHA-256 |
|---|---|---|
| **Suite A: Governance & Tempo Rugpull (`VS-GOV-001`)** | `64/64` adversarial rugpull proposals blocked (`16/16` compliant accepted, `0` FP) + `4` real Finney Block `#9,803,883` anomalies (`SN1` tempo=99, `SN3` cap=1, `SN18` tempo=1800, `SN19` tempo=7200) | Report `3b84c2fad692fd6462043c078ec132d00b1b474a4c4af2720693fa59ff4ad6d5` / Core `620ba84787a78bf7cfd22fd9e2b25f3d6fa31f0278ab0810c24bb8b393c00b7e` |
| **Suite B: dTAO Alpha-to-TAO Slippage & Sandwich (`VS-SLIP-002`)** | `6,927.180673423 TAO` (`6,927,180,673,423 rao`) -> `0 rao` (`100.00%` blocked), `256/256` sandwiches blocked, `256/256` honest unstakes filled, `1,024/1,024` `k_after >= k_before` swaps, `4/16` thin pools `>= 300 bps` (`SN13, SN18, SN21, SN61`) | `3b84c2fad692fd6462043c078ec132d00b1b474a4c4af2720693fa59ff4ad6d5` |
| **Suite C: Axon Epistula v2 Replay (`VS-EPI-003`)** | `48/48` RPC attacks blocked (`12` BLAKE2b-256 sig, `4` unregistered hotkey, `16` `> 8000 ms` drift, `16` UUID nonce replay), `16/16` valid accepted (`0` FP) + `3` Finney thin-validator subnets (`SN3, SN18, SN34`) | `3b84c2fad692fd6462043c078ec132d00b1b474a4c4af2720693fa59ff4ad6d5` |
| **Suite D: Delegate Take & Finney 128-Subnet Census (`VS-DEL-004`)** | `32/32` take cap (`> 1800 bps`) & cooldown (`< 100` tempos) attacks blocked (`16/16` compliant, `0` FP); `83/128` (`64.84%`, `6484 bps`) `Nakamoto-50 == 1` (`44` N50=2, `1` N50=3); `13/16` flagship `N33 == 1`; `5` `>= 70%` monopolies (`SN1, SN3, SN5, SN18, SN34`) | `3b84c2fad692fd6462043c078ec132d00b1b474a4c4af2720693fa59ff4ad6d5` |
| **22-Rule Finney OASIS SARIF v2.1.0** | `82` Finney Block `#9,803,883` findings (`65` V2.9 + `17` V3.0: `4` GOV, `4` SLIP, `3` EPI, `6` DEL; `36` CRIT / `30` HIGH / `16` MOD / `0` LOW) across `22` rules | `19b9e540647f64a40f093decc3cbe6b878dbba213195b28c082b4068b5c004cc` |
| **Static Subnet Autofix (`--emit-patch`)** | `4 -> 0` findings via real GNU `patch -p1` (`4/4` SARIF `results[].fixes[]`, `4`-file `4`-hunk unified diff, `4/4` `py_compile` PASS, hardened fixture `0` FP, `67/67` cumulative core tests) | Patch `5fadec4fb87817f784e9dee36954aeb4e300b662b685d1b924d2c849a01b39be` / SARIF `85bb1d38d25728bf0c16f8006f7558c8f009002b56d099f8f7e2be06b3aff6ea` |
| **Zero-Injection Composite `action.yml`** | `100%` `env:`-only binding (`0` shell interpolation in `run:`), `18` backward-compatible modes (`full-v30`, `v30`, `gov`, `patch-v30`, `full-v29`..`stress`) | `9c55d85658260e8bd8a1e29b2cf2d9ed8bdc5b010ed9a2065ca5aa08b7e28033` |

---

## Shipped Visual & Interactive Deliverables

| Artifact Path | Specification | SHA-256 Digest |
|---|---|---|
| `media/fig1_verisubnet_v30_dtao_slippage_and_128subnet_census_300dpi.png` (mirrored in `docs/media/`) | `3600x2100` px, `300 DPI` (`pHYs [11811, 11811, 1]`), 100% data-driven pure-vector SVG render | `4ecef3fb9546f0c3b2dac1afabf0a30d820fa0340dbe412fd4ff2bd25cb21989` |
| `media/fig2_verisubnet_v30_gov_epistula_22rule_patch_300dpi.png` (mirrored in `docs/media/`) | `3600x2100` px, `300 DPI` (`pHYs [11811, 11811, 1]`), 100% data-driven pure-vector SVG render | `aab2ae23bf242f66db11d46a70f7a30fd687c77a37a855a53665a488b22c2817` |
| `deck/verisubnet_v30_bittensor_hackathon_deck.pdf` | `10` slides, `1440x810pt` (`20in x 11.25in`), `0` embedded rasters, `5/5` clickable live `/URI`s | `3ba3ef11c1bfd3eba3a3296a8ab84802703c37e879c95781acd0cf89447ab2a1` |
| `docs/index.html` + `docs/app.js` + `docs/data/v30_portal_data.json` | Strict-CSP (`default-src 'self'`, `0` CDN, `0` inline JS/CSS, `0` `innerHTML`), `6` interactive tabs | Verified in `SHA256SUMS.txt` |

---

## Live Judge URLs

- **Interactive Strict-CSP Workbench:** https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/
- **150s HackQuest Demo Video:** https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4
- **GitHub Repository:** https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1
- **V3.0 Technical Docs:** https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_V30_SUBNET_GOV_DTAO_SLIPPAGE_EPISTULA_AND_PATCH_CI.md
- **V3.0 10-Slide Vector Deck PDF:** https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/deck/verisubnet_v30_bittensor_hackathon_deck.pdf

---

## Clean-Room Offline Verification Commands

```bash
# 1. Verify V3.0 overlay cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Verify V3.0 portal data, 0-core-collision boundary, 300-DPI PNGs, Strict-CSP HTML/JS & 0-raster PDF
python3 -O -B -W error scripts/verify_v30_pages_and_deck.py

# 3. Run V3.0 pages/deck unit tests + canary mutation + adversarial CLI firewall tests
python3 -O -B -W error -m unittest discover -s tests -p "test_v30_*.py" -v

# 4. Run airgapped Strict-CSP Playwright E2E across all 6 interactive tabs
python3 -O -B -W error scripts/playwright_e2e_v30_pages.py
```
