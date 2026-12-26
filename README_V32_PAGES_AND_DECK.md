# VeriSubnet V3.2.0 -- Strict-CSP Pages Workbench, 300-DPI Figures & 10-Slide Pure-Vector Pitch Deck

**HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` / Track 1 `$11,000 USDC`)**  
**Author:** Nguyen Quang Huy | **License:** MIT (`4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2`) | **Zero PyPI Dependencies**

This self-contained, zero-collision overlay package upgrades the live VeriSubnet GitHub Pages workbench, publication-grade `300-DPI` figures, and `10`-slide widescreen pure-vector pitch deck to **VeriSubnet V3.2.0** (`32` OASIS SARIF v2.1.0 rules / `122` Finney Block `#9,803,883` findings, `5` zero-overlap exact-integer `rao` suites `VS-V32-001..005`, `320/320` attacks blocked with `41,675.61 TAO -> 0 rao` loss & `0 rao` conservation drift, `80/80` compliant controls with `0` FP, `5 -> 0` real GNU `patch -p1` static subnet autofix with `0` cross-overlap across `v2.9/v3.0/v3.1/v3.2`, `26`-mode zero-injection `action.yml`, and `98/98` cumulative core tests).

- **Canonical V3.2 Pitch Deck Pointer**: `deck/verisubnet_v32_bittensor_hackathon_deck.pdf` (supersedes prior `v28`/`v31` deck pointers)
- **Live Interactive Security Portal**: <https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/>
- **Canonical Repository**: <https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1>

---

## Explicit Honest Deployment & Telemetry Boundary (`LOCAL_SIMULATION_BENCHMARK`)

- `benchmark_classification`: `LOCAL_SIMULATION_BENCHMARK`
- `finney_read_only_snapshot_audited`: `true` (Read-only Finney Mainnet Block `#9,803,883`, hash `0x7c7850c31a8166972be3b11394e623e8fcc82bedaa0d0eb9bb0ab38a65bec6d0`)
- `live_mainnet_tao_claimed`: `false`
- `live_testnet_netuid_registered`: `false`
- `onchain_extrinsics_broadcast`: `false`
- `fabricated_tx_hashes`: `0`
- `paid_gpu_usd`: `$0.0` (100% deterministic CPU integer-rao simulation & pure-vector rendering)

All hotkey/coldkey swap hijack, child-hotkey take-rate oscillation, validator-miner self-dealing & Yuma `C_j=5500` clipping, subnet immunity-period & UID deregistration griefing, Root-proportion vs Alpha-pool cross-subnet arbitrage (`tao_weight_bps=1800`, `48/48` `x*y=k` monotonic swaps), and `5 -> 0` static subnet autofix benchmarks run offline on pinned read-only Finney state with zero live extrinsics broadcast.

---

## Key V3.2.0 Deliverables

1. **Strict-CSP 6-Tab Interactive Workbench (`docs/index.html`, `docs/app.js`, `docs/data/v32_portal_data.json`)**
   - `default-src 'self'`, `0` external CDN requests, `0` inline JS/CSS, `0` `innerHTML`/`eval`, `0` raw backticks in HTML.
   - **Tab 1 (V3.2 Threat Matrix & Root Arb):** 16 Finney Block `#9,803,883` pools cross-indexed across `VS-V32-001..005` (`10` exposed triggering `21` V3.2 alerts, `3` Root-Alpha `>=10x` leverage pools `SN21 30x` / `SN61 20x` / `SN13 13x`, `6` clean), click-to-inspect integer `rao` reserves, both `3600x2100 300-DPI` figures, and `6` Census & Hotkey-Swap Target cards.
   - **Tab 2 (Suites 1..5 & `5 -> 0` Autofix):** `320/320` attacks blocked (`64/64` per suite, `80/80` compliant `0` FP): `VS-V32-001` (`3,003.00 TAO -> 0`), `VS-V32-002` (`640.00 TAO -> 0`, `128` tempos `0 rao` drift), `VS-V32-003` (`960.26 TAO -> 0`, `C_j=5500`, `64` epochs `0 rao` drift), `VS-V32-004` (`0` immune evictions, `128` intervals `0 rao` burn drift), `VS-V32-005` (`37,072.35 TAO -> 0`, `0 rao` insolvency, `48/48` `x*y=k`); interactive `5 -> 0` RFC unified diff & SARIF `fixes[]` JSON viewer.
   - **Tab 3 (32-Rule / 122-Finding SARIF 2.1.0 & `action.yml`):** Full live search/filter (`64` CRIT / `42` HIGH / `16` MOD; `+21` V3.2, `+19` V3.1, `+17` V3.0), `32`-rule catalog, and zero-interpolation `26`-mode `action.yml` workflow snippet.
   - **Tab 4 (Preserved V2.6..V3.1 Stack & Live Pure-JS RFC-6962):** Real in-browser SHA-256 RFC-6962 inclusion, append-only consistency, and 1-bit tamper rejection via verbatim `docs/lib/verisubnet-crypto.js`.
   - **Tab 5 (Interactive BigInt Yuma Lab):** Exact 64-bit integer rao simulation (`Kappa = 32767` tie bypass vs `32768` strict clip, `0 rao` drift).
   - **Tab 6 (Clean-Room Repro CLI, Honest Scope & 23-Anchor SHA-256 Ledger).**

2. **Two 100% Data-Driven `3600x2100` `300-DPI` PNG Figures (`pHYs [11811, 11811, 1]`, mirrored bit-exact in `media/` & `docs/media/`)**
   - `media/fig1_verisubnet_v32_hotkey_swap_childkey_yuma_dereg_300dpi.png`
   - `media/fig2_verisubnet_v32_root_arb_32rule_sarif_and_patch_300dpi.png`

3. **`10`-Slide Pure-Vector Widescreen Pitch Deck (`1440x810pt`, `0` Embedded Rasters, `5/5` Clickable `/URIs`)**
   - `deck/verisubnet_v32_bittensor_hackathon_deck.pdf`

---

## Cryptographic Artifact Parity Ledger (SHA-256)

| Artifact | SHA-256 |
| --- | --- |
| `LICENSE` (MIT) | `4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2` |
| `benchmarks/finney_block_9803883_live_snapshot.json` | `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972` |
| `benchmarks/verisubnet_v32_hotkey_childkey_dereg_report.json` | `8f280ba7bf2b992a9264b7190b24f7a84862f328fe7014cb1d53acd60a6ffb2b` |
| `v32_hotkey_childkey_dereg_core_sha256` (recomputed core) | `62f84d41cd5312aad3fe53c57f5e3e637be047f8064a1a8293899f5142055601` |
| `benchmarks/verisubnet_v32_finney_32rule_code_scanning.sarif.json` | `35e01046ffbea757aabc47390050ba82a25caa1f61bf4ea4f226a811bb16e1de` |
| `benchmarks/verisubnet_v32_subnet_autofix_32rule.sarif.json` | `3624afe5e7e5ce452920757159306dc47faf66a54253499ad93944826d955f70` |
| `benchmarks/verisubnet_v32_subnet_autofix.patch` | `fa044625fc3b434e89b040c82aa32e9711ea9c598df9fe6a9082ab743a9211a6` |
| `action.yml` (`26` modes, `0` `${{` in `run:`) | `9ce71fd4516e1b99883dd4a909ff4a59e8dab58ca3a7a473c445423992f91890` |
| `docs/data/v32_portal_data.json` | `733fb5f867bdb1c6fa18ac1ec7b23668bd141169cb75afa2affe73351ee5f43c` |
| `media/fig1_verisubnet_v32_hotkey_swap_childkey_yuma_dereg_300dpi.png` | `269505e7e3039ff74a74629891a1be3d7405cb76a232f97de9a1eb8c1d1092ce` |
| `media/fig2_verisubnet_v32_root_arb_32rule_sarif_and_patch_300dpi.png` | `b36e62694f8e560c885061ff4e8e3e79e8010b15b4fcebf165a0f5a12ddd77a6` |
| `deck/verisubnet_v32_bittensor_hackathon_deck.pdf` | `9f13831940645c58d8af19fd9fcb7a702be0f582c5e2cde06e7fd18e6e36d6b7` |

---

## 1-Command Clean-Room Verification

```bash
# 1. Verify full SHA-256 manifest
sha256sum -c SHA256SUMS.txt

# 2. Verify data bundle, zero collisions, Strict-CSP HTML/JS, 300-DPI PNG mirrors & 0-raster PDF
python3 -O -B -W error scripts/verify_v32_pages_and_deck.py

# 3. Run unit, canary mutation, and adversarial CLI firewall tests (8/8)
python3 -O -B -W error -m unittest discover -s tests -p "test_v32_*.py" -v

# 4. Run airgapped loopback Strict-CSP Playwright E2E across all 6 tabs
python3 -O -B -W error scripts/playwright_e2e_v32_pages.py
```
