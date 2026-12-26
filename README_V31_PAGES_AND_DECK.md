# VeriSubnet V3.1.0 -- Strict-CSP Pages Workbench, 300-DPI Figures & 10-Slide Pure-Vector Pitch Deck

**HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` / Track 1 `$11,000 USDC`)**  
**Author:** Nguyen Quang Huy | **License:** MIT (`4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2`) | **Zero PyPI Dependencies**

This self-contained, zero-collision overlay package upgrades the live VeriSubnet GitHub Pages workbench, publication-grade `300-DPI` figures, and `10`-slide widescreen pure-vector pitch deck to **VeriSubnet V3.1.0** (`27` OASIS SARIF v2.1.0 rules / `101` Finney Block `#9,803,883` findings, `5` new extrinsic & bidirectional dTAO AMM invariant suites `VS-V31-001..005`, unified `100 <= tempo <= 720` bounds, `5 -> 0` real GNU `patch -p1` static subnet autofix, and `82/82` cumulative core tests).

---

## Explicit Honest Deployment & Telemetry Boundary (`LOCAL_SIMULATION_BENCHMARK`)

- `benchmark_classification`: `LOCAL_SIMULATION_BENCHMARK`
- `finney_read_only_snapshot_audited`: `true` (Read-only Finney Mainnet Block `#9,803,883`, hash `0x7c7850c31a8166972be3b11394e623e8fcc82bedaa0d0eb9bb0ab38a65bec6d0`)
- `live_mainnet_tao_claimed`: `false`
- `live_testnet_netuid_registered`: `false`
- `onchain_extrinsics_broadcast`: `false`
- `fabricated_tx_hashes`: `0`
- `paid_gpu_usd`: `$0.0` (100% deterministic CPU integer-rao simulation & pure-vector rendering)

All bidirectional dTAO Alpha-pool `x*y=k` slippage/sandwich, owner take-rate & emission-burn, CRv3 weight-reveal epoch drift/replay, validator delegation rounding/dust-drain reconciliation, coldkey-swap / childkey-take escalation, and `5 -> 0` static subnet autofix benchmarks run offline on pinned read-only Finney state with zero live extrinsics broadcast.

---

## Key V3.1.0 Deliverables

1. **Strict-CSP 6-Tab Interactive Workbench (`docs/index.html`, `docs/app.js`, `docs/data/v31_portal_data.json`)**
   - `default-src 'self'`, `0` external CDN requests, `0` inline JS/CSS, `0` `innerHTML`/`eval`, `0` raw backticks in HTML.
   - **Tab 1 (V3.1 Bidirectional dTAO AMM & Coldkey Exposure):** 16 Finney pools (`add_stake` & `remove_stake`, `1,024/1,024` `k_after >= k_before`, `256/256` sandwiches cut `3,702.853980023 TAO -> 0 rao`, `256/256` honest liveness, `4` thin exposed pools `SN13/18/21/61 >= 300 bps`, `6` Census & Coldkey target cards `>= 70%` Top-1 share).
   - **Tab 2 (Burn, CRv3, Dust, Coldkey & `5 -> 0` Autofix):** Unified `100 <= tempo <= 720` bounds; `64/64` owner take/burn attacks blocked (`1,600 TAO -> 0`, `128` tempos `0 rao` drift); `64/64` CRv3 epoch drift/salt/binding replays blocked (`SN1/18/19` Finney alerts); `1,026 -> 0 rao` delegation dust drift across `128` cycles / `2,048` nominator payouts (`32/32` attacks blocked); `64/64` coldkey/childkey escalations blocked (`36,000`-block swap lock + `3/5` multisig); interactive `5 -> 0` RFC unified diff & SARIF `fixes[]` JSON viewer.
   - **Tab 3 (27-Rule / 101-Finding SARIF 2.1.0 & `action.yml`):** Full live search/filter (`48` CRIT / `37` HIGH / `16` MOD; `+19` V3.1, `+17` V3.0, `+9` V2.9), `27`-rule catalog, and zero-interpolation `22`-mode `action.yml` workflow snippet.
   - **Tab 4 (Preserved V2.6..V3.0 Stack & Live Pure-JS RFC-6962):** Real in-browser SHA-256 RFC-6962 inclusion, append-only consistency, and 1-bit tamper rejection via verbatim `docs/lib/verisubnet-crypto.js`.
   - **Tab 5 (Interactive BigInt Yuma Lab):** Exact 64-bit integer rao simulation (`Kappa = 32767` tie bypass vs `32768` strict clip, `0 rao` drift).
   - **Tab 6 (Clean-Room Repro CLI, Honest Scope & 21-Anchor SHA-256 Ledger).**

2. **Two 100% Data-Driven `3600x2100` `300-DPI` PNG Figures (`pHYs [11811, 11811, 1]`, mirrored bit-exact in `media/` & `docs/media/`)**
   - `media/fig1_verisubnet_v31_bidirectional_amm_and_dust_drift_300dpi.png`
   - `media/fig2_verisubnet_v31_owner_crv3_coldkey_27rule_patch_300dpi.png`

3. **`10`-Slide Pure-Vector Widescreen Pitch Deck (`1440x810pt`, `0` Embedded Rasters, `5/5` Clickable `/URIs`)**
   - `deck/verisubnet_v31_bittensor_hackathon_deck.pdf`

---

## Cryptographic Artifact Parity Ledger (SHA-256)

| Artifact | SHA-256 |
| --- | --- |
| `LICENSE` (MIT) | `4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2` |
| `benchmarks/finney_block_9803883_live_snapshot.json` | `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972` |
| `benchmarks/verisubnet_v31_dtao_amm_and_extrinsic_report.json` | `b0eab32d5356f298a2067d9883f3cacd4ef4e90ca360b7da0bbf65110b52faf4` |
| `v31_dtao_amm_core_sha256` (recomputed core) | `0a037261bef086dae2c109e69cd32d907188664500384c7c28a3efa2ada8494c` |
| `benchmarks/verisubnet_v31_finney_27rule_code_scanning.sarif.json` | `bcfc0fd67128d9595e34d26763853fce96426a1577e5e3c6ad381e9da9223471` |
| `benchmarks/verisubnet_v31_subnet_autofix_27rule.sarif.json` | `937274c1ce1dabd8ca17e85b9042cfe965f7757184cf6e8e606cec95fee4f204` |
| `benchmarks/verisubnet_v31_subnet_autofix.patch` | `34fed47e60785281add54ec7f227d9929f01f8a585c526b0a64312f4fe251068` |
| `action.yml` (`22` modes, `0` `${{` in `run:`) | `851e46733102b3fd352feec96bc7e15df7d366f635be3de2aaf524c50ece5853` |
| `media/fig1_verisubnet_v31_bidirectional_amm_and_dust_drift_300dpi.png` | `48bdf66b38dffcc84cac9520217fef3d39dde553bf95ce483cf78cd309f87818` |
| `media/fig2_verisubnet_v31_owner_crv3_coldkey_27rule_patch_300dpi.png` | `e429373496cc15fdfe094a1ea0cf91129ac686178adcf19878a1204b7315626d` |
| `deck/verisubnet_v31_bittensor_hackathon_deck.pdf` | `4dd6b8df6a7060c8b086e5dbe6303a4a9160be34630ea559cde28f0de259668e` |

---

## 1-Command Clean-Room Verification

```bash
# 1. Verify full SHA-256 manifest
sha256sum -c SHA256SUMS.txt

# 2. Verify data bundle, zero collisions, Strict-CSP HTML/JS, 300-DPI PNG mirrors & 0-raster PDF
python3 -O -B -W error scripts/verify_v31_pages_and_deck.py

# 3. Run unit, canary mutation, and adversarial CLI firewall tests (8/8)
python3 -O -B -W error -m unittest discover -s tests -p "test_v31_*.py" -v

# 4. Run airgapped loopback Strict-CSP Playwright E2E across all 6 tabs
python3 -O -B -W error scripts/playwright_e2e_v31_pages.py
```
