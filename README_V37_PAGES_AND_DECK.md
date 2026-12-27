# VeriSubnet V3.7.0 -- Strict-CSP Pages Workbench, 10-Slide Pure-Vector Deck & 300-DPI Figures (100k+ TAO Protected)

**Competition**: HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` total / Track 1 `$11,000 USDC`)
**Author**: Nguyen Quang Huy | **License**: MIT (`4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2`)
**Exact Git Release State**: GitHub `main` HEAD is **LIVE** at `58ccd6f5b69d70e3f47ab5592629ec6c2576f66b` (`58ccd6f5` -- `VeriSubnet V3.6.0` Core `36a3632571f899be7f847d56110e1cd8c8a6c6c8` + `V3.6.0` Strict-CSP Pages `58ccd6f5`). **VeriSubnet V3.7.0** (Core + this Strict-CSP Pages/Deck/Figures overlay) is **staged offline pending dual-gate promotion** directly atop LIVE `V3.6.0` `58ccd6f5` (explicitly distinguishing staged `V3.7.0` from LIVE `main` `V3.6.0` `58ccd6f5`).
**Honest Scope**: `LOCAL_SIMULATION_BENCHMARK` anchored to read-only Finney Mainnet Block `#9,803,883` (`ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`)
`live_mainnet_tao_claimed = false` | `live_testnet_netuid_registered = false` | `testnet_deployed = false` | `onchain_extrinsics_broadcast = false` | `claimed_zero_days = 0` | `fabricated_tx_hashes = 0` | **Paid GPU Spend**: `$0.00` | **Flow Credits**: `$0`

---

## 1. Synchronized VeriSubnet V3.7.0 Visual & Interactive Deliverables (100k+ TAO Protected)

This zero-collision overlay pairs 1:1 with the **VeriSubnet V3.7.0 Core** (`179` tracked files, `160/160` verbatim V2.6..V3.6 files intact, `178/178` cumulative core tests, `57`-rule / `249`-finding Finney OASIS SARIF v2.1.0, `46`-mode zero-injection `action.yml`, and `5 -> 0` real GNU `patch -p1` autofix), delivering:

1. **Strict-CSP 6-Tab GitHub Pages Workbench (`docs/index.html`, `docs/app.js`, `docs/data/v37_portal_data.json`)**: `default-src 'self'`, `0` CDN scripts/fonts, `0` inline JS/CSS, `0` `innerHTML`, `0` console/network errors, interactive 16-pool V3.7 threat matrix (`15` exposed / `1` clean), `VS-V37-001..005` invariant tables, `5 -> 0` unified diff / SARIF `fixes[]` viewer, `57`-rule / `249`-finding SARIF explorer, Pure-JS RFC-6962 Merkle verifier, and exact 64-bit BigInt Yuma Consensus Lab (`Kappa = 32767` vs `32768`).
2. **Two 100% Data-Driven `3600x2100` `300-DPI` Publication Figures** (`pHYs [11811, 11811, 1]`, mirrored bit-exact at `media/` and `docs/media/`):
   - `media/fig1_verisubnet_v37_taoflow_root_prune_swap_300dpi.png` (Suites 1..4: TAO-Flow / Multi-Mechanism Sub-Subnet Splits, Root Dividend & `recycle_alpha` Reserve Accounting, Neuron Pruning & `registration_burn` Cap Races, `hotkey_swap_schedule` & `childkey_take_rate` Ceilings)
   - `media/fig2_verisubnet_v37_msig_57rule_sarif_and_patch_300dpi.png` (Suite 5 Substrate `multisig_call` / `ed25519_precompile` / `subnet_identity`, 5-Suite Block Matrix, 12-Release `57R / 249F` SARIF Progression `V2.6..V3.7`, and `5 -> 0` Static Subnet Autofix)
3. **10-Slide Pure-Vector Widescreen Pitch Deck PDF (`deck/verisubnet_v37_bittensor_hackathon_deck.pdf`)**: Exact `1440 x 810 pts`, **`0` embedded rasters** (`0` `/Subtype /Image` across raw bytes, Flate streams & `pdfimages -list`), `5/5` clickable live `/URI` links, and exact pinned V3.7 cryptographic ledger on Slide 10.

| Artifact | Path | Spec / Verification | Exact SHA-256 Digest |
|---|---|---|---|
| **V3.7 Portal Data JSON** | `docs/data/v37_portal_data.json` | Pure-ASCII deterministic JSON (`34` upstream pins) | `11f8df83dc05f627b23fdcd731561d8386e0af79679502b7b00fba7fbdb13eac` |
| **Figure 1 (300 DPI)** | `media/fig1_verisubnet_v37_taoflow_root_prune_swap_300dpi.png` | `3600x2100`, `pHYs [11811, 11811, 1]`, bit-exact `docs/media/` | `57f7137a0a47364efc39276b72222fc93d712c4f77bcd92a32a88afce5a60790` |
| **Figure 2 (300 DPI)** | `media/fig2_verisubnet_v37_msig_57rule_sarif_and_patch_300dpi.png` | `3600x2100`, `pHYs [11811, 11811, 1]`, bit-exact `docs/media/` | `2baca6f66cc90985c7917ce48451762cd6a318d1d0c89c583f7f1fb77b3a54c6` |
| **10-Slide Pure-Vector PDF** | `deck/verisubnet_v37_bittensor_hackathon_deck.pdf` | `1440x810 pt`, `10` slides, `0` rasters, `5/5` `/URI`s | `087e9763696c65b960d4d703ce4deae4935f804f0575f49fc50dffe85d2d5967` |

---

## 2. Verified V3.7.0 Technical Metrics & Pinned Upstream Anchors

- **Total V3.7 Attacks Blocked**: `320/320` (`100.00%`), `80/80` compliant controls accepted (`0` FP), **`103,914.451292544 TAO`** (`103,914,451,292,544 rao`) -> `0 rao`, `0 rao` drift, `0` u16 drift, `0` DNS/socket lookups.
- **Suite 1 (`VS-V37-001` TAO-Flow / Multi-Mechanism Sub-Subnet Emission Split Hijack)**: `64/64` blocked, `23,005.310864410 TAO -> 0 rao`, `64/64` exact `sum(u16) == 65535` + `divmod` epochs (`0` u16 & `0 rao` drift), `<=4` mechanisms, `>=7200`-blk notice, `<=8000 bps` cap, `6` Finney (`SN4, SN8, SN9, SN44, SN56, SN64`).
- **Suite 2 (`VS-V37-002` Root Dividend Claim & `recycle_alpha` Reserve Accounting Drain)**: `64/64` blocked, `20,963.565287556 TAO -> 0 rao`, `64/64` exact `recycle_alpha` supply-conservation epochs (`0 rao` drift), `RootClaimType` lock, `>=0.1 TAO` floor, `<=1000 bps` cap, `6` Finney (`SN9, SN13, SN34, SN44, SN56, SN64`).
- **Suite 3 (`VS-V37-003` Neuron Pruning & `registration_burn` Immunity-Window / Cap Race)**: `64/64` blocked, `16,745.811238255 TAO -> 0 rao`, `64/64` deterministic pruning/burn epochs (`0` immune evictions, `0` cap violations), `[0.1..100 TAO]` clamp, `<=2` evictions/block, `5` Finney (`SN3, SN18, SN19, SN21, SN34`).
- **Suite 4 (`VS-V37-004` `hotkey_swap_schedule` Cooldown & `childkey_take_rate` Ceiling Bypass)**: `64/64` blocked, `19,569.786881903 TAO -> 0 rao`, `64/64` next-epoch settlement epochs (`0 rao` retroactive skim drift), `>=7200`-blk cooldowns, owning coldkey auth, `<=1800 bps` ceiling, `6` Finney (`SN1, SN3, SN5, SN18, SN34, SN51`).
- **Suite 5 (`VS-V37-005` Substrate `multisig_call` / `ed25519_precompile` Replay & `subnet_identity` Hijack)**: `64/64` blocked (`0` DNS / `0` `socket`), `23,629.977020420 TAO -> 0 rao`, `64/64` Blake2b timepoint digests, `64/64` canonical `ed25519_precompile` `S < L` checks, `64/64` phishing URIs blocked, `>=2`-of-N quorum, `5` Finney (`SN3, SN4, SN8, SN51, SN64`).
- **57-Rule / 249-Finding Finney SARIF 2.1.0 & `5 -> 0` Patch**: `147` CRIT / `86` HIGH / `16` MOD / `0` LOW (`+28` V3.7); real GNU `patch -p1` (`5` files / `5` hunks, `0` FP, `0` bidirectional cross-overlap across `V2.9..V3.7`), `178/178` cumulative core tests, `46`-mode zero-injection `action.yml`.

### Pinned Upstream SHA-256 Anchors

- **LIVE GitHub `main` Baseline**: `58ccd6f5b69d70e3f47ab5592629ec6c2576f66b` (`V3.6.0` Core `36a3632571f899be7f847d56110e1cd8c8a6c6c8` + `V3.6.0` Pages `58ccd6f5`)
- **MIT `LICENSE`**: `4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2`
- **Finney Block `#9,803,883` Snapshot**: `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`
- **V3.7.0 Core `SHA256SUMS.txt` (`179` files)**: `2eb386ffa340c36502b97da58465171ac8b4619728877899ce4e7a58f50eb580`
- **V3.7.0 5-Suite Audit Report**: `0161d7a19df66253ec58132b1e69eb44fd42b6d3461af85b511558686327c891`
- **V3.7.0 Deterministic Core Digest**: `24796717e113bcd60d70fd6d93dbbc8e37275ff00e5bf887c5748ae0a4ef70bc`
- **57-Rule / 249-Finding Finney SARIF 2.1.0**: `49761fc16d25623da2683b733088f4ba4cda4ed8ecfe3bda37e86ed2b7a24208`
- **Autofix SARIF 2.1.0 (`results[].fixes[]`)**: `c7393db6b826ec3b4388bd93f4701350df7308ff1d4761bfc748de4645e8ba94`
- **Real GNU `patch -p1` Unified Diff (`5 -> 0`)**: `24cd22b1bd2f9f89e8a1e1616f8d91cf71c4629718de4abbab4abdc2e017398d`
- **46-Mode Zero-Injection `action.yml`**: `03068bc693b451bf60bddaf07b6f25b7f94abc5cca0a8342765b9cd9ca818687`

---

## 3. Clean-Room Offline Judge Verification & Zero-Collision Deploy Merge Note

```bash
# 1. Verify SHA-256 manifest (21/21 tracked files)
sha256sum -c SHA256SUMS.txt

# 2. Verify portal data, 300-DPI PNGs, Strict-CSP HTML/JS, 0-raster PDF & README parity
python3 -O -B -W error scripts/verify_v37_pages_and_deck.py

# 3. Run all 8 unit, canary mutation, Strict-CSP & adversarial CLI firewall tests
python3 -O -B -W error -m unittest discover -s tests -p "test_v37_*.py" -v

# 4. Run loopback Strict-CSP Playwright E2E across all 6 interactive workbench tabs
python3 -O -B -W error scripts/playwright_e2e_v37_pages.py
```

**Zero-Collision Overlay Deploy Rule**: This overlay contains **zero** non-`docs/` filename collisions against VeriSubnet V2.6..V3.7 Core, V2.9..V3.5 Video, or V3.2..V3.6 Pages overlays (aside from verbatim MIT `LICENSE` and stage-local `SHA256SUMS.txt`). When promoting this overlay onto a unified `verisubnet-bittensor-v1` repository branch alongside Core and Video manifests, rename `SHA256SUMS.txt` -> `SHA256SUMS_V37_PAGES.txt` so all triad manifests coexist cleanly without overwrite.
