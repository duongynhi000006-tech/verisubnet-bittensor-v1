# VeriSubnet V3.6.0 -- Strict-CSP Pages Workbench, 10-Slide Pure-Vector Deck & 300-DPI Figures (50+ Rule Milestone)

**Competition**: HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` total / Track 1 `$11,000 USDC`)
**Author**: Nguyen Quang Huy | **License**: MIT (`4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2`)
**Exact Git Release State**: GitHub `main` HEAD is **LIVE** at `d6f825c7d10024b5585281b1b43501aaface2ad0` (`d6f825c7` -- `VeriSubnet V3.3.0` Core `3e79658015ae273fbfc31020530e4a40464d2ef3` + `V3.3.0` Strict-CSP Pages `d6f825c7`). **VeriSubnet V3.6.0** (Core + this Strict-CSP Pages/Deck/Figures overlay) is **staged offline pending dual-gate promotion** atop `V3.4.0`/`V3.5.0` (explicitly distinguishing staged `V3.6.0` from LIVE `main` `V3.3.0` `d6f825c7`).
**Honest Scope**: `LOCAL_SIMULATION_BENCHMARK` anchored to read-only Finney Mainnet Block `#9,803,883` (`ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`)
`live_mainnet_tao_claimed = false` | `live_testnet_netuid_registered = false` | `testnet_deployed = false` | `onchain_extrinsics_broadcast = false` | `claimed_zero_days = 0` | `fabricated_tx_hashes = 0` | **Paid GPU Spend**: `$0.00` | **Flow Credits**: `$0`

---

## 1. Synchronized VeriSubnet V3.6.0 Visual & Interactive Deliverables (50+ Rule Milestone)

This zero-collision overlay pairs 1:1 with the **VeriSubnet V3.6.0 Core** (`161` tracked files, `142/142` verbatim V2.6..V3.5 files intact, `162/162` cumulative core tests, `52`-rule / `221`-finding Finney OASIS SARIF v2.1.0 breaking the **50+ rule milestone**, `42`-mode zero-injection `action.yml`, and `5 -> 0` real GNU `patch -p1` autofix), delivering:

1. **Strict-CSP 6-Tab GitHub Pages Workbench (`docs/index.html`, `docs/app.js`, `docs/data/v36_portal_data.json`)**: `default-src 'self'`, `0` CDN scripts/fonts, `0` inline JS/CSS, `0` `innerHTML`, `0` console/network errors, interactive 16-pool V3.6 threat matrix, `VS-V36-001..005` invariant tables, `5 -> 0` unified diff / SARIF `fixes[]` viewer, `52`-rule / `221`-finding SARIF explorer, Pure-JS RFC-6962 Merkle verifier, and exact 64-bit BigInt Yuma Consensus Lab (`Kappa = 32767` vs `32768`).
2. **Two 100% Data-Driven `3600x2100` `300-DPI` Publication Figures** (`pHYs [11811, 11811, 1]`, mirrored bit-exact at `media/` and `docs/media/`):
   - `media/fig1_verisubnet_v36_evm_synapse_batch_lease_300dpi.png` (Suites 1..4: Subtensor EVM Precompile `0x0800..0x0805` Mapping & `DELEGATECALL`, Zero-DNS Dendrite/Synapse Streaming DoS, `Utility::batch` Priority-Tip MEV, Subnet-Lease & Crowdloan Refund Hijack)
   - `media/fig2_verisubnet_v36_vpermit_52rule_sarif_and_patch_300dpi.png` (Suite 5 Validator-Permit Top-64 Tie-Break & `NaN` Normalization, 5-Suite Block Matrix, 11-Release `52R / 221F` SARIF Progression `V2.6..V3.6`, and `5 -> 0` Static Subnet Autofix)
3. **10-Slide Pure-Vector Widescreen Pitch Deck PDF (`deck/verisubnet_v36_bittensor_hackathon_deck.pdf`)**: Exact `1440 x 810 pts`, **`0` embedded rasters** (`0` `/Subtype /Image` across raw bytes, Flate streams & `pdfimages -list`), `5/5` clickable live `/URI` links, and exact pinned V3.6 cryptographic ledger on Slide 10.

| Artifact | Path | Spec / Verification | Exact SHA-256 Digest |
|---|---|---|---|
| **V3.6 Portal Data JSON** | `docs/data/v36_portal_data.json` | Pure-ASCII deterministic JSON (`32` upstream pins) | `eac112f8a9aec1c9ca74114445439ce4412cb03b236e898fd6a008ea6b7a1374` |
| **Figure 1 (300 DPI)** | `media/fig1_verisubnet_v36_evm_synapse_batch_lease_300dpi.png` | `3600x2100`, `pHYs [11811, 11811, 1]`, bit-exact `docs/media/` | `7ed4d819ebe34d7bfdab57bbf9b94b6d0b7df37ddd01b28f8a56ae96a0943796` |
| **Figure 2 (300 DPI)** | `media/fig2_verisubnet_v36_vpermit_52rule_sarif_and_patch_300dpi.png` | `3600x2100`, `pHYs [11811, 11811, 1]`, bit-exact `docs/media/` | `5f3ef4eea0631762e7838712805ad32bc809bcae7a71e646a3697fa889364c33` |
| **10-Slide Pure-Vector PDF** | `deck/verisubnet_v36_bittensor_hackathon_deck.pdf` | `1440x810 pt`, `10` slides, `0` rasters, `5/5` `/URI`s | `d3303c8255a8558caec055d46fbee8fe461c4c02313151930babb3201fbffb0c` |

---

## 2. Verified V3.6.0 Technical Metrics & Pinned Upstream Anchors

- **Total V3.6 Attacks Blocked**: `320/320` (`100.00%`), `80/80` compliant controls accepted (`0` FP), **`95,563.943693248 TAO`** (`95,563,943,693,248 rao`) -> `0 rao`, `0 rao` drift, `0` u16 drift, `0` DNS/socket lookups.
- **Suite 1 (`VS-V36-001` Subtensor EVM Precompile `0x0800..0x0805` Mapping & `DELEGATECALL`)**: `64/64` blocked, `22,328.939649313 TAO -> 0 rao`, `64/64` canonical Frontier `blake2b_256(b"evm:"||H160)` derivations (`64/64` zero-pad collisions eliminated), Mainnet chain-id `964`, `<=8` calls/tx, `6` Finney (`SN3, SN4, SN8, SN44, SN51, SN64`).
- **Suite 2 (`VS-V36-002` Zero-DNS Dendrite/Synapse `bt_header_nonce` Replay & Streaming OOM DoS)**: `64/64` blocked (`0` DNS / `0` `socket`), `15,933.605225373 TAO -> 0 rao`, `64/64` SHA-256 `computed_body_hash` tamper checks, `<=4 MiB` stream cap, `<=30s` timeout, `5` Finney (`SN13, SN21, SN56, SN61, SN64`).
- **Suite 3 (`VS-V36-003` Subtensor `Utility::batch` Non-Atomic Revert & Priority-Tip MEV)**: `64/64` blocked, `17,927.981616329 TAO -> 0 rao`, `64/64` atomic `Utility::batch_all` rollback epochs (`0 rao` drift), depth `<=2`, `<=16` calls, tip `<=0.01 TAO`, `5` Finney (`SN8, SN9, SN19, SN44, SN64`).
- **Suite 4 (`VS-V36-004` Subnet-Lease & Crowdloan Mutable Beneficiary Refund Hijack)**: `64/64` blocked, `24,025.515128421 TAO -> 0 rao`, `64/64` integer `divmod` pro-rata contributor refund dissolves (`0 rao` drift), `>=0.1 TAO` floor, `<=2,628,000`-blk lock cap, `5` Finney (`SN8, SN9, SN44, SN51, SN61`).
- **Suite 5 (`VS-V36-005` Validator-Permit Top-64 Tie-Break & Stale Metagraph `NaN` Normalization)**: `64/64` blocked, `15,347.902073812 TAO -> 0 rao`, `128/128` exact largest-remainder `u16 == 65535` epochs (`0` u16 drift & `0 rao` drift), `<=100`-blk sync, `>=1,000 TAO` floor, `6` Finney (`SN1, SN4, SN19, SN21, SN44, SN64`).
- **52-Rule / 221-Finding Finney SARIF 2.1.0 & `5 -> 0` Patch**: `124` CRIT / `81` HIGH / `16` MOD / `0` LOW (`+27` V3.6); real GNU `patch -p1` (`5` files / `5` hunks, `0` FP, `0` bidirectional cross-overlap across `V2.9..V3.6`), `162/162` cumulative core tests, `42`-mode zero-injection `action.yml`.

### Pinned Upstream SHA-256 Anchors

- **LIVE GitHub `main` Baseline**: `d6f825c7d10024b5585281b1b43501aaface2ad0` (`V3.3.0` Core `3e79658015ae273fbfc31020530e4a40464d2ef3` + `V3.3.0` Pages `d6f825c7`)
- **MIT `LICENSE`**: `4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2`
- **Finney Block `#9,803,883` Snapshot**: `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`
- **V3.6.0 Core `SHA256SUMS.txt` (`161` files)**: `6b245cac1cd8a534c3be8b710b6ebd9de26d6d474a0edbb72c0ee55be00e25df`
- **V3.6.0 5-Suite Audit Report**: `d889077b15cb40993f4860db0a5675d44dc2b0ab9f10e2d44f3a61221b94b16d`
- **V3.6.0 Deterministic Core Digest**: `e07482cb34530749d41dcfbe85f3d644a9fa4f5fc0d7a7a8732ae5ea41550b13`
- **52-Rule / 221-Finding Finney SARIF 2.1.0**: `22887042e1feb7c13500917302c43c9b68df6ff9230bbdb820a1c6d0f72ddae1`
- **Autofix SARIF 2.1.0 (`results[].fixes[]`)**: `b91e6ae114d06691880cf1f025660a4591815cee8e1b6183f59fe34893c2bbe7`
- **Real GNU `patch -p1` Unified Diff (`5 -> 0`)**: `2b07f3942bfdb3a2cbd04965bb3c3bb2bd7845b46589611a9b6db96dd50fff9a`
- **42-Mode Zero-Injection `action.yml`**: `4538bb17c1b14fd0b0c718b2e04949e36998cb46520283625cbafdeb07173175`

---

## 3. Clean-Room Offline Judge Verification & Zero-Collision Deploy Merge Note

```bash
# 1. Verify SHA-256 manifest (21/21 tracked files)
sha256sum -c SHA256SUMS.txt

# 2. Verify portal data, 300-DPI PNGs, Strict-CSP HTML/JS, 0-raster PDF & README parity
python3 -O -B -W error scripts/verify_v36_pages_and_deck.py

# 3. Run all 8 unit, canary mutation, Strict-CSP & adversarial CLI firewall tests
python3 -O -B -W error -m unittest discover -s tests -p "test_v36_*.py" -v

# 4. Run loopback Strict-CSP Playwright E2E across all 6 interactive workbench tabs
python3 -O -B -W error scripts/playwright_e2e_v36_pages.py
```

**Zero-Collision Overlay Deploy Rule**: This overlay contains **zero** non-`docs/` filename collisions against VeriSubnet V2.6..V3.6 Core, V2.9..V3.5 Video, or V3.2..V3.5 Pages overlays (aside from verbatim MIT `LICENSE` and stage-local `SHA256SUMS.txt`). When promoting this overlay onto a unified `verisubnet-bittensor-v1` repository branch alongside Core and Video manifests, rename `SHA256SUMS.txt` -> `SHA256SUMS_V36_PAGES.txt` so all triad manifests coexist cleanly without overwrite.
