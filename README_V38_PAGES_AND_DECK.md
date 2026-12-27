# VeriSubnet V3.8.0 -- Strict-CSP Pages Workbench, 10-Slide Pure-Vector Deck & 300-DPI Figures (60+ Rules Milestone: 62R / 277F / 112.8k TAO Protected)

**Competition**: HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` total / Track 1 `$11,000 USDC`)
**Author**: Nguyen Quang Huy | **License**: MIT (`4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2`)
**Exact Git Release State**: GitHub `main` HEAD is **LIVE** at `f1b34e70ae9378b779afd75ae21215e72e8b52c5` (`f1b34e70` -- `VeriSubnet V3.7.0` Core `f64fac62f3b5f3de3309785196b78058134e0152` + `V3.7.0` Strict-CSP Pages `f1b34e70`). **VeriSubnet V3.8.0** (Core + this Strict-CSP Pages/Deck/Figures overlay, crossing the **60+ Rules Milestone** with `62` OASIS SARIF v2.1.0 rules and `277` Finney findings) is **staged offline pending dual-gate promotion** directly atop LIVE `V3.7.0` `f1b34e70` (explicitly distinguishing staged `V3.8.0` from LIVE `main` `V3.7.0` `f1b34e70`).
**Honest Scope**: `LOCAL_SIMULATION_BENCHMARK` anchored to read-only Finney Mainnet Block `#9,803,883` (`ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`)
`live_mainnet_tao_claimed = false` | `live_testnet_netuid_registered = false` | `testnet_deployed = false` | `onchain_extrinsics_broadcast = false` | `claimed_zero_days = 0` | `fabricated_tx_hashes = 0` | **Paid GPU Spend**: `$0.00` | **Flow Credits**: `$0`

---

## 1. Synchronized VeriSubnet V3.8.0 Visual & Interactive Deliverables (60+ Rules Milestone)

This zero-collision overlay pairs 1:1 with the **VeriSubnet V3.8.0 Core** (`197` tracked files, `178/178` verbatim V2.6..V3.7 files intact, `194/194` cumulative core tests, `62`-rule / `277`-finding Finney OASIS SARIF v2.1.0, `50`-mode zero-injection `action.yml`, Day-1 `TMPDIR`/`TEMP`/`TMP` hardening, and `5 -> 0` real GNU `patch -p1` autofix), delivering:

1. **Strict-CSP 6-Tab GitHub Pages Workbench (`docs/index.html`, `docs/app.js`, `docs/data/v38_portal_data.json`)**: `default-src 'self'`, `0` CDN scripts/fonts, `0` inline JS/CSS, `0` `innerHTML`, `0` console/network errors, interactive 16-pool V3.8 threat matrix (`12` exposed / `4` clean with `SN61 RedTeam` cleanly unflagged on V3.8), `VS-V38-001..005` invariant tables, `5 -> 0` unified diff / SARIF `fixes[]` viewer, `62`-rule / `277`-finding SARIF explorer with full `V2.6..V3.8` filter pills (`filter_wrap_audit`: `overflow=0, overlaps=0`), Pure-JS RFC-6962 Merkle verifier, and exact 64-bit BigInt Yuma Consensus Lab (`Kappa = 32767` vs `32768`).
2. **Two 100% Data-Driven `3600x2100` `300-DPI` Publication Figures** (`pHYs [11811, 11811, 1]`, mirrored bit-exact at `media/` and `docs/media/`):
   - `media/fig1_verisubnet_v38_xstake_pow_dissolve_hyper_300dpi.png` (Suites 1..4: Cross-Coldkey `transfer_stake`/`swap_stake` Slippage & Conservation, `pow_register` Difficulty/Nonce-Replay/256-Bit Work-Target, `dissolve_network`/`set_subnet_locked` Timelock & Refund Conservation, Subnet Hyperparameter Poisoning `weights_version_key`/`bonds_moving_avg`/`activity_cutoff`)
   - `media/fig2_verisubnet_v38_evm_62rule_sarif_and_patch_300dpi.png` (Suite 5 Subtensor EVM `evm_withdraw`/`eth_chain_id` EIP-155 + secp256k1 Low-S + exact `10^9` `wei -> rao`, 5-Suite Block Matrix, 13-Release **60+ Rules Milestone** `62R / 277F` SARIF Progression `V2.6..V3.8`, and `5 -> 0` Static Subnet Autofix)
3. **10-Slide Pure-Vector Widescreen Pitch Deck PDF (`deck/verisubnet_v38_bittensor_hackathon_deck.pdf`)**: Exact `1440 x 810 pts`, **`0` embedded rasters** (`0` `/Subtype /Image` across raw bytes, Flate streams & `pdfimages -list`), `5/5` clickable live `/URI` links, and exact pinned V3.8 cryptographic ledger on Slide 10.

| Artifact | Path | Spec / Verification | Exact SHA-256 Digest |
|---|---|---|---|
| **V3.8 Portal Data JSON** | `docs/data/v38_portal_data.json` | Pure-ASCII deterministic JSON (`36` upstream pins) | `0a3d17e1b871bdd1dcf0a308aef3ac004de9466149a9dfb1f0d6ee34419641d4` |
| **Figure 1 (300 DPI)** | `media/fig1_verisubnet_v38_xstake_pow_dissolve_hyper_300dpi.png` | `3600x2100`, `pHYs [11811, 11811, 1]`, bit-exact `docs/media/` | `f64b2ba1b5a5d0d1391de9ffe1ca3229283e5416acf9e374735bec86c62d516d` |
| **Figure 2 (300 DPI)** | `media/fig2_verisubnet_v38_evm_62rule_sarif_and_patch_300dpi.png` | `3600x2100`, `pHYs [11811, 11811, 1]`, bit-exact `docs/media/` | `3dfb91094b2469af1eab479d94f99e39534b1a6428f7cd85f8af949f14023a48` |
| **10-Slide Pure-Vector PDF** | `deck/verisubnet_v38_bittensor_hackathon_deck.pdf` | `1440x810 pt`, `10` slides, `0` rasters, `5/5` `/URI`s | `f2e68ed994298a8a0d66e44d2b3c84d235d4e70ccc649dcdf67f568885a64fd4` |

---

## 2. Verified V3.8.0 Technical Metrics & Pinned Upstream Anchors (60+ Rules Milestone)

- **Total V3.8 Attacks Blocked**: `320/320` (`100.00%`), `80/80` compliant controls accepted (`0` FP), **`112,840.394082676 TAO`** (`112,840,394,082,676 rao`) -> `0 rao`, `0 rao` drift, `0 wei` drift, `0` bond overflow, `0` DNS/socket lookups.
- **Suite 1 (`VS-V38-001` `transfer_stake` & `swap_stake` Slippage, Origin & Conservation)**: `64/64` blocked, `24,025.515128421 TAO -> 0 rao`, `64/64` exact `0-rao` cross-subnet conservation epochs, origin coldkey sig, `<=300 bps` slippage, `>=0.1 TAO` floor, `5` Finney (`SN4, SN8, SN9, SN44, SN51`).
- **Suite 2 (`VS-V38-002` `pow_register` Difficulty, Nonce Replay & 256-Bit Work Target)**: `64/64` blocked, `19,649.786881903 TAO -> 0 rao`, `64/64` valid accepted / `64/64` forged blocked (`digest_int * difficulty < 2^256`) / `64` distinct SHA-256 nonces, `>=10^7` difficulty, `<=3/block`, `6` Finney (`SN3, SN4, SN18, SN19, SN34, SN51`).
- **Suite 3 (`VS-V38-003` `dissolve_network` & `set_subnet_locked` Timelock & Refund Conservation)**: `64/64` blocked, `26,160.974722460 TAO -> 0 rao`, `64/64` exact largest-remainder pro-rata refund epochs (`0 rao` drift), owner sig, `>=7200`-blk timelock, `>=100 TAO` deposit, `5` Finney (`SN3, SN4, SN5, SN34, SN51`).
- **Suite 4 (`VS-V38-004` Subnet Hyperparameter Poisoning: `weights_version_key`, `bonds_moving_avg`, `activity_cutoff`)**: `64/64` blocked, `17,927.981616329 TAO -> 0 rao`, `64/64` bounded u16 EMA epochs (`0` overflow), `[500000..975000]` bounds, `>=360` cutoff & cooldown, `6` Finney (`SN1, SN3, SN5, SN18, SN19, SN34`).
- **Suite 5 (`VS-V38-005` Subtensor EVM `evm_withdraw` & `eth_chain_id` EIP-155, Low-S & `wei -> rao`)**: `64/64` blocked (`0` DNS / `0` `socket`), `25,076.135733563 TAO -> 0 rao`, `64/64` high-S blocked (`1 <= s <= SECP256K1_N // 2`), `64/64` exact `10^9` `wei -> rao` (`0 wei` drift), `64/64` dust blocked, `64` distinct EIP-155 replay keys (`964` Finney / `945` Testnet), `6` Finney (`SN3, SN4, SN8, SN44, SN51, SN64`).
- **62-Rule / 277-Finding Finney SARIF 2.1.0 & `5 -> 0` Patch**: `169` CRIT / `92` HIGH / `16` MOD / `0` LOW (`+28` V3.8; `SN61 RedTeam` cleanly unflagged on all 5 V3.8 rules); real GNU `patch -p1` (`5` files / `5` hunks, `0` FP, `0` bidirectional cross-overlap across `V2.9..V3.8`), `194/194` cumulative core tests, `50`-mode zero-injection `action.yml`.

### Pinned Upstream SHA-256 Anchors

- **LIVE GitHub `main` Baseline**: `f1b34e70ae9378b779afd75ae21215e72e8b52c5` (`V3.7.0` Core `f64fac62f3b5f3de3309785196b78058134e0152` + `V3.7.0` Pages `f1b34e70`)
- **MIT `LICENSE`**: `4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2`
- **Finney Block `#9,803,883` Snapshot**: `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`
- **V3.8.0 Core `SHA256SUMS.txt` (`197` files)**: `63d9f569df95e3f04edda21a928b773122654a545d2f9a1901b15883ac554cf1`
- **V3.8.0 5-Suite Audit Report**: `31ca7339605a7f5744fe07d8342a927a8e5e03037d72761b9e1f7856d868d0ff`
- **V3.8.0 Deterministic Core Digest**: `4a5ac34f20b0113020debc613da01ec05e7df3259b32078ffcc144cbdc1aa167`
- **62-Rule / 277-Finding Finney SARIF 2.1.0**: `0d95fe417c82a5a24e4b18e17add6b4c40d8a2f371c45d9f2db9cdeab617101d`
- **Autofix SARIF 2.1.0 (`results[].fixes[]`)**: `56af121cebfcd63d411537f1e2acc94229cb37148038662ec4c17b092e61c67a`
- **Real GNU `patch -p1` Unified Diff (`5 -> 0`)**: `3b20b55ac6cd342b5e01a36e672d9fba5b769b415efd125354a70b5d76e9f08a`
- **50-Mode Zero-Injection `action.yml`**: `60f4b570c52096b012f06ca58c632840458d1e7f7a09cfac746b9a33c57b9637`

---

## 3. Clean-Room Offline Judge Verification & Zero-Collision Deploy Merge Note

```bash
# 1. Verify SHA-256 manifest (21/21 tracked files)
sha256sum -c SHA256SUMS.txt

# 2. Verify portal data, 300-DPI PNGs, Strict-CSP HTML/JS, 0-raster PDF & README parity
python3 -O -B -W error scripts/verify_v38_pages_and_deck.py

# 3. Run all 8 unit, canary mutation, Strict-CSP & adversarial CLI firewall tests
python3 -O -B -W error -m unittest discover -s tests -p "test_v38_*.py" -v

# 4. Run loopback Strict-CSP Playwright E2E across all 6 tabs + v2.6..v3.8 filter_wrap_audit
python3 -O -B -W error scripts/playwright_e2e_v38_pages.py
```

**Zero-Collision Overlay Deploy Rule**: This overlay contains **zero** non-`docs/` filename collisions against VeriSubnet V2.6..V3.8 Core, V2.9..V3.5 Video, or V3.2..V3.7 Pages overlays (aside from verbatim MIT `LICENSE` and stage-local `SHA256SUMS.txt`). When promoting this overlay onto a unified `verisubnet-bittensor-v1` repository branch alongside Core and Video manifests, pass `--rename-sums SHA256SUMS_V38_PAGES.txt` so all triad manifests coexist cleanly without overwrite.
