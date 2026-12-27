# VeriSubnet V4.0.0 -- Strict-CSP GitHub Pages Workbench, 10-Slide Pure-Vector Pitch Deck & 300-DPI Publication Figures (Landmark 70+ Rules Milestone)

Zero-collision companion presentation overlay achieving `1:1` cryptographic parity with **LIVE VeriSubnet v4.0.0 Core (`5dd26d20`)** for the **HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC`, Track 1 `$11,000 USDC`)** -- crossing the **Landmark 70+ Rules Milestone** (`72` OASIS SARIF v2.1.0 rules / `333` Finney Mainnet Block `#9,803,883` findings / `132,845.700230925 TAO -> 0 rao` prevented / `226/226` cumulative core tests / `58`-mode zero-injection `action.yml`).

## Release State & Live Companion Assets

- **Canonical Repository**: <https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1>
- **Current LIVE GitHub `main` HEAD**: `79a595fb10ddff50ae8489678c159a8249eff284` (`79a595fb` -- **VeriSubnet v3.9.0 Strict-CSP Pages/Deck** `HTTP 200`, atop LIVE **VeriSubnet v3.8.0 60s Showcase Video** `2d2ba9bc61730e97e1a472cda20750cfa71127b9` [`2d2ba9bc`], atop LIVE **VeriSubnet v4.0.0 Core** `5dd26d2074384a3153beb550cf7372f39accde7e` [`5dd26d20`])
- **Interactive Portal (GitHub Pages)**: <https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/> (this **V4.0.0 Pages/Deck overlay** is staged offline pending dual-gate promotion; deploy with `--rename-sums SHA256SUMS_V40_PAGES.txt` so root `SHA256SUMS.txt` stays bound to V4.0.0 Core)
- **Live Technical Demo Video (150s, HackQuest)**: <https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4>
- **Overlay Boundary**: `0` file path collisions against VeriSubnet `v2.6..v4.0` core files (`README.md`, `README_V26..V40*.md`, `action.yml`, `.github/`, `tools/`, `benchmarks/`, `fixtures/`), `v3.0..v3.5` `150s` Demo Video & `v3.8` `60s` Showcase Video companion assets, and `v3.2..v3.9` non-`docs/` Pages/Deck artifacts (verbatim MIT `LICENSE` `4955bfca...` preserved bit-for-bit).

## Honest Scope Disclosure (`LOCAL_SIMULATION_BENCHMARK`)

- **Benchmark Classification**: `LOCAL_SIMULATION_BENCHMARK`
- **Finney Mainnet Inputs**: Read-only RPC snapshot at Block `#9,803,883` (`benchmarks/finney_block_9803883_live_snapshot.json`, SHA-256 `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`) and sealed V2.6..V4.0 benchmark reports.
- **Explicit On-Chain Boundaries**: `live_mainnet_tao_claimed = false`, `live_testnet_netuid_registered = false`, `testnet_deployed = false`, `onchain_extrinsics_broadcast = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`, `paid_gpu_usd = 0.0` (`$0.00` paid GPU, `0` Flow credits, `0` external CDN requests, `0` socket/DNS lookups).

## Headline V4.0.0 Telemetry (Exact Integer Rao)

| Surface | Rule ID | Measured Proof | Finney Block `#9,803,883` Alerts |
| --- | --- | --- | --- |
| Suite 1: `pallet_subtensor::burn_alpha` Conservation | `VS-V40-001` (`CRIT 9.6`, `CWE-682`) | `64/64` blocked (`16/16` ok, `0` FP) | `28,210.652700258 TAO` (`28,210,652,700,258 rao`) -> `0 rao`, `64/64` `0`-rao supply epochs (`6` SNs: `SN4, 8, 9, 44, 51, 64`) |
| Suite 2: `pallet_commitments::set_commitment` | `VS-V40-002` (`CRIT 9.5`, `CWE-400`) | `64/64` blocked (`16/16` ok, `0` FP) | `24,103.142793434 TAO` (`24,103,142,793,434 rao`) -> `0 rao`, `64/64` `<=128B` MaxSpace & `64` SHA-256 digests (`6` SNs: `SN3, 4, 8, 9, 34, 51`) |
| Suite 3: `admin_freeze_window` Tempo Lock | `VS-V40-003` (`CRIT 9.5`, `CWE-362`) | `64/64` blocked (`16/16` ok, `0` FP) | `26,848.704519476 TAO` (`26,848,704,519,476 rao`) -> `0 rao`, `64/64` 0-window, tempo front-run & nested-batch blocks (`5` SNs: `SN3, 4, 5, 34, 51`) |
| Suite 4: `pallet_safe_mode` & `pallet_tx_pause` | `VS-V40-004` (`CRIT 9.6`, `CWE-284`) | `64/64` blocked (`16/16` ok, `0` FP) | `31,145.169666953 TAO` (`31,145,169,666,953 rao`) -> `0 rao`, `64/64` duration, escape-hatch & rolling-pause blocks (`5` SNs: `SN3, 4, 8, 51, 64`) |
| Suite 5: `pallet_subtensor::root_register` SN0 | `VS-V40-005` (`HIGH 8.9`, `CWE-285`) | `64/64` blocked (`16/16` ok, `0` FP) | `22,538.030550804 TAO` (`22,538,030,550,804 rao`) -> `0 rao`, `64/64` floor, lowest-stake eviction & 1-slot Sybil blocks (`6` SNs: `SN1, 3, 18, 19, 21, 34`) |
| **Cumulative V4.0 Total** | **`72` Rules / `333` Findings** | **`320/320` blocked (`80/80` ok, `0` FP)** | **`132,845.700230925 TAO` (`132,845,700,230,925 rao`) -> `0 rao`** (`213` CRIT / `104` HIGH / `16` MOD / `0` LOW; **`SN61 RedTeam` cleanly unflagged on V4.0**) |
| Pure-AST V4.0 Static Autofix | `5` Files / `5` Hunks | **`5 -> 0` findings** (`patch -p1 rc=0`) | `5/5` `py_compile` + runtime PASS, `0` FP on `safe_subnet_v40`, `0` bidirectional cross-overlap across `v29..v39` |
| Cumulative Core & CI Gate | `226/226` Core Tests | `214/214` sealed files preserved | `58`-mode zero-injection `action.yml` (`0` `${{` in `run:`, `27/27` bash negs `rc=2`) |

## Pinned Cryptographic Artifact Ledger (SHA-256)

| Artifact | SHA-256 Digest |
| --- | --- |
| `LICENSE` (MIT, verbatim) | `4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2` |
| `benchmarks/finney_block_9803883_live_snapshot.json` | `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972` |
| `benchmarks/verisubnet_v40_burnalpha_commit_freeze_safemode_rootreg_report.json` | `755c006a6f446d9148ad377cb22bda474339ea190e38f920144973c29a107ff8` |
| `v40_burnalpha_commit_freeze_safemode_rootreg_core_sha256` (recomputed) | `29fea64ea4a88b5568cb4ad63ac4f049234be61e48f4210cd22f26124730e2fe` |
| `benchmarks/verisubnet_v40_finney_72rule_code_scanning.sarif.json` | `329678232f30b760ec127c5f67785cb2bc88e114dceabfb2181f0cba222b3dbf` |
| `benchmarks/verisubnet_v40_subnet_autofix_72rule.sarif.json` | `3bb4ffb0a2c13379fb3f72f88ccbcb29c38f8e26009720f6e87c0507d94bac13` |
| `benchmarks/verisubnet_v40_subnet_autofix.patch` | `6bdf70b90440c2fce3548954ff41c58272bf609e1b19f5a27c0ed3dc53712efe` |
| `action.yml` (`58`-mode zero-injection CI gate) | `c00b3945faf82067f7356ef6eb1d60243b6f49a5ef54d0b00a61a597972b2911` |
| `README_V40_BURNALPHA_COMMIT_FREEZE_SAFEMODE_ROOTREG.md` | `0969c172e8189c82c18f26db667c5839ea4a4ce00f48ecce78999e5e822d3e56` |
| `docs/data/v40_portal_data.json` | `15dca39462c23f0f9831f4b33fa59f9ee9d55d381f3b5cdbd4676ed5e3ba1f82` |
| `media/fig1_verisubnet_v40_burnalpha_commit_freeze_safemode_300dpi.png` (`== docs/media/`) | `26211d890014215efe6b6888d58a4b280784712505342e194a38dc7b597015eb` |
| `media/fig2_verisubnet_v40_rootreg_72rule_sarif_and_patch_300dpi.png` (`== docs/media/`) | `648749c9141c5ca6aea62167cf9c23883c207d813f121cba06d60b3037c08d4e` |
| `deck/verisubnet_v40_bittensor_hackathon_deck.pdf` (`10` slides, `0` rasters, `5/5` `/URI`s) | `1899e342b015d461aebcc128a4ad68948773f3368130651c70ad3dae15b8ce52` |

## Clean-Room Offline Judge Verification & Safe Deployment

```bash
# 1. Verify full SHA-256 manifest
sha256sum -c SHA256SUMS.txt

# 2. Verify data bundle, 0 collisions, 300-DPI PNG mirrors, Strict-CSP HTML/JS & 0-raster PDF
python3 -O -B -W error scripts/verify_v40_pages_and_deck.py

# 3. Run unit tests + canary mutation + 100+ adversarial CLI, paid-GPU & TMPDIR firewall tests
python3 -O -B -W error -m unittest discover -s tests -p "test_v40_*.py" -v

# 4. Run airgapped Strict-CSP Chromium Playwright E2E (0/0/0/0 errors, 18-pill wrap audit)
python3 -O -B -W error scripts/playwright_e2e_v40_pages.py --docs-dir docs
```

When promoting this overlay into `duongynhi000006-tech/verisubnet-bittensor-v1` `main`, pass `--rename-sums SHA256SUMS_V40_PAGES.txt` so root `SHA256SUMS.txt` remains pinned to VeriSubnet v4.0.0 Core (`5dd26d20`) and all prior `SHA256SUMS_V3*_PAGES.txt` / `SHA256SUMS_V38_60S_VIDEO.txt` manifests remain untouched.
