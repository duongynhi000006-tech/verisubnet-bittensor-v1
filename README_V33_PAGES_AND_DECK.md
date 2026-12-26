# VeriSubnet V3.3.0 -- Strict-CSP Interactive Workbench, 10-Slide Pure-Vector Deck & 300-DPI Figures

Companion publication, Strict-CSP GitHub Pages workbench, 10-slide pure-vector (`0` embedded rasters) PDF pitch deck, and 300-DPI publication figures for **VeriSubnet V3.3.0** (`HackQuest 2026 Bittensor Global Hackathon`, `$17,000 USDC` / Track 1 `$11,000 USDC`), upgrading the live deployed V3.2.0 Pages base (`d84eb3d4e0afa41f387f6701fc7111d777daccdb`) in strict 1:1 parity with the **VeriSubnet V3.3.0 Core** (`37` OASIS SARIF v2.1.0 rules / `144` Finney Block `#9,803,883` findings / `187,525.100784698 TAO -> 0 rao` / `114/114` cumulative core tests).

## Live Hackathon Links

- **Live Strict-CSP GitHub Pages Portal**: <https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/>
- **Live Yuma & SARIF Scanner**: <https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/yuma-scanner.html#sarif>
- **Canonical GitHub Repository**: <https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1>
- **10-Slide Pure-Vector Pitch Deck PDF**: <https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/deck/verisubnet_v33_bittensor_hackathon_deck.pdf>
- **150s HackQuest Technical Demo Video (MP4)**: <https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4>
- **VeriSubnet V3.3.0 Core Technical Spec**: <https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_V33_CRV3_SENATE_PROXY_AND_WCOPY.md>
- **Zero-Injection Composite GitHub Action**: <https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/action.yml>

## Explicit Honest Deployment Scope (`LOCAL_SIMULATION_BENCHMARK`)

- **Benchmark Classification**: `LOCAL_SIMULATION_BENCHMARK`
- **Finney Mainnet Anchor**: Read-only RPC snapshot at Block `#9,803,883` (`ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`) and 128-subnet StakeWeight census audited locally in exact integer rao (`0` floating-point accounting drift).
- **On-Chain Claims**: `live_mainnet_tao_claimed = false`, `live_testnet_netuid_registered = false`, `onchain_extrinsics_broadcast = false`, `fabricated_tx_hashes = 0`, `paid_gpu_usd = 0.0`.
- **Overlay Collision Safety**: Zero file path collisions against VeriSubnet V3.3.0/V3.2.0 core files (`README.md`, `action.yml`, `tools/`, `benchmarks/`, `fixtures/`, `README_V26..V33_*.md`), V3.0/V3.1/V3.2 150s demo video overlay files, or V3.2 non-`docs/` root/media/deck/script/test files. When deploying into the canonical live repository, rename this overlay manifest to `SHA256SUMS_V33_PAGES.txt` so root `SHA256SUMS.txt` remains owned by Core.

## V3.3.0 Headline Proof & Telemetry Summary

| Verification Surface | Metric | Verified V3.3.0 Result |
| --- | --- | --- |
| Suite 1 CRv3 / Drand Timelock (`VS-V33-001`) | Weight Capture / Drift / Blocked / Finney | `7,324.037500000 TAO` (`7,324,037,500,000 rao`) -> `0 rao` / `0 rao` (`64` rounds) / `64/64` (`16/16` ok, `0` FP) / `4` (`SN1, SN3, SN18, SN19`) |
| Suite 2 Senate / Triumvirate Veto (`VS-V33-002`) | Treasury Diversion / Invalid Exec / Blocked / Finney | `29,031.745202236 TAO` (`29,031,745,202,236 rao`) -> `0 rao` / `0` / `64/64` (`16/16` ok, `0` FP) / `5` (`SN1, SN3, SN5, SN18, SN34`) |
| Suite 3 Coldkey Proxy / Multisig (`VS-V33-003`) | Proxy Drain / Unrevoked / Blocked / Finney | `143,721.655139037 TAO` (`143,721,655,139,037 rao`) -> `0 rao` / `0` / `64/64` (`16/16` ok, `0` FP) / `5` (`SN8, SN34, SN51, SN61, SN64`) |
| Suite 4 Liquid-Alpha Weight-Copy (`VS-V33-004`) | Siphon / Cosine (`math.isqrt`) / Drift / Blocked / Finney | `4,535.778000000 TAO` (`4,535,778,000,000 rao`) -> `0 rao` / `9999` vs `7247` bps / `0 rao` (`64` epochs) / `64/64` (`16/16` ok, `0` FP) / `4` (`SN1, SN4, SN21, SN64`) |
| Suite 5 Dynamic Emission Dust (`VS-V33-005`) | Dust+Phantom Drift / Reconciled / Blocked / Finney | `2,911.884943425 TAO` (`2,911,884,943,425 rao`) -> `0 rao` / `128/128` (`0 rao`) / `64/64` (`16/16` ok, `0` FP) / `4` (`SN9, SN44, SN51, SN61`) |
| Cross-Suite Total (Suites 1..5) | Total Protected / Blocked / Finney Matrix | `187,525.100784698 TAO` (`187,525,100,784,698 rao`) -> `0 rao` / `320/320` (`80/80` compliant, `0` FP) / `14` exposed + `2` clean pools (`22` V3.3 alerts) |
| Unified OASIS SARIF v2.1.0 | Rules / Total Finney Findings | `37` rules / `144` findings (`78` CRITICAL, `50` HIGH, `16` MODERATE, `0` LOW; `+22` V3.3 atop `122` V3.2) |
| Static V3.3 Subnet Autofix (`--emit-patch`) | Before -> After / Diff / Cross-Overlap | `5 -> 0` findings via real GNU `patch -p1` (`5` files / `5` hunks, `5/5` `py_compile` + runtime PASS, `0` FP on `safe_subnet_v33`, `0` bidirectional cross-overlap `v29..v33`) |
| Composite GitHub Action (`action.yml`) | Modes / Injection / Core Suite | `30` backward-compatible modes (`full-v33..stress`), `0` `${{` in `run:`, `24/24` bash negatives `rc=2`, `114/114` cumulative core tests (`88/88` preserved files) |
| Strict-CSP Interactive Workbench (`docs/`) | Security & E2E | `6` interactive tabs, `0` CDN, `0` inline JS/CSS, `0` `innerHTML`, pure-JS RFC-6962 verifier & BigInt Yuma Lab (`0` console/page/failed/external errors) |
| 10-Slide Pure-Vector Deck PDF (`deck/`) | Geometry & Rasters | `10` pages, `1440 x 810 pts` (`16:9`), `0` embedded rasters (`pdfimages -list` = `0`), `5/5` clickable live `/URI` annotations |
| 300-DPI Publication Figures (`media/` & `docs/media/`) | Resolution & Mirroring | `2x` `3600 x 2100 px`, `pHYs = [11811, 11811, 1]` (`300 DPI`), bit-exact `media/ == docs/media/` |

## Pinned Cryptographic Artifact Ledger (SHA-256)

### Upstream VeriSubnet V3.3.0 Core & Finney Anchors

| Artifact | SHA-256 Digest |
| --- | --- |
| `LICENSE` (MIT, Verbatim) | `4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2` |
| `benchmarks/finney_block_9803883_live_snapshot.json` | `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972` |
| `benchmarks/verisubnet_v33_crv3_senate_proxy_wcopy_report.json` | `8784fee269fbe8c089f9e254dd294ed897f0a9bedd9258a90f2a8a38cef0d49f` |
| `v33_crv3_senate_proxy_wcopy_core_sha256` (Canonical Core) | `896c57462e8f6635b8a4fb9b741d57dc7e858c491a1d2bb4654ef84e3f6fb1b2` |
| `benchmarks/verisubnet_v33_finney_37rule_code_scanning.sarif.json` | `d3a6e7bd26cefac0afd18600d5ef84a297b1db534d294254db9451c8ffe0c9ad` |
| `benchmarks/verisubnet_v33_subnet_autofix_37rule.sarif.json` | `99c735a2af5aae19561e1e0d23babefa3f58c4aaed65d7244b25107c47db9e42` |
| `benchmarks/verisubnet_v33_subnet_autofix.patch` | `7674d7b90a55283c056feb054ffdb218a40365cac64322afdc220ec2ea0e2f87` |
| `action.yml` (30-Mode Zero-Injection CI Gate) | `ecaacf5b63a1f35d362e1ce273726a0bd1ff11b77b6f4866cfd6465aab955745` |
| `README_V33_CRV3_SENATE_PROXY_AND_WCOPY.md` | `fa12de3eda4fe18664d7ca0ecf5247415fcff546cb6b4d1ecc5bc72a7cf04ef0` |
| `SHA256SUMS.txt` (V3.3 Core Manifest Anchor) | `941eebd2f52d97d74902f916bc13cc752974a41eb6b016b27ce9c119b85c12f8` |

### Generated VeriSubnet V3.3.0 Pages, Figures & 10-Slide Deck Digests

| Generated Artifact | Size | SHA-256 Digest |
| --- | --- | --- |
| `docs/data/v33_portal_data.json` | `360,913 B` | `053117083f43e9b2c921942e13ea08064f2c26f712120242e764c5ddad874025` |
| `media/fig1_verisubnet_v33_crv3_senate_proxy_wcopy_300dpi.png` (+ `docs/media/` mirror) | `947,707 B` | `c0193ab5b5734a1d32cb3fe751219b6fa6e85d606bd24da7226302abdc33b65f` |
| `media/fig2_verisubnet_v33_dust_37rule_sarif_and_patch_300dpi.png` (+ `docs/media/` mirror) | `986,072 B` | `83e34ccbaf789d52976f03e3a374862a9f38872b12f6f1bee7ab94e45057cd63` |
| `deck/verisubnet_v33_bittensor_hackathon_deck.pdf` | `446,197 B` | `67b25d468118a9fc0ca0a177a844aa2632ef58f3d5b20ff712119b05addc2869` |

## Offline Clean-Room Judge Verification

```bash
# 1. Verify bit-exact overlay manifest (21 files)
sha256sum -c SHA256SUMS.txt

# 2. Verify V3.3 portal data bundle (26 upstream SHA-256 pins + exact integer rao invariants)
python3 -O -B -W error scripts/build_v33_pages_data.py --verify-only

# 3. Run full clean-room verifier (zero collisions, 7/7 verbatim assets, Strict-CSP, 300-DPI PNGs, 0-raster PDF, README parity)
python3 -O -B -W error scripts/verify_v33_pages_and_deck.py

# 4. Run 8/8 unit, canary mutation, Strict-CSP & 49+ adversarial CLI firewall tests
python3 -O -B -W error -m unittest discover -s tests -p "test_v33_*.py" -v

# 5. Run live Strict-CSP airgapped Playwright E2E across all 6 interactive workbench tabs
python3 -O -B -W error scripts/playwright_e2e_v33_pages.py
```

## License

Released under the **MIT License** (`LICENSE`, SHA-256 `4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2`). Author: **Nguyen Quang Huy**.
