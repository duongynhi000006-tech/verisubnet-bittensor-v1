# VeriSubnet V3.4.0 -- Strict-CSP Pages Workbench, 10-Slide Pure-Vector Deck & 2x 300-DPI Figures

**Competition**: HackQuest 2026 Bittensor Global Hackathon ($17,000 USDC / Track 1 $11,000 USDC)
**Author**: Nguyen Quang Huy
**License**: MIT (`4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2`)
**Honest Scope**: `LOCAL_SIMULATION_BENCHMARK` anchored to read-only Finney Mainnet Block `#9,803,883` (`ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`)

---

## 1. Explicit Honesty Boundary

- `scope = LOCAL_SIMULATION_BENCHMARK`
- `live_mainnet_tao_claimed = false`
- `live_testnet_netuid_registered = false`
- `onchain_extrinsics_broadcast = false`
- `claimed_zero_days = 0`
- `fabricated_tx_hashes = 0`
- `paid_gpu_usd = 0.00`

All 16 flagship Bittensor pools and 128 StakeWeight entries are audited deterministically offline against a read-only Finney Block `#9,803,883` snapshot using exact Python integer-rao arithmetic (`0` floating-point drift).

---

## 2. Synchronized VeriSubnet V3.4.0 Core Metrics

Paired 1:1 with the **VeriSubnet V3.4.0 42-Rule / 167-Finding Core** (`130/130` cumulative core tests, `106/106` preserved V3.3 core files bit-exact):

| Surface / Metric | Verified Exact Integer-Rao Result |
| :--- | :--- |
| **Total V3.4.0 Attacks Blocked** | `320/320` (`100.00%`), `80/80` compliant controls accepted (`0` FP) |
| **Total Protected Value (`rao -> 0`)** | `367,966.153468233 TAO` (`367,966,153,468,233 rao`) -> `0 rao` (`0` drift) |
| **Suite 1 (`VS-V34-001` dTAO Liquidity Sniping)** | `64/64` blocked (`16/16` compliant `0` FP, `0` k-violations), `2,143.700000000 TAO` -> `0 rao`, `5` Finney (`SN1, SN13, SN18, SN21, SN61`) |
| **Suite 2 (`VS-V34-002` Alpha-Stake Unwinding)** | `64/64` blocked (`16/16` compliant `0` FP, `0` post-unwind k-violations), `200,159.074568662 TAO` -> `0 rao`, `4` Finney (`SN4, SN8, SN18, SN34`) |
| **Suite 3 (`VS-V34-003` Coldkey Swap 5-Day Timelock)** | `64/64` blocked (`16/16` compliant `0` FP, `0` hijacked coldkeys), `147,449.732252254 TAO` -> `0 rao`, `5` Finney (`SN3, SN4, SN8, SN18, SN34`) |
| **Suite 4 (`VS-V34-004` Weight-Set Bribery & Collusion)** | `64/64` blocked (`16/16` compliant `0` FP, L1 `5700 vs 380 bps`, cosine `9999 vs 7652 bps`), `6,938.100000000 TAO` -> `0 rao`, `4` Finney (`SN1, SN3, SN18, SN34`) |
| **Suite 5 (`VS-V34-005` Cross-Subnet Emissions)** | `64/64` blocked (`16/16` compliant `0` FP, `128/128` reconciled epochs `0` drift), `11,275.546647317 TAO` -> `0 rao`, `5` Finney (`SN13, SN18, SN19, SN21, SN61`) |
| **OASIS SARIF v2.1.0 Cumulative Matrix** | `42` rules / `167` Finney findings (`92` CRIT / `59` HIGH / `16` MOD / `0` LOW, `+23` V3.4) |
| **Pure-AST Autofix (`--emit-patch`)** | `5 -> 0` findings (`5` files / `5` hunks, GNU `patch -p1` + `py_compile` + runtime PASS, `0` FP, `0` cross-overlap across `V2.9..V3.4`) |
| **Zero-Injection Composite CI (`action.yml`)** | `34` modes (`full-v34..stress`), `100%` `env:`-only binding, `0` `${{` in bash, `24/24` bash negatives `rc=2` |

---

## 3. Cryptographic Parity Ledger (Pinned Upstream & Rendered SHA-256)

### Upstream V3.4.0 Core Anchors
- **`LICENSE` (MIT)**: `4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2`
- **`benchmarks/finney_block_9803883_live_snapshot.json`**: `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`
- **`benchmarks/verisubnet_v34_dtao_and_emissions_report.json`**: `1347cd997ec05e37cc7073273f678ddd10b58b48bc76b3d76f892d8e8e54a75f`
- **`v34_dtao_and_emissions_core_sha256` (canonical)**: `6823e0cd0fb89868487de89b344bfeb1c326b918ba5fe1e13d8f104d03e2473d`
- **`benchmarks/verisubnet_v34_finney_42rule_code_scanning.sarif.json`**: `533875fb7785dcd6c7317b92b3713851aea3d357d3a869bb8727b1d28dca8577`
- **`benchmarks/verisubnet_v34_subnet_autofix_42rule.sarif.json`**: `7ddafee581b70b23331b6b322b91fcc3f8185f5093f47418ce7140861b8de13b`
- **`benchmarks/verisubnet_v34_subnet_autofix.patch`**: `c813a64bdd715be6366484f5f5fbd1099549ffcba4671d26c4c52f2dc158a187`
- **`action.yml` (`34` modes)**: `8b215cc55ca2963de97351731f4deba3a57b0086aba35dc28cd857d235fb3e93`

### Rendered V3.4.0 Pages, Figures & Pure-Vector Deck
| Deliverable | Spec | Size (Bytes) | SHA-256 |
| :--- | :--- | ---: | :--- |
| `docs/data/v34_portal_data.json` | Pure-ASCII JSON (`28` upstream pins) | `408,545` | `d4bc4300a134f1645225aaf127440c14fa7cf9b6f93e222f5915efd50b9460ab` |
| `media/fig1_verisubnet_v34_dtao_snipe_unwind_swap_bribe_300dpi.png` | `3600x2100`, `300 DPI` (`pHYs 11811`), bit-exact in `docs/media/` | `956,486` | `52219bb15dbec758acc07103824284f708c027ff87dc555325fe202a208fb3d2` |
| `media/fig2_verisubnet_v34_emissions_42rule_sarif_and_patch_300dpi.png` | `3600x2100`, `300 DPI` (`pHYs 11811`), bit-exact in `docs/media/` | `1,025,865` | `22b2754414f9b17b23ed7efac6aaff62d250e1918114f7136deb662c757ecdda` |
| `deck/verisubnet_v34_bittensor_hackathon_deck.pdf` | `10` Slides, `1440x810 pt`, `0` embedded rasters, `5/5` `/URI`s | `444,540` | `1b91c67826b316e2e0cdaa131d9a6edd55d1415915d2e3470ca30aa2bd5ac0ee` |

---

## 4. Zero-Collision Overlay Deployment & Clean-Room Verification

When overlaying this stage onto the unified repository root containing VeriSubnet V3.4.0 Core, rename `SHA256SUMS.txt` to `SHA256SUMS_V34_PAGES.txt` so the core `SHA256SUMS.txt` remains untouched (`0` non-`LICENSE` collisions vs V3.4/V3.3/V3.2 Core and V3.1/V3.2/V3.3 150s Video stages; `0` `.github/` files; `0` external CDNs).

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/build_v34_pages_data.py --verify-only
python3 -O -B -W error scripts/verify_v34_pages_and_deck.py --out-json /tmp/verisubnet_v34_pages_audit.json
python3 -O -B -W error -m unittest discover -s tests -p "test_v34_*.py" -v
python3 -O -B -W error scripts/playwright_e2e_v34_pages.py --docs-dir docs
```
