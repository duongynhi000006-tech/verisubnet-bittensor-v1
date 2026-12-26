# VeriSubnet V2.8.0 -- Zero-Dependency Bittensor Subnet Security Infrastructure

**HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` -- Track 1: Build a Subnet `$11,000` + Track 2: Developer Tools & Infrastructure `$3,000`)**

- **Live Strict-CSP Interactive Portal (`0` CDN)**: [`https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/`](https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/)
- **10-Slide Pure-Vector Pitch Deck PDF (`v2.8.0`, `0` Embedded Rasters)**: [`deck/verisubnet_v28_bittensor_hackathon_deck.pdf`](https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/deck/verisubnet_v28_bittensor_hackathon_deck.pdf)
- **150-Second Live Walkthrough Demo Video**: [`https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4`](https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4)
- **V2.8.0 Technical Reference (Finney Delta, MEV Replay & 14-Rule SARIF)**: [`README_V28_FINNEY_DELTA_MEV_AND_CI.md`](https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_V28_FINNEY_DELTA_MEV_AND_CI.md)
- **Zero-Injection Composite GitHub Action**: [`action.yml`](https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/action.yml)
- **License**: [MIT](LICENSE) | **Author**: Nguyen Quang Huy

---

## 1. What VeriSubnet V2.8.0 Ships (`0` PyPI Dependencies, Exact-Rao Integer Math)

1. **Multi-Block Real Finney Mainnet Delta & Reserve-Velocity Auditor (`tools/verisubnet_v28_finney_delta_and_mev_replay.py`)**:
   - Compares two verbatim read-only Opentensor Finney Mainnet RPC snapshots across **`+3,697` real blocks** (Block `#9,800,186` -> Block `#9,803,883`, `spec_version=602`, `145` total networks).
   - Tracks **`+7423.294667 TAO` (`+77 bps`)** across `16` flagship pools (`963,039.47 -> 970,462.77 TAO`), surfacing **`3` real structural risk alerts** (`0` noise across `13` quiet subnets):
     - **`VS-YUMA-009` (`SN9 iota`)**: Top-1 StakeWeight surged **`+392 bps`** (`45.12% -> 49.04%`, `HHI +121 bps`, only **`96 bps`** headroom to `50%` majority, `Nakamoto-50: 2 -> 2`).
     - **`VS-DTAO-003` (`SN18 Zeus`)**: Thin-pool TAO reserve drain **`-101 bps`** (`-82.052077 TAO`, spot `-196 bps`) on an `8,031.08 TAO` pool.
     - **`VS-DTAO-003` (`SN51 lium.io`)**: Circulating `Alpha_out/Alpha_in` overhang surged **`+1,507 bps`** (`3.02x -> 3.17x`, spot `+748 bps`).
   - Enforces a strict `urlsplit` SSRF allowlist (`entrypoint-finney.opentensor.ai:443` / `test.finney.opentensor.ai:443`, `0` redirects).
2. **Deterministic Block-Level dTAO MEV-Sandwich & Slippage-Cap Replay Engine**:
   - Replays **`256` adversarial sandwiches + `256` two-sided honest trades** across all `16` real Finney Block `#9,803,883` pools x `16` blocks x `4` policies in exact integer `rao` (`100%` `k_after >= k_before`):
     - **`P0` Unprotected**: **`4177.461524 TAO`** extracted.
     - **`P1` Depth-Adaptive Slippage Cap (`25..150 bps`)**: **`0.000000 TAO`** (`100.00%` prevented), `256/256` honest liveness.
     - **`P2` Dynamic Anti-MEV Volatility Fee**: **`98.95%`** prevented + **`7389.020449 TAO`** LP-retained fees (protects even naive `min_out=0` wallets).
     - **`P3` Combined VeriSubnet Defense (`P1 + P2 + 200-bps 8-Block TWAP`)**: **`0.000000 TAO`** MEV extracted (**`100.00%`** prevented: `75` slippage + `181` TWAP), **`1250.566885 TAO`** LP-retained fees, **`256/256` (`100.00%`)** two-sided honest liveness.
3. **Unified `14`-Rule OASIS SARIF 2.1.0 (`56` Finney Findings) & Zero-Injection Composite `action.yml`**:
   - Combines `41` Yuma + `12` dTAO + `3` new V2.8 delta findings (`16` CRITICAL / `24` HIGH / `16` MODERATE; `30 error / 26 warning`) across `14` rules (`VS-YUMA-001..006`, `VS-POI-001`, `VS-CRV3-001..003`, `VS-DTAO-001..003`, `VS-YUMA-009`), backed by `env:`-only `action.yml` (`mode: full|v28|delta|all|v27|dtao|crv3|both|sarif|stress`, `sarif-version: auto|v28|v27|v26`).
4. **Preserved V2.7 & V2.6 Foundations**:
   - `CRv3` cross-tempo weight-copying & Sybil-clique detector (`6/6` `100% P/R`, `0/6` honest FP, `val_copier_rank_11` `8433` cos vs `9998` Spearman, `3.056288 -> 0.000000 TAO`), `4`-attack dTAO AMM stress (`0`-rao leak), `64`-miner x `100`-tempo Byzantine stress (`6,400` events, `0`-rao drift), constant `O(1)` `5,568`-MAC PoI (`5.19x -> 19.40x`), and strict `KAPPA_U16=32768`.

---

## 2. Publication Figures (`300 DPI`, `3600x2100`)

![VeriSubnet V2.8.0 Finney Multi-Block Delta and 3 Structural Alerts](media/fig1_verisubnet_v28_finney_delta_and_alerts_300dpi.png)

![VeriSubnet V2.8.0 16-Subnet dTAO MEV Replay and 14-Rule SARIF](media/fig2_verisubnet_v28_mev_replay_and_14rule_sarif_300dpi.png)

---

## 3. Clean-Room Verification (`0` PyPI Dependencies)

```bash
# 1. Verify V2.8.0 Multi-Block Finney Delta, 256-Sandwich MEV Replay & 14-Rule / 56-Finding SARIF
python3 -O -B -W error tools/verisubnet_v28_finney_delta_and_mev_replay.py \
  --verify-report benchmarks/verisubnet_v28_finney_delta_mev_report.json
python3 -O -B -W error tools/verisubnet_v28_sarif_exporter.py \
  --validate-sarif benchmarks/verisubnet_v28_finney_14rule_code_scanning.sarif.json

# 2. Verify V2.8.0 Strict-CSP Portal, 300-DPI Figures & 10-Slide Pure-Vector Deck PDF
python3 -O -B -W error scripts/verify_v28_pages_and_deck.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v28_*.py" -v
```

---

## 4. Explicit Honest Deployment & Verification Scope Disclosure

- `live_testnet_netuid_registered = false`
- `live_mainnet_tao_claimed = false`
- `onchain_extrinsics_broadcast = false`
- `fabricated_tx_hashes = 0`
- `paid_gpu_usd = $0.00`
- All `56` Finney Block `#9,803,883` SARIF findings (`41` Yuma + `12` dTAO + `3` multi-block delta telemetry diagnostics) come from read-only Opentensor Finney Mainnet HTTPS JSON-RPC (`spec_version=602`) and are static structural risk assessments -- not claimed live mainnet exploits. All replays, simulations, proofs, and unit tests execute deterministically offline with zero PyPI dependencies.
