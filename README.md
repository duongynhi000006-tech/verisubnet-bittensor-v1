# VeriSubnet V2.7.0 -- Zero-Dependency Bittensor Subnet Security Infrastructure

**HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` -- Track 1: Build a Subnet `$11,000` + Track 2: Developer Tools & Infrastructure `$3,000`)**

- **Live Strict-CSP Interactive Portal (`0` CDN)**: [`https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/`](https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/)
- **10-Slide Pure-Vector Pitch Deck PDF (`v2.7.0`)**: [`deck/verisubnet_v27_bittensor_hackathon_deck.pdf`](https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/deck/verisubnet_v27_bittensor_hackathon_deck.pdf)
- **150-Second Live Walkthrough Demo Video**: [`https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4`](https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4)
- **V2.7.0 Technical Reference (dTAO AMM, CRv3 & 12-Rule SARIF)**: [`README_V27_DTAO_CRV3_AND_CI.md`](https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_V27_DTAO_CRV3_AND_CI.md)
- **Zero-Injection Composite GitHub Action**: [`action.yml`](https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/action.yml)
- **License**: [MIT](LICENSE) | **Author**: Nguyen Quang Huy

---

## 1. What VeriSubnet V2.7.0 Ships (`0` PyPI Dependencies, Exact-Rao Integer Math)

1. **Dynamic-TAO (`dTAO`) Alpha-Pool AMM Invariant & Finney Block `#9,800,186` 16-Subnet Auditor (`tools/verisubnet_v27_dtao_amm_auditor.py`)**:
   - Defeats all `4` simultaneous AMM attacks in exact `rao` (`10^9`) integer floor arithmetic (`0` floating-point drift): **`1,000/1,000`** dust swaps monotonic in `k` and `isqrt(k)` (`0` rao leaked vs `500/500` naive-ceil breaches), **`100/100`** sandwich MEV blocked (**`0.000000 TAO`** vs `5,993.617102 TAO` / `10.80%` extra victim slippage), **`100/100`** `28%`-cartel alpha dumps defeated (**`0.000000 TAO`** vs `279.626617 TAO`, `0`-rao drift), and **`100/100`** whale flash-unstakes (`33.33%` drain / `-55.55%` price crash) halted by a `500 bps` circuit breaker.
   - Audits **`963,039.500856 TAO`** across **`16` real Opentensor Finney subnets** (`Block #9,800,186`, `0xc4dedf0f...`), surfacing **`12` real structural liquidity/reserve-drain diagnostics** (`5` `VS-DTAO-001` HIGH + `7` `VS-DTAO-002` CRITICAL, including `SN8 Vanta 41.51%` top-1 drain, `SN21 AdTAO 36.59%` 1k-TAO impact, `SN51 lium.io 3.02x` alpha overhang).
2. **Commit-Reveal v3 (`CRv3`) Cross-Tempo Weight-Copying & Sybil-Cartel Detector (`tools/verisubnet_v27_crv3_collusion_detector.py`)**:
   - Exact `math.isqrt` Cosine + exact `2x`-integer tie-averaged Spearman Rank Correlation across `64` miners x `40` tempos x `12` validators catches **`6/6` adversarial validators (`100.00%` Precision, `100.00%` Recall, `0/6` Honest FP)**: `3/3` lag-0 Sybil clique (`VS-CRV3-003`, `24%` stake, `cos/rho=9999`), lag-1 & lag-2 copiers (`VS-CRV3-002`), AND nonlinear rank-rescaled **`val_copier_rank_11`** (evades cosine at `cos=8433 < 9200`, caught by exact Spearman `rho=9998`, `+3856` bps margin).
   - Cuts 40-tempo attacker dividend capture from **`3.056288 TAO` -> `0.000000 TAO`** (`16.400000 TAO` honest validator dividends + `16.400000 TAO` honest miner emissions, `0`-rao conservation drift).
3. **Unified `12`-Rule OASIS SARIF 2.1.0 (`53` Finney Results) & Zero-Injection Composite `action.yml`**:
   - Combines `41` Finney Yuma consensus findings + `12` Finney dTAO AMM findings (`16` CRITICAL / `21` HIGH / `16` MODERATE; `27 error / 26 warning`) under `12` rules (`VS-YUMA-001..006`, `VS-POI-001`, `VS-CRV3-001..003`, `VS-DTAO-001..002`), driven by `env:`-only `action.yml` (`mode: all|v27|dtao|crv3|both|sarif|stress`, `0` shell injection, `26/26` adversarial negatives `rc=2`).
4. **Preserved V2.6 / V2.5 Foundations**:
   - `64`-miner x `100`-tempo Byzantine stress (`6,400` events, `0.000000 TAO` cartel drain, `272B` SCALE `100/100`, `100`-leaf RFC-6962 Merkle proofs), constant `O(1)` `5,568`-MAC PoI (`5.19x -> 10.42x -> 19.40x`), strict `KAPPA_U16=32768` 50%-tie fix, and live multi-node loopback HTTP E2E protocol.

---

## 2. Publication Figures (`300 DPI`, `3600x2100`)

![VeriSubnet V2.7.0 dTAO AMM Stress and Finney 16-Subnet Audit](media/fig1_verisubnet_v27_dtao_amm_and_finney16_300dpi.png)

![VeriSubnet V2.7.0 CRv3 Collusion Detector and 12-Rule Finney SARIF](media/fig2_verisubnet_v27_crv3_collusion_and_12rule_sarif_300dpi.png)

---

## 3. Clean-Room Verification (`0` PyPI Dependencies)

```bash
# 1. Verify V2.7.0 dTAO AMM, CRv3 Collusion, and 12-Rule / 53-Result Finney SARIF
python3 -O -B -W error tools/verisubnet_v27_dtao_amm_auditor.py \
  --verify-report benchmarks/verisubnet_v27_dtao_amm_audit_report.json
python3 -O -B -W error tools/verisubnet_v27_crv3_collusion_detector.py \
  --verify-report benchmarks/verisubnet_v27_crv3_collusion_report.json
python3 -O -B -W error tools/verisubnet_v27_sarif_exporter.py \
  --validate-sarif benchmarks/verisubnet_v27_finney_12rule_code_scanning.sarif.json

# 2. Run all 26 core V2.6 + V2.7 unit tests and V2.7 Pages/Deck verifier
python3 -O -B -W error -m unittest discover -s tests -p "test_verisubnet_v2*.py" -v
python3 -O -B -W error scripts/verify_v27_pages_and_deck.py
```

---

## 4. Explicit Honest Deployment & Verification Scope Disclosure

- `live_testnet_netuid_registered = false`
- `live_mainnet_tao_claimed = false`
- `onchain_extrinsics_broadcast = false`
- `fabricated_tx_hashes = 0`
- `paid_gpu_usd = $0.00`
- All `53` Finney Block `#9,800,186` SARIF findings (`41` Yuma + `12` dTAO liquidity/reserve-drain diagnostics across `963,039.500856 TAO`) are read-only RPC static structural risk assessments -- not claimed live mainnet exploits. All simulations, proofs, and unit tests execute deterministically offline with zero PyPI dependencies.
