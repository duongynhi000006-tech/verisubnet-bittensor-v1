# VeriSubnet V2.7 -- Dynamic-TAO (dTAO) Alpha-Pool AMM Invariant Auditor, CRv3 Cross-Tempo Weight-Copying & Sybil-Cartel Collusion Detector, 12-Rule OASIS SARIF 2.1.0 & Zero-Injection GitHub Action

- **Hackathon**: HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` Pool | Track 1: Build a Subnet `$11,000 USDC` + Track 2: Developer Tools & Infrastructure `$3,000 USDC`)
- **Public Repository**: `https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1`
- **Live `$0` Interactive GitHub Pages Workbench**: `https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/`
- **Live 10-Slide Pitch Deck PDF**: [`deck/verisubnet_v26_hackquest_pitch_deck.pdf`](deck/verisubnet_v26_hackquest_pitch_deck.pdf) (companion spec in [`README_V26_PAGES_AND_DECK.md`](README_V26_PAGES_AND_DECK.md))
- **Live 150s Product Demo Video (HackQuest)**: `https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4` (companion notes in [`README_V26_DEMO_VIDEO.md`](README_V26_DEMO_VIDEO.md))
- **Preserved V2.6 Stress & CI Companion**: [`README_V26_STRESS_AND_CI.md`](README_V26_STRESS_AND_CI.md) (`7/7` V2.6 modules, benchmarks, Finney SARIF, and `12/12` tests preserved verbatim bit-exact)
- **Runtime**: 100% Python 3.10+ standard library (`0` third-party PyPI packages, `0` GPU runtime required, `$0.00` paid GPU spend)
- **Author**: Nguyen Quang Huy | **License**: [MIT](LICENSE)

---

## 1. Honest Deployment & Verification Scope Disclosure

- **`local_deterministic_v27_dtao_and_crv3_verified`**: **`true`** (all dTAO AMM constant-product swaps, sandwich MEV simulations, 100-tempo emission-drain tests, 64-miner x 40-tempo x 12-validator CRv3 collusion matrices, and 12-rule OASIS SARIF 2.1.0 exports execute 100% deterministically in exact integer/fixed-point arithmetic offline).
- **`real_finney_block_9800186_read_only_rpc_audited`**: **`true`** (all 16 flagship Bittensor subnet dTAO pool reserves -- `subnet_tao_pool_rao`, `subnet_alpha_in_rao`, `subnet_alpha_out_rao`, and `top_validators[0].direct_alpha_stake_rao` -- come verbatim from read-only HTTPS JSON-RPC reads of Opentensor Finney Mainnet Block `#9,800,186`, hash `0xc4dedf0fe90244507f3e0156d1642da21bdcbd216608b58479e49395e89e3296`).
- **`live_testnet_netuid_registered`**: **`false`** (on-chain Bittensor Testnet NetUID registration awaits free `testTAO`).
- **`live_mainnet_tao_claimed`**: **`false`** (`0` mainnet TAO claims).
- **`onchain_extrinsics_broadcast`**: **`false`** (`0` extrinsics broadcast during benchmark or CI execution).
- **`fabricated_tx_hashes`**: **`0`** (`0` synthetic transaction or block hashes).
- **`paid_gpu_usd`**: **`0.00`** (`0` GPU runtime required).

---

## 2. Dynamic-TAO (dTAO) Alpha-Pool AMM Invariant & Emission-Drain Auditor (`tools/verisubnet_v27_dtao_amm_auditor.py`)

Committed deterministic report: [`benchmarks/verisubnet_v27_dtao_amm_audit_report.json`](benchmarks/verisubnet_v27_dtao_amm_audit_report.json) (`deterministic_core_sha256`: `65b21056e072ef62906f0f4dad4fbaca5ee9ede1bbedab30c6e4dfa1881be617`, bit-exact between standalone `--run-bench` and live `--audit-finney artifacts/live_opentensor_yuma_audit_snapshot.json`).

### A. 4 Simultaneous dTAO AMM & Emission-Drain Stress Results (Exact Integer `rao` Math)

| dTAO Attack Vector | Adversarial Pressure | VeriSubnet V2.7 Defense | Measured Outcome |
| :--- | :--- | :--- | :--- |
| **1. Dust-Swap Rounding Drain (`1,000` Trades)** | `1,000` alternating dust swaps (`1..997 rao`) probing constant-product `k = tau_in * alpha_in` | Exact floor-output swaps (`alpha_out = (dtau * alpha_in) // (tau_in + dtau)`) vs naive ceiling swap | Exact AMM: **`1,000/1,000` `k` & `isqrt(k)` monotonic (`0` rao leaked)** vs naive ceil: **`500/500` buy trades breach `k`** |
| **2. Sandwich MEV Front-Run / Back-Run (`100` Tempos)** | `450..600 TAO` front-run + `400..800 TAO` victim stake + immediate unwind on `10,000 TAO` pool | Caller `min_alpha_out` slippage floor (`<= 150 bps`) + per-block price-impact circuit breaker (`<= 200 bps`) | Unprotected extracts **`5,993.617102 TAO`** (`10.80%` max extra slippage) vs Protected: **`100/100` blocked, `0.000000 TAO` profit** |
| **3. `28%`-Cartel Alpha Emission Dump (`100` Tempos)** | `28%`-stake cartel mints Alpha emissions every tempo and dumps immediately into AMM pool | Strict `KAPPA_U16=32768` + `O(1)` PoI slashes cartel emission to `0` rao before minting | Unprotected drains **`279.626617 TAO`** from honest LPs vs Protected: **`0` cartel Alpha, `0.000000 TAO` drain, `0`-rao drift** |
| **4. Whale Flash-Unstake Shock (`100` Blocks)** | Single whale dumps `50%` of `Alpha_in` in one block (`33.33%` TAO drain, `-55.55%` spot crash) | Per-block `500 bps` (`5.00%`) reserve-drain circuit breaker | **`100/100` (`100.0%`) flash drains blocked**, single-block drain capped `<= 500 bps` |

### B. Real Finney Mainnet Block `#9,800,186` 16-Subnet dTAO Alpha-Pool Findings (`12` Findings: `5` HIGH `VS-DTAO-001` + `7` CRITICAL `VS-DTAO-002`)

Auditing exact real on-chain Finney Block `#9,800,186` reserves (`963,039.500856 TAO` across `16` flagship subnets) surfaces real structural dTAO AMM liquidity and unstake-concentration risks:

| Subnet (Finney `#9,800,186`) | `TAO_in` Pool | `Alpha_out / Alpha_in` | `1,000-TAO` Price Impact | Unprotected `500-TAO` Sandwich | Top-1 Validator Unstake TAO Drain | Triggered V2.7 Rules |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `SN1` (`Apex`) | `19,816.49 TAO` | `0.65x` | **`10.34%`** | `49.77 TAO` | `9.36%` | `VS-DTAO-001` |
| `SN4` (`Targon`) | `128,430.28 TAO` | `1.50x` | `1.56%` | `7.77 TAO` | **`30.58%` (`39,279.93 TAO`, `-51.81%` price)** | `VS-DTAO-002` |
| `SN8` (`Vanta`) | `95,105.20 TAO` | `1.71x` | `2.11%` | `10.49 TAO` | **`41.51%` (`39,479.70 TAO`, `-65.79%` price)** | `VS-DTAO-002` |
| `SN9` (`iota`) | `54,343.65 TAO` | **`2.03x`** | `3.71%` | `18.31 TAO` | `5.08%` | `VS-DTAO-002` |
| `SN13` (`Data Universe`) | `15,326.11 TAO` | `0.76x` | **`13.47%`** | `64.06 TAO` | `8.50%` | `VS-DTAO-001` |
| `SN18` (`Zeus`) | **`8,113.13 TAO`** | `1.01x` | **`26.17%`** | `118.67 TAO` | **`27.11%` (`2,199.76 TAO`, `-46.87%` price)** | `VS-DTAO-001`, `VS-DTAO-002` |
| `SN21` (`AdTAO`) | **`5,925.82 TAO`** | `1.33x` | **`36.59%`** | `159.74 TAO` | `17.48%` | `VS-DTAO-001` |
| `SN34` (`Yugos`) | `33,296.42 TAO` | `0.99x` | `6.09%` | `29.78 TAO` | **`35.54%` (`11,836.33 TAO`, `-58.45%` price)** | `VS-DTAO-002` |
| `SN51` (`lium.io`) | `186,675.20 TAO` | **`3.02x`** | `1.07%` | `5.35 TAO` | `0.50%` | `VS-DTAO-002` |
| `SN61` (`RedTeam`) | **`8,825.99 TAO`** | **`2.17x`** | **`23.94%`** | `109.47 TAO` | `0.00%` | `VS-DTAO-001`, `VS-DTAO-002` |

*(Candid Audit Note: These Finney Block `#9,800,186` metrics quantify static constant-product AMM liquidity depth and single-holder unstake concentration from read-only public chain state -- not claimed protocol exploits.)*

---

## 3. Commit-Reveal v3 (CRv3) Cross-Tempo Weight-Copying & Sybil-Cartel Collusion Detector (`tools/verisubnet_v27_crv3_collusion_detector.py`)

Commit-Reveal v3 prevents *same-tempo* (`lag = 0`) weight front-running, but cannot alone stop *cross-tempo* (`lag = 1..3`) delayed free-riding or synchronized Sybil-cartel self-voting. `verisubnet_v27_crv3_collusion_detector.py` computes exact integer pairwise Cosine Similarity (`math.isqrt`) and exact `2x`-integer tie-averaged Spearman Rank Correlation across multi-tempo weight tensors `W[t][v][m]`, detecting both lag-0 Sybil cliques and asymmetric lead-lag copiers (`sim(B[t], A[t-lag]) - sim(A[t], B[t-lag]) >= 1000 bps`).

Committed deterministic report: [`benchmarks/verisubnet_v27_crv3_collusion_report.json`](benchmarks/verisubnet_v27_crv3_collusion_report.json) (`deterministic_core_sha256`: `3a81445991032edf039c618d93e37ebbf2dbb5810d7451ed155cfb47fb45347c`).

| Validator Cohort (`64` Miners x `40` Tempos x `12` Validators) | Strategy | Detector Signal (Exact `bps`) | Outcome |
| :--- | :--- | :--- | :--- |
| **`val_honest_00..05`** (`6` Honest PoI Validators, `56%` stake) | Independent stochastic PoI scoring | Symmetric lag margins `~0 bps`, dispersed honest miners | **`0 / 6` False Positives (`100.00%` Precision)** |
| **`val_sybil_cartel_06..08`** (`3` Sybil Clique, `24%` stake) | Lockstep self-voting on miners `52..63` | Internal `cos=9999`, `rho=9999`, top-25% conc=`10000`, outside `cos=0` | **`3 / 3` Caught (`VS-CRV3-003` CRITICAL)** |
| **`val_copier_lag1_09`** (`8%` stake) | Delayed `lag=1` mirror of `val_honest_00` | `lag=1`, `cos=9999` (`+1914` margin), `rho=9995` (`+3877` margin) | **Caught (`VS-CRV3-002` HIGH, `cosine_and_spearman`)** |
| **`val_copier_lag2_10`** (`6%` stake) | Delayed `lag=2` mirror of `val_honest_01` | `lag=2`, `cos=9999` (`+1815` margin), `rho=9995` (`+3655` margin) | **Caught (`VS-CRV3-002` HIGH, `cosine_and_spearman`)** |
| **`val_copier_rank_11`** (`6%` stake) | Nonlinear rank-preserving `lag=1` copy of `val_honest_02` | Evades cosine (`cos=8433 < 9200`), caught by **`rho=9998` (`+3856` margin)** | **Caught (`VS-CRV3-002` HIGH, `rank_preserving_spearman`)** |

- **Exact 40-Tempo Yuma Emission Defense**: Unprotected (`kappa=32767`, no collusion slashing) leaks **`3.056288 TAO`** in attacker validator dividends; Protected (CRv3 collusion/lag slashing + strict `KAPPA_U16=32768`): **`0.000000 TAO`** attacker capture, **`16.400000 TAO`** honest validator dividends (`100%`), **`16.400000 TAO`** honest miner emissions (`100%`), **`0`-rao conservation drift**.

---

## 4. Strict 12-Rule OASIS SARIF 2.1.0 Exporter & Upgraded Composite GitHub Action (`action.yml`)

`tools/verisubnet_v27_sarif_exporter.py` preserves all `8/8` V2.6 rules (`0..7`) and adds `4` V2.7 rules (`8..11`). Committed unified Finney Block `#9,800,186` Code Scanning SARIF: [`benchmarks/verisubnet_v27_finney_12rule_code_scanning.sarif.json`](benchmarks/verisubnet_v27_finney_12rule_code_scanning.sarif.json) (`sarif_sha256`: `2b2bf3c9b59c091452808273786a9d0819f78247c661096ee2a876b50a35e5ea`, **`53` findings**: `41` preserved V2.6 Yuma findings + `12` real Finney dTAO AMM findings; `16` CRITICAL / `21` HIGH / `16` MODERATE; `27 error / 26 warning`).

### GitHub Actions Usage (`action.yml`)

Root [`action.yml`](action.yml) remains 100% backward compatible with V2.6 (`mode: both|sarif|stress`) while adding `mode: all|v27|dtao|crv3` with strict `env:`-only binding (`0` `${{` in `run:`, `0` `eval`, strict bash arrays, fail-closed path & restricted-token guards):

```yaml
- name: Run VeriSubnet V2.7 Full Security Gate (dTAO AMM + CRv3 + Stress + 12-Rule SARIF)
  id: verisubnet
  uses: duongynhi000006-tech/verisubnet-bittensor-v1@main
  with:
    mode: "all"
    audit-input: "artifacts/live_opentensor_yuma_audit_snapshot.json"
    sarif-output: "verisubnet_v27.sarif.json"
    dtao-report-output: "verisubnet_v27_dtao_report.json"
    crv3-report-output: "verisubnet_v27_crv3_report.json"
    verify-committed-stress: "true"
    verify-committed-v27: "true"
    fail-on: "critical"

- name: Upload 12-Rule SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ${{ steps.verisubnet.outputs.sarif-file }}
```

### Complete 12-Rule OASIS SARIF 2.1.0 Reference

#### VS-YUMA-001
- **UnilateralMajorityCartelRisk** (`CRITICAL`, `security-severity: 9.5`, `CWE-284`): Single validator controls `> 50%` of on-chain StakeWeight (`Nakamoto-50 == 1`).

#### VS-YUMA-002
- **DuopolyOrHighHHIConcentration** (`HIGH`, `security-severity: 8.2`, `CWE-284`): Duopoly stake control (`Nakamoto-50 == 2`) or high antitrust concentration (`HHI >= 2500 bps`).

#### VS-YUMA-003
- **Top3CoalitionSupermajorityExposure** (`HIGH`, `security-severity: 7.5`, `CWE-693`): Top-3 validators jointly control `>= 85.00%` of StakeWeight.

#### VS-YUMA-004
- **OnChainKappa50PctTieBoundaryGap** (`MODERATE`, `security-severity: 5.8`, `CWE-682`): Subnet runs `Kappa < 32768` (default `32767 = 49.999237%`), leaving exact `50.00%` ties unclipped.

#### VS-YUMA-005
- **WeightCopyingFrontRunExposure** (`HIGH`, `security-severity: 7.8`, `CWE-362`): Weight-copying front-run bypassed CRv3 domain separation or timelock window.

#### VS-YUMA-006
- **CartelEmissionDrainOrRaoDrift** (`CRITICAL`, `security-severity: 9.8`, `CWE-682`): Non-zero minority cartel emission drain or rao conservation drift detected.

#### VS-POI-001
- **SybilRelayOrUnverifiedInferenceLeak** (`CRITICAL`, `security-severity: 9.1`, `CWE-345`): Sybil relay theft, lazy layer skip, or tampered logits evaded `O(1)` PoI verification.

#### VS-CRV3-001
- **CommitRevealTimelockOrDigestFailure** (`HIGH`, `security-severity: 8.0`, `CWE-347`): Early, expired, or digest-mismatched CRv3 reveal bypassed verification.

#### VS-DTAO-001
- **DynamicTaoAmmSlippageAndSandwichExposure** (`HIGH`, `security-severity: 8.4`, `CWE-682`): dTAO alpha-pool holds `< 10,000 TAO`, suffers `>= 10.00%` price impact on a `1,000-TAO` stake, or fails to block front-run/back-run sandwich MEV extraction.

#### VS-DTAO-002
- **DynamicTaoReserveDrainOrRoundingLeak** (`CRITICAL`, `security-severity: 9.2`, `CWE-682`): Single-validator Alpha unstake can drain `>= 25.00%` of subnet TAO reserves, circulating `Alpha_out / Alpha_in` overhang reaches `>= 2.00x`, or constant-product `k` rounding/emission conservation invariant fails.

#### VS-CRV3-002
- **CommitRevealCrossTempoDelayedWeightCopying** (`HIGH`, `security-severity: 8.1`, `CWE-345`): Validator mirrors a peer's revealed CRv3 weight vector across tempos (`lag = 1..3`) with `>= 9200 bps` cosine or tie-aware Spearman correlation and `>= 1000 bps` asymmetric lead-lag copy margin.

#### VS-CRV3-003
- **SybilCartelWeightCliqueCollusion** (`CRITICAL`, `security-severity: 9.3`, `CWE-284`): Two or more validators form a synchronized lockstep weight clique (`>= 9850 bps` cosine, `>= 9750 bps` Spearman, `>= 8000 bps` top-25% concentration) diverging from honest PoI consensus.

---

## 5. Offline Clean-Room Verification Commands

```bash
# 1. Verify cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Verify committed V2.7 dTAO Alpha-Pool AMM & CRv3 Collusion reports bit-exact
python3 -O -B -W error tools/verisubnet_v27_dtao_amm_auditor.py \
  --verify-report benchmarks/verisubnet_v27_dtao_amm_audit_report.json
python3 -O -B -W error tools/verisubnet_v27_crv3_collusion_detector.py \
  --verify-report benchmarks/verisubnet_v27_crv3_collusion_report.json

# 3. Validate committed 12-rule Finney Block #9,800,186 SARIF 2.1.0 report (53 findings)
python3 -O -B -W error tools/verisubnet_v27_sarif_exporter.py \
  --validate-sarif benchmarks/verisubnet_v27_finney_12rule_code_scanning.sarif.json

# 4. Verify preserved V2.6 stress benchmark & run ALL V2.6 + V2.7 unit & adversarial tests (26 tests, 0 skips)
python3 -O -B -W error tools/verisubnet_v26_adversarial_stress_bench.py \
  --verify-report benchmarks/verisubnet_v26_64miner_100tempo_stress_report.json
python3 -O -B -W error -m unittest discover -s tests -p "test_verisubnet_v2*.py" -v
```
