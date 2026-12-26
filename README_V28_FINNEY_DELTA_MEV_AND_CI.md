# VeriSubnet V2.8 -- Multi-Block Finney Mainnet Delta, Reserve-Velocity Auditor, Block-Level dTAO MEV-Sandwich Replay & 14-Rule OASIS SARIF 2.1.0 CI Gate

- **Hackathon**: HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` Pool | Track 1: Build a Subnet `$11,000 USDC` + Track 2: Developer Tools & Infrastructure `$3,000 USDC`)
- **Public Repository**: `https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1`
- **Live `$0` Interactive GitHub Pages Workbench**: `https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/`
- **Live 10-Slide Pure-Vector Pitch Deck PDF (`v2.7.0`)**: [`deck/verisubnet_v27_bittensor_hackathon_deck.pdf`](deck/verisubnet_v27_bittensor_hackathon_deck.pdf) (companion spec in [`README_V27_PAGES_AND_DECK.md`](README_V27_PAGES_AND_DECK.md))
- **Live 150s Product Demo Video (HackQuest)**: `https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4`
- **Preserved Upstream Companions**: [`README_V26_STRESS_AND_CI.md`](README_V26_STRESS_AND_CI.md) & [`README_V27_DTAO_CRV3_AND_CI.md`](README_V27_DTAO_CRV3_AND_CI.md) (`15/15` sealed V2.6 + V2.7 tools, benchmarks, SARIFs, docs, and `26/26` tests preserved verbatim bit-exact)
- **Runtime**: 100% Python 3.10+ standard library (`0` third-party PyPI packages, `0` GPU runtime required, `$0.00` paid GPU spend)
- **Author**: Nguyen Quang Huy | **License**: [MIT](LICENSE)

---

## 1. Honest Deployment & Verification Scope Disclosure

- **`local_deterministic_v28_delta_and_mev_replay_verified`**: **`true`** (all multi-block Finney reserve-velocity deltas, validator concentration deltas, 256-block x 4-policy dTAO MEV-sandwich replays, and 14-rule OASIS SARIF 2.1.0 exports execute 100% deterministically in exact integer `rao`/`bps`/`e6` arithmetic offline).
- **`real_finney_multiblock_read_only_rpc_audited`**: **`true`** (compares two verbatim read-only Opentensor Finney Mainnet HTTPS JSON-RPC snapshots across **`+3,697` real blocks**: pinned **Block `#9,800,186`** `0xc4dedf0fe90244507f3e0156d1642da21bdcbd216608b58479e49395e89e3296` at `2026-12-25T13:52:09Z` vs committed fresh **Block `#9,803,883`** `0x7c7850c31a8166972be3b11394e623e8fcc82bedaa0d0eb9bb0ab38a65bec6d0` at `2026-12-26T02:11:36Z`, `benchmarks/finney_block_9803883_live_snapshot.json`, SHA-256 `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`).
- **`live_testnet_netuid_registered`**: **`false`** (on-chain Bittensor Testnet NetUID registration awaits free `testTAO`).
- **`live_mainnet_tao_claimed`**: **`false`** (`0` mainnet TAO claims).
- **`onchain_extrinsics_broadcast`**: **`false`** (`0` extrinsics broadcast during RPC snapshot reads, MEV replay, or CI execution).
- **`fabricated_tx_hashes`**: **`0`** (`0` synthetic transaction or block hashes).
- **`paid_gpu_usd`**: **`0.00`** (`0` GPU runtime required).

---

## 2. Multi-Block Live Finney Mainnet Delta & Reserve-Velocity Audit (`#9,800,186 -> #9,803,883`, `+3,697` Blocks)

Committed deterministic report: [`benchmarks/verisubnet_v28_finney_delta_mev_report.json`](benchmarks/verisubnet_v28_finney_delta_mev_report.json) (`deterministic_core_sha256`: `899cd0456c5526d872db4910c9baa6089c4f6e9bc6b544479a84007a2fb355d4`, bit-exact between standalone `--run-bench` and live `--audit-delta` over both raw Finney snapshots).

Across `+3,697` real Finney Mainnet blocks (~12h 19m), aggregate TAO pool liquidity across the 16 flagship subnets (`SN1..SN64`) grew **`+7,423.294667 TAO` (`+77 bps`)** from `963,039.473146 TAO` to `970,462.767814 TAO`, while surfacing **`3` genuine cross-block structural risk alerts (`2` `VS-DTAO-003` + `1` `VS-YUMA-009`, `0` noise across the 13 quiet subnets)**:

| Standout Subnet (`#9,800,186 -> #9,803,883`) | TAO Pool Delta | Spot Price Delta | `Alpha_out / Alpha_in` Delta | Stake Concentration Delta | Triggered V2.8 Rule |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **`SN9` (`iota`)** | `+82.32 TAO` (`+15 bps`) | `+31 bps` | `+66 bps` (`2.03x -> 2.04x`) | **Top-1 `+392 bps` (`45.12% -> 49.04%`, only `96 bps` below `50%` majority!), HHI `+121 bps`** | **`VS-YUMA-009`** (`HIGH`) |
| **`SN18` (`Zeus`)** | **`-82.05 TAO` (`-101 bps`, `-22.19 TAO/1k blk`)** | **`-196 bps`** | `-185 bps` (`1.01x -> 0.99x`) | Top-1 `0 bps` (`74.42%`) | **`VS-DTAO-003`** (`HIGH`) |
| **`SN51` (`lium.io`)** | **`+6,821.31 TAO` (`+365 bps`)** | **`+748 bps`** | **`+1,507 bps` (`3.02x -> 3.17x` overhang!)** | Top-1 `-44 bps` (`68.00% -> 67.56%`) | **`VS-DTAO-003`** (`HIGH`) |

*(Candid Audit Note: These Finney Mainnet multi-block deltas quantify real public on-chain reserve velocity, overhang expansion, and StakeWeight shifts from read-only RPC state -- not claimed protocol exploits.)*

---

## 3. Deterministic Block-Level dTAO MEV-Sandwich & Slippage-Cap Replay (`16` Real Finney Subnets x `16` Blocks = `256` Adversarial + `256` Honest Trades)

`tools/verisubnet_v28_finney_delta_and_mev_replay.py` replays `16` deterministic blocks on each of the `16` real Finney Block `#9,803,883` pools (`256` adversarial sandwich attempts + `256` two-sided honest user stakes/unstakes to prove defense liveness) across `4` concrete on-chain AMM policies in exact integer `rao` arithmetic (`k_after >= k_before` and `isqrt(k_after) >= isqrt(k_before)` verified at every swap):

| On-Chain dTAO AMM Defense Policy | Attacker MEV Extracted (`256` Sandwiches) | Exact MEV Prevented | Reduction (`bps`) | LP Fees Captured | Honest Two-Sided Trade Liveness (`256` Trades) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`P0`: Unprotected Constant-Product Baseline** | **`4,177.461524 TAO`** (`4,177,461,524,293 rao`) | `0.000000 TAO` | `0 bps` (`0.00%`) | `0.000000 TAO` | `256 / 256` (`100.00%`) |
| **`P1`: Depth-Adaptive Caller Slippage Cap (`25..150 bps`)** | **`0.000000 TAO`** (`0 rao`) | `4,177.461524 TAO` | `10,000 bps` (`100.00%`) | `0.000000 TAO` | `256 / 256` (`100.00%`) |
| **`P2`: Dynamic Anti-MEV Volatility Fee (`30 bps + 2x move <= 450 bps`, protects naive `min_out=0` wallets)** | `43.775905 TAO` (`43,775,905,042 rao`) | `4,133.685619 TAO` | `9,895 bps` (`98.95%`) | **`7,389.020449 TAO`** | `256 / 256` (`100.00%`) |
| **`P3`: Combined VeriSubnet Defense (`P1` + `P2` + `200-bps` Rolling 8-Block TWAP Circuit Breaker)** | **`0.000000 TAO`** (`0 rao`) | **`4,177.461524 TAO`** | **`10,000 bps` (`100.00%`)** | **`1,250.566885 TAO`** | **`256 / 256` (`100.00%`)** |

- **Defense-in-Depth Mechanics Across Real Pool Depths**: On thin/medium pools (`SN1`, `SN5`, `SN9`, `SN13`, `SN18`, `SN19`, `SN21`, `SN34`, `SN56`, `SN61`), the `200-bps` rolling 8-block TWAP circuit breaker halts attacker front-runs immediately (`16/16`); on deep pools (`SN4`, `SN8`, `SN51`, `SN64`), the depth-adaptive slippage cap (`16/16`) + LP-retained dynamic volatility fee block sandwiched fills and tax attacker unwinds; on intermediate pools (`SN3`, `SN44`), TWAP (`8`/`13`) and adaptive slippage (`8`/`3`) cooperate seamlessly.

---

## 4. Strict 14-Rule OASIS SARIF 2.1.0 Exporter & Upgraded Composite GitHub Action (`action.yml`)

`tools/verisubnet_v28_sarif_exporter.py` preserves all `12/12` V2.6 + V2.7 rules (`0..11`) and adds `2` multi-block delta/MEV rules (`12..13`). Committed unified Finney Block `#9,803,883` + Delta Code Scanning SARIF: [`benchmarks/verisubnet_v28_finney_14rule_code_scanning.sarif.json`](benchmarks/verisubnet_v28_finney_14rule_code_scanning.sarif.json) (`sarif_sha256`: `0ab7e7cb6eb09b42acd7da1fb09e2860912d7bae66bdda57bf54e7f66f490187`, **`56` findings**: `41` Yuma + `12` dTAO + `2` `VS-DTAO-003` + `1` `VS-YUMA-009`; `16` CRITICAL / `24` HIGH / `16` MODERATE; `30 error / 26 warning`).

### GitHub Actions Usage (`action.yml`)

Root [`action.yml`](action.yml) remains 100% backward compatible with V2.6 (`mode: both|sarif|stress`) and V2.7 (`mode: all|v27|dtao|crv3`) while adding `mode: full|v28|delta` and `sarif-version: v28` with strict `env:`-only binding (`0` `${{` in `run:`, `0` `eval`, strict bash arrays, fail-closed path & restricted-token guards):

```yaml
- name: Run VeriSubnet V2.8 Full Security Gate (Finney Delta + MEV + dTAO + CRv3 + Stress + 14-Rule SARIF)
  id: verisubnet
  uses: duongynhi000006-tech/verisubnet-bittensor-v1@main
  with:
    mode: "full"
    sarif-output: "verisubnet_v28.sarif.json"
    delta-report-output: "verisubnet_v28_delta_mev_report.json"
    verify-committed-stress: "true"
    verify-committed-v27: "true"
    verify-committed-v28: "true"
    fail-on: "critical"

- name: Upload 14-Rule SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ${{ steps.verisubnet.outputs.sarif-file }}
```

### Complete 14-Rule OASIS SARIF 2.1.0 Reference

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
- **DynamicTaoAmmSlippageAndSandwichExposure** (`HIGH`, `security-severity: 8.4`, `CWE-682`): dTAO alpha-pool holds `< 10,000 TAO`, suffers `>= 10.00%` price impact on a `1,000-TAO` stake, or exposes unprotected sandwich MEV extraction.

#### VS-DTAO-002
- **DynamicTaoReserveDrainOrRoundingLeak** (`CRITICAL`, `security-severity: 9.2`, `CWE-682`): Single-validator Alpha unstake can drain `>= 25.00%` of subnet TAO reserves, circulating `Alpha_out / Alpha_in` overhang reaches `>= 2.00x`, or constant-product `k` invariant fails.

#### VS-CRV3-002
- **CommitRevealCrossTempoDelayedWeightCopying** (`HIGH`, `security-severity: 8.1`, `CWE-345`): Validator mirrors a peer's revealed CRv3 weight vector across tempos (`lag = 1..3`) with `>= 9200 bps` cosine or tie-aware Spearman correlation and `>= 1000 bps` asymmetric lead-lag copy margin.

#### VS-CRV3-003
- **SybilCartelWeightCliqueCollusion** (`CRITICAL`, `security-severity: 9.3`, `CWE-284`): Two or more validators form a synchronized lockstep weight clique (`>= 9850 bps` cosine, `>= 9750 bps` Spearman, `>= 8000 bps` top-25% concentration) diverging from honest PoI consensus.

#### VS-DTAO-003
- **DynamicTaoReserveVelocityDrainOrOverhangSurge** (`HIGH`, `security-severity: 8.3`, `CWE-682`): Multi-block Finney audit detected rapid dTAO reserve-drain velocity (`<= -100 bps`, or `<= -50 bps` on a thin `< 10,000 TAO` pool), severe circulating `Alpha_out / Alpha_in` overhang expansion (`>= +1,000 bps` on `>= 2.00x`), or MEV-defense replay breach.

#### VS-YUMA-009
- **EpochStakeConcentrationSurge** (`HIGH`, `security-severity: 8.5`, `CWE-284`): Multi-block Finney audit detected a Nakamoto-50 regression, `>= +250 bps` single-validator Top-1 StakeWeight surge, or `>= +200 bps` HHI concentration jump across epochs.

---

## 5. Offline Clean-Room Verification Commands

```bash
# 1. Verify cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Verify committed V2.8 Multi-Block Finney Delta & 16-Subnet MEV-Replay report bit-exact
python3 -O -B -W error tools/verisubnet_v28_finney_delta_and_mev_replay.py \
  --verify-report benchmarks/verisubnet_v28_finney_delta_mev_report.json

# 3. Validate committed 14-rule Finney Block #9,803,883 + Delta SARIF 2.1.0 report (56 findings)
python3 -O -B -W error tools/verisubnet_v28_sarif_exporter.py \
  --validate-sarif benchmarks/verisubnet_v28_finney_14rule_code_scanning.sarif.json

# 4. Verify preserved V2.6 + V2.7 reports & run ALL V2.6 + V2.7 + V2.8 unit & adversarial tests (39 tests, 0 skips)
python3 -O -B -W error tools/verisubnet_v26_adversarial_stress_bench.py \
  --verify-report benchmarks/verisubnet_v26_64miner_100tempo_stress_report.json
python3 -O -B -W error tools/verisubnet_v27_dtao_amm_auditor.py \
  --verify-report benchmarks/verisubnet_v27_dtao_amm_audit_report.json
python3 -O -B -W error tools/verisubnet_v27_crv3_collusion_detector.py \
  --verify-report benchmarks/verisubnet_v27_crv3_collusion_report.json
python3 -O -B -W error -m unittest discover -s tests -p "test_verisubnet_v2*.py" -v
```
