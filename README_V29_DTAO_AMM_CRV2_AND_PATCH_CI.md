# VeriSubnet V2.9 -- Bittensor dTAO AMM Slippage/TWAP, Commit-Reveal v2, Subtensor Extrinsic Replay & 18-Rule OASIS SARIF 2.1.0 + `--emit-patch` CI Gate

VeriSubnet **v2.9.0** extends the sealed v2.6 / v2.7 / v2.8 Bittensor subnet security suite (`22/22` verbatim upstream files preserved bit-for-bit) from **14 rules to 18 strict OASIS SARIF v2.1.0 Code Scanning rules**, adding:

1. **Dynamic-TAO (dTAO) AMM Pool/Slippage & TWAP Manipulation Auditor & Replay (`VS-DTAO-004`)**: Replays `256` adversarial sandwich + TWAP-skew blocks and `256` honest retail stakes across all `16` real Finney Mainnet Block `#9,803,883` subnet pools using exact integer-rao constant-product arithmetic (`1,808/1,808` swaps verified with `k_after >= k_before`, `0` violations).
2. **Commit-Reveal v2 (CRv2) Validator Weight-Copying, Weak-Salt & Timing-Attack Detector (`VS-CRV2-001`, `VS-CRV2-002`)**: Audits `64` miners, `6` honest validators, and `2` lag-1/lag-2 copycat validators across `24` tempos, verifying offline cracking of weak 4-byte salts (`24/24` cracked -> `24/24` rejected by V2.9 `>= 32-byte` CSPRNG salt gate), premature reveal rejection (`24/24`), cross-subnet `blake2b-256` domain-separation enforcement (`24/24`), and asymmetric cosine copycat detection (`2/2` detected, `0/6` honest false positives).
3. **Subtensor Signed Extrinsic Replay Auditor (`VS-EXT-001`)**: Audits `64` Subtensor signed envelopes (`16` valid mortal/pinned envelopes accepted with `0` false rejects; `48/48` replay attacks blocked across `16` immortal-era, `16` cross-network `genesis_hash`, and `16` duplicate-nonce / stale-`spec_version` / expired-mortal vectors).
4. **Machine-Applicable OASIS SARIF 2.1.0 `results[].fixes[]` & Deterministic RFC Unified-Diff `--emit-patch`**: Scans Bittensor subnet Python codebases (`--scan-dir`), emits strict 18-rule SARIF 2.1.0 with structured `results[].fixes[].artifactChanges[]`, and generates deterministic RFC unified-diff patches verified by GNU `patch --dry-run -p1` and `patch -p1` (`4 -> 0` findings, `py_compile` clean, `0` false positives on hardened fixtures).

## Companion Live Hackathon Assets

- **Interactive Security Portal (GitHub Pages)**: <https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/>
- **Pitch Deck PDF**: `deck/verisubnet_v28_bittensor_hackathon_deck.pdf` (companion spec: `README_V28_PAGES_AND_DECK.md`)
- **Live Technical Demo Video (150s, HackQuest)**: <https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4>

## Honest Scope Disclosure (`LOCAL_SIMULATION_BENCHMARK`)

- **Benchmark Classification**: `LOCAL_SIMULATION_BENCHMARK`
- **Finney Mainnet Inputs**: Read-only RPC snapshot at Block `#9,803,883` (`benchmarks/finney_block_9803883_live_snapshot.json`, SHA-256 `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`) and committed multi-block delta report (`benchmarks/verisubnet_v28_finney_delta_mev_report.json`).
- **On-Chain Claims**: `live_mainnet_tao_claimed = false`, `live_testnet_netuid_registered = false`, `onchain_extrinsics_broadcast = false`, `fabricated_tx_hashes = 0`, `paid_gpu_usd = 0.0`.
- **Runtime**: 100% pure Python 3 standard library (`0` third-party packages, `0` GPU usage, `$0.00` cloud spend).

## Measured V2.9 Benchmark & Autofix Results

| Verification Surface | Metric | Measured Value |
| --- | --- | --- |
| V2.9 Core Report SHA-256 | `deterministic_core_sha256` | `916b6c7485cd866d7f4fdd38ca642468d7070b2b7d6f96156e737990d9dae23c` |
| dTAO AMM Replay (`16` Finney Pools) | Unprotected vs V2.9 Guard Profit | `49,171.474464 TAO` (`49,171,474,464,468 rao`) -> `0 rao` (`100.00%` reduction) |
| dTAO AMM Replay (`16` Finney Pools) | Adversarial Blocked / Honest Liveness | `256 / 256` blocked (`100%`) / `256 / 256` honest filled (`100%`) |
| dTAO AMM Invariant | `k_after >= k_before` Swaps Verified | `1,808 / 1,808` (`0` violations) |
| Finney TWAP Probe (`500 TAO >= 200 bps`) | Exposed Subnets (`VS-DTAO-004`) | `9 / 16` (`SN1, SN5, SN13, SN18, SN19, SN21, SN34, SN56, SN61`) |
| Commit-Reveal v2 (`64` Miners, `24` Tempos) | Weak Salt / Early Reveal / Cross-Subnet | `24/24` / `24/24` / `24/24` blocked by V2.9 |
| Commit-Reveal v2 Copycat Detection | Copycats Caught / Honest FP | `2 / 2` (`10000 bps` avg cosine) / `0 / 6` honest FP |
| Subtensor Extrinsic Replay (`64` Envelopes) | Valid Accepted / Attacks Blocked | `16 / 16` (`0` false rejects) / `48 / 48` (`16` immortal, `16` cross-net, `16` nonce/spec/expired) |
| 18-Rule Finney OASIS SARIF 2.1.0 | Rules / Total Findings | `18` rules / `65` findings (`56` V2.8 inherited + `9` `VS-DTAO-004`; `25` CRITICAL, `24` HIGH, `16` MODERATE) |
| Static Subnet Autofix (`--scan-dir`) | Vulnerable Fixture Findings & Fixes | `4` findings (`VS-DTAO-004`, `VS-CRV2-001`, `VS-CRV2-002`, `VS-EXT-001`), `4/4` SARIF `fixes[]` |
| GNU `patch` Remediation Verification | `patch --dry-run -p1` & `patch -p1` | `rc=0` / `rc=0`, `3` files, `3` hunks, post-patch `4 -> 0` findings, `py_compile` PASS |
| Hardened Subnet Fixture (`safe_subnet_dtao_crv2`) | False Positives | `0` findings (`0` FP) |

## Clean-Room Reproduction Commands

```bash
# 1. Verify committed V2.9 dTAO AMM, CRv2 & Subtensor Extrinsic Replay report bit-for-bit
python3 -O -B -W error tools/verisubnet_v29_dtao_crv2_extrinsic_auditor.py \
  --verify-report benchmarks/verisubnet_v29_dtao_crv2_extrinsic_report.json

# 2. Validate committed 18-rule Finney Mainnet OASIS SARIF 2.1.0 report
python3 -O -B -W error tools/verisubnet_v29_sarif_and_patch_exporter.py \
  --validate-sarif benchmarks/verisubnet_v29_finney_18rule_code_scanning.sarif.json

# 3. Run static Bittensor subnet scan, emit 18-rule SARIF fixes[] + unified diff patch
python3 -O -B -W error tools/verisubnet_v29_sarif_and_patch_exporter.py \
  --scan-dir fixtures/v29_bittensor_subnet/vulnerable_subnet_dtao_crv2 \
  --out-sarif /tmp/v29_subnet_autofix.sarif.json \
  --emit-patch /tmp/v29_subnet_autofix.patch

# 4. Run all four cumulative test suites (v2.6 + v2.7 + v2.8 + v2.9)
python3 -O -B -W error -m unittest discover -s tests -p "test_verisubnet_v2*.py" -v
```

## Complete 18-Rule OASIS SARIF v2.1.0 Catalog

#### VS-YUMA-001
- **Name**: `UnilateralMajorityCartelRisk` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-284`
- Single validator controls `> 50%` of on-chain StakeWeight (`Nakamoto-50 == 1`), enabling unilateral Yuma consensus capture.

#### VS-YUMA-002
- **Name**: `DuopolyOrHighHHIConcentration` | **Severity**: `HIGH` (`8.2`) | **CWE**: `CWE-284`
- Subnet StakeWeight exhibits duopoly control (`Nakamoto-50 == 2`) or high antitrust concentration (`HHI >= 2500 bps`).

#### VS-YUMA-003
- **Name**: `Top3CoalitionSupermajorityExposure` | **Severity**: `HIGH` (`7.5`) | **CWE**: `CWE-693`
- Top-3 validators jointly control `>= 85.00%` of StakeWeight, creating acute multi-validator collusion risk.

#### VS-YUMA-004
- **Name**: `OnChainKappa50PctTieBoundaryGap` | **Severity**: `MODERATE` (`5.8`) | **CWE**: `CWE-682`
- Subnet configures `Kappa < 32768` (default `32767 = 49.999237%`), leaving a `50.00%` stake-tie cartel unpenalized.

#### VS-YUMA-005
- **Name**: `WeightCopyingFrontRunExposure` | **Severity**: `HIGH` (`7.8`) | **CWE**: `CWE-362`
- Weight-copying front-run bypassed Commit-Reveal domain separation or timelock window.

#### VS-YUMA-006
- **Name**: `CartelEmissionDrainOrRaoDrift` | **Severity**: `CRITICAL` (`9.8`) | **CWE**: `CWE-682`
- Non-zero minority cartel emission drain or integer rao conservation drift detected.

#### VS-POI-001
- **Name**: `SybilRelayOrUnverifiedInferenceLeak` | **Severity**: `CRITICAL` (`9.1`) | **CWE**: `CWE-345`
- Sybil relay theft, lazy layer skip, or tampered logits evaded `O(1)` Proof-of-Inference verification.

#### VS-CRV3-001
- **Name**: `CommitRevealTimelockOrDigestFailure` | **Severity**: `HIGH` (`8.0`) | **CWE**: `CWE-347`
- Early, expired, or digest-mismatched CRv3 reveal bypassed verification.

#### VS-DTAO-001
- **Name**: `DynamicTaoAmmSlippageAndSandwichExposure` | **Severity**: `HIGH` (`8.4`) | **CWE**: `CWE-682`
- dTAO alpha-pool holds `< 10,000 TAO`, suffers `>= 10.00%` price impact on a `1,000-TAO` stake, or exposes unprotected sandwich MEV.

#### VS-DTAO-002
- **Name**: `DynamicTaoReserveDrainOrRoundingLeak` | **Severity**: `CRITICAL` (`9.2`) | **CWE**: `CWE-682`
- Single-validator Alpha unstake drains `>= 25.00%` of TAO reserves, `Alpha_out/Alpha_in` overhang `>= 2.00x`, or `k`-invariant fails.

#### VS-CRV3-002
- **Name**: `CommitRevealCrossTempoDelayedWeightCopying` | **Severity**: `HIGH` (`8.1`) | **CWE**: `CWE-345`
- Validator mirrors peer CRv3 weights across tempos (`lag=1..3`) with `>= 9200 bps` cosine and `>= 1000 bps` asymmetric copy margin.

#### VS-CRV3-003
- **Name**: `SybilCartelWeightCliqueCollusion` | **Severity**: `CRITICAL` (`9.3`) | **CWE**: `CWE-284`
- Synchronized validator clique exhibits lockstep weights (`>= 9850 bps` cosine, `>= 9750 bps` Spearman) diverging from PoI consensus.

#### VS-DTAO-003
- **Name**: `DynamicTaoReserveVelocityDrainOrOverhangSurge` | **Severity**: `HIGH` (`8.3`) | **CWE**: `CWE-682`
- Multi-block Finney audit detected rapid dTAO reserve drain (`<= -100 bps`) or severe `Alpha_out/Alpha_in` overhang expansion (`>= +1000 bps`).

#### VS-YUMA-009
- **Name**: `EpochStakeConcentrationSurge` | **Severity**: `HIGH` (`8.5`) | **CWE**: `CWE-284`
- Multi-block Finney audit detected Nakamoto-50 regression, `>= +250 bps` Top-1 StakeWeight surge, or `>= +200 bps` HHI jump.

#### VS-DTAO-004
- **Name**: `DynamicTaoAmmPoolSlippageAndTwapManipulation` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-682`
- dTAO AMM swap omits `limit_price` / `min_alpha_out` slippage cap (`allow_partial=True`) or exposes `>= 200 bps` TWAP manipulation without `twap_guard_bps`. Supports machine-applicable SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-CRV2-001
- **Name**: `CommitRevealV2ValidatorWeightCopyingAndTimingLeak` | **Severity**: `CRITICAL` (`9.2`) | **CWE**: `CWE-362`
- Commit-Reveal v2 validator uses weak/predictable salt (`< 32` bytes), lacks `(netuid, hotkey, version_key)` domain separation, or permits early/copycat reveal timing. Supports machine-applicable SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-CRV2-002
- **Name**: `CommitRevealV2ZeroSaltOrCrossSubnetCommitReplay` | **Severity**: `HIGH` (`8.3`) | **CWE**: `CWE-347`
- Subnet disables Commit-Reveal v2 (`commit_reveal_weights_enabled=False`) or sets `commit_reveal_period=0`, exposing cross-subnet and same-tempo commit replay. Supports machine-applicable SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-EXT-001
- **Name**: `SubtensorExtrinsicReplayAndMissingMortalityGuard` | **Severity**: `CRITICAL` (`9.1`) | **CWE**: `CWE-294`
- Subtensor signed extrinsic uses immortal era (`era='immortal'` / `0x00`) or omits `genesis_hash`, `spec_version`, `tx_version`, and monotonic `nonce` replay protection. Supports machine-applicable SARIF `results[].fixes[]` and `--emit-patch`.
