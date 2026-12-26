# VeriSubnet V3.0 -- Bittensor Subnet Governance/Tempo Rugpull, dTAO Alpha-to-TAO Slippage/Sandwich, Axon Epistula v2 Replay, Finney 128-Subnet Census & 22-Rule OASIS SARIF 2.1.0 + `--emit-patch` CI Gate

VeriSubnet **v3.0.0** extends the sealed v2.6 / v2.7 / v2.8 / v2.9 Bittensor subnet security suite (`36/36` verbatim upstream files preserved bit-for-bit) from **18 rules to 22 strict OASIS SARIF v2.1.0 Code Scanning rules**, adding four Bittensor-native security surfaces:

1. **Subnet Owner Hyperparameter & Tempo Rugpull Auditor (`VS-GOV-001`)**: Audits `80` governance update proposals (`64` adversarial rugpull proposals blocked `100%`, `16` compliant timelocked/multisig proposals accepted with `0` false rejects) enforcing `100 <= tempo_blocks <= 720`, `immunity_period_blocks >= 720`, `max_allowed_validators >= 8`, `timelock_blocks >= 7200`, and `multisig_threshold >= 3`, and flags **`4` real Finney Mainnet Block `#9,803,883` governance anomalies** (`SN1` rapid `tempo=99`, `SN3` validator cap `1`, `SN18` extreme `tempo=1800`, `SN19` extreme `tempo=7200`).
2. **dTAO Alpha-to-TAO Unstaking Slippage & Sandwich MEV Replay (`VS-SLIP-002`)**: Replays `1,024` exact integer-rao constant-product swaps (`k_after >= k_before` verified on `1,024/1,024` swaps, `0` violations) across all `16` real Finney Mainnet Block `#9,803,883` pools (`256` adversarial Alpha-to-TAO sandwich attacks extracting `6,927.180673423 TAO` / `6,927,180,673,423 rao` unguarded -> **`0 rao`** guarded, `256/256` blocked, `256/256` honest unstakes filled with `100%` liveness), and flags **`4` real Finney thin-liquidity Alpha-to-TAO sandwich pools** (`SN13` `314 bps`, `SN18` `586 bps`, `SN21` `775 bps`, `SN61` `536 bps` on a `500-TAO`-equivalent unstake probe).
3. **Axon Epistula v2 Request Signature, Timestamp & Nonce Replay Auditor (`VS-EPI-003`)**: Audits `64` Bittensor Axon Epistula v2 RPC envelopes (`16` valid signed requests accepted with `0` false rejects; `48/48` attacks blocked across `12` forged signatures, `4` unregistered hotkeys, `16` timestamp drift `> 8000 ms`, and `16` duplicate UUID nonce replays), and flags **`3` real Finney thin-validator-set Axon surfaces** (`SN3` `1` permit, `SN18` `6` permits, `SN34` `7` permits).
4. **Delegate Take Cap/Cooldown & Finney 128-Subnet Stake-Weight Concentration Census (`VS-DEL-004`)**: Audits `48` validator delegate take updates (`32/32` cap/cooldown attacks blocked across `16` `> 1800 bps` hikes and `16` `< 100`-tempo cooldown violations; `16/16` compliant updates accepted with `0` false rejects), replays the full **Finney Block `#9,803,883` 128-subnet census** (**`83/128` (`64.84%`, `6484 bps`) `Nakamoto-50 == 1`**, `44` `N50=2`, `1` `N50=3`; **`13/16`** flagship subnets at `Nakamoto-33 == 1`), and flags **`5` extreme `>= 70%` single-delegate stake monopolies** (`SN1` `75.76%`, `SN3` `99.90%`, `SN5` `73.89%`, `SN18` `74.42%`, `SN34` `91.16%`).
5. **Pure-AST V3.0 Static Scanner, OASIS SARIF 2.1.0 `results[].fixes[]` & Real GNU `patch -p1` Auto-Remediation**: Scans Bittensor subnet Python repositories (`--scan-dir`), emits strict 22-rule SARIF 2.1.0 with structured `results[].fixes[].artifactChanges[]`, and generates deterministic RFC unified-diff patches verified by GNU `patch --dry-run -p1` & `patch -p1` (`4 -> 0` findings across `4` files / `4` hunks, `4/4` `py_compile` + runtime import/call verified, `0` false positives on hardened fixtures).

## Companion Live Hackathon Assets

- **Interactive Security Portal (GitHub Pages)**: <https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/>
- **Pitch Deck PDF**: `deck/verisubnet_v28_bittensor_hackathon_deck.pdf` (companion spec: `README_V28_PAGES_AND_DECK.md`)
- **Live Technical Demo Video (150s, HackQuest)**: <https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4>
- **Overlay Safety**: Zero file path collisions against live GitHub Pages/Deck companion assets (no `.github/`, `README.md`, `docs/`, `deck/`, `media/`, or `scripts/`).

## Honest Scope Disclosure (`LOCAL_SIMULATION_BENCHMARK`)

- **Benchmark Classification**: `LOCAL_SIMULATION_BENCHMARK`
- **Finney Mainnet Inputs**: Read-only RPC snapshot at Block `#9,803,883` (`benchmarks/finney_block_9803883_live_snapshot.json`, SHA-256 `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`), committed V2.8 multi-block delta report (`benchmarks/verisubnet_v28_finney_delta_mev_report.json`), and committed V2.9 dTAO/CRv2/Extrinsic report (`benchmarks/verisubnet_v29_dtao_crv2_extrinsic_report.json`).
- **On-Chain Claims**: `live_mainnet_tao_claimed = false`, `live_testnet_netuid_registered = false`, `onchain_extrinsics_broadcast = false`, `fabricated_tx_hashes = 0`, `paid_gpu_usd = 0.0`.
- **Runtime**: 100% pure Python 3 standard library (`0` third-party PyPI packages, `0` GPU usage, `$0.00` cloud spend).

## Measured V3.0 Benchmark & Autofix Results

| Verification Surface | Metric | Measured Value |
| --- | --- | --- |
| V3.0 Core Report SHA-256 | `deterministic_core_sha256` | `620ba84787a78bf7cfd22fd9e2b25f3d6fa31f0278ab0810c24bb8b393c00b7e` |
| Suite A Governance/Tempo (`VS-GOV-001`) | Rugpulls Blocked / Compliant Accepted / Finney Anomalies | `64 / 64` (`100%`) / `16 / 16` (`0` FP) / `4` (`SN1, SN3, SN18, SN19`) |
| Suite B dTAO Alpha-to-TAO (`VS-SLIP-002`) | Unguarded vs Guarded Extraction (`16` Finney Pools) | `6,927.180673423 TAO` (`6,927,180,673,423 rao`) -> `0 rao` (`100.00%` reduction) |
| Suite B dTAO Slippage & Invariant | Sandwiches Blocked / Honest Liveness / `k`-Monotonic | `256 / 256` / `256 / 256` (`100%`) / `1,024 / 1,024` (`0` violations) |
| Suite B Finney Thin-Pool Probe (`>= 300 bps`) | Exposed Alpha-to-TAO Subnets (`VS-SLIP-002`) | `4 / 16` (`SN13, SN18, SN21, SN61`) |
| Suite C Axon Epistula v2 (`VS-EPI-003`) | Attacks Blocked / Valid Accepted / Thin-Validator Subnets | `48 / 48` (`12` sig, `4` hotkey, `16` drift, `16` replay) / `16 / 16` (`0` FP) / `3` (`SN3, SN18, SN34`) |
| Suite D Delegate Take (`VS-DEL-004`) | Cap/Cooldown Attacks Blocked / Compliant Accepted | `32 / 32` (`16` `>1800 bps`, `16` cooldown) / `16 / 16` (`0` FP) |
| Suite D Finney 128-Subnet Census | `Nakamoto-50 == 1` / Flagship `N33 == 1` / `>= 70%` Monopolies | `83 / 128` (`6484 bps`, `44` N50=2, `1` N50=3) / `13 / 16` / `5` (`SN1, SN3, SN5, SN18, SN34`) |
| 22-Rule Finney OASIS SARIF 2.1.0 | Rules / Total Findings | `22` rules / `82` findings (`65` V2.9 preserved + `17` V3.0: `4` GOV, `4` SLIP, `3` EPI, `6` DEL; `36` CRITICAL, `30` HIGH, `16` MODERATE) |
| Static V3.0 Subnet Autofix (`--scan-dir`) | Vulnerable Fixture Findings & Fixes | `4` findings (`VS-GOV-001`, `VS-SLIP-002`, `VS-EPI-003`, `VS-DEL-004`), `4/4` SARIF `fixes[]` |
| GNU `patch` Remediation Verification | `patch --dry-run -p1` & `patch -p1` | `rc=0` / `rc=0`, `4` files, `4` hunks, post-patch `4 -> 0` findings, `4/4` `py_compile` + runtime call PASS |
| Hardened V3.0 Subnet Fixture (`safe_subnet_v30`) | False Positives | `0` findings (`0` FP) |

## Clean-Room Reproduction Commands

```bash
# 1. Verify committed V3.0 Governance, dTAO Slippage, Epistula & Census report bit-for-bit
python3 -O -B -W error tools/verisubnet_v30_gov_slippage_epistula_auditor.py \
  --verify-report benchmarks/verisubnet_v30_gov_slippage_epistula_report.json

# 2. Validate committed 22-rule Finney Mainnet OASIS SARIF 2.1.0 report
python3 -O -B -W error tools/verisubnet_v30_sarif_and_patch_exporter.py \
  --validate-sarif benchmarks/verisubnet_v30_finney_22rule_code_scanning.sarif.json

# 3. Run static Bittensor V3.0 subnet scan, emit 22-rule SARIF fixes[] + unified diff patch
python3 -O -B -W error tools/verisubnet_v30_sarif_and_patch_exporter.py \
  --scan-dir fixtures/v30_subnet_gov_slippage_epistula/vulnerable_subnet_v30 \
  --out-sarif /tmp/v30_subnet_autofix.sarif.json \
  --emit-patch /tmp/v30_subnet_autofix.patch

# 4. Run all five cumulative test suites (v2.6 + v2.7 + v2.8 + v2.9 + v3.0 = 67 tests)
python3 -O -B -W error -m unittest discover -s tests -p "test_verisubnet_v*.py" -v
```

## Complete 22-Rule OASIS SARIF v2.1.0 Catalog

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

#### VS-GOV-001
- **Name**: `SubnetOwnerHyperparameterTempoRugpull` | **Severity**: `CRITICAL` (`9.2`) | **CWE**: `CWE-284`
- Subnet owner governance update modifies `tempo_blocks` (`< 100` or `> 720`), `immunity_period_blocks` (`< 720`), or `max_allowed_validators` (`< 8`) without a `>= 7200`-block timelock and `>= 3/5` multisig quorum, or exposes real Finney governance/tempo anomalies. Supports machine-applicable SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-SLIP-002
- **Name**: `DtaoStakingSlippageUnboundedAlphaSandwich` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-682`
- dTAO Alpha-to-TAO staking/unstaking routine omits a positive `limit_price_rao`, exceeds `100 bps` `max_slippage_bps`, or enables `allow_partial=True`, or operates on thin-liquidity Finney pools suffering `>= 300 bps` slippage on `500-TAO`-equivalent unstakes. Supports machine-applicable SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-EPI-003
- **Name**: `UnauthenticatedAxonEpistulaSignatureNonceReplay` | **Severity**: `CRITICAL` (`9.3`) | **CWE**: `CWE-294`
- Bittensor Axon Epistula v2 RPC handler accepts requests without verifying `Epistula-Request-Signature` against registered hotkeys, enforcing `abs(now - Epistula-Timestamp) <= 8000 ms`, and deduplicating `Epistula-Uuid` nonces, or exposes Finney thin-validator-set Axon surfaces (`< 8` permits). Supports machine-applicable SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-DEL-004
- **Name**: `UnboundedStakeWeightConcentrationAndDelegateTakeManipulation` | **Severity**: `HIGH` (`8.1`) | **CWE**: `CWE-269`
- Validator delegate take policy permits `take_bps > 1800` (`18%` Bittensor cap), zero increase cooldown (`< 100` tempos), or unbounded single-delegate stake share (`> 3333 bps`), or exposes Finney `Nakamoto-50 == 1` census concentration and `>= 70%` single-delegate stake monopolies. Supports machine-applicable SARIF `results[].fixes[]` and `--emit-patch`.
