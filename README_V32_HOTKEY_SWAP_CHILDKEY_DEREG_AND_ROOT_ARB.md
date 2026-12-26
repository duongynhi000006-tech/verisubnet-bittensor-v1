# VeriSubnet V3.2 -- Bittensor Hotkey-Swap Hijack, Childkey-Take Oscillation, Yuma Self-Dealing Clipping, UID Deregistration Griefing, Root-Alpha Cross-Subnet Arbitrage & 32-Rule OASIS SARIF 2.1.0 + `--emit-patch` CI Gate

VeriSubnet **v3.2.0** extends the sealed v2.6 / v2.7 / v2.8 / v2.9 / v3.0 / v3.1 Bittensor subnet security suite (`70/70` verbatim upstream files preserved bit-for-bit) from **27 rules to 32 strict OASIS SARIF v2.1.0 Code Scanning rules**, enforcing exact integer-rao (`0` float accounting, `0 rao` unauthorized transfer / drift / insolvency) invariants across five strictly zero-overlap Bittensor dTAO and Subtensor attack surfaces:

1. **Hotkey-Swap / Coldkey-Swap Pending-Weight & Stake-Delegation Hijack (`VS-V32-001`)**: Audits `80` stateful mid-epoch swap transitions (`64/64` hijack payloads blocked across `16` pending-weight carryovers, `16` active-delegation silent redirects without freeze, `16` unrevealed commit orphans, and `16` missing ownership proofs / `< 2`-tempo barriers; `16/16` compliant swaps accepted with `0` FP), reducing unauthorized transfer from `3,003.000113457 TAO` (`3,003,000,113,457 rao`) unguarded -> **`0 rao`** guarded, and flags **`5` real Finney Block `#9,803,883` high-stake swap-carryover targets** (`SN1`, `SN4`, `SN18`, `SN21`, `SN34` with `>= 50%` stake share and `>= 400,000 Alpha` direct top-1 stake).
2. **Child-Hotkey Take-Rate Oscillation & Delegation-Yield Drain (`VS-V32-002`)**: Audits `80` multi-epoch child-hotkey take schedules (`64/64` attacks blocked across `16` payout-boundary take sandwiches, `16` high-frequency take oscillations `< 20`-tempo lock, `16` multi-hop parent+child cascades `> 1800 bps`, and `16` zero-notice upward hikes `< 10` tempos; `16/16` compliant schedules accepted with `0` FP), reducing excess take extraction from `640.000000000 TAO` (`640,000,000,000 rao`) unguarded -> **`0 rao`** guarded with exact **`0 rao` conservation drift** across `128` tempos, and flags **`4` real Finney low-permit high-concentration yield surfaces** (`SN3`, `SN5`, `SN18`, `SN34`).
3. **Validator-Miner Self-Dealing Emission Collusion & Yuma Clique Clipping (`VS-V32-003`)**: Audits `80` exact-integer Yuma consensus (`kappa = 32768`, stake-weighted median clip `C_j = 5500`) epochs (`64/64` collusion attacks blocked across `16` same-coldkey self-votes, `16` unclipped above-consensus weight inflations, `16` reciprocal clique rings `> 2500 bps`, and `16` `kappa < 32768` / disabled bond-EMA penalty exploits; `16/16` honest epochs accepted with `0` FP), reducing excess clique drain from `960.261234448 TAO` (`960,261,234,448 rao`) -> **`0 rao`** guarded with **`0 rao` conservation drift** across `64` epochs, and flags **`4` real Finney `>= 85%` top-2 clique `kappa < 32768` subnets** (`SN1`, `SN3`, `SN18`, `SN34`).
4. **Subnet Immunity-Period & UID Deregistration-Slot Griefing (`VS-V32-004`)**: Audits `80` UID registration and pruning transitions (`64/64` griefing attacks blocked across `16` premature immune-UID evictions, `16` inverted non-lowest prune orders, `16` sub-`0.1 TAO` dust-burn registration bursts `> 1/block`, and `16` disabled burn-difficulty adjustments; `0` immune UIDs evicted, `16/16` compliant prunes accepted with `0` FP), verifies exact **`0 rao` recycle burn accounting drift** across `128` difficulty-adjusted intervals, and flags **`5` real Finney high-churn inactive-slot subnets** (`SN3`, `SN18`, `SN19`, `SN21`, `SN34`).
5. **Root-Proportion vs Alpha-Pool Cross-Subnet Emission Arbitrage & Slippage (`VS-V32-005`)**: Anchored to Finney Block `#9,803,883` `tao_weight_bps = 1800` across all `16` live dTAO pools (`48/48` exact integer `x*y=k` monotonic swaps, `0` violations), blocks `64/64` cross-subnet arbitrage and pool-insolvency attacks (`16` unsmoothed spot-price emission pumps, `16` `> 150 bps` hop slippage drains, `16` sub-`1,000 TAO` reserve-floor insolvency breaches, `16` `> 1800 bps` root-weight / `> 2500 bps` emission-share skews; `16/16` honest rebalances accepted with `0` FP), reducing unguarded arbitrage drain from `37,072.353194113 TAO` (`37,072,353,194,113 rao`) -> **`0 rao`** and **`0 rao` pool insolvency**, and flags **`3` real Finney `>= 10x` root-weighted-to-pool leverage subnets** (`SN13` `13x`, `SN21` `30x`, `SN61` `20x`).
6. **Pure-AST V3.2 Static Scanner, 32-Rule SARIF `results[].fixes[]` & Real GNU `patch -p1` Auto-Remediation**: Scans Bittensor subnet Python repositories (`--scan-dir`), emits strict 32-rule OASIS SARIF v2.1.0 with structured `results[].fixes[].artifactChanges[]`, and generates deterministic RFC unified-diff patches verified by GNU `patch --dry-run -p1` & `patch -p1` (`5 -> 0` findings across `5` files / `5` hunks, `5/5` `py_compile` + runtime call verified, `0` false positives on `safe_subnet_v32`, and `0` cross-firing overlap against `v2.9` / `v3.0` / `v3.1` fixtures).

## Companion Live Hackathon Assets

- **Canonical Repository**: <https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1>
- **Interactive Security Portal (GitHub Pages)**: <https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/>
- **Pitch Deck PDF**: `deck/verisubnet_v28_bittensor_hackathon_deck.pdf` (companion spec: `README_V28_PAGES_AND_DECK.md`)
- **Live Technical Demo Video (150s, HackQuest)**: <https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4>
- **Overlay Safety**: Zero file path collisions against live GitHub Pages/Deck or Demo Video companion assets (no `.github/`, `README.md`, `docs/`, `deck/`, `media/`, or `scripts/`).

## Honest Scope Disclosure (`LOCAL_SIMULATION_BENCHMARK`)

- **Benchmark Classification**: `LOCAL_SIMULATION_BENCHMARK`
- **Finney Mainnet Inputs**: Read-only RPC snapshot at Block `#9,803,883` (`benchmarks/finney_block_9803883_live_snapshot.json`, SHA-256 `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`), plus committed V2.8 and V2.9 benchmark reports.
- **On-Chain Claims**: `live_mainnet_tao_claimed = false`, `live_testnet_netuid_registered = false`, `onchain_extrinsics_broadcast = false`, `fabricated_tx_hashes = 0`, `paid_gpu_usd = 0.0`.
- **Runtime**: 100% pure Python 3 standard library (`0` third-party PyPI packages, `0` GPU usage, `$0.00` cloud spend).

## Measured V3.2 Benchmark & Autofix Results

| Verification Surface | Metric | Measured Value |
| --- | --- | --- |
| V3.2 Core Report SHA-256 | `deterministic_core_sha256` | `62f84d41cd5312aad3fe53c57f5e3e637be047f8064a1a8293899f5142055601` |
| Suite 1 Hotkey/Coldkey Swap (`VS-V32-001`) | Unguarded vs Guarded Transfer / Blocked / Finney | `3,003.000113457 TAO` (`3,003,000,113,457 rao`) -> `0 rao` / `64 / 64` (`16/16` ok, `0` FP) / `5` (`SN1, SN4, SN18, SN21, SN34`) |
| Suite 2 Childkey Take Osc (`VS-V32-002`) | Excess Take / Drift / Blocked / Finney | `640.000000000 TAO` (`640,000,000,000 rao`) -> `0 rao` / `0 rao` (`128` tempos) / `64 / 64` (`16/16` ok, `0` FP) / `4` (`SN3, SN5, SN18, SN34`) |
| Suite 3 Yuma Self-Dealing (`VS-V32-003`) | Clique Drain / Clip `C_j` / Drift / Blocked / Finney | `960.261234448 TAO` (`960,261,234,448 rao`) -> `0 rao` / `C_j=5500` / `0 rao` (`64` epochs) / `64 / 64` (`16/16` ok, `0` FP) / `4` (`SN1, SN3, SN18, SN34`) |
| Suite 4 UID Dereg Griefing (`VS-V32-004`) | Blocked / Immune Evictions / Burn Drift / Finney | `64 / 64` (`16/16` ok, `0` FP) / `0` immune evictions / `0 rao` (`128` intervals) / `5` (`SN3, SN18, SN19, SN21, SN34`) |
| Suite 5 Root-Alpha Arb (`VS-V32-005`) | Arb Drain / Insolvency / `x*y=k` / Blocked / Finney | `37,072.353194113 TAO` (`37,072,353,194,113 rao`) -> `0 rao` / `0 rao` / `48/48` / `64 / 64` (`16/16` ok, `0` FP) / `3` (`SN13` `13x`, `SN21` `30x`, `SN61` `20x`) |
| 32-Rule Finney OASIS SARIF 2.1.0 | Rules / Total Findings | `32` rules / `122` findings (`101` V3.1 preserved + `21` V3.2: `5` V32-001, `4` V32-002, `4` V32-003, `5` V32-004, `3` V32-005; `64` CRITICAL, `42` HIGH, `16` MODERATE) |
| Static V3.2 Subnet Autofix (`--scan-dir`) | Vulnerable Fixture Findings & Fixes | `5` findings (`VS-V32-001..005`, `4` CRITICAL, `1` HIGH), `5/5` SARIF `fixes[]` |
| GNU `patch` Remediation Verification | `patch --dry-run -p1` & `patch -p1` | `rc=0` / `rc=0`, `5` files, `5` hunks, post-patch `5 -> 0` findings, `5/5` `py_compile` + runtime call PASS |
| Cross-Fixture Zero-Overlap & Hardened Fixture | `safe_subnet_v32` / `v29` / `v30` / `v31` / `v3.1-on-v3.2` | `0` / `0` / `0` / `0` / `0` (strictly zero-overlap across all 32 rules) |

## Clean-Room Reproduction Commands

```bash
# 1. Verify committed V3.2 Hotkey-Swap, Childkey, Yuma, Dereg & Root-Arb report bit-for-bit
python3 -O -B -W error tools/verisubnet_v32_hotkey_childkey_dereg_auditor.py \
  --verify-report benchmarks/verisubnet_v32_hotkey_childkey_dereg_report.json

# 2. Validate committed 32-rule Finney Mainnet OASIS SARIF 2.1.0 report
python3 -O -B -W error tools/verisubnet_v32_sarif_and_patch_exporter.py \
  --validate-sarif benchmarks/verisubnet_v32_finney_32rule_code_scanning.sarif.json

# 3. Run static Bittensor V3.2 subnet scan, emit 32-rule SARIF fixes[] + unified diff patch
python3 -O -B -W error tools/verisubnet_v32_sarif_and_patch_exporter.py \
  --scan-dir fixtures/v32_hotkey_childkey_dereg_arb/vulnerable_subnet_v32 \
  --out-sarif /tmp/v32_subnet_autofix.sarif.json \
  --emit-patch /tmp/v32_subnet_autofix.patch

# 4. Run all seven cumulative test suites (v2.6 + v2.7 + v2.8 + v2.9 + v3.0 + v3.1 + v3.2 = 98 tests)
python3 -O -B -W error -m unittest discover -s tests -p "test_verisubnet_v*.py" -v
```

## Complete 32-Rule OASIS SARIF v2.1.0 Catalog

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
- dTAO AMM swap omits `limit_price` / `min_alpha_out` slippage cap (`allow_partial=True`) or exposes `>= 200 bps` TWAP manipulation without `twap_guard_bps`. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-CRV2-001
- **Name**: `CommitRevealV2ValidatorWeightCopyingAndTimingLeak` | **Severity**: `CRITICAL` (`9.2`) | **CWE**: `CWE-362`
- Commit-Reveal v2 validator uses weak/predictable salt (`< 32` bytes), lacks `(netuid, hotkey, version_key)` domain separation, or permits early/copycat reveal timing. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-CRV2-002
- **Name**: `CommitRevealV2ZeroSaltOrCrossSubnetCommitReplay` | **Severity**: `HIGH` (`8.3`) | **CWE**: `CWE-347`
- Subnet disables Commit-Reveal v2 (`commit_reveal_weights_enabled=False`) or sets `commit_reveal_period=0`, exposing cross-subnet and same-tempo commit replay. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-EXT-001
- **Name**: `SubtensorExtrinsicReplayAndMissingMortalityGuard` | **Severity**: `CRITICAL` (`9.1`) | **CWE**: `CWE-294`
- Subtensor signed extrinsic uses immortal era (`era='immortal'` / `0x00`) or omits `genesis_hash`, `spec_version`, `tx_version`, and monotonic `nonce` replay protection. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-GOV-001
- **Name**: `SubnetOwnerHyperparameterTempoRugpull` | **Severity**: `CRITICAL` (`9.2`) | **CWE**: `CWE-284`
- Subnet owner governance update modifies `tempo_blocks` (`< 100` or `> 720`), `immunity_period_blocks` (`< 720`), or `max_allowed_validators` (`< 8`) without a `>= 7200`-block timelock and `>= 3/5` multisig quorum. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-SLIP-002
- **Name**: `DtaoStakingSlippageUnboundedAlphaSandwich` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-682`
- dTAO Alpha-to-TAO unstaking routine omits positive `limit_price_rao`, exceeds `100 bps` `max_slippage_bps`, or enables `allow_partial=True`. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-EPI-003
- **Name**: `UnauthenticatedAxonEpistulaSignatureNonceReplay` | **Severity**: `CRITICAL` (`9.3`) | **CWE**: `CWE-294`
- Bittensor Axon Epistula v2 RPC handler accepts requests without verifying `Epistula-Request-Signature`, enforcing `<= 8000 ms` drift, and deduplicating `Epistula-Uuid` nonces. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-DEL-004
- **Name**: `UnboundedStakeWeightConcentrationAndDelegateTakeManipulation` | **Severity**: `HIGH` (`8.1`) | **CWE**: `CWE-269`
- Validator delegate take policy permits `take_bps > 1800`, missing `100`-tempo cooldown, or `> 3333 bps` single-validator share. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V31-001
- **Name**: `DtaoAlphaPoolBidirectionalSlippageSandwichInvariant` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- Bidirectional dTAO alpha-pool `add_stake`/`remove_stake` handler omits positive `min_out_rao`, `<= 150 bps` `max_price_impact_bps`, or `x*y=k` constant-product invariant verification. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V31-002
- **Name**: `SubnetOwnerTakeRateAndEmissionBurnManipulation` | **Severity**: `CRITICAL` (`9.2`) | **CWE**: `CWE-284`
- Subnet owner fee/emission policy permits `owner_take_bps > 1800`, silent `emission_burn_bps > 2000`, combined `> 3000 bps`, `< 10` notice tempos, or `tempo_blocks` outside `[100, 720]`. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V31-003
- **Name**: `CommitRevealV3WeightRevealEpochDriftReplay` | **Severity**: `HIGH` (`8.6`) | **CWE**: `CWE-294`
- Commit-Reveal v3 weight-reveal handler allows stale/replayed salts, premature (`< 1` tempo) or expired (`> 3` tempos) reveal windows, unbound cross-epoch commitments, or `tempo_blocks` outside `[100, 720]`. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V31-004
- **Name**: `ValidatorDelegationRoundingDustDrainAccountingDrift` | **Severity**: `HIGH` (`8.4`) | **CWE**: `CWE-682`
- Multi-nominator validator delegation accounting omits a `>= 100,000,000 rao` (`0.1 TAO`) dust floor or exact integer `divmod` zero-drift remainder reconciliation (`max_rounding_drift_rao != 0`). Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V31-005
- **Name**: `ColdkeySwapAndChildkeyTakePrivilegeEscalation` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-269`
- Coldkey-swap or childkey-take administrative handler omits `>= 36,000`-block swap cooldown, multisig approval, `<= 1800 bps` childkey take ceiling, `>= 7,200`-block childkey cooldown, or valid `[1, 65535]` u16 childkey proportion sum. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V32-001
- **Name**: `HotkeyColdkeySwapPendingWeightAndStakeHijack` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-362`
- Hotkey-swap or coldkey-swap transition handler carries over pending weights/commits or redirects active delegation without flushing pending weights, invalidating unrevealed commits, freezing delegation on swap, verifying destination ownership proof, and enforcing a `>= 2`-tempo swap epoch barrier. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V32-002
- **Name**: `ChildHotkeyTakeRateOscillationAndYieldDrain` | **Severity**: `CRITICAL` (`9.3`) | **CWE**: `CWE-682`
- Multi-epoch child-hotkey take-rate scheduler allows payout-boundary take sandwiching, `> 100 bps` step jumps, `< 20`-tempo lock windows, `< 10`-tempo upward take notice delays, or `> 1800 bps` multi-hop parent+child take cascades. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V32-003
- **Name**: `ValidatorMinerSelfDealingAndCliqueWeightClipping` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-284`
- Yuma consensus scoring handler permits same-coldkey self-voting, skips stake-weighted median `C_j` weight clipping, sets `yuma_kappa_u16 < 32768`, permits reciprocal clique share `> 2500 bps`, or disables bond EMA penalization. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V32-004
- **Name**: `SubnetImmunityPeriodAndUidDeregistrationGriefing` | **Severity**: `HIGH` (`8.7`) | **CWE**: `CWE-400`
- UID registration and pruning guard permits premature eviction of immune UIDs, violates strictly-lowest non-immune prune ordering, lowers recycle burn below `100,000,000 rao` (`0.1 TAO`), allows `> 1` registration/block, or disables burn-difficulty adjustment. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V32-005
- **Name**: `RootProportionVsAlphaPoolCrossSubnetEmissionArbitrage` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- Cross-subnet emission router prices allocation on manipulable spot Alpha price instead of EMA price, exceeds `150 bps` cross-subnet hop slippage, weakens the `>= 1,000 TAO` pool reserve solvency floor, exceeds `1800 bps` root weight, or exceeds `2500 bps` single-subnet emission share. Supports SARIF `results[].fixes[]` and `--emit-patch`.
