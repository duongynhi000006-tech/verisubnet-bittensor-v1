# VeriSubnet V3.5 -- Bittensor Immunity Recycle Griefing, Axon SSRF/Sybil Rings, Yuma Weight-Vector DoS, Validator Delegate-Take Rug-Pulls, Tempo-Skew Dynamic Burn EMA & 47-Rule OASIS SARIF 2.1.0 + `--emit-patch` CI Gate

VeriSubnet **v3.5.0** extends the sealed v2.6 / v2.7 / v2.8 / v2.9 / v3.0 / v3.1 / v3.2 / v3.3 / v3.4 Bittensor subnet security suite (`124/124` verbatim upstream files preserved bit-for-bit) from **42 rules to 47 strict OASIS SARIF v2.1.0 Code Scanning rules**, enforcing exact integer-rao (`0` float accounting, `0 rao` guarded grief / Sybil / starvation / take-skim / burn-EMA drift, `0` DNS lookups) invariants across five strictly zero-overlap Bittensor Subtensor attack surfaces:

1. **Neuron Registration / Immunity-Period Recycle Griefing & Burned-Register Spam (`VS-V35-001`)**: Audits `80` stateful `burned_register` transitions (`64/64` attacks blocked across `16` disabled rate-limit floods, `16` unbounded `> 3` regs/interval slot-exhaustion bursts, `16` `< 5,000`-block shortened immunity windows, and `16` sub-floor `< 0.1 TAO` burn / `0` pruning-grace configs; `16/16` compliant registrations accepted with `0` FP), reducing unguarded grief loss from `4,343.722279237 TAO` (`4,343,722,279,237 rao`) -> **`0 rao`** and evicted honest UIDs from `240` -> **`0`** with **`0 rao` burn conservation drift** across `64` intervals, and flags **`5` real Finney Block `#9,803,883` sparse-active / overcapacity eviction-surface subnets** (`SN3`, `SN18`, `SN19`, `SN21`, `SN34`).
2. **Axon Endpoint SSRF IP Spoofing, IPv4-Mapped IPv6 Bypass & Duplicate-IP Sybil Ring (`VS-V35-002`)**: Audits `80` `serve_axon` endpoint registrations using pure-stdlib `ipaddress.ip_address(...)` with **`0` DNS lookups** (`64/64` attacks blocked across `16` cloud metadata `169.254.169.254` SSRF targets, `16` IPv4-mapped IPv6 `::ffff:169.254.169.254` / `::ffff:127.0.0.1` bypasses, `16` RFC1918/ULA/CGNAT `100.64.0.0/10` + privileged port `22` endpoints, and `16` duplicate-IP Sybil rings; `16/16` compliant global-unicast endpoints accepted with `0` FP), reducing Sybil capture from `8,232.929592459 TAO` (`8,232,929,592,459 rao`) -> **`0 rao`** with **`64/64` SSRF probes blocked** (`0` Sybil IPs guarded), and flags **`5` real Finney low-permit / high-Gini Sybil subnets** (`SN3`, `SN13`, `SN18`, `SN21`, `SN34`).
3. **Yuma Consensus Weight-Vector Saturation, Zero-Sum DoS & Self-Weight Dividend Starvation (`VS-V35-003`)**: Audits `80` exact-integer Yuma weight-vector submissions (`max_attack_gini = 10000 bps` vs `max_compliant_gini = 1688 bps`; `64/64` attacks blocked across `16` all-zero weight-vector DoS attacks, `16` single-UID `65535` saturation floods, `16` `> 500 bps` self-weight outliers, and `16` `> 7500 bps` extreme Gini skews; `16/16` honest weight vectors accepted with `0` FP), reducing unguarded dividend starvation from `8,621.924094337 TAO` (`8,621,924,094,337 rao`) -> **`0 rao`** with **`0 rao` dividend conservation drift** across `64` epochs, and flags **`5` real Finney `>= 8000 bps` Gini or `< 4` nonzero-target subnets** (`SN1`, `SN3`, `SN4`, `SN21`, `SN34`).
4. **Validator `delegate_take` Instantaneous Rug-Pull Lacking Timelock, Step Cap & Notice Window (`VS-V35-004`)**: Audits `80` validator take-rate update schedules (`64/64` attacks blocked across `16` over-cap `> 1800 bps` hikes, `16` instantaneous `> 200 bps` step jumps, `16` `< 7,200`-block timelock / `< 3,600`-block delegator notice bypasses, and `16` mid-epoch take skims; `16/16` compliant scheduled updates accepted with `0` FP), reducing delegator take-skim loss from `9,870.751861017 TAO` (`9,870,751,861,017 rao`) -> **`0 rao`** with **`0 rao` settlement drift** across `64` epochs, and flags **`6` real Finney `>= 4.2M` delegated Alpha-out subnets** (`SN4`, `SN8`, `SN9`, `SN44`, `SN51`, `SN61`).
5. **Multi-Block Tempo-Skew Dynamic Burn-Fee & Stale `moving_price` EMA Manipulation (`VS-V35-005`)**: Audits `80` dynamic burn-fee and `moving_price` EMA adjustment windows across all `16` live Finney pools (`64/64` attacks blocked across `16` unclamped EMA alpha flash spikes, `16` stale `> 360`-block EMA replays, `16` hyper-fast `tempo=99` / extended `tempo=7200` skews outside `[180..720]`, and `16` `> 1500 bps` single-step burn jumps; `16/16` compliant epochs accepted with `0` FP), reducing unguarded burn-fee skew from `8,864.066856318 TAO` (`8,864,066,856,318 rao`) -> **`0 rao`**, verifies **`128/128` EMA burn epochs with `0 rao` conservation drift** (`final_ema_moving_price_e9 = 249163046`), and flags **`6` real Finney off-standard tempo or high-EMA-sensitivity subnets** (`SN1`, `SN13`, `SN18`, `SN19`, `SN21`, `SN61`).
6. **Pure-AST V3.5 Static Scanner, 47-Rule SARIF `results[].fixes[]` & Real GNU `patch -p1` Auto-Remediation**: Scans Bittensor subnet Python repositories (`--scan-dir`), emits strict 47-rule OASIS SARIF v2.1.0 with structured `results[].fixes[].artifactChanges[]`, and generates deterministic RFC unified-diff patches verified by GNU `patch --dry-run -p1` & `patch -p1` (`5 -> 0` findings across `5` files / `5` hunks, `5/5` `py_compile` + runtime call verified, `0` false positives on `safe_subnet_v35`, and `0` bidirectional cross-firing overlap against `v2.9` / `v3.0` / `v3.1` / `v3.2` / `v3.3` / `v3.4` fixtures).

## Companion Live Hackathon Assets

- **Canonical Repository**: <https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1>
- **Interactive Security Portal (GitHub Pages)**: <https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/>
- **Pitch Deck PDF**: `deck/verisubnet_v32_bittensor_hackathon_deck.pdf` (companion spec: `README_V32_PAGES_AND_DECK.md`)
- **Live Technical Demo Video (150s, HackQuest)**: <https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4>
- **Overlay Safety**: Zero file path collisions against live GitHub Pages/Deck or Demo Video companion assets (no `.github/`, `README.md`, `docs/`, `deck/`, `media/`, or `scripts/`).

## Honest Scope Disclosure (`LOCAL_SIMULATION_BENCHMARK`)

- **Benchmark Classification**: `LOCAL_SIMULATION_BENCHMARK`
- **Finney Mainnet Inputs**: Read-only RPC snapshot at Block `#9,803,883` (`benchmarks/finney_block_9803883_live_snapshot.json`, SHA-256 `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`), plus committed V2.8 and V2.9 benchmark reports.
- **On-Chain Claims**: `live_mainnet_tao_claimed = false`, `live_testnet_netuid_registered = false`, `onchain_extrinsics_broadcast = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`, `paid_gpu_usd = 0.0`.
- **Runtime**: 100% pure Python 3 standard library (`0` third-party PyPI packages, `0` DNS lookups, `0` GPU usage, `$0.00` cloud spend).

## Measured V3.5 Benchmark & Autofix Results

| Verification Surface | Metric | Measured Value |
| --- | --- | --- |
| V3.5 Core Report SHA-256 | `deterministic_core_sha256` | `8966b9029b92cac4cbf60a304869f47863e387d6c8f2895426c4b248e4da5dc9` |
| Cumulative V3.5 Exposure Eliminated | Total Attacks / Compliant / Rao -> Guarded | `320 / 320` blocked (`80 / 80` compliant, `0` FP) / `39,933.394683368 TAO` (`39,933,394,683,368 rao`) -> `0 rao` |
| Suite 1 Immunity Griefing (`VS-V35-001`) | Grief Drain / Evicted / Drift / Finney | `4,343.722279237 TAO` (`4,343,722,279,237 rao`) -> `0 rao` / `240 -> 0` UIDs / `0 rao` (`64` iv) / `5` (`SN3, SN18, SN19, SN21, SN34`) |
| Suite 2 Axon SSRF & Sybil (`VS-V35-002`) | Sybil Capture / SSRF Probes / DNS / Finney | `8,232.929592459 TAO` (`8,232,929,592,459 rao`) -> `0 rao` / `64 / 64` blocked / `0` DNS / `5` (`SN3, SN13, SN18, SN21, SN34`) |
| Suite 3 Yuma Weight DoS (`VS-V35-003`) | Starvation / Gini / Drift / Finney | `8,621.924094337 TAO` (`8,621,924,094,337 rao`) -> `0 rao` / `10000` vs `1688` bps / `0 rao` (`64` ep) / `5` (`SN1, SN3, SN4, SN21, SN34`) |
| Suite 4 Delegate-Take Rug-Pull (`VS-V35-004`) | Take Skim / Drift / Blocked / Finney | `9,870.751861017 TAO` (`9,870,751,861,017 rao`) -> `0 rao` / `0 rao` (`64` ep) / `64 / 64` / `6` (`SN4, SN8, SN9, SN44, SN51, SN61`) |
| Suite 5 Tempo-Skew Burn EMA (`VS-V35-005`) | Burn Skew / Reconciled / Finney | `8,864.066856318 TAO` (`8,864,066,856,318 rao`) -> `0 rao` / `128 / 128` (`0 rao`) / `6` (`SN1, SN13, SN18, SN19, SN21, SN61`) |
| 47-Rule Finney OASIS SARIF 2.1.0 | Rules / Total Findings | `47` rules / `194` findings (`167` V3.4 preserved + `27` V3.5: `5` V35-001, `5` V35-002, `5` V35-003, `6` V35-004, `6` V35-005; `108` CRITICAL, `70` HIGH, `16` MODERATE) |
| Static V3.5 Subnet Autofix (`--scan-dir`) | Vulnerable Fixture Findings & Fixes | `5` findings (`VS-V35-001..005`, `3` CRITICAL, `2` HIGH), `5/5` SARIF `fixes[]` |
| GNU `patch` Remediation Verification | `patch --dry-run -p1` & `patch -p1` | `rc=0` / `rc=0`, `5` files, `5` hunks, post-patch `5 -> 0` findings, `5/5` `py_compile` + runtime call PASS |
| Cross-Fixture Zero-Overlap & Hardened Fixture | `safe_subnet_v35` / `v29..v34` / `v29..v34-on-v35` | `0` / `0` / `0` (strictly zero-overlap across all 47 rules) |

## Clean-Room Reproduction Commands

```bash
# 1. Verify committed V3.5 immunity, Axon SSRF, Yuma DoS, delegate_take & tempo-burn report bit-for-bit
python3 -O -B -W error tools/verisubnet_v35_immunity_axon_and_take_auditor.py \
  --verify-report benchmarks/verisubnet_v35_immunity_axon_and_take_report.json

# 2. Validate committed 47-rule Finney Mainnet OASIS SARIF 2.1.0 report
python3 -O -B -W error tools/verisubnet_v35_sarif_and_patch_exporter.py \
  --validate-sarif benchmarks/verisubnet_v35_finney_47rule_code_scanning.sarif.json

# 3. Run static Bittensor V3.5 subnet scan, emit 47-rule SARIF fixes[] + unified diff patch
python3 -O -B -W error tools/verisubnet_v35_sarif_and_patch_exporter.py \
  --scan-dir fixtures/v35_immunity_axon_and_take/vulnerable_subnet_v35 \
  --out-sarif /tmp/v35_subnet_autofix.sarif.json \
  --emit-patch /tmp/v35_subnet_autofix.patch

# 4. Run all ten cumulative test suites (v2.6..v3.5 = 146 tests)
python3 -O -B -W error -m unittest discover -s tests -p "test_verisubnet_v*.py" -v
```

## Complete 47-Rule OASIS SARIF v2.1.0 Catalog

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

#### VS-V33-001
- **Name**: `CommitRevealV3DrandTimelockReplayAndWindowGriefing` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-347`
- Commit-Reveal v3 Drand timelock reveal handler skips Drand beacon signature verification, allows replayed rounds, opens reveals before `360` blocks, permits `> 720`-block reveal-window withholding, or omits `[500..2500] bps` unrevealed commit slashing. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V33-002
- **Name**: `SenateTriumvirateQuorumSpoofAndEmergencyVetoBypass` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-284`
- Senate/Triumvirate governance handler permits `< 6667 bps` proposal quorum spoofing, omits Triumvirate emergency veto cosign, reuses expired proposal votes, reduces review timelock below `1440` blocks, or fails to cap single-senator weight at `<= 1500 bps`. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V33-003
- **Name**: `ColdkeyProxyMultisigAnyDelegatePrivilegeEscalation` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-269`
- Coldkey proxy and multisig delegate handler permits `ProxyType::Any` for staking, weakens multisig below `2-of-N`, leaves ephemeral proxies unrevoked past `7200` blocks, or bypasses the `>= 360`-block `proxy.announce` challenge window. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V33-004
- **Name**: `LiquidAlphaWeightCopyingEwmaSybilDividendSiphon` | **Severity**: `HIGH` (`8.6`) | **CWE**: `CWE-345`
- Liquid-Alpha and EWMA validator bond scorer disables Liquid-Alpha bounds, permits `> 9200 bps` lagged weight-copying correlation, sets `liquid_alpha_high_u16 > 58982`, skips `>= 4`-tempo bond warmup, or omits lagged mimicry slashing. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V33-005
- **Name**: `DynamicEmissionPoolDustTruncationAndReserveDrift` | **Severity**: `HIGH` (`8.5`) | **CWE**: `CWE-682`
- Dynamic emission-pool reconciler drops integer remainder dust, permits nonzero rao drift, omits recycle-burn vs alpha-reserve reconciliation, lowers distribution floor below `1000 rao`, or fails to cap `alpha_out/alpha_in` overhang at `<= 20000 bps`. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V34-001
- **Name**: `DtaoPoolLiquiditySnipingFrontRunAndCommitWindowLock` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-362`
- dTAO `add_stake_limit` handler disables `limit_price` enforcement, exceeds `100 bps` snipe slippage, permits partial fills, omits a `>= 2`-block entry commit window, or accepts `< 20,000 TAO` shallow pools. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V34-002
- **Name**: `AlphaStakeUnwindingSlippageDrainAndReserveKInvariant` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-682`
- Alpha `remove_stake_limit` handler disables price floor enforcement, skips post-unwind `k_after >= k_before` invariant checks, allows `> 1500 bps` pool reserve shock, reduces cooldown below `360` blocks, or exceeds `1000 bps` per-tempo unwind share. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V34-003
- **Name**: `ColdkeySwapScheduleTimelockAndMultisigQuorumHijack` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-269`
- `schedule_swap_coldkey` handler weakens the 5-day (`>= 36,000`-block) timelock, lowers multisig quorum below `2-of-N` or drops quorum proof verification, leaves stake unfrozen during the swap arbitration window, or permits proxy-initiated coldkey swaps. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V34-004
- **Name**: `NeuronWeightSetBriberyCommitRevealBypassAndCopyCollusion` | **Severity**: `HIGH` (`8.8`) | **CWE**: `CWE-345`
- Validator weight-submission handler permits direct `set_weights` bypassing `commit_weights`, allows `> 1500 bps` PoI bribe divergence, permits `> 9000 bps` copy-weighting cosine collusion, weakens commit salt entropy below `256` bits, or omits `[500..2500] bps` bribe slashing. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V34-005
- **Name**: `CrossSubnetRootAlphaEmissionsManipulationAndStaleTempoCheckpoint` | **Severity**: `HIGH` (`8.7`) | **CWE**: `CWE-682`
- Cross-subnet emission checkpoint router prices allocations on spot price instead of EMA, accepts `> 360`-block stale tempo checkpoints, exceeds `1800 bps` root emission proportion, permits `> 500 bps` single-epoch emission swings, or drops exact `0 rao` checkpoint conservation. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V35-001
- **Name**: `NeuronRegistrationImmunityRecycleGriefingAndBurnedRegisterSpam` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-400`
- Subnet `burned_register` handler disables registration rate limiting, exceeds `3` regs per adjustment interval, weakens neuron immunity below `5,000` blocks, lowers minimum recycle burn below `100,000,000 rao` (`0.1 TAO`), or drops `< 2` pruning-score grace epochs. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V35-002
- **Name**: `AxonEndpointSsrfIpSpoofingAndDuplicateIpSybilRing` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-918`
- Bittensor `serve_axon` endpoint validator accepts non-global/loopback/metadata/RFC1918/ULA/CGNAT (`100.64.0.0/10`) or IPv4-mapped IPv6 (`::ffff:169.254.169.254`, `::ffff:127.0.0.1`) SSRF addresses, privileged ports `< 1024`, `> 1` UID per IP, or `> 4` UIDs per cluster prefix (zero-DNS pure-stdlib `ipaddress`). Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V35-003
- **Name**: `YumaWeightVectorSaturationZeroSumAndOutlierDividendStarvation` | **Severity**: `HIGH` (`8.8`) | **CWE**: `CWE-682`
- Yuma consensus weight-vector sanitizer permits zero-sum DoS vectors, `< 4` nonzero weight targets, `> 3500 bps` single-UID weight saturation, `> 500 bps` self-weight outliers, or `> 7500 bps` weight-vector Gini concentration starving honest dividends. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V35-004
- **Name**: `ValidatorDelegateTakeInstantaneousRugPullAndMissingNoticeWindow` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-285`
- Validator `delegate_take` scheduler permits `> 1800 bps` take caps, instantaneous `> 200 bps` single-step increases, `< 7,200`-block timelocks, `< 3,600`-block delegator notice windows, or mid-epoch take activation skimming pending delegator dividends. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V35-005
- **Name**: `TempoSkewDynamicBurnFeeAndStaleMovingPriceEmaManipulation` | **Severity**: `HIGH` (`8.7`) | **CWE**: `CWE-682`
- Dynamic burn-fee and `moving_price` EMA controller disables EMA alpha clamping, permits `> 360`-block stale `moving_price` windows, allows burn-adjustment tempos outside `[180..720]` blocks, or allows `> 1500 bps` single-step burn-fee swings. Supports SARIF `results[].fixes[]` and `--emit-patch`.
