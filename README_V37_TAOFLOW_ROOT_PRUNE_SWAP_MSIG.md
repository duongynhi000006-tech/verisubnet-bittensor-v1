# VeriSubnet V3.7 -- TAO-Flow / Multi-Mechanism Sub-Subnet Emission Splits, Root Dividend & recycle_alpha Reserve Accounting, Neuron Pruning & registration_burn Cap Races, hotkey_swap_schedule / childkey_take_rate Ceilings, Substrate multisig_call / ed25519_precompile / subnet_identity & 57-Rule OASIS SARIF 2.1.0 + `--emit-patch` CI Gate

VeriSubnet **v3.7.0** extends the sealed v2.6 / v2.7 / v2.8 / v2.9 / v3.0 / v3.1 / v3.2 / v3.3 / v3.4 / v3.5 / v3.6 Bittensor subnet security suite (`160/160` verbatim upstream files preserved bit-for-bit) from **52 rules to 57 strict OASIS SARIF v2.1.0 Code Scanning rules**, enforcing exact integer-rao (`0` float rao accounting, `0 rao` guarded exposure, `0` socket/DNS imports) invariants across five strictly zero-overlap Bittensor Subtensor attack surfaces:

1. **`TAO-Flow` / Multi-Mechanism (`mechanism_id`) Sub-Subnet Emission Split Hijack (`VS-V37-001`)**: Audits `80` multi-mechanism split configurations (`64/64` attacks blocked across `16` truncated non-`65535` u16 split sums, `16` `32`-mechanism phantom sub-subnet bloat bursts, `16` zero-notice mid-tempo `TAO-Flow` split flips + `100%` owner mechanism siphons, and `16` cross-`mechanism_id` weight replays; `16/16` compliant configs accepted with `0` FP), reducing unguarded `TAO-Flow` hijack exposure from `23,005.310864410 TAO` (`23,005,310,864,410 rao`) -> **`0 rao`**, verifies **`64/64` exact `sum(u16) == 65535` + `divmod` sub-subnet conservation epochs with `0` u16 drift and `0 rao` emission drift**, and flags **`6` high-TVL multi-validator Finney Block `#9,803,883` subnets (`>= 30,000 TAO` & `>= 12` permits)** (`SN4`, `SN8`, `SN9`, `SN44`, `SN56`, `SN64`).
2. **Root Dividend Claim & `recycle_alpha` Reserve Accounting Drain (`VS-V37-002`)**: Audits `80` `root_dividend` claim and `recycle_alpha` reserve transitions (`64/64` attacks blocked across `16` forced `RootClaimType` `Keep->Swap` slippage drains, `16` `1000-rao` dust micro-claim spam + `5000 bps` supply-shock burns, `16` unreconciled `recycle_alpha` burn accounting drifts, and `16` stale-cursor historical dividend replays; `16/16` compliant claims accepted with `0` FP), reducing unguarded reserve drain from `20,963.565287556 TAO` (`20,963,565,287,556 rao`) -> **`0 rao`**, verifies **`64/64` exact integer `recycle_alpha` supply-conservation epochs with `0 rao` drift**, and flags **`6` Finney subnets with `>= 1,050,000 TAO` aggregate direct root stake** (`SN9`, `SN13`, `SN34`, `SN44`, `SN56`, `SN64`).
3. **Neuron Pruning & `registration_burn` Immunity-Window / Burn-Cap Race (`VS-V37-003`)**: Audits `80` `neuron_pruning` and `registration_burn` cap transitions (`64/64` attacks blocked across `16` immune-UID premature pruning evictions, `16` disabled `registration_burn` cap collapses to `1000 rao`, `16` `5,000-TAO` newcomer lockout ceilings, and `16` `32`-eviction single-block pruning floods; `16/16` compliant updates accepted with `0` FP), reducing unguarded pruning griefing from `16,745.811238255 TAO` (`16,745,811,238,255 rao`) -> **`0 rao`**, verifies **`64/64` deterministic `neuron_pruning` priority-queue & `[0.1..100 TAO]` burn-cap epochs with `0` immune evictions and `0` cap violations**, and flags **`5` low-utilization Finney subnets (`<= 8` active neurons)** (`SN3`, `SN18`, `SN19`, `SN21`, `SN34`).
4. **`hotkey_swap_schedule` Cooldown & `childkey_take_rate` Ceiling Bypass (`VS-V37-004`)**: Audits `80` `hotkey_swap_schedule` and `childkey_take_rate` transitions (`64/64` attacks blocked across `16` zero-cooldown rapid hotkey rotations, `16` unauthorized non-coldkey swap schedules, `16` `5000 bps` `childkey_take_rate` ceiling breaches + `0`-block cooldowns, and `16` retroactive mid-epoch dividend skims; `16/16` compliant transitions accepted with `0` FP), reducing unguarded swap/take drain from `19,569.786881903 TAO` (`19,569,786,881,903 rao`) -> **`0 rao`**, verifies **`64/64` next-epoch `childkey_take_rate` settlement epochs with `0 rao` retroactive skim drift**, and flags **`6` dominant-validator Finney subnets (`top1 >= 6500 bps`)** (`SN1`, `SN3`, `SN5`, `SN18`, `SN34`, `SN51`).
5. **Substrate `multisig_call` / `ed25519_precompile` Threshold Replay & `subnet_identity` Hijack (`VS-V37-005`)**: Audits `80` multisig, precompile, and identity operations with **`0` socket/DNS lookups** (`64/64` attacks blocked across `16` `1`-of-N `multisig_call` threshold downgrades + timepoint replays, `16` malleable high-`S` (`S >= L`) `ed25519_precompile` scalars, `16` unauthorized non-owner `subnet_identity` overwrites, and `16` `javascript:`/`http:` phishing URIs; `16/16` compliant calls accepted with `0` FP), reducing unguarded hijack exposure from `23,629.977020420 TAO` (`23,629,977,020,420 rao`) -> **`0 rao`**, verifies **`64/64` canonical `ed25519_precompile` `S < L` scalar checks, `64/64` distinct Blake2b-256 `multisig_call` timepoint digests, and `64/64` phishing URI rejections**, and flags **`5` high-TVL Finney subnets (`>= 60,000 TAO`)** (`SN3`, `SN4`, `SN8`, `SN51`, `SN64`).
6. **Pure-AST V3.7 Static Scanner, 57-Rule SARIF `results[].fixes[]` & Real GNU `patch -p1` Auto-Remediation**: Scans Bittensor subnet Python repositories (`--scan-dir`), emits strict 57-rule OASIS SARIF v2.1.0 with structured `results[].fixes[].artifactChanges[]`, and generates deterministic RFC unified-diff patches verified by GNU `patch --dry-run -p1` & `patch -p1` (`5 -> 0` findings across `5` files / `5` hunks, `5/5` `py_compile` + runtime call verified, `0` false positives on `safe_subnet_v37`, and `0` bidirectional cross-firing overlap against `v2.9` / `v3.0` / `v3.1` / `v3.2` / `v3.3` / `v3.4` / `v3.5` / `v3.6` fixtures).

## Companion Live Hackathon Assets

- **Canonical Repository**: <https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1> (LIVE `main` HEAD `6c1987a5` = `v3.4.0` Core `dbb2b0d4` + `v3.4.0` Pages/Deck `6c1987a5`; `v3.5.0` / `v3.6.0` / `v3.7.0` staged offline pending promotion)
- **Interactive Security Portal (GitHub Pages)**: <https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/>
- **Pitch Deck PDF**: `deck/verisubnet_v34_bittensor_hackathon_deck.pdf` (live Pages/Deck companion spec; `v3.5`/`v3.6`/`v3.7` staged offline)
- **Live Technical Demo Video (150s, HackQuest)**: <https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4>
- **Overlay Safety**: Zero file path collisions against live GitHub Pages/Deck or Demo Video companion assets (no `.github/`, `README.md`, `docs/`, `deck/`, `media/`, or `scripts/`).

## Honest Scope Disclosure (`LOCAL_SIMULATION_BENCHMARK`)

- **Benchmark Classification**: `LOCAL_SIMULATION_BENCHMARK`
- **Finney Mainnet Inputs**: Read-only RPC snapshot at Block `#9,803,883` (`benchmarks/finney_block_9803883_live_snapshot.json`, SHA-256 `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`), plus committed V2.8 and V2.9 benchmark reports.
- **On-Chain Claims**: `live_mainnet_tao_claimed = false`, `live_testnet_netuid_registered = false`, `onchain_extrinsics_broadcast = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`, `paid_gpu_usd = 0.0`.
- **Runtime**: 100% pure Python 3 standard library (`0` third-party PyPI packages, `0` socket/DNS lookups, `0` GPU usage, `$0.00` cloud spend).

## Measured V3.7 Benchmark & Autofix Results

| Verification Surface | Metric | Measured Value |
| --- | --- | --- |
| V3.7 Core Report SHA-256 | `deterministic_core_sha256` | `24796717e113bcd60d70fd6d93dbbc8e37275ff00e5bf887c5748ae0a4ef70bc` |
| Cumulative V3.7 Exposure Eliminated | Total Attacks / Compliant / Rao -> Guarded | `320 / 320` blocked (`80 / 80` compliant, `0` FP) / `103,914.451292544 TAO` (`103,914,451,292,544 rao`) -> `0 rao` |
| Suite 1 TAO-Flow / Mechanism (`VS-V37-001`) | Hijack / u16 & Rao Drift / Finney | `23,005.310864410 TAO` (`23,005,310,864,410 rao`) -> `0 rao` / `0 u16, 0 rao` (`64` ep) / `6` (`SN4, SN8, SN9, SN44, SN56, SN64`) |
| Suite 2 Root Dividend / `recycle_alpha` (`VS-V37-002`) | Drain / Conservation Drift / Finney | `20,963.565287556 TAO` (`20,963,565,287,556 rao`) -> `0 rao` / `0 rao` (`64` ep) / `6` (`SN9, SN13, SN34, SN44, SN56, SN64`) |
| Suite 3 Neuron Pruning / `registration_burn` (`VS-V37-003`) | Grief / Immune Evict & Cap / Finney | `16,745.811238255 TAO` (`16,745,811,238,255 rao`) -> `0 rao` / `0` evict, `0` cap (`64` ep) / `5` (`SN3, SN18, SN19, SN21, SN34`) |
| Suite 4 `hotkey_swap_schedule` / `childkey_take_rate` (`VS-V37-004`) | Drain / Retroactive Skim / Finney | `19,569.786881903 TAO` (`19,569,786,881,903 rao`) -> `0 rao` / `0 rao` (`64` ep) / `6` (`SN1, SN3, SN5, SN18, SN34, SN51`) |
| Suite 5 `multisig_call` / `ed25519_precompile` / `subnet_identity` (`VS-V37-005`) | Hijack / Crypto Probes / DNS / Finney | `23,629.977020420 TAO` (`23,629,977,020,420 rao`) -> `0 rao` / `64 / 64` (`0` DNS) / `5` (`SN3, SN4, SN8, SN51, SN64`) |
| 57-Rule Finney OASIS SARIF 2.1.0 | Rules / Total Findings | `57` rules / `249` findings (`221` V3.6 preserved + `28` V3.7: `6` V37-001, `6` V37-002, `5` V37-003, `6` V37-004, `5` V37-005; `147` CRITICAL, `86` HIGH, `16` MODERATE) |
| Static V3.7 Subnet Autofix (`--scan-dir`) | Vulnerable Fixture Findings & Fixes | `5` findings (`VS-V37-001..005`, `4` CRITICAL, `1` HIGH), `5/5` SARIF `fixes[]` |
| GNU `patch` Remediation Verification | `patch --dry-run -p1` & `patch -p1` | `rc=0` / `rc=0`, `5` files, `5` hunks, post-patch `5 -> 0` findings, `5/5` `py_compile` + runtime call PASS |
| Cross-Fixture Zero-Overlap & Hardened Fixture | `safe_subnet_v37` / `v29..v36` / `v29..v36-on-v37` | `0` / `0` / `0` (strictly zero-overlap across all 57 rules) |

## Clean-Room Reproduction Commands

```bash
# 1. Verify committed V3.7 TAO-Flow, Root-Dividend, Pruning, Hotkey-Swap & Multisig/Ed25519 report bit-for-bit
python3 -O -B -W error tools/verisubnet_v37_taoflow_root_prune_swap_msig_auditor.py \
  --verify-report benchmarks/verisubnet_v37_taoflow_root_prune_swap_msig_report.json

# 2. Validate committed 57-rule Finney Mainnet OASIS SARIF 2.1.0 report
python3 -O -B -W error tools/verisubnet_v37_sarif_and_patch_exporter.py \
  --validate-sarif benchmarks/verisubnet_v37_finney_57rule_code_scanning.sarif.json

# 3. Run static Bittensor V3.7 subnet scan, emit 57-rule SARIF fixes[] + unified diff patch
python3 -O -B -W error tools/verisubnet_v37_sarif_and_patch_exporter.py \
  --scan-dir fixtures/v37_taoflow_root_prune_swap_msig/vulnerable_subnet_v37 \
  --out-sarif /tmp/v37_subnet_autofix.sarif.json \
  --emit-patch /tmp/v37_subnet_autofix.patch

# 4. Run all twelve cumulative test suites (v2.6..v3.7 = 178 tests)
python3 -O -B -W error -m unittest discover -s tests -p "test_verisubnet_v*.py" -v
```

## Complete 57-Rule OASIS SARIF v2.1.0 Catalog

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

#### VS-V36-001
- **Name**: `SubtensorEvmPrecompileAddressMappingAndDelegatecallBypass` | **Severity**: `CRITICAL` (`9.7`) | **CWE**: `CWE-345`
- Subtensor Frontier EVM precompile (`0x0800..0x0805`) handler omits canonical `blake2b_256(b"evm:" || H160)` address mapping, fails to reject `DELEGATECALL` context spoofing, disables cross-VM reentrancy locks, skips Mainnet chain-id `964` domain validation, or exceeds `8` precompile batch calls per transaction. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V36-002
- **Name**: `DendriteSynapseHeaderNonceReplayAndStreamingPayloadDos` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-400`
- Bittensor Dendrite/Synapse RPC handler disables monotonic `bt_header_nonce` replay protection, omits `bt_header_axon_hotkey` response binding, exceeds `4 MiB` (`4,194,304 B`) streaming byte limits, permits `> 30s` slowloris timeouts, or skips SHA-256 `computed_body_hash` validation. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V36-003
- **Name**: `SubtensorUtilityBatchNonAtomicRevertAndPriorityTipMev` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-362`
- Subtensor batch dispatcher permits non-atomic `Utility::batch` partial commits instead of `Utility::batch_all`, allows recursive nesting depth `> 2`, permits `> 16` calls per batch, allows `> 0.01 TAO` (`10,000,000 rao`) priority-tip MEV front-runs, or permits cross-epoch tempo-boundary straddling. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V36-004
- **Name**: `SubnetLeaseAndCrowdloanBeneficiaryRefundHijack` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-284`
- Bittensor subnet-lease and `pallet_crowdloan` controller allows mutable beneficiary hijacking, permits non-pro-rata admin refund sweeps, lowers contributor deposit floor below `0.1 TAO` (`100,000,000 rao`), exceeds `2,628,000`-block lease duration, or dissolves leases with unrefunded escrow. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V36-005
- **Name**: `ValidatorPermitTop64TieBreakAndStaleMetagraphNanBypass` | **Severity**: `HIGH` (`9.0`) | **CWE**: `CWE-682`
- Bittensor validator-permit and weight-normalization pipeline accepts non-finite `NaN`/`Inf` scores, uses non-deterministic Top-64 `vpermit` tie-breaking, permits `> 100`-block stale metagraphs, weakens the `>= 1,000 TAO` `vpermit` Alpha stake floor, or omits exact `u16 == 65535` renormalization. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V37-001
- **Name**: `TaoFlowMultiMechanismSubSubnetEmissionSplitHijack` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-682`
- Bittensor `TAO-Flow` / multi-mechanism (`mechanism_id`) sub-subnet emission split handler omits exact `u16 == 65535` sum conservation, exceeds `4` sub-subnet mechanisms, weakens the `>= 7200`-block split notice window, drops `mechanism_id` weight domain separation, or permits `> 8000 bps` unilateral single-mechanism emission capture. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V37-002
- **Name**: `RootDividendClaimAndRecycleAlphaReserveAccountingDrain` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- Bittensor `root_dividend` claim and `recycle_alpha` reserve handler omits `RootClaimType` lock, lowers claim dust floor below `0.1 TAO` (`100,000,000 rao`), skips exact `recycle_alpha` supply-conservation reconciliation, exceeds `1000 bps` per-epoch `recycle_alpha` burn cap, or disables monotonic dividend epoch cursors. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V37-003
- **Name**: `NeuronPruningAndRegistrationBurnImmunityCapRace` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-400`
- Subtensor `neuron_pruning` and `registration_burn` handler drops the immune-UID pruning shield, disables `[0.1..100 TAO]` (`100,000,000..100,000,000,000 rao`) `registration_burn` clamp bounds, or permits `> 2` pruning evictions per block. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V37-004
- **Name**: `HotkeySwapScheduleCooldownAndChildkeyTakeRateCeilingBypass` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-269`
- Bittensor `hotkey_swap_schedule` and `childkey_take_rate` controller weakens the `>= 7200`-block swap cooldown, omits owning coldkey swap authentication, exceeds the `1800 bps` `childkey_take_rate` ceiling, weakens the `>= 7200`-block take cooldown, or allows retroactive mid-epoch take activation. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V37-005
- **Name**: `SubstrateMultisigCallEd25519PrecompileReplayAndSubnetIdentityHijack` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-347`
- Substrate `multisig_call`, `ed25519_precompile`, and `subnet_identity` handler downgrades multisig quorum below `2`-of-N, disables `(height, index)` timepoint nonce locks, accepts malleable `S >= L` `ed25519_precompile` scalars, permits non-owner `subnet_identity` overwrites, or accepts non-HTTPS/phishing URIs. Supports SARIF `results[].fixes[]` and `--emit-patch`.
