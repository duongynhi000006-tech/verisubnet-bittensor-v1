# VeriSubnet V3.8 -- Cross-Coldkey transfer_stake/swap_stake, pow_register Difficulty/Nonce-Replay, dissolve_network/set_subnet_locked, Subnet Hyperparameter Poisoning, Subtensor EVM evm_withdraw/eth_chain_id & 62-Rule OASIS SARIF 2.1.0 + `--emit-patch` CI Gate (60+ Rules Milestone)

VeriSubnet **v3.8.0** extends the sealed v2.6..v3.7 Bittensor subnet security suite (`178/178` verbatim upstream files preserved bit-for-bit) from **57 rules to 62 strict OASIS SARIF v2.1.0 Code Scanning rules (60+ Rules Milestone!)**, enforcing exact integer-rao and integer-wei (`0` float rao/wei accounting, `0 rao` guarded exposure, `0` socket/DNS imports, explicit `TMPDIR`/`TEMP`/`TMP` environment hardening) invariants across five strictly zero-overlap Bittensor Subtensor attack surfaces:

1. **Cross-Coldkey `transfer_stake` & `swap_stake` Slippage, Origin Sig & Conservation Bypass (`VS-V38-001`)**: Audits `80` cross-coldkey / cross-subnet stake transfer and swap transitions (`64/64` attacks blocked across `16` unauthorized non-origin `transfer_stake` calls, `16` unbounded `5000 bps` `swap_stake` sandwich slippage drains, `16` zero min-output floor dust drains, and `16` unreconciled cross-subnet stake migration accounting drifts; `16/16` compliant swaps accepted with `0` FP), reducing unguarded exposure from `24,025.515128421 TAO` (`24,025,515,128,421 rao`) -> **`0 rao`**, verifies **`64/64` exact integer cross-subnet stake conservation epochs with `0 rao` drift**, and flags **`5` high-liquidity Finney Block `#9,803,883` subnets (`alpha_out >= 4,200,000` & `TAO pool >= 50,000 TAO`)** (`SN4`, `SN8`, `SN9`, `SN44`, `SN51`).
2. **`pow_register` Difficulty Floor, Nonce-Replay Lock, Block-Rate Cap & 256-Bit Work-Target Bypass (`VS-V38-002`)**: Audits `80` `pow_register` seal admission checks (`64/64` attacks blocked across `16` difficulty-floor collapses to `1`, `16` reused PoW nonce replays across blocks/hotkeys, `16` `64`-reg/block Sybil bursts exceeding `<= 3/block`, and `16` forged seals bypassing 256-bit work-target verification; `16/16` compliant seals accepted with `0` FP), reducing unguarded PoW Sybil exposure from `19,649.786881903 TAO` (`19,649,786,881,903 rao`) -> **`0 rao`**, verifies **`64/64` exact 256-bit integer `digest_int * difficulty < 2^256` valid-seal acceptances, `64/64` forged-seal rejections, and `64/64` distinct SHA-256 nonce-replay keys**, and flags **`6` elevated-slot or low-active Finney subnets** (`SN3`, `SN4`, `SN18`, `SN19`, `SN34`, `SN51`).
3. **`dissolve_network` & `set_subnet_locked` Owner Auth, Timelock Notice, Deposit Floor & Pool Refund Conservation (`VS-V38-003`)**: Audits `80` subnet dissolution and lock-deposit operations (`64/64` attacks blocked across `16` unauthorized non-owner `dissolve_network` calls, `16` zero-block instant rug-pull dissolutions bypassing the `>= 7200`-block notice timelock, `16` zero-TAO `set_subnet_locked` deposit collapses below `100 TAO`, and `16` unreconciled pro-rata pool refund leaks; `16/16` compliant operations accepted with `0` FP), reducing unguarded dissolution rug exposure from `26,160.974722460 TAO` (`26,160,974,722,460 rao`) -> **`0 rao`**, verifies **`64/64` exact largest-remainder integer pro-rata refund epochs with `0 rao` conservation drift**, and flags **`5` concentrated high-TVL Finney subnets (`top1 >= 5000 bps` & `>= 30,000 TAO`)** (`SN3`, `SN4`, `SN5`, `SN34`, `SN51`).
4. **Subnet Hyperparameter Poisoning: `weights_version_key`, `bonds_moving_avg` & `activity_cutoff` Bounds (`VS-V38-004`)**: Audits `80` subnet hyperparameter updates (`64/64` attacks blocked across `16` sudden `+9999` `weights_version_key` validator lockout jumps, `16` frozen `1,000,000` (`100%`) `bonds_moving_avg` cartel lock-ins, `16` single-block `activity_cutoff = 1` validator deactivation attacks, and `16` zero-cooldown hyperparameter whiplash oscillations; `16/16` compliant updates accepted with `0` FP), reducing unguarded hyperparameter poisoning exposure from `17,927.981616329 TAO` (`17,927,981,616,329 rao`) -> **`0 rao`**, verifies **`64/64` exact integer `[500000..975000]` `bonds_moving_avg` EMA epochs with `0` u16 out-of-range overflows**, and flags **`6` non-standard tempo or high-Top3 Finney subnets (`tempo != 360` or `top3 >= 9000 bps`)** (`SN1`, `SN3`, `SN5`, `SN18`, `SN19`, `SN34`).
5. **Subtensor EVM `evm_withdraw` & `eth_chain_id` EIP-155 Binding, secp256k1 Low-S, Replay & Exact `wei -> rao` Conservation (`VS-V38-005`)**: Audits `80` Subtensor EVM bridge withdrawal operations with **`0` socket/DNS lookups** (`64/64` attacks blocked across `16` cross-chain EIP-155 signature replays (`Testnet 945` vs `Finney 964`), `16` malleable high-S (`s > SECP256K1_N // 2`) secp256k1 signatures, `16` replayed withdrawal nonces, and `16` non-`10^9`-aligned wei dust truncation losses; `16/16` compliant withdrawals accepted with `0` FP), reducing unguarded EVM bridge exposure from `25,076.135733563 TAO` (`25,076,135,733,563 rao`) -> **`0 rao`**, verifies **`64/64` secp256k1 high-S rejections, `64/64` exact `10^9` integer `wei -> rao` conversions (`0 wei` drift), `64/64` sub-rao dust rejections, and `64/64` distinct EIP-155 replay keys**, and flags **`6` high-TVL Finney subnets (`>= 55,000 TAO`)** (`SN3`, `SN4`, `SN8`, `SN44`, `SN51`, `SN64`).
6. **Pure-AST V3.8 Static Scanner, 62-Rule SARIF `results[].fixes[]` & Real GNU `patch -p1` Auto-Remediation**: Scans Bittensor subnet Python repositories (`--scan-dir`), emits strict 62-rule OASIS SARIF v2.1.0 with structured `results[].fixes[].artifactChanges[]`, and generates deterministic RFC unified-diff patches verified by GNU `patch --dry-run -p1` & `patch -p1` (`5 -> 0` findings across `5` files / `5` hunks, `5/5` `py_compile` + runtime call verified, `0` false positives on `safe_subnet_v38`, and `0` bidirectional cross-firing overlap against `v2.9` / `v3.0` / `v3.1` / `v3.2` / `v3.3` / `v3.4` / `v3.5` / `v3.6` / `v3.7` fixtures).

## Companion Live Hackathon Assets

- **Canonical Repository**: <https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1> (LIVE `main` HEAD `f1b34e70` = `v3.7.0` Core `f64fac62` + `v3.7.0` Pages/Deck `f1b34e70`; `v3.8.0` staged offline pending promotion)
- **Interactive Security Portal (GitHub Pages)**: <https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/>
- **Pitch Deck PDF**: `deck/verisubnet_v37_bittensor_hackathon_deck.pdf` (live `v3.7.0` Pages/Deck companion spec; `v3.8` staged offline)
- **Live Technical Demo Video (150s, HackQuest)**: <https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4>
- **Overlay Safety**: Zero file path collisions against live GitHub Pages/Deck or Demo Video companion assets (no `.github/`, `README.md`, `docs/`, `deck/`, `media/`, or `scripts/`).

## Honest Scope Disclosure (`LOCAL_SIMULATION_BENCHMARK`)

- **Benchmark Classification**: `LOCAL_SIMULATION_BENCHMARK`
- **Finney Mainnet Inputs**: Read-only RPC snapshot at Block `#9,803,883` (`benchmarks/finney_block_9803883_live_snapshot.json`, SHA-256 `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`), plus committed V2.8 and V2.9 benchmark reports.
- **On-Chain Claims**: `live_mainnet_tao_claimed = false`, `live_testnet_netuid_registered = false`, `onchain_extrinsics_broadcast = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`, `paid_gpu_usd = 0.0`.
- **Runtime**: 100% pure Python 3 standard library (`0` third-party PyPI packages, `0` socket/DNS lookups, `0` GPU usage, `$0.00` cloud spend).

## Measured V3.8 Benchmark & Autofix Results

| Verification Surface | Metric | Measured Value |
| --- | --- | --- |
| V3.8 Core Report SHA-256 | `deterministic_core_sha256` | `4a5ac34f20b0113020debc613da01ec05e7df3259b32078ffcc144cbdc1aa167` |
| Cumulative V3.8 Exposure Eliminated | Total Attacks / Compliant / Rao -> Guarded | `320 / 320` blocked (`80 / 80` compliant, `0` FP) / `112,840.394082676 TAO` (`112,840,394,082,676 rao`) -> `0 rao` |
| Suite 1 `transfer_stake` / `swap_stake` (`VS-V38-001`) | Slippage & Origin / Conservation Drift / Finney | `24,025.515128421 TAO` (`24,025,515,128,421 rao`) -> `0 rao` / `0 rao` (`64` ep) / `5` (`SN4, SN8, SN9, SN44, SN51`) |
| Suite 2 `pow_register` Difficulty & Replay (`VS-V38-002`) | Sybil / 256-Bit Seals & Nonces / Finney | `19,649.786881903 TAO` (`19,649,786,881,903 rao`) -> `0 rao` / `64 / 64` valid & forged, `64` nonces / `6` (`SN3, SN4, SN18, SN19, SN34, SN51`) |
| Suite 3 `dissolve_network` / `set_subnet_locked` (`VS-V38-003`) | Dissolution Rug / Refund Drift / Finney | `26,160.974722460 TAO` (`26,160,974,722,460 rao`) -> `0 rao` / `0 rao` (`64` ep) / `5` (`SN3, SN4, SN5, SN34, SN51`) |
| Suite 4 Subnet Hyperparameter Poisoning (`VS-V38-004`) | Poisoning / EMA u16 Bounds / Finney | `17,927.981616329 TAO` (`17,927,981,616,329 rao`) -> `0 rao` / `0` overflow (`64` ep) / `6` (`SN1, SN3, SN5, SN18, SN19, SN34`) |
| Suite 5 EVM `evm_withdraw` / `eth_chain_id` (`VS-V38-005`) | Bridge Drain / Low-S, `wei->rao`, DNS / Finney | `25,076.135733563 TAO` (`25,076,135,733,563 rao`) -> `0 rao` / `64 / 64`, `0 wei` drift, `0` DNS / `6` (`SN3, SN4, SN8, SN44, SN51, SN64`) |
| 62-Rule Finney OASIS SARIF 2.1.0 | Rules / Total Findings | `62` rules / `277` findings (`249` V3.7 preserved + `28` V3.8: `5` V38-001, `6` V38-002, `5` V38-003, `6` V38-004, `6` V38-005; `169` CRITICAL, `92` HIGH, `16` MODERATE) |
| Static V3.8 Subnet Autofix (`--scan-dir`) | Vulnerable Fixture Findings & Fixes | `5` findings (`VS-V38-001..005`, `4` CRITICAL, `1` HIGH), `5/5` SARIF `fixes[]` |
| GNU `patch` Remediation Verification | `patch --dry-run -p1` & `patch -p1` | `rc=0` / `rc=0`, `5` files, `5` hunks, post-patch `5 -> 0` findings, `5/5` `py_compile` + runtime call PASS |
| Cross-Fixture Zero-Overlap & Hardened Fixture | `safe_subnet_v38` / `v29..v37` / `v29..v37-on-v38` | `0` / `0` / `0` (strictly zero-overlap across all 62 rules) |

## Clean-Room Reproduction Commands

```bash
# 1. Verify committed V3.8 xStake, PoW-Register, Dissolve-Lock, Hyperparams & EVM Withdraw report bit-for-bit
python3 -O -B -W error tools/verisubnet_v38_xstake_pow_dissolve_hyper_evm_auditor.py \
  --verify-report benchmarks/verisubnet_v38_xstake_pow_dissolve_hyper_evm_report.json

# 2. Validate committed 62-rule Finney Mainnet OASIS SARIF 2.1.0 report
python3 -O -B -W error tools/verisubnet_v38_sarif_and_patch_exporter.py \
  --validate-sarif benchmarks/verisubnet_v38_finney_62rule_code_scanning.sarif.json

# 3. Run static Bittensor V3.8 subnet scan, emit 62-rule SARIF fixes[] + unified diff patch
python3 -O -B -W error tools/verisubnet_v38_sarif_and_patch_exporter.py \
  --scan-dir fixtures/v38_xstake_pow_dissolve_hyper_evm/vulnerable_subnet_v38 \
  --out-sarif /tmp/v38_subnet_autofix.sarif.json \
  --emit-patch /tmp/v38_subnet_autofix.patch

# 4. Run all thirteen cumulative test suites (v2.6..v3.8 = 194 tests)
python3 -O -B -W error -m unittest discover -s tests -p "test_verisubnet_v*.py" -v
```

## Complete 62-Rule OASIS SARIF v2.1.0 Catalog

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

#### VS-V38-001
- **Name**: `TransferStakeAndSwapStakeCrossColdkeySlippageOriginBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-284`
- Bittensor Subtensor `transfer_stake` and `swap_stake` handler omits origin coldkey signature authorization, disables `<= 300 bps` swap slippage bounds, collapses the `>= 0.1 TAO` (`100,000,000 rao`) min-output floor, or permits unreconciled cross-subnet stake migration accounting drift. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V38-002
- **Name**: `PowRegisterDifficultyNonceReplayAndRateCapBypass` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- Bittensor Subtensor `pow_register` handler weakens the `>= 10,000,000` difficulty floor, disables `(netuid, block, hotkey, nonce)` replay locking, exceeds `3` PoW registrations per block, or skips exact 256-bit integer work-target verification (`digest_int * difficulty < 2^256`). Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V38-003
- **Name**: `DissolveNetworkAndSubnetLockedTimelockPoolRefundBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-285`
- Bittensor Subtensor `dissolve_network` and `set_subnet_locked` handler omits subnet owner coldkey authentication, weakens the `>= 7200`-block dissolution notice timelock, collapses the `>= 100 TAO` (`100,000,000,000 rao`) lock deposit floor, or allows unreconciled pro-rata pool refund conservation drift. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V38-004
- **Name**: `SubnetHyperparamWeightsVersionBondsAvgActivityCutoffPoisoning` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-400`
- Bittensor Subtensor subnet hyperparameter controller omits monotonic `weights_version_key` guards, permits out-of-range `bonds_moving_avg` outside `[500000..975000]`, drops `activity_cutoff` below `360` blocks, or disables the `>= 360`-block hyperparameter update cooldown. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V38-005
- **Name**: `EvmWithdrawEthChainIdEip155LowSReplayAndWeiToRaoConservationBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-345`
- Subtensor EVM `evm_withdraw` and `eth_chain_id` handler omits EIP-155 chain-ID binding (`964` Finney / `945` Testnet), accepts malleable secp256k1 high-S (`s > SECP256K1_N // 2`) signatures, disables withdrawal nonce-replay locking, or silently truncates sub-rao wei dust (`amount_wei % 10^9 != 0`). Supports SARIF `results[].fixes[]` and `--emit-patch`.
