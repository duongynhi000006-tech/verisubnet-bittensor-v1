# VeriSubnet V4.1 -- set_mechanism_weights, serve_prometheus, set_root_claim_type, pallet_drand::write_pulse, subnet_moving_alpha & 77-Rule OASIS SARIF 2.1.0 + `--emit-patch` CI Gate (Landmark 75+ Rules Milestone)

VeriSubnet **v4.1.0** extends the sealed v2.6..v4.0 Bittensor subnet security suite (`232/232` verbatim upstream files preserved bit-for-bit) from **72 rules to 77 strict OASIS SARIF v2.1.0 Code Scanning rules (crossing the landmark 75+ rules milestone with 365 Finney Mainnet findings!)**, enforcing exact integer-rao and integer-bps (`0` float rao accounting, `0 rao` guarded exposure, `0` socket/DNS imports, explicit `TMPDIR`/`TEMP`/`TMP` environment hardening) invariants across five strictly zero-overlap Bittensor Subtensor mainnet attack surfaces:

1. **`pallet_subtensor::set_mechanism_weights` `mecid` Bounds, Domain Binding, Rate-Limit, u16 Sum & Cross-Mechanism Replay Guard (`VS-V41-001`)**: Audits `80` multi-mechanism weight submission operations (`64/64` attacks blocked across `16` domain-unbound cross-mechanism replays, `16` out-of-range `mecid >= 4` injections, `16` zero-cooldown spam / `u16 > 65535` weight-sum overflows, and `16` stale cross-mecid replay nonces; `16/16` compliant submissions accepted with `0` FP), reducing unguarded multi-mechanism exposure from `31,345.169666953 TAO` (`31,345,169,666,953 rao`) -> **`0 rao`**, verifies **`64/64` out-of-bounds `mecid` rejections, `64/64` cross-mecid replay rejections, `64/64` weight-sum overflow rejections, and `64/64` distinct SHA-256 `mecid` domain digests**, and flags **`7` concentrated high-TVL Finney Block `#9,803,883` subnets (`TAO pool >= 30,000 TAO` & `top1 >= 4500 bps`)** (`SN3`, `SN4`, `SN5`, `SN8`, `SN9`, `SN34`, `SN51`).
2. **`pallet_subtensor::serve_prometheus` Hotkey Auth, Private/Loopback/Metadata/CGNAT/IPv4-Mapped SSRF Rejection, Port Floor & Sybil Cap (`VS-V41-002`)**: Audits `80` Prometheus telemetry endpoint registrations using zero-DNS pure-stdlib `ipaddress` parsing (`64/64` attacks blocked across `16` spoofed hotkey overwrites, `16` cloud metadata `169.254.169.254` / loopback / RFC1918 / CGNAT / IPv4-mapped IPv6 SSRF endpoints, `16` privileged port `< 1024` + `0`-block churn spams, and `16` `32`-endpoint single-IP Sybil storms; `16/16` compliant registrations accepted with `0` FP), reducing unguarded Prometheus SSRF exposure from `25,520.974722460 TAO` (`25,520,974,722,460 rao`) -> **`0 rao`**, verifies **`64/64` SSRF IP rejections, `64/64` privileged-port rejections, and `64/64` single-IP Sybil collision rejections**, and flags **`7` thin active-set Finney subnets (`active_neurons <= 9` & `top1 >= 4400 bps`)** (`SN3`, `SN4`, `SN18`, `SN19`, `SN21`, `SN34`, `SN51`).
3. **`pallet_subtensor::set_root_claim_type` Coldkey Auth, `KeepSubnets <= 16` Bloat Cap, Cooldown, Auto-Swap Slippage & Active Netuid Check (`VS-V41-003`)**: Audits `80` Root `Keep` / `Swap` / `KeepSubnets` routing mutations (`64/64` attacks blocked across `16` unauthorized coldkey flips, `16` unbounded `256`-netuid `KeepSubnets` vector bloat payloads, `16` zero-cooldown per-tempo Keep/Swap sandwiches with `5000 bps` auto-swap slippage drain, and `16` dissolved netuid injections; `16/16` compliant routing mutations accepted with `0` FP), reducing unguarded Root routing exposure from `27,760.652700258 TAO` (`27,760,652,700,258 rao`) -> **`0 rao`**, verifies **`64/64` oversized `KeepSubnets` rejections, `64/64` cooldown-sandwich rejections, and `64/64` auto-swap slippage rejections**, and flags **`7` deep TAO-pool Finney subnets (`>= 50,000 TAO`)** (`SN3`, `SN4`, `SN8`, `SN9`, `SN44`, `SN51`, `SN64`).
4. **`pallet_drand::write_pulse` Quicknet BLS12-381 Sig, Chain Hash Lock, Monotonic Round Step, `<= 2`-Step Skew & `>= 50 TAO` Relayer Bond (`VS-V41-004`)**: Audits `80` Drand Quicknet beacon pulse ingestion operations (`64/64` attacks blocked across `16` forged BLS12-381 signatures unlocking CRv3 timelocks early, `16` rogue non-Quicknet beacon chain hashes, `16` stale/replayed round rewinds, and `16` `+500`-round future-skew injections with `0 TAO` unbonded relayer spam; `16/16` compliant pulses accepted with `0` FP), reducing unguarded timelock-pulse exposure from `29,831.893910527 TAO` (`29,831,893,910,527 rao`) -> **`0 rao`**, verifies **`64/64` forged-BLS rejections, `64/64` non-monotonic round rejections, `64/64` future-skew rejections, and `64/64` distinct SHA-256 pulse commitments**, and flags **`6` high-TVL Finney subnets (`TAO pool >= 45,000 TAO` & `active_neurons <= 12`)** (`SN3`, `SN4`, `SN8`, `SN9`, `SN44`, `SN51`).
5. **`pallet_admin_utils::sudo_set_subnet_moving_alpha` & `set_stake_limit` Governance Sig, `[50..500] bps` EMA Clamping, Cooldown & Stake-Limit Floor (`VS-V41-005`)**: Audits `80` dTAO moving-price EMA and stake-limit policy updates (`64/64` attacks blocked across `16` unauthorized governance mutations, `16` `9500 bps` single-block flash-loan spot price oracle takeovers, `16` `0 bps` frozen-EMA lockouts with `0`-block retuning, and `16` collapsed `0`-rao stake-limit slippage floors; `16/16` compliant updates accepted with `0` FP), reducing unguarded EMA-oracle exposure from `24,710.974722460 TAO` (`24,710,974,722,460 rao`) -> **`0 rao`**, verifies **`64/64` oracle-takeover rejections, `64/64` frozen-alpha rejections, `64/64` cooldown-bypass rejections, and `0 rao` integer EMA conservation drift across `64/64` probes**, and flags **`5` high `alpha_in` Finney subnets (`TAO pool >= 15,000 TAO` & `alpha_in >= 3,200,000`)** (`SN1`, `SN13`, `SN19`, `SN34`, `SN56`).
6. **Pure-AST V4.1 Static Scanner, 77-Rule SARIF `results[].fixes[]`, `63`-Mode `action.yml` & Real GNU `patch -p1` Auto-Remediation**: Scans Bittensor subnet Python repositories (`--scan-dir`), emits strict 77-rule OASIS SARIF v2.1.0 with structured `results[].fixes[].artifactChanges[]`, and generates deterministic RFC unified-diff patches verified by GNU `patch --dry-run -p1` & `patch -p1` (`5 -> 0` findings across `5` files / `5` hunks, `5/5` `py_compile` + runtime call verified, `0` false positives on `safe_subnet_v41`, and `0` bidirectional cross-firing overlap against all `12/12` prior fixture directories `v2.9..v4.0`).

## Companion Live Hackathon Assets

- **Canonical Repository**: <https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1> (LIVE `main` HEAD `79a595fb` = `v3.9.0` Pages/Deck atop `2d2ba9bc` `v3.8.0` 60s Video R2 atop `5dd26d20` LIVE `v4.0.0` Core `72R/333F`; `v4.1.0` Core `77R/365F` staged offline pending promotion)
- **Interactive Security Portal (GitHub Pages)**: <https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/>
- **Pitch Deck PDF**: `deck/verisubnet_v39_bittensor_hackathon_deck.pdf` (live `v3.9.0` Pages/Deck companion spec; `v4.0`/`v4.1` staged offline)
- **Live Technical Demo Video (150s, HackQuest)**: <https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4>
- **Overlay Safety**: Zero file path collisions against live GitHub Pages/Deck or Demo Video companion assets (no `.github/`, `README.md`, `docs/`, `deck/`, `media/`, or `scripts/`).

## Honest Scope Disclosure (`LOCAL_SIMULATION_BENCHMARK`)

- **Benchmark Classification**: `LOCAL_SIMULATION_BENCHMARK`
- **Finney Mainnet Inputs**: Read-only RPC snapshot at Block `#9,803,883` (`benchmarks/finney_block_9803883_live_snapshot.json`, SHA-256 `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`), plus committed V2.8 and V2.9 benchmark reports.
- **On-Chain Claims**: `live_mainnet_tao_claimed = false`, `live_testnet_netuid_registered = false`, `onchain_extrinsics_broadcast = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`, `paid_gpu_usd = 0.0`.
- **Runtime**: 100% pure Python 3 standard library (`0` third-party PyPI packages, `0` socket/DNS lookups, `0` GPU usage, `$0.00` cloud spend).

## Measured V4.1 Benchmark & Autofix Results

| Verification Surface | Metric | Measured Value |
| --- | --- | --- |
| V4.1 Core Report SHA-256 | `deterministic_core_sha256` | `60b229af69ab0173f6206189c87f7e5de31db4a34927ce627242623b3d723a34` |
| Cumulative V4.1 Exposure Eliminated | Total Attacks / Compliant / Rao -> Guarded | `320 / 320` blocked (`80 / 80` compliant, `0` FP) / `139,169.665722658 TAO` (`139,169,665,722,658 rao`) -> `0 rao` |
| Suite 1 `set_mechanism_weights` (`VS-V41-001`) | mecid Bounds / Probes / Finney | `31,345.169666953 TAO` (`31,345,169,666,953 rao`) -> `0 rao` / `64 / 64` oob, replay, u16 & digests / `7` (`SN3, SN4, SN5, SN8, SN9, SN34, SN51`) |
| Suite 2 `serve_prometheus` (`VS-V41-002`) | SSRF & Sybil / Probes / Finney | `25,520.974722460 TAO` (`25,520,974,722,460 rao`) -> `0 rao` / `64 / 64` SSRF, port & Sybil / `7` (`SN3, SN4, SN18, SN19, SN21, SN34, SN51`) |
| Suite 3 `set_root_claim_type` (`VS-V41-003`) | KeepSubnets & Swap / Probes / Finney | `27,760.652700258 TAO` (`27,760,652,700,258 rao`) -> `0 rao` / `64 / 64` bloat, sandwich & slippage / `7` (`SN3, SN4, SN8, SN9, SN44, SN51, SN64`) |
| Suite 4 `pallet_drand::write_pulse` (`VS-V41-004`) | Quicknet BLS12-381 / Probes / Finney | `29,831.893910527 TAO` (`29,831,893,910,527 rao`) -> `0 rao` / `64 / 64` BLS, monotonic, skew & commits / `6` (`SN3, SN4, SN8, SN9, SN44, SN51`) |
| Suite 5 `subnet_moving_alpha` (`VS-V41-005`) | EMA Oracle & Limit / Probes / Finney | `24,710.974722460 TAO` (`24,710,974,722,460 rao`) -> `0 rao` / `64 / 64` takeover, freeze, cooldown & `0 rao` drift / `5` (`SN1, SN13, SN19, SN34, SN56`) |
| 77-Rule Finney OASIS SARIF 2.1.0 | Rules / Total Findings | `77` rules / `365` findings (`333` V4.0 preserved + `32` V4.1: `7` V41-001, `7` V41-002, `7` V41-003, `6` V41-004, `5` V41-005; `240` CRITICAL, `109` HIGH, `16` MODERATE; `SN61 RedTeam` `0` new V4.1 findings) |
| Static V4.1 Subnet Autofix (`--scan-dir`) | Vulnerable Fixture Findings & Fixes | `5` findings (`VS-V41-001..005`, `4` CRITICAL, `1` HIGH), `5/5` SARIF `fixes[]` |
| GNU `patch` Remediation Verification | `patch --dry-run -p1` & `patch -p1` | `rc=0` / `rc=0`, `5` files, `5` hunks, post-patch `5 -> 0` findings, `5/5` `py_compile` + runtime call PASS |
| Cross-Fixture Zero-Overlap & Hardened Fixture | `safe_subnet_v41` / `v29..v40` / `v29..v40-on-v41` | `0` / `0` / `0` (strictly zero-overlap across all 77 rules) |

## Clean-Room Reproduction Commands

```bash
# 1. Verify committed V4.1 set_mechanism_weights, serve_prometheus, set_root_claim_type, drand::write_pulse & subnet_moving_alpha report bit-for-bit
python3 -O -B -W error tools/verisubnet_v41_mecweights_prom_claimtype_drand_movalpha_auditor.py \
  --verify-report benchmarks/verisubnet_v41_mecweights_prom_claimtype_drand_movalpha_report.json

# 2. Validate committed 77-rule Finney Mainnet OASIS SARIF 2.1.0 report
python3 -O -B -W error tools/verisubnet_v41_sarif_and_patch_exporter.py \
  --validate-sarif benchmarks/verisubnet_v41_finney_77rule_code_scanning.sarif.json

# 3. Run static Bittensor V4.1 subnet scan, emit 77-rule SARIF fixes[] + unified diff patch
python3 -O -B -W error tools/verisubnet_v41_sarif_and_patch_exporter.py \
  --scan-dir fixtures/v41_mecweights_prom_claimtype_drand_movalpha/vulnerable_subnet_v41 \
  --out-sarif /tmp/v41_subnet_autofix.sarif.json \
  --emit-patch /tmp/v41_subnet_autofix.patch

# 4. Run all sixteen cumulative test suites (v2.6..v4.1 = 243 tests)
python3 -O -B -W error -m unittest discover -s tests -p "test_verisubnet_v*.py" -v
```

## Complete 77-Rule OASIS SARIF v2.1.0 Catalog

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

#### VS-V39-001
- **Name**: `MevShieldSubmitEncryptedNextBlockRevealAndPayloadIntegrityBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-327`
- Bittensor Subtensor `MevShield` (`mev_shield` / `submit_encrypted`) handler omits `NextKey` epoch binding, disables AEAD ciphertext integrity tag verification, exceeds `16,384` bytes payload cap, disables duplicate commitment replay dedup, or permits `> 2`-block reveal holdback lag. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V39-002
- **Name**: `DtaoClmmTickOrderZeroLiquidityFeeAndPositionAccountingBypass` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- Bittensor dTAO Concentrated Liquidity CLMM (`add_liquidity` / `modify_position` / `remove_liquidity`) handler permits inverted `tick_low >= tick_high` bounds, skips tick-spacing alignment, allows zero-liquidity phantom fee claims, collapses the `>= 0.1 TAO` (`100,000,000 rao`) position liquidity floor, or omits exact `0 rao` position reserve conservation. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V39-003
- **Name**: `AssociateEvmKeyEip712ChainId964NonceAndBindingOverwriteBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-345`
- Bittensor Subtensor `associate_evm_key` handler omits EIP-712 structured domain separation, fails to bind Subtensor `chain_id` (`964` Finney / `945` Testnet), skips EIP-2 low-S H160 ECDSA ownership proof, omits block-number expiry, or allows silent overwrites of existing hotkey `<->` H160 bindings. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V39-004
- **Name**: `ColdkeyAutoStakeHotkeyAndUnstakeAllAlphaSlippageAuthBypass` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-284`
- Bittensor Subtensor `set_coldkey_auto_stake_hotkey` and `unstake_all_alpha` handler omits coldkey origin signature authorization, skips registered-hotkey validation, disables `<= 250 bps` mass-liquidation AMM impact caps, or permits cross-subnet `unstake_all_alpha` rao accounting drift. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V39-005
- **Name**: `StartCallServingRateLimitAndWeightsSetRateLimitBypass` | **Severity**: `HIGH` (`8.8`) | **CWE**: `CWE-770`
- Bittensor Subtensor `start_call`, `serving_rate_limit`, and `weights_set_rate_limit` controller omits subnet owner authentication on activation, weakens the `>= 360`-block warmup floor, collapses `serving_rate_limit` outside `[50..1440]` or `weights_set_rate_limit` outside `[100..720]`, or disables the irreversible once-only `start_call` guard. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V40-001
- **Name**: `BurnAlphaDeflationShockSolvencyFloorAndSupplyConservationBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-682`
- Bittensor `pallet_subtensor::burn_alpha` handler omits owner origin signature verification, exceeds the `<= 500 bps` single-burn deflation-shock cap, collapses the `>= 0.1 Alpha` (`100,000,000 rao`) dust floor or `>= 100 Alpha` (`100,000,000,000 rao`) post-burn solvency floor, or disables exact `0 rao` supply conservation. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V40-002
- **Name**: `PalletCommitmentsMaxSpaceDepositRateLimitAndRevealSpoofBypass` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-400`
- Bittensor `pallet_commitments::set_commitment` handler omits hotkey origin signature authentication, exceeds the `<= 128`-byte `MaxSpace` `raw_fields` cap, collapses the `>= 0.1 TAO` (`100,000,000 rao`) deposit floor or `[100..720]`-block rate-limit bounds, or disables reveal-block timestamp integrity checks against model plagiarism. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V40-003
- **Name**: `AdminFreezeWindowTempoBoundaryHyperparamFrontRunBypass` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-362`
- Bittensor `pallet_admin_utils::sudo_set_admin_freeze_window` controller omits governance signature authorization, weakens `[10..120]`-block freeze-window bounds, disables the tempo-boundary hyperparameter mutation lock, or fails to reject nested batch call smuggling across the freeze boundary. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V40-004
- **Name**: `SafeModeAndTxPauseCircuitBreakerDurationAndEscapeHatchBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-284`
- Subtensor `pallet_safe_mode` and `pallet_tx_pause` circuit-breaker controller omits `>= 3/5` Triumvirate quorum authentication, exceeds the `[360..7200]`-block duration cap, collapses the `>= 100 TAO` (`100,000,000,000 rao`) entry deposit floor, blocks the emergency unstake escape-hatch whitelist, or weakens the `>= 360`-block re-entry cooldown. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V40-005
- **Name**: `RootRegisterTop64StakeFloorEvictionOrderAndSybilCapBypass` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-285`
- Bittensor SN0 `pallet_subtensor::root_register` Top-64 admission handler omits coldkey signature authorization, collapses the `>= 1,000 TAO` (`1,000,000,000,000 rao`) stake floor, disables lowest-stake eviction order enforcement, weakens the `>= 360`-block registration cooldown, or exceeds the `1`-slot-per-coldkey Senate Sybil cap. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V41-001
- **Name**: `MechanismWeightsDomainBindingCapAndCrossMecidReplayBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-345`
- Bittensor `pallet_subtensor::set_mechanism_weights` / `commit_mechanism_weights` handler omits `mecid` domain-bound signature authentication, exceeds the `<= 4` sub-subnet mechanism cap, collapses `[100..720]`-block weight rate-limit bounds, permits `u16` weight-sum overflow above `65,535`, or disables cross-mechanism replay nonce protection. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V41-002
- **Name**: `ServePrometheusSsrfPrivateIpPortCollisionAndRateLimitBypass` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-918`
- Bittensor `pallet_subtensor::serve_prometheus` handler omits hotkey origin signature authentication, accepts private/loopback/metadata/CGNAT/IPv4-mapped IPv6 SSRF endpoints (`169.254.169.254`, `127.0.0.1`, `100.64.0.0/10`, `::ffff:169.254.169.254`), permits privileged ports `< 1024`, collapses `[50..720]`-block serve cooldown, or permits `> 2` Prometheus endpoints per IP. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V41-003
- **Name**: `RootClaimTypeKeepSubnetsBloatCooldownAndAutoSwapSlippageBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-682`
- Bittensor `pallet_subtensor::set_root_claim_type` (`Keep` / `Swap` / `KeepSubnets`) controller omits coldkey origin signature authentication, exceeds the `<= 16` `KeepSubnets` vector cardinality cap, weakens the `[360..7200]`-block switch cooldown, exceeds the `<= 200 bps` auto-swap slippage cap, or fails to validate active netuids. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V41-004
- **Name**: `DrandWritePulseBls12381SigMonotonicRoundAndQuicknetChainBypass` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-347`
- Bittensor `pallet_drand::write_pulse` beacon ingestion handler omits Quicknet BLS12-381 signature verification, drops Quicknet chain-hash pinning, allows non-monotonic/replayed rounds, permits `> 2`-step future round skew enabling early CRv3 decryption, or weakens the `>= 50 TAO` (`50,000,000,000 rao`) relayer bond floor. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V41-005
- **Name**: `SubnetMovingAlphaEmaOracleTakeoverAndStakeLimitBypass` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-285`
- Bittensor `pallet_admin_utils::sudo_set_subnet_moving_alpha` and `set_stake_limit` controller omits governance signature authorization, breaks `[50..500] bps` EMA smoothing clamping enabling flash-loan spot price takeover or frozen-price lockouts, weakens the `>= 720`-block update cooldown, or collapses the `>= 10 TAO` (`10,000,000,000 rao`) stake-limit slippage floor. Supports SARIF `results[].fixes[]` and `--emit-patch`.
