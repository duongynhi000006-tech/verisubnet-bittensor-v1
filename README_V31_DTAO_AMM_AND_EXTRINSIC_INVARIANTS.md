# VeriSubnet V3.1 -- Bittensor dTAO Bidirectional AMM, Owner Emission-Burn, CRv3 Epoch Drift, Delegation Dust-Drain, Coldkey/Childkey Escalation & 27-Rule OASIS SARIF 2.1.0 + `--emit-patch` CI Gate

VeriSubnet **v3.1.0** extends the sealed v2.6 / v2.7 / v2.8 / v2.9 / v3.0 Bittensor subnet security suite (`52/52` verbatim upstream files preserved bit-for-bit) from **22 rules to 27 strict OASIS SARIF v2.1.0 Code Scanning rules**, enforcing unified `100 <= tempo <= 720` cadence and exact integer-rao zero-drift accounting across five new Bittensor dTAO and Subtensor extrinsic security surfaces:

1. **dTAO Alpha-Pool Bidirectional Slippage & Sandwich Invariant (`VS-V31-001`)**: Replays `1,024` exact integer-rao constant-product `x*y=k` swaps (`k_after >= k_before` verified on `1,024/1,024` swaps, `0` violations) across all `16` real Finney Mainnet Block `#9,803,883` dTAO pools in BOTH swap directions (`add_stake` TAO->Alpha and `remove_stake` Alpha->TAO): `256` adversarial bidirectional sandwiches extracting `3,702.853980023 TAO` (`3,702,853,980,023 rao`) unguarded -> **`0 rao`** guarded (`256/256` blocked, `256/256` honest bidirectional swaps filled with `100%` liveness), and flags **`4` real Finney thin-liquidity pools** (`SN13` `314 bps`, `SN18` `586 bps`, `SN21` `775 bps`, `SN61` `536 bps` on a `500-TAO` bidirectional swap probe).
2. **Subnet Owner Take-Rate & Emission-Burn Manipulation (`VS-V31-002`)**: Audits `80` owner fee/emission policy updates (`64/64` adversarial mutations blocked across `16` `> 1800 bps` owner take hikes, `16` `> 2000 bps` silent emission burns, `16` `> 200 bps` mid-epoch spikes / `< 10` notice tempos, and `16` unsafe tempos outside `[100, 720]`; `16/16` compliant proposals accepted with `0` false rejects), proves exact `0 rao` conservation drift across `128` emission tempos while blocking `1,600.000000000 TAO` in silent unguarded emission burn -> **`0 rao`**, and flags **`3` real Finney tempo-anchor anomalies** (`SN1`, `SN18`, `SN19`).
3. **Commit-Reveal v3 Weight-Reveal Epoch Drift & Replay (`VS-V31-003`)**: Audits `80` CRv3 reveal envelopes bound with `BLAKE2b-256` over `(domain, netuid, commit_epoch, tempo_blocks, hotkey_id, salt_hex, weights_csv)` (`64/64` attacks blocked across `16` stale/replayed salts, `16` premature/expired reveal windows, `16` unbound cross-epoch commitments, and `16` tempo drifts outside `[100, 720]`; `16/16` valid reveals accepted with `0` false rejects), and flags **`3` real Finney CRv3 tempo-drift subnets** (`SN1`, `SN18`, `SN19`).
4. **Validator Delegation Rounding & Dust-Drain Accounting Drift (`VS-V31-004`)**: Simulates `128` multi-nominator stake/reward/unstake cycles (`2,048` nominator distributions with adversarial prime rao weights), proving untracked floor division leaks **`1,026 rao`** of cumulative dust drift whereas guarded exact `divmod` deterministic largest-remainder reconciliation preserves **`0 rao` exact drift** across `128/128` cycles, blocks **`32/32`** dust-drain / unreconciled rounding attacks (`16/16` compliant accepted, `0` FP), and flags **`4` real Finney high-overhang dust-amplified subnets** (`SN13` `189x`, `SN18` `403x`, `SN21` `649x`, `SN61` `529x`).
5. **Coldkey-Swap & Childkey-Take Privilege Escalation (`VS-V31-005`)**: Audits `80` administrative coldkey/childkey updates (`64/64` escalations blocked across `16` `< 36,000`-block swap cooldowns, `16` single-signer coldkey swaps, `8` `> 1800 bps` childkey takes, `8` `< 7,200`-block childkey cooldowns, and `16` invalid/overflowed u16 childkey proportion sums; `16/16` compliant accepted with `0` FP), and flags **`5` real Finney `>= 70%` single-hotkey high-impact escalation targets** (`SN1`, `SN3`, `SN5`, `SN18`, `SN34`).
6. **Pure-AST V3.1 Static Scanner, 27-Rule SARIF `results[].fixes[]` & Real GNU `patch -p1` Auto-Remediation**: Scans Bittensor subnet Python repositories (`--scan-dir`), emits strict 27-rule OASIS SARIF v2.1.0 with structured `results[].fixes[].artifactChanges[]`, and generates deterministic RFC unified-diff patches verified by GNU `patch --dry-run -p1` & `patch -p1` (`5 -> 0` findings across `5` files / `5` hunks, `5/5` `py_compile` + runtime import/call verified, `0` false positives on hardened fixtures).

## Companion Live Hackathon Assets

- **Interactive Security Portal (GitHub Pages)**: <https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/>
- **Pitch Deck PDF**: `deck/verisubnet_v28_bittensor_hackathon_deck.pdf` (companion spec: `README_V28_PAGES_AND_DECK.md`)
- **Live Technical Demo Video (150s, HackQuest)**: <https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4>
- **Overlay Safety**: Zero file path collisions against live GitHub Pages/Deck companion assets (no `.github/`, `README.md`, `docs/`, `deck/`, `media/`, or `scripts/`).

## Honest Scope Disclosure (`LOCAL_SIMULATION_BENCHMARK`)

- **Benchmark Classification**: `LOCAL_SIMULATION_BENCHMARK`
- **Finney Mainnet Inputs**: Read-only RPC snapshot at Block `#9,803,883` (`benchmarks/finney_block_9803883_live_snapshot.json`, SHA-256 `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`), plus committed V2.8 and V2.9 benchmark reports.
- **On-Chain Claims**: `live_mainnet_tao_claimed = false`, `live_testnet_netuid_registered = false`, `onchain_extrinsics_broadcast = false`, `fabricated_tx_hashes = 0`, `paid_gpu_usd = 0.0`.
- **Runtime**: 100% pure Python 3 standard library (`0` third-party PyPI packages, `0` GPU usage, `$0.00` cloud spend).

## Measured V3.1 Benchmark & Autofix Results

| Verification Surface | Metric | Measured Value |
| --- | --- | --- |
| V3.1 Core Report SHA-256 | `deterministic_core_sha256` | `0a037261bef086dae2c109e69cd32d907188664500384c7c28a3efa2ada8494c` |
| Suite 1 dTAO Bidirectional AMM (`VS-V31-001`) | Unguarded vs Guarded Extraction (`16` Finney Pools) | `3,702.853980023 TAO` (`3,702,853,980,023 rao`) -> `0 rao` (`256/256` blocked, `256/256` honest, `1,024/1,024` `x*y=k`) |
| Suite 1 Finney 500-TAO Probe (`>= 300 bps`) | Exposed Bidirectional Pools (`VS-V31-001`) | `4 / 16` (`SN13` `314 bps`, `SN18` `586 bps`, `SN21` `775 bps`, `SN61` `536 bps`) |
| Suite 2 Owner Take & Burn (`VS-V31-002`) | Attacks Blocked / Drift / Silent Burn Blocked / Finney | `64 / 64` (`16/16` ok, `0` FP) / `0 rao` (`128` tempos) / `1,600.000000000 TAO` -> `0 rao` / `3` (`SN1, SN18, SN19`) |
| Suite 3 CRv3 Epoch Drift (`VS-V31-003`) | Attacks Blocked / Valid Accepted / Finney | `64 / 64` (`16` replay, `16` window, `16` binding, `16` tempo) / `16 / 16` (`0` FP) / `3` (`SN1, SN18, SN19`) |
| Suite 4 Delegation Dust (`VS-V31-004`) | `128`-Cycle Dust Drift / Attacks Blocked / Finney | `1,026 rao` -> `0 rao` (`2,048` dists) / `32 / 32` (`16/16` ok, `0` FP) / `4` (`SN13, SN18, SN21, SN61`) |
| Suite 5 Coldkey/Childkey (`VS-V31-005`) | Escalations Blocked / Compliant / Finney `>= 70%` | `64 / 64` / `16 / 16` (`0` FP) / `5` (`SN1, SN3, SN5, SN18, SN34`) |
| 27-Rule Finney OASIS SARIF 2.1.0 | Rules / Total Findings | `27` rules / `101` findings (`82` V3.0 preserved + `19` V3.1: `4` V31-001, `3` V31-002, `3` V31-003, `4` V31-004, `5` V31-005; `48` CRITICAL, `37` HIGH, `16` MODERATE) |
| Static V3.1 Subnet Autofix (`--scan-dir`) | Vulnerable Fixture Findings & Fixes | `5` findings (`VS-V31-001..005`, `3` CRITICAL, `2` HIGH), `5/5` SARIF `fixes[]` |
| GNU `patch` Remediation Verification | `patch --dry-run -p1` & `patch -p1` | `rc=0` / `rc=0`, `5` files, `5` hunks, post-patch `5 -> 0` findings, `5/5` `py_compile` + runtime call PASS |
| Hardened V3.1 Subnet Fixture (`safe_subnet_v31`) | False Positives | `0` findings (`0` FP) |

## Clean-Room Reproduction Commands

```bash
# 1. Verify committed V3.1 dTAO AMM & Extrinsic Invariants report bit-for-bit
python3 -O -B -W error tools/verisubnet_v31_dtao_amm_and_extrinsic_auditor.py \
  --verify-report benchmarks/verisubnet_v31_dtao_amm_and_extrinsic_report.json

# 2. Validate committed 27-rule Finney Mainnet OASIS SARIF 2.1.0 report
python3 -O -B -W error tools/verisubnet_v31_sarif_and_patch_exporter.py \
  --validate-sarif benchmarks/verisubnet_v31_finney_27rule_code_scanning.sarif.json

# 3. Run static Bittensor V3.1 subnet scan, emit 27-rule SARIF fixes[] + unified diff patch
python3 -O -B -W error tools/verisubnet_v31_sarif_and_patch_exporter.py \
  --scan-dir fixtures/v31_dtao_amm_and_extrinsic/vulnerable_subnet_v31 \
  --out-sarif /tmp/v31_subnet_autofix.sarif.json \
  --emit-patch /tmp/v31_subnet_autofix.patch

# 4. Run all six cumulative test suites (v2.6 + v2.7 + v2.8 + v2.9 + v3.0 + v3.1 = 82 tests)
python3 -O -B -W error -m unittest discover -s tests -p "test_verisubnet_v*.py" -v
```

## Complete 27-Rule OASIS SARIF v2.1.0 Catalog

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
- Bidirectional dTAO alpha-pool `add_stake`/`remove_stake` handler omits positive `min_out_rao`, `<= 150 bps` `max_price_impact_bps`, or `x*y=k` constant-product invariant verification, or operates on Finney thin-liquidity pools incurring `>= 300 bps` `500-TAO` bidirectional impact. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V31-002
- **Name**: `SubnetOwnerTakeRateAndEmissionBurnManipulation` | **Severity**: `CRITICAL` (`9.2`) | **CWE**: `CWE-284`
- Subnet owner fee/emission policy permits `owner_take_bps > 1800`, silent `emission_burn_bps > 2000`, combined `> 3000 bps`, `< 10` notice tempos, or `tempo_blocks` outside `[100, 720]`. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V31-003
- **Name**: `CommitRevealV3WeightRevealEpochDriftReplay` | **Severity**: `HIGH` (`8.6`) | **CWE**: `CWE-294`
- Commit-Reveal v3 weight-reveal handler allows stale/replayed salts, premature (`< 1` tempo) or expired (`> 3` tempos) reveal windows, unbound cross-epoch commitments, or `tempo_blocks` outside `[100, 720]`. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V31-004
- **Name**: `ValidatorDelegationRoundingDustDrainAccountingDrift` | **Severity**: `HIGH` (`8.4`) | **CWE**: `CWE-682`
- Multi-nominator validator delegation accounting omits a `>= 100,000,000 rao` (`0.1 TAO`) dust floor or exact integer `divmod` zero-drift remainder reconciliation (`max_rounding_drift_rao != 0`), or runs on Finney high-overhang subnets (`>= 150x` Alpha_out/TAO). Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V31-005
- **Name**: `ColdkeySwapAndChildkeyTakePrivilegeEscalation` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-269`
- Coldkey-swap or childkey-take administrative handler omits `>= 36,000`-block swap cooldown, multisig approval, `<= 1800 bps` childkey take ceiling, `>= 7,200`-block childkey cooldown, or valid `[1, 65535]` u16 childkey proportion sum, or targets Finney `>= 70%` single-hotkey subnets. Supports SARIF `results[].fixes[]` and `--emit-patch`.
